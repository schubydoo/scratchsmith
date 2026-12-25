//! Differential pack-and-run test for musl: musl's own loader is the oracle for every case.
//!
//! The Alpine CI job checks scratchsmith against musl on real Alpine programs, and those almost
//! never use the musl rules that differ from glibc's. This test builds random layouts with
//! `musl-gcc` that reach them on purpose (docs/architecture.md, "The musl backend"):
//!
//! - RPATH and RUNPATH alike are inherited by every dependency below the object that sets them;
//! - an object with both reads RUNPATH alone, so its RPATH (here naming a directory of decoy
//!   copies of every library) is never searched;
//! - a search path holding a `$` token other than `$ORIGIN` is dropped whole;
//! - `DT_SONAME` is never read, so a library whose soname differs is still found by file name;
//! - a name that matches an object already loaded needs no search;
//! - a libc alias (`libpthread.so.0`, `libm.so`, ...) is the loader itself, found with no search;
//! - a library reached through a directory link, or a file link into another directory;
//! - `$ORIGIN` is the text of the path that musl opened, so an entry `lib/` changes `$ORIGIN-x`;
//! - a library the program dlopen's, added with `--add-binary`, which searches its own path,
//!   then the program's, and answers to whatever the program already loaded (TASK-278).
//!
//! musl's system path comes from the host's `/etc/ld-musl-<arch>.path`, which a test must not
//! touch, so the layouts never rely on it. For every case:
//!
//! - `pack` exits 0 or 1, and `graph` agrees with it on success;
//! - `pack` succeeds exactly when the host's musl loader runs the program, unless it warns that musl
//!   does not search the directory of a library;
//! - when it does, `graph` resolves exactly the files that `ld-musl --list` maps;
//! - the packed rootfs runs the program with exit 0 (in a chroot inside an unprivileged user
//!   namespace, so neither Docker nor root is needed).
//!
//! `SCRATCHSMITH_DIFF_SEED` picks the first seed and `SCRATCHSMITH_DIFF_CASES` the number of
//! cases, as in `tests/differential.rs`. A failure prints the seed of its case, which repeats it
//! alone with CASES=1.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;
use common::differential::{
    chroot_available, dir_of, in_rootfs, needs, run, run_cases, s, text, total, Node, Rng,
};
use common::{musl_gcc, skip_required};

const DEFAULT_SEED: u64 = 0x5eed_3000;
// About 140 ms a case. The nightly `differential` workflow runs thousands from a fresh seed.
const DEFAULT_CASES: u64 = 64;
// A layout where only a directory that musl does not search has a library, about one in 300. It runs
// after the others, so that the warning is always tested.
const WARNED_SEED: u64 = 0x5eed_3235;
const LOADER: &str = "/lib/ld-musl-x86_64.so.1";

#[derive(Clone, Copy, Debug)]
enum Name {
    // libX.so.1
    LibVersioned,
    // libX.so
    LibPlain,
    // X.so
    Bare,
    // libX.so.1.0.0 with the link libX.so.1 beside it.
    LinkChain,
    // The real file in `real/`, and a link to it at libX.so.1 in the library's directory.
    LinkElsewhere,
}

#[derive(Clone, Copy, Debug)]
enum Soname {
    Match,
    Absent,
    // DT_SONAME differs from the NEEDED name. musl never reads it, so the file still loads.
    Differs,
}

// Directories under the case root. `bin` holds the program, `real` the targets of
// `LinkElsewhere` links, `shadow` a copy of every library under its NEEDED name, and `ln` is
// a link to `lib/sub`.
const DIRS: &[&str] = &[
    "bin",
    "lib",
    "lib/sub",
    "x:y",
    "deps/a",
    "opt/lib64",
    "lib-x",
    "lib/-x",
    "real",
    "shadow",
];
const SHADOW: &str = "shadow";
const LIB_DIRS: &[&str] = &["lib", "lib/sub", "x:y", "deps/a", "opt/lib64"];
// `$ORIGIN-x` for a library that musl opened as `lib/NAME`, and as `lib//NAME`.
const GLUED: &[&str] = &["lib-x", "lib/-x"];
// The warnings for a program that musl does not start.
const UNSEARCHED: &str = "where musl's loader never looks.";
const FALLBACK: &str = "Where the program was found, musl's loader takes";
const DIR_LINK: &str = "ln";
const DIR_LINK_TARGET: &str = "lib/sub";

// Names musl maps to its own libc, so the loader, with no search.
const LIBC_ALIASES: &[&str] = &[
    "libpthread.so.0",
    "libm.so",
    "libdl.so.2",
    "librt.so.1",
    "libc.musl-x86_64.so.1",
];

#[derive(Debug)]
struct Lib {
    index: usize,
    name: Name,
    soname: Soname,
    dir: &'static str,
    // None: the program needs it. Some(j): library j needs it.
    parent: Option<usize>,
    // A second needer with no search entry for it: Some(0) is the program, Some(j + 1) library j.
    also: Option<usize>,
}

impl Lib {
    fn stem(&self) -> String {
        match self.name {
            Name::Bare => format!("ssmusl{}", self.index),
            _ => format!("libssmusl{}", self.index),
        }
    }
    fn needed(&self) -> String {
        match self.name {
            Name::LibVersioned | Name::LinkChain | Name::LinkElsewhere => {
                format!("{}.so.1", self.stem())
            }
            Name::LibPlain | Name::Bare => format!("{}.so", self.stem()),
        }
    }
    // Where the real file is, relative to the case root.
    fn file(&self) -> String {
        match self.name {
            Name::LinkChain => format!("{}/{}.so.1.0.0", self.dir, self.stem()),
            Name::LinkElsewhere => format!("real/{}.so.1.0.0", self.stem()),
            _ => format!("{}/{}", self.dir, self.needed()),
        }
    }
}

impl Node for Lib {
    fn index(&self) -> usize {
        self.index
    }
    fn dir(&self) -> &'static str {
        self.dir
    }
    fn parent(&self) -> Option<usize> {
        self.parent
    }
    fn also(&self) -> Option<usize> {
        self.also
    }
}

#[derive(Clone, Copy, Debug)]
enum Tags {
    Rpath,
    Runpath,
    // DT_RPATH holds the decoys and DT_RUNPATH the real search path. ld emits only one of the
    // two, so the RUNPATH string goes in as a marker's NEEDED name and `set_runpath` retags it.
    Both,
}

impl Tags {
    fn flag(self) -> &'static str {
        match self {
            Tags::Rpath | Tags::Both => "-Wl,--disable-new-dtags",
            Tags::Runpath => "-Wl,--enable-new-dtags",
        }
    }
}

#[derive(Debug)]
struct Layout {
    libs: Vec<Lib>,
    // Search-path entries and dtags per object: index 0 is the program, i + 1 is library i.
    paths: Vec<Vec<String>>,
    tags: Vec<Tags>,
    // The DT_RPATH entries of a `Both` object, which musl must ignore. Each names `shadow`.
    decoys: Vec<Vec<String>>,
    // A libc alias per object, or None.
    aliases: Vec<Option<&'static str>>,
    // Set when the program dlopen's library 0 from this path instead of linking it. pack gets
    // it with --add-binary, at its own path.
    plugin: Option<PathBuf>,
}

// A search-path entry from `from` to `to`, both relative to `root`. `lib/sub` is sometimes
// named through the directory link, and `lib` with a last `/`.
fn entry(rng: &mut Rng, root: &Path, from: &str, to: &str) -> String {
    let to = if to == DIR_LINK_TARGET && rng.chance(40) {
        DIR_LINK
    } else {
        to
    };
    let to = if to == "lib" && rng.chance(40) {
        "lib/"
    } else {
        to
    };
    if from == "lib" && GLUED.contains(&to) {
        return "$ORIGIN-x".to_string();
    }
    if rng.chance(25) {
        return root.join(to).display().to_string();
    }
    let up = "../".repeat(from.split('/').count());
    let origin = if rng.chance(20) {
        "${ORIGIN}"
    } else {
        "$ORIGIN"
    };
    if from == to {
        origin.to_string()
    } else {
        format!("{origin}/{up}{to}")
    }
}

// The directory of a library whose needer is a library in `parent`.
fn lib_dir(rng: &mut Rng, parent: Option<&str>) -> &'static str {
    let glued = parent == Some("lib") && rng.chance(60);
    rng.pick(if glued { GLUED } else { LIB_DIRS })
}

fn generate(rng: &mut Rng, root: &Path) -> Layout {
    let count = 1 + rng.below(3);
    let names = [
        Name::LibVersioned,
        Name::LibPlain,
        Name::Bare,
        Name::LinkChain,
        Name::LinkElsewhere,
    ];
    let mut libs: Vec<Lib> = Vec::new();
    for index in 0..count {
        let soname = match rng.below(10) {
            0..=4 => Soname::Match,
            5 | 6 => Soname::Absent,
            _ => Soname::Differs,
        };
        let parent = if index == 0 || rng.chance(40) {
            None
        } else {
            Some(rng.below(index))
        };
        libs.push(Lib {
            index,
            name: rng.pick(&names),
            soname,
            dir: lib_dir(rng, parent.map(|p| libs[p].dir)),
            parent,
            also: None,
        });
    }
    // Library 0 is always the program's. Sometimes the program dlopen's it by its real path
    // instead. That path must not hold `:`, which --add-binary would split on, and must be the
    // library's own directory, so its `$ORIGIN` entries mean what they say.
    let plugin = rng.chance(30).then(|| {
        let lib = &mut libs[0];
        if matches!(lib.name, Name::LinkElsewhere) {
            lib.name = Name::LibVersioned;
        }
        if lib.dir.contains(':') {
            lib.dir = "lib";
        }
        root.join(lib.file())
    });
    let objects = count + 1;
    let tags = (0..objects)
        .map(|_| match rng.below(5) {
            0 | 1 => Tags::Rpath,
            2 | 3 => Tags::Runpath,
            _ => Tags::Both,
        })
        .collect();
    let mut layout = Layout {
        libs,
        paths: vec![Vec::new(); objects],
        tags,
        decoys: vec![Vec::new(); objects],
        aliases: vec![None; objects],
        plugin,
    };
    for i in 0..count {
        let needer = layout.libs[i].parent.map_or(0, |p| p + 1);
        // Usually the needer names the directory. Often an ancestor does, which musl
        // inherits for RUNPATH as for RPATH. Sometimes nobody does.
        let holder = match rng.below(10) {
            0..=5 => needer,
            6..=8 => ancestor(&layout, needer, rng),
            _ => continue,
        };
        let from = dir_of(&layout.libs, holder);
        let e = entry(rng, root, from, layout.libs[i].dir);
        layout.paths[holder].push(e);
    }
    for paths in &mut layout.paths {
        if rng.chance(20) {
            let at = rng.below(paths.len() + 1);
            paths.insert(at, "/opt/ssmusl-none".to_string());
        }
        // musl drops the whole search path of an object that holds any other `$` token.
        if rng.chance(12) {
            let at = rng.below(paths.len() + 1);
            paths.insert(at, "/opt/$LIB".to_string());
        }
    }
    for object in 0..objects {
        if matches!(layout.tags[object], Tags::Both) {
            let e = entry(rng, root, dir_of(&layout.libs, object), SHADOW);
            layout.decoys[object].push(e);
        }
    }
    for alias in &mut layout.aliases {
        if rng.chance(15) {
            *alias = Some(rng.pick(LIBC_ALIASES));
        }
    }
    // A second needer with no search entry: musl finds the library only because it is
    // already loaded under that name.
    for (i, lib) in layout.libs.iter_mut().enumerate().skip(1) {
        if rng.chance(30) {
            let pick = rng.below(i + 1);
            if pick != lib.parent.map_or(0, |p| p + 1) {
                lib.also = Some(pick);
            }
        }
    }
    layout
}

// An object above `object` in the needer chain (itself included), picked at random.
fn ancestor(layout: &Layout, object: usize, rng: &mut Rng) -> usize {
    let mut chain = vec![object];
    let mut at = object;
    while at != 0 {
        at = layout.libs[at - 1].parent.map_or(0, |p| p + 1);
        chain.push(at);
    }
    rng.pick(&chain)
}

// Whether `object` links library `lib`. The program dlopen's library 0 when it is the plugin.
fn links(layout: &Layout, lib: &Lib, object: usize) -> bool {
    needs(lib, object) && !(object == 0 && lib.index == 0 && layout.plugin.is_some())
}

fn source(layout: &Layout, object: usize) -> String {
    let children: Vec<&Lib> = layout.libs.iter().filter(|l| needs(*l, object)).collect();
    let mut src = String::new();
    for c in &children {
        if links(layout, c, object) {
            writeln!(src, "extern int f{}(void);", c.index).unwrap();
        }
    }
    if let Some(path) = layout.plugin.as_ref().filter(|_| object == 0) {
        writeln!(
            src,
            "#include <dlfcn.h>\nstatic int f0(void){{ void *h = dlopen(\"{}\", RTLD_NOW); \
             if (!h) return -1000; int (*f)(void) = (int (*)(void))dlsym(h, \"f0\"); \
             return f ? f() : -1000; }}",
            s(path)
        )
        .unwrap();
    }
    let mut sum = String::new();
    for c in &children {
        write!(sum, " + f{}()", c.index).unwrap();
    }
    if object == 0 {
        let expect = total(&layout.libs, 0);
        writeln!(
            src,
            "int main(void){{ return (0{sum}) == {expect} ? 0 : 3; }}"
        )
        .unwrap();
    } else {
        let own = layout.libs[object - 1].value();
        writeln!(src, "int f{}(void){{ return {own}{sum}; }}", object - 1).unwrap();
    }
    src
}

// Link flags for `object`: each child through its own directory (or the stub that carries the
// NEEDED name when the soname differs), the libc alias through its stub, then the dtags and
// the search path.
fn link_args(layout: &Layout, object: usize, root: &Path) -> Vec<String> {
    let mut args = Vec::new();
    for c in &layout.libs {
        if !links(layout, c, object) {
            continue;
        }
        let dir = match c.soname {
            Soname::Differs => root.join("stub").join(c.index.to_string()),
            _ => root.join(c.dir),
        };
        args.push(format!("-L{}", s(&dir)));
        args.push(format!("-l:{}", c.needed()));
    }
    if let Some(alias) = layout.aliases[object] {
        // --no-as-needed keeps the NEEDED entry although nothing is used from it.
        args.push(format!("-L{}", s(&root.join("stub/libc"))));
        args.push("-Wl,--no-as-needed".to_string());
        args.push(format!("-l:{alias}"));
        args.push("-Wl,--as-needed".to_string());
    }
    args.push(layout.tags[object].flag().to_string());
    if matches!(layout.tags[object], Tags::Both) {
        for e in &layout.decoys[object] {
            args.push(format!("-Wl,-rpath,{e}"));
        }
        args.push("-Wl,--no-as-needed".to_string());
        args.push(s(&marker(root, object)));
        args.push("-Wl,--as-needed".to_string());
    } else {
        for e in &layout.paths[object] {
            args.push(format!("-Wl,-rpath,{e}"));
        }
    }
    args
}

// The DT_RUNPATH string of a `Both` object. With no entries it names a missing directory,
// which still hides the RPATH from musl.
fn runpath(layout: &Layout, object: usize) -> String {
    match layout.paths[object].as_slice() {
        [] => "/opt/ssmusl-none".to_string(),
        paths => paths.join(":"),
    }
}

// The stub whose soname is the RUNPATH string of a `Both` object.
fn marker(root: &Path, object: usize) -> PathBuf {
    root.join("stub/runpath").join(format!("{object}.so"))
}

// Retags the NEEDED entry that names `runpath` as DT_RUNPATH. Both are offsets into the
// string table, so only the tag changes.
fn set_runpath(path: &Path, runpath: &str) {
    use goblin::elf::dynamic::{DT_NEEDED, DT_RUNPATH};
    let mut bytes = std::fs::read(path).unwrap();
    let at = {
        let elf = goblin::elf::Elf::parse(&bytes).unwrap();
        let dynamic = elf
            .program_headers
            .iter()
            .find(|p| p.p_type == goblin::elf::program_header::PT_DYNAMIC)
            .expect("a dynamic segment");
        let index = elf
            .dynamic
            .as_ref()
            .expect("a dynamic section")
            .dyns
            .iter()
            .position(|d| {
                d.d_tag == DT_NEEDED
                    && elf.dynstrtab.get_at(usize::try_from(d.d_val).unwrap()) == Some(runpath)
            })
            .expect("the marker's NEEDED entry");
        // Elf64_Dyn is 16 bytes, its tag the first 8.
        usize::try_from(dynamic.p_offset).unwrap() + index * 16
    };
    bytes[at..at + 8].copy_from_slice(&DT_RUNPATH.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

// An empty shared object at `path` whose soname is `soname`: it gives the linker a NEEDED name.
fn stub(path: &Path, soname: &str, src: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    musl_gcc(&[
        "-shared".to_string(),
        "-fPIC".to_string(),
        format!("-Wl,-soname,{soname}"),
        "-o".to_string(),
        s(path),
        s(src),
    ]);
}

fn build(layout: &Layout, root: &Path) -> PathBuf {
    for dir in DIRS {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::os::unix::fs::symlink(DIR_LINK_TARGET, root.join(DIR_LINK)).unwrap();
    let empty = root.join("empty.c");
    std::fs::write(&empty, "int ssmusl_stub;\n").unwrap();
    for alias in layout.aliases.iter().flatten() {
        let at = root.join("stub/libc").join(alias);
        if !at.exists() {
            stub(&at, alias, &empty);
        }
    }
    for object in 0..layout.tags.len() {
        if matches!(layout.tags[object], Tags::Both) {
            stub(&marker(root, object), &runpath(layout, object), &empty);
        }
    }
    let finish = |object: usize, path: &Path| {
        if matches!(layout.tags[object], Tags::Both) {
            set_runpath(path, &runpath(layout, object));
        }
    };
    // Children before parents: a child always has a higher index than its library parent.
    for lib in layout.libs.iter().rev() {
        let object = lib.index + 1;
        let src = root.join(format!("f{}.c", lib.index));
        std::fs::write(&src, source(layout, object)).unwrap();
        let mut args = vec!["-shared".to_string(), "-fPIC".to_string()];
        match lib.soname {
            Soname::Match => args.push(format!("-Wl,-soname,{}", lib.needed())),
            Soname::Absent => {}
            Soname::Differs => args.push(format!("-Wl,-soname,libssmother{}.so.9", lib.index)),
        }
        args.extend(["-o".to_string(), s(&root.join(lib.file())), s(&src)]);
        args.extend(link_args(layout, object, root));
        musl_gcc(&args);
        finish(object, &root.join(lib.file()));
        let link = root.join(lib.dir).join(lib.needed());
        match lib.name {
            Name::LinkChain => {
                std::os::unix::fs::symlink(format!("{}.so.1.0.0", lib.stem()), &link).unwrap();
            }
            Name::LinkElsewhere => {
                let up = "../".repeat(lib.dir.split('/').count());
                std::os::unix::fs::symlink(format!("{up}{}", lib.file()), &link).unwrap();
            }
            _ => {}
        }
        if matches!(lib.soname, Soname::Differs) {
            let at = root
                .join("stub")
                .join(lib.index.to_string())
                .join(lib.needed());
            stub(&at, &lib.needed(), &src);
        }
    }
    let src = root.join("main.c");
    std::fs::write(&src, source(layout, 0)).unwrap();
    let app = root.join("bin/app");
    let mut args = vec![
        "-Wl,--allow-shlib-undefined".to_string(),
        "-o".to_string(),
        s(&app),
        s(&src),
    ];
    args.extend(link_args(layout, 0, root));
    musl_gcc(&args);
    finish(0, &app);
    // The decoys go in last, so the linker never finds one while it links the case.
    for lib in &layout.libs {
        std::fs::copy(root.join(lib.file()), root.join(SHADOW).join(lib.needed())).unwrap();
    }
    app
}

fn real(path: &str) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path))
}

// The real files musl's loader maps for the program, the loader included. Its first line
// names the loader alone; every other line is `name => path (address)`.
fn listed(list: &Output) -> BTreeSet<PathBuf> {
    String::from_utf8_lossy(&list.stdout)
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let path = match line.split_once(" => ") {
                Some((_, rest)) => rest,
                None => line,
            };
            path.rsplit_once(" (").map(|(p, _)| real(p))
        })
        .collect()
}

// The same set from `graph --format json`: every node but the root, plus the loader.
fn graphed(graph: &Output) -> BTreeSet<PathBuf> {
    let json: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap_or_default();
    let nodes = json["nodes"].as_array().map_or(&[][..], |n| &n[..]);
    nodes
        .iter()
        .skip(1)
        .filter_map(|n| n["id"].as_str())
        .chain(json["interpreter"].as_str())
        .map(real)
        .collect()
}

// One case. Returns whether pack succeeded, or a description of the broken invariant.
fn check(seed: u64, warned: &Cell<u64>) -> Result<bool, String> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("case");
    let mut rng = Rng::new(seed);
    let layout = generate(&mut rng, &root);
    let app = build(&layout, &root);
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = tmp.path().join("rootfs");

    let host = run(Command::new(&app).current_dir("/"));
    // From `/` too: pack only warns if a directory is right only there.
    let list = run(Command::new(LOADER)
        .arg("--list")
        .arg(&app)
        .current_dir("/"));
    let graph = run(Command::new(bin)
        .args(["graph", "--format", "json"])
        .arg(&app));
    let mut pack = Command::new(bin);
    pack.args(["pack", "-n", "-o"]).arg(&rootfs);
    if let Some(plugin) = &layout.plugin {
        pack.arg("--add-binary").arg(plugin);
    }
    let pack = run(pack.arg(&app));
    let report = |why: &str, extra: &Output| {
        format!(
            "seed {seed:#x}: {why}\nlayout: {layout:#?}\nhost: {}\nmusl --list: {}\ngraph: {}\n\
             pack: {}\n{}",
            text(&host),
            text(&list),
            text(&graph),
            text(&pack),
            text(extra)
        )
    };

    if !matches!(pack.status.code(), Some(0 | 1)) {
        return Err(report("pack crashed instead of exit 0 or 1", &pack));
    }
    // graph sees the program alone, so with a plugin only a pack that succeeds must agree.
    if graph.status.success() != pack.status.success()
        && (layout.plugin.is_none() || pack.status.success())
    {
        return Err(report("graph and pack disagree", &pack));
    }
    let said = String::from_utf8_lossy(&pack.stderr);
    if pack.status.success() && [UNSEARCHED, FALLBACK].iter().any(|w| said.contains(w)) {
        if host.status.success() {
            return Err(report(
                "pack warns that musl cannot start it, but musl runs it",
                &pack,
            ));
        }
        warned.set(warned.get() + 1);
        return Ok(true);
    }
    match (host.status.success(), pack.status.success()) {
        (true, false) => return Err(report("musl runs it but pack refuses", &pack)),
        (false, true) => return Err(report("pack exited 0 but musl cannot run it", &host)),
        (false, false) => return Ok(false),
        (true, true) => {}
    }
    let (want, got) = (listed(&list), graphed(&graph));
    if want != got {
        return Err(report(
            &format!("graph resolved {got:?}, but musl --list mapped {want:?}"),
            &graph,
        ));
    }
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let image = run(&mut in_rootfs(&rootfs, &app));
    if !image.status.success() {
        return Err(report("pack exited 0 but the packed image fails", &image));
    }
    Ok(true)
}

#[test]
fn every_packed_musl_image_runs_like_the_musl_loader_says() {
    // ci.yml installs musl-tools, which puts musl's loader at /lib, and allows unprivileged
    // user namespaces, in both jobs that run the suite. So none of these may skip there.
    if !common::tool_available("musl-gcc") {
        skip_required("no musl-gcc");
        return;
    }
    if !Path::new(LOADER).exists() {
        skip_required("no musl loader at /lib/ld-musl-x86_64.so.1");
        return;
    }
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    let warned = Cell::new(0);
    run_cases("musl", DEFAULT_SEED, DEFAULT_CASES, |seed| {
        check(seed, &warned)
    });
    warned.set(0);
    if let Err(broken) = check(WARNED_SEED, &warned) {
        panic!("{broken}");
    }
    assert!(
        warned.get() == 1,
        "seed {WARNED_SEED:#x} no longer reaches the warning: name another one that does"
    );
}
