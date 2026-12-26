//! Differential pack-and-run test: real glibc is the oracle for every packed image.
//!
//! The resolver tests and the fuzzers check scratchsmith against what its authors believe ld.so
//! does. That belief was wrong several times in 2.0 (PRs 428, 437, 441), and each time `pack`
//! exited 0 and the image exited 127 at start. A fuzzer that asserts "no panic" cannot see a
//! wrong answer, so this test asks the real loader instead.
//!
//! Each case is a random but valid library layout, compiled with `cc`: lib and non-lib names,
//! a soname that matches the file, is absent or differs, RPATH or RUNPATH, `$ORIGIN`, absolute
//! entries, directories with ':' in the name, and chained dependencies. For every case:
//!
//! - if `pack` exits 0, the packed rootfs must run the program with exit 0 (in a chroot inside
//!   an unprivileged user namespace, so neither Docker nor root is needed);
//! - `graph` and `pack` must agree on success or failure;
//! - a failing `pack` must exit 1, not crash;
//! - if the host loader runs the program, `pack` must succeed.
//!
//! A second test does the same for a library that a program opens with `dlopen`, added with
//! `--include` or `--add-binary`. See the plugin cases below.
//!
//! `SCRATCHSMITH_DIFF_SEED` picks the first seed and `SCRATCHSMITH_DIFF_CASES` the number of
//! cases. A failure prints the seed of its case, which repeats it alone with CASES=1.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;
use common::differential::{
    chroot_available, dir_of, in_rootfs, needs, run, run_cases, s, text, total, Node, Rng,
};
use common::{cc, cc_available, skip_required};

const DEFAULT_SEED: u64 = 0x5eed_2000;
// About 85 ms a case. The nightly `differential` workflow runs thousands from a fresh seed.
const DEFAULT_CASES: u64 = 64;

#[derive(Clone, Copy, Debug)]
enum Name {
    // libX.so.1, the usual shape.
    LibVersioned,
    // libX.so
    LibPlain,
    // X.so: ldconfig does not cache a name without the lib prefix.
    Bare,
    // X.so.1
    BareVersioned,
    // libX.so.1.0.0 with the soname link libX.so.1 beside it.
    LinkChain,
}

#[derive(Clone, Copy, Debug)]
enum Soname {
    // DT_SONAME is the NEEDED name.
    Match,
    // No DT_SONAME: ldconfig keys the cache by the file name.
    Absent,
    // DT_SONAME differs from the NEEDED name. The needer links against a stub to get that.
    Differs,
}

// Directories under the case root. `bin` holds the program.
const DIRS: &[&str] = &["bin", "lib", "lib/sub", "x:y", "deps/a:b/c", "opt/lib64"];

#[derive(Debug)]
struct Lib {
    index: usize,
    name: Name,
    soname: Soname,
    dir: &'static str,
    // None: the program needs it. Some(j): library j needs it.
    parent: Option<usize>,
    // A second needer: Some(0) is the program, Some(j + 1) is library j.
    also: Option<usize>,
}

impl Lib {
    fn stem(&self) -> String {
        match self.name {
            Name::Bare | Name::BareVersioned => format!("ssdiff{}", self.index),
            _ => format!("libssdiff{}", self.index),
        }
    }
    // The NEEDED name the parent records.
    fn needed(&self) -> String {
        match self.name {
            Name::LibVersioned | Name::BareVersioned | Name::LinkChain => {
                format!("{}.so.1", self.stem())
            }
            Name::LibPlain | Name::Bare => format!("{}.so", self.stem()),
        }
    }
    // The real file on disk.
    fn file(&self) -> String {
        match self.name {
            Name::LinkChain => format!("{}.so.1.0.0", self.stem()),
            _ => self.needed(),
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
}

impl Tags {
    fn flag(self) -> &'static str {
        match self {
            Tags::Rpath => "-Wl,--disable-new-dtags",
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
}

// A search-path entry from `from` (an object's directory) to `to`, both under `root`.
fn entry(rng: &mut Rng, root: &Path, from: &str, to: &str) -> String {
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

fn generate(rng: &mut Rng, root: &Path) -> Layout {
    let count = 1 + rng.below(3);
    let names = [
        Name::LibVersioned,
        Name::LibPlain,
        Name::Bare,
        Name::BareVersioned,
        Name::LinkChain,
    ];
    let mut libs = Vec::new();
    for index in 0..count {
        let soname = match rng.below(10) {
            0..=5 => Soname::Match,
            6 | 7 => Soname::Absent,
            _ => Soname::Differs,
        };
        let name = rng.pick(&names);
        libs.push(Lib {
            index,
            // A link chain is defined by its soname link, so it always has a soname.
            soname: if matches!(name, Name::LinkChain) && !matches!(soname, Soname::Match) {
                Soname::Match
            } else {
                soname
            },
            name,
            dir: rng.pick(&DIRS[1..]),
            parent: if index == 0 || rng.chance(40) {
                None
            } else {
                Some(rng.below(index))
            },
            also: None,
        });
    }
    let objects = count + 1;
    let tags: Vec<Tags> = (0..objects)
        .map(|_| {
            if rng.chance(50) {
                Tags::Rpath
            } else {
                Tags::Runpath
            }
        })
        .collect();
    let mut layout = Layout {
        libs,
        paths: vec![Vec::new(); objects],
        tags,
    };
    for i in 0..count {
        let needer = layout.libs[i].parent.map_or(0, |p| p + 1);
        // Usually the needer names the directory. Sometimes the program does instead, which
        // reaches the library only through an inherited RPATH; sometimes nobody does.
        let holder = match rng.below(10) {
            0..=6 => needer,
            7 | 8 => 0,
            _ => continue,
        };
        let from = dir_of(&layout.libs, holder);
        let e = entry(rng, root, from, layout.libs[i].dir);
        layout.paths[holder].push(e);
    }
    for paths in &mut layout.paths {
        if rng.chance(25) {
            let at = rng.below(paths.len() + 1);
            paths.insert(at, "/opt/ssdiff-none".to_string());
        }
    }
    // Drawn last, so every earlier seed keeps its base layout. The second needer gets no
    // search-path entry: ld.so reaches the library only because a parent loaded it first.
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

// The C source of one object: its own value plus the values of what it needs.
fn source(layout: &Layout, object: usize) -> String {
    let children: Vec<&Lib> = layout.libs.iter().filter(|l| needs(*l, object)).collect();
    let mut src = String::new();
    for c in &children {
        writeln!(src, "extern int f{}(void);", c.index).unwrap();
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

// Link flags for the children of `object`: each one through its own directory, or through
// the stub that carries the NEEDED name when the real file's soname differs.
fn link_args(layout: &Layout, object: usize, root: &Path) -> Vec<String> {
    let mut args = Vec::new();
    for c in &layout.libs {
        if !needs(c, object) {
            continue;
        }
        let dir = match c.soname {
            Soname::Differs => root.join("stub").join(c.index.to_string()),
            _ => root.join(c.dir),
        };
        args.push(format!("-L{}", s(&dir)));
        args.push(format!("-l:{}", c.needed()));
    }
    let tags = layout.tags[object];
    args.push(tags.flag().to_string());
    for e in &layout.paths[object] {
        args.push(format!("-Wl,-rpath,{e}"));
    }
    args
}

// Compile the layout under `root` and return the program path.
fn build(layout: &Layout, root: &Path) -> PathBuf {
    for dir in DIRS {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    // Children before parents: a child always has a higher index than its library parent.
    for lib in layout.libs.iter().rev() {
        let object = lib.index + 1;
        let src = root.join(format!("f{}.c", lib.index));
        std::fs::write(&src, source(layout, object)).unwrap();
        let dir = root.join(lib.dir);
        let mut args = vec!["-shared".to_string(), "-fPIC".to_string()];
        match lib.soname {
            Soname::Match => args.push(format!("-Wl,-soname,{}", lib.needed())),
            Soname::Absent => {}
            Soname::Differs => args.push(format!("-Wl,-soname,libssdother{}.so.9", lib.index)),
        }
        args.extend(["-o".to_string(), s(&dir.join(lib.file())), s(&src)]);
        args.extend(link_args(layout, object, root));
        cc(&args);
        if matches!(lib.name, Name::LinkChain) {
            std::os::unix::fs::symlink(lib.file(), dir.join(lib.needed())).unwrap();
        }
        if matches!(lib.soname, Soname::Differs) {
            let stub = root.join("stub").join(lib.index.to_string());
            std::fs::create_dir_all(&stub).unwrap();
            cc(&[
                "-shared".to_string(),
                "-fPIC".to_string(),
                format!("-Wl,-soname,{}", lib.needed()),
                "-o".to_string(),
                s(&stub.join(lib.needed())),
                s(&src),
            ]);
        }
    }
    let src = root.join("main.c");
    std::fs::write(&src, source(layout, 0)).unwrap();
    let app = root.join("bin/app");
    // ld looks for a library's own dependencies at link time. `-rpath-link` would split the
    // ':' directories, so let the loader be the only one that has to find them.
    let mut args = vec![
        "-Wl,--allow-shlib-undefined".to_string(),
        "-o".to_string(),
        s(&app),
        s(&src),
    ];
    args.extend(link_args(layout, 0, root));
    cc(&args);
    app
}

// One case. Returns whether pack succeeded, or a description of the broken invariant.
fn check(seed: u64) -> Result<bool, String> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("case");
    let mut rng = Rng::new(seed);
    let layout = generate(&mut rng, &root);
    let app = build(&layout, &root);
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let rootfs = tmp.path().join("rootfs");

    let host = run(Command::new(&app).current_dir("/"));
    let graph = run(Command::new(bin).arg("graph").arg(&app));
    let pack = run(Command::new(bin)
        .args(["pack", "-n", "-o"])
        .arg(&rootfs)
        .arg(&app));
    let report = |why: &str, extra: &Output| {
        format!(
            "seed {seed:#x}: {why}\nlayout: {layout:#?}\nhost: {}\ngraph: {}\npack: {}\n{}",
            text(&host),
            text(&graph),
            text(&pack),
            text(extra)
        )
    };

    if !matches!(pack.status.code(), Some(0 | 1)) {
        return Err(report("pack crashed instead of exit 0 or 1", &pack));
    }
    if graph.status.success() != pack.status.success() {
        return Err(report("graph and pack disagree", &pack));
    }
    if pack.status.success() {
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let image = run(&mut in_rootfs(&rootfs, &app));
        if !image.status.success() {
            return Err(report("pack exited 0 but the packed image fails", &image));
        }
    } else if host.status.success() {
        return Err(report("the host loader runs it but pack refuses", &pack));
    }
    Ok(pack.status.success())
}

#[test]
fn every_packed_image_runs_like_the_real_loader_says() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    run_cases("glibc", DEFAULT_SEED, DEFAULT_CASES, check);
}

// The plugin cases: a program opens a library with `dlopen`, which `pack` gets by --include or by
// --add-binary. A name can have two copies, and each returns another value, so the output of the
// program shows which copies the loader took.

// Libraries that each glibc host has in a default directory, and that no case needs from there. The
// private copy of a case defines another function.
const HOST_NAMES: &[&str] = &["libutil.so.1", "libanl.so.1", "libBrokenLocale.so.1"];

// No ':' here: the base cases cover it, and it hides most copies.
const COPY_DIRS: &[&str] = &["lib", "lib/sub", "deps/c", "opt/lib64"];

#[derive(Debug, Default)]
struct Object {
    file: PathBuf,
    // Each an index of `PluginCase::names`.
    needs: Vec<usize>,
    // It needs the plugin too. A library then forms a cycle with it.
    needs_plugin: bool,
    // It names what it needs by its path, if that has no DT_SONAME.
    by_path: bool,
    runpath: bool,
    paths: Vec<String>,
}

#[derive(Debug)]
struct PluginCase {
    // Each name with its copies. What a library needs has a later index.
    names: Vec<(String, Vec<Object>)>,
    // Whether the copies of each name have a DT_SONAME.
    sonames: Vec<bool>,
    plugin: Object,
    // The path at which the programs open the plugin and the user adds it. It can go through a link to
    // the directory.
    opened: PathBuf,
    // The plugin has a PT_INTERP, as libcap.so.2 has.
    plugin_starts: bool,
    plugin_soname: bool,
    app: Object,
    // A second program that opens the plugin.
    tool: Option<Object>,
}

fn generate_names(rng: &mut Rng, root: &Path, count: usize) -> Vec<(String, Vec<Object>)> {
    let mut names = Vec::new();
    for (index, host_name) in HOST_NAMES.iter().enumerate().take(count) {
        let needs: Vec<usize> = (index + 1..count).filter(|_| rng.chance(50)).collect();
        let (name, copies) = if rng.chance(35) {
            ((*host_name).to_string(), 1)
        } else {
            (format!("libssplug{index}.so.1"), 1 + rng.below(2))
        };
        let first = rng.below(COPY_DIRS.len());
        let copies = (0..copies).map(|copy| Object {
            file: root
                .join(COPY_DIRS[(first + copy) % COPY_DIRS.len()])
                .join(&name),
            needs: needs.clone(),
            ..Object::default()
        });
        let copies = copies.collect();
        names.push((name, copies));
    }
    names
}

fn generate_plugin_case(rng: &mut Rng, root: &Path) -> PluginCase {
    let count = 1 + rng.below(3);
    let mut names = generate_names(rng, root, count);
    let program = |rng: &mut Rng, file: &str| Object {
        file: root.join(file),
        needs: (0..count).filter(|_| rng.chance(25)).collect(),
        ..Object::default()
    };
    let mut app = program(rng, "bin/app");
    let mut tool = rng.chance(30).then(|| program(rng, "tools/tool"));
    let mut plugin = Object {
        file: root.join("plugins/plugin.so"),
        needs: (0..count).filter(|i| *i == 0 || rng.chance(30)).collect(),
        ..Object::default()
    };

    // Each object names a directory for what it needs, or leaves that to a program.
    let dirs: Vec<Vec<String>> = names
        .iter()
        .map(|(_, copies)| {
            let dir = |copy: &Object| relative_dir(root, &copy.file);
            copies.iter().map(dir).collect()
        })
        .collect();
    let mut left = Vec::new();
    let copies = names.iter_mut().flat_map(|(_, copies)| copies);
    for object in copies.chain([&mut plugin]) {
        object.runpath = rng.chance(40);
        for need in object.needs.clone() {
            if rng.chance(50) {
                add_entry(rng, root, object, &dirs[need]);
            } else {
                left.push(need);
            }
        }
    }
    for object in [Some(&mut app), tool.as_mut()].into_iter().flatten() {
        object.runpath = rng.chance(10);
        for need in object.needs.clone().iter().chain(&left) {
            if rng.chance(95) {
                add_entry(rng, root, object, &dirs[*need]);
            }
        }
    }
    let plugin_starts = rng.chance(20);
    let plugin_soname = rng.chance(50);
    let programs = [Some(&mut app), tool.as_mut()].into_iter().flatten();
    for program in programs {
        program.needs_plugin = rng.chance(10);
        if !program.needs_plugin {
            continue;
        }
        add_entry(rng, root, program, &["plugins".to_string()]);
    }
    for copy in names.iter_mut().flat_map(|(_, copies)| copies) {
        copy.needs_plugin = rng.chance(30);
        // The DT_SONAME of the loaded plugin can meet the need without a path.
        if copy.needs_plugin && !(plugin_soname && rng.chance(50)) {
            let own = plugin_soname || rng.chance(50);
            let object = if own { copy } else { &mut app };
            add_entry(rng, root, object, &["plugins".to_string()]);
        }
    }
    let sonames: Vec<_> = names.iter().map(|_| rng.chance(75)).collect();
    let copies = names.iter_mut().flat_map(|(_, copies)| copies);
    for object in copies.chain([&mut plugin, &mut app]).chain(&mut tool) {
        object.by_path = rng.chance(30);
    }
    let mut opened = plugin.file.clone();
    if rng.chance(25) {
        opened = root.join("link/plugin.so");
        // `pack` takes an `$ORIGIN` only in the directory of the file.
        for path in &mut plugin.paths {
            if let Some((_, rest)) = path.split_once("ORIGIN}/../") {
                *path = s(&root.join(rest));
            } else if let Some(rest) = path.strip_prefix("$ORIGIN/../") {
                *path = s(&root.join(rest));
            }
        }
    }
    PluginCase {
        names,
        sonames,
        plugin,
        opened,
        plugin_starts,
        plugin_soname,
        app,
        tool,
    }
}

fn relative_dir(root: &Path, file: &Path) -> String {
    s(file.parent().unwrap().strip_prefix(root).unwrap())
}

fn add_entry(rng: &mut Rng, root: &Path, object: &mut Object, dirs: &[String]) {
    let to = &dirs[rng.below(dirs.len())];
    let from = relative_dir(root, &object.file);
    object.paths.push(entry(rng, root, &from, to));
}

// The arguments that link `library` to `object`. A path becomes the needed name if the library has no
// DT_SONAME.
fn link(object: &Object, library: &Path) -> Vec<String> {
    if object.by_path {
        return vec![s(library)];
    }
    let name = library.file_name().unwrap().to_string_lossy();
    let dir = library.parent().unwrap();
    vec![format!("-L{}", s(dir)), format!("-l:{name}")]
}

// Compile `object` from `body`, after the declaration of each function that it needs.
fn compile(case: &PluginCase, object: &Object, body: &str, more: &[String]) {
    std::fs::create_dir_all(object.file.parent().unwrap()).unwrap();
    let src = object.file.with_extension("c");
    let mut text = String::new();
    let mut args = more.to_vec();
    args.extend(["-o".to_string(), s(&object.file), s(&src)]);
    args.push("-Wl,--no-as-needed,--allow-shlib-undefined,-z,now".to_string());
    for need in &object.needs {
        writeln!(text, "extern int f{need}(void);").unwrap();
        args.extend(link(object, &case.names[*need].1[0].file));
    }
    if object.needs_plugin {
        args.extend(link(object, &case.plugin.file));
    }
    text.push_str(body);
    std::fs::write(&src, text).unwrap();
    let tags = if object.runpath {
        Tags::Runpath
    } else {
        Tags::Rpath
    };
    args.push(tags.flag().to_string());
    args.extend(object.paths.iter().map(|e| format!("-Wl,-rpath,{e}")));
    cc(&args);
}

fn loader_of(program: &Path) -> String {
    let info = scratchsmith::resolver::read_elf_info(program).unwrap();
    info.interpreter.unwrap()
}

fn build_plugin_case(case: &PluginCase) {
    let sum = |object: &Object| -> String {
        let calls = object.needs.iter().map(|need| format!(" + f{need}()"));
        calls.collect()
    };
    let shared = ["-shared", "-fPIC"].map(String::from);
    let mut plugin_args = shared.to_vec();
    if case.plugin_soname {
        plugin_args.push("-Wl,-soname,plugin.so".to_string());
    }
    // For the link of a library that needs the plugin, whose own link needs that library.
    let stub = Object {
        file: case.plugin.file.clone(),
        ..Object::default()
    };
    compile(case, &stub, "", &plugin_args);
    if case.opened != case.plugin.file {
        let link = case.opened.parent().unwrap();
        std::os::unix::fs::symlink("plugins", link).unwrap();
    }
    let programs = || [Some(&case.app), case.tool.as_ref()].into_iter().flatten();
    // What a library needs is compiled before it.
    let mut value = 1;
    for (index, (name, copies)) in case.names.iter().enumerate().rev() {
        for copy in copies {
            let body = format!("int f{index}(void){{ return {value}{}; }}\n", sum(copy));
            let mut args = shared.to_vec();
            if case.sonames[index] {
                args.push(format!("-Wl,-soname,{name}"));
            }
            compile(case, copy, &body, &args);
            value *= 10;
        }
    }
    for program in programs() {
        let body = format!(
            "#include <dlfcn.h>\n#include <stdio.h>\n\
             int main(void){{\n\
             printf(\"%d\\n\", 0{});\n\
             void *plugin = dlopen(\"{}\", RTLD_NOW);\n\
             if (!plugin) {{ puts(dlerror()); return 3; }}\n\
             printf(\"%d\\n\", ((int (*)(void))dlsym(plugin, \"plugin\"))());\n\
             return 0; }}\n",
            sum(program),
            s(&case.opened)
        );
        compile(case, program, &body, &["-ldl".to_string()]);
    }
    let mut body = format!("int plugin(void){{ return 0{}; }}\n", sum(&case.plugin));
    if case.plugin_starts {
        writeln!(
            body,
            "const char loader[] __attribute__((section(\".interp\"))) = \"{}\";",
            loader_of(&case.app.file)
        )
        .unwrap();
    }
    compile(case, &case.plugin, &body, &plugin_args);
}

// One case, by --add-binary and, without a second program, by --include too. Each program that the
// host's loader runs must print the same in the image.
fn check_plugin_case(seed: u64) -> Result<bool, String> {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("case");
    let mut rng = Rng::new(seed);
    let case = generate_plugin_case(&mut rng, &root);
    build_plugin_case(&case);

    let plugin = s(&case.opened);
    let mut specs = vec![vec!["--add-binary".to_string(), plugin.clone()]];
    let mut programs = vec![(&case.app.file, run(&mut Command::new(&case.app.file)))];
    if let Some(tool) = &case.tool {
        let at = 2 * rng.below(2);
        let tool_args = ["--add-binary".to_string(), s(&tool.file)];
        specs[0].splice(at..at, tool_args);
        programs.push((&tool.file, run(&mut Command::new(&tool.file))));
    } else {
        specs.push(vec!["--include".to_string(), plugin]);
    }
    // The user can also add copies that the plugin needs. `pack` refuses one that it already stages,
    // so such a pack must succeed only if the binary of `SCRATCHSMITH_DIFF_OLD` makes a working image.
    let mut extra = specs[0].clone();
    for copy in case.names.iter().flat_map(|(_, copies)| copies) {
        if rng.chance(50) {
            let flag = ["--add-binary", "--add-file"][rng.below(2)];
            let at = 2 * rng.below(extra.len() / 2 + 1);
            extra.splice(at..at, [flag.to_string(), s(&copy.file)]);
        }
    }
    specs.push(extra);
    let extra = specs.len() - 1;
    let mut must_pack = programs.iter().all(|(_, host)| host.status.success());
    if case.plugin_starts {
        // Such a file is also a program, so `--add-binary` refuses one that cannot start.
        let list = run(Command::new(loader_of(&case.app.file))
            .arg("--list")
            .arg(&case.plugin.file));
        must_pack &= list.status.success();
    }

    let mut packed = true;
    for (index, spec) in specs.iter().enumerate() {
        let rootfs = tmp.path().join(format!("rootfs{index}"));
        let pack_with = |binary: &OsStr, rootfs: &Path| {
            let mut pack = Command::new(binary);
            pack.args(["pack", "-n", "-o"]).arg(rootfs);
            run(pack.args(spec).arg(&case.app.file))
        };
        let runs_in = |rootfs: &Path| {
            std::fs::create_dir_all(rootfs.join("proc")).unwrap();
            let mut programs = programs.iter().filter(|(_, host)| host.status.success());
            programs.find_map(|(program, host)| {
                let image = run(&mut in_rootfs(rootfs, program));
                let same = (image.status.code(), &image.stdout) == (Some(0), &host.stdout);
                (!same).then_some((host, image))
            })
        };
        let pack = pack_with(env!("CARGO_BIN_EXE_scratchsmith").as_ref(), &rootfs);
        let report = |why: &str, host: &Output, extra: &Output| {
            format!(
                "seed {seed:#x}: {why}\nargs: {spec:?}\ncase: {case:#?}\nhost: {}\npack: {}\n{}",
                text(host),
                text(&pack),
                text(extra)
            )
        };
        if !matches!(pack.status.code(), Some(0 | 1)) {
            let why = "pack crashed instead of exit 0 or 1";
            return Err(report(why, &programs[0].1, &pack));
        }
        if !pack.status.success() {
            if index == extra {
                let Some(old) = std::env::var_os("SCRATCHSMITH_DIFF_OLD") else {
                    continue;
                };
                let rootfs = tmp.path().join("old");
                if pack_with(&old, &rootfs).status.success() && runs_in(&rootfs).is_none() {
                    let why = "the older binary packs a working image but pack refuses";
                    return Err(report(why, &programs[0].1, &pack));
                }
                continue;
            }
            if must_pack {
                let why = "the host loader runs it but pack refuses";
                return Err(report(why, &programs[0].1, &pack));
            }
            packed = false;
            continue;
        }
        if let Some((host, image)) = runs_in(&rootfs) {
            let why = "pack exited 0 but a program does not run as on the host";
            return Err(report(why, host, &image));
        }
    }
    Ok(packed && must_pack)
}

#[test]
fn every_packed_plugin_loads_like_the_real_loader_says() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    if !chroot_available() {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
        return;
    }
    run_cases("plugin", DEFAULT_SEED, DEFAULT_CASES, check_plugin_case);
}
