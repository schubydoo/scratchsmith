#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz a `--no-build` pack from a `--sysroot` root of crafted programs and libraries, for another
//! architecture than the host's, so no `ldconfig` runs. It reaches the two checks of the finished
//! tree: whether the image's own loader finds each library, and whether its cache leads each program
//! to the copy that the resolver found. A needed path with the root's prefix, or a search entry over
//! a link that the image lacks, is the usual way to miss one.
//!
//! No warning may hold a character that breaks a line. For the first two that give an `--add-file` to
//! paste, the image has no file at that path, and a pack with that option does not give the warning
//! again. If one says that a program loads another copy, the first path of the cache is that copy, and
//! the image has both.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::pack::{stage_only, PackOptions};
use scratchsmith::packages::PackagesSelection;
use scratchsmith::resolver::{canonical_in, Root};
use scratchsmith::stager::{AddFile, NssSelection};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

#[path = "common/elf.rs"]
mod elf;

const DT_NEEDED: u64 = 1;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DIRS: [&str; 7] = [
    "usr/lib",
    "opt/a",
    "opt/b",
    "opt/a/sub",
    "lib/aarch64-linux-gnu",
    "lib/x86_64-linux-gnu",
    "opt/\u{1b}c",
];
// The last three cannot be pasted, or only in quotes.
const NAMES: [&str; 7] = [
    "liba.so.1",
    "libb.so.1",
    "libc.so.6",
    "libd.so",
    "e f.so",
    "g`.so",
    "libh\n.so",
];

#[derive(Arbitrary, Debug, Clone, Copy)]
struct Place {
    dir: u8,
    name: u8,
}

impl Place {
    // From the image's root, with no `/` at its start.
    fn path(self) -> PathBuf {
        Path::new(pick(&DIRS, self.dir)).join(pick(&NAMES, self.name))
    }
}

#[derive(Arbitrary, Debug)]
enum Entry {
    Dir(u8),
    // With the root's prefix.
    Prefixed(u8),
    // Over a link of the root to the directory. The image has no such link.
    Linked(u8),
    Origin,
    // From the `$ORIGIN` of a program, or of a library in `/opt`.
    Beside(u8),
    Lib,
    // Through a folder that is not there.
    Climb(u8),
    Raw(String),
}

impl Entry {
    fn text(&self, root: &Path) -> String {
        match self {
            Entry::Dir(dir) => format!("/{}", pick(&DIRS, *dir)),
            Entry::Prefixed(dir) => format!("{}/{}", root.display(), pick(&DIRS, *dir)),
            Entry::Linked(dir) => format!("/{}", link_to(pick(&DIRS, *dir))),
            Entry::Origin => "$ORIGIN".into(),
            Entry::Beside(dir) => format!("$ORIGIN/../../{}", pick(&DIRS, *dir)),
            Entry::Lib => "/usr/$LIB".into(),
            Entry::Climb(dir) => format!("/none/../{}", pick(&DIRS, *dir)),
            Entry::Raw(raw) => raw.chars().filter(|c| *c != '\0').take(64).collect(),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Need {
    Name(u8),
    // `$ORIGIN/` and a name.
    Origin(u8),
    Path(Place),
    Prefixed(Place),
}

impl Need {
    fn text(&self, root: &Path) -> String {
        match self {
            Need::Name(name) => pick(&NAMES, *name).into(),
            Need::Origin(name) => format!("$ORIGIN/{}", pick(&NAMES, *name)),
            Need::Path(at) => format!("/{}", at.path().display()),
            Need::Prefixed(at) => root.join(at.path()).display().to_string(),
        }
    }
}

#[derive(Arbitrary, Debug, Default)]
struct Object {
    needed: Vec<Need>,
    search: Vec<Entry>,
    runpath: bool,
}

impl Object {
    fn bytes(
        &self,
        root: &Path,
        machine: u16,
        interp: Option<&str>,
        soname: Option<&str>,
    ) -> Vec<u8> {
        let search = self.search.iter().take(4).map(|entry| entry.text(root));
        let search = search.collect::<Vec<_>>().join(":");
        let needed: Vec<String> = self.needed.iter().take(4).map(|n| n.text(root)).collect();
        let mut strings: Vec<(u64, &[u8])> = Vec::new();
        strings.extend(needed.iter().map(|name| (DT_NEEDED, name.as_bytes())));
        strings.extend(soname.map(|name| (DT_SONAME, name.as_bytes())));
        if !search.is_empty() {
            let tag = if self.runpath { DT_RUNPATH } else { DT_RPATH };
            strings.push((tag, search.as_bytes()));
        }
        elf::dynamic(true, machine, interp, &strings)
    }
}

#[derive(Arbitrary, Debug)]
struct Library {
    at: Place,
    soname: Option<u8>,
    object: Object,
}

#[derive(Arbitrary, Debug)]
struct Case {
    program: Object,
    libraries: Vec<Library>,
    // A second program, in the image without the root's prefix or with it.
    added: Option<(Object, bool)>,
    // A library that a program opens after its start.
    opened: Option<(Place, bool)>,
    // Each at the first place, to the second one from the image's root.
    links: Vec<(Place, Place)>,
    library_path: Vec<Entry>,
}

fn link_to(dir: &str) -> String {
    format!("ssfz-{}", dir.replace('/', "-"))
}

fn pick<T: Copy>(of: &[T], i: u8) -> T {
    of[usize::from(i) % of.len()]
}

// Neither is the host's, and `pack` writes the cache of both.
const fn target() -> (u16, &'static str) {
    if cfg!(target_arch = "x86_64") {
        (183, "/lib/ld-linux-aarch64.so.1")
    } else {
        (62, "/lib64/ld-linux-x86-64.so.2")
    }
}

// Writes the root, and returns the program and the options to pack it.
fn write_root(case: &Case, root: &Path) -> std::io::Result<(PathBuf, PackOptions)> {
    let (machine, loader) = target();
    let write = |at: &Path, bytes: Vec<u8>| {
        std::fs::create_dir_all(at.parent().unwrap_or(root))?;
        std::fs::write(at, bytes)
    };
    for dir in DIRS {
        std::fs::create_dir_all(root.join(dir))?;
        symlink(Path::new("/").join(dir), root.join(link_to(dir)))?;
    }
    let file = loader.trim_start_matches('/');
    let own_name = file.rsplit('/').next();
    let plain = Object::default();
    write(&root.join(file), plain.bytes(root, machine, None, own_name))?;
    for library in case.libraries.iter().take(8) {
        let soname = library.soname.map(|name| pick(&NAMES, name));
        let bytes = library.object.bytes(root, machine, None, soname);
        write(&root.join(library.at.path()), bytes)?;
    }
    for (at, to) in case.links.iter().take(4) {
        // Fails for a name that is taken.
        let to = Path::new("/").join(to.path());
        let _ = symlink(to, root.join(at.path()));
    }
    let program = root.join("opt/a/ssfz-app");
    write(
        &program,
        case.program.bytes(root, machine, Some(loader), None),
    )?;
    let mut added = Vec::new();
    let mut add = |at: PathBuf, prefixed: bool| {
        let src = root.join(&at);
        let dst = if prefixed {
            src.clone()
        } else {
            Path::new("/").join(at)
        };
        added.push(AddFile {
            src,
            dst,
            bare: false,
        });
    };
    if let Some((object, prefixed)) = &case.added {
        let at = "opt/b/ssfz-tool";
        write(
            &root.join(at),
            object.bytes(root, machine, Some(loader), None),
        )?;
        add(at.into(), *prefixed);
    }
    let mut includes = Vec::new();
    match &case.opened {
        Some((at, true)) => add(at.path(), true),
        Some((at, false)) => includes.push(format!("/{}", at.path().display())),
        None => {}
    }
    let mut opts = PackOptions {
        add_binaries: added,
        includes,
        nss: NssSelection::NONE,
        packages: PackagesSelection {
            report: false,
            sbom: false,
            image: false,
            explicit: true,
        },
        sysroot: Root::new(root),
        ..PackOptions::default()
    };
    if !case.library_path.is_empty() {
        let dirs = case.library_path.iter().take(3).map(|e| e.text(root));
        let dirs = dirs.collect::<Vec<_>>().join(":");
        opts.image.env = vec![format!("LD_LIBRARY_PATH={dirs}")];
    }
    Ok((program, opts))
}

// The regular file that the image opens at `at`.
fn opens(image: &Path, at: &Path) -> bool {
    let at = image.join(at.strip_prefix("/").unwrap_or(at));
    canonical_in(image, &at).is_some_and(|end| end.is_file())
}

// The option that a warning gives to paste, if that alone puts the library where the loader looks.
fn advised(warning: &str) -> Option<AddFile> {
    let (_, fix) = warning.rsplit_once("Put it where the loader looks: `--add-file ")?;
    let word = fix.strip_suffix('`')?;
    // More text follows the option if the loader also needs a folder. No word to paste has a "`".
    if word.contains('`') {
        return None;
    }
    let spec = word.strip_prefix('\'').and_then(|w| w.strip_suffix('\''));
    Some(AddFile::parse(spec.unwrap_or(word)).expect("the option parses"))
}

// The path that the cache gives a program for a name, the name, and the path that `pack` found.
fn other_copy(warning: &str) -> Option<(&str, &str, &str)> {
    let rest = warning.strip_prefix("in the image, ")?;
    let (rest, _) = rest.split_once(", which `pack` found for it")?;
    let (_, rest) = rest.split_once(" loads ")?;
    let (loaded, rest) = rest.split_once(" for `")?;
    let (name, found) = rest.split_once("`, not ")?;
    // An escaped name is not the one in the cache.
    (!rest.contains('\\') && !loaded.contains('\\')).then_some((loaded, name, found))
}

fn check_other_copy(image: &Path, warning: &str) {
    let Some((loaded, name, found)) = other_copy(warning) else {
        return;
    };
    let cache = std::fs::read(image.join("etc/ld.so.cache")).expect("the image has a cache");
    let paths = scratchsmith::ldcache::index(&cache).expect("the cache reads back");
    let first = paths[name.as_bytes()][0];
    assert_eq!(first, loaded.as_bytes(), "{warning}");
    assert_ne!(loaded, found, "{warning}");
    for path in [loaded, found] {
        assert!(opens(image, Path::new(path)), "no {path}: {warning}");
    }
}

// The warnings of the pack, or `None` if it refused the case. The outer error is the target's own.
fn run(case: &Case) -> std::io::Result<Option<Vec<String>>> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let (root, image) = (base.join("root"), base.join("image"));
    let (program, mut opts) = write_root(case, &root)?;
    let Ok(report) = stage_only(&program, &image, &opts) else {
        return Ok(None);
    };
    for warning in &report.warnings {
        assert!(!warning.chars().any(breaks_a_line), "{warning:?}");
        check_other_copy(&image, warning);
    }
    let advice = report.warnings.iter();
    let advice = advice.filter_map(|warning| Some((warning, advised(warning)?)));
    for (i, (warning, add)) in advice.take(2).enumerate() {
        assert!(!opens(&image, &add.dst), "the loader finds it: {warning}");
        opts.add_files = vec![add];
        // Refused if a folder or a link is there already.
        if let Ok(fixed) = stage_only(&program, &base.join(format!("fixed{i}")), &opts) {
            assert!(!fixed.warnings.contains(warning), "not fixed: {warning}");
        }
    }
    Ok(Some(report.warnings))
}

// Without this, a pack that refuses each case, or that never warns, would pass. `dir` holds the second
// copy of the library `name`.
fn check_plain_cases(dir: u8, name: u8) -> [String; 2] {
    let library = |dir| Library {
        at: Place { dir, name },
        soname: Some(name),
        object: Object::default(),
    };
    let program = |dir| Object {
        needed: vec![Need::Name(name)],
        search: vec![Entry::Linked(dir)],
        runpath: true,
    };
    let mut case = Case {
        program: program(1),
        libraries: vec![library(1), library(dir)],
        added: Some((program(dir), false)),
        opened: None,
        links: Vec::new(),
        library_path: Vec::new(),
    };
    let warning = |case: &Case| {
        let ran = run(case).expect("the target's own files");
        let ran = ran.expect("a plain case packs");
        <[String; 1]>::try_from(ran).expect("one warning")
    };
    // One cache for two programs, each with its own copy.
    let [copy] = warning(&case);
    // A needed path with the root's prefix.
    case.added = None;
    case.program.needed = vec![Need::Prefixed(Place { dir, name })];
    let [missed] = warning(&case);
    [copy, missed]
}

fn before_the_first_run() {
    // An odd `$TMPDIR` is part of the paths, and gives other warnings.
    let odd = |c: char| !(c.is_ascii_alphanumeric() || "/._-".contains(c));
    if std::env::temp_dir().to_string_lossy().contains(odd) {
        return;
    }
    let [copy, missed] = check_plain_cases(2, 0);
    let (loaded, _, found) = other_copy(&copy).expect("a warning of another copy");
    assert_eq!((loaded, found), ("/opt/a/liba.so.1", "/opt/b/liba.so.1"));
    let add = advised(&missed).expect("a warning with a fix");
    assert_eq!(add.src, add.dst);
    // With characters that break a line in the directory and the name.
    check_plain_cases(6, 6);
}

fuzz_target!(init: before_the_first_run(), |case: Case| {
    run(&case).expect("the target's own files");
});
