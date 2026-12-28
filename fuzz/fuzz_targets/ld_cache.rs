#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the loader cache of a pack. The scan reads a staged tree whose libraries came from a
//! `--sysroot`, so their bytes, names and links are untrusted: it reads each library's `DT_SONAME`
//! and makes a link named for it. A crafted tree must never panic, write outside the root, or
//! produce a cache that does not read back. `ldcache::build` is the way for a loader of another
//! architecture than the host's. `ldcache::host_cache` has the steps around the host's `ldconfig`: the
//! links, the order of the directories and the types. `ldcache::index` also reads a cache that the
//! user or the root supplies, so it takes any bytes. The links of the tree also go through
//! `stager::link_value_inside`, which gives syft and grype a link that stays in the tree.
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scratchsmith::ldcache::{self, Entry, HostCache};
use scratchsmith::resolver::canonical_in;
use scratchsmith::stager::link_value_inside;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

#[path = "common/elf.rs"]
mod elf;

const DIRS: [&str; 4] = ["lib", "usr/lib", "lib64", "opt/l"];
// Two sonames with their files and links, so that a few libraries compete for one name.
const NAMES: [&[u8]; 7] = [
    b"libx.so.1",
    b"libx.so.1.2",
    b"libx.so.1.10",
    b"libx.so",
    b"liby.so.1",
    b"liby.so.1.2",
    b"ld-x.so.1",
];
const DT_SONAME: u64 = 14;
const I386: u16 = 3;
const X86_64: u16 = 62;
const AARCH64: u16 = 183;

#[derive(Arbitrary, Debug)]
enum Name {
    Known(u8),
    // Half of these numbers do not fit a C `int`, so they wrap in the loader's compare.
    Number(u32),
    // Eight numbers, each 0 or 2^31, by the bits. Two such numbers are each before the other.
    Halves(u8),
    Raw(Vec<u8>),
}

impl Name {
    fn bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Name::Known(i) => pick(&NAMES, *i).into(),
            Name::Number(n) => format!("libn{n}.so").into_bytes().into(),
            Name::Halves(bits) => {
                let runs = (0..8).map(|bit| ["0", "2147483648"][usize::from(bits >> bit & 1)]);
                let runs: Vec<_> = runs.collect();
                format!("lib{}.so", runs.join("_")).into_bytes().into()
            }
            Name::Raw(raw) => raw.into(),
        }
    }

    // As the name of a file in one of `DIRS`.
    fn file(&self) -> Option<OsString> {
        let raw = self.bytes();
        let ok = !raw.is_empty()
            && raw.len() <= 96
            && *raw != *b"."
            && *raw != *b".."
            && !raw.iter().any(|b| matches!(b, b'/' | 0));
        ok.then(|| OsString::from_vec(raw.into_owned()))
    }
}

#[derive(Arbitrary, Debug)]
enum Content {
    // A valid library. The soname can be longer than a file name may be.
    Library {
        wide: bool,
        machine: u8,
        soname: Option<Name>,
    },
    // Prefixed with the ELF magic, so the fuzzer starts inside the parser.
    Elf(Vec<u8>),
    Other(Vec<u8>),
}

impl Content {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Content::Library {
                wide,
                machine,
                soname,
            } => {
                let machine = pick(&[X86_64, AARCH64, I386], *machine);
                let soname = soname.as_ref().map(Name::bytes);
                let soname = soname.filter(|name| name.len() <= 300 && !name.contains(&0));
                let soname = soname.as_deref().map(|name| (DT_SONAME, name));
                let soname: Vec<_> = soname.into_iter().collect();
                elf::dynamic(*wide, machine, None, &soname, &[])
            }
            Content::Elf(rest) => {
                [b"\x7fELF\x02\x01\x01", &rest[..rest.len().min(1 << 16)]].concat()
            }
            Content::Other(all) => all[..all.len().min(1 << 16)].to_vec(),
        }
    }
}

#[derive(Arbitrary, Debug)]
struct File {
    dir: u8,
    name: Name,
    content: Content,
}

#[derive(Arbitrary, Debug)]
struct Link {
    dir: u8,
    name: Name,
    value: Value,
}

#[derive(Arbitrary, Debug)]
enum Value {
    Raw(String),
    // A name in one of `DIRS`, from the image's root.
    Absolute(u8, Name),
    // The same from the link's own directory, after a number of `..`.
    Climb(u8, u8, Name),
}

impl Value {
    fn path(&self) -> Option<PathBuf> {
        let at = |dir: &u8, name: &Name| Some(Path::new(pick(&DIRS, *dir)).join(name.file()?));
        match self {
            Value::Raw(raw) => {
                // A longer name is an error of the system, which fails the scan.
                let ok = !raw.is_empty() && raw.len() <= 255 && !raw.contains('\0');
                ok.then(|| raw.into())
            }
            Value::Absolute(dir, name) => Some(Path::new("/").join(at(dir, name)?)),
            Value::Climb(up, dir, name) => {
                let up: PathBuf = (0..up % 5).map(|_| "..").collect();
                Some(up.join(at(dir, name)?))
            }
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Tree {
    // The cache for the host's own loader.
    host: bool,
    aarch64: bool,
    files: Vec<File>,
    // More libraries with a number in the name, in one directory: Rust checks the order of a sort only
    // for more than 20 entries.
    numbers: Vec<u32>,
    links: Vec<Link>,
    conf: Vec<u8>,
    // A soname, and the directory from which a program must get it.
    wishes: Vec<(u8, u8)>,
    // What the host's `ldconfig` recorded as the types.
    types: Vec<i32>,
    // What stands before a cache, such as one of the old format, and the bytes after the magic.
    before: Vec<u8>,
    cache: Vec<u8>,
}

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";

fn pick<T: Copy>(of: &[T], i: u8) -> T {
    of[usize::from(i) % of.len()]
}

fn check_index(bytes: &[u8]) {
    let Ok(paths) = ldcache::index(bytes) else {
        return;
    };
    for (name, paths) in paths {
        assert!(name.len() <= 255 && !paths.is_empty());
        assert!(paths.iter().all(|path| path.len() <= 4096));
    }
}

// The cache holds `entries` and reads back both ways.
fn check_reads_back(cache: &[u8], entries: &[Entry], before: &[u8]) {
    // The first magic starts the cache.
    let before = before.iter().filter(|b| **b != b'g');
    let shifted: Vec<u8> = before.copied().chain(cache.iter().copied()).collect();
    let paths = ldcache::index(&shifted).expect("the cache is found");
    for entry in entries {
        assert!(entry.path.starts_with(b"/"), "{entry:?}");
        assert!(!entry.soname.contains(&b'/'), "{entry:?}");
        // The paths of this tree are short enough to be listed, and all but a long name.
        if entry.soname.len() <= 255 {
            assert!(
                paths[&entry.soname[..]].contains(&&entry.path[..]),
                "{entry:?}"
            );
        }
    }
}

// Where a path of the image ends, as the kernel reads it, and the links on the way.
struct Walked {
    end: PathBuf,
    links: Vec<PathBuf>,
    // Something is there, and each part before the last leads to a directory. `canonical_in` also
    // steps back with a `..` from a file.
    opens: bool,
}

// `None` for a loop.
fn walk(root: &Path, path: &Path) -> Option<Walked> {
    let parts = |path: &Path| -> Vec<PathBuf> {
        let parts = path.components().rev();
        parts.map(|part| PathBuf::from(part.as_os_str())).collect()
    };
    let (mut end, mut links, mut opens) = (root.to_path_buf(), Vec::new(), true);
    let mut todo = parts(path.strip_prefix(root).expect("a path in the root"));
    while let Some(part) = todo.pop() {
        opens &= end.is_dir();
        if part == Path::new("/") {
            end = root.to_path_buf();
        } else if part == Path::new("..") {
            if end != root {
                end.pop();
            }
        } else if part != Path::new(".") {
            let at = end.join(part);
            let Ok(value) = std::fs::read_link(&at) else {
                end = at;
                continue;
            };
            links.push(at);
            // The kernel's own limit.
            if links.len() > 40 {
                return None;
            }
            todo.extend(parts(&value));
        }
    }
    opens &= end.exists();
    Some(Walked { end, links, opens })
}

// The value leads the host to the place where the image's own link leads, and through no other link.
fn check_link_value(root: &Path, link: &Path) {
    let image = Path::new("/").join(link.strip_prefix(root).expect("a link in the root"));
    let there = walk(root, link).filter(|walked| walked.opens);
    let there = there.map(|walked| walked.end);
    let Some(value) = link_value_inside(root, &image) else {
        assert!(there.is_none(), "{} got no value", image.display());
        return;
    };
    let shown = || format!("{} -> {}", image.display(), value.display());
    let dir = link.parent().expect("a link has a directory");
    let mut at = dir.to_path_buf();
    for part in value.components() {
        // The last part can be a link, which has a value of its own.
        assert!(!at.is_symlink(), "{} goes through a link", shown());
        match part {
            Component::ParentDir => assert!(at.pop()),
            Component::Normal(name) => at.push(name),
            Component::CurDir => {}
            _ => panic!("{} is absolute", shown()),
        }
        assert!(at.starts_with(root), "{} leaves the root", shown());
    }
    if there.is_some() {
        let end = canonical_in(root, &at);
        assert_eq!(end, there, "{} leads elsewhere", shown());
    }
}

// The cache type of a file, as ldconfig on a `host` machine records it.
fn type_of(host: u16, file: &[u8]) -> Option<i32> {
    if host == AARCH64 {
        let e_flags = u32::from_le_bytes(file.get(36..40)?.try_into().ok()?);
        return Some(match (file.get(4)?, e_flags >> 24, e_flags >> 9 & 3) {
            (2, ..) => 0x0a03,
            (_, 5, 2 | 3) => 0x0903,
            (_, 5, 1) => 0x0b03,
            _ => 0x0003,
        });
    }
    let machine = [*file.get(18)?, *file.get(19)?];
    let machine = match file.get(5)? {
        2 => u16::from_be_bytes(machine),
        _ => u16::from_le_bytes(machine),
    };
    match (file.get(4)?, machine) {
        (1, I386) => Some(0x0003),
        (2, X86_64) => Some(0x0303),
        (1, X86_64) => Some(0x0803),
        _ => None,
    }
}

// The type that the loader of `machine` takes.
fn own_type(machine: u16) -> i32 {
    if machine == X86_64 {
        0x0303
    } else {
        0x0a03
    }
}

fn dir_of(entry: &Entry) -> &Path {
    let path = Path::new(OsStr::from_bytes(&entry.path));
    path.parent().expect("a path in a directory")
}

// Each link in `DIRS`, with its value.
fn links_of(root: &Path) -> BTreeMap<PathBuf, PathBuf> {
    let entries = DIRS
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)));
    let paths = entries.flatten().flatten().map(|entry| entry.path());
    paths
        .filter_map(|at| Some((at.clone(), std::fs::read_link(at).ok()?)))
        .collect()
}

// `before` has the links from before the scan.
fn check_types(root: &Path, machine: u16, entries: &[Entry], before: &BTreeMap<PathBuf, PathBuf>) {
    let after = links_of(root);
    for entry in entries.iter().filter(|e| e.flags != 0) {
        let at = root.join(OsStr::from_bytes(&entry.path[1..]));
        // ldconfig too lists a name that a directory holds, or that is too long for a link.
        let Some(end) = canonical_in(root, &at).filter(|end| end.is_file()) else {
            assert!(at.is_dir() || entry.soname.len() > 255, "{entry:?}");
            continue;
        };
        // The scan reads the types before it makes the links. The link of the entry itself is right, but
        // a later one on the way can be new, and lead to another file.
        let links = walk(root, &at).map_or(Vec::new(), |walked| walked.links);
        let mut later = links.iter().skip(1);
        if later.any(|link| before.get(link) != after.get(link)) {
            continue;
        }
        let bytes = std::fs::read(end).expect("a file of the tree");
        let want = type_of(machine, &bytes);
        assert_eq!(Some(entry.flags), want, "{entry:?}");
    }
}

// Each wish that does not go against an earlier one puts its directory before each other one that
// has the soname, and no wish leaves the directories as they were.
fn check_order(dirs: &[PathBuf], wishes: &[(&str, &Path)], machine: u16, made: &HostCache) {
    let HostCache { order, entries, .. } = made;
    let sorted: BTreeSet<_> = order.iter().collect();
    assert!(order.len() == dirs.len() && sorted.len() == dirs.len());
    let fits = |e: &&Entry| e.flags == own_type(machine);
    let mut pairs: Vec<(&Path, &Path)> = Vec::new();
    let mut done = BTreeSet::new();
    for (soname, first) in wishes {
        let held = entries.iter().filter(fits);
        let held = held.filter(|e| e.soname == soname.as_bytes()).map(dir_of);
        let held: BTreeSet<&Path> = held.filter(|dir| dirs.iter().any(|d| d == dir)).collect();
        if !held.contains(first) || held.len() == 1 || !done.insert(soname) {
            continue;
        }
        // The directories that go before `first`.
        let mut before = BTreeSet::from([*first]);
        while let Some((dir, _)) = pairs
            .iter()
            .find(|(dir, next)| before.contains(next) && !before.contains(dir))
        {
            before.insert(dir);
        }
        let after = held.into_iter().filter(|dir| !before.contains(dir));
        pairs.extend(after.map(|dir| (*first, dir)));
    }
    let place = |dir: &Path| order.iter().position(|d| d == dir);
    for (first, next) in &pairs {
        assert!(place(first) < place(next), "{pairs:?} in {order:?}");
    }
    if pairs.is_empty() {
        assert_eq!(order, dirs);
    }
}

// The loader takes the entry of the first directory that has one of its type.
fn check_first(machine: u16, made: &HostCache, cached: &[Entry]) {
    let place = |e: &&Entry| made.order.iter().position(|dir| dir == dir_of(e));
    let fits = |e: &&Entry| e.flags == own_type(machine);
    for entry in made.entries.iter().filter(fits) {
        let same = |e: &&Entry| e.soname == entry.soname && fits(e);
        // A file whose type is not known keeps the recorded one.
        let known = |e: &&Entry| made.entries.contains(e);
        let first = cached.iter().filter(same).find(known);
        let first = first.unwrap_or_else(|| panic!("{entry:?} is not cached"));
        if let (Some(first), Some(this)) = (place(&first), place(&entry)) {
            assert!(first <= this, "{first:?} is after {entry:?}");
        }
    }
}

fn check_host_cache(root: &Path, conf: &[PathBuf], machine: u16, tree: &Tree) {
    let dirs: Vec<PathBuf> = conf
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let image_dirs = DIRS.map(|dir| Path::new("/").join(dir));
    let wishes: Vec<(&str, &Path)> = tree
        .wishes
        .iter()
        .take(8)
        .map(|(name, dir)| {
            let name = std::str::from_utf8(pick(&NAMES, *name)).expect("a known name");
            (name, &*image_dirs[usize::from(*dir) % DIRS.len()])
        })
        .collect();
    let types = &tree.types[..tree.types.len().min(16)];
    let before = links_of(root);
    let made = ldcache::host_cache(root, &dirs, machine, &wishes, types);
    let made = made.expect("nothing in the tree stops a link");
    let cached = ldcache::parse(&made.cache).expect("the cache reads back");
    check_reads_back(&made.cache, &cached, &tree.before);
    check_types(root, machine, &made.entries, &before);
    check_order(&dirs, &wishes, machine, &made);
    check_first(machine, &made, &cached);
    // Every entry is still there, with the type of its file, if the scan knows it.
    assert_eq!(cached.len(), made.entries.len());
    for entry in &made.entries {
        let same = |e: &&Entry| e.path == entry.path && e.soname == entry.soname;
        let found = cached.iter().find(same);
        let found = found.unwrap_or_else(|| panic!("{entry:?} is not cached"));
        assert!(entry.flags == 0 || found.flags == entry.flags, "{found:?}");
    }
}

// A link that goes back out of a file: the kernel opens nothing there.
fn before_the_first_run() {
    let name = |name: &[u8]| Name::Raw(name.to_vec());
    check(&Tree {
        host: false,
        aarch64: false,
        files: vec![File {
            dir: 0,
            name: name(b"a"),
            content: Content::Other(Vec::new()),
        }],
        numbers: Vec::new(),
        links: vec![Link {
            dir: 0,
            name: name(b"b"),
            value: Value::Raw("a/..".into()),
        }],
        conf: Vec::new(),
        wishes: Vec::new(),
        types: Vec::new(),
        before: Vec::new(),
        cache: Vec::new(),
    });
}

fuzz_target!(init: before_the_first_run(), |tree: Tree| {
    check(&tree);
});

fn check(tree: &Tree) {
    check_index(&tree.cache);
    check_index(&[&tree.before, MAGIC, &tree.cache].concat());
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let Ok(base) = tmp.path().canonicalize() else {
        return;
    };
    let root = base.join("root");
    for dir in DIRS {
        let _ = std::fs::create_dir_all(root.join(dir));
    }
    for file in tree.files.iter().take(16) {
        if let Some(name) = file.name.file() {
            let at = root.join(pick(&DIRS, file.dir)).join(name);
            let _ = std::fs::write(at, file.content.bytes());
        }
    }
    for n in tree.numbers.iter().take(48) {
        let at = root.join(DIRS[0]).join(format!("libn{n}.so"));
        let machine = if tree.aarch64 { AARCH64 } else { X86_64 };
        let _ = std::fs::write(at, elf::dynamic(true, machine, None, &[], &[]));
    }
    let mut links = Vec::new();
    for link in tree.links.iter().take(16) {
        if let (Some(name), Some(value)) = (link.name.file(), link.value.path()) {
            let at = root.join(pick(&DIRS, link.dir)).join(name);
            if std::os::unix::fs::symlink(value, &at).is_ok() {
                links.push(at);
            }
        }
    }
    for link in &links {
        check_link_value(&root, link);
    }
    let conf = tree.conf.iter().take(4);
    let conf: Vec<PathBuf> = conf.map(|&i| Path::new("/").join(pick(&DIRS, i))).collect();
    let machine = if tree.aarch64 { AARCH64 } else { X86_64 };
    if tree.host {
        check_host_cache(&root, &conf, machine, tree);
    } else if let Ok(cache) = ldcache::build(&root, &conf, machine) {
        let entries = ldcache::parse(&cache).expect("the cache reads back");
        check_reads_back(&cache, &entries, &tree.before);
    }
    // Nothing was made beside the root.
    let beside: Vec<_> = std::fs::read_dir(&base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(beside, ["root"], "a link was made outside the root");
}
