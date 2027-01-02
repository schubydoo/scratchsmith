#![no_main]
// The clippy.toml bans guard production code: a fuzz input's throwaway dir needs no owner-only
// mode. The allow also covers escape_debug, which no fuzz target calls.
#![allow(clippy::disallowed_methods)]
//! Fuzz the loader cache of a pack. The scan reads a staged tree whose libraries came from a
//! `--sysroot`, so their bytes, names and links are untrusted: it reads each library's `DT_SONAME`
//! and makes a link named for it. A crafted tree must never panic, write outside the root, or
//! produce a cache that does not read back. `ldcache::build` is the way for a loader of another
//! architecture than the host's. `ldcache::host_cache` has the steps around the host's `ldconfig`: the
//! links, the order of the directories and the types. It also makes the cache that `pack --sysroot` writes
//! itself, with the marks for libraries in `glibc-hwcaps` directories. `ldcache::index` also reads a cache that the
//! user or the root supplies, so it takes any bytes. What `ldcache::missed` says about each cache is
//! compared with a second copy of the loader's search. The links of the tree also go through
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
const LEVELS: [&str; 2] = ["x86-64-v2", "x86-64-v3"];
// Two sonames with their files and links, so that a few libraries compete for one name.
const NAMES: [&[u8]; 9] = [
    b"libx.so.1",
    b"libx.so.1.2",
    b"libx.so.1.10",
    b"libx.so",
    b"liby.so.1",
    b"liby.so.1.2",
    b"ld-x.so.1",
    // The loader reads both numbers as 1.
    b"libn1.so",
    b"libn4294967297.so",
];
// The strings of the extension: the name of the tool, and two hwcaps.
const EXTENSION: [&str; 3] = ["ldconfig", "x86-64-v2", "x86-64-v3"];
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

// One of `DIRS`, or for a high number a level directory in it. No field of its own, so that the bytes of
// an older input still fill the same fields.
fn place(dir: u8) -> PathBuf {
    let base = Path::new(pick(&DIRS, dir));
    match dir / 64 {
        0 | 1 => base.into(),
        level => base
            .join("glibc-hwcaps")
            .join(LEVELS[usize::from(level) - 2]),
    }
}

fn places() -> impl Iterator<Item = PathBuf> {
    let levels = [0, 128, 192].into_iter();
    levels.flat_map(|level| (level..level + 4).map(place))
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

    // As the name of a file in a `place`.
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
                let isa = machine / 64;
                let machine = pick(&[X86_64, AARCH64, I386], *machine);
                let soname = soname.as_ref().map(Name::bytes);
                let soname = soname.filter(|name| name.len() <= 300 && !name.contains(&0));
                let soname = soname.as_deref().map(|name| (DT_SONAME, name));
                let soname: Vec<_> = soname.into_iter().collect();
                let abi = elf::Abi {
                    wide: *wide,
                    machine,
                    ..elf::Abi::default()
                };
                let library = elf::dynamic(abi, None, &soname, &[]);
                if *wide && isa > 0 {
                    with_note(library, &isa_note(isa))
                } else {
                    library
                }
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
    // A name in a `place`, from the image's root.
    Absolute(u8, Name),
    // The same from the link's own directory, after a number of `..`.
    Climb(u8, u8, Name),
}

impl Value {
    fn path(&self) -> Option<PathBuf> {
        let at = |dir: &u8, name: &Name| Some(place(*dir).join(name.file()?));
        match self {
            Value::Raw(raw) => {
                let ok = !raw.is_empty() && raw.len() <= 256 && !raw.contains('\0');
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
    // These bytes also pick the marks of `check_without_level`.
    cache: Vec<u8>,
}

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";

// A property note that asks for an ISA level, by its bit: GNU_PROPERTY_X86_ISA_1_NEEDED.
fn isa_note(level: u8) -> Vec<u8> {
    let gnu = u32::from_le_bytes(*b"GNU\0");
    let words = [4, 16, 5, gnu, 0xc000_8002, 4, 1 << level, 0];
    words.into_iter().flat_map(u32::to_le_bytes).collect()
}

// `library`, a 64-bit one from `elf::dynamic`, with `note` in a PT_GNU_PROPERTY.
fn with_note(mut library: Vec<u8>, note: &[u8]) -> Vec<u8> {
    library.resize(library.len().next_multiple_of(8), 0);
    let (at, size) = (library.len() as u64, note.len() as u64);
    library.extend(note);
    library.resize(library.len().next_multiple_of(8), 0);
    let table = library.len() as u64;
    library.extend_from_within(64..64 + 2 * 56);
    library.extend([0x6474_e553, 4].into_iter().flat_map(u32::to_le_bytes));
    let words = [at, at, at, size, size, 8];
    library.extend(words.into_iter().flat_map(u64::to_le_bytes));
    library[32..40].copy_from_slice(&table.to_le_bytes());
    library[56] = 3;
    library
}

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
fn check_reads_back(cache: &[u8], entries: &[Entry], before: &[u8], machine: u16) {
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
    check_missed(&shifted, entries, machine);
}

// `_dl_cache_libcmp` of glibc, for two names with no NUL.
fn libcmp(mut a: &[u8], mut b: &[u8], signed: bool) -> i32 {
    let char_of = |name: &[u8]| match name.first() {
        Some(byte) if signed => i32::from(byte.cast_signed()),
        byte => byte.map_or(0, |byte| i32::from(*byte)),
    };
    let number = |name: &mut &[u8]| {
        let mut value = 0i32;
        while let Some((digit @ b'0'..=b'9', rest)) = name.split_first() {
            let digit = i32::from(digit - b'0');
            value = value.wrapping_mul(10).wrapping_add(digit);
            *name = rest;
        }
        value
    };
    while !a.is_empty() {
        let [a_digit, b_digit] = [a, b].map(|name| name.first().is_some_and(u8::is_ascii_digit));
        if a_digit && b_digit {
            let (a_value, b_value) = (number(&mut a), number(&mut b));
            if a_value != b_value {
                return a_value.wrapping_sub(b_value);
            }
        } else if a_digit || b_digit {
            return if a_digit { 1 } else { -1 };
        } else if char_of(a) != char_of(b) {
            break;
        } else {
            (a, b) = (&a[1..], &b[1..]);
        }
    }
    char_of(a) - char_of(b)
}

// The entries that the loader of `machine` can open for `name` (`search_cache` in glibc's dl-cache.c): each
// with a level, and the first without one, where it stops.
fn opened<'a>(cache: &'a [Entry], name: &[u8], machine: u16) -> Vec<&'a Entry> {
    let compare = |at: usize| libcmp(name, &cache[at].soname, machine == X86_64);
    let (mut left, mut right) = (0, cache.len());
    while left < right {
        let mut middle = (left + right - 1) / 2;
        match compare(middle) {
            0 => {
                while middle > 0 && compare(middle - 1) == 0 {
                    middle -= 1;
                }
                let equal = (middle..right).take_while(|at| compare(*at) == 0);
                let equal = equal.map(|at| &cache[at]);
                let fits = equal.filter(|e| e.flags == own_type(machine));
                let mut opened: Vec<_> = fits.collect();
                let plain = opened.iter().position(|e| e.level.is_none());
                opened.truncate(plain.map_or(opened.len(), |at| at + 1));
                return opened;
            }
            less if less < 0 => left = middle + 1,
            _ => right = middle,
        }
    }
    Vec::new()
}

// Not that nothing is missed: some sets of names have no order in which the loader finds each one.
fn check_missed(cache: &[u8], entries: &[Entry], machine: u16) {
    let mut want = BTreeMap::new();
    for entry in entries.iter().filter(|e| e.flags == own_type(machine)) {
        let name = &entry.soname;
        let opened = opened(entries, name, machine);
        let other = opened.iter().find(|other| other.soname != *name);
        if opened.is_empty() || other.is_some() {
            want.insert(name.clone(), other.map(|other| other.path.clone()));
        }
    }
    let missed = |one_file| ldcache::missed(cache, machine, |_, _| one_file);
    assert_eq!(missed(false), want, "{entries:?}");
    // If all paths lead to one file, no name gets a wrong library.
    want.retain(|_, other| other.is_none());
    assert_eq!(missed(true), want, "{entries:?}");
}

// Values of the `hwcap` field of an entry. From ldconfig: nothing, a level with the number of its name, as
// from glibc 2.33 on, and at index 4 an old bit for a directory such as `tls`, which is no level. Made up: a
// level with each bit of the ISA level, and two that are no level, bit 62 with the old bit, and with the
// first bit above the ISA level.
const MARKS: [u64; 7] = [
    0,
    1 << 62,
    1 << 62 | 1,
    1 << 62 | 0x3ff << 32 | 2,
    1 << 63,
    1 << 63 | 1 << 62,
    1 << 62 | 1 << 42,
];

// `dl_cache_hwcap_extension` in glibc's dl-cache.h.
fn is_level(mark: u64) -> bool {
    const ISA_LEVEL_MASK: u64 = (1 << 10) - 1;
    (mark >> 32) & !ISA_LEVEL_MASK == (1 << 62) >> 32
}

// `without_level` gives the first entry of each name that has no level, or else the first one.
fn check_without_level(mut cache: Vec<u8>, before: &[u8], marks: &[u8], machine: u16) {
    let entries = ldcache::parse(&cache).expect("the cache reads back");
    let mut want: BTreeMap<Vec<u8>, (Vec<u8>, bool)> = BTreeMap::new();
    for (at, entry) in entries.into_iter().enumerate() {
        let i = marks.get(at % marks.len().max(1)).copied().unwrap_or(0);
        let mark = pick(&MARKS, i);
        // The last field of a row of 24 bytes, after a header of 48.
        let field = 48 + 24 * at + 16;
        cache[field..field + 8].copy_from_slice(&mark.to_le_bytes());
        if entry.flags != own_type(machine) {
            continue;
        }
        let held = want.get(&entry.soname);
        if held.is_none_or(|(_, only_level)| *only_level && !is_level(mark)) {
            want.insert(entry.soname, (entry.path, is_level(mark)));
        }
    }
    // The first magic starts the cache.
    let before = before.iter().copied().filter(|b| *b != b'g');
    let shifted: Vec<u8> = before.chain(cache).collect();
    assert_eq!(ldcache::without_level(&shifted, machine), want);
}

// `cache` with the extension that ldconfig writes from glibc 2.33 on.
fn with_extension(mut cache: Vec<u8>) -> Vec<u8> {
    let offset = |cache: &Vec<u8>| u32::try_from(cache.len()).expect("a small cache");
    let [tool, first, second] = EXTENSION.map(|name| {
        let at = offset(&cache);
        cache.extend(name.as_bytes());
        cache.push(0);
        at
    });
    cache.resize(cache.len().next_multiple_of(4), 0);
    let at = offset(&cache);
    cache[32..36].copy_from_slice(&at.to_le_bytes());
    // The magic, the number of the sections, and for each one its tag, flags, place and size.
    let sections = [0xeaa4_2174, 2, 0, 0, tool, 8, 1, 0, at + 40, 8];
    let words = sections.into_iter().chain([first, second]);
    cache.extend(words.flat_map(u32::to_le_bytes));
    cache
}

// Each place in the extension leads to its string, also after the table grew.
fn check_extension(cache: &[u8]) {
    let word = |at: usize| {
        let bytes = cache[at..at + 4].try_into().expect("four bytes");
        u32::from_le_bytes(bytes) as usize
    };
    let at = word(32);
    let hwcaps = word(at + 32);
    let places = [word(at + 16), word(hwcaps), word(hwcaps + 4)];
    for (place, name) in places.into_iter().zip(EXTENSION) {
        let held = cache[place..].split(|b| *b == 0).next();
        assert_eq!(held, Some(name.as_bytes()), "at {place}");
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

// Each link in a `place`, with its value.
fn links_of(root: &Path) -> BTreeMap<PathBuf, PathBuf> {
    let entries = places().flat_map(|dir| std::fs::read_dir(root.join(dir)));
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

// The cache of a tree with a `glibc-hwcaps` directory. Each marked entry names the file itself, in the
// directory of its level, and goes before the one where the loader stops. `plain` is what the scan without
// marks found, or none if it made a link and so changed the tree.
fn check_levels(root: &Path, machine: u16, cached: &[Entry], plain: Option<&[Entry]>) {
    check_types(root, machine, cached, &links_of(root));
    for entry in cached {
        let Some(level) = &entry.level else {
            continue;
        };
        let (dir, name) = (dir_of(entry), OsStr::from_bytes(&level.name));
        assert!(
            dir.ends_with(Path::new("glibc-hwcaps").join(name)),
            "{entry:?}"
        );
        let file = canonical_in(root, &root.join(OsStr::from_bytes(&entry.path[1..])));
        assert!(file.is_some_and(|file| file.is_file()), "{entry:?}");
        assert!(level.isa < 32, "{entry:?}");
    }
    let key = |e: &Entry| {
        let level = e.level.as_ref().map(|level| level.name.clone());
        (level.is_none(), level)
    };
    for pair in cached
        .windows(2)
        .filter(|pair| pair[0].soname == pair[1].soname)
    {
        assert!(key(&pair[0]) <= key(&pair[1]), "{pair:?}");
    }
    let Some(plain) = plain else {
        return;
    };
    // A scan without marks lists the same sonames for a listed directory, whether it has a level or not.
    let listed: BTreeSet<_> = plain.iter().map(dir_of).collect();
    let names = |entries: &[Entry]| -> BTreeSet<(PathBuf, Vec<u8>)> {
        let entries = entries.iter().filter(|e| listed.contains(dir_of(e)));
        // A level directory also lists a link with a name that is no library's.
        let entries = entries.filter(|e| {
            let file = e.path.rsplit(|b| *b == b'/').next().unwrap_or_default();
            e.level.is_none() || file.starts_with(b"lib") && file.ends_with(b".so")
        });
        let names = entries.map(|e| (dir_of(e).into(), e.soname.clone()));
        names.collect()
    };
    let ours = names(cached);
    assert!(ours.is_subset(&names(plain)), "{ours:?} {plain:?}");
    let in_level = |dir: &Path| {
        dir.parent()
            .is_some_and(|dir| dir.ends_with("glibc-hwcaps"))
    };
    let mut plain = plain
        .iter()
        .filter(|e| e.flags != 0 && !in_level(dir_of(e)));
    assert!(
        plain.all(|e| ours.contains(&(dir_of(e).into(), e.soname.clone()))),
        "{ours:?}"
    );
}

// Returns the cache after `ldconfig`, and the entries of the one with marks.
fn check_host_cache(
    root: &Path,
    conf: &[PathBuf],
    machine: u16,
    tree: &Tree,
) -> (Vec<u8>, Vec<Entry>) {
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
    // No field of its own, so that the bytes of an older input still fill the same fields.
    let extended = tree.before.len() % 2 == 1;
    let extend = |cache| {
        if extended {
            with_extension(cache)
        } else {
            cache
        }
    };
    let made = ldcache::host_cache(root, &dirs, machine, &wishes, types, extend);
    let made = made.expect("nothing in the tree stops a link");
    let cached = ldcache::parse(&made.cache).expect("the cache reads back");
    check_reads_back(&made.cache, &cached, &tree.before, machine);
    if extended {
        check_extension(&made.cache);
    }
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
    // The cache of `--sysroot` has the same entries, less those that are no library.
    let own = ldcache::parse(&made.own).expect("the own cache reads back");
    check_reads_back(&made.own, &own, &tree.before, machine);
    check_first(machine, &made, &own);
    assert!(own.iter().all(|e| e.flags != 0 && made.entries.contains(e)));
    let mut listed = made.entries.iter().filter(|e| e.flags != 0);
    assert!(listed.all(|e| own.contains(e)), "{own:?}");
    let levels = ldcache::parse(&made.levels).expect("the cache with marks reads back");
    check_reads_back(&made.levels, &levels, &tree.before, machine);
    let same_tree = links_of(root) == before;
    check_levels(
        root,
        machine,
        &levels,
        same_tree.then_some(&made.entries[..]),
    );
    (made.cache, levels)
}

// The cache of plain libraries with these names, in one directory.
fn cache_of(names: Vec<Name>, host: bool, aarch64: bool, before: &[u8]) -> Vec<u8> {
    let files = names.into_iter().map(|name| File {
        dir: 0,
        name,
        content: Content::Library {
            wide: true,
            machine: u8::from(aarch64),
            soname: None,
        },
    });
    let cache = check(&Tree {
        host,
        aarch64,
        files: files.collect(),
        numbers: Vec::new(),
        links: Vec::new(),
        conf: vec![0],
        wishes: Vec::new(),
        types: vec![0x0003],
        before: before.to_vec(),
        cache: Vec::new(),
    });
    cache.expect("a plain tree has a cache").0
}

// The marks come, with the ISA level of the file, and only after the directory that holds the level.
fn check_a_level() {
    let levels = |aarch64: bool, conf: &[u8]| {
        let library = |dir| File {
            dir,
            name: Name::Known(0),
            content: Content::Library {
                wide: true,
                // Each asks for an ISA level, which only x86 has.
                machine: if aarch64 { 130 } else { 129 },
                soname: None,
            },
        };
        let cache = check(&Tree {
            host: true,
            aarch64,
            files: vec![library(3), library(128 + 3)],
            numbers: Vec::new(),
            links: Vec::new(),
            conf: conf.to_vec(),
            wishes: Vec::new(),
            types: vec![0x0003],
            before: Vec::new(),
            cache: Vec::new(),
        });
        let (_, entries) = cache.expect("a plain tree has a cache");
        let level = |e: Entry| e.level.map(|level| (level.name, level.isa));
        entries.into_iter().map(level).collect::<Vec<_>>()
    };
    let v2 = |isa| Some((LEVELS[0].into(), isa));
    assert_eq!(levels(false, &[3]), [v2(2), None]);
    assert_eq!(levels(true, &[3]), [v2(0), None]);
    assert_eq!(levels(false, &[128 + 3]), [None]);
}

// Names for which the cache repeats entries, some that the loader misses, and two that it takes for one.
fn check_long_numbers(host: bool, aarch64: bool, before: &[u8]) {
    let machine = if aarch64 { AARCH64 } else { X86_64 };
    let missed = |names| {
        ldcache::missed(&cache_of(names, host, aarch64, before), machine, |_, _| {
            false
        })
    };
    let circle = || {
        let numbers = [0, 1_500_000_000, 3_000_000_000].map(Name::Number);
        let plain = [b"liba.so", b"libb.so"].map(|name| Name::Raw(name.to_vec()));
        numbers.into_iter().chain(plain).collect::<Vec<_>>()
    };
    let cache = cache_of(circle(), host, aarch64, before);
    let entries = ldcache::parse(&cache).expect("the cache reads back");
    assert!(entries.len() > circle().len(), "no entry is repeated");
    assert!(missed(circle()).is_empty());
    let absent = missed((0..16).map(Name::Halves).collect());
    assert!(absent.values().any(Option::is_none), "{absent:?}");
    let taken = missed(vec![Name::Known(7), Name::Known(8)]);
    assert!(taken.values().any(Option::is_some), "{taken:?}");
    // Two that differ only in zeros. `check_missed` also reads this cache as if both were one file.
    let zeros = missed(vec![Name::Known(7), Name::Raw(b"libn01.so".to_vec())]);
    assert!(zeros.values().any(Option::is_some), "{zeros:?}");
}

// One name in three directories, with these marks.
fn check_marks(host: bool, aarch64: bool, marks: [u8; 3]) {
    let files = [0, 1, 2].map(|dir| File {
        dir,
        name: Name::Known(0),
        content: Content::Library {
            wide: true,
            machine: u8::from(aarch64),
            soname: None,
        },
    });
    let cache = check(&Tree {
        host,
        aarch64,
        files: files.into(),
        numbers: Vec::new(),
        links: Vec::new(),
        conf: vec![0, 1, 2],
        wishes: Vec::new(),
        types: Vec::new(),
        before: b"x".to_vec(),
        cache: marks.to_vec(),
    });
    let entries = ldcache::parse(&cache.expect("a plain tree has a cache").0);
    assert_eq!(entries.expect("the cache reads back").len(), 3);
}

fn before_the_first_run() {
    check_a_level();
    for (host, before) in [(false, &b""[..]), (true, b""), (true, b"x")] {
        check_long_numbers(host, false, before);
        check_long_numbers(host, true, before);
    }
    // A link that goes back out of a file: the kernel opens nothing there.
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
    for (host, aarch64) in [(false, false), (false, true), (true, false), (true, true)] {
        for marks in [
            [1, 3, 0],
            [2, 4, 0],
            [1, 5, 0],
            [3, 6, 0],
            [1, 2, 3],
            [0, 1, 0],
        ] {
            check_marks(host, aarch64, marks);
        }
    }
}

fuzz_target!(init: before_the_first_run(), |tree: Tree| {
    check(&tree);
});

// Returns the cache, if there is one, and for the host's own loader the entries of `check_host_cache`.
fn check(tree: &Tree) -> Option<(Vec<u8>, Vec<Entry>)> {
    check_index(&tree.cache);
    check_index(&[&tree.before, MAGIC, &tree.cache].concat());
    let tmp = tempfile::tempdir().ok()?;
    let base = tmp.path().canonicalize().ok()?;
    let root = base.join("root");
    // Before the links, so that none of them is on the way to a place.
    for dir in places() {
        let _ = std::fs::create_dir_all(root.join(dir));
    }
    for file in tree.files.iter().take(16) {
        if let Some(name) = file.name.file() {
            let at = root.join(place(file.dir)).join(name);
            let _ = std::fs::write(at, file.content.bytes());
        }
    }
    // Any bytes as a property note, whose ISA level the scan reads.
    if !tree.cache.is_empty() {
        let at = root.join(place(128)).join("libnote.so");
        let abi = elf::Abi {
            wide: true,
            machine: X86_64,
            ..elf::Abi::default()
        };
        let _ = std::fs::write(
            at,
            with_note(elf::dynamic(abi, None, &[], &[]), &tree.cache),
        );
    }
    for n in tree.numbers.iter().take(48) {
        let at = root.join(DIRS[0]).join(format!("libn{n}.so"));
        let abi = elf::Abi {
            wide: true,
            machine: if tree.aarch64 { AARCH64 } else { X86_64 },
            ..elf::Abi::default()
        };
        let _ = std::fs::write(at, elf::dynamic(abi, None, &[], &[]));
    }
    let mut links = Vec::new();
    for link in tree.links.iter().take(16) {
        if let (Some(name), Some(value)) = (link.name.file(), link.value.path()) {
            let at = root.join(place(link.dir)).join(name);
            if std::os::unix::fs::symlink(value, &at).is_ok() {
                links.push(at);
            }
        }
    }
    for link in &links {
        check_link_value(&root, link);
    }
    let conf = tree.conf.iter().take(4);
    let conf: Vec<PathBuf> = conf.map(|&i| Path::new("/").join(place(i))).collect();
    let machine = if tree.aarch64 { AARCH64 } else { X86_64 };
    let cache = if tree.host {
        Some(check_host_cache(&root, &conf, machine, tree))
    } else {
        let cache = ldcache::build(&root, &conf, machine);
        let cache = cache.inspect(|cache| {
            let entries = ldcache::parse(cache).expect("the cache reads back");
            check_reads_back(cache, &entries, &tree.before, machine);
        });
        cache.ok().map(|cache| (cache, Vec::new()))
    };
    if let Some((cache, _)) = &cache {
        check_without_level(cache.clone(), &tree.before, &tree.cache, machine);
    }
    // Nothing was made beside the root.
    let beside: Vec<_> = std::fs::read_dir(&base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(beside, ["root"], "a link was made outside the root");
    cache
}
