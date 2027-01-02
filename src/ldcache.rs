//! glibc's `/etc/ld.so.cache` for a foreign-arch image. The host's `ldconfig` skips libraries
//! of another architecture and writes an empty cache, so a foreign-arch pack builds it here.
//! It scans the staged directories the way `ldconfig -r` does (glibc 2.39 `elf/ldconfig.c`
//! `search_dir`) and writes the new cache format (`elf/cache.c` `save_cache`). A same-arch
//! pack makes the soname links here (`link_sonames`). With `--sysroot`, it writes the cache from that
//! scan too (`encode`), and for a tree with a `glibc-hwcaps` directory from a second one that can mark
//! the libraries there with their CPU level (`scan_levels`).
//! Otherwise it keeps the cache of the host's `ldconfig`, and corrects a type that depends on the file
//! system and an order that hides names from ld.so (`rewrite`).
//! `search_order` picks the order of the directories for both.

use crate::display::printable;
use crate::elf::Elf;
use crate::resolver::{canonical_in, is_dso, try_canonical_in};
use anyhow::{Context, Result};
use goblin::elf::dynamic::{DT_NULL, DT_SONAME, DT_STRTAB};
use goblin::elf::header::{EM_386, EM_AARCH64, EM_X86_64, ET_DYN};
use goblin::elf::note::NT_GNU_PROPERTY_TYPE_0;
use goblin::elf::program_header::{PT_DYNAMIC, PT_GNU_PROPERTY, PT_LOAD};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const HEADER: usize = 48;
const ENTRY: usize = 24;
// `DL_CACHE_HWCAP_EXTENSION`: the low 32 bits of the field are a place in the list of level names.
const HWCAP_LEVEL: u64 = 1 << 62;
// `cache_extension_magic`, and the tag of the section that lists the level names.
const EXTENSION_MAGIC: u32 = 0xeaa4_2174;
const TAG_GLIBC_HWCAPS: u32 = 1;
// `cache_file_new_flags_endian_little`: both supported targets are little-endian.
const ENDIAN_LITTLE: u8 = 2;
const FLAG_ELF_LIBC6: i32 = 0x0003;
const FLAG_X8664_LIB64: i32 = 0x0300;
const FLAG_X8664_LIBX32: i32 = 0x0800;
const FLAG_AARCH64_LIB64: i32 = 0x0a00;
const FLAG_ARM_LIBHF: i32 = 0x0900;
const FLAG_ARM_LIBSF: i32 = 0x0b00;
// The ABI of a 32-bit Arm file, in its `e_flags`.
const EF_ARM_EABIMASK: u32 = 0xff00_0000;
const EF_ARM_EABI_VER5: u32 = 0x0500_0000;
const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

/// One cache entry: ld.so looks up `soname` and opens `path` (an image path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub soname: Vec<u8>,
    pub path: Vec<u8>,
    /// The type of the library. ld.so passes over an entry of another type than its own.
    pub flags: i32,
    /// For a file from a `glibc-hwcaps` directory that the cache marks as such.
    pub level: Option<Level>,
}

/// The CPU level of an entry. ld.so takes the entry only on a CPU that has both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    /// The name of the directory in `glibc-hwcaps`. Empty if the cache does not say it.
    pub name: Vec<u8>,
    /// The x86 ISA level that the file itself asks for, from 0. `x86-64-v2` is 1.
    pub isa: u32,
}

impl Entry {
    fn dir(&self) -> Option<&Path> {
        Path::new(std::ffi::OsStr::from_bytes(&self.path)).parent()
    }

    fn level_key(&self) -> (bool, Option<&[u8]>) {
        let name = self.level.as_ref().map(|level| &level.name[..]);
        (name.is_none(), name)
    }

    // Whether a loader for `machine` takes the entry. A scan for another machine than those of
    // `target` tells no types apart.
    fn fits(&self, machine: u16) -> bool {
        target(machine).is_none_or(|(flags, ..)| self.flags == flags)
    }
}

// The flags ld.so accepts on this target (`_DL_CACHE_DEFAULT_ID`), its multiarch triplet,
// and whether its C `char` is signed, which `_dl_cache_libcmp` depends on.
fn target(machine: u16) -> Option<(i32, &'static str, bool)> {
    match machine {
        EM_X86_64 => Some((FLAG_ELF_LIBC6 | FLAG_X8664_LIB64, "x86_64-linux-gnu", true)),
        EM_AARCH64 => Some((
            FLAG_ELF_LIBC6 | FLAG_AARCH64_LIB64,
            "aarch64-linux-gnu",
            false,
        )),
        _ => None,
    }
}

/// Whether the flags of [`link_sonames`] for a `machine` host name the types of the libraries.
pub(crate) fn has_types(machine: u16) -> bool {
    target(machine).is_some()
}

// Whether the C `char` of `machine` is signed: that of this host for one that `target` does not list.
fn signed_char(machine: u16) -> bool {
    target(machine).map_or(std::ffi::c_char::MIN != 0, |(_, _, signed)| signed)
}

/// The cache that `ldconfig -r root` would write on a `machine` host for an `ld.so.conf` that lists
/// `conf_dirs`, in its file format, less an entry that leads to a file of another type, which ld.so
/// refuses. With a name that holds a number past a C `int`, the entries can be in another order
/// than `ldconfig` gives them, and some more than once, so that ld.so finds each name, unless
/// the names are unusual (`missed`). Like `ldconfig`, it creates a missing soname link, or replaces a
/// wrong one, next to a library whose file name is not its soname.
///
/// # Errors
///
/// Fails if `machine` is not `x86_64` or `aarch64`, if a directory or library cannot be read for
/// another reason than its permissions or a path that is too long, if a soname link cannot be made, or
/// if the cache would pass 4 GiB.
pub fn build(root: &Path, conf_dirs: &[PathBuf], machine: u16) -> Result<Vec<u8>> {
    encode(&scan(root, conf_dirs, machine)?)
}

/// Make the soname links by the rules of `ldconfig -r root` on a `machine` host, each in the
/// directory of its library. The names come from the files, so `ldconfig` itself runs with `-X` and
/// makes no link. A name too long for a file gets no link, as with `ldconfig`. `ldconfig` can also
/// link a name that holds a `/` and a file that [`crate::elf`] cannot parse, such as one whose soname is
/// not UTF-8; they get no link here. On a host other than `x86_64` there can be more links than
/// `ldconfig` makes.
///
/// Two kinds of listed directory get links here and none from `ldconfig`: a subdirectory of
/// `glibc-hwcaps` listed after the directory that holds it (glibc 2.33 or later), and one whose
/// name `ldconfig` does not read whole, such as one with a `#`.
///
/// Returns what `ldconfig` would cache, as far as this scan sees it.
///
/// # Errors
///
/// Fails if a link cannot be made for another reason, or a wrong one not removed. Also if a directory
/// or library cannot be read for another reason than its permissions or a path that is too long.
pub(crate) fn link_sonames(root: &Path, conf_dirs: &[PathBuf], machine: u16) -> Result<Scan> {
    // The links are for this host's ldconfig, so an unlisted machine has the host's `char`.
    let (triplet, signed) = target(machine).map_or(
        (None, std::ffi::c_char::MIN != 0),
        |(_, triplet, signed)| (Some(triplet), signed),
    );
    let mut scan = scan_with(
        root,
        conf_dirs,
        triplet,
        signed,
        false,
        |elf| host_flags(machine, elf),
        |root, dir, name, soname| match link_soname(root, dir, name, soname) {
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::InvalidFilename) =>
            {
                Ok(())
            }
            made => made,
        },
    )?;
    scan.mixed &= has_types(machine);
    Ok(scan)
}

// The flags that the ldconfig of a `machine` host gives a library, or `None` if it takes none such.
// That of x86_64 takes the three x86 ABIs. Most others do not check the machine, and that of arm64
// tells only the class and the 32-bit Arm ABI apart.
fn host_flags(machine: u16, elf: &Elf) -> Option<i32> {
    let abi = match (machine, elf.is_64) {
        (EM_X86_64, wide) => match (elf.header.e_machine, wide) {
            (EM_386, false) => 0,
            (EM_X86_64, true) => FLAG_X8664_LIB64,
            (EM_X86_64, false) => FLAG_X8664_LIBX32,
            _ => return None,
        },
        (EM_AARCH64, true) => FLAG_AARCH64_LIB64,
        (EM_AARCH64, false) => match elf.header.e_flags {
            f if f & EF_ARM_EABIMASK != EF_ARM_EABI_VER5 => 0,
            f if f & EF_ARM_ABI_FLOAT_HARD != 0 => FLAG_ARM_LIBHF,
            f if f & EF_ARM_ABI_FLOAT_SOFT != 0 => FLAG_ARM_LIBSF,
            _ => 0,
        },
        _ => 0,
    };
    Some(FLAG_ELF_LIBC6 | abi)
}

/// The entries of `build`, in cache order. Like `build`, it leaves out an entry that leads to a file
/// of another type, and creates a missing soname link or replaces a wrong one.
pub(crate) fn scan(root: &Path, conf_dirs: &[PathBuf], machine: u16) -> Result<Vec<Entry>> {
    let (flags, triplet, signed) = target(machine).with_context(|| {
        format!(
            "no loader cache format for {}",
            goblin::elf::header::machine_to_str(machine)
        )
    })?;
    let mut entries: Vec<Entry> = scan_with(
        root,
        conf_dirs,
        Some(triplet),
        signed,
        false,
        |elf| (elf.is_64 && elf.header.e_machine == machine).then_some(flags),
        link_soname,
    )?
    .entries;
    entries.retain(|e| e.flags == flags);
    sort(&mut entries, signed);
    Ok(entries)
}

// `compare` in cache.c: descending by soname, then the entries with a level by its name, before those
// without one, where the search of ld.so ends. The sort is stable, as ldconfig's insertion is. ldconfig
// puts a 32-bit library after a 64-bit one of the same name, which the search does not need.
fn sort(entries: &mut Vec<Entry>, signed: bool) {
    sort_by_soname(
        entries,
        |e| &e.soname,
        signed,
        |a, b| a.level_key().cmp(&b.level_key()),
    );
}

// How often `sort_by_soname` tries to repeat entries, and how many pairs of names it compares for
// that: bounds for crafted names. Up to 1,024 names get all rounds.
const ROUNDS: usize = 64;
const PAIRS: usize = 1 << 26;

// Stable, descending by soname in the order of `libcmp`, then by `then`. Without a number past
// `int`, `libcmp` is a total order. With one it can go in a circle, where `sort_by` may panic. The
// order is then one for the search of ld.so. Many sets have none in which it finds each name, such
// as five of these names beside six plain ones. So `rows` gets copies of some of them, each next to
// its row. That changes where ld.so looks, and not what it finds. Within the bounds above, a
// set of unusual names can still have some that it misses: `missed` lists them.
fn sort_by_soname<T: Clone>(
    rows: &mut Vec<T>,
    soname: impl Fn(&T) -> &[u8],
    signed: bool,
    then: impl Fn(&T, &T) -> Ordering,
) {
    if !rows.iter().any(|row| number_wraps(soname(row))) {
        rows.sort_by(|a, b| libcmp(soname(b), soname(a), signed).then_with(|| then(a, b)));
        return;
    }
    let mut keyed: Vec<_> = std::mem::take(rows)
        .into_iter()
        .map(|row| (tokens(soname(&row), signed), row))
        .collect();
    keyed.sort_by(|(a, x), (b, y)| a.cmp(b).then_with(|| then(x, y)));
    let groups: Vec<_> = keyed.chunk_by(|(a, _), (b, _)| a == b).collect();
    let names: Vec<&[Token]> = groups.iter().map(|group| &group[0].0[..]).collect();
    let sizes: Vec<usize> = groups.iter().map(|group| group.len()).collect();
    let search = |sizes: &[usize]| {
        let mut search = Search {
            names: &names,
            sizes,
            order: Vec::with_capacity(names.len()),
            short: Vec::new(),
        };
        search.place(&Vec::from_iter(0..names.len()), 0, 0);
        (search.order, search.short)
    };
    let (mut order, mut short) = search(&sizes);
    let mut padded = sizes.clone();
    for _ in 0..(PAIRS / names.len().pow(2)).clamp(1, ROUNDS) {
        if short.is_empty() {
            break;
        }
        for (at, copies) in short {
            padded[at] += copies;
        }
        // Crafted names could need a copy for each pair of them.
        if padded.iter().sum::<usize>() > 2 * keyed.len() + ROUNDS {
            short = vec![(0, 0)];
            break;
        }
        (order, short) = search(&padded);
    }
    if !short.is_empty() {
        padded = sizes;
        (order, _) = search(&padded);
    }
    for at in order {
        let group = groups[at];
        let copies = std::iter::repeat_n(&group[group.len() - 1], padded[at] - group.len());
        rows.extend(group.iter().chain(copies).map(|(_, row)| row.clone()));
    }
}

// Whether `libcmp` reads a run of digits in `name` that does not fit a C `int`.
fn number_wraps(name: &[u8]) -> bool {
    name.split(|b| !b.is_ascii_digit()).any(|run| {
        let value = run.iter().try_fold(0i32, |value, digit| {
            value.checked_mul(10)?.checked_add(i32::from(digit - b'0'))
        });
        value.is_none()
    })
}

// What `libcmp` compares in one step. The derived order is a total one: that of `libcmp`, but with
// numbers that do not wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Char(i32),
    Number(i32),
}

impl Token {
    // Whether ld.so looks before the entry of `other` for a name that has this token at the first
    // place where the two names differ. For two numbers 2^31 apart it does not, whichever of them
    // it looks for.
    fn looks_before(self, other: Self) -> bool {
        match (self, other) {
            (Self::Number(a), Self::Number(b)) => a.wrapping_sub(b) > 0,
            _ => self > other,
        }
    }
}

// `name` as `libcmp` reads it, with the NUL at its end, so that two names that differ do so at a
// token that both have.
fn tokens(name: &[u8], signed: bool) -> Vec<Token> {
    let runs = name.chunk_by(|a, b| a.is_ascii_digit() && b.is_ascii_digit());
    let token = |run: &[u8]| match run[0] {
        b'0'..=b'9' => Token::Number(run.iter().fold(0i32, |value, digit| {
            value.wrapping_mul(10).wrapping_add(i32::from(digit - b'0'))
        })),
        byte if signed => Token::Char(i32::from(byte.cast_signed())),
        byte => Token::Char(i32::from(byte)),
    };
    runs.map(token).chain([Token::Char(0)]).collect()
}

// The order of a cache for the binary search of ld.so.
struct Search<'a> {
    // In the derived order, each name once.
    names: &'a [&'a [Token]],
    // How many rows each name has.
    sizes: &'a [usize],
    // The names, as places in `names`, in the order of the cache.
    order: Vec<usize>,
    // Names that need more rows, and how many, for ld.so to find each name.
    short: Vec<(usize, usize)>,
}

impl Search<'_> {
    // Put `groups`, places in `names` that go up, in an order. ld.so looks at the middle row first,
    // then at the middle of the part where the name must be. So the name with as many rows before
    // it as after it goes to the middle, or else the nearest to that, and each part is ordered the
    // same way. "Before" is where ld.so looks, seen from the middle row. For a total order that is
    // the plain sort.
    //
    // The part that ld.so searches for `groups` also has `lead` rows before them and `tail` rows
    // after them, of names that were in the middle before. From those it goes on to `groups`.
    //
    // If no name fits, the names that are too many on one side go to the other one, where ld.so
    // does not find them. That keeps the parts even, so the cost is quadratic for any names.
    fn place(&mut self, groups: &[usize], mut lead: usize, mut tail: usize) {
        if groups.is_empty() {
            return;
        }
        let total: usize = groups.iter().map(|&at| self.sizes[at]).sum();
        let middle = loop {
            let middle = (lead + total + tail - 1) / 2;
            if middle < lead {
                lead -= middle + 1;
            } else if middle >= lead + total {
                tail = middle - lead - total;
            } else {
                break middle - lead;
            }
        };
        // How many rows `groups` has before the group at `pivot`, and how many are too many before
        // it or after it for one of its own to be in the middle.
        let measure = |pivot: usize, before: &[bool]| {
            let sides = groups.iter().zip(before).filter(|(_, before)| **before);
            let count: usize = sides.map(|(&at, _)| self.sizes[at]).sum();
            let over = count.saturating_sub(middle);
            let under = (middle + 1).saturating_sub(count + self.sizes[groups[pivot]]);
            (count, over, under)
        };
        let shared = self.shared(groups);
        let mut before = vec![false; groups.len()];
        let mut nearest = (usize::MAX, 0);
        for at in 0..groups.len() {
            self.look_from(at, groups, &shared, &mut before);
            let (_, over, under) = measure(at, &before);
            nearest = nearest.min((over + under, at));
            if nearest.0 == 0 {
                break;
            }
        }
        let pivot = nearest.1;
        self.look_from(pivot, groups, &shared, &mut before);
        let (count, over, under) = measure(pivot, &before);
        let own = self.sizes[groups[pivot]];
        // Only one of the two is not 0.
        let mut left = over + under;
        if left > 0 {
            let (first, last) = (lead + count, total - count - own + tail);
            let need = if first > last {
                first - last + 1
            } else {
                last - first
            };
            self.short
                .push((groups[pivot], need.saturating_sub(own).max(1)));
        }
        // A name moves as a whole, so that its rows stay together.
        let mut count = count;
        for at in (0..groups.len()).rev() {
            let size = self.sizes[groups[at]];
            if at != pivot && before[at] == (over > 0) && size <= left {
                left -= size;
                before[at] = !before[at];
                count = if over > 0 { count - size } else { count + size };
            }
        }
        let side = |is_before: bool| -> Vec<usize> {
            let sides = groups.iter().zip(&before).enumerate();
            let side = sides.filter(|(at, (_, before))| *at != pivot && **before == is_before);
            side.map(|(_, (&group, _))| group).collect()
        };
        let (first, last) = (side(true), side(false));
        self.place(&first, lead, middle.saturating_sub(count));
        self.order.push(groups[pivot]);
        self.place(&last, (count + own).saturating_sub(middle + 1), tail);
    }

    // How many tokens each name of `groups` shares with the next one. Two names further apart share
    // the least of those between them, so a pair costs one step, however long its names are.
    fn shared(&self, groups: &[usize]) -> Vec<usize> {
        let pairs = groups.windows(2).map(|pair| {
            let both = self.names[pair[0]].iter().zip(self.names[pair[1]]);
            both.take_while(|(a, b)| a == b).count()
        });
        pairs.collect()
    }

    // Set for each of `groups` whether ld.so looks for it before the one at `pivot`.
    fn look_from(&self, pivot: usize, groups: &[usize], shared: &[usize], before: &mut [bool]) {
        let name = self.names[groups[pivot]];
        let looks = |at: usize, same: usize| self.names[groups[at]][same].looks_before(name[same]);
        before[pivot] = false;
        let mut same = usize::MAX;
        for at in pivot + 1..groups.len() {
            same = same.min(shared[at - 1]);
            before[at] = looks(at, same);
        }
        same = usize::MAX;
        for at in (0..pivot).rev() {
            same = same.min(shared[at]);
            before[at] = looks(at, same);
        }
    }
}

/// Put `entries` of a scan for `machine` in the cache order that a scan of `dirs` gives.
pub(crate) fn reorder(entries: &mut Vec<Entry>, dirs: &[PathBuf], machine: u16) {
    let positions = positions(dirs);
    entries.sort_by_key(|e| {
        e.dir()
            .and_then(|dir| positions.get(dir))
            .map_or(dirs.len(), |at| *at)
    });
    sort(entries, signed_char(machine));
}

fn positions(dirs: &[PathBuf]) -> HashMap<&Path, usize> {
    dirs.iter().map(PathBuf::as_path).zip(0..).collect()
}

/// The libraries that a scan found.
pub(crate) struct Scan {
    /// In the order of the directories. The flags are those of the file that the path leads to, or 0
    /// for a file that is no library for `ldconfig`. For a host other than `x86_64` and `aarch64`, they name
    /// no type.
    pub(crate) entries: Vec<Entry>,
    /// Whether a soname in one directory has files of two types, or its name is held by a file of
    /// another kind. False if the flags name no type.
    pub(crate) mixed: bool,
}

impl Scan {
    /// Whether the cache of the host's `ldconfig` needs [`rewrite`]: for its types, or because its
    /// order can hide a name with a number past a C `int` from ld.so.
    pub(crate) fn needs_rewrite(&self) -> bool {
        self.mixed || self.entries.iter().any(|e| number_wraps(&e.soname))
    }
}

/// What a current `ldconfig -X` caches for an `ld.so.conf` that lists `dirs`, in cache order, with the
/// level of each library in a `glibc-hwcaps` directory, less a file that is no library. It marks a level
/// directory if the directory that holds `glibc-hwcaps` comes before it in the list, also if `dirs`
/// does not list it. [`link_sonames`] made the soname links before.
///
/// # Errors
///
/// Fails if a directory or library cannot be read for another reason than its permissions or a path that
/// is too long.
pub(crate) fn scan_levels(root: &Path, dirs: &[PathBuf], machine: u16) -> Result<Vec<Entry>> {
    let signed = signed_char(machine);
    let triplet = target(machine).map(|(_, triplet, _)| triplet);
    let flags = |elf: &Elf| host_flags(machine, elf);
    let no_link = |_: &Path, _: &Path, _: &[u8], _: &[u8]| Ok(());
    let mut entries = scan_with(root, dirs, triplet, signed, true, flags, no_link)?.entries;
    entries.retain(|e| e.flags != 0);
    sort(&mut entries, signed);
    Ok(entries)
}

// `wanted` picks the libraries, and gives the cache flags of each. `link` makes the link of a soname,
// from the root, the directory, the library's name and the soname. With `levels`, the entries have their
// level (`scan_levels`).
fn scan_with(
    root: &Path,
    conf_dirs: &[PathBuf],
    triplet: Option<&str>,
    signed: bool,
    levels: bool,
    wanted: impl Fn(&Elf) -> Option<i32>,
    link: impl Fn(&Path, &Path, &[u8], &[u8]) -> Result<()>,
) -> Result<Scan> {
    // ldconfig's built-in directories, after the configured ones (Debian's multiarch order,
    // which matches the loader's own search on the supported targets). They are enough on any host:
    // a pack lists the directory of each library that it resolves, except one with a line break.
    let system: Vec<PathBuf> = triplet
        .into_iter()
        .flat_map(|t| [format!("/lib/{t}"), format!("/usr/lib/{t}")])
        .chain(["/lib".into(), "/usr/lib".into()])
        .map(PathBuf::from)
        .collect();

    let mut seen = HashSet::new();
    let mut scan = Scan {
        entries: Vec::new(),
        mixed: false,
    };
    for dir in conf_dirs.iter().chain(&system) {
        // ldconfig drops trailing slashes and keeps the path as written in the entry.
        let shown = dir.as_os_str().as_bytes();
        let end = shown.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        if end == 0 {
            continue;
        }
        let shown = &shown[..end];
        let host = root.join(dir.strip_prefix("/").unwrap_or(dir));
        let Some(host) = if_there(&host, try_canonical_in(root, &host))?.flatten() else {
            continue;
        };
        // A directory listed twice, by any name, is scanned once, under its first name.
        let Some(meta) = if_there(&host, std::fs::metadata(&host))? else {
            continue;
        };
        if !seen.insert((meta.dev(), meta.ino())) {
            continue;
        }
        for d in search_dir(root, &host, signed, false, &wanted, &link)? {
            scan.entries.push(Entry {
                path: [shown, b"/", &d.soname].concat(),
                soname: d.soname,
                flags: d.flags,
                level: None,
            });
            scan.mixed |= d.mixed;
        }
        if !levels {
            continue;
        }
        for (name, host) in level_dirs(root, &host)? {
            let meta = std::fs::metadata(&host);
            let Some(meta) = if_there(&host, meta)?.filter(std::fs::Metadata::is_dir) else {
                continue;
            };
            // Listed before the directory that holds it, it is an ordinary directory.
            if !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            for d in search_dir(root, &host, signed, true, &wanted, &link)? {
                // The file and not its soname: ldconfig makes no link here.
                scan.entries.push(Entry {
                    path: [shown, b"/glibc-hwcaps/", &name, b"/", &d.name].concat(),
                    soname: d.soname,
                    flags: d.flags,
                    level: Some(Level {
                        name: name.clone(),
                        isa: d.isa,
                    }),
                });
            }
        }
    }
    Ok(scan)
}

// `add_glibc_hwcaps_subdirectories`: each entry of `dir/glibc-hwcaps` that can be a directory with a name
// that ld.so can look up, and where it leads. ldconfig takes them in the order of the file system.
fn level_dirs(root: &Path, dir: &Path) -> Result<Vec<(Vec<u8>, PathBuf)>> {
    let holder = dir.join("glibc-hwcaps");
    let Some(holder) = if_there(&holder, try_canonical_in(root, &holder))?.flatten() else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for entry in if_there(&holder, std::fs::read_dir(&holder))?
        .into_iter()
        .flatten()
    {
        let Some(entry) = if_allowed(&holder, entry)? else {
            continue;
        };
        let name = entry.file_name().into_encoded_bytes();
        if name.starts_with(b".") || name.contains(&b':') {
            continue;
        }
        let at = entry.path();
        if let Some(at) = if_there(&at, try_canonical_in(root, &at))?.flatten() {
            found.push((name, at));
        }
    }
    found.sort();
    Ok(found)
}

// A library of one directory, under the soname that ldconfig caches.
struct Dlib {
    // Its file, or a link to it.
    name: Vec<u8>,
    soname: Vec<u8>,
    is_link: bool,
    // Of the library at `name`. From `search_dir`, of the file that the path in the cache leads to, as
    // in `Scan`.
    flags: i32,
    // As in `Level`.
    isa: u32,
    // As in `Scan`, for this soname.
    mixed: bool,
}

// `None` for what this user may not read: ldconfig, run as the same user, cannot read it either. And
// for a name or path that is too long, such as the target of a link: that is what the image holds, and
// no failed read. Any other error would leave a library out of the cache with no word.
fn if_allowed<T>(path: &Path, result: std::io::Result<T>) -> Result<Option<T>> {
    use std::io::ErrorKind::{InvalidFilename, PermissionDenied};
    match result {
        Err(e) if matches!(e.kind(), PermissionDenied | InvalidFilename) => Ok(None),
        result => result
            .map(Some)
            .with_context(|| format!("reading {}", printable(path))),
    }
}

// `if_allowed` for a directory of the search, or a link. An image can lack the directory, or hold a
// file at its path, and a link can lead nowhere.
fn if_there<T>(dir: &Path, result: std::io::Result<T>) -> Result<Option<T>> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    match result {
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(None),
        result => if_allowed(dir, result),
    }
}

// What ldconfig caches for one directory, creating the soname links it would. It makes none in a level
// directory (`level`), where it also reads a link with any name.
fn search_dir(
    root: &Path,
    dir: &Path,
    signed: bool,
    level: bool,
    wanted: &impl Fn(&Elf) -> Option<i32>,
    link: &impl Fn(&Path, &Path, &[u8], &[u8]) -> Result<()>,
) -> Result<Vec<Dlib>> {
    let listing = if_there(dir, std::fs::read_dir(dir))?;
    let mut names = Vec::new();
    for entry in listing.into_iter().flatten() {
        if let Some(entry) = if_allowed(dir, entry)? {
            names.push(entry.file_name());
        }
    }
    names.sort();

    let mut types: HashMap<&[u8], i32> = HashMap::new();
    let mut dlibs: Vec<Dlib> = Vec::new();
    for name in &names {
        let n = name.as_bytes();
        if !(is_dso(n) || level) || skipped(n) {
            continue;
        }
        let file = dir.join(name);
        let Some(lmeta) = if_allowed(&file, std::fs::symlink_metadata(&file))? else {
            continue;
        };
        let mut is_link = lmeta.file_type().is_symlink();
        if !is_link && !is_dso(n) {
            continue;
        }
        let real = if is_link {
            let Some(real) = if_there(&file, try_canonical_in(root, &file))?.flatten() else {
                continue;
            };
            real
        } else {
            file.clone()
        };
        if !if_allowed(&real, std::fs::metadata(&real))?.is_some_and(|m| m.is_file()) {
            continue;
        }
        let Some((soname, flags, isa)) = if_allowed(&real, crate::resolver::read_elf(&real))?
            .and_then(|b| dso_soname(&b, wanted, n))
        else {
            continue;
        };
        types.insert(n, flags);
        let Some(soname) = listed_name(n, &soname, is_link).map(<[u8]>::to_vec) else {
            continue;
        };
        // A link that is cached under another name than its own is treated as a file.
        is_link &= n == soname;
        match dlibs.iter_mut().find(|d| d.soname == soname) {
            // Prefer a file to a link, else the newer name.
            Some(d) => {
                d.mixed |= d.flags != flags;
                if (!is_link && d.is_link)
                    || (is_link == d.is_link && libcmp(&d.name, n, signed) == Ordering::Less)
                {
                    d.name = n.to_vec();
                    d.is_link = is_link;
                    d.flags = flags;
                    d.isa = isa;
                }
            }
            None => dlibs.push(Dlib {
                name: n.to_vec(),
                soname,
                is_link,
                flags,
                isa,
                mixed: false,
            }),
        }
    }

    for d in &mut dlibs {
        if !level && !d.is_link && d.name != d.soname {
            link(root, dir, &d.name, &d.soname)?;
            // A file that holds the name stays, whatever it is.
            let at = dir.join(std::ffi::OsStr::from_bytes(&d.soname));
            if std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_file()) {
                let flags = if let Some(&flags) = types.get(&d.soname[..]) {
                    flags
                } else {
                    // ldconfig lists the soname also if it does not read a file of that name, such as
                    // `plugin.so`.
                    if_allowed(&at, crate::resolver::read_elf(&at))?
                        .and_then(|b| dso_soname(&b, wanted, &d.soname))
                        .map_or(0, |(_, flags, _)| flags)
                };
                d.mixed |= d.flags != flags;
                d.flags = flags;
            }
        }
    }
    Ok(dlibs)
}

// `create_links`: point the soname at the library unless a file already holds that name or
// a link to it already resolves to the same file.
fn link_soname(root: &Path, dir: &Path, name: &[u8], soname: &[u8]) -> Result<()> {
    let name = Path::new(std::ffi::OsStr::from_bytes(name));
    let at = dir.join(std::ffi::OsStr::from_bytes(soname));
    let file = |path: &Path| {
        let meta = std::fs::metadata(canonical_in(root, path)?).ok()?;
        Some((meta.dev(), meta.ino()))
    };
    match std::fs::symlink_metadata(&at) {
        Ok(m) if !m.file_type().is_symlink() => return Ok(()),
        Ok(_) if std::fs::read_link(&at).is_ok_and(|t| t == name) => return Ok(()),
        Ok(_) if file(&at).is_some_and(|f| Some(f) == file(&dir.join(name))) => return Ok(()),
        Ok(_) => {
            std::fs::remove_file(&at).with_context(|| format!("removing {}", printable(&at)))?;
        }
        Err(_) => {}
    }
    std::os::unix::fs::symlink(name, &at).with_context(|| format!("linking {}", printable(&at)))
}

/// Every DT_SONAME name an ELF holds, read as glibc's ldconfig (`process_elf_file`) reads it:
/// the dynamic entries at the last PT_DYNAMIC, walked to DT_NULL, and the string table at the
/// first DT_STRTAB less a load address. Up to glibc 2.30, that is the first PT_LOAD's
/// `p_vaddr - p_offset`. From 2.31 on, it is that of the first PT_LOAD whose bytes hold the
/// table, or 0 when none does or when that difference is -1, glibc's mark for none. The names
/// are read both ways. Each name runs to its NUL or
/// to the end of the file, since ldconfig maps the file and the rest of the page reads as zeros.
/// ldconfig reads the fields in the host's byte order, so the names are read in that order and
/// in the file's. The bytes are untrusted. The list errs wide: a caller refuses a name, and a
/// name that ldconfig would not read costs nothing.
///
/// Each name is copied, so the cost grows with the number of names times their length: many
/// DT_SONAME entries into one long NUL-free tail cost the square of the file size. `pack` runs
/// [`climbing_soname_read`], whose cost is linear in the file size and whose memory is fixed.
/// This list is for tests and fuzzing.
#[doc(hidden)]
#[must_use]
pub fn raw_sonames(bytes: &[u8]) -> Vec<Vec<u8>> {
    raw_sonames_in(bytes)
}

/// The first of the names [`raw_sonames`] finds, by offset in the file, that has a `..` part
/// between its `/`s, or `None`. Its cost is linear in the file size, besides a sort of the
/// names' start offsets, however many `DT_SONAME` entries point into one string: each byte is
/// read a small, fixed number of times, and only the name it returns is copied (TASK-579). It
/// holds every start and copies the whole name; [`climbing_soname_read`] holds at most 65536
/// starts, refuses a file with more, and copies the name's first `NAME_KEPT_MAX` bytes.
#[must_use]
pub fn climbing_soname(bytes: &[u8]) -> Option<Vec<u8>> {
    match climbing_soname_in(bytes, usize::MAX) {
        Ok(found) => found.map(|(start, _)| name_at(bytes, start)),
        Err(TooManySonames) => unreachable!("no more than usize::MAX starts fit in memory"),
    }
}

/// The most bytes of a name that [`climbing_soname_read`] copies.
pub const NAME_KEPT_MAX: usize = 256;

/// A name that [`climbing_soname_read`] found: its first `NAME_KEPT_MAX` bytes at most, and the
/// length of the whole name, which a crafted file can run to its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClimbingName {
    pub kept: Vec<u8>,
    pub len: u64,
}

/// The error inside the `InvalidData` error of [`climbing_soname_read`] for a file with more
/// name starts than it holds.
#[derive(Debug)]
pub struct TooManySonames;

impl std::fmt::Display for TooManySonames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "more than {STARTS_HELD} DT_SONAME entries to check")
    }
}

impl std::error::Error for TooManySonames {}

/// [`climbing_soname`] over a file of `size` bytes, read in blocks of `block` bytes, and only the
/// blocks that its model of ldconfig's read touches. `read` fills its buffer from the offset, as
/// `FileExt::read_exact_at` does. The same function reads the bytes, so the answer is the one
/// `climbing_soname` gives for the whole file. At most `BLOCKS_HELD` (8) blocks are held at a
/// time, so a block can be read again. A failed read fails the call: no name is judged with a
/// block missing. A `block` of 0 counts as 1.
///
/// The `DT_SONAME` entries are read as they come, so none is held. Their name starts are held, at
/// most `STARTS_HELD` (65536) of them, counted over every way the file is read. A file with more
/// fails the call with an `InvalidData` error that holds [`TooManySonames`]. Only the first
/// `NAME_KEPT_MAX` bytes of the name found are copied. So the memory it holds is fixed, and the
/// cost is linear in the file size (TASK-605). A library has one `DT_SONAME` entry.
///
/// # Errors
///
/// Returns the error of a `read` that fails, or an `InvalidData` error that holds
/// [`TooManySonames`].
pub fn climbing_soname_read(
    size: u64,
    block: usize,
    read: impl Fn(&mut [u8], u64) -> std::io::Result<()>,
) -> std::io::Result<Option<ClimbingName>> {
    let bytes = BlockBytes::new(size, block, read);
    let found = climbing_soname_in(&bytes, STARTS_HELD).map(|found| {
        found.map(|(start, end)| ClimbingName {
            kept: (start..end.min(start + NAME_KEPT_MAX as u64))
                .filter_map(|at| bytes.at(at))
                .collect(),
            len: end - start,
        })
    });
    match (bytes.error.into_inner(), found) {
        (Some(err), _) => Err(err),
        (None, Ok(found)) => Ok(found),
        (None, Err(err)) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err)),
    }
}

// Bytes that `name_starts` reads one at a time: a slice, or a file read in blocks.
trait SonameBytes {
    // The length every read is bounded by.
    fn size(&self) -> u64;
    // The byte at `at`, or `None` past the end.
    fn at(&self, at: u64) -> Option<u8>;
}

impl SonameBytes for [u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }
    fn at(&self, at: u64) -> Option<u8> {
        usize::try_from(at)
            .ok()
            .and_then(|at| self.get(at))
            .copied()
    }
}

// The most blocks `BlockBytes` holds. Each pass reads forward through one region (the program
// headers, the dynamic entries, a run of names), so a few recent blocks serve it, and the block
// cache stays this size however long a run is (TASK-584).
const BLOCKS_HELD: usize = 8;

// The most name starts `climbing_soname_read` holds, all readings together: a file with more is
// refused (TASK-605). Only a crafted file has more than one DT_SONAME entry.
const STARTS_HELD: usize = 1 << 16;

// The blocks read last, by block number, so the cost follows the blocks touched. After a failed
// read every byte reads as missing, and `climbing_soname_read` returns the error.
struct BlockBytes<F> {
    read: F,
    size: u64,
    block: usize,
    // Newest first, at most `BLOCKS_HELD`. A hit keeps the order: each pass reads forward, so
    // the oldest block read is the one least needed, and FIFO eviction is enough.
    // `the_oldest_block_makes_room_for_a_new_one` pins the order, and
    // `block_reads_find_the_name_a_whole_read_finds` only bounds the reads.
    blocks: std::cell::RefCell<std::collections::VecDeque<(u64, Vec<u8>)>>,
    error: std::cell::RefCell<Option<std::io::Error>>,
}

impl<F> BlockBytes<F> {
    fn new(size: u64, block: usize, read: F) -> Self {
        BlockBytes {
            read,
            size,
            block: block.max(1),
            blocks: std::cell::RefCell::default(),
            error: std::cell::RefCell::default(),
        }
    }
}

impl<F: Fn(&mut [u8], u64) -> std::io::Result<()>> SonameBytes for BlockBytes<F> {
    fn size(&self) -> u64 {
        self.size
    }
    fn at(&self, at: u64) -> Option<u8> {
        if at >= self.size || self.error.borrow().is_some() {
            return None;
        }
        let block = self.block as u64;
        let index = at / block;
        // Less than `block`, which came from a `usize`.
        #[allow(clippy::cast_possible_truncation)]
        let offset = (at % block) as usize;
        let mut blocks = self.blocks.borrow_mut();
        if let Some(i) = blocks.iter().position(|(held, _)| *held == index) {
            return blocks[i].1.get(offset).copied();
        }
        let start = at - offset as u64;
        // With every slot taken, the oldest block's buffer is reused: `read` fills all of it.
        let mut buf = if blocks.len() >= BLOCKS_HELD {
            blocks.pop_back().map(|(_, buf)| buf)
        } else {
            None
        }
        .unwrap_or_default();
        // The last block can be shorter. A rest that does not fit a `usize` is longer than a block.
        let len =
            usize::try_from(self.size - start).map_or(self.block, |rest| rest.min(self.block));
        buf.resize(len, 0);
        if let Err(err) = (self.read)(&mut buf, start) {
            *self.error.borrow_mut() = Some(err);
            return None;
        }
        let byte = buf.get(offset).copied();
        blocks.push_front((index, buf));
        byte
    }
}

// Passes `found` where each name that `raw_sonames` reads starts, in the order they are found,
// until `found` breaks. An offset that two readings find is passed twice: both callers take a
// repeat.
fn name_starts<B: SonameBytes + ?Sized>(
    bytes: &B,
    found: &mut impl FnMut(u64) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let is_elf = || (0..).zip(b"\x7fELF").all(|(i, &b)| bytes.at(i) == Some(b));
    if bytes.size() < 16 || !is_elf() {
        return ControlFlow::Continue(());
    }
    // glibc's x86 ldconfig reads any class but ELFCLASS32 as ELF64, so an unknown class is
    // read both ways.
    let widths: &[bool] = match bytes.at(4) {
        Some(1) => &[false],
        Some(2) => &[true],
        _ => &[false, true],
    };
    let file_le = bytes.at(5) != Some(2);
    let host_le = cfg!(target_endian = "little");
    let orders: &[bool] = if file_le == host_le {
        &[file_le]
    } else {
        &[file_le, host_le]
    };
    for &wide in widths {
        for &le in orders {
            soname_starts(bytes, wide, le, found)?;
        }
    }
    ControlFlow::Continue(())
}

// The name at `start`: its bytes to the first NUL, or to the end of the file.
fn name_at<B: SonameBytes + ?Sized>(bytes: &B, start: u64) -> Vec<u8> {
    let mut name = Vec::new();
    let mut at = start;
    while let Some(b) = bytes.at(at).filter(|&b| b != 0) {
        name.push(b);
        at += 1;
    }
    name
}

// `raw_sonames` over any `SonameBytes`.
fn raw_sonames_in<B: SonameBytes + ?Sized>(bytes: &B) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let _ = name_starts(bytes, &mut |start| {
        let name = name_at(bytes, start);
        if !names.contains(&name) {
            names.push(name);
        }
        ControlFlow::Continue(())
    });
    names
}

// `climbing_soname` over any `SonameBytes`. A name runs from its start to the end of its run of
// non-NUL bytes, so the names that start in one run share its tail. A `..` part that follows a
// `/` belongs to every name that starts before that `/`, so each run is scanned once, from the
// first start in it, for the last such part. A `..` part at the very start of a name is checked
// on its own, in three bytes. The name found: where it starts and ends. At the first start past
// `held_max`, the file is refused before any name is read.
fn climbing_soname_in<B: SonameBytes + ?Sized>(
    bytes: &B,
    held_max: usize,
) -> Result<Option<(u64, u64)>, TooManySonames> {
    let mut starts = Vec::new();
    let over = name_starts(bytes, &mut |start| {
        if starts.len() == held_max {
            return ControlFlow::Break(());
        }
        starts.push(start);
        ControlFlow::Continue(())
    });
    if over.is_break() {
        return Err(TooManySonames);
    }
    starts.sort_unstable();
    Ok(first_climbing(bytes, &starts))
}

// The first of the sorted `starts` whose name has a `..` part: where it starts and ends.
fn first_climbing<B: SonameBytes + ?Sized>(bytes: &B, starts: &[u64]) -> Option<(u64, u64)> {
    // The run scanned last: where it ends, and the `/` before its last `..` part.
    let mut run: Option<(u64, Option<u64>)> = None;
    for &start in starts {
        let (end, slash) = match run {
            Some((end, slash)) if start < end => (end, slash),
            _ => {
                let scanned = scan_run(bytes, start);
                run = Some(scanned);
                scanned
            }
        };
        let byte = |at: u64| (at < end).then(|| bytes.at(at)).flatten();
        let leading = byte(start) == Some(b'.')
            && byte(start + 1) == Some(b'.')
            && matches!(byte(start + 2), None | Some(b'/'));
        if leading || slash.is_some_and(|slash| slash >= start) {
            return Some((start, end));
        }
    }
    None
}

// From `start` to the first NUL or the end of the file: where the run ends, and the `/` before
// the last `..` part in it, a part that the next `/` or the end of the run closes.
fn scan_run<B: SonameBytes + ?Sized>(bytes: &B, start: u64) -> (u64, Option<u64>) {
    let mut last = [0u8; 3];
    let mut slash = None;
    let mut at = start;
    // `last` starts as zeros and a run holds no NUL, so a match took three bytes of the run.
    let mut closes = |last: &[u8; 3], at: u64| {
        if *last == *b"/.." {
            slash = Some(at - 3);
        }
    };
    while let Some(b) = bytes.at(at).filter(|&b| b != 0) {
        if b == b'/' {
            closes(&last, at);
        }
        last = [last[1], last[2], b];
        at += 1;
    }
    closes(&last, at);
    (at, slash)
}

// Passes `found` where the names start in one byte order, until it breaks. A field past the end
// of the file reads as zeros.
fn soname_starts<B: SonameBytes + ?Sized>(
    bytes: &B,
    wide: bool,
    le: bool,
    found: &mut impl FnMut(u64) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let len = bytes.size();
    let field = |at: u64, size: u64| -> u64 {
        // Every byte of a field that starts past the end reads as zero.
        if at >= len {
            return 0;
        }
        let mut value = 0;
        for i in 0..size {
            let b = at.checked_add(i).and_then(|at| bytes.at(at)).unwrap_or(0);
            let place = if le { i } else { size - 1 - i };
            value |= u64::from(b) << (8 * place);
        }
        value
    };
    // ELF32 addresses wrap at 32 bits in ldconfig's arithmetic.
    let (addr, mask) = if wide {
        (8, u64::MAX)
    } else {
        (4, u64::from(u32::MAX))
    };
    let (phoff, phnum, phsize) = if wide {
        (field(32, 8), field(56, 2), 56)
    } else {
        (field(28, 4), field(44, 2), 32)
    };
    let (off_at, vaddr_at, filesz_at) = if wide { (8, 16, 32) } else { (4, 8, 16) };
    let mut loadaddr = mask;
    let mut dynamic = None;
    for i in 0..phnum {
        let Some(ph) = i.checked_mul(phsize).and_then(|o| phoff.checked_add(o)) else {
            break;
        };
        match u32::try_from(field(ph, 4)) {
            Ok(PT_LOAD) if loadaddr == mask => {
                loadaddr = field(ph + vaddr_at, addr).wrapping_sub(field(ph + off_at, addr)) & mask;
            }
            // glibc keeps this offset in an `unsigned int`, so a 64-bit one loses its high half.
            Ok(PT_DYNAMIC) => {
                let at = field(ph + off_at, addr) & u64::from(u32::MAX);
                dynamic = Some((at, field(ph + filesz_at, addr)));
            }
            _ => {}
        }
    }
    if loadaddr == mask {
        loadaddr = 0;
    }
    let Some((dyn_at, dyn_size)) = dynamic else {
        return ControlFlow::Continue(());
    };
    if dyn_size == 0 {
        return ControlFlow::Continue(());
    }
    // The entries up to DT_NULL, each starting inside the file, as ldconfig's `check_ptr` asks.
    // They are read twice, for DT_STRTAB and then for each DT_SONAME, so none is held (TASK-605).
    let entries = || {
        let mut at = dyn_at;
        std::iter::from_fn(move || {
            let tag = (at <= len)
                .then(|| field(at, addr))
                .filter(|&t| t != DT_NULL)?;
            let entry = (tag, field(at + addr, addr));
            at += 2 * addr;
            Some(entry)
        })
    };
    // `file_contents + d_val - loadaddr` is pointer arithmetic, which wraps on a 64-bit host. An
    // ELF32 value is 32 bits wide and cannot wrap the pointer, so there it goes below the file.
    // ldconfig's `check_ptr` refuses a table outside the file, but a name's offset can wrap back
    // in, so the table is not bounded here: only each name is, which errs wide.
    let Some((_, table)) = entries().find(|e| e.0 == DT_STRTAB) else {
        return ControlFlow::Continue(());
    };
    let first = if wide {
        Some(table.wrapping_sub(loadaddr))
    } else {
        table.checked_sub(loadaddr)
    };
    // The rule of glibc 2.31 and later.
    let holding = (0..phnum)
        .map_while(|i| phoff.checked_add(i.checked_mul(phsize)?))
        .filter(|&ph| field(ph, 4) == u64::from(PT_LOAD))
        .find_map(|ph| {
            let vaddr = field(ph + vaddr_at, addr);
            let held = table.checked_sub(vaddr)? < field(ph + filesz_at, addr);
            held.then(|| vaddr.wrapping_sub(field(ph + off_at, addr)) & mask)
        });
    // glibc marks "none holds it" with -1, so a real difference of -1 counts as none too.
    let holding = holding.filter(|&o| o != mask).unwrap_or(0);
    let holding = Some(table.wrapping_sub(holding) & mask);
    for strings in [first, holding.filter(|_| holding != first)]
        .into_iter()
        .flatten()
    {
        for (tag, val) in entries() {
            if tag != DT_SONAME {
                continue;
            }
            // `dynamic_strings + d_val` wraps too. ldconfig skips a library with a name outside
            // the file; the names inside it are still read here, to err wide.
            // `check_ptr` accepts a pointer at the end of the file, where the name reads as empty.
            let start = strings.wrapping_add(val);
            if start > len {
                continue;
            }
            found(start)?;
        }
    }
    ControlFlow::Continue(())
}

// `process_elf_file`: a shared object that `wanted` takes, with a dynamic string table. Its
// soname, or `file_name` when it has none, its flags and its ISA level; `None` when ldconfig would skip
// the file.
fn dso_soname(
    bytes: &[u8],
    wanted: &impl Fn(&Elf) -> Option<i32>,
    file_name: &[u8],
) -> Option<(Vec<u8>, i32, u32)> {
    let elf = Elf::parse(bytes).ok()?;
    if elf.header.e_type != ET_DYN {
        return None;
    }
    let flags = wanted(&elf)?;
    if elf.dynamic.as_ref()?.info.strtab == 0 {
        return None;
    }
    let soname = elf.soname.map_or(file_name, str::as_bytes).to_vec();
    Some((soname, flags, isa_level(bytes, &elf)))
}

// The highest bit of `GNU_PROPERTY_X86_ISA_1_NEEDED` in the property note of an x86 file, as ldconfig
// reads it (`process_elf_file`, and `read_gnu_property` for x86), or 0. `gcc -mneeded` writes it, and so
// does `ld -z x86-64-v3`.
fn isa_level(bytes: &[u8], elf: &Elf) -> u32 {
    const ISA_1_NEEDED: u32 = 0xc000_8002;
    // For crafted program headers that share one long note: a bound on all the steps together.
    const STEPS: usize = 1 << 16;
    if !matches!(elf.header.e_machine, EM_386 | EM_X86_64) {
        return 0;
    }
    let word = |at: usize| u32_at(bytes, at);
    let align = if elf.is_64 { 8 } else { 4 };
    let mut level = None;
    let mut steps = 0..STEPS;
    let headers = elf.program_headers.iter();
    for ph in headers.filter(|ph| ph.p_type == PT_GNU_PROPERTY && ph.p_align == align as u64) {
        let (Ok(mut note), Ok(size)) = (usize::try_from(ph.p_offset), usize::try_from(ph.p_filesz))
        else {
            continue;
        };
        let end = note.saturating_add(size);
        while note.saturating_add(12) < end && steps.next().is_some() {
            let (Some(name_size), Some(size), Some(kind)) =
                (word(note), word(note + 4), word(note + 8))
            else {
                break;
            };
            let is_property = name_size == 4
                && kind == NT_GNU_PROPERTY_TYPE_0 as usize
                && bytes.get(note + 12..note + 16) == Some(b"GNU\0");
            if !is_property {
                let name_end = (12 + name_size).next_multiple_of(align);
                note = note.saturating_add((name_end + size).next_multiple_of(align));
                continue;
            }
            // ldconfig reads the first such note only, and the properties must go up by their type.
            if size < 8 || size % align != 0 {
                break;
            }
            let (mut at, end) = (note + 16, note + 16 + size);
            let mut last = 0;
            while at + 8 <= end && steps.next().is_some() {
                let (Some(kind), Some(size)) = (word(at), word(at + 4)) else {
                    break;
                };
                at += 8;
                if kind < last || at + size > end || kind > ISA_1_NEEDED as usize {
                    break;
                }
                last = kind;
                if kind == ISA_1_NEEDED as usize {
                    let needed = word(at).filter(|_| size == 4).unwrap_or(0);
                    level = needed.checked_ilog2().or(level);
                    break;
                }
                at += size.next_multiple_of(align);
            }
            break;
        }
    }
    level.unwrap_or(0)
}

/// `dirs` in an order in which the cache leads to the right copy of each soname of `wishes`: ld.so
/// for `machine` takes the entry of the first directory that has one. `entries` are what a scan of
/// `dirs` found. A wish names the directory from which a program must get a soname, and an earlier
/// one wins where two conflict. A directory moves only to go before one that must follow it.
pub(crate) fn search_order<'a>(
    dirs: &[PathBuf],
    entries: &[Entry],
    machine: u16,
    wishes: impl IntoIterator<Item = (&'a str, &'a Path)>,
) -> Vec<PathBuf> {
    let positions = positions(dirs);
    let mut holders: HashMap<&[u8], BTreeSet<usize>> = HashMap::new();
    for e in entries.iter().filter(|e| e.fits(machine)) {
        if let Some(&at) = e.dir().and_then(|dir| positions.get(dir)) {
            holders.entry(&e.soname).or_default().insert(at);
        }
    }
    holders.retain(|_, held| held.len() > 1);
    // The directories that a wish puts before each one, and whether it goes before another one.
    let mut before: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); dirs.len()];
    let mut leads = vec![false; dirs.len()];
    for (soname, dir) in wishes {
        let Some(&first) = positions.get(dir) else {
            continue;
        };
        let soname = soname.as_bytes();
        if !holders
            .get(soname)
            .is_some_and(|held| held.contains(&first))
        {
            continue;
        }
        let mut held = holders.remove(soname).unwrap_or_default();
        held.remove(&first);
        // A directory that goes before `first` already stays there, as the pair would close a cycle.
        if held.iter().any(|&at| leads[at]) {
            let mut seen = vec![false; dirs.len()];
            let mut todo = vec![first];
            while let Some(at) = todo.pop() {
                if !std::mem::replace(&mut seen[at], true) {
                    held.remove(&at);
                    todo.extend(&before[at]);
                }
            }
        }
        leads[first] = true;
        for next in held {
            before[next].insert(first);
        }
    }
    let mut order = Vec::with_capacity(dirs.len());
    let mut placed = vec![false; dirs.len()];
    let mut todo: Vec<usize> = (0..dirs.len()).rev().collect();
    // Each pair adds one, as the pairs hold no cycle.
    let most = dirs.len() + before.iter().map(BTreeSet::len).sum::<usize>();
    while let Some(&at) = todo.last() {
        let waits = todo.len();
        assert!(
            waits <= most,
            "the wishes for the loader cache hold a cycle"
        );
        if !placed[at] {
            todo.extend(before[at].iter().rev().filter(|&&first| !placed[first]));
        }
        if todo.len() == waits {
            todo.pop();
            if !std::mem::replace(&mut placed[at], true) {
                order.push(dirs[at].clone());
            }
        }
    }
    order
}

/// Put the entries of `cache`, which the host's `ldconfig` wrote, in the order that `sort_by_soname`
/// gives them for a loader of `machine`, copies included, with the directories in the order of
/// `entries` from [`link_sonames`].
/// With `types`, it also sets the type of each entry to that of the file its path leads to, as
/// `entries` say it. For libraries of two types with one soname in one directory, `ldconfig` records
/// the type of the one that the file system lists first.
///
/// # Errors
///
/// Fails if `cache` is not a new-format cache, if its extension is cut and there are copies, or if it
/// would pass 4 GiB.
pub(crate) fn rewrite(
    cache: &mut Vec<u8>,
    entries: &[Entry],
    machine: u16,
    types: bool,
) -> Result<()> {
    let known: HashMap<&[u8], (usize, i32)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.flags != 0)
        .map(|(at, e)| (&e.path[..], (at, e.flags)))
        .collect();
    let written = parse(cache)?;
    let count = written.len();
    let table = &cache[HEADER..HEADER + count * ENTRY];
    let mut rows: Vec<_> = written
        .into_iter()
        .zip(table.as_chunks::<ENTRY>().0)
        .map(|(mut e, row)| {
            let mut row = *row;
            let (at, flags) = known
                .get(&e.path[..])
                .copied()
                .unwrap_or((usize::MAX, e.flags));
            if types {
                e.flags = flags;
                row[..4].copy_from_slice(&flags.to_le_bytes());
            }
            // An entry with hwcaps goes before one without, in the order of its hwcaps.
            let place = if row[16..] == [0; 8] {
                (true, at)
            } else {
                (false, 0)
            };
            (e, place, row)
        })
        .collect();
    // `compare` in cache.c, then the order of the directories.
    let signed = signed_char(machine);
    sort_by_soname(
        &mut rows,
        |(e, ..)| &e.soname,
        signed,
        |(a, a_at, _), (b, b_at, _)| b.flags.cmp(&a.flags).then(a_at.cmp(b_at)),
    );
    let added = (rows.len() - count) * ENTRY;
    if added > 0 {
        make_room(cache, HEADER + count * ENTRY, added)?;
        cache[20..24].copy_from_slice(&word(rows.len())?.to_le_bytes());
        for (.., row) in &mut rows {
            move_place(row, 4, added)?;
            move_place(row, 8, added)?;
        }
    }
    let table = &mut cache[HEADER..HEADER + rows.len() * ENTRY];
    for (to, (_, _, row)) in table.as_chunks_mut::<ENTRY>().0.iter_mut().zip(&rows) {
        *to = *row;
    }
    // ldconfig before glibc 2.33, which writes no extension, puts the strings in the order that its own
    // types gave the entries, so they go in the new order too. A later one sorts them.
    if cache[32..36] == [0; 4] {
        let strings = HEADER + rows.len() * ENTRY;
        cache.truncate(strings);
        for (row, (e, ..)) in rows.iter().enumerate() {
            for (field, text) in [(4, &e.soname), (8, &e.path)] {
                let at = word(cache.len())?.to_le_bytes();
                let field = HEADER + row * ENTRY + field;
                cache[field..field + 4].copy_from_slice(&at);
                cache.extend_from_slice(text);
                cache.push(0);
            }
        }
        let len = word(cache.len() - strings)?.to_le_bytes();
        cache[24..28].copy_from_slice(&len);
    }
    Ok(())
}

// Add `added` to the place in the file that `bytes` hold at `at`, and return the old one.
fn move_place(bytes: &mut [u8], at: usize, added: usize) -> Result<usize> {
    let old = u32_at(bytes, at).context("truncated ld.so.cache")?;
    bytes[at..at + 4].copy_from_slice(&word(old + added)?.to_le_bytes());
    Ok(old)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let word = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(word) as usize)
}

// Make room for `added` bytes at `end`, the end of the table. The places in the file that the
// header and the extension hold move with what they name. The extension is a magic number, the
// number of its sections, and for each one its tag, flags, place and size. The section with the tag
// 1 lists the places of the names of the hwcaps (`cache_extension` in glibc's dl-cache.h).
fn make_room(cache: &mut Vec<u8>, end: usize, added: usize) -> Result<()> {
    const GLIBC_HWCAPS: usize = 1;
    if cache[32..36] != [0; 4] {
        let extension = move_place(cache, 32, added)?;
        let field = |cache: &[u8], at| u32_at(cache, at).context("truncated ld.so.cache");
        for section in 0..field(cache, extension + 4)? {
            let section = extension + 8 + section * 16;
            let (tag, size) = (field(cache, section)?, field(cache, section + 12)?);
            let start = move_place(cache, section + 8, added)?;
            if tag == GLIBC_HWCAPS {
                for name in (start..start + size).step_by(4) {
                    move_place(cache, name, added)?;
                }
            }
        }
    }
    cache.splice(end..end, std::iter::repeat_n(0, added));
    Ok(())
}

/// The names in `cache` that ld.so for `machine` does not find, although they are there, with `None`,
/// and those for which it takes the library of another name, with the path of that one. The first can only
/// be if a name holds a number past a C `int`, and the second also if two names differ only in zeros
/// before a number, as `lib1.so` and `lib01.so` do. `one_file` says whether two paths of the cache lead
/// to the same file, which is no wrong library. A file that is no cache has none.
#[doc(hidden)]
#[must_use]
pub fn missed(
    cache: &[u8],
    machine: u16,
    one_file: impl Fn(&[u8], &[u8]) -> bool,
) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    let signed = signed_char(machine);
    // The new format can follow an old one, as in `index`.
    let start = cache.windows(MAGIC.len()).position(|at| at == MAGIC);
    let cache = &cache[start.unwrap_or(cache.len())..];
    let entries = parse(cache).unwrap_or_default();
    let wraps = entries.iter().any(|e| number_wraps(&e.soname));
    let same = |name: &[u8], at: usize| libcmp(name, &entries[at].soname, signed).is_eq();
    // `search_cache` in glibc's dl-cache.c: the first of the entries whose names compare as equal.
    let find = |name: &[u8]| {
        let (mut left, mut right) = (0, entries.len());
        while left < right {
            let mut middle = left + (right - left - 1) / 2;
            match libcmp(name, &entries[middle].soname, signed) {
                Ordering::Less => left = middle + 1,
                Ordering::Greater => right = middle,
                Ordering::Equal => {
                    while middle > 0 && same(name, middle - 1) {
                        middle -= 1;
                    }
                    return Some(middle);
                }
            }
        }
        None
    };
    // Of those entries, it takes one with hwcaps that the processor has, or else the first without.
    let other = |of: &Entry, first: usize| {
        let name = &of.soname[..];
        let equal = (first..entries.len()).take_while(|&at| same(name, at));
        for at in equal.filter(|&at| entries[at].fits(machine)) {
            let e = &entries[at];
            if e.soname != name && !one_file(&e.path, &of.path) {
                return Some(e.path.clone());
            }
            let row = HEADER + at * ENTRY;
            if cache[row + 16..row + ENTRY] == [0; 8] {
                break;
            }
        }
        None
    };
    let mut missed = BTreeMap::new();
    // The first entry of each name is the one that the loader takes.
    let mut seen = HashSet::new();
    let mut start = 0;
    for (at, e) in entries.iter().enumerate() {
        // Without a long number, equal names are neighbors, and the search finds the first one.
        if !same(&e.soname, start) {
            start = at;
        }
        if !e.fits(machine) || !seen.insert(&e.soname) {
            continue;
        }
        let first = if wraps { find(&e.soname) } else { Some(start) };
        let other = first.and_then(|first| other(e, first));
        if first.is_none() || other.is_some() {
            missed.insert(e.soname.clone(), other);
        }
    }
    missed
}

// Whether the `hwcap` field of a row marks a file from a `glibc-hwcaps` directory: `dl_cache_hwcap_extension`
// in glibc's dl-cache.h, which wants `DL_CACHE_HWCAP_EXTENSION` (bit 62) and no other high bit, except
// the ten of the ISA level from bit 32. An ldconfig before glibc 2.37 sets other bits for an ordinary
// directory with a name such as `tls`, `haswell` or `x86_64`.
fn is_level(hwcap: [u8; 8]) -> bool {
    u64::from_le_bytes(hwcap) >> 42 == 1 << (62 - 42)
}

/// For each name in `cache`, the path that a loader for `machine` gets on a CPU with no level, which is
/// that of the first entry without one, and `false`. If all its entries have a level, such a CPU gets no
/// library: the path of the first entry, and `true`. A file that is no cache has no names. An entry that
/// an old ldconfig marked for `haswell` counts as one without a level here, although an old loader skips
/// it on a CPU without that.
#[doc(hidden)]
#[must_use]
pub fn without_level(cache: &[u8], machine: u16) -> BTreeMap<Vec<u8>, (Vec<u8>, bool)> {
    // The new format can follow an old one, as in `index`.
    let start = cache.windows(MAGIC.len()).position(|at| at == MAGIC);
    let cache = &cache[start.unwrap_or(cache.len())..];
    let entries = parse(cache).unwrap_or_default();
    let table = cache
        .get(HEADER..)
        .unwrap_or_default()
        .as_chunks::<ENTRY>()
        .0;
    let has_level = |at: usize| is_level(*table[at].last_chunk().unwrap());
    let mut rows: Vec<_> = entries.into_iter().enumerate().collect();
    rows.sort_by_key(|(at, _)| has_level(*at));
    let mut paths = BTreeMap::new();
    for (at, e) in rows.into_iter().filter(|(_, e)| e.fits(machine)) {
        paths.entry(e.soname).or_insert((e.path, has_level(at)));
    }
    paths
}

/// Whether the loader reads a number in `name` as another one, because it does not fit a C `int`.
pub(crate) fn has_long_number(name: &[u8]) -> bool {
    number_wraps(name)
}

/// What [`host_cache`] made.
#[doc(hidden)]
#[derive(Debug)]
pub struct HostCache {
    pub order: Vec<PathBuf>,
    /// What the scan found, in the order of the cache.
    pub entries: Vec<Entry>,
    pub cache: Vec<u8>,
    /// The cache that a pack with `--sysroot` writes itself.
    pub own: Vec<u8>,
    /// The same for a tree with a `glibc-hwcaps` directory.
    pub levels: Vec<u8>,
}

/// For the `ld_cache` fuzz target, not a stable API: the cache steps of a pack for a loader of the
/// host's architecture, with `machine` as that one. `own` is the cache of a pack with `--sysroot`, and
/// `levels` the one for a tree with a `glibc-hwcaps` directory.
/// Without `--sysroot`, the host's `ldconfig` writes the cache. Here `encode` does, in the order of the scan,
/// and it records `types` in turn as the types of the entries. `extend` can add an extension, as a
/// newer `ldconfig` does.
/// It always runs `rewrite` with the types, where a pack does so only for a tree with libraries of
/// mixed types.
///
/// # Errors
///
/// Fails as `link_sonames` does, or if the cache would pass 4 GiB.
#[doc(hidden)]
pub fn host_cache(
    root: &Path,
    dirs: &[PathBuf],
    machine: u16,
    wishes: &[(&str, &Path)],
    types: &[i32],
    extend: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Result<HostCache> {
    let mut entries = link_sonames(root, dirs, machine)?.entries;
    let order = search_order(dirs, &entries, machine, wishes.iter().copied());
    // Before `reorder` adds copies of its own.
    let mut written = entries.clone();
    let mut listed = entries.clone();
    listed.retain(|e| e.flags != 0);
    reorder(&mut listed, &order, machine);
    reorder(&mut entries, &order, machine);
    for (e, recorded) in written.iter_mut().zip(types.iter().cycle()) {
        e.flags = *recorded;
    }
    let levels = encode(&scan_levels(root, &order, machine)?)?;
    let mut cache = extend(encode(&written)?);
    rewrite(&mut cache, &entries, machine, true)?;
    Ok(HostCache {
        order,
        entries,
        cache,
        own: encode(&listed)?,
        levels,
    })
}

/// The name under which ldconfig caches the library with the `DT_SONAME` `soname` that it meets as
/// `name` in a directory, or `None` if it caches nothing for `name`.
pub(crate) fn cached_name<'a>(
    name: &'a [u8],
    soname: Option<&'a [u8]>,
    is_link: bool,
) -> Option<&'a [u8]> {
    if !is_dso(name) || skipped(name) {
        return None;
    }
    listed_name(name, soname.unwrap_or(name), is_link)
}

// `cached_name` for a `name` that ldconfig reads.
fn listed_name<'a>(name: &'a [u8], soname: &'a [u8], is_link: bool) -> Option<&'a [u8]> {
    // DT_SONAME is read out of the file and names the link made next to it, so a name
    // that is not one plain file name would place that link outside the directory.
    if soname.is_empty() || soname.contains(&b'/') || soname == b"." || soname == b".." {
        return None;
    }
    // The `.so` link for ld(1), whose name starts the soname.
    let for_ld = is_link && name.ends_with(b".so") && soname.starts_with(name);
    Some(if for_ld { name } else { soname })
}

// `skip_dso_based_on_name`: prelink, rpm and dpkg temporary files.
fn skipped(name: &[u8]) -> bool {
    // `.#prelink#.XXXXXX`: the marker, then six characters.
    let tmp = name.len() >= 17 && &name[name.len() - 17..name.len() - 6] == b".#prelink#.";
    name.ends_with(b".#prelink#")
        || tmp
        || name.contains(&b';')
        || name.ends_with(b".dpkg-new")
        || name.ends_with(b".dpkg-tmp")
}

/// `_dl_cache_libcmp`: runs of digits compare as numbers and sort after other characters.
/// `signed` is the target's C `char`, which decides how bytes above 0x7f compare.
///
/// Keep the arithmetic as it is, wrapping included. ld.so does a binary search with this same compare, so
/// a cache in another order hides libraries from it: with numbers compared by their full value, it
/// does not find `libq0.so` beside `libq3000000000.so`. A number past `int` makes this no
/// total order, so sort with `sort_by_soname`, never with `sort_by` alone.
pub(crate) fn libcmp(a: &[u8], b: &[u8], signed: bool) -> Ordering {
    let at = |name: &[u8], pos: usize| -> i32 {
        let byte = name.get(pos).copied().unwrap_or(0);
        if signed {
            i32::from(byte.cast_signed())
        } else {
            i32::from(byte)
        }
    };
    let digit = |ch: i32| (i32::from(b'0')..=i32::from(b'9')).contains(&ch);
    let (mut i, mut j) = (0, 0);
    while at(a, i) != 0 {
        let (c1, c2) = (at(a, i), at(b, j));
        if digit(c1) {
            if !digit(c2) {
                return Ordering::Greater;
            }
            // C `int` arithmetic, wrapping as the compiled loader does.
            let run = |name: &[u8], pos: &mut usize| {
                let mut value = 0i32;
                while digit(at(name, *pos)) {
                    value = value
                        .wrapping_mul(10)
                        .wrapping_add(at(name, *pos) - i32::from(b'0'));
                    *pos += 1;
                }
                value
            };
            let (v1, v2) = (run(a, &mut i), run(b, &mut j));
            if v1 != v2 {
                return v1.wrapping_sub(v2).cmp(&0);
            }
        } else if digit(c2) {
            return Ordering::Less;
        } else if c1 != c2 {
            return (c1 - c2).cmp(&0);
        } else {
            i += 1;
            j += 1;
        }
    }
    (at(a, i) - at(b, j)).cmp(&0)
}

// The format holds each offset and count in 32 bits.
fn word(n: usize) -> Result<u32> {
    u32::try_from(n).context("the loader cache is larger than 4 GiB")
}

/// The cache file: header, entries, then the string table they point into. String offsets
/// count from the start of the file. If an entry has a level, the extension follows, with the level names
/// (`write_extensions` in cache.c). It leaves out the version of ldconfig, which ld.so does not read.
/// Otherwise there is no extension (offset 0), which ld.so allows.
pub(crate) fn encode(entries: &[Entry]) -> Result<Vec<u8>> {
    let str_offset = HEADER + entries.len() * ENTRY;
    let mut strings: Vec<u8> = Vec::new();
    let mut intern = |s: &[u8]| -> Result<u32> {
        let at = word(str_offset + strings.len())?;
        strings.extend_from_slice(s);
        strings.push(0);
        Ok(at)
    };
    // ld.so looks up each of its own level names in the sorted list.
    let names = entries.iter().filter_map(|e| Some(&e.level.as_ref()?.name));
    let names: Vec<&Vec<u8>> = names.collect::<BTreeSet<_>>().into_iter().collect();
    let mut table = Vec::with_capacity(entries.len() * ENTRY);
    for e in entries {
        let key = intern(&e.soname)?;
        let value = intern(&e.path)?;
        table.extend_from_slice(&e.flags.to_le_bytes());
        table.extend_from_slice(&key.to_le_bytes());
        table.extend_from_slice(&value.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes()); // osversion_unused
        let hwcap = match &e.level {
            Some(level) => {
                let at = word(names.partition_point(|name| **name < level.name))?;
                HWCAP_LEVEL | u64::from(level.isa) << 32 | u64::from(at)
            }
            None => 0,
        };
        table.extend_from_slice(&hwcap.to_le_bytes());
    }
    let names = names.into_iter().map(|name| intern(name));
    let names = names.collect::<Result<Vec<u32>>>()?;
    let extension = (str_offset + strings.len()).next_multiple_of(4);

    let mut out = Vec::with_capacity(str_offset + strings.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&word(entries.len())?.to_le_bytes());
    out.extend_from_slice(&word(strings.len())?.to_le_bytes());
    out.push(ENDIAN_LITTLE);
    out.extend_from_slice(&[0; 3]);
    let extension_offset = if names.is_empty() {
        0
    } else {
        word(extension)?
    };
    out.extend_from_slice(&extension_offset.to_le_bytes());
    out.extend_from_slice(&[0; 12]);
    debug_assert_eq!(out.len(), HEADER);
    out.extend_from_slice(&table);
    out.extend_from_slice(&strings);
    if !names.is_empty() {
        out.resize(extension, 0);
        // The magic, the number of sections, and the tag, flags, place and size of the only one.
        let (place, size) = (word(extension + 24)?, word(names.len() * 4)?);
        let head = [EXTENSION_MAGIC, 1, TAG_GLIBC_HWCAPS, 0, place, size];
        for number in head.into_iter().chain(names) {
            out.extend_from_slice(&number.to_le_bytes());
        }
    }
    Ok(out)
}

/// The paths that a cache lists for each soname, in its order. The new format can follow an old one,
/// as `ldconfig` before glibc 2.32 writes it. The file can be the user's own, so nothing is copied:
/// many entries can share one long string. A name or path too long to open is left out.
///
/// # Errors
///
/// Fails if `bytes` holds no new-format cache, or if its entries run past the end.
pub fn index(bytes: &[u8]) -> Result<HashMap<&[u8], Vec<&[u8]>>> {
    const NAME_MAX: usize = 255;
    const PATH_MAX: usize = 4096;
    let start = bytes.windows(MAGIC.len()).position(|at| at == MAGIC);
    // Its offsets count from its own header.
    let bytes = &bytes[start.context("not a new-format ld.so.cache")?..];
    let u32_at = |b: &[u8], o: usize| {
        let word = b.get(o..o + 4).and_then(|word| word.try_into().ok());
        word.map(|word| u32::from_le_bytes(word) as usize)
    };
    let cstr = |at: usize, max: usize| {
        let rest = bytes.get(at..)?;
        let end = rest.iter().take(max + 1).position(|&b| b == 0)?;
        Some(&rest[..end])
    };
    let table = u32_at(bytes, 20)
        .and_then(|n| n.checked_mul(ENTRY)?.checked_add(HEADER))
        .and_then(|end| bytes.get(HEADER..end))
        .context("truncated ld.so.cache")?;
    let mut paths: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
    for entry in table.as_chunks::<ENTRY>().0 {
        let name = u32_at(entry, 4).and_then(|at| cstr(at, NAME_MAX));
        let path = u32_at(entry, 8).and_then(|at| cstr(at, PATH_MAX));
        if let (Some(name), Some(path)) = (name, path) {
            let listed = paths.entry(name).or_default();
            if listed.last() != Some(&path) {
                listed.push(path);
            }
        }
    }
    Ok(paths)
}

/// Read back a new-format cache's entries. The tests compare a cache the host's `ldconfig`
/// wrote with ours, and the fuzz target reads back what `build` wrote.
///
/// # Errors
///
/// Fails if `bytes` is not a new-format cache, or if its header, an entry or a string runs past the end.
pub fn parse(bytes: &[u8]) -> Result<Vec<Entry>> {
    use anyhow::bail;
    let u32_at = |o: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(
            bytes.get(o..o + 4).context("truncated")?.try_into()?,
        ))
    };
    let cstr = |o: usize| -> Result<Vec<u8>> {
        let rest = bytes.get(o..).context("string out of range")?;
        let end = rest.iter().position(|&b| b == 0).context("unterminated")?;
        Ok(rest[..end].to_vec())
    };
    if !bytes.starts_with(MAGIC) {
        bail!("not a new-format ld.so.cache");
    }
    let n = u32_at(20)? as usize;
    // As in `index`: `rewrite` writes to the table.
    n.checked_mul(ENTRY)
        .and_then(|len| bytes.get(HEADER..len.checked_add(HEADER)?))
        .context("truncated ld.so.cache")?;
    (0..n)
        .map(|i| {
            let o = HEADER + i * ENTRY;
            let hwcap: [u8; 8] = bytes[o + 16..o + ENTRY].try_into()?;
            let level = is_level(hwcap).then(|| Level {
                name: level_name(bytes, u32_at(o + 16).unwrap_or(0) as usize)
                    .and_then(|at| cstr(at).ok())
                    .unwrap_or_default(),
                // The place of the highest bit of a 32-bit field.
                isa: hwcap[4].into(),
            });
            Ok(Entry {
                flags: u32_at(o)?.cast_signed(),
                soname: cstr(u32_at(o + 4)? as usize)?,
                path: cstr(u32_at(o + 8)? as usize)?,
                level,
            })
        })
        .collect()
}

// Where the extension of `cache` says that the level name with this `index` is.
fn level_name(cache: &[u8], index: usize) -> Option<usize> {
    let extension = u32_at(cache, 32).filter(|at| *at != 0)?;
    if u32_at(cache, extension)? != EXTENSION_MAGIC as usize {
        return None;
    }
    // The format has two tags, and ldconfig writes each once.
    let mut sections = (0..u32_at(cache, extension + 4)?.min(2)).map(|i| extension + 8 + i * 16);
    let names = sections.find(|at| u32_at(cache, *at) == Some(TAG_GLIBC_HWCAPS as usize))?;
    let (place, size) = (u32_at(cache, names + 8)?, u32_at(cache, names + 12)?);
    (index < size / 4).then(|| u32_at(cache, place + index * 4))?
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::{dso32_bytes, dso_bytes, required};
    use std::fs;
    use std::os::unix::fs::symlink;

    // A minimal 64-bit shared object: one PT_LOAD over the file, a PT_DYNAMIC with a string
    // table and an optional DT_SONAME. Enough for both ldconfig and goblin.
    fn tiny_dso(machine: u16, soname: Option<&str>) -> Vec<u8> {
        tiny_dso_bytes(machine, soname.map(str::as_bytes))
    }

    // `tiny_dso` with a DT_SONAME of any bytes.
    pub(crate) fn tiny_dso_bytes(machine: u16, soname: Option<&[u8]>) -> Vec<u8> {
        let mut strtab = vec![0u8];
        if let Some(s) = soname {
            strtab.extend_from_slice(s);
            strtab.push(0);
        }
        // DT_SONAME at string offset 1
        dso_bytes(machine, soname.map(|_| (14, 1)), strtab)
    }

    fn put(root: &Path, image: &str, bytes: &[u8]) {
        let at = root.join(image.trim_start_matches('/'));
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, bytes).unwrap();
    }

    fn link(root: &Path, image: &str, target: &str) {
        let at = root.join(image.trim_start_matches('/'));
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        symlink(target, at).unwrap();
    }

    const CONF: [&str; 3] = ["/lib64", "/opt/app/lib", "/usr/lib/x86_64-linux-gnu"];

    // A usrmerged root with the cases search_dir decides: a real name with no soname link, a
    // dev link, two versions of one soname, a link not named for its soname, no soname,
    // another arch, temporary and non-DSO names, and a system dir outside ld.so.conf.
    fn tree(root: &Path, machine: u16) {
        let other = if machine == EM_X86_64 {
            EM_AARCH64
        } else {
            EM_X86_64
        };
        let t = target(machine).unwrap().1;
        let dso = |s: Option<&str>| tiny_dso(machine, s);
        link(root, "/lib", "usr/lib");
        put(
            root,
            &format!("/usr/lib/{t}/libc.so.6"),
            &dso(Some("libc.so.6")),
        );
        put(
            root,
            &format!("/usr/lib/{t}/libz.so.1.3.1"),
            &dso(Some("libz.so.1")),
        );
        link(root, &format!("/usr/lib/{t}/libz.so"), "libz.so.1.3.1");
        put(root, "/lib64/ld-linux.so.2", &dso(Some("ld-linux.so.2")));
        put(root, "/opt/app/lib/libbar.so.9", &dso(Some("libbar.so.1")));
        put(root, "/opt/app/lib/libbar.so.10", &dso(Some("libbar.so.1")));
        put(root, "/opt/app/lib/libnoname.so", &dso(None));
        link(
            root,
            "/opt/app/lib/libalias.so.2",
            &format!("../../../usr/lib/{t}/libc.so.6"),
        );
        put(
            root,
            "/opt/app/lib/libforeign.so.1",
            &tiny_dso(other, Some("libforeign.so.1")),
        );
        put(
            root,
            "/opt/app/lib/libtmp.so.1.dpkg-new",
            &dso(Some("libtmp.so.1")),
        );
        put(root, "/opt/app/lib/notes.txt", b"not a library");
        fs::create_dir_all(root.join("opt/app/lib/libdir.so.d")).unwrap();
        put(root, "/usr/lib/libsys.so.1", &dso(Some("libsys.so.1")));
        put(root, "/usr/lib/libsys2.so.1", &dso(Some("libsys2.so.1")));
    }

    fn conf() -> Vec<PathBuf> {
        CONF.iter().map(PathBuf::from).collect()
    }

    fn links(root: &Path) -> Vec<(PathBuf, PathBuf)> {
        let mut out = Vec::new();
        let mut todo = vec![root.to_path_buf()];
        while let Some(dir) = todo.pop() {
            for e in fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                let ft = fs::symlink_metadata(&p).unwrap().file_type();
                if ft.is_symlink() {
                    out.push((
                        p.strip_prefix(root).unwrap().into(),
                        fs::read_link(&p).unwrap(),
                    ));
                } else if ft.is_dir() {
                    todo.push(p);
                }
            }
        }
        out.sort();
        out
    }

    fn shown(entries: &[Entry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| {
                format!(
                    "{} {:#06x} {}",
                    String::from_utf8_lossy(&e.soname),
                    e.flags,
                    String::from_utf8_lossy(&e.path)
                )
            })
            .collect()
    }

    // What glibc 2.39's ldconfig (Ubuntu 24.04) writes for `tree` on x86_64, read back with
    // `parse`. The pinned golden: it does not move with the CI image's glibc.
    const GOLDEN: [&str; 9] = [
        "libz.so.1 0x0303 /usr/lib/x86_64-linux-gnu/libz.so.1",
        "libz.so 0x0303 /usr/lib/x86_64-linux-gnu/libz.so",
        "libsys2.so.1 0x0303 /lib/libsys2.so.1",
        "libsys.so.1 0x0303 /lib/libsys.so.1",
        "libnoname.so 0x0303 /opt/app/lib/libnoname.so",
        "libc.so.6 0x0303 /opt/app/lib/libc.so.6",
        "libc.so.6 0x0303 /usr/lib/x86_64-linux-gnu/libc.so.6",
        "libbar.so.1 0x0303 /opt/app/lib/libbar.so.1",
        "ld-linux.so.2 0x0303 /lib64/ld-linux.so.2",
    ];

    #[test]
    fn scan_matches_the_pinned_glibc_golden() {
        let tmp = tempfile::tempdir().unwrap();
        tree(tmp.path(), EM_X86_64);
        let entries = scan(tmp.path(), &conf(), EM_X86_64).unwrap();
        assert_eq!(shown(&entries), GOLDEN);
        // The newer of two names for one soname gets the soname link.
        let lib = tmp.path().join("opt/app/lib");
        assert_eq!(
            fs::read_link(lib.join("libbar.so.1")).unwrap(),
            Path::new("libbar.so.10")
        );
        assert_eq!(
            fs::read_link(lib.join("libc.so.6")).unwrap(),
            Path::new("libalias.so.2")
        );
    }

    pub(crate) fn host_ldconfig() -> Option<&'static str> {
        ["ldconfig", "/usr/sbin/ldconfig", "/sbin/ldconfig"]
            .into_iter()
            .find(|p| {
                std::process::Command::new(p)
                    .arg("--version")
                    .output()
                    .is_ok()
            })
    }

    // R4's oracle: the host's own ldconfig on the same tree gives the same entries, in the
    // same order, and makes the same links.
    #[test]
    fn scan_matches_the_host_ldconfig_on_a_host_arch_tree() {
        if crate::resolver::host_machine() != EM_X86_64 {
            crate::test_support::skip_optional("the tree is laid out for an x86_64 host");
            return;
        }
        let ldconfig = required!(host_ldconfig(), "ldconfig is not installed");
        let theirs = tempfile::tempdir().unwrap();
        let ours = tempfile::tempdir().unwrap();
        tree(theirs.path(), EM_X86_64);
        tree(ours.path(), EM_X86_64);
        put(
            theirs.path(),
            "/etc/ld.so.conf",
            (CONF.join("\n") + "\n").as_bytes(),
        );
        let out = std::process::Command::new(ldconfig)
            .arg("-r")
            .arg(theirs.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let host = parse(&fs::read(theirs.path().join("etc/ld.so.cache")).unwrap()).unwrap();

        let entries = scan(ours.path(), &conf(), EM_X86_64).unwrap();
        assert_eq!(shown(&entries), shown(&host));
        assert_eq!(links(ours.path()), links(theirs.path()));
    }

    // A pack makes the soname links itself, then runs `ldconfig -X`. That gives the links and the
    // cache of a plain `ldconfig` run, but for the type of a soname that two ABIs share. One link here
    // leads to its library over another link.
    #[test]
    fn link_sonames_and_ldconfig_x_match_a_plain_ldconfig_run() {
        if crate::resolver::host_machine() != EM_X86_64 {
            crate::test_support::skip_optional("the tree is laid out for an x86_64 host");
            return;
        }
        let ldconfig = required!(host_ldconfig(), "ldconfig is not installed");
        let theirs = tempfile::tempdir().unwrap();
        let ours = tempfile::tempdir().unwrap();
        for root in [theirs.path(), ours.path()] {
            tree(root, EM_X86_64);
            let dso = tiny_dso(EM_X86_64, Some("libchain.so.1"));
            put(root, "/opt/app/lib/libchain.so.1.2.3", &dso);
            link(root, "/opt/app/lib/libchain.so.1.2", "libchain.so.1.2.3");
            link(root, "/opt/app/lib/libchain.so.1", "libchain.so.1.2");
            // Made first, with the file it leads to, so that no file system lists only these first.
            link(root, "/opt/app/lib/libboth.so.1", "libboth.so.1.1");
            // ldconfig takes a library of each x86 ABI, by its version, and no other machine's.
            for (name, dso) in [
                ("libsmall.so.1.0", dso32_bytes(EM_386, "libsmall.so.1")),
                ("libx32.so.1.0", dso32_bytes(EM_X86_64, "libx32.so.1")),
                ("libboth.so.1.1", dso32_bytes(EM_386, "libboth.so.1")),
                ("libboth.so.1.0", tiny_dso(EM_X86_64, Some("libboth.so.1"))),
                ("libodd.so.1.0", tiny_dso(EM_386, Some("libodd.so.1"))),
                ("libmix.so.1.0", tiny_dso(EM_X86_64, Some("libmix.so.1"))),
                ("libmix.so.1.1", tiny_dso(EM_AARCH64, Some("libmix.so.1"))),
            ] {
                put(root, &format!("/opt/app/lib/{name}"), &dso);
            }
            // Too long for a file name: no link, and no error.
            let long = format!("lib{}.so.1", "x".repeat(300));
            put(
                root,
                "/opt/app/lib/liblong.so.1",
                &tiny_dso(EM_X86_64, Some(&long)),
            );
            put(root, "/etc/ld.so.conf", (CONF.join("\n") + "\n").as_bytes());
        }
        let before = links(ours.path());
        let found = link_sonames(ours.path(), &conf(), EM_X86_64).unwrap();
        assert!(found.mixed);
        assert_ne!(links(ours.path()), before);
        let small = ours.path().join("opt/app/lib/libsmall.so.1");
        assert_eq!(fs::read_link(small).unwrap(), Path::new("libsmall.so.1.0"));
        for (root, flags) in [(theirs.path(), &[][..]), (ours.path(), &["-X"][..])] {
            let out = std::process::Command::new(ldconfig)
                .arg("-r")
                .arg(root)
                .args(flags)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
        assert_eq!(links(ours.path()), links(theirs.path()));
        // For two ABIs with one soname, ldconfig records the type of the first entry in the directory,
        // with `-X` too, so `rewrite` corrects ours: the link leads to the 32-bit library.
        let at = ours.path().join("etc/ld.so.cache");
        let mut bytes = fs::read(&at).unwrap();
        rewrite(
            &mut bytes,
            &found.entries,
            crate::resolver::host_machine(),
            true,
        )
        .unwrap();
        fs::write(&at, &bytes).unwrap();
        let both = "libboth.so.1 0x0003 /opt/app/lib/libboth.so.1".to_string();
        assert!(shown(&parse(&bytes).unwrap()).contains(&both));
        let cache = |root: &Path| {
            let bytes = fs::read(root.join("etc/ld.so.cache")).unwrap();
            let mut entries = shown(&parse(&bytes).unwrap());
            let all = entries.len();
            entries.retain(|entry| !entry.starts_with("libboth.so.1 "));
            assert_eq!(entries.len(), all - 1);
            entries
        };
        assert_eq!(cache(ours.path()), cache(theirs.path()));
    }

    // The names of a cache that `pack --sysroot` writes, against those of `ldconfig -X` on the same tree.
    #[test]
    fn link_sonames_lists_the_names_of_ldconfig_but_for_a_file_that_is_no_library() {
        if crate::resolver::host_machine() != EM_X86_64 {
            crate::test_support::skip_optional("the tree is laid out for an x86_64 host");
            return;
        }
        let ldconfig = required!(host_ldconfig(), "ldconfig is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let wide = |soname: &str| tiny_dso(EM_X86_64, Some(soname));
        for (name, bytes) in [
            // A file that ldconfig does not read holds the soname, by its name or its ending.
            ("libreal.so", wide("plugin.so")),
            ("plugin.so", wide("plugin.so")),
            ("libtmp.so.1.0", wide("libtmp.so.1.dpkg-new")),
            ("libtmp.so.1.dpkg-new", wide("libtmp.so.1.dpkg-new")),
            ("libother.so.1.0", wide("other")),
            ("other", dso32_bytes(EM_386, "other")),
            ("libtext.so.1.0", wide("libtext.so.1")),
            ("libtext.so.1", b"no library".to_vec()),
            // A directory holds it.
            ("libdir.so.1.0", wide("libdir.so.1")),
            ("libdir.so.1/x", Vec::new()),
            ("libnone.so", tiny_dso(EM_X86_64, None)),
            ("ld.so.9", wide("ld.so.9")),
            ("libswap.so.1", wide("libswap.so.2")),
            ("libswap.so.2", wide("libswap.so.1")),
            ("libarm.so.1", tiny_dso(EM_AARCH64, Some("libarm.so.1"))),
            ("unread.so", wide("unread.so")),
        ] {
            put(root, &format!("/a/{name}"), &bytes);
        }
        link(root, "/a/libdev.so", "libreal.so");
        link(root, "/a/libnone.so.1", "libnone.so");
        link(root, "/a/libgone.so.1", "libgone.so.1.0");
        put(root, "/etc/ld.so.conf", b"/a\n");
        let found = link_sonames(root, &["/a".into()], EM_X86_64).unwrap();
        let out = std::process::Command::new(ldconfig)
            .args(["-X", "-r"])
            .arg(root)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let names = |entries: &[Entry]| -> BTreeSet<String> {
            let lossy = |e: &Entry| String::from_utf8_lossy(&e.path).into_owned();
            entries.iter().filter(|e| e.flags != 0).map(lossy).collect()
        };
        let mut theirs = names(&parse(&fs::read(root.join("etc/ld.so.cache")).unwrap()).unwrap());
        assert!(theirs.remove("/a/libtext.so.1"));
        assert!(theirs.contains("/a/plugin.so"));
        assert_eq!(names(&found.entries), theirs);
    }

    fn entry(soname: &str, dir: &str, flags: i32) -> Entry {
        Entry {
            soname: soname.into(),
            path: format!("{dir}/{soname}").into(),
            flags,
            level: None,
        }
    }

    // `dso` with a property note that holds `properties`: each type with its bytes.
    fn with_properties(mut dso: Vec<u8>, properties: &[(u32, &[u8])]) -> Vec<u8> {
        let mut note = Vec::new();
        for (kind, data) in properties {
            note.extend(kind.to_le_bytes());
            note.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
            note.extend_from_slice(data);
            note.resize(note.len().next_multiple_of(8), 0);
        }
        let size = u32::try_from(note.len()).unwrap();
        // A note of another kind comes first.
        let words = [[4, 3, 1], [4, size, 5]].map(|words: [u32; 3]| words.map(u32::to_le_bytes));
        let [other, own] = words.map(|words| [words.as_flattened(), b"GNU\0"].concat());
        let note = [&other[..], b"abc\0\0\0\0\0", &own, &note].concat();
        dso.resize(dso.len().next_multiple_of(8), 0);
        let (at, size) = (dso.len() as u64, note.len() as u64);
        dso.extend(note);
        // The two program headers again, and the one of the note.
        let table = dso.len() as u64;
        dso.extend_from_within(64..64 + 2 * 56);
        dso.extend([PT_GNU_PROPERTY, 4].map(u32::to_le_bytes).as_flattened());
        dso.extend(
            [at, at, at, size, size, 8]
                .map(u64::to_le_bytes)
                .as_flattened(),
        );
        dso[32..40].copy_from_slice(&table.to_le_bytes());
        dso[56..58].copy_from_slice(&3u16.to_le_bytes());
        dso
    }

    const ISA_1_NEEDED: u32 = 0xc000_8002;

    fn for_isa(soname: &str, needed: u32) -> Vec<u8> {
        let needed = needed.to_le_bytes();
        with_properties(
            tiny_dso(EM_X86_64, Some(soname)),
            &[(ISA_1_NEEDED, &needed)],
        )
    }

    #[test]
    fn the_isa_level_is_the_highest_bit_that_the_property_note_needs() {
        let plain = || tiny_dso(EM_X86_64, None);
        let level = |bytes: &[u8]| isa_level(bytes, &Elf::parse(bytes).unwrap());
        let v3 = &4u32.to_le_bytes()[..];
        for (properties, want) in [
            (&[(ISA_1_NEEDED, v3)][..], 2),
            (&[(ISA_1_NEEDED, &[0xf, 0, 0, 0])], 3),
            (&[(ISA_1_NEEDED, &[0, 0, 0, 0x80])], 31),
            (&[(ISA_1_NEEDED, &[0; 4])], 0),
            // One of another length, and properties before it: in order, and not.
            (&[(ISA_1_NEEDED, &[4, 0, 0, 0, 0, 0, 0, 0])], 0),
            (&[(0xc000_0002, &[3, 0, 0, 0]), (ISA_1_NEEDED, v3)], 2),
            (&[(2, &[]), (1, &[]), (ISA_1_NEEDED, v3)], 0),
            (&[(0xc001_0002, &[1, 0, 0, 0]), (ISA_1_NEEDED, v3)], 0),
            (&[], 0),
        ] {
            let bytes = with_properties(plain(), properties);
            assert_eq!(level(&bytes), want, "{properties:?}");
            // A cut note is no panic.
            let note = plain().len()..bytes.len() - 3 * 56;
            for cut in note {
                let mut short = bytes.clone();
                let size = bytes.len() - 16;
                short[size - 8..size]
                    .copy_from_slice(&((cut - plain().len()) as u64).to_le_bytes());
                assert!(level(&short) <= want);
            }
        }
        assert_eq!(level(&plain()), 0);
        // Another architecture has no such level.
        let arm = with_properties(tiny_dso(EM_AARCH64, None), &[(ISA_1_NEEDED, v3)]);
        assert_eq!(level(&arm), 0);
    }

    // Libraries in the `glibc-hwcaps` directories `a` and `z`, and the directories of `ld.so.conf`.
    fn level_tree(root: &Path, a: &str, z: &str) -> [PathBuf; 3] {
        let wide = |soname: &str| tiny_dso(EM_X86_64, Some(soname));
        for (at, bytes) in [
            ("/opt/a/libv.so.1".into(), wide("libv.so.1")),
            ("/opt/z/libv.so.1".into(), wide("libv.so.1")),
            (format!("{a}/x86-64-v3/libv.so.1.2"), wide("libv.so.1")),
            // The newer file counts, with its own ISA level.
            (
                format!("{a}/x86-64-v3/libv.so.1.10"),
                for_isa("libv.so.1", 7),
            ),
            // Read after the older one.
            (format!("{a}/x86-64-v3/libr.so.1.1"), wide("libr.so.1")),
            (
                format!("{a}/x86-64-v3/libr.so.1.2"),
                for_isa("libr.so.1", 7),
            ),
            (format!("{a}/x86-64-v4/libv.so.1"), for_isa("libv.so.1", 15)),
            (format!("{z}/x86-64-v3/libv.so.1"), wide("libv.so.1")),
            (format!("{a}/none/libonly.so"), tiny_dso(EM_X86_64, None)),
            (
                format!("{a}/none/libsmall.so.1"),
                dso32_bytes(EM_386, "libs.so.1"),
            ),
            (format!("{a}/none/libarm.so.1"), tiny_dso(EM_AARCH64, None)),
            // ldconfig does not read this name of a file, but that of a link to it.
            (format!("{a}/none/plugin.so"), wide("plugin.so.2")),
            // Listed before the directory that holds it.
            (format!("{z}/x86-64-v2/libv.so.1.0"), wide("libv.so.1")),
            // Not listed.
            ("/opt/store/libstore.so.1.0".into(), wide("libstore.so.1")),
            (format!("{a}/.hidden/libh.so.1"), wide("libh.so.1")),
            (format!("{a}/a:b/libh.so.1"), wide("libh.so.1")),
            (format!("{a}/libfile.so"), wide("libfile.so")),
            (
                "/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v2/libsys.so.1".into(),
                wide("libsys.so.1"),
            ),
        ] {
            put(root, &at, &bytes);
        }
        link(root, "/lib", "usr/lib");
        link(root, &format!("{a}/store"), "../../store");
        link(root, &format!("{a}/gone"), "../../gone");
        link(root, &format!("{a}/none/extra"), "plugin.so");
        link(root, &format!("{a}/x86-64-v3/libv.so"), "libv.so.1.10");
        link(
            root,
            &format!("{z}/x86-64-v3/libbase.so"),
            "../../libv.so.1",
        );
        let conf = [&format!("{z}/x86-64-v2"), "/opt/a", "/opt/z"].map(PathBuf::from);
        let lines = conf.iter().map(|dir| format!("{}\n", dir.display()));
        put(
            root,
            "/etc/ld.so.conf",
            lines.collect::<String>().as_bytes(),
        );
        conf
    }

    // For the libraries in `glibc-hwcaps` directories: the entries, their marks and their order are those
    // of the host's ldconfig, which also reads them back alike.
    #[test]
    fn scan_levels_matches_the_ldconfig_of_the_host() {
        if crate::resolver::host_machine() != EM_X86_64 {
            crate::test_support::skip_optional("the tree is laid out for an x86_64 host");
            return;
        }
        let ldconfig = required!(host_ldconfig(), "ldconfig is not installed");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (a, z) = ("/opt/a/glibc-hwcaps", "/opt/z/glibc-hwcaps");
        let conf = level_tree(root, a, z);
        link_sonames(root, &conf, EM_X86_64).unwrap();
        let before = links(root);
        let entries = scan_levels(root, &conf, EM_X86_64).unwrap();
        let ours = encode(&entries).unwrap();
        assert_eq!(parse(&ours).unwrap(), entries);
        put(root, "/ours", &ours);
        let run = |args: &[&str]| {
            let out = std::process::Command::new(ldconfig).args(args).output();
            let out = out.unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let at = |name: &str| root.join(name).to_str().unwrap().to_owned();
        run(&["-X", "-c", "new", "-r", root.to_str().unwrap()]);
        assert_eq!(links(root), before);
        let theirs = fs::read(at("etc/ld.so.cache")).unwrap();
        assert_eq!(entries, parse(&theirs).unwrap());
        // Each but the first line, with the file, and the last one, with the version.
        let listed = |name: &str| {
            let text = run(&["-p", "-C", &at(name)]);
            let lines = text.lines().filter(|line| line.contains(" => "));
            lines.map(str::to_owned).collect::<Vec<_>>()
        };
        assert_eq!(listed("ours"), listed("etc/ld.so.cache"));
        assert_eq!(listed("ours").len(), entries.len());

        let of = |soname: &str| -> Vec<String> {
            let of = entries.iter().filter(|e| e.soname == soname.as_bytes());
            of.map(|e| {
                let level = e.level.as_ref().map(|level| {
                    let name = String::from_utf8_lossy(&level.name);
                    format!(" {name} {}", level.isa)
                });
                String::from_utf8_lossy(&e.path).into_owned() + &level.unwrap_or_default()
            })
            .collect()
        };
        let want = [
            format!("{a}/x86-64-v3/libv.so.1.10 x86-64-v3 2"),
            format!("{z}/x86-64-v3/libv.so.1 x86-64-v3 0"),
            format!("{a}/x86-64-v4/libv.so.1 x86-64-v4 3"),
            format!("{z}/x86-64-v2/libv.so.1"),
            "/opt/a/libv.so.1".into(),
            "/opt/z/libv.so.1".into(),
        ];
        assert_eq!(of("libv.so.1"), want);
        let newer = format!("{a}/x86-64-v3/libr.so.1.2 x86-64-v3 2");
        assert_eq!(of("libr.so.1"), [newer]);
        assert_eq!(of("plugin.so.2"), [format!("{a}/none/extra none 0")]);
        assert_eq!(
            of("libstore.so.1"),
            [format!("{a}/store/libstore.so.1.0 store 0")]
        );
        assert_eq!(of("libh.so.1"), Vec::<String>::new());
    }

    // A cache can name a level in a way that leads nowhere: the entry has one, with no name.
    #[test]
    fn parse_reads_an_entry_whose_level_name_is_not_there() {
        let name = b"x86-64-v2".to_vec();
        let level = Some(Level { name, isa: 1 });
        let marked = Entry {
            level,
            ..entry("liba.so", "/a", 0x0303)
        };
        let whole = encode(&[marked.clone(), entry("liba.so", "/b", 0x0303)]).unwrap();
        assert_eq!(parse(&whole).unwrap()[0], marked);
        let extension = u32_at(&whole, 32).unwrap();
        assert_eq!(extension % 4, 0);
        // The magic, the number of sections, the tag, the place, the size, the index and the name's place.
        for at in [0, 4, 8, 16, 20, 24].map(|at| extension + at) {
            let mut cache = whole.clone();
            let value = if at == extension + 20 {
                0
            } else {
                0xffff_fff0u32
            };
            cache[at..at + 4].copy_from_slice(&value.to_le_bytes());
            let entries = parse(&cache).unwrap();
            let named = at == extension + 4;
            let level = entries[0].level.as_ref().unwrap();
            assert_eq!(level.name.is_empty(), !named, "{at}");
            assert_eq!(entries[1].level, None);
        }
        for cut in extension..whole.len() {
            let entries = parse(&whole[..cut]).unwrap();
            assert_eq!(entries[0].level.as_ref().unwrap().name, b"", "{cut}");
        }
    }

    // Whatever types ldconfig recorded, and the order that they gave the entries, the cache is one.
    // An entry that the scan does not know keeps its type.
    #[test]
    fn rewrite_gives_one_cache_for_any_recorded_type() {
        let want = [
            entry("libz.so.1", "/unknown", 0x0803),
            entry("libz.so.1", "/b", 0x0303),
            entry("libz.so.1", "/a", 0x0303),
            entry("libz.so.1", "/c", 0x0003),
            entry("liba.so.1", "/a", 0x0003),
        ];
        // The directories are searched in this order, not by name.
        let found = [&want[1], &want[2], &want[3], &want[4]].map(Entry::clone);
        for recorded in 0..16 {
            let mut written = want.clone();
            for (bit, e) in written[1..].iter_mut().enumerate() {
                e.flags = if recorded >> bit & 1 == 0 {
                    0x0303
                } else {
                    0x0003
                };
            }
            written.sort_by(|a, b| b.soname.cmp(&a.soname).then(b.flags.cmp(&a.flags)));
            let mut cache = encode(&written).unwrap();
            rewrite(&mut cache, &found, EM_X86_64, true).unwrap();
            assert_eq!(parse(&cache).unwrap(), want, "{recorded}");
            // The bytes too, and they are those of `encode`.
            assert_eq!(cache, encode(&want).unwrap(), "{recorded}");
            // A cache with an extension keeps all that follows the table.
            let mut cache = encode(&written).unwrap();
            let end = u32::try_from(cache.len()).unwrap();
            cache[32..36].copy_from_slice(&end.to_le_bytes());
            cache.extend_from_slice(b"an extension");
            let rest = cache[HEADER + want.len() * ENTRY..].to_vec();
            let header = cache[..HEADER].to_vec();
            rewrite(&mut cache, &found, EM_X86_64, true).unwrap();
            assert_eq!(parse(&cache).unwrap(), want, "{recorded}");
            assert_eq!(cache[..HEADER], header);
            assert_eq!(cache[HEADER + want.len() * ENTRY..], rest);
        }
        assert!(rewrite(&mut b"ld.so-1.7.0".to_vec(), &found, EM_X86_64, true).is_err());
    }

    // For a host whose types the scan does not tell apart, the order changes and the types stay.
    #[test]
    fn rewrite_without_types_keeps_those_that_ldconfig_recorded() {
        let names = ["libq0.so", "libq3000000000.so", "libq1500000000.so"];
        let want = names.map(|name| entry(name, "/a", 0x1003));
        let found = names.map(|name| entry(name, "/a", 0x0003));
        let mut cache = encode(&[&want[2], &want[0], &want[1]].map(Entry::clone)).unwrap();
        rewrite(&mut cache, &found, EM_X86_64, false).unwrap();
        let written = parse(&cache).unwrap();
        assert!(all_found(&written), "{written:?}");
        assert!(want.iter().all(|e| written.contains(e)), "{written:?}");
    }

    // The steps in the order of a pack: the wish moves `/b` first, and the recorded types do not count.
    #[test]
    fn host_cache_leads_to_the_wished_copy_with_the_type_of_its_file() {
        let tmp = tempfile::tempdir().unwrap();
        for at in ["/a/libz.so.1", "/b/libz.so.1.2"] {
            put(tmp.path(), at, &tiny_dso(EM_X86_64, Some("libz.so.1")));
        }
        let dirs = ["/a", "/b"].map(PathBuf::from);
        let wishes = [("libz.so.1", Path::new("/b"))];
        let made = host_cache(
            tmp.path(),
            &dirs,
            EM_X86_64,
            &wishes,
            &[0x0003, 0x0803],
            |c| c,
        )
        .unwrap();
        assert_eq!(made.order, ["/b", "/a"].map(PathBuf::from));
        let want = ["/b", "/a"].map(|dir| entry("libz.so.1", dir, 0x0303));
        assert_eq!(made.entries, want);
        assert_eq!(parse(&made.cache).unwrap(), want);
        assert_eq!(parse(&made.own).unwrap(), want);
    }

    // The byte 0xe9 sorts after the letters for a loader on arm64 and before them on x86_64, which gives
    // these names another number of copies. Both sorts must be for the machine, on any host.
    #[test]
    fn host_cache_sorts_the_names_for_the_machine() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a");
        fs::create_dir(&dir).unwrap();
        let names = [
            &b"libn0.so"[..],
            b"libn1500000000.so",
            b"libn3000000000.so",
            b"liba.so",
            b"lib\xe9.so",
        ];
        for machine in [EM_AARCH64, EM_X86_64] {
            for name in names {
                let file = dir.join(std::ffi::OsStr::from_bytes(name));
                fs::write(file, tiny_dso(machine, None)).unwrap();
            }
            let made = host_cache(tmp.path(), &["/a".into()], machine, &[], &[3], |c| c).unwrap();
            assert_eq!(parse(&made.cache).unwrap(), made.entries);
            assert_eq!(missed(&made.cache, machine, |_, _| false), BTreeMap::new());
        }
    }

    // A file that holds the soname's name stays, so the path leads to it and not to the newer library.
    // The loader refuses a file of another type, so such an entry would only hide the next one.
    #[test]
    fn a_name_held_by_a_file_of_another_type_gets_no_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "/a/libz.so.1", &dso32_bytes(EM_386, "libz.so.1"));
        for at in ["/a/libz.so.1.2", "/b/libz.so.1"] {
            put(root, at, &tiny_dso(EM_X86_64, Some("libz.so.1")));
        }
        let conf = ["/a", "/b"].map(PathBuf::from);
        let entries = scan(root, &conf, EM_X86_64).unwrap();
        assert_eq!(entries, [entry("libz.so.1", "/b", 0x0303)]);
        // The host's ldconfig writes that entry, so it gets the type of the file.
        let found = link_sonames(root, &conf, EM_X86_64).unwrap();
        assert!(found.mixed);
        assert_eq!(found.entries[0], entry("libz.so.1", "/a", 0x0003));
    }

    // ldconfig lists `plugin.so` for the soname of `libreal.so`, though it reads no file of that name.
    #[test]
    fn a_soname_held_by_a_library_that_ldconfig_does_not_read_gets_the_type_of_that_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let conf = [PathBuf::from("/a")];
        let dso = tiny_dso(EM_X86_64, Some("plugin.so"));
        put(root, "/a/libreal.so", &dso);
        put(root, "/a/plugin.so", &dso);
        let want = [entry("plugin.so", "/a", 0x0303)];
        assert_eq!(scan(root, &conf, EM_X86_64).unwrap(), want);
        let found = link_sonames(root, &conf, EM_X86_64).unwrap();
        assert_eq!(found.entries, want);
        assert!(!found.mixed);

        put(root, "/a/plugin.so", &dso32_bytes(EM_386, "plugin.so"));
        assert_eq!(scan(root, &conf, EM_X86_64).unwrap(), []);
        let found = link_sonames(root, &conf, EM_X86_64).unwrap();
        assert_eq!(found.entries, [entry("plugin.so", "/a", 0x0003)]);
        assert!(found.mixed);
    }

    #[test]
    fn search_order_puts_the_directory_of_each_resolved_copy_first() {
        let dirs = ["/lib64", "/opt/lib", "/usr/lib", "/zz"].map(PathBuf::from);
        let both = |dirs: &[&str]| -> Vec<Entry> {
            let sonames = dirs.iter().map(|dir| entry("libz.so.1", dir, 0x0303));
            sonames
                .chain([entry("libc.so.6", "/usr/lib", 0x0303)])
                .collect()
        };
        let order = |entries: &[Entry], wishes: &[(&str, &str)]| {
            let wishes = wishes.iter().map(|(s, dir)| (*s, Path::new(dir)));
            let order = search_order(&dirs, entries, EM_X86_64, wishes);
            order
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let sorted = "/lib64 /opt/lib /usr/lib /zz";
        // One copy, or one that is first already: nothing moves.
        assert_eq!(
            order(&both(&["/opt/lib"]), &[("libz.so.1", "/opt/lib")]),
            sorted
        );
        let two = both(&["/opt/lib", "/usr/lib"]);
        assert_eq!(order(&two, &[("libz.so.1", "/opt/lib")]), sorted);
        // No program takes the name from the cache.
        assert_eq!(order(&two, &[]), sorted);
        let moved = "/lib64 /usr/lib /opt/lib /zz";
        assert_eq!(order(&two, &[("libz.so.1", "/usr/lib")]), moved);
        let three = both(&["/opt/lib", "/usr/lib", "/zz"]);
        assert_eq!(
            order(&three, &[("libz.so.1", "/zz")]),
            "/lib64 /zz /opt/lib /usr/lib"
        );
        // The first of two wishes for one soname counts, and a directory with no copy is none.
        let wishes = [
            ("libz.so.1", "/lib64"),
            ("libz.so.1", "/zz"),
            ("libz.so.1", "/usr/lib"),
        ];
        assert_eq!(order(&three, &wishes), "/lib64 /zz /opt/lib /usr/lib");
        // Two sonames that want opposite orders: the first one gets it.
        let mut crossed = two.clone();
        crossed.extend(["/opt/lib", "/usr/lib"].map(|dir| entry("libq.so.1", dir, 0x0303)));
        let wishes = [("libq.so.1", "/usr/lib"), ("libz.so.1", "/opt/lib")];
        assert_eq!(order(&crossed, &wishes), moved);
        // Two orders that fit together through a third directory.
        let chain = [
            entry("libq.so.1", "/zz", 0x0303),
            entry("libq.so.1", "/usr/lib", 0x0303),
            entry("libz.so.1", "/usr/lib", 0x0303),
            entry("libz.so.1", "/opt/lib", 0x0303),
        ];
        let wishes = [("libz.so.1", "/usr/lib"), ("libq.so.1", "/zz")];
        assert_eq!(order(&chain, &wishes), "/lib64 /zz /usr/lib /opt/lib");
        // The loader passes over a copy of another type, so it does not compete.
        let types = [
            entry("libz.so.1", "/opt/lib", 0x0003),
            entry("libz.so.1", "/usr/lib", 0x0303),
        ];
        assert_eq!(order(&types, &[("libz.so.1", "/usr/lib")]), sorted);
    }

    // Each directory must go before the one that sorts before it, so the order turns around, whichever
    // wish comes first. The last wish would close the circle.
    #[test]
    fn search_order_follows_a_long_chain_of_wishes() {
        const DIRS: usize = 2000;
        let dirs: Vec<_> = (0..DIRS).map(|i| format!("/{i:04}")).collect();
        let paths: Vec<_> = dirs.iter().map(PathBuf::from).collect();
        let sonames: Vec<_> = (0..DIRS).map(|i| format!("lib{i}.so.1")).collect();
        let both = |i: usize| [i, (i + 1) % DIRS].map(|at| entry(&sonames[i], &dirs[at], 0x0303));
        let entries: Vec<_> = (0..DIRS).flat_map(both).collect();
        let wish = |i: usize| (&sonames[i][..], paths[(i + 1) % DIRS].as_path());
        let turned: Vec<_> = paths.iter().rev().cloned().collect();
        let (up, last) = (0..DIRS - 1, DIRS - 1);
        let order = |wishes: Vec<usize>| {
            search_order(&paths, &entries, EM_X86_64, wishes.into_iter().map(wish))
        };
        assert_eq!(order(up.clone().chain([last]).collect()), turned);
        assert_eq!(order(up.rev().chain([last]).collect()), turned);
    }

    // The ldconfig of another host writes types that this scan does not know, so they must stay.
    #[test]
    fn only_a_scan_for_a_known_host_corrects_the_types_of_ldconfig() {
        let other = goblin::elf::header::EM_NONE;
        for (machine, mixed) in [(EM_X86_64, true), (EM_AARCH64, true), (other, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            put(root, "/a/libz.so.1", b"\x7fELF of another kind");
            put(
                root,
                "/a/libz.so.1.2",
                &tiny_dso(machine, Some("libz.so.1")),
            );
            put(root, "/a/libq.so.1", &tiny_dso(machine, Some("libq.so.1")));
            let scan = link_sonames(root, &["/a".into()], machine).unwrap();
            assert_eq!(scan.mixed, mixed, "{machine}");
        }
    }

    // The types that the ldconfig of arm64 records: it reads the class and the 32-bit Arm ABI, and no
    // machine.
    #[test]
    fn a_scan_for_arm64_gives_the_types_of_its_ldconfig() {
        use goblin::elf::header::{EM_ARM, EM_RISCV};
        let arm = |e_flags: u32| {
            let mut bytes = dso32_bytes(EM_ARM, "libz.so.1");
            bytes[36..40].copy_from_slice(&e_flags.to_le_bytes());
            bytes
        };
        for (bytes, flags) in [
            (tiny_dso(EM_AARCH64, Some("libz.so.1")), 0x0a03),
            (tiny_dso(EM_RISCV, Some("libz.so.1")), 0x0a03),
            (arm(0x0500_0400), 0x0903),
            (arm(0x0500_0200), 0x0b03),
            (arm(0x0500_0000), 0x0003),
            (arm(0x0400_0400), 0x0003),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            put(tmp.path(), "/a/libz.so.1.0", &bytes);
            let scan = link_sonames(tmp.path(), &["/a".into()], EM_AARCH64).unwrap();
            assert_eq!(scan.entries, [entry("libz.so.1", "/a", flags)]);
            assert!(!scan.mixed);
        }
    }

    // On an arm64 host, a soname that a 32-bit and a 64-bit library share gets the type of the file that
    // its link leads to, whatever type ldconfig recorded, and only the 64-bit copy counts for the order.
    #[test]
    fn an_arm64_soname_of_two_types_gets_the_type_of_its_file() {
        let wide = tiny_dso(EM_AARCH64, Some("libz.so.1"));
        let narrow = dso32_bytes(goblin::elf::header::EM_ARM, "libz.so.1");
        for (old, new, flags) in [(&wide, &narrow, 0x0003), (&narrow, &wide, 0x0a03)] {
            let tmp = tempfile::tempdir().unwrap();
            put(tmp.path(), "/a/libz.so.1.0", old);
            put(tmp.path(), "/a/libz.so.1.2", new);
            put(tmp.path(), "/b/libz.so.1", &wide);
            let dirs = ["/a", "/b"].map(PathBuf::from);
            assert!(link_sonames(tmp.path(), &dirs, EM_AARCH64).unwrap().mixed);
            for types in [[0x0003, 0x0a03], [0x0a03, 0x0003], [0x0a03, 0x0a03]] {
                let wishes = [("libz.so.1", Path::new("/b"))];
                let made =
                    host_cache(tmp.path(), &dirs, EM_AARCH64, &wishes, &types, |c| c).unwrap();
                let (a, b) = (
                    entry("libz.so.1", "/a", flags),
                    entry("libz.so.1", "/b", 0x0a03),
                );
                assert_eq!(parse(&made.cache).unwrap(), [b, a]);
                let moved = flags == 0x0a03;
                assert_eq!(made.order[0], Path::new(if moved { "/b" } else { "/a" }));
            }
        }
    }

    #[test]
    fn reorder_gives_the_entries_of_a_scan_in_the_new_order() {
        let tmp = tempfile::tempdir().unwrap();
        // ldconfig's order takes `libq.so.1` and `libq.so.01` for one name.
        for dir in ["/a", "/b", "/usr/lib"] {
            for soname in ["libq.so.01", "libq.so.1", "libz.so.1"] {
                let bytes = tiny_dso(EM_AARCH64, Some(soname));
                put(tmp.path(), &format!("{dir}/{soname}"), &bytes);
            }
        }
        let scan = |dirs: &[PathBuf]| scan(tmp.path(), dirs, EM_AARCH64).unwrap();
        let mut entries = scan(&["/a", "/b"].map(PathBuf::from));
        let turned = ["/b", "/a"].map(PathBuf::from);
        reorder(&mut entries, &turned, EM_AARCH64);
        assert_eq!(entries, scan(&turned));
    }

    // ldconfig checks the machine only on x86. The links need no cache format, so a host without one
    // gets them too, in the listed directories and the system ones.
    #[test]
    fn link_sonames_takes_any_machine_on_a_host_that_is_not_x86() {
        for machine in [goblin::elf::header::EM_NONE, EM_AARCH64] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let riscv = tiny_dso(goblin::elf::header::EM_RISCV, Some("liba.so.1"));
            let arm = dso32_bytes(goblin::elf::header::EM_ARM, "liba.so.1");
            put(root, "/opt/app/lib/liba.so.1.0", &riscv);
            put(root, "/lib/liba.so.1.0", &riscv);
            put(root, "/usr/lib/liba.so.1.0", &arm);
            put(root, "/srv/liba.so.1.0", &riscv);
            link_sonames(root, &conf(), machine).unwrap();
            let made: Vec<_> = links(root).into_iter().map(|(at, _)| at).collect();
            let want = ["lib", "opt/app/lib", "usr/lib"].map(|d| Path::new(d).join("liba.so.1"));
            assert_eq!(made, want, "{machine}");
        }
    }

    #[test]
    fn an_arm64_tree_gets_arm64_flags_and_its_triplet_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        tree(tmp.path(), EM_AARCH64);
        let conf: Vec<PathBuf> = ["/lib64", "/opt/app/lib", "/usr/lib/aarch64-linux-gnu"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let entries = scan(tmp.path(), &conf, EM_AARCH64).unwrap();
        let want: Vec<String> = GOLDEN
            .iter()
            .map(|l| l.replace("0x0303", "0x0a03").replace("x86_64", "aarch64"))
            .collect();
        assert_eq!(shown(&entries), want);
    }

    // A soname with a `/` would place its link outside the directory, so the file gets no
    // entry and no link.
    #[test]
    fn a_soname_that_is_not_a_file_name_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let lib = root.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        for (name, soname) in [("libup.so.1", "../up.so.1"), ("libdot.so.1", "..")] {
            std::fs::write(lib.join(name), tiny_dso(EM_X86_64, Some(soname))).unwrap();
        }
        let entries = scan(&root, &[PathBuf::from("/lib")], EM_X86_64).unwrap();
        assert!(entries.is_empty(), "{entries:?}");
        assert!(std::fs::symlink_metadata(root.join("up.so.1")).is_err());
    }

    // ldconfig reads DT_SONAME as bytes, so `raw_sonames` does too, a name that is not UTF-8
    // included, where goblin's full parse refuses the file.
    #[test]
    fn raw_sonames_reads_the_bytes_ldconfig_reads() {
        let read = |soname: Option<&[u8]>| raw_sonames(&tiny_dso_bytes(EM_X86_64, soname));
        assert_eq!(read(Some(b"libx.so.1")), vec![b"libx.so.1".to_vec()]);
        assert_eq!(read(Some(b"../\xff/x.so")), vec![b"../\xff/x.so".to_vec()]);
        assert!(goblin::elf::Elf::parse(&tiny_dso_bytes(EM_X86_64, Some(b"\xff"))).is_err());
        assert_eq!(read(None), [] as [Vec<u8>; 0]);
        // A DT_SONAME offset past the file, a file cut before its names, and no ELF at all.
        let mut far = tiny_dso_bytes(EM_X86_64, Some(b"libx.so.1"));
        let at = far
            .windows(16)
            .position(|w| w[..8] == 14u64.to_le_bytes())
            .unwrap();
        far[at + 8..at + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(raw_sonames(&far), [] as [Vec<u8>; 0]);
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"libx.so.1"));
        for cut in [0, 16, 64, 120] {
            assert!(raw_sonames(&whole[..cut]).is_empty(), "cut at {cut}");
        }
        assert_eq!(raw_sonames(b"not an ELF"), [] as [Vec<u8>; 0]);
    }

    // The review of F4: ldconfig reads a name with no NUL to the end of the file, takes the
    // string table's address less the first PT_LOAD's `p_vaddr - p_offset` (up to glibc 2.30; the
    // test below has the later rule), and keeps the last DT_SONAME. Each reading is one `raw_sonames` returns.
    #[test]
    fn raw_sonames_reads_names_where_ldconfig_finds_them() {
        // No NUL before the end of the file.
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"../../x.so"));
        assert_eq!(
            raw_sonames(&whole[..whole.len() - 1]),
            vec![b"../../x.so".to_vec()]
        );
        // A PT_LOAD whose address is not its offset: DT_STRTAB holds the address.
        let mut shifted = tiny_dso_bytes(EM_X86_64, Some(b"../y.so"));
        shifted[64 + 16..64 + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr

        // `tiny_dso_bytes` puts DT_STRTAB first and DT_STRSZ second, after two program headers.
        let strtab = 64 + 2 * 56;
        assert_eq!(shifted[strtab..strtab + 8], 5u64.to_le_bytes());
        let at = u64::from_le_bytes(shifted[strtab + 8..strtab + 16].try_into().unwrap());
        shifted[strtab + 8..strtab + 16].copy_from_slice(&(at + 0x40_0000).to_le_bytes());
        assert_eq!(raw_sonames(&shifted), vec![b"../y.so".to_vec()]);
        // Two DT_SONAME entries: both are read.
        let mut two = tiny_dso_bytes(EM_X86_64, Some(b"libz.so.1"));
        let strsz = 64 + 2 * 56 + 16;
        assert_eq!(two[strsz..strsz + 8], 10u64.to_le_bytes());
        // Turn DT_STRSZ into a second DT_SONAME at string offset 5 (`.so.1`), before the real one.
        two[strsz..strsz + 8].copy_from_slice(&14u64.to_le_bytes());
        two[strsz + 8..strsz + 16].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(
            raw_sonames(&two),
            vec![b".so.1".to_vec(), b"libz.so.1".to_vec()]
        );
        // A DT_SONAME offset that wraps the pointer back into the file: the string table
        // moved 5 bytes on, and the name's offset is -4.
        let mut wrapped = tiny_dso_bytes(EM_X86_64, Some(b"../w.so"));
        let entry =
            |b: &[u8], at: usize| u64::from_le_bytes(b[at + 8..at + 16].try_into().unwrap());
        let table = entry(&wrapped, strtab);
        wrapped[strtab + 8..strtab + 16].copy_from_slice(&(table + 5).to_le_bytes());
        let soname = strtab + 32;
        assert_eq!(wrapped[soname..soname + 8], 14u64.to_le_bytes());
        wrapped[soname + 8..soname + 16].copy_from_slice(&(-4i64).cast_unsigned().to_le_bytes());
        assert_eq!(raw_sonames(&wrapped), vec![b"../w.so".to_vec()]);
        // The string table at the end of the file, which `check_ptr` accepts, and a name that
        // wraps back to the real one.
        let mut at_end = tiny_dso_bytes(EM_X86_64, Some(b"../e.so"));
        let end = at_end.len() as u64;
        let name = entry(&at_end, strtab) + 1;
        at_end[strtab + 8..strtab + 16].copy_from_slice(&end.to_le_bytes());
        at_end[soname + 8..soname + 16].copy_from_slice(&name.wrapping_sub(end).to_le_bytes());
        assert_eq!(raw_sonames(&at_end), vec![b"../e.so".to_vec()]);
        // A PT_DYNAMIC offset above 4 GiB, whose low half names the real entries.
        let mut high = tiny_dso_bytes(EM_X86_64, Some(b"../h.so"));
        let dynamic = 64 + 56 + 8; // the second program header's p_offset
        let at = u64::from_le_bytes(high[dynamic..dynamic + 8].try_into().unwrap());
        high[dynamic..dynamic + 8].copy_from_slice(&((1u64 << 32) + at).to_le_bytes());
        assert_eq!(raw_sonames(&high), vec![b"../h.so".to_vec()]);
        // An ELF class that is neither 32 nor 64 bits, which x86's ldconfig reads as 64.
        let mut classless = tiny_dso_bytes(EM_X86_64, Some(b"../c.so"));
        classless[4] = 0;
        assert_eq!(raw_sonames(&classless), vec![b"../c.so".to_vec()]);
    }

    // TASK-579: an ELF64 whose dynamic section holds `starts.len()` DT_SONAME entries, one at
    // each of `starts` into the string table `strings`, which runs to the end of the file.
    fn sonames_into(strings: &[u8], starts: impl IntoIterator<Item = u64>) -> Vec<u8> {
        let sonames = starts.into_iter().map(|start| (14, start)); // DT_SONAME
        dso_bytes(EM_X86_64, sonames, strings.to_vec())
    }

    // What `climbing_soname_read` returns for the name that `climbing_soname` returns.
    fn kept(name: Option<Vec<u8>>) -> Option<ClimbingName> {
        name.map(|name| ClimbingName {
            kept: name[..name.len().min(NAME_KEPT_MAX)].to_vec(),
            len: name.len() as u64,
        })
    }

    // Reads `file` as `FileExt::read_exact_at` does, for `climbing_soname_read`.
    fn read_at(file: &[u8], buf: &mut [u8], at: u64) -> std::io::Result<()> {
        std::io::Read::read_exact(&mut &file[usize::try_from(at).unwrap()..], buf)
    }

    fn climbs(name: &[u8]) -> bool {
        name.split(|&b| b == b'/').any(|part| part == b"..")
    }

    // Counts each byte read, so a test can bound the cost.
    struct Counted<'a> {
        bytes: &'a [u8],
        reads: std::cell::Cell<u64>,
    }

    impl SonameBytes for Counted<'_> {
        fn size(&self) -> u64 {
            self.bytes.size()
        }
        fn at(&self, at: u64) -> Option<u8> {
            self.reads.set(self.reads.get() + 1);
            self.bytes.at(at)
        }
    }

    // The review of PR 827: one DT_SONAME entry at each offset of a long string with no NUL
    // made the copy of every name cost the square of the file size. Each byte is now read a
    // small, fixed number of times.
    #[test]
    fn many_sonames_into_one_long_string_cost_linear_time() {
        for strings in [
            vec![b'a'; 1 << 16],
            [vec![b'a'; 1 << 16], b"/..".to_vec()].concat(),
        ] {
            let file = sonames_into(&strings, 0..4096);
            let counted = Counted {
                bytes: &file,
                reads: std::cell::Cell::default(),
            };
            let found = climbing_soname_in(&counted, STARTS_HELD).unwrap();
            assert_eq!(found.is_some(), strings.ends_with(b"/.."));
            let reads = counted.reads.get();
            assert!(
                reads <= 4 * file.len() as u64,
                "{reads} byte reads for a file of {} bytes",
                file.len()
            );
        }
    }

    // TASK-584: the path `pack` runs, read in blocks, over the long run above. It holds at most
    // `BLOCKS_HELD` blocks of a file of many more, and reads each block about twice at most.
    #[test]
    fn a_long_run_read_in_blocks_holds_a_fixed_number_of_blocks() {
        for strings in [
            vec![b'a'; 1 << 16],
            [vec![b'a'; 1 << 16], b"/..".to_vec()].concat(),
        ] {
            let file = sonames_into(&strings, 0..4096);
            for block in [64, 4096] {
                let reads = std::cell::Cell::new(0);
                let bytes = BlockBytes::new(file.len() as u64, block, |buf: &mut [u8], at| {
                    reads.set(reads.get() + 1);
                    read_at(&file, buf, at)
                });
                let found = climbing_soname_in(&bytes, STARTS_HELD).unwrap();
                assert_eq!(found.is_some(), strings.ends_with(b"/.."));
                assert!(bytes.error.borrow().is_none(), "a read past the file");
                let blocks = file.len().div_ceil(block);
                assert!(blocks > 4 * BLOCKS_HELD, "{blocks} blocks");
                let held = bytes.blocks.borrow().len();
                assert!(held <= BLOCKS_HELD, "{held} blocks held, block {block}");
                assert!(
                    reads.get() <= 2 * blocks + 8,
                    "{} reads of {blocks} blocks, block {block}",
                    reads.get()
                );
            }
        }
    }

    // `climbing_soname` returns the first name, by offset, that `raw_sonames` reads with a `..`
    // part: every string of up to 6 bytes over `.`, `/`, `a` and NUL, with a name at each offset.
    #[test]
    fn climbing_soname_agrees_with_every_name_raw_sonames_reads() {
        let alphabet = [b'.', b'/', b'a', 0];
        let mut strings = vec![vec![]];
        for _ in 0..6 {
            let longer: Vec<Vec<u8>> = strings
                .iter()
                .filter(|s| s.len() == strings.last().unwrap().len())
                .flat_map(|s| alphabet.iter().map(move |&c| [s.clone(), vec![c]].concat()))
                .collect();
            strings.extend(longer);
        }
        assert_eq!(strings.len(), 1 + 4 + 16 + 64 + 256 + 1024 + 4096);
        for s in &strings {
            let file = sonames_into(s, 0..=s.len() as u64);
            let expected = raw_sonames(&file).into_iter().find(|n| climbs(n));
            assert_eq!(climbing_soname(&file), expected, "{s:?}");
        }
        let first = |s: &[u8]| climbing_soname(&sonames_into(s, 0..s.len() as u64));
        assert_eq!(first(b"x../y"), Some(b"../y".to_vec()));
        // The dynamic section lists names in any order, and one offset more than once. The scan
        // reuses a run only for a later offset in it, so the offsets are sorted first.
        let unsorted =
            |s: &[u8], starts: &[u64]| climbing_soname(&sonames_into(s, starts.iter().copied()));
        assert_eq!(unsorted(b"a/..", &[4, 3, 6, 1, 3]), Some(b"/..".to_vec()));
        assert_eq!(unsorted(b"a/..", &[4, 3, 1]), Some(b"/..".to_vec()));
        assert_eq!(unsorted(b"x/..\0lib", &[5, 0]), Some(b"x/..".to_vec()));
        assert_eq!(unsorted(b"lib\0x/..", &[4, 0, 4]), Some(b"x/..".to_vec()));
        assert_eq!(first(b"aaaa/../x"), Some(b"aaaa/../x".to_vec()));
        assert_eq!(first(b"a..b/x"), None);
        // The names read in blocks are those of the whole file.
        let file = sonames_into(b"lib\0x/..\0", 0..10);
        for block in [1, 3, 4096] {
            let read =
                climbing_soname_read(file.len() as u64, block, |buf, at| read_at(&file, buf, at));
            assert_eq!(read.unwrap(), kept(climbing_soname(&file)), "block {block}");
        }
    }

    // TASK-605: past `STARTS_HELD` name starts, all readings together, the block read refuses
    // the file before it reads a name, so its reads stay linear in the file size. Here
    // `2 * STARTS_HELD + 1` starts point into one 8 MiB tail with no NUL. A check that judged
    // the starts in batches of `STARTS_HELD` read the tail again for each batch.
    #[test]
    fn past_starts_held_the_block_read_refuses_the_file_in_linear_time() {
        let read_all = |file: &[u8]| {
            let read = std::cell::Cell::new(0u64);
            let got = climbing_soname_read(file.len() as u64, 4096, |buf, at| {
                read.set(read.get() + buf.len() as u64);
                read_at(file, buf, at)
            });
            (got, read.get())
        };
        let file = sonames_into(
            &vec![b'a'; 8 << 20],
            std::iter::repeat_n(0, 2 * STARTS_HELD + 1),
        );
        let (got, read) = read_all(&file);
        let err = got.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.get_ref().unwrap().is::<TooManySonames>());
        assert_eq!(
            err.to_string(),
            "more than 65536 DT_SONAME entries to check"
        );
        assert!(
            read <= 2 * file.len() as u64,
            "{read} bytes read of {}",
            file.len()
        );
        // At the limit, the name is judged.
        let file = sonames_into(b"x/..", std::iter::repeat_n(0, STARTS_HELD));
        assert_eq!(read_all(&file).0.unwrap(), kept(Some(b"x/..".to_vec())));
        // A name that runs to the end of the file keeps only its first bytes, and its length.
        let file = sonames_into(&[b"../".to_vec(), vec![b'a'; 1 << 16]].concat(), [0]);
        let found = read_all(&file).0.unwrap().unwrap();
        assert_eq!(
            found.kept,
            [&b"../"[..], &[b'a'; NAME_KEPT_MAX - 3]].concat()
        );
        assert_eq!(found.len, 3 + (1 << 16));
    }

    // TASK-605: the starts count over every reading of the file. An unknown class is read both
    // as ELF32 and as ELF64; here each reading finds 40001 starts, under `STARTS_HELD`, and the
    // two together are over it.
    #[test]
    fn starts_held_counts_every_reading_together() {
        let tags = vec![(14u64, &b"x"[..]); 40_000]; // DT_SONAME
        let layout = |wide, at| Layout {
            tags: &tags,
            ..plain(wide, at, b"lib.so")
        };
        let layouts = [layout(false, 0x100), layout(true, 1 << 20)];
        let read = |class: u8| {
            let file = elf(class, 1, &layouts);
            climbing_soname_read(file.len() as u64, 4096, |buf, at| read_at(&file, buf, at))
        };
        let starts = |class: u8| {
            let mut n = 0;
            let _ = name_starts(&elf(class, 1, &layouts)[..], &mut |_| {
                n += 1;
                ControlFlow::Continue(())
            });
            n
        };
        assert_eq!([starts(1), starts(2), starts(3)], [40_001, 40_001, 80_002]);
        assert_eq!(read(1).unwrap(), None);
        assert_eq!(read(2).unwrap(), None);
        let err = read(3).unwrap_err();
        assert!(err.get_ref().unwrap().is::<TooManySonames>(), "{err}");
    }

    // TASK-423: one file that holds an ELF32 and an ELF64 reading side by side. The two read
    // their header fields at offsets that do not overlap (e_phoff 28 against 32, e_phnum 44
    // against 56), so each layout can point at its own program headers, dynamic entries and
    // string table, and each yields its own name. `loads` lists each PT_LOAD's
    // (p_offset, p_vaddr); the string table's address is its offset plus the first one's
    // `p_vaddr - p_offset`. `name_at` is DT_SONAME's offset into the table.
    struct Layout<'a> {
        wide: bool,
        at: usize,
        loads: &'a [(u64, u64)],
        name: &'a [u8],
        name_at: Option<u64>,
        tags: &'a [(u64, &'a [u8])],
    }

    fn put_word(b: &mut Vec<u8>, at: usize, size: usize, le: bool, v: u64) {
        if b.len() < at + size {
            b.resize(at + size, 0);
        }
        let bytes = v.to_le_bytes();
        for i in 0..size {
            b[at + if le { i } else { size - 1 - i }] = bytes[i];
        }
    }

    fn lay_out(b: &mut Vec<u8>, le: bool, l: &Layout) {
        let (addr, phsize, phoff_at, phnum_at) = if l.wide {
            (8, 56, 32, 56)
        } else {
            (4, 32, 28, 44)
        };
        let (off_at, vaddr_at, filesz_at) = if l.wide { (8, 16, 32) } else { (4, 8, 16) };
        let phnum = l.loads.len() + 1;
        let dyn_at = l.at + phnum * phsize;
        // DT_STRTAB, then each other tag, then DT_SONAME, then DT_NULL.
        let entries = 1 + l.tags.len() + 1 + 1;
        let str_at = dyn_at + entries * 2 * addr;
        let mut strtab = vec![0u8];
        let mut tag_vals = Vec::new();
        for (tag, text) in l.tags {
            tag_vals.push((*tag, strtab.len() as u64));
            strtab.extend_from_slice(text);
            strtab.push(0);
        }
        let name_val = l.name_at.unwrap_or(strtab.len() as u64);
        strtab.extend_from_slice(l.name);
        strtab.push(0);
        put_word(b, phoff_at, addr, le, l.at as u64);
        put_word(b, phnum_at, 2, le, phnum as u64);
        let bias = l.loads.first().map_or(0, |&(off, vaddr)| vaddr - off);
        for (i, &(off, vaddr)) in l.loads.iter().enumerate() {
            let ph = l.at + i * phsize;
            put_word(b, ph, 4, le, 1); // PT_LOAD
            put_word(b, ph + off_at, addr, le, off);
            put_word(b, ph + vaddr_at, addr, le, vaddr);
        }
        let ph = l.at + l.loads.len() * phsize;
        put_word(b, ph, 4, le, 2); // PT_DYNAMIC
        put_word(b, ph + off_at, addr, le, dyn_at as u64);
        put_word(b, ph + filesz_at, addr, le, (entries * 2 * addr) as u64);
        let mut d = dyn_at;
        let mut entry = |b: &mut Vec<u8>, tag: u64, val: u64| {
            put_word(b, d, addr, le, tag);
            put_word(b, d + addr, addr, le, val);
            d += 2 * addr;
        };
        entry(b, 5, str_at as u64 + bias);
        for (tag, val) in tag_vals {
            entry(b, tag, val);
        }
        entry(b, 14, name_val);
        entry(b, 0, 0);
        if b.len() < str_at + strtab.len() {
            b.resize(str_at + strtab.len(), 0);
        }
        b[str_at..str_at + strtab.len()].copy_from_slice(&strtab);
    }

    fn elf(class: u8, data: u8, layouts: &[Layout]) -> Vec<u8> {
        let mut b = b"\x7fELF".to_vec();
        b.extend([class, data, 1]);
        b.resize(64, 0);
        for l in layouts {
            lay_out(&mut b, data != 2, l);
        }
        b
    }

    fn plain(wide: bool, at: usize, name: &[u8]) -> Layout<'_> {
        Layout {
            wide,
            at,
            loads: &[(0, 0)],
            name,
            name_at: None,
            tags: &[],
        }
    }

    #[test]
    fn raw_sonames_reads_each_class_by_its_own_layout() {
        // ELF32 reads only the narrow layout, ELF64 only the wide one, and a class that is
        // neither reads both, as x86's ldconfig would read it either way.
        let both = |class| {
            elf(
                class,
                1,
                &[
                    plain(false, 0x100, b"lib32.so"),
                    plain(true, 0x400, b"lib64.so"),
                ],
            )
        };
        assert_eq!(raw_sonames(&both(1)), vec![b"lib32.so".to_vec()]);
        assert_eq!(raw_sonames(&both(2)), vec![b"lib64.so".to_vec()]);
        assert_eq!(
            raw_sonames(&both(3)),
            vec![b"lib32.so".to_vec(), b"lib64.so".to_vec()]
        );
    }

    #[test]
    fn raw_sonames_reads_a_big_endian_file_in_its_own_order() {
        // ldconfig reads in the host's order, and the file's order is the one a real
        // big-endian library uses. Both widths, so every field size is read reversed.
        for wide in [false, true] {
            let class = if wide { 2 } else { 1 };
            let be = elf(class, 2, &[plain(wide, 0x100, b"libbe.so")]);
            assert_eq!(raw_sonames(&be), vec![b"libbe.so".to_vec()], "wide {wide}");
            let le = elf(class, 1, &[plain(wide, 0x100, b"libsmall.so")]);
            assert_eq!(
                raw_sonames(&le),
                vec![b"libsmall.so".to_vec()],
                "wide {wide}"
            );
        }
    }

    // A file marked big-endian whose fields are little-endian: ldconfig on a little-endian host
    // reads them in its own order, finds the `..` name and would link it, so it is refused.
    #[test]
    #[cfg(target_endian = "little")]
    fn a_file_read_in_the_host_order_is_refused_whatever_its_mark() {
        for wide in [false, true] {
            let class = if wide { 2 } else { 1 };
            let mut file = elf(class, 1, &[plain(wide, 0x100, b"../x.so")]);
            file[5] = 2; // ELFDATA2MSB
            assert_eq!(
                climbing_soname(&file),
                Some(b"../x.so".to_vec()),
                "wide {wide}"
            );
            let read =
                climbing_soname_read(file.len() as u64, 16, |buf, at| read_at(&file, buf, at));
            assert_eq!(
                read.unwrap(),
                kept(Some(b"../x.so".to_vec())),
                "wide {wide}"
            );
        }
    }

    // glibc up to 2.30 takes the load address from the first PT_LOAD, and later versions from the
    // one that holds the string table, or 0 when none does or its difference is -1. Each rule finds
    // another name here.
    #[test]
    fn raw_sonames_takes_the_load_address_as_each_glibc_does() {
        for wide in [false, true] {
            let class = if wide { 2 } else { 1 };
            // The second PT_LOAD's offset and size, and how far past the first name its name is.
            // Its address is 0x1000.
            for (offset, size, further) in [
                (0x600, 0x1000, 0x600),
                (0x600, 0, 0x1000),
                (0x1001, 0x1000, 0x1000),
            ] {
                let l = Layout {
                    loads: &[(0, 0x1000), (0x600, 0x1000)],
                    ..plain(wide, 0x100, b"libfirst.so")
                };
                let mut file = elf(class, 1, &[l]);
                let (phsize, off_at, filesz_at, word) =
                    if wide { (56, 8, 32, 8) } else { (32, 4, 16, 4) };
                // After three program headers and three dynamic entries, at offset 1.
                let name = 0x100 + 3 * phsize + 3 * 2 * word + 1;
                assert!(file[name..].starts_with(b"libfirst.so"));
                let load = 0x100 + phsize;
                put_word(&mut file, load + off_at, word, true, offset);
                put_word(&mut file, load + filesz_at, word, true, size);
                file.resize(name + further, 0);
                file.extend(b"../x.so\0");
                let case = format!("wide {wide}, offset {offset:#x}, size {size:#x}");
                let want = [b"libfirst.so".to_vec(), b"../x.so".to_vec()];
                assert_eq!(raw_sonames(&file), want, "{case}");
                assert_eq!(climbing_soname(&file), Some(b"../x.so".to_vec()), "{case}");
            }
        }
    }

    #[test]
    fn block_reads_find_the_name_a_whole_read_finds() {
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"../x.so"));
        let mut inputs = vec![
            whole.clone(),
            whole[..whole.len() - 1].to_vec(),
            elf(2, 1, &[plain(true, 0x100, b"libonly.so")]),
            elf(3, 1, &[plain(false, 0x100, b"libc32.so")]),
            // Both widths, and on a little-endian host both orders: up to four passes.
            elf(
                3,
                2,
                &[
                    plain(false, 0x100, b"lib32.so"),
                    plain(true, 0x400, b"lib64.so"),
                ],
            ),
            b"not an ELF".to_vec(),
        ];
        inputs.extend([0, 16, 64, 120].map(|cut| whole[..cut].to_vec()));
        for bytes in &inputs {
            let want = climbing_soname(bytes);
            // The last size splits the file into `BLOCKS_HELD` blocks.
            for block in [
                1,
                3,
                7,
                64,
                256,
                4096,
                bytes.len().div_ceil(BLOCKS_HELD).max(1),
            ] {
                let reads = std::cell::Cell::new(0);
                let got = climbing_soname_read(bytes.len() as u64, block, |buf: &mut [u8], at| {
                    reads.set(reads.get() + 1);
                    read_at(bytes, buf, at)
                });
                assert_eq!(got.unwrap(), kept(want.clone()), "block {block}");
                // However often a field in it is read, the reads come to twice the blocks at
                // most, besides `BLOCKS_HELD` more.
                let blocks = bytes.len().div_ceil(block);
                assert!(
                    reads.get() <= 2 * blocks + BLOCKS_HELD,
                    "{} reads of {blocks} blocks",
                    reads.get()
                );
                // A file of up to `BLOCKS_HELD` blocks fits in those held: it is read once,
                // however many passes read it.
                if blocks <= BLOCKS_HELD {
                    assert!(
                        reads.get() <= blocks,
                        "{} reads of {blocks} blocks, block {block}",
                        reads.get()
                    );
                }
            }
        }
        assert_eq!(climbing_soname(&whole), Some(b"../x.so".to_vec()));
    }

    // The order of eviction: with every slot taken, a new block takes the place of the oldest, so
    // the last `BLOCKS_HELD` blocks are read again from memory.
    #[test]
    fn the_oldest_block_makes_room_for_a_new_one() {
        let reads = std::cell::RefCell::new(Vec::new());
        let bytes = BlockBytes::new(64, 1, |buf: &mut [u8], at| {
            reads.borrow_mut().push(at);
            buf.fill(u8::try_from(at).unwrap());
            Ok(())
        });
        let held = BLOCKS_HELD as u64;
        for at in (0..=held).chain(1..=held) {
            assert_eq!(bytes.at(at), Some(u8::try_from(at).unwrap()));
        }
        assert_eq!(*reads.borrow(), Vec::from_iter(0..=held));
        assert_eq!(bytes.at(0), Some(0));
        assert_eq!(reads.borrow().last(), Some(&0));
    }

    // An unknown class in the byte order other than the host's is read four ways. The two names
    // are most of the file, and each is read once, whatever the number of readings. A second scan
    // of them still fits in the bound, and a third does not.
    #[test]
    fn a_file_read_four_ways_is_read_twice_over_at_most() {
        let name = vec![b'a'; 3 << 20];
        let file = elf(
            3,
            if cfg!(target_endian = "little") { 2 } else { 1 },
            &[plain(false, 0x100, &name), plain(true, 4 << 20, &name)],
        );
        assert!(file.len() > 7 << 20);
        let read = std::cell::Cell::new(0u64);
        let got = climbing_soname_read(file.len() as u64, 4096, |buf, at| {
            read.set(read.get() + buf.len() as u64);
            read_at(&file, buf, at)
        });
        assert_eq!(got.unwrap(), None);
        // Both names were read, and no more than the bound.
        assert!(
            read.get() >= 2 * name.len() as u64,
            "{} bytes read",
            read.get()
        );
        assert!(
            read.get() <= 2 * file.len() as u64,
            "{} bytes read",
            read.get()
        );
    }

    #[test]
    fn a_failed_block_read_is_an_error_not_zeros() {
        let whole = tiny_dso_bytes(EM_X86_64, Some(b"../x.so"));
        // Every read past the first block fails: the call fails, and no name comes back.
        let got = climbing_soname_read(whole.len() as u64, 16, |buf: &mut [u8], at| {
            if at > 0 {
                return Err(std::io::Error::other("bad disk"));
            }
            buf.copy_from_slice(&whole[..buf.len()]);
            Ok(())
        });
        assert_eq!(got.unwrap_err().to_string(), "bad disk");
    }

    #[test]
    fn raw_sonames_lists_only_soname_strings() {
        // DT_NEEDED and DT_RPATH strings are read past, and only DT_SONAME's is listed.
        let l = Layout {
            tags: &[(1, b"libneeded.so"), (15, b"/rpath")],
            ..plain(true, 0x100, b"libonly.so")
        };
        assert_eq!(raw_sonames(&elf(2, 1, &[l])), vec![b"libonly.so".to_vec()]);
    }

    #[test]
    fn raw_sonames_reads_past_a_dt_needed_outside_the_file() {
        // A DT_NEEDED that points past the end costs the DT_SONAME after it nothing.
        let mut b = elf(
            2,
            1,
            &[Layout {
                tags: &[(1, b"libneeded.so")],
                ..plain(true, 0x100, b"libonly.so")
            }],
        );
        // Two program headers of 56 bytes, then DT_STRTAB, then DT_NEEDED's tag and value.
        let needed = 0x100 + 2 * 56 + 16;
        assert_eq!(b[needed..needed + 8], 1u64.to_le_bytes());
        let len = u64::try_from(b.len()).unwrap();
        put_word(&mut b, needed + 8, 8, true, 2 * len);
        assert_eq!(raw_sonames(&b), vec![b"libonly.so".to_vec()]);
    }

    #[test]
    fn raw_sonames_reads_a_name_at_the_end_of_the_file_as_empty() {
        // `check_ptr` accepts a pointer at the end of the file, where the name reads as
        // empty. One byte past it is outside the file and skipped.
        let mut at_end = elf(2, 1, &[plain(true, 0x100, b"x")]);
        let len = at_end.len() as u64;
        let str_at = len - 3; // the table is "\0x\0"
        let point = |b: &mut Vec<u8>, to: u64| {
            let soname = b
                .windows(8)
                .rposition(|w| w == 14u64.to_le_bytes())
                .unwrap();
            put_word(b, soname + 8, 8, true, to - str_at);
        };
        point(&mut at_end, len);
        assert_eq!(raw_sonames(&at_end), vec![Vec::<u8>::new()]);
        point(&mut at_end, len + 1);
        assert_eq!(raw_sonames(&at_end), [] as [Vec<u8>; 0]);
    }

    // `link_soname` keeps a link that already names the library, and replaces one that names
    // something else. The kept link is told from a remade one by its own timestamp, which a
    // new link would not have.
    #[test]
    fn link_soname_keeps_a_right_link_and_replaces_a_wrong_one() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let old = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: 1000,
                tv_nsec: 0,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: 1000,
                tv_nsec: 0,
            },
        };
        let age = |name: &str| {
            rustix::fs::utimensat(
                rustix::fs::CWD,
                dir.join(name),
                &old,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .unwrap();
        };
        symlink("libr.so.1.0", dir.join("libr.so.1")).unwrap();
        age("libr.so.1");
        link_soname(dir, dir, b"libr.so.1.0", b"libr.so.1").unwrap();
        let kept = fs::symlink_metadata(dir.join("libr.so.1")).unwrap();
        assert_eq!(kept.mtime(), 1000, "a right link is kept as it is");

        symlink("libother.so", dir.join("libw.so.1")).unwrap();
        link_soname(dir, dir, b"libw.so.1.0", b"libw.so.1").unwrap();
        assert_eq!(
            fs::read_link(dir.join("libw.so.1")).unwrap(),
            Path::new("libw.so.1.0")
        );

        fs::write(dir.join("libf.so.1"), b"file").unwrap();
        link_soname(dir, dir, b"libf.so.1.0", b"libf.so.1").unwrap();
        assert_eq!(fs::read(dir.join("libf.so.1")).unwrap(), b"file");
    }

    // F75: a link that cannot be made names its path, which comes from the soname, so the
    // path's control characters are escaped.
    #[test]
    fn a_failed_soname_link_escapes_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let soname = [&b"lib\x1b[2J"[..], &[b'x'; 300]].concat();
        let err = link_soname(tmp.path(), tmp.path(), b"libx.so.1.0", &soname).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("linking"), "{err}");
        assert!(!err.contains('\x1b'), "{err}");
    }

    // The names that `search_dir` finds in `dir`, for the root `/`, so that a link in `dir` can lead
    // to a file in `/proc`.
    fn found_in(dir: &Path) -> Result<Vec<Vec<u8>>> {
        let take = |_: &Elf| Some(0);
        let found = search_dir(
            Path::new("/"),
            dir,
            true,
            false,
            &take,
            &|_, _, _, _| Ok(()),
        )?;
        Ok(found.into_iter().map(|d| d.soname).collect())
    }

    // TASK-1104: each of these errors left a library out of the cache, and the pack exited 0.
    #[test]
    fn a_library_or_directory_that_cannot_be_read_fails_the_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let fails = |dir: &Path, names: &Path, cause: &str| {
            let err = format!("{:#}", found_in(dir).unwrap_err());
            let want = format!("reading {}: ", names.display());
            assert!(err.starts_with(&want) && err.contains(cause), "{err}");
        };
        // The read: address 0 of a process is never mapped, so this regular file gives EIO.
        let dir = tmp.path().join("read");
        link(&dir, "/libx.so.1", "/proc/self/mem");
        let mem = fs::canonicalize("/proc/self/mem").unwrap();
        fails(&dir, &mem, "os error 5");
        // The file that a link leads to: for the root `/`, a loop stays as it is.
        let dir = tmp.path().join("loop");
        link(&dir, "/libx.so.1", "libx.so.1");
        fails(&dir, &dir.join("libx.so.1"), "os error 40");
        // The directory.
        link(tmp.path(), "/turns", "turns");
        let turns = tmp.path().join("turns");
        fails(&turns, &turns, "os error 40");
    }

    // The first three directories are skipped, and the scan stops at the loop, so it never gets to
    // the system directories of the host.
    #[test]
    fn a_listed_directory_that_cannot_be_looked_up_fails_the_scan() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        put(root, "/file", b"");
        fs::create_dir_all(root.join("shut/lib")).unwrap();
        link(root, "/turns", "turns");
        let dirs = ["absent", "file/lib", "shut/lib", "turns"].map(|dir| root.join(dir));
        let mode = |mode| {
            fs::set_permissions(root.join("shut"), fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        let host = Path::new("/");
        let scan = scan_with(
            host,
            &dirs,
            None,
            true,
            false,
            |_| Some(0),
            |_, _, _, _| Ok(()),
        );
        mode(0o755);
        let err = format!("{:#}", scan.err().expect("the scan must fail"));
        let want = format!("reading {}: ", dirs[3].display());
        assert!(
            err.starts_with(&want) && err.contains("os error 40"),
            "{err}"
        );
    }

    // In a root that is not `/`, as a pack has it, the walk of the links meets the error first.
    #[test]
    fn an_error_on_the_way_through_the_root_fails_the_scan() {
        use crate::resolver::WALK_FAILS_AT;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let lib = tiny_dso(EM_AARCH64, Some("libx.so.1"));
        put(root, "/opt/lib/libx.so.1.0", &lib);
        link(root, "/opt/lib/libx.so.1", "libx.so.1.0");
        let conf = [PathBuf::from("/opt/lib")];
        for (at, named) in [
            ("opt", "opt/lib"),
            ("opt/lib", "opt/lib"),
            ("opt/lib/libx.so.1.0", "opt/lib/libx.so.1"),
        ] {
            WALK_FAILS_AT.set(Some(root.join(at)));
            let found = scan(root, &conf, EM_AARCH64);
            WALK_FAILS_AT.set(None);
            let err = format!("{:#}", found.unwrap_err());
            let want = format!("reading {}: ", root.join(named).display());
            assert!(
                err.starts_with(&want) && err.contains("os error 5"),
                "{err}"
            );
        }
        assert_eq!(scan(root, &conf, EM_AARCH64).unwrap().len(), 1);
    }

    // What an image can hold with no error of the disk: a link that leads nowhere, through a file, in a
    // circle or to a name that is too long, and a path that is too long.
    #[test]
    fn a_link_that_leads_nowhere_is_skipped() {
        use std::os::fd::AsRawFd;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let lib = tiny_dso(EM_AARCH64, Some("libgood.so.1"));
        put(root, "/opt/lib/libgood.so.1", &lib);
        let long = "x".repeat(256);
        link(root, "/opt/lib/libgone.so.1", "gone");
        link(root, "/opt/lib/libfile.so.1", "libgood.so.1/x");
        link(root, "/opt/lib/liba.so.1", "libb.so.1");
        link(root, "/opt/lib/libb.so.1", "liba.so.1");
        link(root, "/opt/lib/liblong.so.1", &long);
        link(root, "/lib", "/lib");
        link(root, "/usr/lib", &long);

        // A directory with a library whose path in the root is longer than the system takes.
        let mut deep = root.to_path_buf();
        while deep.as_os_str().len() < 3900 {
            deep.push("d".repeat(100));
        }
        fs::create_dir_all(&deep).unwrap();
        let open = fs::File::open(&deep).unwrap();
        let name = format!("lib{}.so.1", "y".repeat(4100 - deep.as_os_str().len() - 8));
        fs::write(format!("/proc/self/fd/{}/{name}", open.as_raw_fd()), &lib).unwrap();
        let deep = Path::new("/").join(deep.strip_prefix(root).unwrap());
        let target = deep.join(&name);
        link(root, "/opt/lib/libdeep.so.1", target.to_str().unwrap());

        let conf = [Path::new("/").join(&long), deep, "/opt/lib".into()];
        let found = scan(root, &conf, EM_AARCH64).unwrap();
        let names: Vec<_> = found.iter().map(|e| &e.soname[..]).collect();
        assert_eq!(names, [b"libgood.so.1"]);
    }

    #[test]
    fn a_scan_skips_what_ldconfig_skips() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let good = tiny_dso(EM_X86_64, Some("libgood.so.1"));
        put(root, "/lib/libgood.so.1", &good);
        put(root, "/lib/libshort.so.1", b"\x7fE");
        put(root, "/lib/libempty.so.1", b"");
        put(root, "/lib/libscript.so", b"INPUT(libgood.so.1)");
        assert_eq!(found_in(&root.join("lib")).unwrap(), [b"libgood.so.1"]);
        let none = [] as [Vec<u8>; 0];
        assert_eq!(found_in(&root.join("absent")).unwrap(), none);
        let file = root.join("lib/libgood.so.1");
        assert_eq!(found_in(&file).unwrap(), none, "a file, no directory");

        let mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        put(root, "/shut/libgood.so.1", &good);
        let shut = root.join("shut");
        let library = shut.join("libgood.so.1");
        mode(&library, 0o000);
        let unreadable = fs::File::open(&library).is_err().then_some(());
        let no_file = found_in(&shut);
        mode(&library, 0o644);
        // Its names can be listed, and nothing asked about them.
        mode(&shut, 0o400);
        let no_entry = found_in(&shut);
        mode(&shut, 0o000);
        let no_directory = found_in(&shut);
        mode(&shut, 0o755);
        required!(unreadable, "cannot make it unreadable (running as root?)");
        assert_eq!(no_file.unwrap(), none);
        assert_eq!(no_entry.unwrap(), none);
        assert_eq!(no_directory.unwrap(), none);
        assert_eq!(found_in(&shut).unwrap(), [b"libgood.so.1"]);
    }

    #[test]
    fn another_arch_has_no_cache_format() {
        let tmp = tempfile::tempdir().unwrap();
        let err = scan(tmp.path(), &[], goblin::elf::header::EM_RISCV).unwrap_err();
        assert!(err.to_string().contains("no loader cache format"), "{err}");
    }

    #[test]
    fn index_reads_the_new_format_after_an_old_one_and_copies_no_string() {
        let entry = |soname: &[u8], path: &[u8]| Entry {
            soname: soname.to_vec(),
            path: path.to_vec(),
            flags: FLAG_ELF_LIBC6,
            level: None,
        };
        let entries = [
            entry(b"liba.so", b"/opt/liba.so"),
            entry(b"liba.so", b"/lib/liba.so"),
            entry(&[b'n'; 256], b"/lib/n"),
            entry(b"libp.so", &[b'/'; 4097]),
        ];
        let new = encode(&entries).unwrap();
        // `ldconfig -c compat`, the default before glibc 2.32.
        let old = [b"ld.so-1.7.0\0\0\0\0\0", &new[..]].concat();
        let want: &[&[u8]] = &[b"/opt/liba.so", b"/lib/liba.so"];
        for bytes in [&new, &old] {
            let paths = index(bytes).unwrap();
            assert_eq!((paths.len(), &paths[&b"liba.so"[..]][..]), (1, want));
        }
        assert!(index(b"ld.so-1.7.0").is_err());
        assert!(index(&new[..HEADER + ENTRY]).is_err());
    }

    #[test]
    fn encode_round_trips_through_parse_with_offsets_from_the_file_start() {
        let entries = vec![
            Entry {
                soname: b"libz.so.1".to_vec(),
                path: b"/lib/libz.so.1".to_vec(),
                flags: 0x0a03,
                level: None,
            },
            Entry {
                soname: b"libc.so.6".to_vec(),
                path: b"/lib/libc.so.6".to_vec(),
                flags: 0x0a03,
                level: None,
            },
        ];
        let bytes = encode(&entries).unwrap();
        assert_eq!(&bytes[..20], MAGIC);
        assert_eq!(bytes[28], ENDIAN_LITTLE);
        // The first key sits right after the header and both entries.
        assert_eq!(u32::from_le_bytes(bytes[52..56].try_into().unwrap()), 96);
        assert_eq!(parse(&bytes).unwrap(), entries);
        assert!(parse(b"ld.so-1.7.0").is_err());
    }

    #[test]
    fn libcmp_orders_digit_runs_as_numbers_after_letters() {
        use Ordering::*;
        for signed in [true, false] {
            assert_eq!(libcmp(b"libfoo.so.10", b"libfoo.so.9", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.1", b"libfoo.so.1", signed), Equal);
            assert_eq!(libcmp(b"libfoo.so.1", b"libfoo.so.a", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.a", b"libfoo.so.1", signed), Less);
            assert_eq!(libcmp(b"libfoo.so", b"libfoo.so.1", signed), Less);
            assert_eq!(libcmp(b"libb", b"liba", signed), Greater);
            assert_eq!(libcmp(b"libfoo.so.01", b"libfoo.so.1", signed), Equal);
        }
        // A byte above 0x7f is negative as a signed char, so it sorts first on x86_64 only.
        assert_eq!(libcmp(b"lib\xe9", b"liba", true), Less);
        assert_eq!(libcmp(b"lib\xe9", b"liba", false), Greater);
        assert_eq!(libcmp(b"lib", b"lib\xe9", true), Greater);
        // Past `int` the difference wraps, so the larger number can come first.
        assert_eq!(libcmp(b"libq3000000000", b"libq1500000000", true), Greater);
        assert_eq!(libcmp(b"libq3000000000", b"libq0", true), Less);
        assert_eq!(libcmp(b"libq1500000000", b"libq0", true), Greater);
    }

    // The binary search of ld.so (`search_cache` in dl-cache.c): the path that it opens for `name`.
    fn loader_opens<'a>(cached: &'a [Entry], name: &[u8]) -> Option<&'a [u8]> {
        let (mut left, mut right) = (0, cached.len());
        while left < right {
            let mut at = left + (right - left - 1) / 2;
            match libcmp(name, &cached[at].soname, true) {
                Ordering::Less => left = at + 1,
                Ordering::Greater => right = at,
                Ordering::Equal => {
                    while at > 0 && libcmp(name, &cached[at - 1].soname, true).is_eq() {
                        at -= 1;
                    }
                    return Some(&cached[at].path);
                }
            }
        }
        None
    }

    // `sort_by` panics on the first list, whose numbers compare in a circle, and ldconfig's insertion
    // hides a library of the last one.
    #[test]
    fn the_loader_finds_each_library_whose_number_wraps() {
        let hashes: Vec<&str> = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/wrapped-sonames.txt"
        ))
        .lines()
        .collect();
        assert_eq!(hashes.len(), 40);
        let pair = ["libq1500000000.so", "libq3000000000.so"];
        let circle = [
            "libq0.so",
            "libq1500000000.so",
            "libq2500000000.so",
            "libq3000000000.so",
            "libq3500000000.so",
        ];
        // With two directories, both hold each library, and the first one leads.
        let lists = [&hashes[..], &pair, &circle];
        let dirs = [&["/b"][..], &["/b", "/a"]];
        for (names, dirs) in lists
            .iter()
            .flat_map(|names| dirs.map(|dirs| (names, dirs)))
        {
            let mut entries: Vec<Entry> = dirs
                .iter()
                .flat_map(|dir| names.iter().map(|name| entry(name, dir, 0x0303)))
                .collect();
            let all = entries.clone();
            sort(&mut entries, true);
            assert_eq!(entries.len(), all.len());
            for e in &all {
                assert!(entries.contains(e), "{e:?}");
                let first = all.iter().find(|first| first.soname == e.soname);
                let want = first.map(|e| &e.path[..]);
                assert_eq!(loader_opens(&entries, &e.soname), want, "{e:?}");
            }
            // The other sort, of a cache that ldconfig wrote.
            let mut cache = encode(&all).unwrap();
            rewrite(&mut cache, &all, EM_X86_64, true).unwrap();
            assert_eq!(parse(&cache).unwrap(), entries);
        }
    }

    // Whether ld.so finds each name of `order`.
    fn all_found(order: &[Entry]) -> bool {
        order
            .iter()
            .all(|e| loader_opens(order, &e.soname) == Some(&e.path[..]))
    }

    // Every set of up to six of these names, with numbers around those where the compare wraps, in
    // one directory and in two. Some have no order in which the loader finds each name without a
    // copy.
    #[test]
    fn the_loader_finds_each_name_of_any_small_set() {
        let names = [
            "lib0.so",
            "lib5.so",
            "lib1500000000.so",
            "lib2147483647.so",
            "lib2147483648.so",
            "lib2147483653.so",
            "lib3000000000.so",
            "lib4294967295.so",
            "lib0_2147483648.so",
            "lib0_1.so",
            "liba.so",
        ];
        let mut with_copies = 0;
        for set in 0u32..1 << names.len() {
            if set.count_ones() > 6 {
                continue;
            }
            let picked = names.iter().enumerate();
            let picked: Vec<_> = picked.filter(|(i, _)| set >> i & 1 == 1).collect();
            for dirs in [&["/b"][..], &["/b", "/a"]] {
                let all: Vec<Entry> = dirs
                    .iter()
                    .flat_map(|dir| picked.iter().map(|(_, name)| entry(name, dir, 0x0303)))
                    .collect();
                let mut rows = all.clone();
                sort(&mut rows, true);
                for e in all.iter().filter(|e| e.path.starts_with(b"/b/")) {
                    assert_eq!(
                        loader_opens(&rows, &e.soname),
                        Some(&e.path[..]),
                        "{rows:?}"
                    );
                }
                // A cache that ldconfig wrote gets the same entries, and keeps its extension.
                let mut cache = encode(&all).unwrap();
                rewrite(&mut cache, &all, EM_X86_64, true).unwrap();
                assert_eq!(cache, encode(&rows).unwrap());
                assert_eq!(missed(&cache, EM_X86_64, |_, _| false), BTreeMap::new());
                let mut cache = with_extension(encode(&all).unwrap());
                rewrite(&mut cache, &all, EM_X86_64, true).unwrap();
                assert_eq!(parse(&cache).unwrap(), rows);
                assert_eq!(extension_strings(&cache), EXTENSION);
                if rows.len() > all.len() {
                    with_copies += 1;
                    // Sorted again, it is the same, and a copy is next to its row.
                    let once = rows.clone();
                    sort(&mut rows, true);
                    assert_eq!(rows, once);
                    rows.dedup();
                }
                assert_eq!(rows.len(), all.len());
                assert!(all.iter().all(|e| rows.contains(e)), "{rows:?}");
            }
        }
        assert!(with_copies > 0);
    }

    const EXTENSION: [&str; 3] = ["ldconfig", "x86-64-v2", "x86-64-v3"];

    // `cache` with an extension as ldconfig writes it: its own name, and the names of two hwcaps.
    fn with_extension(mut cache: Vec<u8>) -> Vec<u8> {
        let strings = EXTENSION.map(|name| {
            let at = u32::try_from(cache.len()).unwrap();
            cache.extend_from_slice(name.as_bytes());
            cache.push(0);
            at
        });
        cache.resize(cache.len().next_multiple_of(4), 0);
        let at = u32::try_from(cache.len()).unwrap();
        cache[32..36].copy_from_slice(&at.to_le_bytes());
        let generator = [0, 0, strings[0], 8];
        let hwcaps = [1, 0, at + 40, 8];
        let head = [0xeaa4_2174, 2];
        let all = [&head[..], &generator, &hwcaps, &strings[1..]].concat();
        cache.extend(all.iter().flat_map(|word| word.to_le_bytes()));
        cache
    }

    // The strings that the extension of such a cache names.
    fn extension_strings(cache: &[u8]) -> [String; 3] {
        let word = |at: usize| u32_at(cache, at).unwrap();
        let string = |at: usize| {
            let end = cache[at..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8(cache[at..at + end].to_vec()).unwrap()
        };
        let at = word(32);
        assert_eq!([word(at), word(at + 4)], [0xeaa4_2174, 2]);
        let hwcaps = word(at + 32);
        [word(at + 16), word(hwcaps), word(hwcaps + 4)].map(string)
    }

    // The extension names the hwcaps by their places in the file, which move when there are copies.
    #[test]
    fn a_cache_with_hwcaps_gets_copies_and_keeps_its_extension() {
        let names = [
            "lib0.so",
            "lib1500000000.so",
            "lib3000000000.so",
            "liba.so",
            "libb.so",
        ];
        let all = names.map(|name| entry(name, "/a", 0x0303));
        let mut cache = with_extension(encode(&all).unwrap());
        // The entry of `liba.so` is one of the second hwcap.
        let hwcap = [1, 0, 0, 0, 0, 0, 0, 0x40];
        let at = HEADER + 3 * ENTRY + 16;
        cache[at..at + 8].copy_from_slice(&hwcap);
        rewrite(&mut cache, &all, EM_X86_64, true).unwrap();
        let written = parse(&cache).unwrap();
        assert!(written.len() > all.len(), "{written:?}");
        assert!(all_found(&written), "{written:?}");
        assert_eq!(missed(&cache, EM_X86_64, |_, _| false), BTreeMap::new());
        assert_eq!(extension_strings(&cache), EXTENSION);
        for (e, row) in written.iter().zip(cache[HEADER..].as_chunks::<ENTRY>().0) {
            let name = e.level.as_ref().map(|level| &level.name[..]);
            let want = (e.soname == b"liba.so").then_some(&b"x86-64-v3"[..]);
            assert_eq!(name, want, "{e:?}");
            let level = None;
            assert!(all.contains(&Entry { level, ..e.clone() }), "{e:?}");
            assert_eq!(row[16..] == hwcap, want.is_some(), "{e:?}");
        }
        // A cut extension is an error, and no panic.
        let mut cut = with_extension(encode(&all).unwrap());
        cut.truncate(cut.len() - 4);
        assert!(rewrite(&mut cut, &all, EM_X86_64, true).is_err());
    }

    // ldconfig from glibc 2.37 on makes only the marks of `glibc-hwcaps`.
    #[test]
    fn only_the_mark_of_glibc_hwcaps_is_a_level() {
        let all = ["/a", "/b"].map(|dir| entry("liba.so", dir, 0x0303));
        let level = 1 << 62;
        // The mark of the first entry, and whether it is one of a level.
        for (hwcap, is_level) in [
            (0, false),
            (0x2, false),                   // x86_64
            (0x0004_0000_0000_0000, false), // haswell
            (1 << 63, false),               // tls
            (1 << 63 | level, false),
            (level, true),
            (level | 1, true),
            (level | 4 << 32, true), // with an ISA level
        ] {
            let found = |entries: &[Entry]| {
                let mut cache = encode(entries).unwrap();
                cache[HEADER + 16..HEADER + ENTRY].copy_from_slice(&u64::to_le_bytes(hwcap));
                without_level(&cache, EM_X86_64).remove(&b"liba.so"[..])
            };
            let path = |at: usize| all[at].path.clone();
            let want = (path(0), is_level);
            assert_eq!(found(&all[..1]), Some(want), "{hwcap:#x}");
            let want = (path(usize::from(is_level)), false);
            assert_eq!(found(&all), Some(want), "{hwcap:#x}");
        }
    }

    #[test]
    fn missed_lists_the_names_that_the_loader_does_not_find() {
        let names = ["libq0.so", "libq1500000000.so", "libq3000000000.so"];
        let entries = names.map(|name| entry(name, "/a", 0x0303));
        let cache = encode(&entries).unwrap();
        let old = [b"ld.so-1.7.0\0\0\0\0\0", &cache[..]].concat();
        for bytes in [&cache, &old] {
            let missed = missed(bytes, EM_X86_64, |_, _| false);
            assert!(!missed.is_empty());
            for name in names.map(str::as_bytes) {
                let found = loader_opens(&entries, name).is_some();
                assert_eq!(missed.get(name), (!found).then_some(&None), "{missed:?}");
            }
        }
        // No name with such a number, so no search, whatever the order is.
        let plain = ["liba.so", "libb.so", "libc.so"].map(|name| entry(name, "/a", 0x0303));
        assert_eq!(
            missed(&encode(&plain).unwrap(), EM_X86_64, |_, _| false),
            BTreeMap::new()
        );
        assert_eq!(
            missed(b"no cache", EM_X86_64, |_, _| false),
            BTreeMap::new()
        );
    }

    // The two numbers are equal modulo 2^32, so the loader takes the first library for both names.
    #[test]
    fn missed_lists_a_name_for_which_the_loader_takes_another_library() {
        let names = ["libk1.so", "libk4294967297.so"];
        let [one, long] = names.map(|name| entry(name, "/a", 0x0303));
        let missed = |entries: &[Entry]| missed(&encode(entries).unwrap(), EM_X86_64, |_, _| false);
        for [first, second] in [[&one, &long], [&long, &one]] {
            let entries = [first, second].map(Entry::clone);
            assert_eq!(
                loader_opens(&entries, &second.soname),
                Some(&first.path[..])
            );
            let want = BTreeMap::from([(second.soname.clone(), Some(first.path.clone()))]);
            assert_eq!(missed(&entries), want);
        }
        // The loader passes over an entry of another type, and nobody gets such a library.
        let other_type = entry("libk1.so", "/a", 0x0003);
        assert_eq!(missed(&[other_type, long.clone()]), BTreeMap::new());
        // Two copies of one library, in two directories.
        let twice = [long.clone(), entry(names[1], "/b", 0x0303)];
        assert_eq!(missed(&twice), BTreeMap::new());
        // These two are equal in any cache, with a long number beside them or not.
        let zero = ["libk1.so", "libk01.so", "libz4294967297.so"].map(|n| entry(n, "/a", 0x0303));
        for count in [2, 3] {
            let mut zero = zero[..count].to_vec();
            sort(&mut zero, true);
            let at = zero
                .iter()
                .position(|e| e.soname.starts_with(b"libk"))
                .unwrap();
            let (first, second) = (&zero[at], &zero[at + 1]);
            assert_eq!(loader_opens(&zero, &second.soname), Some(&first.path[..]));
            let want = BTreeMap::from([(second.soname.clone(), Some(first.path.clone()))]);
            assert_eq!(missed(&zero), want);
            // Unless both are one file.
            let cache = encode(&zero).unwrap();
            assert_eq!(
                super::missed(&cache, EM_X86_64, |_, _| true),
                BTreeMap::new()
            );
        }
        // An entry with hwcaps is taken only by a processor that has them, so both can be.
        let mut cache = encode(&[long.clone(), one.clone()]).unwrap();
        cache[HEADER + 16] = 1;
        let want = [(one.soname, Some(long.path)), (long.soname, Some(one.path))];
        assert_eq!(
            super::missed(&cache, EM_X86_64, |_, _| false),
            BTreeMap::from(want)
        );
    }

    // Each number is 0 or 2^31, so for each of these names ld.so looks after each other one.
    fn halves<'a>(count: usize, prefix: &'a str, dir: &'a str) -> impl Iterator<Item = Entry> + 'a {
        (0..count).map(move |i| {
            let runs = (0..count.ilog2()).map(|bit| ["0", "2147483648"][i >> bit & 1]);
            let runs: Vec<_> = runs.collect();
            entry(&format!("{prefix}{}.so", runs.join("_")), dir, 0x0303)
        })
    }

    // Quadratic in short steps: a step that reads both names again, or a sort that takes one name off
    // at a time, needs minutes in a debug build.
    #[test]
    fn crafted_names_sort_in_quadratic_time_and_each_is_read_twice() {
        let mut rows: Vec<_> = halves(2048, &"lib".repeat(20), "/a").collect();
        let reads = std::cell::Cell::new(0);
        let start = std::time::Instant::now();
        sort_by_soname(
            &mut rows,
            |e| {
                reads.set(reads.get() + 1);
                &e.soname
            },
            true,
            |_, _| Ordering::Equal,
        );
        assert_eq!(rows.len(), 2048);
        assert!(reads.get() <= 2 * rows.len(), "{} reads", reads.get());
        let took = start.elapsed();
        assert!(took.as_secs() < 30, "{took:?}");
    }

    #[test]
    fn equal_names_with_numbers_2_31_apart_stay_together_in_their_order() {
        let both = halves(16, "lib", "/b").chain(halves(16, "lib", "/a"));
        let mut rows: Vec<_> = both.collect();
        sort(&mut rows, true);
        assert_eq!(rows.len(), 32);
        for pair in rows.as_chunks::<2>().0 {
            assert_eq!(pair[0].soname, pair[1].soname);
            assert!(pair[0].path.starts_with(b"/b/") && pair[1].path.starts_with(b"/a/"));
        }
    }

    // A name with a wrapped number changes the way of the sort, not the order of a list without a circle.
    #[test]
    fn names_without_a_circle_get_the_stable_sort() {
        for signed in [true, false] {
            for len in 0..40 {
                let names = (0..len).map(|i| match i * 7 % 11 {
                    0 => "libz2147483648.so".to_string(),
                    1 => "lib\u{e9}.so".to_string(),
                    n => format!("lib{n}.so.{}", n % 3),
                });
                let mut rows: Vec<_> = names
                    .zip(0..)
                    .map(|(name, i)| entry(&name, &format!("/{i}"), 0x0303))
                    .collect();
                let mut want = rows.clone();
                want.sort_by(|a, b| libcmp(&b.soname, &a.soname, signed));
                sort(&mut rows, signed);
                assert_eq!(rows, want);
            }
        }
    }

    #[test]
    fn number_wraps_past_int() {
        for name in [
            "libq2147483647.so",
            "libq.so.1.2",
            "libq0000000000001.so",
            "",
        ] {
            assert!(!number_wraps(name.as_bytes()), "{name}");
        }
        for name in ["libq2147483648.so", "lib1.so.20261227235959"] {
            assert!(number_wraps(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn parse_refuses_a_cut_header_and_a_cut_entry() {
        let mut header = [MAGIC, &[0; 4]].concat();
        assert_eq!(header.len(), 24);
        assert!(parse(&header).is_err());
        assert!(rewrite(&mut header, &[], EM_X86_64, true).is_err());
        // One entry, of which the flags and the two offsets are there.
        let mut cut = [MAGIC, &1u32.to_le_bytes()].concat();
        cut.resize(HEADER + 12, 0);
        assert!(parse(&cut).is_err());
        assert!(rewrite(&mut cut, &[], EM_X86_64, true).is_err());
        // No entries is a whole cache.
        assert_eq!(parse(&encode(&[]).unwrap()).unwrap(), []);
    }

    #[test]
    fn temporary_files() {
        for name in [
            "libx.so.1.#prelink#",
            "libx.so.1.#prelink#.Ab12Cd",
            "libx.so.1;5f3a",
            "libx.so.1.dpkg-new",
            "libx.so.1.dpkg-tmp",
        ] {
            assert!(skipped(name.as_bytes()), "{name}");
        }
        assert!(!skipped(b"libx.so.1"));
        assert!(!skipped(b"libx.so.1.#prelink#.Ab12C"));
    }
}
