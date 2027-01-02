//! The library folders that the `/etc/ld.so.conf` of a root names, for the walk by glibc's rules. glibc's
//! loader knows them only through `ld.so.cache`, so the reference is how ldconfig reads the file. The root
//! is untrusted: each file and folder is opened inside it, and all that is read has a limit. What cannot be
//! read gives a warning, and the walk goes on without it.
//!
//! A root can have a name in each folder, and each object of a walk can need it. So what the folders have for
//! a name is looked up once (`LdConf::copies`), and a folder is opened by its real path. What is kept for each
//! name, file or folder has a fixed size, or `Way` counted its bytes. A text is built when it is shown.

use super::glibc::cached_by;
#[cfg(test)]
use super::tests::{LEVEL_TEXTS, LOOKUPS};
use super::{
    canonical_by, cut_for_display, is_host, open_dir, open_in, root_option, ElfInfo,
    LinkInfoSource, Way, GLIBC_HWCAPS, PATH_MAX,
};
use crate::display::{escape_for_display, printable};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

const CONF: &str = "/etc/ld.so.conf";

// A normal root has a handful of files and folders, and some thousand libraries.
const BYTES_MAX: u64 = 1 << 20;
const FILES_MAX: usize = 1000;
// Each one that another includes takes more of the stack.
const NESTED_MAX: usize = 100;
const PATTERNS_MAX: usize = 1000;
const FOLDERS_MAX: usize = 1000;
// The names that the patterns look at, and those in the library folders.
const LISTED_MAX: usize = 10_000;
const LIBRARIES_MAX: usize = 200_000;
// What the walks of all paths may cost in `Way`, once for the read and once for the copies. A line costs some
// hundred, but each of 40 links can add more than 100,000.
const WAYS_MAX: usize = 16 << 20;
// The bytes of the library files that the walk reads to learn that it does not take them, and of one file.
// libtensorflow_cc.so.2 of TensorFlow 2.18.0 has 1,048 MiB.
const READS_MAX: u64 = 4 << 30;
const READ_MAX: u64 = 3 << 29;
const TOO_LARGE: &str =
    "leads to library files that are too large to read (more than 1.5 GiB for one, or 4 GiB \
                         for all that the image does not get)";
const WARNINGS_MAX: usize = 10;
// The copies of one name that get a hint.
pub(super) const MISSES_SHOWN: usize = 3;
// The levels of one folder that a text names. An architecture has up to five.
const LEVELS_SHOWN: usize = 8;
// The bytes of a DT_SONAME that count. No file name is as long, so a cut one equals none.
const SONAME_MAX: usize = 256;

/// What one line of an `ld.so.conf` file asks ldconfig for.
#[derive(Debug, PartialEq, Eq)]
pub enum LdConfLine<'a> {
    /// A folder, as written. It can be relative, or end in the `=TYPE` of an older glibc.
    Folder(&'a [u8]),
    /// The patterns of an `include`.
    Include(Vec<&'a [u8]>),
}

/// The lines of an `ld.so.conf` file that name something, as ldconfig reads them. The bytes are not
/// trusted: any input gives lines, never a panic.
pub fn parse_ld_conf(bytes: &[u8]) -> impl Iterator<Item = LdConfLine<'_>> {
    bytes.split(|&b| b == b'\n').filter_map(|line| {
        let end = line.iter().position(|b| matches!(b, b'#' | 0));
        let line = &line[..end.unwrap_or(line.len())];
        let start = line.iter().position(|&b| !is_space(b))?;
        let line = &line[start..];
        let is_blank = |b: &u8| matches!(b, b' ' | b'\t');
        if let Some(patterns) = line.strip_prefix(b"include") {
            if patterns.first().is_some_and(is_blank) {
                let patterns = patterns.split(is_blank).filter(|p| !p.is_empty());
                return Some(LdConfLine::Include(patterns.collect()));
            }
        }
        // A setting of an older glibc, which names no folder.
        let is_hwcap = line.len() > 5 && line[..5].eq_ignore_ascii_case(b"hwcap");
        if is_hwcap && is_blank(&line[5]) {
            return None;
        }
        Some(LdConfLine::Folder(trim_end(line)))
    })
}

// C's `isspace`, which has the vertical tab too.
fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}

fn trim_end(mut text: &[u8]) -> &[u8] {
    while let Some((_, rest)) = text.split_last().filter(|(b, _)| is_space(**b)) {
        text = rest;
    }
    text
}

// One part of a path in a pattern, by the rules of glibc's `fnmatch` in the C locale.
enum Token {
    Byte(u8),
    One,
    Any,
    Set(Box<[bool; 256]>),
}

// A class such as `[[:digit:]]`.
struct Unsupported;

fn tokens(mut part: &[u8]) -> Result<Vec<Token>, Unsupported> {
    let mut tokens = Vec::new();
    while let Some((&first, rest)) = part.split_first() {
        part = rest;
        tokens.push(match first {
            b'?' => Token::One,
            b'*' => Token::Any,
            b'[' => match set(rest)? {
                Some((set, rest)) => {
                    part = rest;
                    Token::Set(set)
                }
                // With no end, it is the byte itself.
                None => Token::Byte(b'['),
            },
            b'\\' if !rest.is_empty() => {
                part = &rest[1..];
                Token::Byte(rest[0])
            }
            byte => Token::Byte(byte),
        });
    }
    Ok(tokens)
}

type Set<'a> = (Box<[bool; 256]>, &'a [u8]);

// The set after a `[`, and what follows it. `None` for one that does not end.
fn set(text: &[u8]) -> Result<Option<Set<'_>>, Unsupported> {
    let negates = matches!(text.first(), Some(b'!' | b'^'));
    let mut set = Box::new([negates; 256]);
    let mut at = usize::from(negates);
    let first = at;
    let byte = |at: &mut usize| {
        *at += usize::from(text.get(*at) == Some(&b'\\'));
        let byte = text.get(*at).copied();
        *at += 1;
        byte
    };
    loop {
        match text.get(at..).unwrap_or_default() {
            [] => return Ok(None),
            [b']', rest @ ..] if at > first => return Ok(Some((set, rest))),
            [b'[', b':' | b'.' | b'=', ..] => return Err(Unsupported),
            _ => {}
        }
        let Some(from) = byte(&mut at) else {
            return Ok(None);
        };
        let mut to = from;
        if text.get(at) == Some(&b'-') && text.get(at + 1).is_some_and(|&b| b != b']') {
            at += 1;
            let Some(end) = byte(&mut at) else {
                return Ok(None);
            };
            to = end;
        }
        for b in from..=to {
            set[usize::from(b)] = !negates;
        }
    }
}

fn matches(tokens: &[Token], name: &[u8]) -> bool {
    // glob matches a leading dot only with a dot.
    if name.first() == Some(&b'.') && !matches!(tokens.first(), Some(Token::Byte(b'.'))) {
        return false;
    }
    let (mut t, mut n) = (0, 0);
    // The last `*`, and where the name goes on after it.
    let mut star = None;
    while n < name.len() {
        let fits = match tokens.get(t) {
            Some(Token::Any) => {
                star = Some((t, n));
                t += 1;
                continue;
            }
            Some(Token::One) => true,
            Some(Token::Byte(b)) => *b == name[n],
            Some(Token::Set(set)) => set[usize::from(name[n])],
            None => false,
        };
        if fits {
            (t, n) = (t + 1, n + 1);
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            (t, n) = (at + 1, from + 1);
        } else {
            return false;
        }
    }
    tokens[t..].iter().all(|token| matches!(token, Token::Any))
}

/// The folders that the `/etc/ld.so.conf` of a root names, in order, and the files in them.
#[derive(Clone, Default)]
pub(super) struct LdConf {
    // As the file names them, each folder once.
    folders: Vec<PathBuf>,
    // The real path of each, where the walk looks.
    real: Vec<PathBuf>,
    // The place in `folders` by either path.
    places: HashMap<PathBuf, usize>,
    // The folders that hold each name. ldconfig lists them too.
    names: HashMap<String, Vec<usize>>,
    // The same for the folders below `glibc-hwcaps`, each with its name.
    levels: HashMap<String, Vec<(usize, Rc<OsStr>)>>,
    looked: RefCell<Looked>,
}

// What `LdConf::copies` found before.
#[derive(Clone, Default)]
struct Looked {
    way: Way,
    // What is left of `READS_MAX`.
    bytes: u64,
    copies: HashMap<(String, Arch), Rc<Copies>>,
    // By device and inode, so links to one file give one read.
    facts: HashMap<(u64, u64, Arch), Facts>,
}

// What `ElfInfo::fits` compares.
type Arch = (bool, u16, bool, u32);

// What one file is to a program.
#[derive(Clone)]
struct Facts {
    fit: Fit,
    // The DT_SONAME, cut at `SONAME_MAX`.
    own: Option<Rc<str>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    Fits,
    OtherAbi,
    OtherArch,
    NoElf,
    Unread,
    TooLarge,
}

impl Facts {
    fn of(read: anyhow::Result<Option<ElfInfo>>, binary: &ElfInfo) -> Self {
        let (fit, own) = match read {
            Ok(Some(info)) if info.fits(binary) => (Fit::Fits, info.soname),
            Ok(Some(info)) if info.has_arch_of(binary) => (Fit::OtherAbi, info.soname),
            Ok(Some(info)) => (Fit::OtherArch, info.soname),
            Ok(None) => (Fit::NoElf, None),
            Err(_) => (Fit::Unread, None),
        };
        let own = own.map(|own| {
            let (start, rest) = own.split_at(own.ceil_char_boundary(SONAME_MAX));
            match rest {
                "" => start.into(),
                // ldconfig caches no name with a slash.
                _ if rest.contains('/') => format!("{start}/...").into(),
                _ => format!("{start}...").into(),
            }
        });
        Self { fit, own }
    }
}

/// A file and its real path.
pub(super) type Copy = (PathBuf, PathBuf);

/// What the folders of `ld.so.conf` have for a name.
#[derive(Default)]
pub(super) struct Copies {
    /// The one that the loader takes from the cache.
    pub(super) taken: Option<Copy>,
    /// Else the first folders with a copy that it does not take.
    pub(super) misses: Vec<Miss>,
    /// How many more copies it does not take, and whether the walk stopped before the last folder.
    pub(super) more: usize,
    pub(super) is_cut: bool,
    /// The copies for some CPUs that fit, by the place of the folder.
    pub(super) hwcaps: BTreeMap<usize, Levels>,
    // The first place in `hwcaps`, and the first that has another file than the first one there.
    first: Option<usize>,
    second: Option<usize>,
}

/// A copy that the loader does not take.
pub(super) struct Miss {
    pub(super) place: usize,
    // The name of the real file.
    file: Box<OsStr>,
    facts: Facts,
}

impl Miss {
    /// Why it does not take it for `name`.
    pub(super) fn why(&self, name: &str) -> String {
        if self.facts.fit == Fit::TooLarge {
            return "but Scratchsmith does not read it: it has more than 1.5 GiB, or such files have more than \
                    4 GiB in all."
                .to_owned();
        }
        let cached = cached_by(name, self.facts.own.as_deref(), self.file.as_bytes());
        if let Some(why) = cached.miss() {
            return format!(
                "and ldconfig does not cache it under that name: {why}. So the loader does not find it \
                 there."
            );
        }
        let why = match self.facts.fit {
            Fit::Fits | Fit::OtherArch => "but it is for another architecture.",
            Fit::OtherAbi => "but it is for another byte order or ARM float type.",
            Fit::NoElf => "but it is no ELF file.",
            Fit::Unread | Fit::TooLarge => "but it cannot be read as an ELF file.",
        };
        why.to_owned()
    }
}

/// The copies of a name below the `glibc-hwcaps` of one folder.
#[derive(Default)]
pub(super) struct Levels {
    // By level, each with the real file.
    all: Vec<(Rc<OsStr>, Rc<Path>)>,
    // How many lead to each file.
    files: HashMap<Rc<Path>, usize>,
}

impl Levels {
    /// Whether one is another file than `picked`.
    pub(super) fn has_other(&self, picked: Option<&Path>) -> bool {
        let same = picked.and_then(|picked| self.files.get(picked));
        self.all.len() > same.copied().unwrap_or(0)
    }

    /// The levels of those that are another file than `picked`, for a message.
    pub(super) fn shown(&self, picked: Option<&Path>) -> String {
        #[cfg(test)]
        LEVEL_TEXTS.set(LEVEL_TEXTS.get() + 1);
        let others = self.all.iter().filter(|(_, real)| Some(&**real) != picked);
        let mut others = others.map(|(level, _)| level_for_display(level));
        let mut shown: Vec<_> = others.by_ref().take(LEVELS_SHOWN).collect();
        let more = others.count();
        if more > 0 {
            shown.push(format!("{more} more"));
        }
        join_levels(&shown)
    }
}

impl Copies {
    /// The first folder with a level copy that is another file than `picked`.
    pub(super) fn first_other(&self, picked: &Path) -> Option<usize> {
        let mut places = [self.first, self.second].into_iter().flatten();
        places.find(|place| self.hwcaps[place].has_other(Some(picked)))
    }
}

impl LdConf {
    /// Read the file of `root`. The host has none: the walk never trusts its loader state.
    pub(super) fn read(root: &Path) -> Self {
        if is_host(root) {
            return Self::default();
        }
        let warnings = Warnings::new(root);
        let mut reader = Reader {
            root,
            warnings: &warnings,
            way: Way::with_limit(WAYS_MAX),
            bytes: BYTES_MAX,
            files: FILES_MAX,
            patterns: PATTERNS_MAX,
            folders: FOLDERS_MAX,
            listed: LISTED_MAX,
            open: Vec::new(),
            read: HashSet::new(),
            real: HashSet::new(),
            found: Vec::new(),
        };
        // Past a limit, those found before it count.
        let _ = reader.file(Path::new(CONF));
        Self::list(&warnings, reader.found, LIBRARIES_MAX, &mut reader.way)
    }

    // With the names in `folders`, at most `left`. Each is as named, with its real path.
    fn list(warnings: &Warnings, folders: Vec<Copy>, mut left: usize, way: &mut Way) -> Self {
        let root = warnings.root;
        let (folders, real): (Vec<_>, Vec<_>) = folders.into_iter().unzip();
        let places = |paths: &[PathBuf]| paths.iter().cloned().zip(0..).collect::<Vec<_>>();
        let mut conf = LdConf {
            places: [places(&folders), places(&real)]
                .concat()
                .into_iter()
                .collect(),
            folders,
            real,
            ..Self::default()
        };
        conf.looked.get_mut().way = Way::with_limit(WAYS_MAX);
        conf.looked.get_mut().bytes = READS_MAX;
        for (i, folder) in conf.folders.iter().enumerate() {
            let has_levels = |name: &Vec<u8>| name == GLIBC_HWCAPS.as_bytes();
            let mut listed = names_in(root, &conf.real[i], &mut left);
            if matches!(&listed, Ok(Some(names)) if names.iter().any(has_levels)) {
                let at = conf.real[i].join(GLIBC_HWCAPS);
                if !list_levels(root, (i, &at), &mut left, way, &mut conf.levels) {
                    listed = Ok(None);
                }
                if way.is_spent() {
                    warn_of_levels(root, "leads to paths that are too long in all");
                }
            }
            let Ok(Some(names)) = listed else {
                let shown = shown(&in_image(root, folder));
                let what = format!("{shown}, a folder that {CONF} names,");
                let Err(e) = listed else {
                    let why = format!(
                        "has too many files (more than {LIBRARIES_MAX} in all), and Scratchsmith reads \
                         no more"
                    );
                    warn(root, &what, &why);
                    break;
                };
                warnings.add(&what, &format!("cannot be read ({e})"));
                continue;
            };
            for name in names {
                if let Ok(name) = String::from_utf8(name) {
                    conf.names.entry(name).or_default().push(i);
                }
            }
        }
        conf
    }

    pub(super) fn folders(&self) -> &[PathBuf] {
        &self.folders
    }

    /// The place in the order of `dir`, by its path as named or its real one.
    pub(super) fn place(&self, dir: &Path) -> Option<usize> {
        self.places.get(dir).copied()
    }

    /// The path of the folder at `place`, as named.
    pub(super) fn named(&self, place: usize) -> &Path {
        &self.folders[place]
    }

    pub(super) fn real(&self, place: usize) -> &Path {
        &self.real[place]
    }

    /// The real path of `found`, if `copies` gave it for `binary`.
    pub(super) fn real_of(&self, found: &Path, binary: &ElfInfo) -> Option<PathBuf> {
        let name = found.file_name()?.to_str()?;
        let looked = self.looked.borrow();
        let copies = looked.copies.get(&(name.to_owned(), arch_of(binary)))?;
        let (at, real) = copies.taken.as_ref()?;
        (at == found).then(|| real.clone())
    }

    /// Whether a folder has a file `name`.
    pub(super) fn has(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    /// What the folders have for `name`, for a program such as `binary`. Each file is looked at once. Each
    /// read is released but that of a file that the walk takes, `picked` or `taken`.
    pub(super) fn copies(
        &self,
        name: &str,
        (root, binary): (&Path, &ElfInfo),
        source: &dyn LinkInfoSource,
        picked: Option<&Path>,
    ) -> Rc<Copies> {
        // The name can be any text then.
        if !self.has(name) && !self.levels.contains_key(name) {
            return Rc::default();
        }
        let key = (name.to_owned(), arch_of(binary));
        let mut looked = self.looked.borrow_mut();
        if let Some(copies) = looked.copies.get(&key) {
            return copies.clone();
        }
        let mut copies = Copies::default();
        let release = |real: &Path, cost: Option<u64>| {
            if cost.is_some() && Some(real) != picked {
                source.release(root, real);
            }
        };
        for &i in self.names.get(name).into_iter().flatten() {
            let at = self.real[i].join(name);
            let Some((real, facts, cost)) = looked.file((root, binary), &at, source, picked) else {
                continue;
            };
            if facts.fit == Fit::TooLarge {
                let effect =
                    format!("{MISSING}, or come from a later folder than the loader takes it from");
                warn_that(root, CONF, TOO_LARGE, &effect);
            }
            let file = real.file_name().unwrap_or_default();
            let cached = cached_by(name, facts.own.as_deref(), file.as_bytes());
            if facts.fit == Fit::Fits && cached.miss().is_none() {
                if picked.is_some() {
                    // The walk takes another file.
                    release(&real, cost);
                } else {
                    looked.bytes += cost.unwrap_or(0);
                }
                copies.taken = Some((at, real));
                break;
            }
            release(&real, cost);
            if copies.misses.len() < MISSES_SHOWN {
                copies.misses.push(Miss {
                    place: i,
                    file: file.into(),
                    facts,
                });
            } else {
                copies.more += 1;
            }
        }
        copies.is_cut = looked.way.is_spent();
        for (i, level) in self.levels.get(name).into_iter().flatten() {
            let at = self.real[*i].join(GLIBC_HWCAPS).join(&**level).join(name);
            let Some((real, facts, cost)) = looked.file((root, binary), &at, source, picked) else {
                continue;
            };
            release(&real, cost);
            if facts.fit == Fit::TooLarge {
                warn_of_levels(root, TOO_LARGE);
            }
            if facts.fit == Fit::Fits {
                let real: Rc<Path> = real.into();
                let levels = copies.hwcaps.entry(*i).or_default();
                levels.all.push((level.clone(), real.clone()));
                *levels.files.entry(real).or_default() += 1;
            }
        }
        for levels in copies.hwcaps.values_mut() {
            levels.all.sort();
        }
        if let Some((&place, levels)) = copies.hwcaps.first_key_value() {
            let (_, file) = &levels.all[0];
            let mut places = copies.hwcaps.iter();
            let second = places.find(|(_, levels)| levels.has_other(Some(file)));
            (copies.first, copies.second) = (Some(place), second.map(|(&place, _)| place));
        }
        let copies = Rc::new(copies);
        looked.copies.insert(key, copies.clone());
        copies
    }
}

fn arch_of(info: &ElfInfo) -> Arch {
    (info.is_64, info.machine, info.big_endian, info.arm_float)
}

impl Looked {
    // The real path of `at`, if it is a regular file, its facts, and the bytes if this read it. The walk has
    // read `picked`, so that one has no limit here.
    fn file(
        &mut self,
        (root, binary): (&Path, &ElfInfo),
        at: &Path,
        source: &dyn LinkInfoSource,
        picked: Option<&Path>,
    ) -> Option<(PathBuf, Facts, Option<u64>)> {
        #[cfg(test)]
        LOOKUPS.set(LOOKUPS.get() + 1);
        if self.way.is_spent() {
            return None;
        }
        // The read walks it again.
        self.way.restart();
        let real = canonical_by(root, at, &mut self.way);
        if self.way.is_spent() {
            warn(root, CONF, TOO_LONG);
        }
        let real = real?;
        let meta = std::fs::metadata(&real)
            .ok()
            .filter(std::fs::Metadata::is_file)?;
        let key = (meta.dev(), meta.ino(), arch_of(binary));
        if let Some(facts) = self.facts.get(&key) {
            return Some((real, facts.clone(), None));
        }
        let cost = if picked == Some(&*real) {
            0
        } else {
            meta.len()
        };
        if cost > READ_MAX.min(self.bytes) {
            let fit = Fit::TooLarge;
            return Some((real, Facts { fit, own: None }, None));
        }
        self.bytes -= cost;
        let facts = Facts::of(source.read_regular_in(root, &real), binary);
        self.facts.insert(key, facts.clone());
        Some((real, facts, Some(cost)))
    }
}

// Add the names in the folders of `hwcaps` to `levels`. False if there are more than `left`.
fn list_levels(
    root: &Path,
    (place, hwcaps): (usize, &Path),
    left: &mut usize,
    way: &mut Way,
    levels: &mut HashMap<String, Vec<(usize, Rc<OsStr>)>>,
) -> bool {
    // What cannot be read gives no note.
    let mut names = |at: &Path| match canonical_by(root, at, way) {
        Some(real) => names_in(root, &real, left).unwrap_or(Some(Vec::new())),
        None => Some(Vec::new()),
    };
    let Some(folders) = names(hwcaps) else {
        return false;
    };
    for folder in folders {
        let level: Rc<OsStr> = OsStr::from_bytes(&folder).into();
        let Some(files) = names(&hwcaps.join(&*level)) else {
            return false;
        };
        for name in files
            .into_iter()
            .filter_map(|name| String::from_utf8(name).ok())
        {
            levels.entry(name).or_default().push((place, level.clone()));
        }
    }
    true
}

const TOO_LONG: &str = "leads to paths that are too long in all, and Scratchsmith reads no more";

/// The name of a `glibc-hwcaps` level, for `join_levels`.
pub(super) fn level_for_display(level: &OsStr) -> String {
    format!("`{}`", escape_for_display(&level.to_string_lossy()))
}

/// A list for a message: `x86-64-v3` and `x86-64-v4`.
pub(super) fn join_levels(names: &[String]) -> String {
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `printable` for a path of a root, which can be longer than any that opens.
pub(super) fn shown(path: &Path) -> String {
    printable(Path::new(&cut_for_display(path)))
}

// The path in the image of `path` under `root`.
pub(super) fn in_image(root: &Path, path: &Path) -> PathBuf {
    Path::new("/").join(path.strip_prefix(root).unwrap_or(path))
}

const MISSING: &str = "a library that only ld.so.conf leads to can be missing";

fn warn(root: &Path, what: &str, why: &str) {
    warn_that(root, what, why, MISSING);
}

fn warn_that(root: &Path, what: &str, why: &str, effect: &str) {
    crate::stderr::once(format_args!(
        "warning: in the root of {}, {what} {why}. So {effect}",
        root_option(root)
    ));
}

// For a limit that only the copies for some CPUs meet.
fn warn_of_levels(root: &Path, why: &str) {
    crate::stderr::once(format_args!(
        "warning: in the root of {}, {CONF} {why}. So a note about a glibc-hwcaps copy can be missing",
        root_option(root)
    ));
}

// The warnings that do not end the read. An untrusted root can have one for each file.
struct Warnings<'a> {
    root: &'a Path,
    told: RefCell<HashSet<String>>,
}

impl<'a> Warnings<'a> {
    fn new(root: &'a Path) -> Self {
        let told = RefCell::default();
        Self { root, told }
    }

    fn add(&self, what: &str, why: &str) {
        let mut told = self.told.borrow_mut();
        let line = format!("{what} {why}");
        if told.contains(&line) {
            return;
        }
        if told.len() < WARNINGS_MAX {
            told.insert(line);
            warn(self.root, what, why);
        } else {
            let rest = "leads to more that Scratchsmith cannot read, and it does not name the rest";
            warn(self.root, CONF, rest);
        }
    }
}

// The names in `folder`, or `None` if there are more than `left`.
fn names_in(
    root: &Path,
    folder: &Path,
    left: &mut usize,
) -> rustix::io::Result<Option<Vec<Vec<u8>>>> {
    // An empty path does not open, and `..` of the root is the root.
    let up = root.join("..");
    let dir = open_dir(root, if folder == root { &up } else { folder })?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let Some(rest) = left.checked_sub(1) else {
            return Ok(None);
        };
        *left = rest;
        names.push(name.to_vec());
    }
    Ok(Some(names))
}

struct Reader<'a> {
    root: &'a Path,
    warnings: &'a Warnings<'a>,
    // What is left of each limit.
    way: Way,
    bytes: u64,
    files: usize,
    patterns: usize,
    folders: usize,
    listed: usize,
    // The files that the one being read was included from.
    open: Vec<FileKey>,
    read: HashSet<FileKey>,
    // The real path of each folder.
    real: HashSet<PathBuf>,
    // Each folder as named, with its real path.
    found: Vec<Copy>,
}

// The real folder of a file, which a relative pattern in it starts from, its device and its inode.
type FileKey = (Option<PathBuf>, u64, u64);

// A limit that ends the whole read.
struct Full;

impl Reader<'_> {
    fn host(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    fn full(&self, at: &Path, what: &str) -> Full {
        let why = format!("leads to more than {what}, and Scratchsmith reads no more");
        warn(self.root, &shown(at), &why);
        Full
    }

    // The real path of `path` for the file `from`. An open of a path that this walked costs no more.
    fn real(&mut self, from: &Path, path: &Path) -> Result<Option<PathBuf>, Full> {
        let real = canonical_by(self.root, path, &mut self.way);
        self.pay(from, 0)?;
        Ok(real)
    }

    fn pay(&mut self, from: &Path, cost: usize) -> Result<(), Full> {
        if self.way.pays(cost) {
            return Ok(());
        }
        warn(self.root, &shown(from), TOO_LONG);
        Err(Full)
    }

    // `path` is as the image names it.
    fn file(&mut self, path: &Path) -> Result<(), Full> {
        let host = self.host(path);
        self.real(path, &host)?;
        let folder = match host.parent() {
            Some(dir) => self.real(path, dir)?,
            None => None,
        };
        let warnings = self.warnings;
        let fails = |why: &str| warnings.add(&shown(path), why);
        let opened = open_in(self.root, &host, true);
        let opened = opened.and_then(|file| Ok((file.metadata()?, file)));
        let (meta, mut file) = match opened {
            Ok((meta, _)) if meta.is_dir() => return Ok(()),
            Ok((meta, file)) if meta.is_file() => (meta, file),
            Ok(_) => {
                fails("is no regular file");
                return Ok(());
            }
            Err(e) if is_absent(e.kind()) => return Ok(()),
            Err(e) => {
                fails(&format!("cannot be read ({e})"));
                return Ok(());
            }
        };
        let key = (folder, meta.dev(), meta.ino());
        if self.open.contains(&key) {
            fails("includes itself");
            return Ok(());
        }
        if !self.read.insert(key.clone()) {
            return Ok(());
        }
        let mut text = Vec::new();
        let read = (&mut file).take(self.bytes + 1).read_to_end(&mut text);
        if let Err(e) = read {
            fails(&format!("cannot be read ({e})"));
            return Ok(());
        }
        let Some(bytes) = self.bytes.checked_sub(text.len() as u64) else {
            return Err(self.full(path, "1 MiB of text"));
        };
        self.bytes = bytes;
        self.open.push(key);
        if self.open.len() > NESTED_MAX {
            return Err(self.full(path, &format!("{NESTED_MAX} files inside each other")));
        }
        for line in parse_ld_conf(&text) {
            match line {
                LdConfLine::Folder(folder) => self.folder(path, folder)?,
                LdConfLine::Include(patterns) => {
                    for pattern in patterns {
                        for included in self.included(path, pattern)? {
                            // Also one that is no file, or was read before.
                            let Some(files) = self.files.checked_sub(1) else {
                                return Err(self.full(path, &format!("{FILES_MAX} files")));
                            };
                            self.files = files;
                            self.file(&included)?;
                        }
                    }
                }
            }
        }
        self.open.pop();
        Ok(())
    }

    fn folder(&mut self, from: &Path, text: &[u8]) -> Result<(), Full> {
        // ldconfig reads a relative one from its working directory, which cannot be known.
        if !text.starts_with(b"/") || text.len() >= PATH_MAX {
            return Ok(());
        }
        let Some(folders) = self.folders.checked_sub(1) else {
            return Err(self.full(from, &format!("{FOLDERS_MAX} folders")));
        };
        self.folders = folders;
        // glibc took a `=TYPE` off up to 2.36. Since 2.37 it is a part of the name.
        let named = text.iter().position(|&b| b == b'=');
        let named = named.map(|end| trim_end(&text[..end]));
        for text in [Some(text), named].into_iter().flatten() {
            let path = Path::new(OsStr::from_bytes(text));
            let host = self.host(path);
            // Also for `/`, which ldconfig skips.
            let real = self.real(from, &host)?.filter(|real| real.is_dir());
            let Some(real) = real.filter(|_| host != self.root) else {
                continue;
            };
            if self.real.insert(real.clone()) {
                // Without the links, a `..` leads to another folder.
                let climbs = host.components().any(|part| part == Component::ParentDir);
                let named = if climbs { real.clone() } else { host };
                self.found.push((named, real));
            }
            break;
        }
        Ok(())
    }

    // The paths that `pattern` in the file `from` gives, in the order of glob.
    fn included(&mut self, from: &Path, pattern: &[u8]) -> Result<Vec<PathBuf>, Full> {
        let Some(patterns) = self.patterns.checked_sub(1) else {
            return Err(self.full(from, &format!("{PATTERNS_MAX} include patterns")));
        };
        self.patterns = patterns;
        let parts = pattern.split(|&b| b == b'/').filter(|p| !p.is_empty());
        // No name is longer. The lengths come first, because many `[` with no end take `tokens` quadratic time.
        let parts = parts.map(|part| (part.len() <= 255).then(|| tokens(part).ok()).flatten());
        let parts = (pattern.len() < PATH_MAX).then(|| parts.collect::<Option<Vec<_>>>());
        let Some(parts) = parts.flatten() else {
            let text = String::from_utf8_lossy(pattern);
            let text = escape_for_display(&text[..text.floor_char_boundary(200)]);
            let why = format!("has an include pattern that Scratchsmith cannot read (`{text}`)");
            self.warnings.add(&shown(from), &why);
            return Ok(Vec::new());
        };
        let start = if pattern.starts_with(b"/") {
            Path::new("/")
        } else {
            from.parent().unwrap_or(Path::new("/"))
        };
        let mut paths = vec![start.to_path_buf()];
        // The parts with no pattern since the last one, joined once to each path.
        let mut plain = PathBuf::new();
        let join = |path: &Path, plain: &Path| match plain.as_os_str() {
            none if none.is_empty() => path.to_path_buf(),
            _ => path.join(plain),
        };
        for part in parts {
            let literal = part.iter().map(|token| match token {
                Token::Byte(b) => Some(*b),
                _ => None,
            });
            if let Some(name) = literal.collect::<Option<Vec<u8>>>() {
                plain.push(OsStr::from_bytes(&name));
                continue;
            }
            let mut found = Vec::new();
            for path in &paths {
                let path = &join(path, &plain);
                let host = self.host(path);
                self.real(from, &host)?;
                let names = match names_in(self.root, &host, &mut self.listed) {
                    Ok(Some(names)) => names,
                    Ok(None) => {
                        return Err(self.full(from, &format!("{LISTED_MAX} names for its patterns")))
                    }
                    Err(e) if is_absent(std::io::Error::from(e).kind()) => continue,
                    Err(e) => {
                        let why = format!("cannot be read ({e})");
                        self.warnings.add(&shown(path), &why);
                        continue;
                    }
                };
                for name in names.iter().filter(|name| matches(&part, name)) {
                    // Else 10,000 paths of the longest length are kept.
                    self.pay(from, path.as_os_str().len() + name.len())?;
                    found.push(path.join(OsStr::from_bytes(name)));
                }
            }
            paths = found;
            plain = PathBuf::new();
        }
        self.pay(from, paths.len() * plain.as_os_str().len())?;
        let mut paths: Vec<_> = paths.iter().map(|path| join(path, &plain)).collect();
        paths.sort_unstable_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
        Ok(paths)
    }
}

fn is_absent(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::resolver::tests::{with_both_opens, WALKED};
    use std::fs;
    use std::os::unix::fs::symlink;

    // A root with these files, and the folders `/d/a` to `/d/e`.
    struct Tree(tempfile::TempDir, PathBuf);

    impl Tree {
        fn new(files: &[(&str, &str)]) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap().join("root");
            for dir in ["etc/c", "d/a", "d/b", "d/c", "d/d", "d/e"] {
                fs::create_dir_all(root.join(dir)).unwrap();
            }
            let tree = Self(tmp, root);
            for (at, text) in files {
                fs::write(tree.at(at), text).unwrap();
            }
            tree
        }

        fn at(&self, path: &str) -> PathBuf {
            self.1.join(path.trim_start_matches('/'))
        }

        // The folders, as the image names them, and the warnings.
        fn read(&self) -> (Vec<String>, Vec<String>) {
            crate::stderr::new_run();
            let conf = LdConf::read(&self.1);
            let folders = conf.folders().iter().map(|dir| in_image(&self.1, dir));
            let folders = folders.map(|dir| dir.to_str().unwrap().to_owned());
            (folders.collect(), crate::stderr::said())
        }

        fn warns(&self, folders: &[&str], start: &str) {
            let (found, said) = self.read();
            assert_eq!(found, folders);
            let root = self.1.display();
            let end = "So a library that only ld.so.conf leads to can be missing";
            let want = format!("warning: in the root of --sysroot {root}, {start}. {end}");
            assert_eq!(said, [want]);
        }
    }

    #[test]
    fn a_warning_names_the_image_of_the_root() {
        let tree = Tree::new(&[("/etc/ld.so.conf", "include /etc/ld.so.conf\n/d/a\n")]);
        let _held = crate::resolver::hold_root(&tree.1, Some("img@sha256:0"));
        let want = "warning: in the root of --sysroot-image img@sha256:0, /etc/ld.so.conf includes itself. \
                    So a library that only ld.so.conf leads to can be missing";
        assert_eq!(
            tree.read(),
            (vec!["/d/a".to_owned()], vec![want.to_owned()])
        );
    }

    // What ldconfig of glibc 2.17 to 2.41 reads, but for a `=TYPE`, which it takes off only up to 2.36.
    #[test]
    fn the_lines_are_those_of_ldconfig() {
        use LdConfLine::{Folder, Include};
        for (line, want) in [
            ("", None),
            (" \t\x0b\x0c", None),
            ("# /d/a", None),
            ("\t/d/a # b", Some(Folder(b"/d/a"))),
            ("\x0b/d/a \t\r", Some(Folder(b"/d/a"))),
            ("/d/a\0/d/b", Some(Folder(b"/d/a"))),
            ("/d/a /d/b", Some(Folder(b"/d/a /d/b"))),
            ("/d/a:/d/b,c", Some(Folder(b"/d/a:/d/b,c"))),
            ("include a\t b # c", Some(Include(vec![b"a", b"b"]))),
            ("include\ta\r", Some(Include(vec![b"a\r"]))),
            ("include ", Some(Include(vec![]))),
            ("include", Some(Folder(b"include"))),
            ("INCLUDE a", Some(Folder(b"INCLUDE a"))),
            ("hwcap 1 a", None),
            ("HwCap\ta", None),
            ("hwcap", Some(Folder(b"hwcap"))),
        ] {
            let found: Vec<_> = parse_ld_conf(line.as_bytes()).collect();
            assert_eq!(found, Vec::from_iter(want), "{line:?}");
        }
        let found: Vec<_> = parse_ld_conf(b"/d/b\n\n/d/a").collect();
        assert_eq!(found, [Folder(b"/d/b"), Folder(b"/d/a")]);
    }

    #[test]
    fn a_pattern_matches_as_in_glob() {
        for (pattern, name, want) in [
            ("*.conf", "a.conf", true),
            ("*.conf", "a.conf.b", false),
            ("*.conf", ".a.conf", false),
            ("?a", ".a", false),
            ("[.]a", ".a", false),
            (".*", ".a", true),
            ("*a*b", "xaxbab", true),
            ("*a*b", "xaxba", false),
            ("**", "a", true),
            ("x[1-3]", "x2", true),
            ("x[3-1]", "x2", false),
            ("x[!1-3]", "x2", false),
            ("x[^1-3]", "x4", true),
            ("x[]a]", "x]", true),
            ("x[a-]", "x-", true),
            ("x[\\]]", "x]", true),
            ("x[1", "x[1", true),
            ("x[", "x[", true),
            ("x[a-", "x[a-", true),
            ("x[a\\", "x[a", false),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("a\\", "a\\", true),
        ] {
            let tokens = tokens(pattern.as_bytes()).ok().unwrap();
            assert_eq!(matches(&tokens, name.as_bytes()), want, "{pattern} {name}");
        }
        assert!(tokens(b"[[:digit:]]").is_err());
    }

    #[test]
    fn the_folders_come_in_the_order_of_the_files() {
        let tree = Tree::new(&[
            (
                CONF,
                "include c/*.conf\n/d/e/\n/d/./a\nd/b\n/d/none\n/etc/passwd\n//\n/d/../d/b=libc6\n\
                 include none.conf\n/d/link\n",
            ),
            ("/etc/passwd", ""),
            ("/etc/c/2.conf", "/d/c"),
            (
                "/etc/c/1.conf",
                "include ../../etc/?/x[1].cnf\n/d/d\n/d/c\n",
            ),
            ("/etc/c/x1.cnf", "/d/a"),
            ("/etc/c/.0.conf", "/d/b"),
        ]);
        symlink("/d/b", tree.at("/d/link")).unwrap();
        fs::create_dir(tree.at("/etc/c/3.conf")).unwrap();
        let want = ["/d/a", "/d/d", "/d/c", "/d/e", "/d/b"];
        assert_eq!(tree.read(), (want.map(str::to_owned).into(), vec![]));
        // The name of a folder can hold a `=`.
        fs::create_dir(tree.at("/d/a=b")).unwrap();
        fs::write(tree.at(CONF), "/d/a=b\n").unwrap();
        assert_eq!(tree.read(), (vec!["/d/a=b".to_owned()], vec![]));
        fs::remove_file(tree.at(CONF)).unwrap();
        assert_eq!(tree.read(), (vec![], vec![]));
    }

    #[test]
    fn only_the_root_is_read() {
        let tree = Tree::new(&[(CONF, "include /etc/c/*\n/d/out\n/../d/a\n")]);
        let outside = tree.0.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("x.conf"), "/d/b").unwrap();
        // Each leads to the file or the folder only on the host.
        symlink(outside.join("x.conf"), tree.at("/etc/c/1")).unwrap();
        symlink("../../../outside/x.conf", tree.at("/etc/c/2")).unwrap();
        symlink(&outside, tree.at("/d/out")).unwrap();
        assert_eq!(tree.read(), (vec!["/d/a".to_owned()], vec![]));
        assert_eq!(LdConf::read(Path::new("/")).folders().len(), 0);
    }

    #[test]
    fn what_cannot_be_read_warns_and_the_rest_counts() {
        let tree = Tree::new(&[(CONF, "/d/a\ninclude c/*\n/d/b\n"), ("/etc/c/x", "")]);
        let x = tree.at("/etc/c/x");
        let both = ["/d/a", "/d/b"];
        // An open that waits for a writer would hang.
        fs::remove_file(&x).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &x,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RWXU,
            0,
        )
        .unwrap();
        tree.warns(&both, "/etc/c/x is no regular file");
        fs::remove_file(&x).unwrap();
        fs::write(&x, "include ../ld.so.conf\n/d/c\n").unwrap();
        tree.warns(
            &["/d/a", "/d/c", "/d/b"],
            "/etc/c/../ld.so.conf includes itself",
        );
        fs::remove_file(&x).unwrap();
        symlink("x", &x).unwrap();
        let (found, said) = tree.read();
        assert_eq!(found, both);
        assert!(
            said[0].contains("/root, /etc/c/x cannot be read ("),
            "{said:?}"
        );
        fs::remove_file(&x).unwrap();
        fs::write(
            tree.at(CONF),
            "/d/a\ninclude c/[[:digit:]] c/\x1b[[.a.]]\n/d/b",
        )
        .unwrap();
        let (found, said) = tree.read();
        assert_eq!((found.len(), said.len()), (2, 2), "{said:?}");
        let why =
            "/root, /etc/ld.so.conf has an include pattern that Scratchsmith cannot read (`c/";
        assert!(said.iter().all(|line| line.contains(why)), "{said:?}");
        assert!(!said.concat().contains('\x1b'), "{said:?}");
        // Read before its length is checked, each of these would take minutes.
        for sep in ["", "/"] {
            let text = format!("/d/a\ninclude {sep}{}\n/d/b\n", "[".repeat(1_000_000));
            fs::write(tree.at(CONF), text).unwrap();
            let (found, said) = tree.read();
            assert_eq!((found.len(), said.len()), (2, 1), "{said:?}");
            assert!(said[0].contains(why.trim_end_matches("c/")), "{said:?}");
        }
    }

    #[test]
    fn each_limit_ends_the_read_with_one_warning() {
        let more =
            |what: &str| format!("leads to more than {what}, and Scratchsmith reads no more");
        let conf = |text: &str| Tree::new(&[(CONF, text)]);
        let limit = usize::try_from(BYTES_MAX).unwrap();
        let full = "/d/a\n".to_owned() + &"#".repeat(limit - 5);
        assert_eq!(conf(&full).read(), (vec!["/d/a".to_owned()], vec![]));
        let warns = |tree: &Tree, folders: &[&str], at: &str, what: &str| {
            tree.warns(folders, &format!("{at} {}", more(what)));
        };
        warns(&conf(&(full + "#")), &[], CONF, "1 MiB of text");
        let lines = "/d/a\n".repeat(FOLDERS_MAX);
        assert_eq!(conf(&lines).read().1, [""; 0]);
        warns(&conf(&(lines + "/d/b")), &["/d/a"], CONF, "1000 folders");
        let lines = "/d/a\n".to_owned() + &"include none\n".repeat(PATTERNS_MAX);
        assert_eq!(conf(&lines).read().1, [""; 0]);
        warns(
            &conf(&(lines + "include x")),
            &["/d/a"],
            CONF,
            "1000 include patterns",
        );
        let tree = conf("include c/*\n");
        for i in 1..=FILES_MAX {
            fs::write(tree.at(&format!("/etc/c/{i:04}")), "/d/a").unwrap();
        }
        // An ordinary large root is far from the limit of the parts.
        WALKED.set(0);
        assert_eq!(tree.read(), (vec!["/d/a".to_owned()], vec![]));
        assert!(WALKED.get() < PARTS_MAX / 10, "{}", WALKED.get());
        fs::write(tree.at("/etc/c/1001"), "/d/b").unwrap();
        warns(&tree, &["/d/a"], CONF, "1000 files");
        // A file counts each time.
        for i in 501..=1001 {
            fs::remove_file(tree.at(&format!("/etc/c/{i:04}"))).unwrap();
        }
        fs::write(tree.at(CONF), "include c/* c/*\ninclude c/0001\n/d/b").unwrap();
        warns(&tree, &["/d/a"], CONF, "1000 files");
        let tree = conf("include c/*\n");
        for i in 0..100 {
            fs::write(tree.at(&format!("/etc/c/{i}")), "").unwrap();
        }
        // Each pattern looks at all of the folder.
        fs::write(
            tree.at(CONF),
            "/d/a\n".to_owned() + &"include c/x*\n".repeat(101),
        )
        .unwrap();
        warns(&tree, &["/d/a"], CONF, "10000 names for its patterns");
    }

    // The lookups that `WAYS_MAX` allows.
    const PARTS_MAX: usize = WAYS_MAX / 64;

    // TASK-1111. Each of 40 links can lead through 800 folders and back, and each line walks them again.
    #[test]
    fn the_walks_of_all_paths_have_one_limit() {
        let tree = Tree::new(&[]);
        fs::create_dir(tree.at("/x")).unwrap();
        let detour = "d/../e/../".repeat(400);
        for i in 0..40 {
            let to = if i == 0 {
                "../d/a".into()
            } else {
                format!("l{}", i - 1)
            };
            let to = format!("../{}x/{to}", detour.replace('e', "x"));
            symlink(to, tree.at(&format!("/x/l{i}"))).unwrap();
        }
        fs::write(tree.at("/d/a/f"), "/d/b\n").unwrap();
        let folders = "/x/l39\n".repeat(FOLDERS_MAX);
        for (text, found) in [
            (folders.as_str(), &["/x/l39"][..]),
            ("/d/c\ninclude /x/*/f\n", &["/d/c", "/d/b"]),
            ("/d/c\ninclude /x/*/*\n", &["/d/c"]),
        ] {
            fs::write(tree.at(CONF), text).unwrap();
            // The limit has no part of the opens. A rename anywhere on the host can make one of them go
            // through `walk_in_root`.
            with_both_opens(|how| {
                WALKED.set(0);
                let (folders, said) = tree.read();
                assert!(WALKED.get() <= PARTS_MAX, "{how} {}", WALKED.get());
                assert_eq!(folders, found, "{how} {text:.20}");
                assert_eq!(said.len(), 1, "{how} {said:?}");
                assert!(said[0].contains(TOO_LONG), "{how} {said:?}");
            });
        }
        // Each of these parts needs no lookup.
        for i in 0..40 {
            let at = tree.at(&format!("/x/l{i}"));
            fs::remove_file(&at).unwrap();
            let to = if i == 0 {
                "../d/a".into()
            } else {
                format!("l{}", i - 1)
            };
            symlink("./".repeat(2000) + &to, &at).unwrap();
        }
        fs::write(tree.at(CONF), &folders).unwrap();
        let (folders, said) = tree.read();
        assert_eq!(folders, ["/x/l39"]);
        assert!(said.len() == 1 && said[0].contains(TOO_LONG), "{said:?}");
    }

    // A later search does not walk the links to a folder again.
    #[test]
    fn a_folder_has_its_real_path() {
        let tree = Tree::new(&[(CONF, "/d/link\n"), ("/d/a/x", "")]);
        symlink("/d/a", tree.at("/d/link")).unwrap();
        let conf = LdConf::read(&tree.1);
        assert_eq!(conf.real(0), tree.at("/d/a"));
        for path in ["/d/a", "/d/link"] {
            let place = conf.place(&tree.at(path)).unwrap();
            assert_eq!(conf.named(place), tree.at("/d/link"));
        }
    }

    // A chain of links from each file costs its lookups once in all.
    #[test]
    fn the_walks_to_all_copies_have_one_limit() {
        let tree = Tree::new(&[(CONF, "/d/a\n")]);
        let detour = "../b/../a/".repeat(400);
        for i in 0..40 {
            let to = format!("{detour}{}", i + 1);
            symlink(to, tree.at(&format!("/d/a/{i}"))).unwrap();
        }
        fs::write(tree.at("/d/a/40"), "").unwrap();
        for i in 0..100 {
            symlink("1", tree.at(&format!("/d/a/libx{i}.so"))).unwrap();
        }
        let conf = LdConf::read(&tree.1);
        crate::stderr::new_run();
        WALKED.set(0);
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        for i in 0..100 {
            let copies = conf.copies(
                &format!("libx{i}.so"),
                (&tree.1, &binary),
                &crate::resolver::GoblinSource,
                None,
            );
            assert!(copies.taken.is_none());
        }
        assert!(WALKED.get() <= PARTS_MAX, "{}", WALKED.get());
        let said = crate::stderr::said();
        assert!(said.len() == 1 && said[0].contains(TOO_LONG), "{said:?}");
    }

    // Counts the reads and releases.
    #[derive(Default)]
    struct Counts(RefCell<(usize, usize)>);

    impl LinkInfoSource for Counts {
        fn read(&self, _: &Path) -> anyhow::Result<Option<ElfInfo>> {
            self.0.borrow_mut().0 += 1;
            Ok(None)
        }

        fn release(&self, _: &Path, _: &Path) {
            self.0.borrow_mut().1 += 1;
        }
    }

    // A root can have a link to one large file for each name. The walk still needs the read of its own file.
    #[test]
    fn links_to_one_file_give_one_read() {
        let tree = Tree::new(&[(CONF, "/d/a\n/d/b\n"), ("/d/c/f", "")]);
        for at in ["/d/a/libx.so", "/d/b/libx.so", "/d/a/liby.so"] {
            symlink("/d/c/f", tree.at(at)).unwrap();
        }
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        let picked = tree.at("/d/c/f");
        for (picked, released) in [(None, 1), (Some(&*picked), 0)] {
            let conf = LdConf::read(&tree.1);
            let source = Counts::default();
            for name in ["libx.so", "liby.so", "libx.so"] {
                conf.copies(name, (&tree.1, &binary), &source, picked);
            }
            assert_eq!(*source.0.borrow(), (1, released));
        }
    }

    // The walk does not take a copy that fits if it has another file, so nothing else lets go of its read.
    #[test]
    fn a_copy_that_the_walk_passes_over_is_released() {
        struct Fits(Counts);

        impl LinkInfoSource for Fits {
            fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
                let _ = self.0.read(path)?;
                Ok(Some(crate::resolver::tests::elf(&[], &[], &[], None)))
            }

            fn release(&self, root: &Path, path: &Path) {
                self.0.release(root, path);
            }
        }

        let tree = Tree::new(&[(CONF, "/d/a\n"), ("/d/a/libx.so", ""), ("/d/c/f", "")]);
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        let [own, other] = ["/d/a/libx.so", "/d/c/f"].map(|at| tree.at(at));
        for (picked, released) in [(None, 0), (Some(&own), 0), (Some(&other), 1)] {
            let conf = LdConf::read(&tree.1);
            let source = Fits(Counts::default());
            let picked = picked.map(PathBuf::as_path);
            let copies = conf.copies("libx.so", (&tree.1, &binary), &source, picked);
            assert!(copies.taken.is_some());
            assert_eq!(*source.0 .0.borrow(), (1, released));
        }
    }

    // Each of these files is empty but for its length. A read charges it first.
    #[test]
    fn the_reads_of_all_copies_have_one_limit() {
        #[derive(Default)]
        struct Sizes(RefCell<Vec<u64>>, bool);

        impl LinkInfoSource for Sizes {
            fn read(&self, path: &Path) -> anyhow::Result<Option<ElfInfo>> {
                self.0.borrow_mut().push(fs::metadata(path)?.len());
                Ok(self
                    .1
                    .then(|| crate::resolver::tests::elf(&[], &[], &[], None)))
            }
        }

        const LATER: &str =
            "So a library that only ld.so.conf leads to can be missing, or come from a \
                             later folder than the loader takes it from";
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        // That of the comment at `READ_MAX` is read.
        const { assert!(1048 << 20 < READ_MAX) };
        let large = READ_MAX + 1;
        let many = vec![READS_MAX / 4; 7];
        // The sizes of the copies, if they fit, and if they are level copies. Then what is read and said.
        for (sizes, fits, sub, reads, said) in [
            (&many[..4], false, "", 4, ""),
            (&many, false, "", 4, LATER),
            (&[large], false, "", 0, LATER),
            // The later one is taken.
            (&[large, 5], true, "", 1, LATER),
            (&many[..4], true, "glibc-hwcaps/v1/", 4, ""),
            (&many, true, "glibc-hwcaps/v1/", 4, "a note about"),
            (&[large, 5], true, "glibc-hwcaps/v1/", 1, "a note about"),
        ] {
            crate::stderr::new_run();
            let tree = Tree::new(&[]);
            let mut folders = Vec::new();
            for (i, size) in sizes.iter().enumerate() {
                let at = tree.at(&format!("/l/{i}/{sub}libx.so"));
                fs::create_dir_all(at.parent().unwrap()).unwrap();
                fs::File::create(at).unwrap().set_len(*size).unwrap();
                folders.push(format!("/l/{i}"));
            }
            fs::write(tree.at(CONF), folders.join("\n")).unwrap();
            let conf = LdConf::read(&tree.1);
            let source = Sizes(RefCell::default(), fits);
            let copies = conf.copies("libx.so", (&tree.1, &binary), &source, None);
            let case = format!("{} {fits} {sub}", sizes.len());
            assert_eq!(source.0.borrow().len(), reads, "{case}");
            assert!(source.0.borrow().iter().sum::<u64>() <= READS_MAX, "{case}");
            let lines = crate::stderr::said();
            assert_eq!(lines.len(), usize::from(!said.is_empty()), "{lines:?}");
            assert!(lines
                .iter()
                .all(|l| l.contains(TOO_LARGE) && l.contains(said)));
            if fits && sub.is_empty() {
                assert_eq!(copies.taken.as_ref().unwrap().0, tree.at("/l/1/libx.so"));
            } else if sub.is_empty() {
                assert_eq!(copies.misses.len() + copies.more, sizes.len());
                let last = Miss {
                    place: 0,
                    file: OsStr::new("libx.so.1").into(),
                    facts: Facts {
                        fit: Fit::TooLarge,
                        own: None,
                    },
                };
                let why = last.why("libx.so");
                assert!(why.contains("more than 1.5 GiB"), "{why}");
                assert_eq!(copies.misses[0].why("libx.so") == why, reads == 0);
            }
        }
    }

    // The image gets these files, so they are read as from any other folder.
    #[test]
    fn a_library_that_the_walk_takes_costs_no_budget() {
        struct Fits;

        impl LinkInfoSource for Fits {
            fn read(&self, _: &Path) -> anyhow::Result<Option<ElfInfo>> {
                Ok(Some(crate::resolver::tests::elf(&[], &[], &[], None)))
            }
        }

        let tree = Tree::new(&[(CONF, "/d/a\n")]);
        let names: Vec<String> = (0..7).map(|i| format!("libx{i}.so")).collect();
        for name in &names {
            let file = fs::File::create(tree.at("/d/a").join(name)).unwrap();
            file.set_len(READ_MAX).unwrap();
        }
        let file = fs::File::create(tree.at("/d/a/liby.so")).unwrap();
        file.set_len(READS_MAX + 1).unwrap();
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        let conf = LdConf::read(&tree.1);
        let left = || conf.looked.borrow().bytes;
        for name in &names {
            let copies = conf.copies(name, (&tree.1, &binary), &Fits, None);
            assert!(copies.taken.is_some());
            assert_eq!(left(), READS_MAX);
        }
        let own = tree.at("/d/a/liby.so");
        let copies = conf.copies("liby.so", (&tree.1, &binary), &Fits, Some(&own));
        assert_eq!(copies.taken.as_ref().unwrap().1, own);
        assert_eq!(left(), READS_MAX);
        // Another one that the walk passes over does.
        let conf = LdConf::read(&tree.1);
        conf.copies("libx0.so", (&tree.1, &binary), &Fits, Some(&own));
        assert_eq!(conf.looked.borrow().bytes, READS_MAX - READ_MAX);
    }

    // The walk does not know of the folders after the limit.
    #[test]
    fn a_count_that_the_path_limit_ends_says_so() {
        let folders: Vec<String> = (0..9).map(|i| format!("/l/{i}")).collect();
        let tree = Tree::new(&[(CONF, &folders.join("\n"))]);
        for i in 0..9 {
            let dir = tree.at(&format!("/l/{i}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("libx.so"), "").unwrap();
        }
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        for (limit, is_cut) in [(WAYS_MAX, false), (1000, true)] {
            let conf = LdConf::read(&tree.1);
            conf.looked.borrow_mut().way = Way::with_limit(limit);
            let source = Counts::default();
            let copies = conf.copies("libx.so", (&tree.1, &binary), &source, None);
            assert_eq!(copies.is_cut, is_cut);
            assert_eq!(copies.misses.len() + copies.more < 9, is_cut);
            assert!(copies.more > 0, "{}", copies.more);
        }
    }

    // A file can have a DT_SONAME of any length, and a root any number of names for it.
    #[test]
    fn what_is_kept_for_a_file_has_a_fixed_size() {
        let kept = |own: &str| {
            let mut info = crate::resolver::tests::elf(&[], &[], &[], None);
            info.soname = Some(own.to_owned());
            let binary = info.clone();
            Facts::of(Ok(Some(info)), &binary).own.unwrap()
        };
        for len in [0, 1, 255, 256, 257, 258, 4096] {
            for end in ["", "x", "/x"] {
                let own = format!("libx.so{}{end}", "\u{e9}".repeat(len / 2));
                let kept = kept(&own);
                assert!(kept.len() < SONAME_MAX + 6, "{}", kept.len());
                assert!(own.len() > SONAME_MAX || *kept == *own);
                // The cut changes no answer of ldconfig.
                for file in ["libx.so", "liby.so"] {
                    let is_miss = |own| cached_by("libx.so", Some(own), file.as_bytes()).miss();
                    let [cut, whole] = [&*kept, &*own].map(|own| is_miss(own).is_none());
                    assert_eq!(cut, whole, "{len} {end} {file}");
                }
            }
        }
        let tree = Tree::new(&[(CONF, "/d/a\n")]);
        let conf = LdConf::read(&tree.1);
        let binary = crate::resolver::tests::elf(&[], &[], &[], None);
        conf.copies("libnone.so", (&tree.1, &binary), &Counts::default(), None);
        assert!(conf.looked.borrow().copies.is_empty());
    }

    // `first_other` must find what a search of all folders finds.
    #[test]
    fn the_first_other_level_copy_is_found() {
        let real = |x: &str| Rc::<Path>::from(Path::new(x));
        for text in ["", "a", "aa", "a a ab", "a a a", "b a", "ab c", "aa b c"] {
            let tree = Tree::new(&[(CONF, "/d/a\n/d/b\n/d/c\n")]);
            let mut want = Vec::new();
            for (folder, files) in ["a", "b", "c"].iter().zip(text.split(' ')) {
                for (i, file) in files.chars().enumerate() {
                    let level = tree.at(&format!("/d/{folder}/glibc-hwcaps/v{i}"));
                    fs::create_dir_all(&level).unwrap();
                    fs::write(tree.at(&format!("/d/e/{file}")), "").unwrap();
                    symlink(format!("/d/e/{file}"), level.join("libx.so")).unwrap();
                }
                want.push(files.to_owned());
            }
            let binary = crate::resolver::tests::elf(&[], &[], &[], None);
            let infos = ["a", "b", "c"].map(|f| (tree.at(&format!("/d/e/{f}")), binary.clone()));
            let source = crate::resolver::tests::MapSource {
                infos: infos.into(),
            };
            let conf = LdConf::read(&tree.1);
            let copies = conf.copies("libx.so", (&tree.1, &binary), &source, None);
            for picked in ["a", "b", "c", "d"] {
                let at = tree.at(&format!("/d/e/{picked}"));
                let want = want
                    .iter()
                    .position(|files| !files.replace(picked, "").is_empty());
                assert_eq!(copies.first_other(&at), want, "{text:?} {picked}");
            }
        }
        let mut levels = Levels::default();
        for i in 0..LEVELS_SHOWN + 5 {
            let level = OsStr::from_bytes(format!("v{i:02}").as_bytes()).into();
            let file = if i == 0 { "a" } else { "b" };
            levels.all.push((level, real(file)));
        }
        let shown = levels.shown(Some(Path::new("a")));
        assert!(shown.starts_with("`v01`, `v02`, "), "{shown}");
        assert!(shown.ends_with("`v08` and 4 more"), "{shown}");
    }

    // Each name that a long pattern matches gives a path, before one of these files is opened.
    #[test]
    fn the_paths_of_all_included_files_have_one_limit() {
        let detour = "../c/".repeat(700);
        let before = format!("include c/{detour}*\n");
        let after = format!("include c/*/{}f\n", "./".repeat(1750));
        for (text, file) in [(before, ""), (after, "/f")] {
            for (count, warnings) in [(10, 0), (5000, 1)] {
                let tree = Tree::new(&[(CONF, &text)]);
                for i in 0..count {
                    let at = tree.at(&format!("/etc/c/{i}{file}"));
                    fs::create_dir_all(at.parent().unwrap()).unwrap();
                    fs::write(at, "").unwrap();
                }
                let (_, said) = tree.read();
                // Not the limit of 1,000 files.
                assert!(said.iter().all(|line| line.contains(TOO_LONG)), "{said:?}");
                assert_eq!(said.len(), warnings, "{count} {file}");
            }
        }
    }

    #[test]
    fn levels_past_the_limit_give_a_warning() {
        let tree = Tree::new(&[]);
        let level = tree.at("/d/a/glibc-hwcaps/v1");
        fs::create_dir_all(&level).unwrap();
        fs::write(level.join("libx.so"), "").unwrap();
        for (limit, levels, warnings) in [(WAYS_MAX, 1, 0), (100, 0, 1)] {
            crate::stderr::new_run();
            let conf = LdConf::list(
                &Warnings::new(&tree.1),
                vec![(tree.at("/d/a"), tree.at("/d/a"))],
                LIBRARIES_MAX,
                &mut Way::with_limit(limit),
            );
            assert_eq!(conf.levels.len(), levels);
            let said = crate::stderr::said();
            assert_eq!(said.len(), warnings, "{said:?}");
            let why = "a note about a glibc-hwcaps copy can be missing";
            assert!(said.iter().all(|line| line.contains(why)), "{said:?}");
        }
    }

    #[test]
    fn a_long_chain_of_files_ends_the_read() {
        let tree = Tree::new(&[(CONF, "/d/a\ninclude c/1\n")]);
        for i in 1..NESTED_MAX {
            let text = format!("include {}\n/d/b\n", i + 1);
            fs::write(tree.at(&format!("/etc/c/{i}")), text).unwrap();
        }
        assert_eq!(tree.read().1, [""; 0]);
        let last = format!("/etc/c/{NESTED_MAX}");
        fs::write(tree.at(&last), "/d/c").unwrap();
        let why = "leads to more than 100 files inside each other, and Scratchsmith reads no more";
        tree.warns(&["/d/a"], &format!("{last} {why}"));
    }

    #[test]
    fn many_warnings_end_with_one_line() {
        let tree = Tree::new(&[(CONF, "include c/*\n/d/a\n")]);
        for i in 0..WARNINGS_MAX + 5 {
            symlink("loop", tree.at(&format!("/etc/c/{i:02}"))).unwrap();
        }
        symlink("loop", tree.at("/etc/c/loop")).unwrap();
        let (folders, said) = tree.read();
        assert_eq!(folders, ["/d/a"]);
        assert_eq!(said.len(), WARNINGS_MAX + 1, "{said:?}");
        let why = "/etc/ld.so.conf leads to more that Scratchsmith cannot read, and it does not name the rest.";
        assert!(said.iter().any(|line| line.contains(why)), "{said:?}");
        // A warning that comes again does not count.
        for i in WARNINGS_MAX - 1..WARNINGS_MAX + 5 {
            fs::remove_file(tree.at(&format!("/etc/c/{i:02}"))).unwrap();
        }
        fs::write(tree.at(CONF), "include c/*\n".repeat(2)).unwrap();
        assert_eq!(tree.read().1.len(), WARNINGS_MAX);
    }

    #[test]
    fn too_many_libraries_end_the_read_with_one_warning() {
        let tree = Tree::new(&[("/d/a/x", ""), ("/d/b/x", ""), ("/d/c/x", "")]);
        crate::stderr::new_run();
        let conf = LdConf::list(
            &Warnings::new(&tree.1),
            ["/d/a", "/d/b", "/d/c"]
                .map(|d| (tree.at(d), tree.at(d)))
                .into(),
            1,
            &mut Way::default(),
        );
        assert_eq!(conf.names["x"], [0]);
        let said = crate::stderr::said();
        assert_eq!(said.len(), 1, "{said:?}");
        let why = "/d/b, a folder that /etc/ld.so.conf names, has too many files (more than 200000 in all), \
                   and Scratchsmith reads no more. ";
        assert!(said[0].contains(why), "{said:?}");
    }

    #[test]
    fn a_name_leads_to_the_folders_that_hold_it() {
        let tree = Tree::new(&[(CONF, "/d/b\n/d/a\n/d/c\n"), ("/d/a/x", ""), ("/d/b/x", "")]);
        fs::write(tree.at("/d/c/y"), "").unwrap();
        let conf = LdConf::read(&tree.1);
        let folders = |name: &str| {
            conf.names[name]
                .iter()
                .map(|&i| conf.real(i))
                .collect::<Vec<_>>()
        };
        assert_eq!(folders("x"), [tree.at("/d/b"), tree.at("/d/a")]);
        assert_eq!(folders("y"), [tree.at("/d/c")]);
        let mut left = 1;
        assert!(names_in(&tree.1, &tree.at("/d/a"), &mut left)
            .unwrap()
            .is_some());
        assert!(names_in(&tree.1, &tree.at("/d/a"), &mut left)
            .unwrap()
            .is_none());
    }
}
