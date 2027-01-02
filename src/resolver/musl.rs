//! Emulate the musl loader's search (musl 1.2.5, `ldso/dynlink.c`). Chosen only when the
//! binary's `PT_INTERP` is musl's loader, or for an `--add-binary` library beside such a binary
//! (`MuslOpener`), so the glibc walk in `glibc.rs` runs as before.

use super::elf_info::{two_readings, TwoReadings};
use super::glibc::not_all_found;
use super::{advice_on, the_root};
use super::{
    arch_label, build_include_hint, canonical_in, dirs_for_display, exists_in, expand_tokens_as,
    find_lib, from_build, host_machine, is_bare, is_host, is_kept, keep_new, last_list,
    leads_with_origin, load_interpreter, loaded_at_start, locate, lookups_max, mismatch, names_of,
    names_token, note_slashes, open_dir, open_flags_in, open_in, push_unique,
    refuse_unless_library, refuse_unless_regular, remember_links, reroot, started, surely_lacks,
    walk_real, with_start, DepEdge, ElfInfo, Folders, GoblinSource, Hit, Libc, Line,
    LinkInfoSource, OnceSource, Order, RealDir, Resolution, ResolvedLib, RpathView, StartFile,
    Sysroot, WalkItem, Way, REFUSED_LIBRARY,
};
use crate::display::{escape_for_display, printable, printable_all};
use anyhow::{bail, Result};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The system search path musl uses when its path file does not exist (`dynlink.c`, `load_library`).
pub const MUSL_DEFAULT_DIRS: [&str; 3] = ["/lib", "/usr/local/lib", "/usr/lib"];

/// What a musl binary's search needs in the image, beyond the files that are staged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MuslSearch {
    /// Where the loader reads its system search path, as an image path, such as
    /// `/etc/ld-musl-x86_64.path`.
    pub path_file: PathBuf,
    /// The image directory of each staged library that the system search path found, in the
    /// order found. A library found through the binary's own search path is not listed,
    /// because that search path works in the image as it is.
    pub system_dirs: Vec<PathBuf>,
    /// Each path the loader opens that is not beside the real file it opens there, as
    /// `(path, real file)`, in the order found. A search directory that is a link
    /// (`/usr/lib64 -> lib`), or a library that is a link into another directory, puts the
    /// file in a directory the image would not have. musl reads no cache, so the stager
    /// links each path to the staged file.
    pub links: Vec<(PathBuf, PathBuf)>,
    /// `path_file` and `system_dirs` of each added program that gives the loader another name in memory.
    pub other_path_files: Vec<(PathBuf, Vec<PathBuf>)>,
    /// For each path file, the system search path of the source, in order: each directory that is there,
    /// and musl's defaults if they are on it. A path file with no entry here counts as missing there.
    pub source_dirs: Vec<(PathBuf, Vec<PathBuf>)>,
    /// As `links` and `system_dirs` (here with their path file), for what the image did not get up to
    /// 2.11.0: a musl libc copy, and another name of a loaded file. A user could give it with
    /// `--add-file`, so it must come after those files and yield to them.
    pub late_links: Vec<(PathBuf, PathBuf)>,
    pub late_dirs: Vec<(PathBuf, PathBuf)>,
}

impl MuslSearch {
    /// Each path file that a program of the image makes the loader read, with its directories.
    pub(crate) fn path_files(&self) -> impl Iterator<Item = (&Path, &[PathBuf])> {
        let others = self.other_path_files.iter();
        let others = others.map(|(file, dirs)| (file.as_path(), dirs.as_slice()));
        std::iter::once((self.path_file.as_path(), self.system_dirs.as_slice())).chain(others)
    }

    /// Each path file that the image needs, with the directories to list: those of `path_files` in the
    /// order of the source, and musl's defaults, because the loader then searches only what the file lists.
    /// A default that the source does not search comes last. The flag says whether the image got the file
    /// up to 2.11.0 too: if one of `path_files` is outside the defaults. Another one yields to a file of
    /// the user, as `late_links` does.
    pub(crate) fn image_lists(&self) -> impl Iterator<Item = (&Path, Vec<PathBuf>, bool)> {
        self.path_files().filter_map(|(file, used)| {
            let defaults = MUSL_DEFAULT_DIRS.map(PathBuf::from);
            let mut source = self.source_dirs.iter();
            let source = source.find(|(path_file, _)| path_file == file);
            let source = source.map_or(&defaults[..], |(_, dirs)| dirs);
            let late = self.late_dirs.iter().filter(|(of, _)| of == file);
            let all_used: Vec<&PathBuf> = used.iter().chain(late.map(|(_, dir)| dir)).collect();
            let wanted: HashSet<&PathBuf> = all_used.iter().copied().chain(&defaults).collect();
            let in_source = source.iter().filter(|dir| wanted.contains(dir));
            let mut seen = HashSet::new();
            let dirs = in_source.chain(all_used.iter().copied()).chain(&defaults);
            let dirs: Vec<PathBuf> = dirs.filter(|dir| seen.insert(*dir)).cloned().collect();
            let is_other = |dir: &PathBuf| !defaults.contains(dir);
            // With no file, the loader searches a default after those before it in `defaults`.
            let at = |dir| dirs.iter().position(|d| d == dir);
            let mut pairs = defaults.iter().enumerate();
            let is_late = pairs.any(|(i, dir)| {
                all_used.contains(&dir) && defaults[..i].iter().any(|before| at(before) > at(dir))
            });
            let needed = is_late || all_used.iter().any(|dir| is_other(dir));
            needed.then(|| (file, dirs, used.iter().any(is_other)))
        })
    }

    // The directories for `path_file`.
    pub(super) fn dirs_of(&mut self, path_file: PathBuf) -> &mut Vec<PathBuf> {
        if path_file == self.path_file {
            return &mut self.system_dirs;
        }
        let others = &mut self.other_path_files;
        let known = others.iter().position(|(file, _)| *file == path_file);
        let at = known.unwrap_or_else(|| {
            others.push((path_file, Vec::new()));
            others.len() - 1
        });
        &mut others[at].1
    }
}

/// The entries of a musl search path file, such as `/etc/ld-musl-x86_64.path`, in order. musl
/// reads the file as one C string, so it ends at the first NUL, and splits it on `:` and on
/// newlines, skipping empty entries (`path_open`). A relative entry names a directory under the
/// program's working directory, which cannot be known here, so it is left out, and so is a repeat.
/// The bytes are not trusted: any input gives a list, never a panic.
#[must_use]
pub fn parse_musl_path_file(bytes: &[u8]) -> Vec<PathBuf> {
    let listed = read_path_file(bytes, usize::MAX);
    listed.ok().flatten().unwrap_or_default()
}

// `parse_musl_path_file` of what `file` gives, which is never in memory whole. `None` if the text up
// to the first NUL is over `max` bytes.
fn read_path_file(mut file: impl BufRead, max: usize) -> std::io::Result<Option<Vec<PathBuf>>> {
    let (mut dirs, mut seen) = (Vec::new(), HashSet::new());
    let (mut entry, mut len) = (Vec::new(), 0_usize);
    loop {
        let chunk = match file.fill_buf() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            chunk => chunk?,
        };
        let read = chunk.len();
        let nul = chunk.iter().position(|&b| b == 0);
        let text = &chunk[..nul.unwrap_or(read)];
        len = len.saturating_add(text.len());
        if len > max {
            return Ok(None);
        }
        let ends = nul.is_some() || read == 0;
        for &b in text.iter().chain(ends.then_some(&b'\n')) {
            if b != b':' && b != b'\n' {
                // The first byte tells that an entry is relative, so the rest of it is not kept.
                if entry.first().is_none_or(|&first| first == b'/') {
                    entry.push(b);
                }
                continue;
            }
            // By its bytes: two paths that `Path` calls equal can differ in whether they open.
            if entry.starts_with(b"/") && !seen.contains(&entry) {
                dirs.push(OsStr::from_bytes(&entry).into());
                seen.insert(std::mem::take(&mut entry));
            }
            entry.clear();
        }
        if ends {
            return Ok(Some(dirs));
        }
        file.consume(read);
    }
}

// The `<ARCH>` of a loader named `ld-musl-<ARCH>.so.1`, from its last path part.
fn musl_arch(interp: &str) -> Option<&str> {
    let name = interp.rsplit('/').next()?;
    let arch = name.strip_prefix("ld-musl-")?.strip_suffix(".so.1")?;
    (!arch.is_empty()).then_some(arch)
}

// Where musl reads its path file: `<prefix>/etc/ld-musl-<ARCH>.path`. The prefix is PT_INTERP
// up to its second-to-last `/`, so `/lib/ld-musl-x86_64.so.1` and `/ld-musl-x86_64.so.1` give
// none, `/opt/musl/lib/ld-musl-x86_64.so.1` gives `/opt/musl`, and a relative PT_INTERP gives
// none. Measured with musl 1.2.5 on Alpine 3.21.
fn musl_path_file(interp: &OsStr, arch: &str) -> PathBuf {
    let name = interp.as_bytes();
    let slashes = name.iter().enumerate().rev().filter(|(_, b)| **b == b'/');
    let cut = slashes.map(|(at, _)| at).nth(1);
    let prefix = cut.filter(|_| name.starts_with(b"/"));
    let mut path = OsStr::from_bytes(&name[..prefix.unwrap_or(0)]).to_owned();
    path.push(format!("/etc/ld-musl-{arch}.path"));
    path.into()
}

// The most that a path file under a `--sysroot` root may hold up to its first NUL. The walk needs far
// more memory than the file has bytes: 1.6 GB for 16 MiB in 2.9.2.
const PATH_FILE_MAX: usize = 1 << 20;

// The system search path, as image dirs.
fn musl_system_dirs(root: &Path, path_file: &Path) -> Result<Vec<PathBuf>> {
    // The host's own file is the user's, so it has no limit. 16 MiB of different entries took 481 MB.
    let max = if is_host(root) {
        usize::MAX
    } else {
        PATH_FILE_MAX
    };
    let listed = listed_dirs(root, path_file, max)?;
    crate::verbose::line(|| match &listed {
        None => format!(
            "{} does not exist, so musl searches {}",
            path_file.display(),
            MUSL_DEFAULT_DIRS.join(", ")
        ),
        Some(dirs) => format!(
            "{} lists the system dirs {}",
            path_file.display(),
            dirs_for_display(dirs)
        ),
    });
    Ok(or_defaults(listed))
}

fn or_defaults(listed: Option<Vec<PathBuf>>) -> Vec<PathBuf> {
    listed.unwrap_or_else(|| MUSL_DEFAULT_DIRS.iter().map(PathBuf::from).collect())
}

// The dirs of a path file. `None` if it is missing. A file that exists and cannot be read as a regular
// file gives nothing, as musl then searches nothing. One over `max` bytes is an error.
fn listed_dirs(root: &Path, path_file: &Path, max: usize) -> Result<Option<Vec<PathBuf>>> {
    let host = reroot(root, path_file);
    // Opened inside the root, without waiting on a FIFO, and checked on the open file
    // (TASK-562).
    let opened = open_in(root, &host, true).and_then(|file| Ok((file.metadata()?, file)));
    let read = match opened {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok((meta, file)) if meta.is_file() => read_path_file(BufReader::new(file), max),
        _ => return Ok(Some(Vec::new())),
    };
    let Some(dirs) = read.unwrap_or_else(|_| Some(Vec::new())) else {
        let kind = the_root(root).trim_start_matches("the ");
        let text = format!(
            "{} holds more than 1 MiB before its first NUL byte. It is the search path file of \
             musl's loader, and that is the limit for one under a {kind}. Remove the \
             entries that the program does not need",
            printable(&host)
        );
        bail!(advice_on(&host, text));
    };
    Ok(Some(dirs))
}

/// The system search path that musl's loader has for the program `info` in the image at `dest`. Prints
/// no `--verbose` line.
pub(crate) fn musl_image_dirs(dest: &Path, info: &ElfInfo) -> Vec<PathBuf> {
    let arch = info.interpreter.as_deref().and_then(musl_arch);
    let file = arch.and_then(|arch| Some(musl_path_file(info.loader_calls_itself()?, arch)));
    // With no limit, so it never fails. The file is the one that `pack` wrote, or the user's own from
    // `--add-file`.
    or_defaults(file.and_then(|file| listed_dirs(dest, &file, usize::MAX).ok().flatten()))
}

// A `DT_NEEDED` name that musl's loader answers itself, with no search: `lib` and then `c.`,
// `pthread.`, `rt.`, `m.`, `dl.`, `util.` or `xnet.` (`load_library`, its reserved list).
// `libcrypt.so.1` is not one.
pub(crate) fn musl_reserved(name: &str) -> bool {
    const RESERVED: [&str; 7] = ["c.", "pthread.", "rt.", "m.", "dl.", "util.", "xnet."];
    name.strip_prefix("lib")
        .is_some_and(|rest| RESERVED.iter().any(|r| rest.starts_with(r)))
}

/// The lists of which musl reads the last one: every RUNPATH, or every RPATH if the object has none.
pub(crate) fn musl_lists(obj: &ElfInfo) -> &[String] {
    if obj.runpaths.is_empty() {
        &obj.rpaths
    } else {
        &obj.runpaths
    }
}

// One object's search path, as musl builds it (`fixup_rpath`): RUNPATH when the object has one,
// else RPATH, the last tag of that kind. `$ORIGIN` and `${ORIGIN}` are expanded with the
// directory of the path the object was opened at, for an object under a `--sysroot` root as a
// chroot of the root names it. Any other `$` drops the whole string, and that earns a note. The
// result splits on `:` and newlines, and each absolute entry is rerooted. A relative one is under
// the working directory, which cannot be known, so it is left out. `opened` is musl's own `$ORIGIN`,
// as a chroot of the root names it: the text before the last `/` of the path that it opened. It is
// empty for `/exe`, `/` for `//liba.so`, and `/d/` for a library that the entry `/d/` finds.
fn musl_object_dirs(
    obj: &ElfInfo,
    obj_path: &Path,
    origin_dir: &Path,
    opened: &Path,
    root: &Path,
    notes: &mut Vec<Line>,
) -> OwnPath {
    let Some(raw) = last_list(musl_lists(obj)).first() else {
        return OwnPath::default();
    };
    if let Some(token) = other_token(raw) {
        let note = format!(
            "musl ignores the search path \"{}\" in {}, because it holds {}. Only \
             $ORIGIN is expanded.",
            escape_for_display(raw),
            printable(obj_path),
            escape_for_display(token)
        );
        push_unique(notes, Line::new("a search path that musl ignores", note));
        return OwnPath::default();
    }
    OwnPath {
        object: obj_path.to_path_buf(),
        ..OwnPath::new(raw, origin_dir, opened, root)
    }
}

// The longest search path entry, once expanded, that the walk searches: no path past PATH_MAX opens.
// musl's own limit is lower (`OPENED_MAX`). The walk still finds a library between the two, as in
// earlier releases, and `MuslWalk::opened_in` warns.
const ENTRY_MAX: usize = 4096;

// The longest path that musl opens on a search path, the name of the library included. It skips a
// longer one (`path_open`, measured with musl 1.2.5 and 1.2.6).
const OPENED_MAX: usize = 511;

// The longest name of a file, with the `/` before it. Where an entry with it is over PATH_MAX, a
// shorter one of the same directory can still open the file.
const NAME_MAX: usize = 256;

// The most directories that the `searches` line of `--verbose` shows before the system dirs, and after them.
const SHOWN_DIRS: usize = 64;

// A part of a search path that is one directory once `$ORIGIN` is expanded. musl splits after it
// expands, so an entry is several if the origin holds a separator.
#[derive(Clone, Copy)]
struct Piece {
    start: usize,
    end: usize,
    // Whether the range is in the origin, between two separators of it, and not in the path.
    middle: bool,
}

// A value of `$ORIGIN`.
#[derive(Clone, Default)]
struct Origin {
    text: String,
    // Where the first separator is, and where the text after the last one starts.
    first: usize,
    last: usize,
}

impl Origin {
    fn new(dir: &Path) -> Self {
        let text = dir.to_string_lossy().into_owned();
        Self {
            first: text.find([':', '\n']).unwrap_or(text.len()),
            last: text.rfind([':', '\n']).map_or(0, |at| at + 1),
            text,
        }
    }

    fn splits(&self) -> bool {
        self.last > 0
    }

    // The pieces of the path `raw`, whose entries are joined with `:`. The ones between two
    // separators of the origin are the same for each token, so they come once.
    fn pieces<'a>(&'a self, raw: &'a str) -> impl Iterator<Item = Piece> + 'a {
        let mut start = 0;
        let mut first = true;
        raw.split(':').flat_map(move |entry| {
            let at = start;
            start += entry.len() + 1;
            self.pieces_of(raw, at, at + entry.len(), &mut first)
        })
    }

    // The pieces of the entry at `start..end` of `raw`. `first` is whether no token came before.
    fn pieces_of(&self, raw: &str, mut start: usize, end: usize, first: &mut bool) -> Vec<Piece> {
        let piece = |start, end, middle| Piece { start, end, middle };
        let mut pieces = Vec::new();
        while let Some(at) = raw[start..end].find('$').filter(|_| self.splits()) {
            pieces.push(piece(start, start + at, false));
            if std::mem::take(first) {
                let mut from = self.first + 1;
                while from < self.last {
                    let text = &self.text[from..];
                    let to = from + text.find([':', '\n']).unwrap_or(text.len());
                    pieces.push(piece(from, to, true));
                    from = to + 1;
                }
            }
            let token = &raw[start + at + 1..end];
            start = end - after_origin(token).unwrap_or(token).len();
        }
        pieces.push(piece(start, end, false));
        pieces
    }

    // The text that musl reads `piece` of `raw` as, or `None` for one over ENTRY_MAX. One
    // left-to-right pass, as musl's `fixup_rpath` does, so a `$ORIGIN` inside the origin itself is
    // copied, not expanded again.
    fn text(&self, raw: &str, piece: Piece) -> Option<String> {
        let mut text = String::new();
        if piece.middle {
            text.push_str(&self.text[piece.start..piece.end]);
        } else {
            let mut rest = &raw[piece.start..piece.end];
            if self.splits() && follows_origin(&raw[..piece.start]) {
                text.push_str(&self.text[self.last..]);
            }
            while let Some((before, token)) = rest.split_once('$') {
                if text.len() > ENTRY_MAX {
                    return None;
                }
                text.push_str(before);
                text.push_str(&self.text);
                rest = after_origin(token).unwrap_or(token);
            }
            text.push_str(rest);
            if self.splits() && raw[piece.end..].starts_with('$') {
                text.push_str(&self.text[..self.first]);
            }
        }
        (text.len() <= ENTRY_MAX).then_some(text)
    }

    // The absolute directory that musl reads `piece` of `raw` as.
    fn dir(&self, raw: &str, piece: Piece) -> Option<PathBuf> {
        let text = self.text(raw, piece)?;
        text.starts_with('/').then(|| text.into())
    }
}

// The directories of one search, for a quick search for many names: only those that exist, and each
// under its first path, as a second one finds nothing new.
#[derive(Clone)]
struct Dirs<P> {
    // Each with its real path, if `Folders` gives it.
    places: Vec<(P, Option<Rc<Path>>)>,
    // The `known_real` of each other one, made once there were as many look-ups as directories.
    real: OnceCell<Vec<Option<Rc<Path>>>>,
    lookups: Cell<usize>,
    names: OnceCell<Names>,
}

// The names in the directories of a `Dirs`.
#[derive(Clone)]
struct Names {
    hasher: RandomState,
    // The hash of each name with the index of its directory, sorted.
    listed: Vec<(u64, usize)>,
    // For the index of a directory, those of its other paths.
    others: HashMap<usize, Vec<usize>>,
    // The directories that `names_of` does not list. A file in one can still open.
    unlisted: Vec<usize>,
}

impl<P: Copy> Dirs<P> {
    fn new(
        root: &Path,
        places: impl Iterator<Item = P>,
        dir_of: impl Fn(P) -> Option<PathBuf>,
    ) -> Self {
        // The length of the shortest path of each directory so far.
        let mut shortest = HashMap::new();
        let (mut folders, mut bytes) = (Folders::default(), 0);
        let new = |place: P| {
            let dir = dir_of(place)?;
            let real = match folders.dir(root, &dir) {
                RealDir::Missing => return None,
                RealDir::At(real) => Some(real),
                RealDir::Unsure => None,
            };
            let id = match found_dir(root, real.as_deref().unwrap_or(&dir)) {
                FoundDir::Known(id) => id,
                FoundDir::Unknown => return Some((place, None)),
                FoundDir::Missing => return None,
            };
            let len = dir.as_os_str().len();
            let is_new = match shortest.entry(id) {
                Entry::Vacant(entry) => {
                    entry.insert(len);
                    true
                }
                Entry::Occupied(mut entry) => {
                    let before = entry.insert(len.min(*entry.get()));
                    len < before && before + NAME_MAX >= ENTRY_MAX
                }
            };
            is_new.then(|| (place, real.filter(|real| is_kept(&dir, real, &mut bytes))))
        };
        Self {
            places: places.filter_map(new).collect(),
            real: OnceCell::new(),
            lookups: Cell::new(0),
            names: OnceCell::new(),
        }
    }

    // The first place that has `name`, and the path of it there. After many lookups, only the places that
    // can have it are looked up, as `names_of` lists them.
    fn find(
        &self,
        root: &Path,
        name: &str,
        dir_of: impl Fn(P) -> Option<PathBuf>,
    ) -> Option<(P, PathBuf)> {
        let real = (self.lookups.get() >= self.places.len()).then(|| {
            self.real.get_or_init(|| {
                let (mut way, mut bytes) = (Way::default(), 0);
                let real = |(place, known): &(P, Option<_>)| match known {
                    Some(_) => None,
                    None => walk_real(root, &dir_of(*place)?, &mut way, &mut bytes),
                };
                self.places.iter().map(real).collect()
            })
        });
        let look = |i: usize| {
            let (place, known) = &self.places[i];
            let real = known.as_ref().or_else(|| real?[i].as_ref());
            if real.is_some_and(|real| surely_lacks(root, real, name)) {
                return None;
            }
            let candidate = dir_of(*place)?.join(name);
            exists_in(root, &candidate).then_some((*place, candidate))
        };
        // An empty name finds the directory itself, which no list holds.
        if self.lookups.get() < lookups_max(self.places.len()) || name.is_empty() {
            let mut places = 0..self.places.len();
            let hit = places.find_map(look);
            let looked = self.places.len() - places.len();
            self.lookups.set(self.lookups.get() + looked);
            return hit;
        }
        let names = self.names.get_or_init(|| self.list(root, &dir_of));
        let hash = names.hasher.hash_one(name.as_bytes());
        let from = names.listed.partition_point(|(h, _)| *h < hash);
        let listed = names.listed[from..].iter().take_while(|(h, _)| *h == hash);
        let mut places: Vec<_> = listed.map(|(_, i)| *i).collect();
        let others = places.iter().filter_map(|i| names.others.get(i));
        places.extend(others.flatten().copied().collect::<Vec<_>>());
        places.extend(&names.unlisted);
        places.sort_unstable();
        places.into_iter().find_map(look)
    }

    fn list(&self, root: &Path, dir_of: impl Fn(P) -> Option<PathBuf>) -> Names {
        let hasher = RandomState::new();
        let (mut listed, mut unlisted) = (Vec::new(), Vec::new());
        let (mut first, mut others) = (HashMap::new(), HashMap::<_, Vec<_>>::new());
        for (i, (place, real)) in self.places.iter().enumerate() {
            let dir = real.as_deref().map(Path::to_path_buf);
            let dir = dir.or_else(|| dir_of(*place));
            let Some(dir) = dir.and_then(|dir| open_dir(root, &dir).ok()) else {
                unlisted.push(i);
                continue;
            };
            let id = dir.metadata().ok().map(|meta| id_of(&meta));
            if let Some(before) = id.and_then(|id| first.get(&id)) {
                others.entry(*before).or_default().push(i);
                continue;
            }
            let Ok(names) = names_of(&hasher, &dir) else {
                unlisted.push(i);
                continue;
            };
            listed.extend(names.into_iter().map(|name| (name, i)));
            if let Some(id) = id {
                first.insert(id, i);
            }
        }
        listed.sort_unstable();
        Names {
            hasher,
            listed,
            others,
            unlisted,
        }
    }
}

// A directory that an own search path leads to.
#[derive(Clone, Copy)]
struct Place {
    piece: Piece,
    // Whether it is the reading of `OwnPath::kept`.
    kept: bool,
}

// A text of an own search path, for `OwnPath::leading`.
#[derive(Clone)]
struct Text {
    // The hash of the directory, as a `Path`.
    dir: u64,
    nth: usize,
    len: usize,
    piece: Piece,
}

// An object's own search path. The expanded directories are made one at a time, when the walk reads
// them: a list of 1 MiB can expand to gigabytes.
#[derive(Clone, Default)]
struct OwnPath {
    // The file that has it.
    object: PathBuf,
    // The entries, joined with `:`, each text once: a repeat finds nothing new.
    raw: String,
    origin_dir: PathBuf,
    // musl's own `$ORIGIN`, for `MuslWalk::opened_in`.
    opened: Origin,
    // `$ORIGIN` for the search: the host's directory, or for an object under a `--sysroot` root, the
    // chroot's name of it.
    searched: Origin,
    // Under a root, the host's directory too. Up to 2.7.0 this was the only reading. It stays as the
    // last one, so that `pack` and `graph` still find a library there when no entry that musl reads has one.
    kept: Option<Origin>,
    // With `kept`, the entries that start with the root's own path as they are written.
    literal: HashSet<PathBuf>,
    // Each made once, for the first name that needs it, by `Reading`.
    dirs: [OnceCell<Dirs<Place>>; 2],
    // For `find_last`.
    last: [OnceCell<Dirs<Place>>; 2],
    texts: OnceCell<(RandomState, Vec<Text>)>,
    skips: OnceCell<Option<&'static str>>,
    // Whether musl drops the whole path, because it cannot read `$ORIGIN` of the program that has it.
    dropped: bool,
}

impl OwnPath {
    fn new(raw: &str, origin_dir: &Path, opened: &Path, root: &Path) -> Self {
        let mut seen = HashSet::new();
        let entries = raw.split([':', '\n']);
        let entries = entries.filter(|entry| !entry.is_empty() && seen.insert(*entry));
        let entries: Vec<&str> = entries.collect();
        let mut path = Self {
            raw: entries.join(":"),
            origin_dir: origin_dir.to_path_buf(),
            opened: Origin::new(opened),
            searched: Origin::new(origin_dir),
            ..Self::default()
        };
        let in_root = origin_dir.strip_prefix(root).ok();
        if let Some(rel) = in_root.filter(|_| !is_host(root)) {
            // With an empty origin, `$ORIGIN-x` is a relative entry.
            let origin = if rel.as_os_str().is_empty() && opened.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                Path::new("/").join(rel)
            };
            path.kept = Some(std::mem::replace(&mut path.searched, Origin::new(&origin)));
            let literal = entries.iter().map(Path::new);
            let literal = literal.filter(|entry| entry.starts_with(root));
            path.literal = literal.map(Path::to_path_buf).collect();
        }
        path
    }

    // Where the walk searches for `place`, rerooted.
    fn dir(&self, place: Place, root: &Path) -> Option<PathBuf> {
        let Place { piece, kept } = place;
        if kept {
            let dir = self.kept.as_ref()?.dir(&self.raw, piece)?;
            return Some(reroot(root, &dir));
        }
        let dir = self.searched.dir(&self.raw, piece)?;
        Some(match dir.strip_prefix("/") {
            // Not `reroot`: the chroot's name of a directory can start with the root's own path.
            Ok(inside) if self.kept.is_some() && !self.literal.contains(&dir) => root.join(inside),
            _ => reroot(root, &dir),
        })
    }

    // The places that the walk searches, in order.
    fn places(&self) -> impl Iterator<Item = Place> + '_ {
        let read = self.searched.pieces(&self.raw);
        let kept = self.kept.iter().flat_map(|kept| kept.pieces(&self.raw));
        let kept = kept.filter(|piece| piece.middle || self.entry_of(*piece).contains('$'));
        let place = |kept| move |piece| Place { piece, kept };
        read.map(place(false)).chain(kept.map(place(true)))
    }

    // The entry that `piece` is of. A middle one is of the first entry with a token.
    fn entry_of(&self, piece: Piece) -> &str {
        let (start, end) = self.entry_range(piece);
        &self.raw[start..end]
    }

    fn entry_range(&self, piece: Piece) -> (usize, usize) {
        let at = if piece.middle {
            self.raw.find('$').unwrap_or_default()
        } else {
            piece.start
        };
        let end = self.raw[at..].find(':').map_or(self.raw.len(), |n| at + n);
        (self.raw[..at].rfind(':').map_or(0, |n| n + 1), end)
    }

    // The first text that is not empty that musl reads the entry of `place` as.
    fn read_as(&self, place: Place) -> Option<String> {
        let (start, end) = self.entry_range(place.piece);
        let pieces = self.opened.pieces_of(&self.raw, start, end, &mut true);
        let mut texts = pieces
            .into_iter()
            .filter_map(|p| self.opened.text(&self.raw, p));
        texts.find(|text| !text.is_empty())
    }

    // The first of its directories that has `name`, and the path of it there.
    fn find(&self, root: &Path, reading: Reading, name: &str) -> Option<(Place, PathBuf)> {
        let dir_of = |place| self.dir_by(place, root, reading == Reading::Loader);
        let dirs =
            self.dirs[reading as usize].get_or_init(|| Dirs::new(root, self.places(), dir_of));
        dirs.find(root, name, dir_of)
    }

    // As `find`, for the places of `is_beside`, by the other of their two directories.
    fn find_last(&self, root: &Path, reading: Reading, name: &str) -> Option<(Place, PathBuf)> {
        let dir_of = |place| self.dir_by(place, root, reading == Reading::Of294);
        let dirs = self.last[reading as usize]
            .get_or_init(|| Dirs::new(root, self.places_beside(root), dir_of));
        dirs.find(root, name, dir_of)
    }

    // Whether `place` is of an entry from `$ORIGIN` in a file outside a `--sysroot` root. musl reads
    // it as the host's directory, and `dir` as one under the root. A file in the root names no host file.
    fn is_beside(&self, place: Place, root: &Path) -> bool {
        self.is_outside(root) && leads_with_origin(self.entry_of(place.piece))
    }

    fn is_outside(&self, root: &Path) -> bool {
        !is_host(root) && !self.object.starts_with(root) && !self.origin_dir.starts_with(root)
    }

    fn has_beside(&self, root: &Path) -> bool {
        self.is_outside(root) && self.raw.split(':').any(leads_with_origin)
    }

    // `dir`, or with `beside` the host's directory for a place of `is_beside`.
    fn dir_by(&self, place: Place, root: &Path, beside: bool) -> Option<PathBuf> {
        if beside && self.is_beside(place, root) {
            return self.searched.dir(&self.raw, place.piece);
        }
        self.dir(place, root)
    }

    fn places_beside<'a>(&'a self, root: &'a Path) -> impl Iterator<Item = Place> + 'a {
        self.places().filter(|place| self.is_beside(*place, root))
    }

    // The directories of `find_last`, in order, for `--verbose`.
    fn dirs_last<'a>(
        &'a self,
        root: &'a Path,
        reading: Reading,
    ) -> impl Iterator<Item = PathBuf> + 'a {
        let places = self.places_beside(root);
        places.filter_map(move |place| self.dir_by(place, root, reading == Reading::Of294))
    }

    // The first text of musl's that names one of `dirs` and has at most `max` bytes, else the first
    // longer one.
    fn leading(&self, dirs: &[&Path], max: usize) -> Option<String> {
        let (hasher, texts) = self.texts.get_or_init(|| self.texts());
        let texts = dirs.iter().flat_map(|dir| {
            let hash = hasher.hash_one(dir);
            let from = texts.partition_point(|text| text.dir < hash);
            texts[from..]
                .iter()
                .take_while(move |text| text.dir == hash)
        });
        let first = texts.min_by_key(|text| (text.len > max, text.nth))?;
        self.opened.text(&self.raw, first.piece)
    }

    // Each absolute text of musl's, sorted by its directory, and then in order. A text that is not
    // shorter than an earlier one of the same directory never leads.
    fn texts(&self) -> (RandomState, Vec<Text>) {
        let hasher = RandomState::new();
        let pieces = self.opened.pieces(&self.raw).enumerate();
        let texts = pieces.filter_map(|(nth, piece)| {
            let dir = self.opened.dir(&self.raw, piece)?;
            Some(Text {
                dir: hasher.hash_one(dir.as_path()),
                nth,
                len: dir.as_os_str().len(),
                piece,
            })
        });
        let mut texts: Vec<_> = texts.collect();
        texts.sort_unstable_by_key(|text| (text.dir, text.nth));
        let mut last = None;
        texts.retain(|text| {
            let new = last.is_none_or(|(dir, len)| dir != text.dir || text.len < len);
            if new {
                last = Some((text.dir, text.len));
            }
            new
        });
        texts.shrink_to_fit();
        (hasher, texts)
    }

    // Why the walk skips a path of some entry, if one is over ENTRY_MAX: the end of a note.
    fn skips(&self) -> Option<&'static str> {
        let over = |origin: &Origin| {
            let mut pieces = origin.pieces(&self.raw);
            pieces.any(|piece| origin.text(&self.raw, piece).is_none())
        };
        *self.skips.get_or_init(|| {
            if over(&self.searched) {
                return Some("is skipped, because `$ORIGIN` makes it longer than");
            }
            let kept = self.kept.as_ref().filter(|kept| over(kept));
            kept.map(|_| {
                "is searched only as in a chroot, because the path of the root makes it longer than"
            })
        })
    }

    // The directories that the walk searches, in order, for `--verbose`.
    fn dirs<'a>(&'a self, root: &'a Path, reading: Reading) -> impl Iterator<Item = PathBuf> + 'a {
        self.places().filter_map(move |place| {
            let dir = self.dir_by(place, root, reading == Reading::Loader)?;
            let read = place.kept && !place.piece.middle;
            let read = read.then(|| {
                self.dir(
                    Place {
                        kept: false,
                        ..place
                    },
                    root,
                )
            });
            (read.flatten().as_ref() != Some(&dir)).then_some(dir)
        })
    }
}

// `dir` as a chroot of the root names it.
fn in_chroot(root: &Path, dir: &Path) -> PathBuf {
    let inside = dir.strip_prefix(root);
    inside.map_or(dir.to_path_buf(), |inside| Path::new("/").join(inside))
}

// musl's `$ORIGIN` for the program at `path`.
fn program_origin(root: &Path, path: &Path) -> PathBuf {
    let dir = in_chroot(root, path.parent().unwrap_or(root));
    if dir == Path::new("/") {
        PathBuf::new()
    } else {
        dir
    }
}

// The end of a warning on a path that is too long. The absolute directory that it advises must fit.
fn entry_limit(max: usize) -> String {
    format!(
        " For this library, musl reads an entry of at most {max} bytes, also one with no `$ORIGIN`."
    )
}

// The own search path of the program at `path`. musl reads `$ORIGIN` for it from `/proc/self/exe`, into a
// buffer that holds OPENED_MAX bytes (`fixup_rpath`, measured with musl 1.2.6).
fn of_program(own: OwnPath, root: &Path, path: &Path) -> OwnPath {
    let long = in_chroot(root, path).as_os_str().len() > OPENED_MAX;
    OwnPath {
        dropped: long && own.raw.contains('$'),
        ..own
    }
}

// The text after an `ORIGIN` token, for the text after its `$`.
fn after_origin(text: &str) -> Option<&str> {
    let braced = text.strip_prefix("{ORIGIN}");
    braced.or_else(|| text.strip_prefix("ORIGIN"))
}

// Whether `text` ends with an `ORIGIN` token.
fn follows_origin(text: &str) -> bool {
    text.ends_with("$ORIGIN") || text.ends_with("${ORIGIN}")
}

/// The directories that musl reads `entry` as, a search path entry with no token but `$ORIGIN`, for an
/// object that the image holds at `at`. Unlike glibc, it expands `$ORIGINx` too, and it splits after it
/// expands. None for an entry that no path can be as long as.
pub(crate) fn musl_entry_dirs(entry: &str, at: &Path) -> Vec<PathBuf> {
    let dir = at.parent().unwrap_or(Path::new("/"));
    let text = expand_tokens_as(entry, dir, "", "", ENTRY_MAX).unwrap_or_default();
    let dirs = text.split([':', '\n']).filter(|dir| !dir.is_empty());
    dirs.map(PathBuf::from).collect()
}

/// The first `$` token of a search path other than `$ORIGIN`.
pub(crate) fn other_token(raw: &str) -> Option<&str> {
    let mut tokens = raw.match_indices('$');
    let other = tokens.find(|(at, _)| after_origin(&raw[at + 1..]).is_none());
    other.map(|(at, _)| dollar_token(&raw[at..]))
}

// What `found_dir` tells of a directory.
enum FoundDir {
    // No file in it can be found (`exists_in`).
    Missing,
    // Its device and inode.
    Known((u64, u64)),
    Unknown,
}

fn found_dir(root: &Path, dir: &Path) -> FoundDir {
    if is_host(root) || !dir.starts_with(root) {
        return file_id(dir).map_or(FoundDir::Missing, FoundDir::Known);
    }
    let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC;
    match open_flags_in(root, dir, flags, |_| Err(std::io::ErrorKind::Other.into())) {
        Ok(file) => file
            .metadata()
            .map_or(FoundDir::Unknown, |meta| FoundDir::Known(id_of(&meta))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir != root => FoundDir::Missing,
        Err(_) if exists_in(root, dir) => FoundDir::Unknown,
        Err(_) => FoundDir::Missing,
    }
}

// The `$` token at the start of `text`, for a note: `${...}` through its brace, else `$` and the
// name characters after it.
fn dollar_token(text: &str) -> &str {
    if text.starts_with("${") {
        return text.find('}').map_or(text, |end| &text[..=end]);
    }
    let end = text[1..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(text.len(), |i| i + 1);
    &text[..end]
}

// The device and inode of a file, which musl compares to tell a loaded object from a new one.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|meta| id_of(&meta))
}

fn id_of(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

// The arches that musl packs on, by the name in the loader's file name.
const MUSL_ARCHES: [(&str, u16); 2] = [
    ("x86_64", goblin::elf::header::EM_X86_64),
    ("aarch64", goblin::elf::header::EM_AARCH64),
];

/// Refuse a musl binary that cannot pack, and give the arch its loader names. Only
/// `ld-musl-x86_64.so.1` on a 64-bit `x86_64` ELF and `ld-musl-aarch64.so.1` on a 64-bit
/// little-endian `AARCH64` ELF pass. `PT_INTERP` comes out of the packed binary and the message
/// quotes it, so it is escaped.
///
/// # Errors
///
/// Fails for a loader name of another form, when the loader name or the ELF itself is for any other
/// arch, and when the two are not for the same one.
pub fn ensure_packable_musl(path: &Path, info: &ElfInfo) -> Result<&'static str> {
    let interp = info.interpreter.as_deref().unwrap_or_default();
    let Some(arch) = musl_arch(interp) else {
        bail!(
            "{} uses musl through the loader {}, which does not have the form \
             ld-musl-<arch>.so.1, so the search path file cannot be named.",
            printable(path),
            escape_for_display(interp)
        );
    };
    let unsupported = |on: &str| {
        anyhow::anyhow!(
            "{} uses musl on {on}. scratchsmith packs x86_64 and aarch64 musl binaries only.",
            printable(path)
        )
    };
    let Some((arch, machine)) = MUSL_ARCHES.into_iter().find(|(name, _)| *name == arch) else {
        return Err(unsupported(&escape_for_display(arch)));
    };
    let label = arch_label(info.is_64, info.machine);
    if !info.is_64 || !MUSL_ARCHES.iter().any(|(_, m)| *m == info.machine) {
        return Err(unsupported(&label));
    }
    // musl's loader for it has the name `ld-musl-aarch64_be.so.1`.
    if info.big_endian && info.machine == goblin::elf::header::EM_AARCH64 {
        return Err(unsupported(&format!("big-endian {label}")));
    }
    if info.machine != machine {
        bail!(
            "{} is a {label} binary, but its loader {} is the one of musl for {arch}. Link it for \
             one architecture.",
            printable(path),
            escape_for_display(interp)
        );
    }
    Ok(arch)
}

// Why the host has no loader for a program of another architecture.
fn other_host_hint(path: &Path, info: &ElfInfo) -> Option<Line> {
    let host = host_machine();
    (info.machine != host).then(|| {
        let hint = format!(
            "{} is a {} musl program, and this host is {}. Pack it on a host of its own \
             architecture, or name a root of that architecture with --sysroot.",
            printable(path),
            arch_label(info.is_64, info.machine),
            arch_label(true, host)
        );
        Line::new("a musl program of another architecture", hint)
    })
}

// Refuse an arm64 file that musl's loader could read in another way than the walk did.
fn refuse_musl_fault(path: &Path, info: &ElfInfo) -> Result<()> {
    match &info.musl_fault {
        Some(why) => Err(two_readings(path, TwoReadings(why.clone()).into())),
        None => Ok(()),
    }
}

/// What a musl program has loaded at its start, and the search path that it hands to each library it
/// opens with `dlopen` (decision-045, Option A). A library names no loader of its own, so [`resolve`]
/// would walk it by glibc's rules. Here it walks by musl's: the library's own search path, then the
/// program's (musl's `needed_by` chain ends at the program for a `dlopen`), then the system dirs of
/// the path file that the program's `PT_INTERP` names.
///
/// [`resolve`]: super::resolve
pub(crate) struct MuslOpener {
    info: ElfInfo,
    program: PathBuf,
    loaded: MuslLoaded,
    inherited: MuslView,
}

impl MuslOpener {
    /// The path of `program` is not read again.
    ///
    /// # Errors
    ///
    /// Fails as [`resolve_with`] does, and when `program` does not load through musl.
    ///
    /// [`resolve_with`]: super::resolve_with
    pub(crate) fn new(program: &StartFile, sysroot: &Sysroot) -> Result<Self> {
        Self::of(&program.path, &program.object.info, sysroot, &GoblinSource)
    }

    /// Resolve `library`, whose path is not read again. The result carries the [`MuslSearch`] state to
    /// merge into the program's resolution.
    ///
    /// # Errors
    ///
    /// Fails as [`resolve_with`] does.
    ///
    /// [`resolve_with`]: super::resolve_with
    pub(crate) fn resolve(&self, library: &StartFile, sysroot: &Sysroot) -> Result<Resolution> {
        crate::verbose::line(|| {
            let (library, program) = (library.path.display(), self.program.display());
            format!("the search for {library} as {program} opens it")
        });
        let once = started(library);
        let info = library.object.info.clone();
        let resolution = self.walk(&library.path, info, sysroot, &once)?;
        Ok(with_start(resolution, library, &once))
    }

    fn of(
        path: &Path,
        info: &ElfInfo,
        sysroot: &Sysroot,
        source: &dyn LinkInfoSource,
    ) -> Result<Self> {
        if !info.is_musl() {
            bail!("{} does not load through musl", printable(path));
        }
        // By the time the program dlopen's the library, everything it loads at start is loaded, and
        // musl answers a name it already loaded with no search. The program walk's own output is
        // the program's resolution to report, not this one's.
        // A cache of its own, so the program walk's pins close before the library walk: the
        // program's own resolution holds the ones that ship.
        let (_, loaded) = resolve_musl(
            path,
            info,
            info.needed.len(),
            &MuslStart::default(),
            sysroot,
            &OnceSource::new(source),
        )?;
        // The program's own path notes are the program walk's to print.
        let inherited = musl_object_dirs(
            info,
            path,
            path.parent().unwrap_or(Path::new("/")),
            &program_origin(sysroot.root.path(), path),
            sysroot.root.path(),
            &mut Vec::new(),
        );
        Ok(Self {
            info: info.clone(),
            program: path.to_path_buf(),
            loaded,
            inherited: MuslView::default().below(of_program(inherited, sysroot.root.path(), path)),
        })
    }

    fn walk(
        &self,
        path: &Path,
        mut info: ElfInfo,
        sysroot: &Sysroot,
        once: &OnceSource,
    ) -> Result<Resolution> {
        // The library loads through the program's loader, which also names the path file.
        info.take_loader(&self.info);
        let start = MuslStart {
            inherited: self.inherited.clone(),
            loaded: self.loaded.clone(),
            dlopened: true,
            ..MuslStart::default()
        };
        let declared = info.needed.len();
        let (resolution, _) = resolve_musl(path, &info, declared, &start, sysroot, once)?;
        Ok(resolution)
    }
}

/// Resolve `library`, a shared library added beside the musl program `program`, as the program
/// `dlopen`s it, with an explicit link-info source.
///
/// # Errors
///
/// Fails as [`resolve_with`] does, and when `program` does not load through musl or `library` names
/// a loader of its own.
///
/// [`resolve_with`]: super::resolve_with
pub fn resolve_musl_library_with(
    library: &Path,
    program: &Path,
    sysroot: &Sysroot,
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    let read = |path: &Path| -> Result<(PathBuf, ElfInfo)> {
        let real = locate(sysroot.root.path(), path)?;
        let info = source
            .read_in(sysroot.root.path(), &real)?
            .ok_or_else(|| anyhow::anyhow!("{} is not a valid ELF binary", printable(&real)))?;
        Ok((real, info))
    };
    let (program, program_info) = read(program)?;
    let (library, info) = read(library)?;
    let opener = MuslOpener::of(&program, &program_info, sysroot, source)?;
    if let Some(interp) = &info.interpreter {
        bail!(
            "{} names its own loader {}, so it is a program: resolve it on its own",
            printable(&library),
            escape_for_display(interp)
        );
    }
    let once = OnceSource::new(source);
    let mut resolution = opener.walk(&library, info, sysroot, &once)?;
    once.keep_objects(&mut resolution);
    Ok(resolution)
}

// The objects musl has loaded, by the names they answer to (the last path part a search found
// them at, never DT_SONAME) and by device and inode.
#[derive(Clone, Default)]
pub(super) struct MuslLoaded {
    by_name: HashMap<String, PathBuf>,
    by_file: HashMap<(u64, u64), PathBuf>,
}

// Where a musl walk starts: the search path of the objects above its root (empty for a
// program, the program's for a library it dlopen's), what is already loaded, and
// `Resolution::build_includes`.
#[derive(Clone, Default)]
pub(super) struct MuslStart {
    inherited: MuslView,
    loaded: MuslLoaded,
    // Whether the root is a library that the program opens after its start.
    dlopened: bool,
    build_includes: Vec<(String, PathBuf)>,
    order: Order,
}

impl MuslStart {
    pub(super) fn program(build_includes: Vec<(String, PathBuf)>, order: Order) -> Self {
        Self {
            build_includes,
            order,
            ..Self::default()
        }
    }
}

// Where the walk searches the entries from `$ORIGIN` of a file outside a `--sysroot` root.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    // As musl: beside the file, each entry in its place. The same path under the root, where earlier
    // releases looked, comes after the system dirs.
    Loader,
    // As 2.9.3 and 2.9.4: under the root, each entry in its place, and beside the file last.
    Of294,
}

// Resolve a musl program, or a library the program dlopen's (`start` says which), the way musl's
// loader does. `root_info.needed` already holds the --include entries after its first
// `declared_needed` names. Returns the resolution and what it loaded, which is what
// loads at start if there is no --include.
pub(super) fn resolve_musl(
    root_path: &Path,
    root_info: &ElfInfo,
    declared_needed: usize,
    start: &MuslStart,
    sysroot: &Sysroot,
    source: &dyn LinkInfoSource,
) -> Result<(Resolution, MuslLoaded)> {
    let _links = remember_links(sysroot.root.path());
    let has_beside = Cell::new(false);
    let walk = |reading| {
        let (start, how) = (start.clone(), (reading, &has_beside));
        walk_musl(
            root_path,
            root_info,
            declared_needed,
            start,
            sysroot,
            source,
            how,
        )
    };
    let walked = walk(Reading::Loader);
    let found_all = |walked: &Result<(Resolution, MuslLoaded)>| {
        walked.as_ref().is_ok_and(|(r, _)| r.missing.is_empty())
    };
    if !has_beside.get() || found_all(&walked) {
        return walked;
    }
    // A program that 2.9.4 found all libraries of must not fail in 2.x (COMPATIBILITY.md). It gave
    // its report also with a library missing, and not an error.
    crate::verbose::line(|| {
        "a library is missing or refused, so walk again by the rules of an older release".to_owned()
    });
    let mut again = walk(Reading::Of294);
    if !found_all(&again) && (walked.is_ok() || again.is_err()) {
        return walked;
    }
    if let Ok((resolution, _)) = &mut again {
        let warning = format!(
            "in the order in which musl's loader searches, {}. So Scratchsmith searches the `$ORIGIN` \
             directories of a file outside {} last, and the program can load another \
             copy of a library than this one, or fail",
            not_all_found(&walked, root_path),
            the_root(sysroot.root.path())
        );
        let warning = Line::new("the search beside a program outside the root", warning);
        resolution.arch_warnings.push(warning);
    }
    again
}

// One walk of `resolve_musl`. Sets the flag of `how` if `reading` can make a difference.
fn walk_musl(
    root_path: &Path,
    root_info: &ElfInfo,
    declared_needed: usize,
    start: MuslStart,
    sysroot: &Sysroot,
    source: &dyn LinkInfoSource,
    (reading, has_beside): (Reading, &Cell<bool>),
) -> Result<(Resolution, MuslLoaded)> {
    let MuslStart {
        inherited,
        mut loaded,
        dlopened,
        build_includes,
        order,
    } = start;
    let root = sysroot.root.path();
    if inherited.lists().any(|path| path.has_beside(root)) {
        has_beside.set(true);
    }
    let interp = root_info.interpreter.as_deref().unwrap_or_default();
    let arch = ensure_packable_musl(root_path, root_info)?;
    refuse_musl_fault(root_path, root_info)?;

    let mut resolution = Resolution {
        sysroot: sysroot.root.clone(),
        build_includes,
        ..Resolution::default()
    };
    let own_name = root_info
        .loader_calls_itself()
        .unwrap_or(OsStr::new(interp));
    let path_file = musl_path_file(own_name, arch);
    // Each system dir as the image names it, and as it sits under the sysroot.
    let system: Vec<(PathBuf, PathBuf)> = musl_system_dirs(sysroot.root.path(), &path_file)?
        .into_iter()
        .map(|dir| (reroot(sysroot.root.path(), &dir), dir))
        .collect();
    let host = |i: usize| Some(system[i].0.clone());
    let system_dirs = Dirs::new(sysroot.root.path(), 0..system.len(), host);
    let listed = system.iter().map(|(_, image)| image.clone()).collect();
    let there: HashSet<usize> = system_dirs.places.iter().map(|(i, _)| *i).collect();
    let source_dirs = system.iter().enumerate().filter(|(i, (_, image))| {
        there.contains(i) || MUSL_DEFAULT_DIRS.iter().any(|d| Path::new(d) == image)
    });
    let source_dirs = source_dirs.map(|(_, (_, image))| image.clone()).collect();
    let search = MuslSearch {
        source_dirs: vec![(path_file.clone(), source_dirs)],
        path_file,
        system_dirs: Vec::new(),
        links: Vec::new(),
        other_path_files: Vec::new(),
        late_links: Vec::new(),
        late_dirs: Vec::new(),
    };

    let loader = load_interpreter(&mut resolution, sysroot, interp, root_path, source, false)?
        .map(|(real, _)| real);
    if loader.is_none() && !dlopened && is_host(root) {
        resolution
            .hints
            .extend(other_host_hint(root_path, root_info));
    }

    let mut visited = HashSet::new();
    visited.insert(root_path.to_path_buf());
    // The names a loaded object answers to: the last path part a search found it at (musl's
    // `shortname`), never DT_SONAME. And each loaded file by device and inode.
    if let Some(real) = &loader {
        visited.insert(real.clone());
        if let Some(id) = file_id(real) {
            loaded.by_file.insert(id, real.clone());
        }
    }

    // Each item inherits the search path of each object above it up to the program (musl's
    // `needed_by` chain).
    let mut walk = MuslWalk {
        sysroot,
        source,
        root_path,
        root_info,
        own_name,
        loader,
        system,
        system_dirs,
        listed,
        resolution,
        search,
        loaded,
        visited,
        taken: HashSet::new(),
        libc_copies: HashSet::new(),
        misfits: Vec::new(),
        misread: Vec::new(),
        dlopened,
        order,
        reading,
        has_beside,
        queue: VecDeque::new(),
        named: RefCell::default(),
    };
    walk.program(WalkItem {
        obj_path: root_path.to_path_buf(),
        found_at: root_path.to_path_buf(),
        obj: root_info.clone(),
        inherited,
        declared: declared_needed,
        loaded: true,
    })?;
    Ok(walk.finish())
}

// A library of another arch or byte order, with its warning less the effect, which waits for the whole
// walk: a plugin can lead to a library before the program's own needs do.
struct Misfit {
    real: PathBuf,
    // Of the `Mismatch`.
    about: &'static str,
    // Whether musl reads the headers right: one class and one byte order.
    same_layout: bool,
    found: String,
    advice: String,
}

// A warning of `opened_in`, held until the walk ends.
struct Misread {
    // The directories that have the library, as the image names them.
    dirs: Vec<PathBuf>,
    // The most bytes of a directory that musl opens the library in.
    max: usize,
    warning: String,
}

// The musl walk: what it reads against, and what it has found so far.
struct MuslWalk<'a> {
    sysroot: &'a Sysroot,
    source: &'a dyn LinkInfoSource,
    root_path: &'a Path,
    root_info: &'a ElfInfo,
    // The loader's name for itself, which is its PT_INTERP string.
    own_name: &'a OsStr,
    // The loader's real path, when the sysroot has it.
    loader: Option<PathBuf>,
    // Each system dir under the sysroot, and as the image names it.
    system: Vec<(PathBuf, PathBuf)>,
    // Those that exist, by index.
    system_dirs: Dirs<usize>,
    // Each as the image names it.
    listed: HashSet<PathBuf>,
    resolution: Resolution,
    search: MuslSearch,
    // `loaded`, `visited` and `taken` are as in `GlibcWalk`, but `visited` holds the loader too.
    loaded: MuslLoaded,
    visited: HashSet<PathBuf>,
    taken: HashSet<PathBuf>,
    // Real paths of musl libc copies, which load as the loader (rule 8).
    libc_copies: HashSet<PathBuf>,
    // In the order the walk first took them.
    misfits: Vec<Misfit>,
    misread: Vec<Misread>,
    // As in `MuslStart`.
    dlopened: bool,
    order: Order,
    // As in `walk_musl`.
    reading: Reading,
    has_beside: &'a Cell<bool>,
    // Each with `opened` as in `musl_object_dirs`.
    queue: VecDeque<(WalkItem<MuslView>, PathBuf)>,
    named: RefCell<Folders>,
}

// The search path that an object's children inherit.
type MuslView = RpathView<OwnPath>;

// One musl object off the walk's queue, with the search path it searches for its names.
struct MuslObject {
    obj_path: PathBuf,
    declared: usize,
    // As in `WalkItem`.
    loaded: bool,
    obj: ElfInfo,
    // Its own search path, then each one inherited from the objects above it, as its children inherit
    // it.
    for_children: MuslView,
}

impl MuslObject {
    fn obj_dir(&self) -> &Path {
        self.obj_path.parent().unwrap_or(Path::new("/"))
    }

    // The directories it searches before the system dirs.
    fn dirs<'a>(&'a self, root: &'a Path, reading: Reading) -> impl Iterator<Item = PathBuf> + 'a {
        let lists = self.for_children.lists();
        lists.flat_map(move |path| path.dirs(root, reading))
    }

    fn log_search(&self, root: &Path, reading: Reading) {
        if self.obj.needed.is_empty() {
            return;
        }
        crate::verbose::line(|| {
            let shown = |dirs: &mut dyn Iterator<Item = PathBuf>| {
                let first: Vec<_> = dirs.take(SHOWN_DIRS).collect();
                let more = if dirs.next().is_some() {
                    " and more"
                } else {
                    ""
                };
                (!first.is_empty()).then(|| dirs_for_display(&first) + more)
            };
            let before = shown(&mut self.dirs(root, reading));
            let lists = self.for_children.lists();
            let last = shown(&mut lists.flat_map(|path| path.dirs_last(root, reading)));
            format!(
                "{} searches {} before the system dirs{}",
                self.obj_path.display(),
                before.as_deref().unwrap_or("nothing"),
                last.map_or_else(String::new, |last| format!(", and {last} after them"))
            )
        });
    }

    // `MuslWalk::name` sets `declared`.
    fn edge(&self, name: &str, to: Option<PathBuf>) -> DepEdge {
        DepEdge {
            from: self.obj_path.clone(),
            soname: name.to_owned(),
            to,
            ..DepEdge::default()
        }
    }

    // The edge of a name the search found at `found`, to the loaded or staged file `to`.
    fn found_edge(&self, name: &str, found: &Path, to: PathBuf) -> DepEdge {
        DepEdge {
            beside_file: found.parent() == to.parent(),
            ..self.edge(name, Some(to))
        }
    }
}

// What led the walk to a file.
enum Via<'a> {
    // The name itself, which is a path.
    Path,
    // An own search path.
    Own(&'a OwnPath, Place),
    // The system search path: the directory as the image names it.
    System(PathBuf),
}

// What the read of a file a name led to found.
enum MuslRead {
    // A musl libc copy, which musl loads as its loader (rule 8).
    LibcCopy,
    // Any other file, with its ELF info if it is an ELF.
    File(Option<ElfInfo>),
}

impl<'a> MuslWalk<'a> {
    fn root(&self) -> &'a Path {
        self.sysroot.root.path()
    }

    // As `GlibcWalk::program`.
    fn program(&mut self, root: WalkItem<MuslView>) -> Result<()> {
        let opened = program_origin(self.root(), &root.obj_path);
        let object = self.search_list(root, &opened);
        let (declared, includes) = object.obj.needed.split_at(object.declared);
        for (i, name) in declared.iter().enumerate() {
            self.name(&object, i, name)?;
        }
        if self.order == Order::Merged {
            for (i, name) in includes.iter().enumerate() {
                self.name(&object, declared.len() + i, name)?;
            }
            return self.drain();
        }
        self.drain()?;
        let at_start = (self.visited.clone(), self.loaded.clone());
        let mut seen = HashSet::new();
        for (i, name) in includes.iter().enumerate() {
            (self.visited, self.loaded) = at_start.clone();
            let edges = self.resolution.edges.len();
            self.name(&object, declared.len() + i, name)?;
            self.drain()?;
            keep_new(&mut self.resolution.edges, edges, &mut seen);
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<()> {
        while let Some((item, opened)) = self.queue.pop_front() {
            self.object(item, &opened)?;
        }
        Ok(())
    }

    // One object off the queue: its search path, then each name it needs, in order.
    fn object(&mut self, item: WalkItem<MuslView>, opened: &Path) -> Result<()> {
        let object = self.search_list(item, opened);
        for (i, name) in object.obj.needed.iter().enumerate() {
            self.name(&object, i, name)?;
        }
        Ok(())
    }

    // One name the object needs, and the edge it leaves.
    fn name(&mut self, object: &MuslObject, i: usize, name: &str) -> Result<()> {
        self.needed(object, i, name)?;
        if let Some(edge) = self.resolution.edges.last_mut() {
            edge.declared = i < object.declared;
            edge.opened = from_build(&self.resolution.build_includes, name, edge.declared);
        }
        Ok(())
    }

    // The search path the object searches before the system dirs: its own, then the one it
    // inherits. A path note of its own goes to the resolution's notes.
    fn search_list(&mut self, item: WalkItem<MuslView>, opened: &Path) -> MuslObject {
        let WalkItem {
            obj_path,
            found_at,
            obj,
            inherited,
            declared,
            loaded,
        } = item;
        let origin_dir = found_at.parent().unwrap_or(Path::new("/"));
        let root = self.sysroot.root.path();
        let notes = &mut self.resolution.notes;
        let mut path = musl_object_dirs(&obj, &obj_path, origin_dir, opened, root, notes);
        if !self.dlopened && obj_path == self.root_path {
            path = of_program(path, root, &obj_path);
        }
        if path.has_beside(root) {
            self.has_beside.set(true);
        }
        let for_children = if path.raw.is_empty() {
            inherited
        } else {
            inherited.below(path)
        };
        let object = MuslObject {
            obj_path,
            declared,
            loaded,
            obj,
            for_children,
        };
        object.log_search(root, self.reading);
        object
    }

    // One name the object needs: answer it as musl does, or find it, then refuse, pin and
    // queue the file it names. `i` is its index in the object's `needed`.
    fn needed(&mut self, object: &MuslObject, i: usize, name: &str) -> Result<()> {
        if self.answered(object, name) {
            return Ok(());
        }
        let root = self.root();
        let declared = i < object.declared;
        let built = from_build(&self.resolution.build_includes, name, declared);
        let found = match built {
            Some(at) => exists_in(root, &at).then_some((at, Via::Path)),
            None => self.find(object, name),
        };
        let walked = found.and_then(|(found, via)| {
            let real = canonical_in(root, &found)?;
            Some((Hit { real, found }, via))
        });
        let Some((hit, via)) = walked else {
            self.note_miss(object, declared, name);
            return Ok(());
        };
        let opened = self.opened_in(object, name, &hit, &via);
        // A system dir that led to a file is in the image's path file.
        let system_dir = match via {
            Via::System(image) => Some(image),
            _ => None,
        };
        let names_it = object.loaded && declared;
        if self.already_loaded(object, name, &hit, names_it) {
            self.note_late_dir(system_dir);
            return Ok(());
        }
        let child = match self.refuse_and_pin(object, name, &hit.real, declared)? {
            MuslRead::LibcCopy => {
                self.libc_copies.insert(hit.real.clone());
                self.libc_copy(object, name, &hit.found);
                self.note_late_dir(system_dir);
                return Ok(());
            }
            MuslRead::File(child) => child,
        };
        self.link(name, &hit);
        self.record_type(&hit.real, child.as_ref());
        self.note_misfit(name, &hit, child.as_ref());
        // The program can open an --include by its path, so its name here answers no other. Its
        // file does.
        let loaded = self.order == Order::AsLoaded || names_it;
        self.record(object, name, &hit, system_dir, (names_it, loaded));
        if let Some(child) = child {
            self.queue_child(object, hit, child, loaded, opened);
        }
        Ok(())
    }

    // A name musl answers with no search, with its edge: the loader itself, or a bare name an
    // object already loaded answers to.
    fn answered(&mut self, object: &MuslObject, name: &str) -> bool {
        if musl_reserved(name) || self.own_name == name {
            crate::verbose::line(|| {
                format!(
                    "{} needs `{name}`: the loader itself",
                    object.obj_path.display()
                )
            });
            let edge = object.edge(name, self.loader.clone());
            self.resolution.edges.push(edge);
            return true;
        }
        let loaded = self.loaded.by_name.get(name).filter(|_| is_bare(name));
        let Some(real) = loaded.cloned() else {
            return false;
        };
        crate::verbose::line(|| {
            format!(
                "{} needs `{name}`: {}, already loaded",
                object.obj_path.display(),
                real.display()
            )
        });
        self.resolution.edges.push(object.edge(name, Some(real)));
        true
    }

    // musl opens the first file of that name and does not skip one of another class or
    // machine, or of another byte order (see `arch_warnings`).
    fn find<'o>(&self, object: &'o MuslObject, name: &str) -> Option<(PathBuf, Via<'o>)> {
        let root = self.root();
        if !is_bare(name) {
            let hit = find_lib(name, &[], object.obj_dir(), root, &self.named);
            return hit.map(|hit| (hit, Via::Path));
        }
        for path in object.for_children.lists() {
            if let Some((place, hit)) = path.find(root, self.reading, name) {
                return Some((hit, Via::Own(path, place)));
            }
        }
        let host = |i: usize| Some(self.system[i].0.clone());
        if let Some((i, hit)) = self.system_dirs.find(root, name, host) {
            return Some((hit, Via::System(self.system[i].1.clone())));
        }
        object.for_children.lists().find_map(|path| {
            let (place, hit) = path.find_last(root, self.reading, name)?;
            Some((hit, Via::Own(path, place)))
        })
    }

    // The directory of the library as musl names it, which is the `$ORIGIN` of the library. Warns if
    // the search path leads the walk to the library, and not musl: its entry is too long for musl, or
    // musl reads its `$ORIGIN` as another directory. The walk keeps its own reading in 2.x (TASK-948).
    fn opened_in(&mut self, object: &MuslObject, name: &str, hit: &Hit, via: &Via) -> PathBuf {
        let root = self.root();
        let dir = hit.found.parent().unwrap_or(root);
        if !is_bare(name) {
            let absolute = name.rsplit_once('/').filter(|_| name.starts_with('/'));
            return absolute.map_or_else(|| in_chroot(root, dir), |(dir, _)| dir.into());
        }
        let max = OPENED_MAX.saturating_sub(name.len() + 1);
        let fits = |text: &Path| text.as_os_str().len() <= max;
        let mut long = None;
        if let Via::System(image) = via {
            if fits(image) {
                return image.clone();
            }
            long = Some(image.clone());
        }
        // Of all links to the file, the image has only the one that the walk took.
        let mut dirs = vec![in_chroot(root, dir)];
        if hit.real.file_name() == Some(OsStr::new(name)) {
            dirs.extend(hit.real.parent().map(|dir| in_chroot(root, dir)));
        }
        let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        for path in object.for_children.lists().filter(|path| !path.dropped) {
            if let Some(text) = path.leading(&dirs, max).map(PathBuf::from) {
                if fits(&text) {
                    return text;
                }
                long.get_or_insert(text);
            }
        }
        let system = dirs.iter().filter_map(|dir| self.listed.get(*dir));
        let system: Vec<_> = system.filter(|dir| fits(dir)).collect();
        // The image can lack every other system dir, which only `finish` knows.
        let is_default = |dir: &Path| MUSL_DEFAULT_DIRS.iter().any(|d| Path::new(d) == dir);
        if let Some(default) = system.iter().find(|dir| is_default(dir)) {
            return (*default).clone();
        }
        let dropped = match via {
            Via::Own(path, _) => path.dropped,
            _ => false,
        };
        let (how, reads, fix, limit) = if dropped && long.is_none() {
            (
                "",
                format!(
                    "skips the whole search path of a program whose own path is longer than \
                     {OPENED_MAX} bytes, because it holds `$ORIGIN`"
                ),
                "Use a shorter path for the program, or an absolute directory in place of each \
                 `$ORIGIN`",
                entry_limit(max),
            )
        } else if long.is_some() {
            (
                "",
                format!(
                    "skips that entry of the search path, because it is longer than {OPENED_MAX} \
                     bytes with the name of the library"
                ),
                "Use a shorter directory",
                String::new(),
            )
        } else {
            // A program outside the root is in no chroot of it.
            let through = |(path, place): &(&OwnPath, Place)| {
                path.origin_dir.starts_with(root) && path.entry_of(place.piece).contains('$')
            };
            let own = match via {
                Via::Own(path, place) => Some((*path, *place)),
                _ => None,
            };
            let Some((path, place)) = own.filter(through) else {
                return in_chroot(root, dir);
            };
            let (reads, limit) = if let Some(text) = path.read_as(place) {
                let text = printable(Path::new(&text));
                (format!("reads that entry as {text}"), String::new())
            } else if path.opened.text.is_empty() {
                let reads = "skips that entry, because `$ORIGIN` is empty there";
                (reads.to_owned(), String::new())
            } else {
                let reads = "skips that entry, because it is too long there";
                (reads.to_owned(), entry_limit(max))
            };
            let fix = "Write an absolute directory in place of `$ORIGIN`";
            (" through `$ORIGIN`", reads, fix, limit)
        };
        let [object_path, found] = printable_all([&object.obj_path, dir]);
        let warning = format!(
            "{object_path} needs `{}`, found in {found}{how}, but musl's loader {reads}. So the program can fail to \
             load it. This is deprecated, and 3.0 will fail if musl's own search finds no copy. \
             {fix} in the search path that has it.{limit}",
            escape_for_display(name),
        );
        let warning = advice_on(&object.obj_path, warning);
        let opened = system.first().map(|dir| (*dir).clone()).or(long);
        if !self.misread.iter().any(|held| held.warning == warning) {
            self.misread.push(Misread {
                dirs: dirs.into_iter().map(Path::to_path_buf).collect(),
                max,
                warning,
            });
        }
        opened.unwrap_or_else(|| in_chroot(root, dir))
    }

    fn note_miss(&mut self, object: &MuslObject, declared: bool, name: &str) {
        crate::verbose::line(|| format!("{} needs `{name}`: not found", object.obj_path.display()));
        if names_token(name) {
            let fix = if declared {
                "Link the library by a name with no token, and set its directory in RUNPATH."
            } else {
                "Give --include a path with no token."
            };
            let hint = format!(
                "musl expands no `$` token in the name of a library, so its loader opens `{}` as \
                 written. {fix}",
                escape_for_display(name)
            );
            let hint = Line::new("a needed name with a token", hint);
            push_unique(&mut self.resolution.hints, hint);
        }
        let lists = object.for_children.lists();
        for path in lists.filter(|_| is_bare(name)) {
            let Some(why) = path.skips() else {
                continue;
            };
            let hint = format!(
                "an entry of the search path in {} {why} {ENTRY_MAX} bytes.",
                printable(&path.object)
            );
            let hint = Line::new("a search path entry that is too long", hint);
            push_unique(&mut self.resolution.hints, hint);
        }
        if from_build(&self.resolution.build_includes, name, declared).is_some() {
            let hint = build_include_hint(name, self.root());
            push_unique(&mut self.resolution.hints, hint);
        }
        self.resolution.missing.push(name.to_owned());
        self.resolution.edges.push(object.edge(name, None));
    }

    // The loader opens `found` by that path, and a bare name is the only kind the
    // stager does not already place there (`opened_paths` gives it a slash-name's).
    fn link(&mut self, name: &str, hit: &Hit) {
        let Hit { real, found } = hit;
        if is_bare(name)
            && found.is_absolute()
            && found.parent() != real.parent()
            && !self.search.links.iter().any(|(at, _)| at == found)
        {
            self.search.links.push((found.clone(), real.clone()));
        }
    }

    fn link_late(&mut self, found: &Path, to: &Path) {
        let late = &mut self.search.late_links;
        if found.is_absolute() && found != to && !late.iter().any(|(at, _)| at == found) {
            late.push((found.into(), to.into()));
        }
    }

    fn note_late_dir(&mut self, dir: Option<PathBuf>) {
        let late = dir.map(|dir| (self.search.path_file.clone(), dir));
        let late = late.filter(|late| !self.search.late_dirs.contains(late));
        self.search.late_dirs.extend(late);
    }

    // A file musl has loaded already, with its edge: under another name (rule 7), or
    // earlier in this walk.
    fn already_loaded(
        &mut self,
        object: &MuslObject,
        name: &str,
        hit: &Hit,
        names_it: bool,
    ) -> bool {
        let Hit { real, found } = hit;
        // A file already loaded under another name is that object (rule 7).
        let by_file = file_id(real).and_then(|id| self.loaded.by_file.get(&id));
        if let Some(loaded) = by_file.cloned() {
            if is_bare(name) && names_it {
                self.loaded
                    .by_name
                    .entry(name.to_owned())
                    .or_insert_with(|| loaded.clone());
            }
            if loaded == *real {
                self.link(name, hit);
            } else {
                // The image has one copy of a file with two hard links.
                self.link_late(found, &loaded);
            }
            let edge = object.found_edge(name, found, loaded);
            self.resolution.edges.push(edge);
            return true;
        }
        if !self.visited.insert(real.clone()) {
            if self.libc_copies.contains(real) {
                self.libc_copy(object, name, found);
                return true;
            }
            self.link(name, hit);
            let edge = object.found_edge(name, found, real.clone());
            self.resolution.edges.push(edge);
            return true;
        }
        false
    }

    // The security steps for a file a name led to, in this order: refuse a file that is not
    // regular, read and pin it, refuse a glibc libc, then refuse one that is not a shared
    // library. A musl libc copy is the loader, so it skips the last step.
    fn refuse_and_pin(
        &mut self,
        object: &MuslObject,
        name: &str,
        real: &Path,
        declared: bool,
    ) -> Result<MuslRead> {
        // The name came out of an ELF. Refuse a file that is not a regular one before the
        // read opens it, as the glibc walk does.
        refuse_unless_regular(&object.obj_path, name, real, declared)?;
        let (child, pin) = self.source.read_pinned_in(self.root(), real, declared)?;
        self.resolution.pins.insert(real.to_path_buf(), pin);
        // An x86_64 program only gets the warning of `note_misfit`, as for any arm64 library.
        let for_arm64 = self.root_info.machine == goblin::elf::header::EM_AARCH64;
        if let Some(child) = child.as_ref().filter(|_| for_arm64) {
            refuse_musl_fault(real, child)?;
        }
        match child.as_ref().and_then(|c| c.libc) {
            // musl loads its own libc in place of any file that looks like a libc (rule 8),
            // so a glibc one means the dependency was built against glibc.
            Some(Libc::Glibc) => bail!(
                "{} is a glibc libc, and {} uses musl. musl loads its own libc in its place. \
                 Build the dependency against musl.",
                printable(real),
                printable(self.root_path)
            ),
            Some(Libc::Musl) => return Ok(MuslRead::LibcCopy),
            None => {}
        }
        refuse_unless_library(&object.obj_path, name, real, child.as_ref(), declared)?;
        Ok(MuslRead::File(child))
    }

    // musl opens a copy of its libc and then uses the loader in its place, so the image has a link to the
    // loader where musl opens the copy.
    fn libc_copy(&mut self, object: &MuslObject, name: &str, found: &Path) {
        if let Some(loader) = self.loader.clone() {
            self.link_late(found, &loader);
        }
        let edge = object.edge(name, self.loader.clone());
        self.resolution.edges.push(edge);
    }

    // An --include'd ELF too: a copy with no pin entry is checked like any other.
    fn record_type(&mut self, real: &Path, child: Option<&ElfInfo>) {
        if let Some(c) = child {
            self.resolution
                .elf_types
                .insert(real.to_path_buf(), c.e_type);
        }
    }

    fn note_misfit(&mut self, name: &str, hit: &Hit, child: Option<&ElfInfo>) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        if self.taken.contains(&hit.real) {
            return;
        }
        let Some(other) = mismatch(source, root, &hit.real, root_info) else {
            return;
        };
        let (how, place) = if is_bare(name) {
            (
                "the first file of that name on the search path",
                "first on the search path",
            )
        } else {
            ("named by path", "at that path")
        };
        let same_layout =
            |c: &ElfInfo| (c.is_64, c.big_endian) == (root_info.is_64, root_info.big_endian);
        self.misfits.push(Misfit {
            real: hit.real.clone(),
            about: other.about,
            same_layout: child.is_some_and(same_layout),
            found: format!(
                "`{}` resolved to {}, {how}, which is a {} library. {} is {}",
                escape_for_display(name),
                printable(&hit.found),
                other.theirs,
                printable(self.root_path),
                other.ours,
            ),
            advice: advice_on(&hit.found, format!("Put a {} copy {place}.", other.fitting)),
        });
    }

    // The warning for each library of another arch or byte order. musl misreads the headers of one of
    // another class or byte order, and so refuses it. It never reads `e_machine`, so one of the same class
    // can be refused, crash as it loads, or load and crash when called. Measured with musl 1.2.5 and
    // 1.2.6 on Alpine 3.21 and 3.25. It says "the program", not "the image", as the root can be an
    // `--add-binary` program.
    fn arch_warnings(&self) -> Vec<Line> {
        if self.misfits.is_empty() {
            return Vec::new();
        }
        // A library that the program opens after its start stops no start: what the program loads
        // then is its own walk's to warn about.
        let at_start = if self.dlopened {
            HashSet::new()
        } else {
            loaded_at_start(&self.resolution.edges, self.root_path)
        };
        let warning = |misfit: &Misfit| {
            let at_start = at_start.contains(misfit.real.as_path());
            let effect = match (misfit.same_layout, at_start) {
                (false, true) => ", so musl will not load it and the program cannot start",
                (false, false) => ", so musl will not load it and the program cannot open it",
                (true, true) => {
                    ". musl does not check the machine of a library, so the program can fail to \
                     start, or crash when it uses the library"
                }
                (true, false) => {
                    ". musl does not check the machine of a library, so the program can fail to \
                     open it, or crash"
                }
            };
            let text = format!(
                "{}{effect}. {REFUSED_LIBRARY} {}",
                misfit.found, misfit.advice
            );
            Line {
                misfit: Some(misfit.real.clone()),
                ..Line::new(misfit.about, text)
            }
        };
        self.misfits.iter().map(warning).collect()
    }

    fn finish(mut self) -> (Resolution, MuslLoaded) {
        keep_new(&mut self.resolution.missing, 0, &mut HashSet::new());
        // Nothing else in this walk writes them.
        self.resolution.arch_warnings = self.arch_warnings();
        // The image's path file lists the system dirs that the walk used, so musl searches them.
        let is_found = |held: &Misread| {
            let late = self.search.late_dirs.iter().map(|(_, dir)| dir);
            let mut dirs = self.search.system_dirs.iter().chain(late);
            dirs.any(|dir| dir.as_os_str().len() <= held.max && held.dirs.contains(dir))
        };
        let misread = self.misread.iter().filter(|held| !is_found(held));
        let about = "a library that musl can miss, which 3.0 can refuse,";
        let warnings = misread.map(|held| Line::new(about, held.warning.clone()));
        self.resolution.arch_warnings.extend(warnings);
        // 3.0 refuses both kinds: a library of another arch or byte order, and one that musl does not find.
        self.resolution
            .deprecated
            .clone_from(&self.resolution.arch_warnings);
        note_slashes(&mut self.resolution);
        self.resolution.musl = Some(self.search);
        (self.resolution, self.loaded)
    }

    // A name that resolved to a file the walk takes: the names it now answers to, the
    // system dir it came from, its edge and the library. `names_it` says whether `name` answers
    // later ones, and `loaded` whether the file does.
    fn record(
        &mut self,
        object: &MuslObject,
        name: &str,
        hit: &Hit,
        system_dir: Option<PathBuf>,
        (names_it, loaded): (bool, bool),
    ) {
        let real = &hit.real;
        crate::verbose::line(|| {
            format!(
                "{} needs `{name}`: {}",
                object.obj_path.display(),
                real.display()
            )
        });
        if names_it && is_bare(name) {
            self.loaded
                .by_name
                .entry(name.to_owned())
                .or_insert_with(|| real.clone());
        }
        if let Some(id) = file_id(real).filter(|_| loaded) {
            self.loaded
                .by_file
                .entry(id)
                .or_insert_with(|| real.clone());
        }
        if let Some(image) = system_dir {
            if !self.search.system_dirs.contains(&image) {
                self.search.system_dirs.push(image);
            }
        }
        self.resolution
            .edges
            .push(object.found_edge(name, &hit.found, real.clone()));
        if self.taken.insert(real.clone()) {
            self.resolution.libs.push(ResolvedLib {
                soname: name.to_owned(),
                path: real.clone(),
            });
        }
    }

    // Queue a library the walk took, to walk its own names in turn.
    fn queue_child(
        &mut self,
        object: &MuslObject,
        hit: Hit,
        child: ElfInfo,
        loaded: bool,
        opened: PathBuf,
    ) {
        let item = WalkItem::child_of(
            hit.real,
            hit.found,
            child,
            object.for_children.clone(),
            loaded,
        );
        self.queue.push_back((item, opened));
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
