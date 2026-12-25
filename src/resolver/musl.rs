//! Emulate the musl loader's search (musl 1.2.5, `ldso/dynlink.c`). Chosen only when the
//! binary's `PT_INTERP` is musl's loader, or for an `--add-binary` library beside such a binary
//! (`resolve_musl_library`), so the glibc walk in `resolver.rs` runs as before.

use super::{
    arch_fits, arch_label, arch_of, build_include_hint, canonical_in, dirs_for_display, exists_in,
    find_lib, from_build, is_bare, is_host, keep_new, load_interpreter, loaded_at_start, locate,
    names_token, open_flags_in, open_in, push_unique, refuse_unless_library, refuse_unless_regular,
    reroot, DepEdge, ElfInfo, GoblinSource, Hit, Libc, LinkInfoSource, OnceSource, Order,
    Resolution, ResolvedLib, RpathView, StartFile, Sysroot, WalkItem,
};
use crate::display::{escape_for_display, printable};
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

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
}

/// The entries of a musl search path file, such as `/etc/ld-musl-x86_64.path`, in order. musl
/// reads the file as one C string, so it ends at the first NUL, and splits it on `:` and on
/// newlines, skipping empty entries (`path_open`). The bytes come from the host and are not
/// trusted: any input gives a list, never a panic.
#[must_use]
pub fn parse_musl_path_file(bytes: &[u8]) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let text = bytes.split(|&b| b == 0).next().unwrap_or_default();
    text.split(|&b| b == b':' || b == b'\n')
        .filter(|entry| !entry.is_empty())
        .map(|entry| PathBuf::from(std::ffi::OsStr::from_bytes(entry)))
        .collect()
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

// The system search path, as image dirs. A missing path file gives musl's defaults. A file that
// exists and cannot be read as a regular file gives nothing, as musl then searches nothing. A
// relative entry names a directory under the program's working directory, which cannot be known
// here, so it is left out.
fn musl_system_dirs(root: &Path, path_file: &Path) -> Vec<PathBuf> {
    let host = reroot(root, path_file);
    // Opened inside the root, without waiting on a FIFO, and checked on the open file
    // (TASK-562).
    let opened = open_in(root, &host, true).and_then(|file| Ok((file.metadata()?, file)));
    let entries = match opened {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::verbose::line(|| {
                format!(
                    "{} does not exist, so musl searches {}",
                    path_file.display(),
                    MUSL_DEFAULT_DIRS.join(", ")
                )
            });
            return MUSL_DEFAULT_DIRS.iter().map(PathBuf::from).collect();
        }
        Ok((meta, mut file)) if meta.is_file() => {
            let mut bytes = Vec::new();
            match std::io::Read::read_to_end(&mut file, &mut bytes) {
                Ok(_) => parse_musl_path_file(&bytes),
                Err(_) => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    let dirs: Vec<PathBuf> = entries.into_iter().filter(|d| d.is_absolute()).collect();
    crate::verbose::line(|| {
        format!(
            "{} lists the system dirs {}",
            path_file.display(),
            dirs_for_display(&dirs)
        )
    });
    dirs
}

// A `DT_NEEDED` name that musl's loader answers itself, with no search: `lib` and then `c.`,
// `pthread.`, `rt.`, `m.`, `dl.`, `util.` or `xnet.` (`load_library`, its reserved list).
// `libcrypt.so.1` is not one.
fn musl_reserved(name: &str) -> bool {
    const RESERVED: [&str; 7] = ["c.", "pthread.", "rt.", "m.", "dl.", "util.", "xnet."];
    name.strip_prefix("lib")
        .is_some_and(|rest| RESERVED.iter().any(|r| rest.starts_with(r)))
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
    notes: &mut Vec<String>,
) -> OwnPath {
    let Some(raw) = obj.runpaths.last().or(obj.rpaths.last()) else {
        return OwnPath::default();
    };
    if let Some(token) = other_token(raw) {
        push_unique(
            notes,
            format!(
                "musl ignores the search path \"{}\" in {}, because it holds {}. Only \
                 $ORIGIN is expanded.",
                escape_for_display(raw),
                printable(obj_path),
                escape_for_display(token)
            ),
        );
        return OwnPath::default();
    }
    OwnPath {
        object: obj_path.to_path_buf(),
        ..OwnPath::new(raw, origin_dir, opened, root)
    }
}

// The longest search path entry, once expanded, that the walk searches. musl cannot open a path past
// PATH_MAX, and goes on with the next entry. Its own limit is lower, 511 bytes with the name of the
// library (`load_library`, measured with musl 1.2.5 and 1.2.6). The walk still finds a library
// between the two, as in earlier releases.
const ENTRY_MAX: usize = 4096;

// The most directories that the `searches` line of `--verbose` shows.
const SHOWN_DIRS: usize = 64;

// A value of `$ORIGIN`.
#[derive(Clone, Default)]
struct Origin {
    text: String,
    // Whether it holds a separator. musl splits after it expands, so an entry is then several.
    splits: bool,
}

impl Origin {
    fn new(dir: &Path) -> Self {
        let text = dir.to_string_lossy().into_owned();
        let splits = text.contains([':', '\n']);
        Self { text, splits }
    }

    // The paths that musl reads `entry` as with this origin: one, or several if the origin holds a
    // separator. Each text comes once, and one over ENTRY_MAX is `None`. One left-to-right pass, as
    // musl's `fixup_rpath` does, so a `$ORIGIN` inside the origin itself is copied, not expanded again.
    fn expand(&self, entry: &str) -> Vec<Option<String>> {
        let mut text = String::new();
        let mut rest = entry;
        while let Some((before, token)) = rest.split_once('$') {
            if text.len() > ENTRY_MAX && !self.splits {
                return vec![None];
            }
            text.push_str(before);
            text.push_str(&self.text);
            rest = after_origin(token).unwrap_or(token);
        }
        text.push_str(rest);
        let fits = |path: &str| path.len() <= ENTRY_MAX;
        if !self.splits {
            return vec![fits(&text).then_some(text)];
        }
        let mut seen = HashSet::new();
        let paths = text.split([':', '\n']).filter(|path| !path.is_empty());
        let paths = paths.map(|path| fits(path).then_some(path));
        let paths = paths.filter(|path| seen.insert(*path));
        paths.map(|path| path.map(str::to_owned)).collect()
    }

    // The absolute directories that musl reads `entry` as.
    fn dirs(&self, entry: &str) -> impl Iterator<Item = PathBuf> {
        let paths = self.expand(entry).into_iter().flatten();
        paths
            .filter(|path| path.starts_with('/'))
            .map(PathBuf::from)
    }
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
    // musl's own `$ORIGIN`, for `MuslWalk::check_origin`.
    opened: Origin,
    // `$ORIGIN` for the search: the host's directory, or for an object under a `--sysroot` root, the
    // chroot's name of it.
    searched: Origin,
    // Under a root, the host's directory too. Up to 2.7.0 this was the only reading. It stays as the
    // last one, so that `graph` still finds a library there when no entry that musl reads has one.
    kept: Option<Origin>,
    // With `kept`, the entries that start with the root's own path as they are written.
    literal: HashSet<PathBuf>,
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

    fn entries(&self) -> impl Iterator<Item = &str> {
        self.raw.split(':').filter(|entry| !entry.is_empty())
    }

    // Where the walk searches for `entry`, rerooted.
    fn read(&self, entry: &str, root: &Path) -> Vec<PathBuf> {
        let dirs = self.searched.dirs(entry);
        dirs.map(|dir| match dir.strip_prefix("/") {
            // Not `reroot`: the chroot's name of a directory can start with the root's own path.
            Ok(inside) if self.kept.is_some() && !self.literal.contains(&dir) => root.join(inside),
            _ => reroot(root, &dir),
        })
        .collect()
    }

    // The directories of `kept` for `entry` that `read` does not give.
    fn read_kept(&self, entry: &str, root: &Path) -> Vec<PathBuf> {
        let Some(kept) = self.kept.as_ref().filter(|_| entry.contains('$')) else {
            return Vec::new();
        };
        let first = self.read(entry, root);
        let dirs = kept.dirs(entry).map(|dir| reroot(root, &dir));
        dirs.filter(|dir| !first.contains(dir)).collect()
    }

    // Why the walk skips a path of some entry, if one is over ENTRY_MAX: the end of a note.
    fn skips(&self) -> Option<&'static str> {
        let over = |origin: &Origin| {
            let mut entries = self.entries();
            entries.any(|entry| origin.expand(entry).contains(&None))
        };
        if over(&self.searched) {
            return Some("is skipped, because `$ORIGIN` makes it longer than");
        }
        let kept = self.kept.as_ref().filter(|kept| over(kept));
        kept.map(|_| {
            "is searched only as in a chroot, because the path of the root makes it longer than"
        })
    }

    // The directories that the walk searches, in order.
    fn dirs<'a>(&'a self, root: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        let read = self.entries().flat_map(|entry| self.read(entry, root));
        read.chain(self.entries().flat_map(|entry| self.read_kept(entry, root)))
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

// The text after an `ORIGIN` token, for the text after its `$`.
fn after_origin(text: &str) -> Option<&str> {
    let braced = text.strip_prefix("{ORIGIN}");
    braced.or_else(|| text.strip_prefix("ORIGIN"))
}

// The first `$` token of a search path other than `$ORIGIN`.
fn other_token(raw: &str) -> Option<&str> {
    let mut tokens = raw.match_indices('$');
    let other = tokens.find(|(at, _)| after_origin(&raw[at + 1..]).is_none());
    other.map(|(at, _)| dollar_token(&raw[at..]))
}

// `exists_in`, but for a path in a `--sysroot` root, the kernel looks the whole path up first. Most
// paths of a search name no file, and the walk of `exists_in` takes a call for each part of one. The
// lookup takes three calls, whatever the length: a copy of the held root, openat2 and a close. openat2
// takes no empty path, so the root itself goes to the walk.
fn found_in(root: &Path, path: &Path) -> bool {
    let missing = || {
        let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC;
        open_flags_in(root, path, flags, |_| Err(std::io::ErrorKind::Other.into()))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    let quick = !is_host(root) && path.starts_with(root) && path != root;
    !(quick && missing()) && exists_in(root, path)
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
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Refuse a musl binary that v2.3 cannot pack, and give the arch its loader names. Only
/// `ld-musl-x86_64.so.1` on a 64-bit `x86_64` ELF passes. `PT_INTERP` comes out of the packed
/// binary and the message quotes it, so it is escaped.
///
/// # Errors
///
/// Fails for a loader name of another form, and when the loader name or the ELF itself is for
/// anything but 64-bit `x86_64`.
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
    if arch != "x86_64" {
        bail!(
            "{} uses musl on {}. scratchsmith packs x86_64 musl binaries only.",
            printable(path),
            escape_for_display(arch)
        );
    }
    if !info.is_64 || info.machine != goblin::elf::header::EM_X86_64 {
        bail!(
            "{} uses musl on {}. scratchsmith packs x86_64 musl binaries only.",
            printable(path),
            arch_label(info.is_64, info.machine)
        );
    }
    Ok("x86_64")
}

/// Resolve `library`, a shared library added beside the musl program `program`, by the rules
/// musl's loader follows when the program `dlopen`s it (decision-045, Option A). A library names
/// no loader of its own, so [`resolve`] would walk it by glibc's rules. Here it walks by musl's:
/// the library's own search path, then the program's (musl's `needed_by` chain ends at the
/// program for a `dlopen`), then the system dirs of the path file that the program's `PT_INTERP`
/// names. The result carries the [`MuslSearch`] state to merge into the program's resolution.
/// Neither path is read again.
///
/// [`resolve`]: super::resolve
pub(crate) fn resolve_musl_library(
    library: &StartFile,
    program: &StartFile,
    sysroot: &Sysroot,
) -> Result<Resolution> {
    let read = |start: &StartFile| (start.path.clone(), start.object.info.clone());
    walk_musl_library(read(library), read(program), sysroot, &GoblinSource)
}

/// `resolve_musl_library` by path, with an explicit link-info source (the testable entry point).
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
    let program = read(program)?;
    walk_musl_library(read(library)?, program, sysroot, source)
}

// The library and the program, each by its real path and what was read of it.
fn walk_musl_library(
    (library_path, mut library_info): (PathBuf, ElfInfo),
    (program_path, program_info): (PathBuf, ElfInfo),
    sysroot: &Sysroot,
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    if !program_info.is_musl() {
        bail!("{} does not load through musl", printable(&program_path));
    }
    if let Some(interp) = &library_info.interpreter {
        bail!(
            "{} names its own loader {}, so it is a program: resolve it on its own",
            printable(&library_path),
            escape_for_display(interp)
        );
    }
    // By the time the program dlopen's the library, everything it loads at start is loaded, and
    // musl answers a name it already loaded with no search. The program walk's own output is
    // the program's resolution to report, not this one's.
    let declared = program_info.needed.len();
    // A cache of its own, so the program walk's pins close before the library walk: the
    // program's own resolution holds the ones that ship. The cost: each walk reads the loader,
    // one more read per `--add-binary` library on musl.
    let (_, loaded) = resolve_musl(
        &program_path,
        &program_info,
        declared,
        MuslStart::default(),
        sysroot,
        &OnceSource::new(source),
    )?;
    // The program's own path notes are the program walk's to print.
    let inherited = musl_object_dirs(
        &program_info,
        &program_path,
        program_path.parent().unwrap_or(Path::new("/")),
        &program_origin(sysroot.root.path(), &program_path),
        sysroot.root.path(),
        &mut Vec::new(),
    );
    // The library loads through the program's loader, which also names the path file.
    library_info.interpreter = program_info.interpreter;
    library_info.loader_name = program_info.loader_name;
    let declared = library_info.needed.len();
    let start = MuslStart {
        inherited,
        loaded,
        dlopened: true,
        ..MuslStart::default()
    };
    let once = OnceSource::new(source);
    let (mut resolution, _) = resolve_musl(
        &library_path,
        &library_info,
        declared,
        start,
        sysroot,
        &once,
    )?;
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
#[derive(Default)]
pub(super) struct MuslStart {
    inherited: OwnPath,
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

// Resolve a musl program, or a library the program dlopen's (`start` says which), the way musl's
// loader does. `root_info.needed` already holds the --include entries after its first
// `declared_needed` names. Returns the resolution and what it loaded, which is what
// loads at start if there is no --include.
pub(super) fn resolve_musl(
    root_path: &Path,
    root_info: &ElfInfo,
    declared_needed: usize,
    start: MuslStart,
    sysroot: &Sysroot,
    source: &dyn LinkInfoSource,
) -> Result<(Resolution, MuslLoaded)> {
    let MuslStart {
        inherited,
        mut loaded,
        dlopened,
        build_includes,
        order,
    } = start;
    let interp = root_info.interpreter.as_deref().unwrap_or_default();
    let arch = ensure_packable_musl(root_path, root_info)?;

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
    let system: Vec<(PathBuf, PathBuf)> = musl_system_dirs(sysroot.root.path(), &path_file)
        .into_iter()
        .map(|dir| (reroot(sysroot.root.path(), &dir), dir))
        .collect();
    let search = MuslSearch {
        path_file,
        system_dirs: Vec::new(),
        links: Vec::new(),
    };

    let loader = load_interpreter(&mut resolution, sysroot, interp, root_path, source, false)?
        .map(|(real, _)| real);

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
        queue: VecDeque::new(),
    };
    walk.program(WalkItem {
        obj_path: root_path.to_path_buf(),
        found_at: root_path.to_path_buf(),
        obj: root_info.clone(),
        inherited: RpathView::default().below(inherited),
        declared: declared_needed,
        loaded: true,
    })?;
    Ok(walk.finish())
}

// A library of another arch, with its warning less the effect, which waits for the whole walk: a
// plugin can lead to a library before the program's own needs do.
struct Misfit {
    real: PathBuf,
    same_class: bool,
    found: String,
    advice: String,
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
    // The warnings of `check_origin`.
    misread: Vec<String>,
    // As in `MuslStart`.
    dlopened: bool,
    order: Order,
    // Each with `opened` as in `musl_object_dirs`.
    queue: VecDeque<(WalkItem<MuslView>, PathBuf)>,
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
    fn dirs<'a>(&'a self, root: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        let lists = self.for_children.lists();
        lists.flat_map(|path| path.dirs(root))
    }

    fn log_search(&self, root: &Path) {
        if self.obj.needed.is_empty() {
            return;
        }
        crate::verbose::line(|| {
            let mut dirs = self.dirs(root);
            let first: Vec<_> = dirs.by_ref().take(SHOWN_DIRS).collect();
            let mut shown = dirs_for_display(&first);
            if first.is_empty() {
                shown.push_str("nothing");
            } else if dirs.next().is_some() {
                shown.push_str(" and more");
            }
            format!(
                "{} searches {shown} before the system dirs",
                self.obj_path.display()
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
        let path = musl_object_dirs(&obj, &obj_path, origin_dir, opened, root, notes);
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
        object.log_search(root);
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
            Some(at) => exists_in(root, &at).then_some((at, None)),
            None => self.find(object, name),
        };
        let walked = found.and_then(|(found, system_dir)| {
            let real = canonical_in(root, &found)?;
            Some((Hit { real, found }, system_dir))
        });
        let Some((hit, system_dir)) = walked else {
            self.note_miss(object, declared, name);
            return Ok(());
        };
        self.link(name, &hit);
        // A system dir that led to a library is in the image's path file.
        let system = system_dir.clone();
        let opened = system.unwrap_or_else(|| self.check_origin(object, name, &hit));
        let names_it = object.loaded && declared;
        if self.already_loaded(object, name, &hit, names_it) {
            return Ok(());
        }
        let child = match self.refuse_and_pin(object, name, &hit.real, declared)? {
            MuslRead::LibcCopy => {
                self.libc_copy(object, name, hit.real);
                return Ok(());
            }
            MuslRead::File(child) => child,
        };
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
    // machine (see `arch_warnings`).
    // Returns the file found, and the system dir it is in as the image names it, if the
    // system search path found it.
    fn find(&self, object: &MuslObject, name: &str) -> Option<(PathBuf, Option<PathBuf>)> {
        let root = self.root();
        if !is_bare(name) {
            return find_lib(name, &[], object.obj_dir(), root).map(|hit| (hit, None));
        }
        let mut own = object.dirs(root).map(|dir| dir.join(name));
        if let Some(hit) = own.find(|candidate| found_in(root, candidate)) {
            return Some((hit, None));
        }
        self.system
            .iter()
            .map(|(host, image)| (host.join(name), image))
            .find(|(candidate, _)| exists_in(root, candidate))
            .map(|(candidate, image)| (candidate, Some(image.clone())))
    }

    // Warns if the walk found the library through a `$ORIGIN` that musl reads as another directory,
    // and no other entry leads musl to it. The walk keeps its own reading in 2.x (TASK-948).
    // Returns `opened` for the library.
    fn check_origin(&mut self, object: &MuslObject, name: &str, hit: &Hit) -> PathBuf {
        let root = self.root();
        let dir = hit.found.parent().unwrap_or(root);
        if !is_bare(name) {
            let absolute = name.rsplit_once('/').filter(|_| name.starts_with('/'));
            return absolute.map_or_else(|| in_chroot(root, dir), |(dir, _)| dir.into());
        }
        let entries = || {
            let lists = object.for_children.lists();
            lists.flat_map(|path| path.entries().map(move |entry| (path, entry)))
        };
        let read = |(path, entry): (&OwnPath, &str)| {
            let paths = path.opened.expand(entry).into_iter().flatten();
            paths.map(PathBuf::from)
        };
        // The image can lack every other system dir.
        let default = |dir: &&Path| MUSL_DEFAULT_DIRS.iter().any(|d| Path::new(d) == *dir);
        let system = self.system.iter().map(|(_, image)| &**image);
        let system = system.filter(default).map(Path::to_path_buf);
        // Of all links to the file, the image has only the one that the walk took.
        let leads = |text: &PathBuf| {
            let inside = text.strip_prefix("/").ok();
            let at = inside.map(|dir| root.join(dir).join(name));
            at.is_some_and(|at| at == hit.found || at == hit.real)
        };
        if let Some(text) = entries().flat_map(read).chain(system).find(leads) {
            return text;
        }
        // A program outside the root is in no chroot of it.
        let through = |(path, entry): &(&OwnPath, &str)| {
            entry.contains('$')
                && path.origin_dir.starts_with(root)
                && (path.read(entry, root).iter())
                    .chain(&path.read_kept(entry, root))
                    .any(|d| d == dir)
        };
        if let Some((path, entry)) = entries().find(through) {
            let text = read((path, entry)).find(|text| !text.as_os_str().is_empty());
            let reads = if let Some(text) = text {
                format!("reads that entry as {}", printable(&text))
            } else if path.opened.text.is_empty() {
                "skips that entry, because `$ORIGIN` is empty there".to_owned()
            } else {
                "skips that entry, because it is too long there".to_owned()
            };
            let warning = format!(
                "{} needs `{}`, found in {} through `$ORIGIN`, but musl's loader {reads}. So the \
                 program can fail to load it. Write an absolute directory in place of `$ORIGIN` \
                 in the search path that has it.",
                printable(&object.obj_path),
                escape_for_display(name),
                printable(dir),
            );
            push_unique(&mut self.misread, warning);
        }
        in_chroot(root, dir)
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
            push_unique(&mut self.resolution.hints, hint);
        }
        if from_build(&self.resolution.build_includes, name, declared).is_some() {
            let hint = build_include_hint(name, self.root());
            push_unique(&mut self.resolution.hints, hint);
        }
        push_unique(&mut self.resolution.missing, name.to_owned());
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
            let edge = object.found_edge(name, found, loaded);
            self.resolution.edges.push(edge);
            return true;
        }
        if !self.visited.insert(real.clone()) {
            // A musl libc copy is never staged, so a later request for it is the loader too.
            let edge = if self.libc_copies.contains(real) {
                object.edge(name, self.loader.clone())
            } else {
                object.found_edge(name, found, real.clone())
            };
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

    // A musl libc copy is never staged: its edge goes to the loader, and so does any later
    // request for it.
    fn libc_copy(&mut self, object: &MuslObject, name: &str, real: PathBuf) {
        self.libc_copies.insert(real);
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
        if self.taken.contains(&hit.real) || arch_fits(source, root, &hit.real, root_info) {
            return;
        }
        let (how, place) = if is_bare(name) {
            (
                "the first file of that name on the search path",
                "first on the search path",
            )
        } else {
            ("named by path", "at that path")
        };
        let ours = arch_label(root_info.is_64, root_info.machine);
        self.misfits.push(Misfit {
            real: hit.real.clone(),
            same_class: child.is_some_and(|c| c.is_64 == root_info.is_64),
            found: format!(
                "`{}` resolved to {}, {how}, which is a {} library. {} is {ours}",
                escape_for_display(name),
                printable(&hit.found),
                arch_of(source, root, &hit.real),
                printable(self.root_path),
            ),
            advice: format!("Put a {ours} copy {place}."),
        });
    }

    // The warning for each library of another arch. musl misreads the headers of one of another
    // class, and so refuses it. It never reads `e_machine`, so one of the same class can be
    // refused, crash as it loads, or load and crash when called. Measured with musl 1.2.5 and
    // 1.2.6 on Alpine 3.21 and 3.25. It says "the program", not "the image", as the root can be an
    // `--add-binary` program.
    fn arch_warnings(&self) -> Vec<String> {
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
            let effect = match (misfit.same_class, at_start) {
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
            format!("{}{effect}. {}", misfit.found, misfit.advice)
        };
        self.misfits.iter().map(warning).collect()
    }

    fn finish(mut self) -> (Resolution, MuslLoaded) {
        // Nothing else in this walk writes them.
        self.resolution.arch_warnings = self.arch_warnings();
        self.resolution.arch_warnings.append(&mut self.misread);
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
