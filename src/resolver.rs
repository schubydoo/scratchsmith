//! Resolve a binary's shared-library deps by emulating the `ld.so` search order
//! (not by scraping host `ldd`). The correctness core.
//!
//! Two halves, both here: `parse_elf_info` reads the raw dynamic-linking facts out of an
//! ELF, and `resolve_with` turns each soname into a real path by searching `DT_RPATH` (the
//! object's own, then its ancestors' — RPATH is transitive, and all of it is ignored when
//! the object also declares RUNPATH), then its own `DT_RUNPATH`, then the sysroot default dirs.
//! Each RPATH or RUNPATH string is split on ':' into entries, and `$ORIGIN`, `$LIB` and
//! `$PLATFORM` are expanded inside each entry, not searched. In a needed name, only a leading
//! `$ORIGIN/` is expanded, when no file has the name as written. After all split entries miss, a
//! string that holds ':' is also tried whole as one directory, before the default dirs. ld.so
//! finds a library there only through the image's ld.so.cache, so a `DT_NEEDED` file counts only
//! when ldconfig caches it under the NEEDED name. An `--include` file there counts as in 1.x.

use crate::display::{escape_for_display, printable, quoted};
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped
use std::path::{Path, PathBuf};

/// How a binary is linked — decides whether it needs dependency staging at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linking {
    /// Needs an interpreter and/or shared libraries staged.
    Dynamic,
    /// Self-contained; packs as a single file with no dependency resolution.
    Static,
}

/// Dynamic-linking facts read straight from an ELF, before any path resolution.
///
/// RPATH and RUNPATH are kept separate on purpose: they differ in search
/// precedence and scope, and conflating them is the classic resolution bug —
/// RUNPATH is not inherited by a library's own dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    /// Program interpreter (`PT_INTERP`) — the dynamic loader. Absent for static
    /// binaries and shared objects. Not listed in `DT_NEEDED`, so it must be staged
    /// explicitly; omitting it is the "exit 127 in an empty container" bug.
    pub interpreter: Option<String>,
    /// `DT_NEEDED`: direct shared-library dependencies, by soname.
    pub needed: Vec<String>,
    /// `DT_RPATH`: deprecated search paths; searched transitively, only when no RUNPATH.
    pub rpaths: Vec<String>,
    /// `DT_RUNPATH`: object-local search paths; not inherited by this object's deps.
    pub runpaths: Vec<String>,
    /// `DT_SONAME`: this object's own soname, if it declares one.
    pub soname: Option<String>,
    /// 64-bit ELF. Picks the fallback value of `$LIB` (lib64 vs lib) during resolution.
    pub is_64: bool,
    /// ELF machine (`e_machine`). Drives `$PLATFORM` and the default lib triplet.
    pub machine: u16,
    /// References `dlopen` or `dlmopen` — its runtime plugins are NOT in the dependency
    /// graph, so resolution can be incomplete (the user may need `--include`).
    pub uses_dlopen: bool,
    /// ELF object type (`e_type`): `ET_DYN` for a shared object or a PIE, `ET_EXEC` for a
    /// fixed-address executable, `ET_CORE` for a core dump.
    pub e_type: u16,
    /// Set when the object defines both `__libc_start_main` and `stdin`, the two symbols musl's
    /// loader takes as the mark of a C library: `Glibc` when it also defines a `GLIBC_` symbol
    /// version, `Musl` otherwise. musl loads its own libc in place of any such file.
    pub libc: Option<Libc>,
}

/// A C library, as the musl backend tells one from another. The JSON reports name it
/// `"glibc"` or `"musl"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Libc {
    /// GNU libc.
    Glibc,
    /// musl libc.
    Musl,
}

impl std::fmt::Display for Libc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Libc::Glibc => "glibc",
            Libc::Musl => "musl",
        })
    }
}

impl ElfInfo {
    /// A binary is static when it has neither an interpreter nor any `DT_NEEDED`
    /// entries — nothing to resolve, so it packs as a single file.
    #[must_use]
    pub fn linking(&self) -> Linking {
        if self.interpreter.is_none() && self.needed.is_empty() {
            Linking::Static
        } else {
            Linking::Dynamic
        }
    }

    /// True when the interpreter is the musl loader. musl differs from glibc (no NSS, no
    /// ld.so.cache, libc is the loader), so a musl binary takes the musl resolver walk.
    #[must_use]
    pub fn is_musl(&self) -> bool {
        self.interpreter
            .as_deref()
            .is_some_and(|i| i.contains("ld-musl") || i.contains("libc.musl"))
    }

    /// The libc a program loads through: musl for a musl loader, glibc for any other, and
    /// `None` for a file with no `PT_INTERP` (a static program or a library).
    #[must_use]
    pub fn uses_libc(&self) -> Option<Libc> {
        self.interpreter.as_ref().map(|_| {
            if self.is_musl() {
                Libc::Musl
            } else {
                Libc::Glibc
            }
        })
    }

    // The `$PLATFORM` token value. Only the arches Scratchsmith targets are named; anything
    // else falls back to an empty string rather than guessing wrong.
    fn platform(&self) -> &'static str {
        match self.machine {
            goblin::elf::header::EM_X86_64 => "x86_64",
            goblin::elf::header::EM_AARCH64 => "aarch64",
            _ => "",
        }
    }
}

/// Read an ELF file and extract its dynamic-linking facts.
///
/// # Errors
///
/// Fails when the file cannot be read, does not parse as an ELF, or is past the [`CopyLimit`].
pub fn read_elf_info(path: &Path) -> Result<ElfInfo> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", printable(path)))?;
    elf_info_of(path, &bytes)
}

/// [`read_elf_info`] with the open confined to `root`, as [`read_in_root`] opens it.
///
/// # Errors
///
/// Fails as [`read_elf_info`] and [`read_in_root`] do.
pub fn read_elf_info_in(root: &Path, path: &Path) -> Result<ElfInfo> {
    elf_info_of(path, &read_in_root(root, path)?)
}

/// The whole regular file at `path`. Under a `--sysroot` root other than `/`, a path in it
/// opens inside the root, as the resolver's reads do, so a link swapped in after the walk
/// cannot lead to a host file (TASK-562). There, anything but a regular file is refused
/// unread. At `/` this is `std::fs::read`.
///
/// # Errors
///
/// Fails when the file cannot be read, and under such a root when it is not a regular file.
pub fn read_in_root(root: &Path, path: &Path) -> Result<Vec<u8>> {
    if is_host(root) {
        return std::fs::read(path).with_context(|| format!("reading {}", printable(path)));
    }
    match read_bounded_open(root, path, true, DEVICE_READ_CAP)? {
        (bytes, Some(_)) => Ok(bytes),
        (_, None) => bail!("{} is not a regular file", printable(path)),
    }
}

fn elf_info_of(path: &Path, bytes: &[u8]) -> Result<ElfInfo> {
    Ok(user_elf_of(path, bytes, false)?.0)
}

// `parse_elf` of the file at `path`, which the user named, with an error that names it.
fn user_elf_of(
    path: &Path,
    bytes: &[u8],
    with_versions: bool,
) -> Result<(ElfInfo, SymbolVersions)> {
    match parse_elf(bytes, with_versions) {
        Err(e) if e.is::<CopyLimit>() => Err(over_copy_limit(path, e)),
        Err(e) if bytes.starts_with(b"\x7fELF") => Err(damaged_binary(path, &format!("{e:#}"))),
        parsed => parsed.with_context(|| format!("parsing {} as ELF", printable(path))),
    }
}

// The user's own binary, not a library: keep goblin's cause and advise a rebuild.
fn damaged_binary(path: &Path, cause: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{} starts like an ELF and cannot be parsed (truncated or corrupt). Rebuild the binary \
         or replace it with an intact copy: {cause}",
        printable(path)
    )
}

// What `parse_elf_info` and `symbol_versions` may copy out of one ELF. Every entry of a crafted
// file can name one long string, so copying each is quadratic in the file's size (TASK-367,
// TASK-368). A name longer than PATH_MAX cannot be opened, so NAME_MAX bounds each name and
// each `:`-separated entry of a DT_RPATH or DT_RUNPATH list. ld.so splits such a list and sets
// no limit on the whole of it, so only the byte and count budget bounds a list.
const NAME_MAX: usize = 4096;
const COPIED_BYTES_MAX: usize = 1 << 20;
const COPIED_NAMES_MAX: usize = 1 << 16;

#[derive(Default)]
struct Copied {
    bytes: usize,
    names: usize,
}

impl Copied {
    fn take(&mut self, what: &str, name: &str) -> Result<String> {
        Self::check_len(what, name)?;
        self.count(what, name)
    }

    /// A `DT_RPATH` or `DT_RUNPATH` string: a `:`-separated list, each entry a path.
    fn take_list(&mut self, what: &str, list: &str) -> Result<String> {
        for entry in list.split(':') {
            Self::check_len(what, entry)?;
        }
        self.count(what, list)
    }

    fn check_len(what: &str, name: &str) -> Result<()> {
        if name.len() > NAME_MAX {
            return Err(CopyLimit(format!(
                "a {what} entry is {} bytes long, over the limit of {NAME_MAX}",
                name.len()
            ))
            .into());
        }
        Ok(())
    }

    fn count(&mut self, what: &str, name: &str) -> Result<String> {
        self.bytes += name.len();
        self.names += 1;
        if self.bytes > COPIED_BYTES_MAX || self.names > COPIED_NAMES_MAX {
            return Err(CopyLimit(format!(
                "its names, counted up to a {what} entry, are over the limit of \
                 {COPIED_NAMES_MAX} names or {COPIED_BYTES_MAX} bytes"
            ))
            .into());
        }
        Ok(name.to_owned())
    }
}

/// An ELF past what scratchsmith copies out of one file. It may be intact, so its message
/// does not ask for a rebuild or a reinstall, which would give the same file.
#[derive(Debug)]
pub struct CopyLimit(String);

impl std::fmt::Display for CopyLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CopyLimit {}

// The refusal for an ELF past the copy limits, for the packed binary and a library alike.
fn over_copy_limit(path: &Path, err: anyhow::Error) -> anyhow::Error {
    err.context(format!(
        "{} holds more, or longer, names than scratchsmith reads from one ELF. This is a \
         limit on the input, not damage, so a rebuild or a reinstall gives the same refusal",
        printable(path)
    ))
}

/// Parse ELF dynamic-linking facts from in-memory bytes. Split from `read_elf_info` so it is
/// unit-testable — and fuzzable — on arbitrary input (this is the untrusted binary a user packs).
///
/// # Errors
///
/// Fails when `bytes` do not parse as an ELF, or are past the [`CopyLimit`].
pub fn parse_elf_info(bytes: &[u8]) -> Result<ElfInfo> {
    Ok(parse_elf(bytes, false)?.0)
}

// `parse_elf_info`, and with `with_versions` the symbol versions from the same parse. A version
// list that `symbol_versions` refuses reads as none, as pack's own read of it did (TASK-455).
fn parse_elf(bytes: &[u8], with_versions: bool) -> Result<(ElfInfo, SymbolVersions)> {
    let elf = goblin::elf::Elf::parse(bytes).context("not a valid ELF binary")?;
    let mut copied = Copied::default();
    let needed = elf
        .libraries
        .iter()
        .map(|name| copied.take("DT_NEEDED", name))
        .collect::<Result<_>>()?;
    let mut lists = |what: &str, lists: &[&str]| -> Result<Vec<String>> {
        lists
            .iter()
            .map(|list| copied.take_list(what, list))
            .collect()
    };
    let rpaths = lists("DT_RPATH", &elf.rpaths)?;
    let runpaths = lists("DT_RUNPATH", &elf.runpaths)?;
    let interpreter = elf
        .interpreter
        .map(|i| copied.take("PT_INTERP", i))
        .transpose()?;
    let soname = elf
        .soname
        .map(|s| copied.take("DT_SONAME", s))
        .transpose()?;
    let versions = if with_versions {
        versions_of(&elf).unwrap_or_default()
    } else {
        SymbolVersions::default()
    };
    let info = ElfInfo {
        interpreter,
        needed,
        rpaths,
        runpaths,
        soname,
        is_64: elf.is_64,
        machine: elf.header.e_machine,
        uses_dlopen: references_dlopen(&elf),
        e_type: elf.header.e_type,
        libc: libc_kind(&elf),
    };
    Ok((info, versions))
}

// musl's loader refuses a second libc by these two symbols, both defined (`dynlink.c`,
// `load_library`). glibc's libc defines versions named `GLIBC_*`, and musl's defines none.
fn libc_kind(elf: &goblin::elf::Elf) -> Option<Libc> {
    let defines = |want: &str| {
        elf.dynsyms.iter().any(|sym| {
            sym.st_shndx != goblin::elf::section_header::SHN_UNDEF as usize
                && elf.dynstrtab.get_at(sym.st_name) == Some(want)
        })
    };
    if !(defines("__libc_start_main") && defines("stdin")) {
        return None;
    }
    let glibc = elf
        .verdef
        .iter()
        .flatten()
        .filter_map(|def| def.iter().next())
        .filter_map(|aux| elf.dynstrtab.get_at(aux.vda_name))
        .any(|name| name.starts_with("GLIBC_"));
    Some(if glibc { Libc::Glibc } else { Libc::Musl })
}

// A binary that calls dlopen imports the symbol, so finding it among the dynamic symbols
// means the binary loads plugins at run time, which the static graph cannot see.
fn references_dlopen(elf: &goblin::elf::Elf) -> bool {
    elf.dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .any(|name| name == "dlopen" || name == "dlmopen")
}

/// Whether an ELF holds a Go build info blob: the module list that `go version -m`, syft and
/// grype read from a Go program (TASK-401). The search follows Go's `debug/buildinfo`: the
/// `.go.buildinfo` section when there is one, else the first writable, non-executable
/// `PT_LOAD`, so a stripped program, or one without section headers, is still found. The
/// bytes are untrusted: a malformed ELF is `false`, never a panic.
#[must_use]
pub fn has_go_build_info(bytes: &[u8]) -> bool {
    use goblin::elf::program_header::{PF_W, PF_X, PT_LOAD};
    use goblin::elf::section_header::SHT_NOBITS;
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    // Go reads a 32-byte header at a 16-byte-aligned address.
    const ALIGN: usize = 16;
    const HEADER: usize = 32;
    let Ok(elf) = goblin::elf::Elf::parse(bytes) else {
        return false;
    };
    let section = elf
        .section_headers
        .iter()
        .find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(".go.buildinfo"));
    let (addr, offset, size) = match section {
        // Go searches only this section when it is there, as here.
        Some(s) if s.sh_type == SHT_NOBITS => return false,
        Some(s) => (s.sh_addr, s.sh_offset, s.sh_size),
        None => match elf
            .program_headers
            .iter()
            .find(|p| p.p_type == PT_LOAD && p.p_flags & (PF_X | PF_W) == PF_W)
        {
            Some(p) => (p.p_vaddr, p.p_offset, p.p_filesz),
            None => return false,
        },
    };
    let (Ok(offset), Ok(size)) = (usize::try_from(offset), usize::try_from(size)) else {
        return false;
    };
    let Some(region) = bytes.get(offset..) else {
        return false;
    };
    let region = &region[..region.len().min(size)];
    // The alignment is of the address; skip to the first aligned one.
    let skip = usize::try_from(addr.wrapping_neg() % ALIGN as u64).unwrap_or(0);
    region
        .get(skip..)
        .unwrap_or_default()
        .chunks(ALIGN)
        .enumerate()
        .any(|(i, chunk)| chunk.starts_with(MAGIC) && region.len() - skip - i * ALIGN >= HEADER)
}

/// The symbol versions an ELF object needs from other objects (`DT_VERNEED`) and the ones it
/// defines itself (`DT_VERDEF`). ld.so refuses to start a program when an object needs a
/// version that the object it names does not define, so these two lists are what it checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolVersions {
    /// `(file, version)`: the soname the version is needed from, such as `libc.so.6`, and
    /// the version, such as `GLIBC_2.34`.
    pub needed: Vec<(String, String)>,
    /// Every version name this object defines, its own soname's base entry included.
    pub defined: Vec<String>,
}

/// Read the symbol versions of an ELF object. The bytes are untrusted: a malformed version
/// section is an error, never a panic, and an object without one has empty lists.
///
/// # Errors
///
/// Fails when `bytes` do not parse as an ELF, or the names are past the [`CopyLimit`].
pub fn symbol_versions(bytes: &[u8]) -> Result<SymbolVersions> {
    versions_of(&goblin::elf::Elf::parse(bytes).context("not a valid ELF binary")?)
}

fn versions_of(elf: &goblin::elf::Elf) -> Result<SymbolVersions> {
    let name = |offset: usize| elf.dynstrtab.get_at(offset);
    let mut copied = Copied::default();
    let mut versions = SymbolVersions::default();
    for need in elf.verneed.iter().flatten() {
        let Some(file) = name(need.vn_file) else {
            continue;
        };
        for aux in &need {
            if let Some(version) = name(aux.vna_name) {
                let pair = (
                    copied.take("DT_VERNEED", file)?,
                    copied.take("DT_VERNEED", version)?,
                );
                versions.needed.push(pair);
            }
        }
    }
    for def in elf.verdef.iter().flatten() {
        // The first verdaux names the version. The rest name the versions it inherits from,
        // which are defined by entries of their own.
        if let Some(version) = def.iter().next().and_then(|aux| name(aux.vda_name)) {
            versions.defined.push(copied.take("DT_VERDEF", version)?);
        }
    }
    Ok(versions)
}

/// A `GLIBC_x.y` or `GLIBC_x.y.z` version as numbers, so two can be ordered. Any other name,
/// such as `GLIBC_PRIVATE` or `GLIBC_ABI_DT_RELR`, is `None`.
#[must_use]
pub fn glibc_release(version: &str) -> Option<Vec<u32>> {
    release_after("GLIBC_", version)
}

// The numbers of a version such as `GLIBCXX_3.4.30`, whose names start with `prefix`.
pub(crate) fn release_after(prefix: &str, version: &str) -> Option<Vec<u32>> {
    let parts: Vec<u32> = version
        .strip_prefix(prefix)?
        .split('.')
        // `parse` takes a leading `+`, which no version name has.
        .map(|part| {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    (2..=3).contains(&parts.len()).then_some(parts)
}

// ---------------------------------------------------------------------------
// Emulate the ld.so search order.
// ---------------------------------------------------------------------------

/// The root a pack reads its files under: the host's `/`, or a `--sysroot` directory. A
/// choice between the host's own walk and the confined one in [`canonical_in`] asks
/// [`Root::is_host`], or, in a helper that takes the root as a plain path, the crate-private
/// `is_host` that it wraps, so "host" has one spelling. The guard in `rpm::build_database`
/// keeps its own test against `/` on purpose: it refuses to build a database there.
///
/// There is no `Deref` to `Path`, so a test such as `as_os_str().is_empty()` needs an explicit
/// [`Root::path`] or `as_ref` call and cannot slip in through `Deref` in place of `is_host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root(PathBuf);

impl Root {
    /// The host's `/`.
    #[must_use]
    pub fn host() -> Self {
        Root(PathBuf::from("/"))
    }

    /// The root at `dir`, which the caller has made canonical (`--sysroot` is), so a
    /// root that is `/` under another spelling cannot pass for a sysroot. A `dir` that is not
    /// absolute (empty, say) is a caller bug: `is_host` would take it for a sysroot. Release
    /// builds do not check this, and rely on `refuse_relative_root` to make the in-root reads
    /// fail closed.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        debug_assert!(
            dir.is_absolute(),
            "a root must be absolute: {}",
            dir.display()
        );
        Root(dir)
    }

    /// Whether this is the host's `/`.
    #[must_use]
    pub fn is_host(&self) -> bool {
        is_host(&self.0)
    }

    /// The root as a path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Default for Root {
    fn default() -> Self {
        Root::host()
    }
}

impl AsRef<Path> for Root {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

/// Whether `root`, a root the walks take as a path, is the host's `/`: the one test behind
/// [`Root::is_host`].
pub(crate) fn is_host(root: &Path) -> bool {
    root == Path::new("/")
}

/// A pinned root filesystem to resolve against, plus the loader's default search
/// dirs under it. Pinning the root (rather than trusting the host) is what makes
/// resolution reproducible; the host environment is never consulted.
pub struct Sysroot {
    root: Root,
    default_dirs: Vec<PathBuf>,
}

impl Sysroot {
    /// The root every absolute path is read under.
    #[must_use]
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// Build a sysroot rooted at `root`. Default dirs cover the glibc lib
    /// locations for the arches Scratchsmith targets; non-existent dirs are simply skipped.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let rel = [
            "lib64",
            "usr/lib64",
            "lib",
            "usr/lib",
            "lib/x86_64-linux-gnu",
            "usr/lib/x86_64-linux-gnu",
            "lib/aarch64-linux-gnu",
            "usr/lib/aarch64-linux-gnu",
        ];
        let default_dirs = rel.iter().map(|d| root.join(d)).collect();
        Sysroot {
            root: Root::new(root),
            default_dirs,
        }
    }
}

/// A library located during resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLib {
    /// The soname the loader searched for (`libfoo.so.1`).
    pub soname: String,
    /// The real file it resolved to, symlinks followed.
    pub path: PathBuf,
}

/// The dynamic loader. Staging needs both facts: the kernel execs `PT_INTERP`
/// verbatim, so the loader must live at `image_path`, but the bytes come from the
/// real file at `source` (the `PT_INTERP` symlink is often canonicalized away).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInterp {
    /// The `PT_INTERP` path the loader must occupy in the image (e.g. `/lib64/ld-...`).
    pub image_path: PathBuf,
    /// The real file to copy the loader bytes from.
    pub source: PathBuf,
}

/// One resolved dependency edge: a parent object needed `soname`, which resolved to `to`
/// (or `None` when it could not be located). Recorded for every `DT_NEEDED` entry, including
/// repeats and already-visited targets, so the full graph can be reconstructed without the
/// per-path deduplication that `libs` applies. Consumed by the `graph` subcommand, by the stager
/// (`Resolution::opened_paths`), in `pack` by the working-directory warning and the
/// `--deny`/`--require` check, and by the error for unresolved names
/// (`Resolution::missing_for_display`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DepEdge {
    /// The real path of the object that declared the dependency (the binary or a library).
    pub from: PathBuf,
    /// The `DT_NEEDED` soname as the loader searched for it.
    pub soname: String,
    /// The child's real path, or `None` when the soname did not resolve.
    pub to: Option<PathBuf>,
    /// Whether the object's own `DT_NEEDED` holds the name, not an `--include`.
    pub declared: bool,
    /// Whether the loader looks for a bare name in the child's own directory, or in the cache
    /// that is built from it, so the image needs the name there. Not when an object already
    /// loaded answers the name, and not when musl found it in another directory
    /// ([`MuslSearch::links`]).
    pub beside_file: bool,
    /// For a name that starts with `$ORIGIN/`, which glibc's loader expands: the path it opens,
    /// on the host, also when no file is there. `None` for any other name and for musl.
    pub opened: Option<PathBuf>,
    /// Whether `to` is not the file at `opened`, but one found at the name as written, which
    /// glibc's loader does not open.
    pub as_written: bool,
}

impl DepEdge {
    // The paths on the host that the loader can open an `$ORIGIN/` name as. The image's loader
    // can find the object at its real path, not at the link it was found through here, and
    // `$ORIGIN` is then that directory.
    fn origin_paths(&self) -> [Option<PathBuf>; 2] {
        let real_dir = self.from.parent().unwrap_or(Path::new("/"));
        [self.opened.clone(), at_origin(&self.soname, real_dir)]
    }
}

/// The closed set of what a binary needs at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolution {
    /// The dynamic loader. `None` only for a static binary or when the loader is
    /// absent from the sysroot.
    pub interpreter: Option<ResolvedInterp>,
    /// Every transitive shared library, deduplicated by real path.
    pub libs: Vec<ResolvedLib>,
    /// Sonames that could not be located. Non-empty means the image would be broken,
    /// so callers must fail loudly rather than ship it.
    pub missing: Vec<String>,
    /// Parent->child edges, keyed by real path, for graph reconstruction. Unlike `libs`,
    /// this keeps every edge (repeats, diamonds, unresolved), so no edge dangles.
    pub edges: Vec<DepEdge>,
    /// Why a soname in `missing` is missing, when the resolver can tell, one line each.
    /// Diagnosis only: nothing here is resolved or staged. Callers print them with
    /// `print_hints`.
    pub hints: Vec<String>,
    /// A search-path entry that a library resolved through but ld.so does not search, one
    /// line each. The image still loads the library through its ld.so.cache, so nothing here
    /// changes what resolves or stages. `pack` prints them with `print_notes`.
    pub notes: Vec<String>,
    /// A staged library of another ELF class or machine than the binary, which ld.so will not
    /// load, one line each. It is the only copy found, or the binary names it by path. `pack`
    /// prints them with `print_notes`, and stages the library as it did before.
    pub arch_warnings: Vec<String>,
    /// Set when the binary loads through musl's loader: what its search path needs in the
    /// image. `None` for a glibc binary.
    pub musl: Option<MuslSearch>,
    /// The target sysroot the libraries were found under, canonical, or the host's `/`. A
    /// host path under a sysroot sits in the image without the prefix (`image_path`).
    pub sysroot: Root,
    /// The ELF type (`e_type`) read from each library a binary named and from the loader, by
    /// real path. The stager reads each file again to copy it, and a link swapped in between
    /// would ship any host file, so it checks every copy with no pin entry against this
    /// (TASK-370, TASK-451).
    pub elf_types: std::collections::BTreeMap<PathBuf, u16>,
    /// The file the resolver read for each library, `--include` and the loader, by real path,
    /// and what `pack` read of the packed binary and of an `--add-binary` file: held open, so the
    /// stager copies those very bytes and never opens the path again (TASK-405), or, past
    /// [`MAX_PINS`], the SHA-256 of the bytes read, which the staged copy must match (TASK-410).
    /// A library added to a musl image has no entry of its own: only its [`StartFile`] holds it.
    pub pins: Pins,
    /// What the resolver read from each library and the loader that is an ELF, by real path, and
    /// what `pack` read from the packed binary and from an `--add-binary` file, except a library
    /// added to a musl image, as in `pins`.
    /// `pack`'s checks take a library's names, libc and symbol versions from here and never
    /// read the path again, so a file swapped in after the walk cannot change them (TASK-455).
    pub objects: std::collections::BTreeMap<PathBuf, Object>,
}

/// What the resolver read from one ELF: its dynamic-linking facts and its symbol versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The dynamic-linking facts.
    pub info: ElfInfo,
    /// The symbol versions. Empty when the object has none, when `symbol_versions` refuses
    /// them, or when the source reads none.
    pub versions: SymbolVersions,
}

/// One read of a file: what it parses to, what was kept of it, and its symbol versions.
#[derive(Debug, Clone, Default)]
pub struct ObjectRead {
    /// As [`LinkInfoSource::read`] gives it.
    pub info: Option<ElfInfo>,
    /// As [`LinkInfoSource::read_pinned_in`] keeps it.
    pub pin: Option<Pin>,
    /// The symbol versions, empty for a source that reads none.
    pub versions: SymbolVersions,
    /// Whether the file read was a regular file.
    pub regular: bool,
}

/// The packed binary or an `--add-binary` file, from the one read of it (TASK-614). `pack`'s
/// checks, the walk of its libraries and its staged copy all take it from here, so a file
/// swapped in at the path after that read changes none of them.
#[derive(Debug, Clone)]
pub(crate) struct StartFile {
    /// Its real path.
    pub(crate) path: PathBuf,
    /// Its dynamic-linking facts and symbol versions.
    pub(crate) object: Object,
    /// What was kept of it, for the copy.
    pub(crate) pin: Pin,
}

/// Read the packed binary or an `--add-binary` file at `path`, its real path ([`locate`]), with
/// the open confined to `root`. Anything but a regular file is refused unread, and an error calls
/// the file `shown`. Returns the bytes too, for a check that needs them, as a [`StartFile`] does
/// not hold them.
pub(crate) fn read_start(root: &Path, path: &Path, shown: &Path) -> Result<(StartFile, Vec<u8>)> {
    let (bytes, held) = read_bounded_as(root, path, shown, true, DEVICE_READ_CAP)?;
    let held = held.with_context(|| format!("{} is not a regular file", printable(shown)))?;
    let (info, versions) = user_elf_of(shown, &bytes, true)?;
    let start = StartFile {
        path: path.to_path_buf(),
        object: Object { info, versions },
        pin: keep(held, &bytes, pin_cap()),
    };
    Ok((start, bytes))
}

/// How many files the whole process holds open at most (one count across every resolution,
/// `--add-binary` ones included), well under the usual limit of 1024 open files. A low `ulimit -n`
/// lowers it (see `pin_cap`). A file past it is fingerprinted instead.
pub const MAX_PINS: usize = 256;

static LIVE_PINS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A read of a regular file: how many bytes it took, and the mtime fstat gave before it. A write
/// in place since changes one of them (TASK-574), except a rewrite to the same length within the
/// mtime's granularity, a writer that sets the mtime back, or a write through a shared mmap whose
/// mtime update has not landed yet. Not the ctime: an unlink or a rename over the name moves it,
/// and a file swapped in at the path leaves the held one as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadStamp {
    /// How many bytes were read.
    pub len: u64,
    /// The mtime, seconds and nanoseconds.
    pub mtime: (i64, i64),
}

impl ReadStamp {
    /// `len` bytes read, and the mtime in `meta`.
    #[must_use]
    pub fn new(len: u64, meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            len,
            mtime: (meta.mtime(), meta.mtime_nsec()),
        }
    }
}

// A regular file the resolver read, still open, and its read.
type Held = (std::fs::File, ReadStamp);

/// A regular file the resolver read, held open. Dropping the last handle closes it.
#[derive(Debug)]
pub struct PinnedFile {
    file: std::fs::File,
    read: ReadStamp,
    // The count this file takes a slot in: `LIVE_PINS`, or a test's own, so a test of the
    // cap does not race the other tests' pins.
    live: &'static std::sync::atomic::AtomicUsize,
}

impl PinnedFile {
    // A slot under `cap` (`MAX_PINS`) for this file, or `None` and the file closes.
    fn hold(held: Held, cap: usize) -> Option<std::sync::Arc<Self>> {
        Self::hold_in(&LIVE_PINS, held, cap)
    }

    fn hold_in(
        live: &'static std::sync::atomic::AtomicUsize,
        (file, read): Held,
        cap: usize,
    ) -> Option<std::sync::Arc<Self>> {
        use std::sync::atomic::Ordering;
        // A plain CAS loop: `fetch_update` is deprecated on newer toolchains, and its
        // replacement `try_update` is newer than the MSRV.
        let mut n = live.load(Ordering::Acquire);
        while n < cap {
            match live.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(std::sync::Arc::new(Self { file, read, live })),
                Err(seen) => n = seen,
            }
        }
        None
    }

    /// The open file.
    #[must_use]
    pub fn file(&self) -> &std::fs::File {
        &self.file
    }

    /// The file as the resolver read it.
    #[must_use]
    pub fn read(&self) -> ReadStamp {
        self.read
    }
}

impl Drop for PinnedFile {
    fn drop(&mut self) {
        self.live.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// What the resolver kept of a regular file it read: the file itself, held open, or past
/// [`MAX_PINS`] the SHA-256 of the bytes it read.
#[derive(Debug, Clone)]
pub enum Pin {
    /// The file, held open.
    Open(std::sync::Arc<PinnedFile>),
    /// The SHA-256 of the bytes read, for a file past the cap.
    Digest([u8; 32]),
}

/// What a [`Resolution`] kept of each file it read, by real path. Two resolutions compare
/// equal whatever they hold: a handle or a digest is no fact about the binary.
#[derive(Debug, Clone, Default)]
pub struct Pins(std::collections::BTreeMap<PathBuf, Pin>);

impl Pins {
    /// The open file read at `path`, if one is held.
    #[must_use]
    pub fn get(&self, path: &Path) -> Option<&PinnedFile> {
        match self.0.get(path)? {
            Pin::Open(pin) => Some(pin),
            Pin::Digest(_) => None,
        }
    }

    /// The SHA-256 of the bytes read at `path`, for a file past [`MAX_PINS`].
    #[must_use]
    pub fn digest(&self, path: &Path) -> Option<&[u8; 32]> {
        match self.0.get(path)? {
            Pin::Digest(digest) => Some(digest),
            Pin::Open(_) => None,
        }
    }

    /// Keep `pin` for `path`, keeping the first one kept.
    pub fn insert(&mut self, path: PathBuf, pin: Option<Pin>) {
        if let Some(pin) = pin {
            self.0.entry(path).or_insert(pin);
        }
    }

    /// Whether a file read at `path` is kept, held open or fingerprinted.
    #[must_use]
    pub fn holds(&self, path: &Path) -> bool {
        self.0.contains_key(path)
    }

    /// Take every file `other` holds that this one does not.
    pub fn merge(&mut self, other: Pins) {
        for (path, pin) in other.0 {
            self.0.entry(path).or_insert(pin);
        }
    }

    /// How many files are kept, held open or fingerprinted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no file is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialEq for Pins {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Pins {}

impl Resolution {
    /// The root its files are read under: the `--sysroot` root, or `/`.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.sysroot.path()
    }

    /// Where a file read from `host` sits in the image: `host` without the sysroot prefix, or
    /// `host` itself when there is no sysroot or the file is outside it (a binary or an
    /// `--include` the user named on the host).
    #[must_use]
    pub fn image_path(&self, host: &Path) -> PathBuf {
        if self.sysroot.is_host() {
            return host.to_path_buf();
        }
        match host.strip_prefix(&self.sysroot) {
            Ok(rel) => Path::new("/").join(rel),
            Err(_) => host.to_path_buf(),
        }
    }

    /// Each edge whose name the loader opens as a file, with that path and the real file there,
    /// both on the host: the path a name with a slash gives, or a bare name beside its file.
    /// From the edges, as `libs` keeps one name per real file.
    pub(crate) fn opened_paths(&self) -> impl Iterator<Item = (&DepEdge, PathBuf, &Path)> {
        let found = self
            .edges
            .iter()
            .filter_map(|e| Some((e, e.to.as_deref()?)));
        found.flat_map(|(e, to)| {
            let dir = |path: &Path| path.parent().unwrap_or(Path::new("/")).to_path_buf();
            let at = if is_bare(&e.soname) {
                [e.beside_file.then(|| dir(to).join(&e.soname)), None]
            } else if e.opened.is_some() && !e.as_written {
                e.origin_paths()
            } else {
                let at = named_path(&e.soname, &dir(&e.from), self.root());
                [Some(at), None]
            };
            at.into_iter().flatten().map(move |at| (e, at, to))
        })
    }

    /// Each `DT_NEEDED` edge whose file is not the one the loader opens (`DepEdge::as_written`),
    /// with the paths it can open, in the image.
    pub(crate) fn opened_elsewhere(&self) -> impl Iterator<Item = (&DepEdge, Vec<PathBuf>)> {
        let edges = self.edges.iter().filter(|e| e.declared && e.as_written);
        edges.map(|e| {
            let paths = e.origin_paths().into_iter().flatten();
            (e, paths.map(|at| self.image_path(&at)).collect())
        })
    }

    /// `missing`, joined for an error line.
    ///
    /// A soname is a raw `DT_NEEDED` string out of the packed binary, and it can hold any byte
    /// but NUL. Printed as it is, a newline or a terminal escape in one would let the binary
    /// forge a line of scratchsmith's own output, so each is escaped. `missing` itself stays
    /// raw: `--require` and `--deny` match on it.
    ///
    /// Each one is also quoted. The list is joined with a comma, and a soname can hold a comma
    /// and a space, so without the quotes one crafted name would read as two libraries.
    ///
    /// A name with a slash that some object needs is followed by each path it was read as,
    /// unless it is an absolute path on the host. For an `$ORIGIN/` name of a glibc object, that is
    /// the expanded path alone.
    #[must_use]
    pub fn missing_for_display(&self) -> String {
        // musl takes a name equal to its PT_INTERP as the loader and reads no file for it. The
        // walk lists a missing loader first.
        let no_loader = self.musl.is_some() && self.interpreter.is_none();
        let loader = self.missing.first().filter(|_| no_loader);
        let mut needs: HashMap<&str, Vec<&DepEdge>> = HashMap::new();
        for e in self.edges.iter().filter(|e| e.to.is_none()) {
            if Some(&e.soname) != loader {
                needs.entry(&e.soname).or_default().push(e);
            }
        }
        let shown = self.missing.iter().map(|soname| {
            let mut reads = Vec::new();
            for edge in needs.get(soname.as_str()).into_iter().flatten() {
                if let Some(read) = read_for_display(edge, self.root()) {
                    push_unique(&mut reads, read);
                }
            }
            let name = format!("\"{}\"", escape_for_display(soname));
            if reads.is_empty() {
                name
            } else {
                format!("{name} ({})", reads.join("; "))
            }
        });
        shown.collect::<Vec<_>>().join(", ")
    }

    /// The loader's image path, rendered for a report. `None` when the ELF carries no
    /// `PT_INTERP`. Both the `pack` and `graph` reports publish this under the same
    /// `interpreter` JSON key, and a consumer can compare the two, so they render it once
    /// here rather than each spelling it out.
    #[must_use]
    pub fn interpreter_path(&self) -> Option<String> {
        self.interpreter
            .as_ref()
            .map(|i| i.image_path.display().to_string())
    }

    /// The C library the root loads through, for the `libc` field of the `pack` and `graph`
    /// reports. `None` exactly when `interpreter_path` is.
    #[must_use]
    pub fn libc(&self) -> Option<Libc> {
        self.interpreter.as_ref()?;
        Some(if self.musl.is_some() {
            Libc::Musl
        } else {
            Libc::Glibc
        })
    }

    /// Print each hint as one stderr line, never stdout: stdout carries the `--format json`
    /// report (`COMPATIBILITY.md`).
    pub fn print_hints(&self) {
        for h in &self.hints {
            crate::stderr::line(format_args!("note: {h}"));
        }
    }

    /// Print each note as one stderr line, the way `print_hints` does.
    pub fn print_notes(&self) {
        for n in &self.notes {
            crate::stderr::line(format_args!("note: {n}"));
        }
        for w in &self.arch_warnings {
            crate::stderr::line(format_args!("warning: {w}"));
        }
    }

    /// Fold an added ELF's resolution into this one, the packed binary's. The libraries stage
    /// at their own host paths, so one real path is one file in the image: keep the first.
    /// Every field is named, so a new field does not compile until it gets a merge rule.
    pub(crate) fn merge(&mut self, theirs: Resolution) {
        let Resolution {
            // One loader per image: `pack` refuses an added program whose loader differs.
            interpreter: _,
            libs,
            missing,
            edges,
            hints,
            notes,
            arch_warnings,
            musl,
            // Both walks read under the same root, which `pack` passes to each.
            sysroot: _,
            elf_types,
            pins,
            objects,
        } = theirs;
        for lib in libs {
            if !self.libs.iter().any(|l| l.path == lib.path) {
                self.libs.push(lib);
            }
        }
        for name in missing {
            if !self.missing.contains(&name) {
                self.missing.push(name);
            }
        }
        self.edges.extend(edges);
        self.hints.extend(hints);
        self.notes.extend(notes);
        self.arch_warnings.extend(arch_warnings);
        // The gates judge an added program's libraries by what its walk read, as the packed one's.
        // The record must describe the pin that ships: a path whose pin is ours keeps no record of
        // theirs, as theirs read other bytes. Its type goes with its record, so a file that was no
        // ELF in our read and is one in theirs (swapped in between) has neither.
        for (path, e_type) in elf_types {
            if !self.pins.holds(&path) {
                self.elf_types.entry(path).or_insert(e_type);
            }
        }
        for (path, object) in objects {
            if !self.pins.holds(&path) {
                self.objects.entry(path).or_insert(object);
            }
        }
        self.pins.merge(pins);
        // One loader, so one path file: the added program's system dirs join the packed one's.
        // Its found-path links join too, or musl cannot open those libraries in the image.
        // With no musl loader of ours, theirs is dropped: no loader in the image reads a path
        // file, and `pack` refuses an added program that loads through musl when ours does not.
        if let (Some(ours), Some(theirs)) = (&mut self.musl, musl) {
            let MuslSearch {
                // A function of the loader and arch alone, and theirs runs through our loader
                // (an added program shares our PT_INTERP, an added library walks with it).
                path_file: _,
                system_dirs,
                links,
            } = theirs;
            for dir in system_dirs {
                if !ours.system_dirs.contains(&dir) {
                    ours.system_dirs.push(dir);
                }
            }
            for link in links {
                if !ours.links.contains(&link) {
                    ours.links.push(link);
                }
            }
        }
    }
}

/// Supplies the dynamic-linking facts for a file. Abstracted so the search order
/// can be tested against scripted dependency graphs without building real ELFs.
pub trait LinkInfoSource {
    /// The dynamic-linking facts for `path`.
    ///
    /// The two failure shapes are deliberately DIFFERENT types, because conflating them
    /// drops a whole subtree from the resolution, with nothing landing in `missing`:
    ///
    /// - `Ok(None)` — the file was read, and it is not an ELF. For a data file the operator
    ///   named with `--include` that is correct: it has no `DT_NEEDED` of its own, so it is a
    ///   leaf. A file without the magic, reached through a name out of an ELF, fails the
    ///   resolution.
    /// - `Err` — the file could not be READ, or it starts with the ELF magic and does not
    ///   parse ([`UnparsableElf`]). Nothing is known about its dependencies, so treating it as
    ///   a leaf would drop its whole subtree from the resolution without anything landing in
    ///   `Resolution::missing`.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, is a damaged ELF, or is past the [`CopyLimit`].
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>>;

    /// [`LinkInfoSource::read`], and what it kept of the regular file it read: the file held
    /// open while a slot under [`MAX_PINS`] is free, else the SHA-256 of its bytes. A scripted
    /// source keeps nothing.
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_pinned(&self, path: &Path) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        Ok((self.read(path)?, None))
    }

    /// [`LinkInfoSource::read_pinned`] with the open confined to `root`, the `--sysroot` root:
    /// a link swapped in after the in-root walk still resolves inside it. With `regular_only`,
    /// the same open reads anything but a regular file as `Ok(None)`, and does not wait on a
    /// FIFO. A scripted source opens nothing, so it reads as [`LinkInfoSource::read_pinned`].
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_pinned_in(
        &self,
        _root: &Path,
        path: &Path,
        _regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        self.read_pinned(path)
    }

    /// [`LinkInfoSource::read`] with the open confined to `root`, as in
    /// [`LinkInfoSource::read_pinned_in`].
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_in(&self, _root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        self.read(path)
    }

    /// [`LinkInfoSource::read_in`] of a path a stat found regular: a FIFO swapped in since reads
    /// as `Ok(None)`, and is not waited on.
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_regular_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        self.read_in(root, path)
    }

    /// [`LinkInfoSource::read_pinned_in`], and the symbol versions from the same read. A
    /// scripted source reads none, and opens nothing, so it reads no regular file either.
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_object_in(&self, root: &Path, path: &Path, regular_only: bool) -> Result<ObjectRead> {
        let (info, pin) = self.read_pinned_in(root, path, regular_only)?;
        Ok(ObjectRead {
            info,
            pin,
            versions: SymbolVersions::default(),
            regular: false,
        })
    }

    /// Let go of what an earlier read of `path` kept for later reads, its pin included: the walk
    /// does not take that file. A source that keeps nothing has nothing to let go.
    fn release(&self, _root: &Path, _path: &Path) {}
}

/// The production source: parse the real file with goblin.
pub struct GoblinSource;

impl GoblinSource {
    // One read of `path`: what its bytes parse to, the bytes, and the file if it is regular.
    // Keeping the file is the caller's choice, so a read that keeps nothing hashes nothing.
    fn read_open(
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Vec<u8>, Option<Held>)> {
        // Decide from the bytes already read, not a second open: a FIFO cannot be read twice,
        // and an IO error on a re-read would let a corrupt ELF pass as a data file.
        let (bytes, file) = read_bounded_open(root, path, regular_only, DEVICE_READ_CAP)?;
        Ok((link_info_of(path, &bytes)?, bytes, file))
    }
}

impl LinkInfoSource for GoblinSource {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        self.read_in(Path::new("/"), path)
    }

    fn read_pinned(&self, path: &Path) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        self.read_pinned_in(Path::new("/"), path, false)
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        Ok(Self::read_open(root, path, false)?.0)
    }

    fn read_pinned_in(
        &self,
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        let read = self.read_object_in(root, path, regular_only)?;
        Ok((read.info, read.pin))
    }

    fn read_object_in(&self, root: &Path, path: &Path, regular_only: bool) -> Result<ObjectRead> {
        let (bytes, file) = read_bounded_open(root, path, regular_only, DEVICE_READ_CAP)?;
        let (info, versions) = match object_of(path, &bytes, true)? {
            Some((info, versions)) => (Some(info), versions),
            None => (None, SymbolVersions::default()),
        };
        // A FIFO or a device has nothing left to copy, so only a regular file is kept: held open
        // under the cap, else by the digest of what was read (TASK-410).
        let regular = file.is_some();
        let pin = file.map(|held| keep(held, &bytes, pin_cap()));
        Ok(ObjectRead {
            info,
            pin,
            versions,
            regular,
        })
    }

    // A walk reads through `OnceSource`, whose `read_regular_in` calls `read_object_in`. This
    // serves a direct caller only.
    fn read_regular_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        link_info_of(
            path,
            &read_bounded_open(root, path, true, DEVICE_READ_CAP)?.0,
        )
    }
}

// What a read makes of the bytes: `None` for a file that is no ELF at all.
fn link_info_of(path: &Path, bytes: &[u8]) -> Result<Option<ElfInfo>> {
    Ok(object_of(path, bytes, false)?.map(|(info, _)| info))
}

// `link_info_of`, and with `with_versions` the symbol versions too.
fn object_of(
    path: &Path,
    bytes: &[u8],
    with_versions: bool,
) -> Result<Option<(ElfInfo, SymbolVersions)>> {
    match parse_elf(bytes, with_versions) {
        Ok(read) => Ok(Some(read)),
        Err(e) if e.is::<CopyLimit>() => Err(over_copy_limit(path, e)),
        // Keep goblin's cause in the chain for the top-level binary's message.
        Err(e) if bytes.starts_with(b"\x7fELF") => {
            Err(e.context(UnparsableElf(path.to_path_buf())))
        }
        Err(_) => Ok(None),
    }
}

// The file held open while fewer than `cap` are, else the digest of `bytes`, what was read.
fn keep(held: Held, bytes: &[u8], cap: usize) -> Pin {
    if let Some(pin) = PinnedFile::hold(held, cap) {
        return Pin::Open(pin);
    }
    #[cfg(test)]
    DIGESTS.with(|n| n.set(n.get() + 1));
    Pin::Digest(sha256(bytes))
}

// Set by a test to a cap that leaves no slot free on its thread, without filling the shared
// count other tests pin under.
#[cfg(test)]
thread_local!(pub(crate) static PIN_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) });

// How many digests `keep` took on this thread.
#[cfg(test)]
thread_local!(static DIGESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

fn pin_cap() -> usize {
    // Each --add-binary file takes a slot, so a low `ulimit -n` must leave descriptors free for
    // the rest of the pack. That holds up to 49: stdio, 12 in the output filters under GitHub
    // Actions, the `--sysroot` root, and a walk of the image tree (32) with the file it reads.
    const REST: u64 = 64;
    // Asked once: scratchsmith never changes its own limit.
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    #[cfg(test)]
    if let Some(cap) = PIN_CAP.with(std::cell::Cell::get) {
        return cap;
    }
    *CAP.get_or_init(|| {
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        limit.map_or(MAX_PINS, |n| {
            let cap = (n / 2).min(n.saturating_sub(REST));
            usize::try_from(cap).map_or(MAX_PINS, |n| n.min(MAX_PINS))
        })
    })
}

/// The SHA-256 of `bytes`, the fingerprint a file past [`MAX_PINS`] is kept by.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// The file starts with the ELF magic and does not parse: a truncated or corrupt ELF, not a
/// data file. Its `DT_NEEDED` entries are unknown, so nothing below it can be resolved.
#[derive(Debug)]
pub struct UnparsableElf(pub PathBuf);

impl std::fmt::Display for UnparsableElf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} starts like an ELF and cannot be parsed (truncated or corrupt). Replace it with \
             an intact copy: reinstall the package that owns it, or rebuild it.",
            printable(&self.0)
        )
    }
}

impl std::error::Error for UnparsableElf {}

// The most read from a device or a FIFO. No real library is one, but `/dev/zero` never ends,
// and neither does a FIFO that `yes` feeds.
const DEVICE_READ_CAP: u64 = 256 << 20;

// Read a whole file, as `std::fs::read` does, with the stop chosen by fstat on the open handle.
// A device or a FIFO stops one byte past `device_cap` and fails. A regular file may read past
// the length it reported, because a procfs file reports 0 and still has content, but not past
// `device_cap` too: a tracefs pipe is a regular file of length 0 that never ends. A FIFO ends
// when its writer closes, so an operator can still pipe a real library into `graph`
// (`--include <(cat lib.so)`); `pack`'s stager then refuses it. Only the operator names one:
// every walk (`resolve_with`'s and the musl library walk) refuses a FIFO that a name out of an
// ELF resolves to, and PT_INTERP must be a regular file.
// Returns the file too, still open, when it is a regular file, with the stamp of the read.
// With `regular_only`, any other file reads as no bytes, and a FIFO is opened without waiting
// for a writer.
fn read_bounded_open(
    root: &Path,
    path: &Path,
    regular_only: bool,
    device_cap: u64,
) -> Result<(Vec<u8>, Option<Held>)> {
    read_bounded_as(root, path, path, regular_only, device_cap)
}

// `read_bounded_open`, with errors that call the file `shown`.
fn read_bounded_as(
    root: &Path,
    path: &Path,
    shown: &Path,
    regular_only: bool,
    device_cap: u64,
) -> Result<(Vec<u8>, Option<Held>)> {
    use std::io::Read;

    let reading = || format!("reading {}", printable(shown));
    // A blocking open otherwise, as before: a FIFO's open waits for a writer that starts late.
    let file = open_in(root, path, regular_only).with_context(reading)?;
    let meta = file.metadata().with_context(reading)?;
    let mut bytes = Vec::new();
    if regular_only && !meta.is_file() {
        return Ok((bytes, None));
    }
    if meta.is_file() {
        let len = meta.len();
        bytes
            .try_reserve_exact(usize::try_from(len).unwrap_or(usize::MAX))
            .map_err(std::io::Error::from)
            .with_context(reading)?;
        let cap = len.max(device_cap);
        (&file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(reading)?;
        if bytes.len() as u64 > cap {
            bail!(
                "{} yields more than {cap} bytes, more than its own length, so it is not \
                 read as an ELF",
                printable(shown)
            );
        }
        // The mtime from before the read, so a write during it shows too.
        let read = ReadStamp::new(bytes.len() as u64, &meta);
        return Ok((bytes, Some((file, read))));
    }
    // A device or a FIFO: its size is no length to reserve, so grow as bytes arrive.
    file.take(device_cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(reading)?;
    if bytes.len() as u64 > device_cap {
        bail!(
            "{} is a device or a FIFO that yields more than {device_cap} bytes, so it is \
             not read as an ELF",
            printable(shown)
        );
    }
    Ok((bytes, None))
}

// The open for a read. Under a `--sysroot` root other than `/`, a path in it opens through
// openat2 with RESOLVE_IN_ROOT, so a link swapped in after the in-root walk (`canonical_in`)
// still resolves inside the root, never to a host file (TASK-558). Without openat2, the
// same walk runs in userspace (`walk_in_root`), never a host open.
// `nonblock` opens a FIFO without waiting for a writer, for a caller that refuses one.
pub(crate) fn open_in(root: &Path, path: &Path, nonblock: bool) -> std::io::Result<std::fs::File> {
    use rustix::fs::OFlags;
    // NOCTTY: a terminal opened here never becomes scratchsmith's controlling one.
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY;
    flags.set(OFlags::NONBLOCK, nonblock);
    if nonblock {
        open_flags_in(root, path, flags, |p| {
            Ok(rustix::fs::open(p, flags, rustix::fs::Mode::empty())?.into())
        })
    } else {
        open_flags_in(root, path, flags, |p| std::fs::File::open(p))
    }
}

// `open_in` with `flags`. `host` opens a path outside the root.
fn open_flags_in(
    root: &Path,
    path: &Path,
    flags: rustix::fs::OFlags,
    host: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, ResolveFlags};
    refuse_relative_root(root)?;
    // A path outside the root is a host path by design: a binary outside `--sysroot`, and the
    // `$ORIGIN` libraries beside it.
    let rel = path.strip_prefix(root).ok().filter(|_| !is_host(root));
    let Some(rel) = rel else {
        return host(path);
    };
    let dir = root_dir(root)?;
    // NO_MAGICLINKS: a /proc mounted in the root has links that jump out of any root.
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    let opened = match openat2_fails() {
        Some(errno) => Err(errno),
        None => rustix::fs::openat2(&dir, rel, flags, Mode::empty(), resolve),
    };
    match opened {
        // No openat2 before Linux 5.6, and an older seccomp profile (Docker's) answers EPERM.
        // EAGAIN: a rename anywhere raced a `..` step; the walk keeps `..` on its own fds.
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM | rustix::io::Errno::AGAIN) => {
            Ok(walk_in_root(dir, rel, flags)?.into())
        }
        other => Ok(other?.into()),
    }
}

// `--sysroot` is canonical, so a relative root is a caller's bug: refuse, never read from the
// working directory.
fn refuse_relative_root(root: &Path) -> std::io::Result<()> {
    if root.is_absolute() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the root {} is not an absolute path", printable(root)),
        ))
    }
}

/// What `path` itself is, not followed, and a link's value: read from its directory, opened
/// inside `root` as [`open_in`] opens a file. So a directory swapped for a host link after the
/// in-root walk cannot show a host entry (TASK-563). A path outside the root is the host's.
pub(crate) fn lstat_in(
    root: &Path,
    path: &Path,
) -> std::io::Result<(rustix::fs::FileType, Option<PathBuf>)> {
    use rustix::fs::{AtFlags, FileType, OFlags};
    use std::os::unix::ffi::OsStrExt;
    refuse_relative_root(root)?;
    if !path.starts_with(root) || is_host(root) {
        let md = std::fs::symlink_metadata(path)?;
        let kind = FileType::from_raw_mode(std::os::unix::fs::MetadataExt::mode(&md));
        let value = md
            .is_symlink()
            .then(|| std::fs::read_link(path))
            .transpose()?;
        return Ok((kind, value));
    }
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let in_root = |dir: &Path| {
        if dir == root {
            // The root itself: the walk takes no part, so the held fd is the directory.
            root_dir(root).map(std::fs::File::from)
        } else {
            open_flags_in(root, dir, flags, |_| {
                Err(std::io::ErrorKind::InvalidInput.into())
            })
        }
    };
    // The root, or a path that ends in `..`, names a directory with no entry of its own to ask.
    let (Some(parent), Some(name)) = (path.parent().filter(|_| path != root), path.file_name())
    else {
        let dir = in_root(path)?;
        return Ok((
            FileType::from_raw_mode(rustix::fs::fstat(&dir)?.st_mode),
            None,
        ));
    };
    let dir = in_root(parent)?;
    let kind =
        FileType::from_raw_mode(rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
    if kind != FileType::Symlink {
        return Ok((kind, None));
    }
    let value = rustix::fs::readlinkat(&dir, name, Vec::new())?;
    let value = PathBuf::from(std::ffi::OsStr::from_bytes(value.as_bytes()));
    Ok((kind, Some(value)))
}

thread_local! {
    // The root `hold_root` opened for this pack, and that path.
    static HELD_ROOT: std::cell::RefCell<Option<(PathBuf, rustix::fd::OwnedFd)>> =
        const { std::cell::RefCell::new(None) };
}

/// Holds the `--sysroot` root open while it lives, so each [`open_in`] and [`lstat_in`] in the
/// root during one pack starts from this directory, not a second lookup of the path (TASK-563).
/// The walks of `canonical_in` still read the root by path. The hold is per thread and matches
/// the root by its exact path, so an open on another thread, or under another spelling of the
/// root, opens the path again. Dropping it ends the hold.
// The raw-pointer marker keeps it on the thread whose slot it fills, as its drop restores it.
pub(crate) struct HeldRoot(
    Option<(PathBuf, rustix::fd::OwnedFd)>,
    std::marker::PhantomData<*const ()>,
);

impl Drop for HeldRoot {
    fn drop(&mut self) {
        HELD_ROOT.with(|held| *held.borrow_mut() = self.0.take());
    }
}

/// Hold `root` open for the opens in it on this thread. A root that does not open is not held:
/// each open then tries it again and fails there, with its own error.
pub(crate) fn hold_root(root: &Path) -> HeldRoot {
    use rustix::fs::{Mode, OFlags};
    let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let opened = if root.is_absolute() && !is_host(root) {
        rustix::fs::open(root, at, Mode::empty()).ok()
    } else {
        None
    };
    let held = opened.map(|fd| (root.to_path_buf(), fd));
    HeldRoot(
        HELD_ROOT.with(|cell| cell.replace(held)),
        std::marker::PhantomData,
    )
}

// The fd of `root`: a copy of the held one, or a new open when another root, or none, is held.
fn root_dir(root: &Path) -> std::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let held = HELD_ROOT.with(|held| match &*held.borrow() {
        Some((path, fd)) if path == root => Some(fd.try_clone()),
        _ => None,
    });
    if let Some(fd) = held {
        return fd;
    }
    #[cfg(test)]
    ROOT_OPENS.with(|n| n.set(n.get() + 1));
    let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::open(root, at, Mode::empty())?)
}

// Counts the opens of a root by path, so a test can show the held one is used. Per thread: an
// open on another thread is not counted.
#[cfg(test)]
thread_local!(pub(crate) static ROOT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Set by a test to take `walk_in_root` where openat2 works.
#[cfg(test)]
thread_local!(pub(crate) static FORCE_WALK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

// Set by a test to have openat2 fail with this errno.
#[cfg(test)]
thread_local!(static OPENAT2_ERRNO: std::cell::Cell<Option<rustix::io::Errno>> =
    const { std::cell::Cell::new(None) });

fn openat2_fails() -> Option<rustix::io::Errno> {
    #[cfg(test)]
    return if FORCE_WALK.with(std::cell::Cell::get) {
        Some(rustix::io::Errno::NOSYS)
    } else {
        OPENAT2_ERRNO.with(std::cell::Cell::get)
    };
    #[cfg(not(test))]
    None
}

// RESOLVE_IN_ROOT done in userspace, for a kernel without openat2. Each part opens by name from
// its parent's fd with O_NOFOLLOW, and a link's value is walked again from the root's fd
// (absolute) or the parent's (relative), so no host path is opened by name. `..` never climbs
// above the root, and past 40 links the walk fails with ELOOP, as the kernel's does.
fn walk_in_root(
    root: rustix::fd::OwnedFd,
    rel: &Path,
    flags: rustix::fs::OFlags,
) -> rustix::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    use std::os::unix::ffi::OsStrExt;
    const MAX_LINKS: usize = 40;
    // The parts of `path`, last first, so `pop` takes them in order. A `.` part and a trailing
    // `/` (kept as a `.`) stay, as in the kernel: the part before one must be a directory.
    let parts = |path: &[u8]| -> Vec<std::ffi::OsString> {
        let mut parts: Vec<_> = path
            .split(|&b| b == b'/')
            .filter(|p| !p.is_empty())
            .map(|p| std::ffi::OsStr::from_bytes(p).to_os_string())
            .collect();
        if path.ends_with(b"/") && !parts.is_empty() {
            parts.push(".".into());
        }
        parts.reverse();
        parts
    };
    // As in the kernel, only an empty path fails here. `/` names the root.
    if rel.as_os_str().is_empty() {
        return Err(Errno::NOENT);
    }
    let mut todo = parts(rel.as_os_str().as_bytes());
    let mut dirs = vec![root];
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            if dirs.len() > 1 {
                dirs.pop();
            }
            continue;
        }
        if part == "." {
            continue;
        }
        let parent = dirs.last().expect("the root is never popped");
        if todo.is_empty() {
            // ELOOP: the last part is a link, walked below; ENOTDIR for a link too when `flags`
            // ask for a directory, and below a file that is no directory refuses the same way.
            // Anything else is the answer.
            match rustix::fs::openat(parent, &part, flags | OFlags::NOFOLLOW, Mode::empty()) {
                Err(Errno::LOOP | Errno::NOTDIR) => {}
                other => return other,
            }
        }
        let at = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(parent, &part, at, Mode::empty())?;
        match FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) {
            FileType::Directory => dirs.push(fd),
            FileType::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Errno::LOOP);
                }
                // The link the fd holds, not a second lookup by name.
                let target = rustix::fs::readlinkat(&fd, "", Vec::new())?;
                let target = target.as_bytes();
                if target.starts_with(b"/") {
                    dirs.truncate(1);
                }
                todo.extend(parts(target));
            }
            _ => return Err(Errno::NOTDIR),
        }
    }
    // The path ended in `..`, `.` or `/`: the directory reached.
    rustix::fs::openat(
        dirs.last().expect("the root is never popped"),
        ".",
        flags,
        Mode::empty(),
    )
}

// What `walk_in_root` and openat2 with RESOLVE_IN_ROOT give at `rel` under `root`, in that
// order, each passed through `opened`. `None` where openat2 is missing or blocked.
fn both_ways<T>(
    root: &Path,
    rel: &Path,
    flags: rustix::fs::OFlags,
    opened: impl Fn(rustix::fd::OwnedFd) -> T,
) -> std::io::Result<Option<[rustix::io::Result<T>; 2]>> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    let dir = || {
        let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        rustix::fs::open(root, at, Mode::empty())
    };
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    if let Err(Errno::NOSYS | Errno::PERM) =
        rustix::fs::openat2(dir()?, ".", flags, Mode::empty(), resolve)
    {
        return Ok(None);
    }
    let walked = walk_in_root(dir()?, rel, flags).map(&opened);
    // The kernel's `..` step fails with EAGAIN when any rename races it: try again.
    let kernel = loop {
        match rustix::fs::openat2(dir()?, rel, flags, Mode::empty(), resolve) {
            Err(Errno::AGAIN) => {}
            other => break other.map(&opened),
        }
    };
    Ok(Some([walked, kernel]))
}

/// The device and inode of an opened file, or the errno of a failed open.
#[doc(hidden)]
pub type OpenedAt = Result<(u64, u64), i32>;

/// For the `walk_in_root` fuzz target, not a stable API: the device and inode of what the
/// userspace walk and openat2 with RESOLVE_IN_ROOT open read-only at `rel` under `root`, in
/// that order, or the errno each fails with. `directory` adds O_DIRECTORY. `None` where
/// openat2 is missing or blocked.
#[doc(hidden)]
pub fn open_both_ways(
    root: &Path,
    rel: &Path,
    directory: bool,
) -> std::io::Result<Option<[OpenedAt; 2]>> {
    use rustix::fs::OFlags;
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
    flags.set(OFlags::DIRECTORY, directory);
    let id = |fd: rustix::fd::OwnedFd| rustix::fs::fstat(&fd).map(|st| (st.st_dev, st.st_ino));
    let both = both_ways(root, rel, flags, id)?;
    Ok(both.map(|ends| ends.map(|end| end.flatten().map_err(rustix::io::Errno::raw_os_error))))
}

#[cfg(test)]
fn read_bounded(path: &Path, device_cap: u64) -> Result<Vec<u8>> {
    Ok(read_bounded_open(Path::new("/"), path, false, device_cap)?.0)
}

/// Resolve a binary's transitive dependencies against a sysroot, using goblin.
///
/// # Errors
///
/// Fails as [`resolve_with`] does.
pub fn resolve(binary: &Path, sysroot: &Sysroot) -> Result<Resolution> {
    resolve_with(binary, sysroot, &[], &GoblinSource)
}

/// Resolve, additionally pulling in `includes` (sonames or paths) as if the binary
/// had needed them — the `--include` escape hatch for `dlopen`'d plugins the static
/// graph cannot see.
///
/// # Errors
///
/// Fails as [`resolve_with`] does.
pub fn resolve_with_includes(
    binary: &Path,
    sysroot: &Sysroot,
    includes: &[String],
) -> Result<Resolution> {
    resolve_with(binary, sysroot, includes, &GoblinSource)
}

/// Resolve using an explicit link-info source (the testable entry point).
///
/// # Errors
///
/// Fails when `binary` is not an ELF, when an ELF that the walk needs cannot be read, is damaged
/// or is past the [`CopyLimit`], and for input that the walk refuses, such as a name in an ELF that
/// leads to a file that must not ship, or a glibc libc under a musl binary. A name that is not
/// found is no error: [`Resolution::missing`] lists it.
pub fn resolve_with(
    binary: &Path,
    sysroot: &Sysroot,
    includes: &[String],
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    let once = OnceSource::new(source);
    let mut resolution = walk(binary, sysroot, includes, &once)?;
    once.keep_objects(&mut resolution);
    Ok(resolution)
}

/// [`resolve_with_includes`] for a file [`read_start`] read, whose path is not read again.
pub(crate) fn resolve_start(
    start: &StartFile,
    sysroot: &Sysroot,
    includes: &[String],
) -> Result<Resolution> {
    let once = OnceSource::new(&GoblinSource);
    let info = start.object.info.clone();
    // An `--include` or a library can name this file too.
    let read = ObjectRead {
        info: Some(info.clone()),
        pin: Some(start.pin.clone()),
        versions: start.object.versions.clone(),
        regular: true,
    };
    let entry = (true, read.into());
    once.reads.borrow_mut().insert(start.path.clone(), entry);
    let mut resolution = walk_from(&start.path, info, sysroot, includes, &once)?;
    once.keep_objects(&mut resolution);
    // An added file can link this one, and its library copy then lands on the same image path:
    // `merge` keeps the first read of a path, so both copies are of this read.
    let path = &start.path;
    resolution
        .pins
        .insert(path.clone(), Some(start.pin.clone()));
    let objects = &mut resolution.objects;
    objects
        .entry(path.clone())
        .or_insert_with(|| start.object.clone());
    Ok(resolution)
}

// Each file a walk reads, by real path, so the arch check, the walk and pack share one read
// (TASK-455). It holds what was read and kept, never the bytes. A failed read is not kept, so
// it fails again where the walk reads the file. The walk releases the read of a copy of another
// arch it skipped for another copy, of a glibc-hwcaps copy that is not the picked file, and of a
// whole-string-dir copy ldconfig would not cache, so each pin closes then. Any other pin of a
// file the walk did not take, such as the libc.so.6 read for `$LIB` when no object loads it,
// closes when the walk ends.
struct OnceSource<'a> {
    inner: &'a dyn LinkInfoSource,
    // Each read by real path, with whether it was regular-only. Shared, so a hit clones no read.
    reads: std::cell::RefCell<HashMap<PathBuf, (bool, std::rc::Rc<ObjectRead>)>>,
    // The walk's own reads of each library and the loader, by the path it read. A walk can read
    // a path twice (the loader, then a DT_NEEDED name of it), and the resolution keeps the
    // first pin, so each read is kept until `keep_objects` picks the one whose pin it holds.
    kept: std::cell::RefCell<HashMap<PathBuf, Vec<std::rc::Rc<ObjectRead>>>>,
}

impl<'a> OnceSource<'a> {
    fn new(inner: &'a dyn LinkInfoSource) -> Self {
        OnceSource {
            inner,
            reads: std::cell::RefCell::default(),
            kept: std::cell::RefCell::default(),
        }
    }

    // What the walk read of each library and the loader that is an ELF: the read whose pin the
    // resolution holds, so the facts pack judges are those of the bytes that ship. Looked up by
    // the very path the walk read, with no walk of it again: a link swapped in since cannot
    // make a library miss its entry.
    fn keep_objects(&self, resolution: &mut Resolution) {
        let reads = self.kept.borrow();
        let paths = resolution.libs.iter().map(|lib| &lib.path);
        let paths = paths.chain(resolution.interpreter.iter().map(|i| &i.source));
        let held = |path: &Path, pin: &Option<Pin>| match (resolution.pins.0.get(path), pin) {
            (Some(Pin::Open(held)), Some(Pin::Open(pin))) => std::sync::Arc::ptr_eq(held, pin),
            (Some(Pin::Digest(held)), Some(Pin::Digest(pin))) => held == pin,
            (None, None) => true,
            _ => false,
        };
        let objects: Vec<_> = paths
            .filter_map(|path| {
                let read = reads.get(path)?.iter().find(|read| held(path, &read.pin))?;
                let object = Object {
                    info: read.info.clone()?,
                    versions: read.versions.clone(),
                };
                Some((path.clone(), object))
            })
            .collect();
        resolution.objects.extend(objects);
    }

    // `read_object_in`, shared with the cache.
    fn read_shared(
        &self,
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<std::rc::Rc<ObjectRead>> {
        // A path whose walk fails is read as asked, and kept nowhere.
        let Some(key) = canonical_in(root, path) else {
            return Ok(self.inner.read_object_in(root, path, regular_only)?.into());
        };
        // A read of a regular file answers any read. A read of another file answers only a read
        // as strict as it was: one that must refuse all but a regular file reads again.
        let hit = self.reads.borrow().get(&key).cloned();
        let answers = |(strict, read): &(bool, std::rc::Rc<ObjectRead>)| {
            read.regular || *strict == regular_only
        };
        if let Some((_, read)) = hit.filter(answers) {
            return Ok(read);
        }
        // The open takes the walked path, so the entry is of the file its key names: a link
        // flipped after the walk cannot file another file's bytes under this key.
        let read = std::rc::Rc::new(self.inner.read_object_in(root, &key, regular_only)?);
        let entry = (regular_only, read.clone());
        self.reads.borrow_mut().insert(key, entry);
        Ok(read)
    }
}

impl LinkInfoSource for OnceSource<'_> {
    fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
        self.inner.read(path)
    }

    fn read_pinned(&self, path: &Path) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        self.inner.read_pinned(path)
    }

    fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        self.inner.read_in(root, path)
    }

    fn read_pinned_in(
        &self,
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
        let read = self.read_shared(root, path, regular_only)?;
        // The walk keeps this read's pin for `path`, unless it already holds one for it.
        let mut reads = self.kept.borrow_mut();
        reads
            .entry(path.to_path_buf())
            .or_default()
            .push(read.clone());
        Ok((read.info.clone(), read.pin.clone()))
    }

    // The arch check reads only a regular file, so its read serves the walk's read too.
    fn read_regular_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        Ok(self.read_shared(root, path, true)?.info.clone())
    }

    fn read_object_in(&self, root: &Path, path: &Path, regular_only: bool) -> Result<ObjectRead> {
        Ok(std::rc::Rc::unwrap_or_clone(self.read_shared(
            root,
            path,
            regular_only,
        )?))
    }

    // A read the walk took stays: its pin is held anyway, and a later check of that file would
    // open it again.
    fn release(&self, root: &Path, path: &Path) {
        let key = canonical_in(root, path);
        if let Some(key) = key.filter(|key| !self.kept.borrow().contains_key(key)) {
            self.reads.borrow_mut().remove(&key);
        }
    }
}

/// One object on a library walk's queue, glibc's or musl's. `I` is what it inherits from the
/// objects above it: `SearchDirs` for glibc, the musl `needed_by` search path for musl.
struct WalkItem<I> {
    /// The object's real path.
    obj_path: PathBuf,
    /// Where the object was found, which is what `$ORIGIN` names. Both walks take it from the
    /// name the loader opened, not the symlink target, and from the real path for the walk's
    /// first object: the binary, or the library that a musl library walk starts at. A
    /// relative hit has only its real path as an absolute directory.
    found_at: PathBuf,
    /// The object's ELF info.
    obj: ElfInfo,
    /// What the object inherits from the objects above it.
    inherited: I,
    /// The count of leading `needed` entries the ELF itself declared. Only the binary carries
    /// more: its --include entries. A name below this count came out of an ELF, so the
    /// "not a regular file" and "not a library" refusals apply to it.
    declared: usize,
    /// Whether the object loads at the walk's start (program start, or for a musl library walk,
    /// the program's dlopen of that library): false for an object reached only through an
    /// --include, which is dlopen'd later. It gates which names count as loaded.
    at_start: bool,
}

impl<I> WalkItem<I> {
    /// The queue item for `child`, read at `real` and found at `found`.
    fn child_of(
        real: PathBuf,
        found: PathBuf,
        child: ElfInfo,
        inherited: I,
        at_start: bool,
    ) -> Self {
        // A relative search entry finds a relative path; its real path is the
        // only absolute directory there is.
        let found_at = if found.is_absolute() {
            found
        } else {
            real.clone()
        };
        let declared = child.needed.len();
        Self {
            obj_path: real,
            found_at,
            obj: child,
            inherited,
            declared,
            at_start,
        }
    }
}

/// The search dirs of a glibc object's RPATH or RUNPATH entries, in order. An object hands its
/// RPATH view to its children in this shape: RPATH is inherited down the tree, RUNPATH is not.
/// The walk holds one tag's own entries, and the whole list an object searches, the same way.
///
/// `dirs`, `gaps` and `cpu` are index-aligned: entry `i` of each describes the same dir, so a
/// hit in the search names its entry. `literals` is a separate list.
#[derive(Clone, Default)]
struct SearchDirs {
    /// The split dirs, in search order.
    dirs: Vec<PathBuf>,
    /// The whole-string fallbacks (see `literal_dirs`).
    literals: Vec<PathBuf>,
    /// For each dir in `dirs`, the gap if this resolver searches it but ld.so does not.
    gaps: Vec<Option<Gap>>,
    /// For each dir in `dirs`, the dirs its entry names under each `$PLATFORM` value of an
    /// `x86_64` CPU, if the entry names `$PLATFORM`.
    cpu: Vec<Option<CpuEntry>>,
}

impl SearchDirs {
    // These dirs, then those of `more`, list by list.
    fn then(mut self, more: &SearchDirs) -> Self {
        self.dirs.extend(more.dirs.iter().cloned());
        self.literals.extend(more.literals.iter().cloned());
        self.gaps.extend(more.gaps.iter().cloned());
        self.cpu.extend(more.cpu.iter().cloned());
        self
    }
}

// A file a walk found for one name: its real path, and the path the loader opens it at.
struct Hit {
    real: PathBuf,
    found: PathBuf,
}

// The loader that PT_INTERP names, recorded as the resolution's interpreter with its pin and
// ELF type, or listed missing. Both walks start with it.
fn load_interpreter(
    resolution: &mut Resolution,
    sysroot: &Sysroot,
    interp: &str,
    root_path: &Path,
    source: &dyn LinkInfoSource,
) -> Result<Option<(PathBuf, ElfInfo)>> {
    let Some((loader, info, pin)) = find_loader(sysroot, interp, root_path, source)? else {
        resolution.missing.push(interp.to_owned());
        return Ok(None);
    };
    resolution.pins.insert(loader.clone(), pin);
    resolution.elf_types.insert(loader.clone(), info.e_type);
    resolution.interpreter = Some(ResolvedInterp {
        image_path: PathBuf::from(interp),
        source: loader.clone(),
    });
    Ok(Some((loader, info)))
}

fn walk(
    binary: &Path,
    sysroot: &Sysroot,
    includes: &[String],
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    let root_path = locate(sysroot.root.path(), binary)?;
    let root_info = source
        .read_in(sysroot.root.path(), &root_path)
        .map_err(|e| {
            if !e.is::<UnparsableElf>() {
                return e;
            }
            let cause: Vec<_> = e.chain().skip(1).map(ToString::to_string).collect();
            damaged_binary(&root_path, &cause.join(": "))
        })?
        .ok_or_else(|| anyhow::anyhow!("{} is not a valid ELF binary", printable(&root_path)))?;
    walk_from(&root_path, root_info, sysroot, includes, source)
}

// `walk` from the binary's real path and what was read of it.
fn walk_from(
    root_path: &Path,
    mut root_info: ElfInfo,
    sysroot: &Sysroot,
    includes: &[String],
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    // Treat --include entries as extra direct dependencies of the binary, so they and
    // their own transitive deps are resolved and staged like anything else. They go after
    // the binary's own DT_NEEDED, so the count of those tells the two apart below.
    let declared_needed = root_info.needed.len();
    let root = sysroot.root.path();
    let includes = includes.iter().map(|name| include_in_root(root, name));
    root_info.needed.extend(includes);
    // musl's loader searches by other rules (decision-043, D1), so a musl binary takes the
    // musl walk and none of what follows.
    if root_info.is_musl() {
        return resolve_musl(
            root_path,
            &root_info,
            declared_needed,
            MuslStart::default(),
            sysroot,
            source,
        )
        .map(|(resolution, _)| resolution);
    }
    let libs = lib_values(sysroot, &root_info, source);

    let mut resolution = Resolution {
        sysroot: sysroot.root.clone(),
        ..Resolution::default()
    };

    // Each name a loaded object answers to, with its real file. The first object loaded wins.
    // The loader answers to its PT_INTERP string and its DT_SONAME.
    let mut loaded: HashMap<String, PathBuf> = HashMap::new();
    // The loader is named by PT_INTERP, not DT_NEEDED, so resolve it separately.
    // Keep the verbatim PT_INTERP path (where it must live) alongside the real file.
    if let Some(interp) = &root_info.interpreter {
        if let Some((loader, info)) =
            load_interpreter(&mut resolution, sysroot, interp, root_path, source)?
        {
            loaded
                .entry(interp.clone())
                .or_insert_with(|| loader.clone());
            if let Some(name) = info.soname {
                loaded.entry(name).or_insert(loader);
            }
        }
    }
    crate::verbose::line(|| {
        format!(
            "the default library dirs are {}",
            dirs_for_display(&sysroot.default_dirs)
        )
    });

    // Breadth-first walk. Each item carries the RPATH state it inherits (`SearchDirs`): RPATH
    // is inherited down the tree, RUNPATH is not.
    let mut walk = GlibcWalk {
        sysroot,
        source,
        root_path,
        root_info: &root_info,
        libs: &libs,
        resolution,
        visited: HashSet::from([root_path.to_path_buf()]),
        loaded,
        queue: VecDeque::from([WalkItem {
            obj_path: root_path.to_path_buf(),
            found_at: root_path.to_path_buf(),
            obj: root_info.clone(),
            inherited: SearchDirs::default(),
            declared: declared_needed,
            at_start: true,
        }]),
        gaps: Vec::new(),
        cpu_notes: Vec::new(),
        hwcaps_notes: Vec::new(),
    };
    while let Some(item) = walk.queue.pop_front() {
        walk.object(item)?;
    }
    Ok(walk.finish())
}

// The glibc walk: what it reads against, and what it has found so far.
struct GlibcWalk<'a> {
    sysroot: &'a Sysroot,
    source: &'a dyn LinkInfoSource,
    root_path: &'a Path,
    root_info: &'a ElfInfo,
    // The `$LIB` values (see `lib_values`).
    libs: &'a [String],
    resolution: Resolution,
    visited: HashSet<PathBuf>,
    // Each name a loaded object answers to, with its real file. The first object loaded wins.
    loaded: HashMap<String, PathBuf>,
    queue: VecDeque<WalkItem<SearchDirs>>,
    // Each entry that ld.so does not search, with the sonames found only through it, in the
    // order they were found, and why ldconfig would not cache one. One note per entry
    // (decision-019: no behavior change).
    gaps: Vec<(Gap, Vec<GapLib>)>,
    // A library that ships while ld.so loads another copy on some Intel CPUs (decision-018).
    cpu_notes: Vec<String>,
    // A library that ships as its baseline build while ld.so loads a glibc-hwcaps copy on a
    // newer CPU (decision-036).
    hwcaps_notes: Vec<String>,
}

// One glibc object off the walk's queue, with the dirs it searches for its names.
struct GlibcObject {
    obj_path: PathBuf,
    obj: ElfInfo,
    declared: usize,
    at_start: bool,
    // False when the object declares RUNPATH, so it searches no RPATH (see `search_list`).
    searches_rpath: bool,
    // The RPATH view it inherits from its ancestors.
    inherited: SearchDirs,
    // The directory `$ORIGIN` names for it.
    origin_dir: PathBuf,
    // What it searches before the default dirs, in order.
    search: SearchDirs,
    // The RPATH view its children inherit.
    for_children: SearchDirs,
}

impl GlibcObject {
    fn obj_dir(&self) -> &Path {
        self.obj_path.parent().unwrap_or(Path::new("/"))
    }

    // The directories ld.so searches for this object's bare names, in order: every split
    // entry it searches, then the default dirs. Whole-string dirs load only through the
    // cache, so they are left out.
    fn searched_dirs<'a>(
        &'a self,
        default_dirs: &'a [PathBuf],
    ) -> impl Iterator<Item = &'a Path> + 'a {
        self.search
            .dirs
            .iter()
            .zip(&self.search.gaps)
            .filter(|(_, gap)| gap.is_none())
            .map(|(dir, _)| dir.as_path())
            .chain(default_dirs.iter().map(PathBuf::as_path))
    }

    fn log_search(&self) {
        if self.obj.needed.is_empty() {
            return;
        }
        crate::verbose::line(|| {
            let hidden = !self.obj.rpaths.is_empty() || !self.inherited.dirs.is_empty();
            let skipped = if !self.searches_rpath && hidden {
                ", and no RPATH, because it has RUNPATH"
            } else {
                ""
            };
            // Whole-string dirs (a `:` inside one entry) are searched after the
            // split ones, so list them in that order.
            let mut shown = dirs_for_display(&self.search.dirs);
            if !self.search.literals.is_empty() {
                let whole = dirs_for_display(&self.search.literals);
                shown = if shown.is_empty() {
                    format!("the whole-string dirs {whole}")
                } else {
                    format!("{shown}, then the whole-string dirs {whole}")
                };
            }
            if shown.is_empty() {
                format!(
                    "{} searches only the default dirs{skipped}",
                    self.obj_path.display()
                )
            } else {
                format!(
                    "{} searches {shown} before the default dirs{skipped}",
                    self.obj_path.display()
                )
            }
        });
    }
}

// Where the search for one name of an object landed.
struct Pick {
    // The file picked: the object already loaded under the name, else the first copy that
    // fits the binary, else the first copy of another arch.
    found: Option<PathBuf>,
    // Whether an object already loaded answers to the name, so ld.so does not search.
    matched: bool,
    // Each copy of another arch the search passed over.
    skipped: Vec<PathBuf>,
    // Why ldconfig would not cache a copy in a whole-string dir.
    not_cached: Vec<String>,
}

impl<'a> GlibcWalk<'a> {
    fn root(&self) -> &'a Path {
        self.sysroot.root.path()
    }

    // One object off the queue: its search list, then each name it needs, in order.
    fn object(&mut self, item: WalkItem<SearchDirs>) -> Result<()> {
        let object = self.search_list(item)?;
        for (i, soname) in object.obj.needed.iter().enumerate() {
            self.needed(&object, i, soname)?;
        }
        Ok(())
    }

    // The dirs the object searches for its names, in ld.so's order, and the RPATH view its
    // children inherit.
    fn search_list(&self, item: WalkItem<SearchDirs>) -> Result<GlibcObject> {
        let WalkItem {
            obj_path,
            found_at,
            obj,
            inherited,
            declared,
            at_start,
        } = item;
        let origin_dir = found_at.parent().unwrap_or(Path::new("/"));
        // One glibc rule, read twice below: an object that declares RUNPATH searches NO
        // RPATH for its own lookups, neither its own nor one inherited from an ancestor
        // (`_dl_map_object`: "when the object has the RUNPATH information we don't use any
        // RPATHs").
        let searches_rpath = obj.runpaths.is_empty();
        let used_rpaths: &[String] = if searches_rpath { &obj.rpaths } else { &[] };
        self.refuse_platform(&obj, &obj_path, used_rpaths, origin_dir)?;
        let own = self.entries(used_rpaths, "RPATH", &obj_path, origin_dir);
        let runpath = self.entries(&obj.runpaths, "RUNPATH", &obj_path, origin_dir);
        // Search order: RPATH (own, then ancestors' — transitive) -> RUNPATH (this
        // object only) -> the whole-string fallbacks, in the same order -> default dirs.
        // LD_LIBRARY_PATH is deliberately omitted, and so is the host's /etc/ld.so.cache:
        // resolution never trusts the host's loader state.
        let mut search = own.clone();
        if searches_rpath {
            search = search.then(&inherited);
        }
        let search = search.then(&runpath);
        // Children inherit the RPATH view this object searched (own + ancestors'), never its
        // RUNPATH — that is the "RUNPATH is not inherited" rule. An object with RUNPATH
        // still passes its ANCESTORS' RPATH on. Its OWN RPATH, if it carries both tags, is
        // not passed on, and glibc agrees. `elf_get_dynamic_info` (elf/get-dynamic-info.h):
        // "If both RUNPATH and RPATH are given, the latter is ignored", and it clears the
        // DT_RPATH entry there, so no later ancestor walk sees it. Measured on glibc 2.41.
        let for_children = own.then(&inherited);
        let object = GlibcObject {
            obj_path,
            obj,
            declared,
            at_start,
            searches_rpath,
            inherited,
            origin_dir: origin_dir.to_path_buf(),
            search,
            for_children,
        };
        object.log_search();
        Ok(object)
    }

    // `$PLATFORM` has no value here, so the entry is searched with the token gone and a
    // same-named file in that other directory can stage in place of the arch-specific
    // one. Refuse only where a search can use the entry. A soname with a slash is a path
    // and skips the search list, so a RUNPATH entry needs a bare soname on this object.
    // An RPATH entry is also handed to every child, so any DT_NEEDED at all is enough.
    fn refuse_platform(
        &self,
        obj: &ElfInfo,
        obj_path: &Path,
        used_rpaths: &[String],
        origin_dir: &Path,
    ) -> Result<()> {
        if !self.root_info.platform().is_empty() {
            return Ok(());
        }
        let bare_soname = obj.needed.iter().any(|n| is_bare(n));
        let rpaths = search_entries(used_rpaths).filter(|_| !obj.needed.is_empty());
        let runpaths = search_entries(&obj.runpaths).filter(|_| bare_soname);
        for entry in rpaths.chain(runpaths) {
            if names_platform(entry) {
                bail!(
                    "`$PLATFORM` has no value for this architecture ({}), so the search \
                     path `{}` in {} would be searched as `{}` and a library from the \
                     wrong directory could ship. Write the directory name in the search \
                     path in place of `$PLATFORM`, and link that file again.",
                    goblin::elf::header::machine_to_str(self.root_info.machine),
                    escape_for_display(entry),
                    printable(obj_path),
                    escape_for_display(&expand_tokens(
                        entry,
                        origin_dir,
                        self.root_info,
                        &self.libs[0]
                    ))
                );
            }
        }
        Ok(())
    }

    // One tag's entries of `owner`, found at `origin_dir`: the dirs, and index for index with
    // them, so a hit in the search names its entry, the gaps and the CPU entries.
    fn entries(
        &self,
        raw: &[String],
        tag: &'static str,
        owner: &Path,
        origin_dir: &Path,
    ) -> SearchDirs {
        let (root, root_info, libs) = (self.root(), self.root_info, self.libs);
        SearchDirs {
            dirs: build_dirs(raw, origin_dir, root, root_info, libs),
            literals: literal_dirs(raw, origin_dir, root, root_info, &libs[0]),
            gaps: entry_gaps(raw, tag, owner, root_info, libs),
            cpu: cpu_entries(raw, tag, owner, origin_dir, self.sysroot, root_info, libs),
        }
    }

    // One name the object needs: find it, note what ld.so does with it, then refuse, pin and
    // queue the file it names. `i` is its index in the object's `needed`.
    fn needed(&mut self, object: &GlibcObject, i: usize, soname: &str) -> Result<()> {
        let declared = i < object.declared;
        let pick = self.find(object, declared, soname);
        self.note_gap(object, soname, &pick);
        let Pick {
            found,
            matched,
            skipped,
            not_cached,
        } = pick;
        let hit = self.walk_pick(found, &skipped);
        self.warn_arch(soname, declared, matched, hit.as_ref());
        let Some(hit) = hit else {
            self.note_miss(object, declared, soname, not_cached);
            return Ok(());
        };
        let loads_at_start = object.at_start && declared;
        if !self.record_hit(object, soname, &hit, matched, declared) {
            return Ok(());
        }
        if let Some(child) = self.refuse_and_pin(object, soname, &hit.real, declared)? {
            self.queue_child(object, hit, child, loads_at_start);
        }
        Ok(())
    }

    // The file ld.so takes for `soname`, or none.
    fn find(&self, object: &GlibcObject, declared: bool, soname: &str) -> Pick {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let mut not_cached = Vec::new();
        // ld.so uses an object that is already loaded under this name and does not search,
        // so the notes about a search (a gap entry, a CPU copy) do not apply to the edge.
        let declared_bare = declared && is_bare(soname);
        let already = declared_bare
            .then(|| self.loaded.get(soname).cloned())
            .flatten();
        let matched = already.is_some();
        // ld.so skips a file of another class or machine and keeps searching (glibc's
        // open_verify), so a 32-bit copy early on the path does not hide the right one.
        // When every copy is of another arch, the first stays the pick, as before, and a
        // warning says the image cannot load it: refusing would fail a pack that passes.
        let mut skipped = Vec::new();
        let fits = |path: &Path| arch_fits(source, root, path, root_info);
        let obj_dir = object.obj_dir();
        let found = already
            .or_else(|| {
                find_fitting(
                    soname,
                    &object.search.dirs,
                    obj_dir,
                    root,
                    &fits,
                    &mut skipped,
                )
            })
            .or_else(|| {
                let literals = &object.search.literals;
                self.in_literals(object, declared, soname, literals, &mut not_cached)
            })
            .or_else(|| {
                find_fitting(
                    soname,
                    &self.sysroot.default_dirs,
                    obj_dir,
                    root,
                    &fits,
                    &mut skipped,
                )
            })
            // After the name as written, which ld.so never opens. `pack` warns when that file won.
            .or_else(|| at_origin(soname, &object.origin_dir).filter(|at| exists_in(root, at)))
            .or_else(|| skipped.first().cloned());
        Pick {
            found,
            matched,
            skipped,
            not_cached,
        }
    }

    // A DT_NEEDED name in a whole-string dir loads only through the cache. An
    // --include is the operator's file, which the program may open by path or by its
    // SONAME, so it stages from there as in 1.x.
    fn in_literals(
        &self,
        object: &GlibcObject,
        declared: bool,
        soname: &str,
        dirs: &[PathBuf],
        not_cached: &mut Vec<String>,
    ) -> Option<PathBuf> {
        if declared {
            find_cached(soname, dirs, self.source, not_cached, self.root())
        } else {
            find_lib(soname, dirs, object.obj_dir(), self.root())
        }
    }

    // The gap note is about the copy that was picked, so a wrong-arch copy skipped in a
    // gap entry does not raise one.
    fn note_gap(&mut self, object: &GlibcObject, soname: &str, pick: &Pick) {
        let (search, default_dirs) = (&object.search, &self.sysroot.default_dirs);
        let gap = pick
            .found
            .as_ref()
            .filter(|_| !pick.matched)
            .and_then(|hit| gap_hit(soname, hit, &search.dirs, &search.gaps, default_dirs));
        let Some((gap, hit)) = gap else {
            return;
        };
        // The note says the image's cache loads it, so check that ldconfig caches it.
        let lib = (
            soname.to_owned(),
            cache_miss(soname, &hit, self.source, self.root()),
        );
        match self.gaps.iter_mut().find(|(g, _)| g == gap) {
            Some((_, libs)) if !libs.iter().any(|(s, _)| s == soname) => libs.push(lib),
            Some(_) => {}
            None => self.gaps.push((gap.clone(), vec![lib])),
        }
    }

    // A walk that fails inside the sysroot is a missing library, never a host one. The
    // arch check reads the walked file, so a link out of the root reads no host file.
    fn walk_pick(&self, found: Option<PathBuf>, skipped: &[PathBuf]) -> Option<Hit> {
        let root = self.root();
        let walked = found.and_then(|found| {
            Some(Hit {
                real: canonical_in(root, &found)?,
                found,
            })
        });
        // A skipped copy the walk does not take gives its pin back now, not when the walk
        // ends, so a wrong-arch directory early on the path does not hold a slot per library.
        let picked = walked.as_ref().map(|hit| hit.real.as_path());
        for copy in skipped {
            if canonical_in(root, copy).as_deref() != picked {
                self.source.release(root, copy);
            }
        }
        walked
    }

    // A warning when the pick is of another arch, which the loader will not load.
    fn warn_arch(&mut self, soname: &str, declared: bool, matched: bool, hit: Option<&Hit>) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let Some(Hit { real, found: path }) =
            hit.filter(|hit| !matched && !arch_fits(source, root, &hit.real, root_info))
        else {
            return;
        };
        let how = if is_bare(soname) {
            "the only copy found"
        } else {
            "named by path"
        };
        let effect = arch_effect(declared);
        let warning = format!(
            "`{}` resolved to {}, {how}, which is a {} library. {} is {}, so the \
             loader will not load it and {effect}. Put a {4} copy on the search \
             path.",
            escape_for_display(soname),
            printable(path),
            arch_of(source, root, real),
            printable(self.root_path),
            arch_label(root_info.is_64, root_info.machine),
        );
        push_unique(&mut self.resolution.arch_warnings, warning);
    }

    // A name no search found: the hints for why, then it is missing, with an edge to nothing.
    fn note_miss(
        &mut self,
        object: &GlibcObject,
        declared: bool,
        soname: &str,
        not_cached: Vec<String>,
    ) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let mut hints = not_cached;
        hints.extend(cpu_copy_hints(
            soname,
            &object.search.dirs,
            &object.search.cpu,
            root,
        ));
        let searched = object.searched_dirs(&self.sysroot.default_dirs);
        hints.extend(hwcaps_hints(soname, searched, source, root_info, root));
        let opened = at_origin(soname, &object.origin_dir);
        if opened.is_none() && names_token(soname) {
            let fix = if declared {
                ""
            } else {
                " Give --include a path with no token."
            };
            hints.push(format!(
                "ld.so expands the token in the name `{}`. Scratchsmith expands only a `$ORIGIN/` \
                 at the start of a name, and no other token after it.{fix}",
                escape_for_display(soname)
            ));
        }
        // RUNPATH hides an ancestor's RPATH from this object. If the library sits
        // there, say so, so the user is not told only that it is missing. The probe
        // names the cause and nothing more: the soname stays missing. An inherited
        // whole-string dir counts only as a RUNPATH entry of this object would count.
        if !object.searches_rpath {
            let inherited = &object.inherited;
            let probe = find_lib(soname, &inherited.dirs, object.obj_dir(), root).or_else(|| {
                let literals = &inherited.literals;
                self.in_literals(object, declared, soname, literals, &mut Vec::new())
            });
            if let Some(hit) = probe {
                let dir = hit.parent().unwrap_or(Path::new("/"));
                hints.push(format!(
                    "`{}` is in {}, an RPATH that {} inherits from a parent. {2} \
                     has RUNPATH, so the loader does not search an inherited RPATH \
                     for it. Give {2} a RUNPATH that lists {1}.",
                    escape_for_display(soname),
                    printable(dir),
                    printable(&object.obj_path)
                ));
            }
        }
        for hint in hints {
            push_unique(&mut self.resolution.hints, hint);
        }
        crate::verbose::line(|| {
            format!("{} needs `{soname}`: not found", object.obj_path.display())
        });
        push_unique(&mut self.resolution.missing, soname.to_owned());
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            declared,
            opened,
            ..DepEdge::default()
        });
    }

    // A name that resolved: what ld.so would load on another CPU, the edge, and the library,
    // once per real file. False when the walk already took the file.
    fn record_hit(
        &mut self,
        object: &GlibcObject,
        soname: &str,
        hit: &Hit,
        matched: bool,
        declared: bool,
    ) -> bool {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let Hit { real, found } = hit;
        if object.at_start && declared {
            self.loaded
                .entry(soname.to_owned())
                .or_insert_with(|| real.clone());
        }
        if !matched {
            let reach = CpuReach {
                search: &object.search.dirs,
                cpu: &object.search.cpu,
                gaps: &object.search.gaps,
                default_dirs: &self.sysroot.default_dirs,
                root,
            };
            if let Some(note) = cpu_copy_note(soname, found, &reach, source) {
                push_unique(&mut self.cpu_notes, note);
            }
            let at = HwcapsAt {
                source,
                root_info,
                root,
            };
            let searched = object.searched_dirs(&self.sysroot.default_dirs);
            if let Some(note) = hwcaps_note(soname, hit, searched, &at) {
                push_unique(&mut self.hwcaps_notes, note);
            }
        }
        crate::verbose::line(|| {
            let how = if matched { ", already loaded" } else { "" };
            format!(
                "{} needs `{soname}`: {}{how}",
                object.obj_path.display(),
                real.display()
            )
        });
        // Record the edge before the visited check, so a diamond or a repeat keeps its
        // edge even though the target is staged only once.
        let opened = at_origin(soname, &object.origin_dir);
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            to: Some(real.clone()),
            declared,
            beside_file: !matched,
            as_written: opened.as_ref().is_some_and(|at| at != found),
            opened,
        });
        if !self.visited.insert(real.clone()) {
            return false;
        }
        self.resolution.libs.push(ResolvedLib {
            soname: soname.to_owned(),
            path: real.clone(),
        });
        true
    }

    // The security steps for a file a name led to, in this order: refuse a file that is not
    // regular, read and pin it, then refuse one that is not a shared library. Returns its
    // ELF info, if it is an ELF.
    //
    // An --include'd data file is kept as a leaf rather than aborting the whole
    // resolution. A file that cannot be READ, or a corrupt ELF, is not: its own
    // DT_NEEDED children are never queued, never resolved and never staged, and they
    // never reach `missing` either, because nothing asked for them.
    //
    // What the user saw depended on the command. `graph` resolves without staging, so
    // it exited 0 and reported a tree with a whole branch absent. `pack` did fail, but
    // only later and for the wrong reason: the library is pushed to `resolution.libs`
    // first (`record_hit`), and the stager's copy of that same unreadable file failed, so the
    // error named a copy. `check_lib_policy` runs after `stager::stage_with_includes`, so the
    // --require/--deny gate was never reached rather than blind.
    fn refuse_and_pin(
        &mut self,
        object: &GlibcObject,
        soname: &str,
        real: &Path,
        declared: bool,
    ) -> Result<Option<ElfInfo>> {
        // A name out of an ELF that reaches a file that is not a regular one is refused unread.
        refuse_unless_regular(&object.obj_path, soname, real, declared)?;
        // A corrupt ELF fails here. A corrupt loader already failed in load_interpreter.
        // A FIFO swapped in after `refuse_unless_regular`'s stat is not waited on (TASK-562).
        let (info, pin) = self.source.read_pinned_in(self.root(), real, declared)?;
        self.resolution.pins.insert(real.to_path_buf(), pin);
        // A library the ELF named must be a shared object: glibc (2.17 to 2.41 at least)
        // fails any other type with "cannot dynamically load executable". The name came out
        // of an ELF: a path, or a bare name found through a search path the ELF set, can
        // point at any host file, which would then ship in the image. Only the operator's
        // --include may stage a file that is not an ELF, or an ELF of another type.
        refuse_unless_library(&object.obj_path, soname, real, info.as_ref(), declared)?;
        Ok(info)
    }

    // Queue a library the walk took, to walk its own names in turn.
    fn queue_child(&mut self, object: &GlibcObject, hit: Hit, child: ElfInfo, at_start: bool) {
        // An --include'd ELF too: a copy with no pin entry is checked like any other.
        self.resolution
            .elf_types
            .insert(hit.real.clone(), child.e_type);
        if let (true, Some(name)) = (at_start, &child.soname) {
            self.loaded
                .entry(name.clone())
                .or_insert_with(|| hit.real.clone());
        }
        self.queue.push_back(WalkItem::child_of(
            hit.real,
            hit.found,
            child,
            object.for_children.clone(),
            at_start,
        ));
    }

    // The resolution, with the notes in their order: the gap notes, then the CPU copy notes,
    // then the glibc-hwcaps notes.
    fn finish(self) -> Resolution {
        let mut resolution = self.resolution;
        resolution.notes = self
            .gaps
            .iter()
            .map(|(gap, sonames)| gap.note(sonames))
            .collect();
        resolution.notes.extend(self.cpu_notes);
        resolution.notes.extend(self.hwcaps_notes);
        resolution
    }
}

// ---------------------------------------------------------------------------
// Emulate the musl loader's search (musl 1.2.5, `ldso/dynlink.c`). Chosen only when the
// binary's PT_INTERP is musl's loader, or for an `--add-binary` library beside such a binary
// (`resolve_musl_library`), so the glibc walk above runs as before.
// ---------------------------------------------------------------------------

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
fn musl_path_file(interp: &str, arch: &str) -> PathBuf {
    let prefix = if interp.starts_with('/') {
        let slashes: Vec<usize> = interp.match_indices('/').map(|(i, _)| i).collect();
        let cut = slashes.len().checked_sub(2).map_or(0, |i| slashes[i]);
        &interp[..cut]
    } else {
        ""
    };
    PathBuf::from(format!("{prefix}/etc/ld-musl-{arch}.path"))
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
// directory of the path the object was opened at. Any other `$` drops the whole string, and
// that earns a note. The result splits on `:` and newlines, and each absolute entry is
// rerooted. A relative one is under the working directory, which cannot be known, so it is
// left out.
fn musl_object_dirs(
    obj: &ElfInfo,
    obj_path: &Path,
    origin_dir: &Path,
    root: &Path,
    notes: &mut Vec<String>,
) -> Vec<PathBuf> {
    let Some(raw) = obj.runpaths.last().or(obj.rpaths.last()) else {
        return Vec::new();
    };
    // One left-to-right pass, as musl's `fixup_rpath` does, so a `$ORIGIN` inside the origin
    // directory itself is copied, not expanded again.
    let origin = origin_dir.to_string_lossy();
    let mut expanded = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    while let Some(at) = rest.find('$') {
        expanded.push_str(&rest[..at]);
        let token = &rest[at..];
        let skip = if token.starts_with("${ORIGIN}") {
            "${ORIGIN}".len()
        } else if token.starts_with("$ORIGIN") {
            "$ORIGIN".len()
        } else {
            push_unique(
                notes,
                format!(
                    "musl ignores the search path \"{}\" in {}, because it holds {}. Only \
                     $ORIGIN is expanded.",
                    escape_for_display(raw),
                    printable(obj_path),
                    escape_for_display(dollar_token(token))
                ),
            );
            return Vec::new();
        };
        expanded.push_str(&origin);
        rest = &token[skip..];
    }
    expanded.push_str(rest);
    parse_musl_path_file(expanded.as_bytes())
        .into_iter()
        .filter(|dir| dir.is_absolute())
        .map(|dir| reroot(root, &dir))
        .collect()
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
pub(crate) fn resolve_musl_library(
    library: &StartFile,
    program: &StartFile,
    sysroot: &Sysroot,
) -> Result<Resolution> {
    let read = |start: &StartFile| (start.path.clone(), start.object.info.clone());
    walk_musl_library(read(library), read(program), sysroot, &GoblinSource)
}

/// The ELF machine (`e_machine`) this build of scratchsmith runs on.
#[must_use]
pub fn host_machine() -> u16 {
    use goblin::elf::header::{EM_AARCH64, EM_NONE, EM_X86_64};
    if cfg!(target_arch = "x86_64") {
        EM_X86_64
    } else if cfg!(target_arch = "aarch64") {
        EM_AARCH64
    } else {
        EM_NONE
    }
}

/// `resolve_musl_library` by path, with an explicit link-info source (the testable entry point).
///
/// # Errors
///
/// Fails as [`resolve_with`] does, and when `program` does not load through musl or `library` names
/// a loader of its own.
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
        sysroot.root.path(),
        &mut Vec::new(),
    );
    // The library loads through the program's loader, which also names the path file.
    library_info.interpreter = program_info.interpreter;
    let declared = library_info.needed.len();
    let start = MuslStart { inherited, loaded };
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
#[derive(Default)]
struct MuslLoaded {
    by_name: HashMap<String, PathBuf>,
    by_file: HashMap<(u64, u64), PathBuf>,
}

// Where a musl walk starts: the search path of the objects above its root (empty for a
// program, the program's for a library it dlopen's), and what is already loaded.
#[derive(Default)]
struct MuslStart {
    inherited: Vec<PathBuf>,
    loaded: MuslLoaded,
}

// Resolve a musl program, or a library the program dlopen's (`start` says which), the way musl's
// loader does. `root_info.needed` already holds the --include entries after its first
// `declared_needed` names. Returns the resolution and what it loaded at start.
fn resolve_musl(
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
    } = start;
    let interp = root_info.interpreter.as_deref().unwrap_or_default();
    let arch = ensure_packable_musl(root_path, root_info)?;

    let mut resolution = Resolution {
        sysroot: sysroot.root.clone(),
        ..Resolution::default()
    };
    let path_file = musl_path_file(interp, arch);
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

    let loader = load_interpreter(&mut resolution, sysroot, interp, root_path, source)?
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
        interp,
        loader,
        system,
        resolution,
        search,
        loaded,
        visited,
        libc_copies: HashSet::new(),
        queue: VecDeque::from([WalkItem {
            obj_path: root_path.to_path_buf(),
            found_at: root_path.to_path_buf(),
            obj: root_info.clone(),
            inherited,
            declared: declared_needed,
            at_start: true,
        }]),
    };
    while let Some(item) = walk.queue.pop_front() {
        walk.object(item)?;
    }
    walk.resolution.musl = Some(walk.search);
    Ok((walk.resolution, walk.loaded))
}

// The musl walk: what it reads against, and what it has found so far.
struct MuslWalk<'a> {
    sysroot: &'a Sysroot,
    source: &'a dyn LinkInfoSource,
    root_path: &'a Path,
    root_info: &'a ElfInfo,
    // The loader's PT_INTERP string.
    interp: &'a str,
    // The loader's real path, when the sysroot has it.
    loader: Option<PathBuf>,
    // Each system dir under the sysroot, and as the image names it.
    system: Vec<(PathBuf, PathBuf)>,
    resolution: Resolution,
    search: MuslSearch,
    loaded: MuslLoaded,
    visited: HashSet<PathBuf>,
    // Real paths of musl libc copies, which load as the loader (rule 8).
    libc_copies: HashSet<PathBuf>,
    queue: VecDeque<WalkItem<Vec<PathBuf>>>,
}

// One musl object off the walk's queue, with the search path it searches for its names.
struct MuslObject {
    obj_path: PathBuf,
    declared: usize,
    at_start: bool,
    obj: ElfInfo,
    // Its own search path, then each one inherited from the objects above it.
    own: Vec<PathBuf>,
}

impl MuslObject {
    fn obj_dir(&self) -> &Path {
        self.obj_path.parent().unwrap_or(Path::new("/"))
    }

    fn log_search(&self) {
        if self.obj.needed.is_empty() {
            return;
        }
        crate::verbose::line(|| {
            format!(
                "{} searches {} before the system dirs",
                self.obj_path.display(),
                if self.own.is_empty() {
                    "nothing".to_owned()
                } else {
                    dirs_for_display(&self.own)
                }
            )
        });
    }

    // `MuslWalk::object` sets `declared`.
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

    // One object off the queue: its search path, then each name it needs, in order.
    fn object(&mut self, item: WalkItem<Vec<PathBuf>>) -> Result<()> {
        let object = self.search_list(item);
        for (i, name) in object.obj.needed.iter().enumerate() {
            self.needed(&object, i, name)?;
            // Each name leaves one edge.
            if let Some(edge) = self.resolution.edges.last_mut() {
                edge.declared = i < object.declared;
            }
        }
        Ok(())
    }

    // The search path the object searches before the system dirs: its own, then the one it
    // inherits. A path note of its own goes to the resolution's notes.
    fn search_list(&mut self, item: WalkItem<Vec<PathBuf>>) -> MuslObject {
        let WalkItem {
            obj_path,
            found_at,
            obj,
            inherited,
            declared,
            at_start,
        } = item;
        let origin_dir = found_at.parent().unwrap_or(Path::new("/"));
        let root = self.sysroot.root.path();
        let notes = &mut self.resolution.notes;
        let mut own = musl_object_dirs(&obj, &obj_path, origin_dir, root, notes);
        own.extend(inherited);
        let object = MuslObject {
            obj_path,
            declared,
            at_start,
            obj,
            own,
        };
        object.log_search();
        object
    }

    // One name the object needs: answer it as musl does, or find it, then refuse, pin and
    // queue the file it names. `i` is its index in the object's `needed`.
    fn needed(&mut self, object: &MuslObject, i: usize, name: &str) -> Result<()> {
        if self.answered(object, name) {
            return Ok(());
        }
        let root = self.root();
        let walked = self.find(object, name).and_then(|(found, system_dir)| {
            let real = canonical_in(root, &found)?;
            Some((Hit { real, found }, system_dir))
        });
        let declared = i < object.declared;
        let Some((hit, system_dir)) = walked else {
            self.note_miss(object, declared, name);
            return Ok(());
        };
        self.link(name, &hit);
        let loads_at_start = object.at_start && declared;
        if self.already_loaded(object, name, &hit, loads_at_start) {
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
        self.warn_arch(name, &hit, declared);
        self.record(object, name, &hit, system_dir, loads_at_start);
        if let Some(child) = child {
            self.queue_child(object, hit, child, loads_at_start);
        }
        Ok(())
    }

    // A name musl answers with no search, with its edge: the loader itself, or a bare name an
    // object already loaded answers to.
    fn answered(&mut self, object: &MuslObject, name: &str) -> bool {
        if musl_reserved(name) || name == self.interp {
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
    // machine: it fails to load it instead. Measured with musl 1.2.5 on Alpine 3.21.
    // Returns the file found, and the system dir it is in as the image names it, if the
    // system search path found it.
    fn find(&self, object: &MuslObject, name: &str) -> Option<(PathBuf, Option<PathBuf>)> {
        let root = self.root();
        if let Some(hit) = find_lib(name, &object.own, object.obj_dir(), root) {
            return Some((hit, None));
        }
        if !is_bare(name) {
            return None;
        }
        self.system
            .iter()
            .map(|(host, image)| (host.join(name), image))
            .find(|(candidate, _)| exists_in(root, candidate))
            .map(|(candidate, image)| (candidate, Some(image.clone())))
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
        loads_at_start: bool,
    ) -> bool {
        let Hit { real, found } = hit;
        // A file already loaded under another name is that object (rule 7).
        let by_file = file_id(real).and_then(|id| self.loaded.by_file.get(&id));
        if let Some(loaded) = by_file.cloned() {
            if is_bare(name) && loads_at_start {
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

    // A warning when the file is of another arch, which musl will not load.
    fn warn_arch(&mut self, name: &str, hit: &Hit, declared: bool) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        if arch_fits(source, root, &hit.real, root_info) {
            return;
        }
        let effect = arch_effect(declared);
        let warning = format!(
            "`{}` resolved to {}, the first file of that name on the search path, \
             which is a {} library. {} is {}, so musl will not load it and {effect}. \
             Put a {4} copy first on the search path.",
            escape_for_display(name),
            printable(&hit.found),
            arch_of(source, root, &hit.real),
            printable(self.root_path),
            arch_label(root_info.is_64, root_info.machine),
        );
        push_unique(&mut self.resolution.arch_warnings, warning);
    }

    // A name that resolved to a file the walk takes: the names it now answers to, the
    // system dir it came from, its edge and the library.
    fn record(
        &mut self,
        object: &MuslObject,
        name: &str,
        hit: &Hit,
        system_dir: Option<PathBuf>,
        loads_at_start: bool,
    ) {
        let real = &hit.real;
        crate::verbose::line(|| {
            format!(
                "{} needs `{name}`: {}",
                object.obj_path.display(),
                real.display()
            )
        });
        if loads_at_start {
            if is_bare(name) {
                self.loaded
                    .by_name
                    .entry(name.to_owned())
                    .or_insert_with(|| real.clone());
            }
            if let Some(id) = file_id(real) {
                self.loaded
                    .by_file
                    .entry(id)
                    .or_insert_with(|| real.clone());
            }
        }
        if let Some(image) = system_dir {
            if !self.search.system_dirs.contains(&image) {
                self.search.system_dirs.push(image);
            }
        }
        self.resolution
            .edges
            .push(object.found_edge(name, &hit.found, real.clone()));
        self.resolution.libs.push(ResolvedLib {
            soname: name.to_owned(),
            path: real.clone(),
        });
    }

    // Queue a library the walk took, to walk its own names in turn.
    fn queue_child(&mut self, object: &MuslObject, hit: Hit, child: ElfInfo, at_start: bool) {
        self.queue.push_back(WalkItem::child_of(
            hit.real,
            hit.found,
            child,
            object.own.clone(),
            at_start,
        ));
    }
}

// The loader's real path, what it read as, and what was kept of it: the file held open or its
// digest.
type FoundLoader = (PathBuf, ElfInfo, Option<Pin>);

// The loader that PT_INTERP names, with its parsed facts, or `None` when the sysroot lacks it.
// Both backends stage it, so both refuse the same files here.
fn find_loader(
    sysroot: &Sysroot,
    interp: &str,
    root_path: &Path,
    source: &dyn LinkInfoSource,
) -> Result<Option<FoundLoader>> {
    // One path for the read, the messages and the return, with no host re-walk after the
    // in-root walk (TASK-503). The read opens it inside the root, so a link swapped in after
    // the walk cannot lead it to a host file (TASK-558).
    let loader = canonical_in(
        sysroot.root.path(),
        &reroot(sysroot.root.path(), Path::new(interp)),
    );
    let Some(loader) = loader.filter(|loader| loader.exists()) else {
        crate::verbose::line(|| format!("the interpreter {interp} is not in the sysroot"));
        return Ok(None);
    };
    // PT_INTERP is a string out of the packed binary and can name any host file, which
    // would then ship in the image. Stage only a regular file that is an ELF.
    // The stat guards the open: opening a device can act (/dev/ptmx makes a pty, /dev/watchdog
    // arms a reboot). It does not decide: the open's own fstat does, from the one read of the
    // bytes, so a file swapped in after the stat cannot pass, and a FIFO does not block.
    let not_elf = || {
        anyhow::anyhow!(
            "the program interpreter (PT_INTERP) `{}` is not an ELF file: {}. Refusing \
                 it, because that path can name any host file. Rebuild the binary with a \
                 real loader path.",
            escape_for_display(interp),
            printable(&loader)
        )
    };
    if !std::fs::symlink_metadata(&loader).is_ok_and(|meta| meta.is_file()) {
        return Err(not_elf());
    }
    // A corrupt loader fails here, before the walk, so the error is the same whether or
    // not a library lists it as DT_NEEDED.
    let (parsed, pin) = source
        .read_pinned_in(sysroot.root.path(), &loader, true)
        .with_context(|| {
            format!(
                "the program interpreter (PT_INTERP) `{}`",
                escape_for_display(interp)
            )
        })?;
    let Some(info) = parsed else {
        return Err(not_elf());
    };
    // The kernel loads an ET_DYN or an ET_EXEC interpreter. An ELF of another type (a
    // core dump holds a process's memory) is a host file the binary picked.
    if info.e_type != goblin::elf::header::ET_DYN && info.e_type != goblin::elf::header::ET_EXEC {
        bail!(
            "the program interpreter (PT_INTERP) `{}` is {}, which the kernel cannot \
                 load as an interpreter: {}. Refusing it, because that path can name \
                 any host file. Rebuild the binary with a real loader path.",
            escape_for_display(interp),
            elf_type_name(info.e_type),
            printable(&loader)
        );
    }
    crate::verbose::line(|| {
        format!(
            "{} loads through the interpreter {interp}, found at {}",
            root_path.display(),
            loader.display()
        )
    });
    Ok(Some((loader, info, pin)))
}

// A search-path entry that this resolver searches but ld.so does not. Decision-019 keeps the
// search as it is, because the image's ld.so.cache lists the directory and still loads the
// library, so a pack that works today keeps working. The entry only earns a note.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gap {
    owner: PathBuf,
    tag: &'static str,
    entry: String,
    kind: GapKind,
    // For `LibFallback`: the old `$LIB` value this entry was expanded with, then glibc's own.
    lib: Option<(String, String)>,
}

// A soname found through a gap, and why ldconfig would not cache it, if it would not.
type GapLib = (String, Option<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GapKind {
    // A wholly empty RPATH or RUNPATH string, which glibc ignores. It is read here as $ORIGIN.
    Empty,
    // `$ORIGINX`, `$LIB_x` and the like. glibc's `is_dst` takes the name only when no
    // letter, digit or `_` follows it, and keeps the rest literal. It is expanded here.
    Token,
    // ld.so reads a relative entry against the working directory. It is read here against
    // the object's directory.
    Relative,
    // An entry naming `$LIB`, expanded with the old fixed value (`lib64` or `lib`) after
    // glibc's own. ld.so expands `$LIB` to glibc's value only (decision-036, option B).
    LibFallback,
}

impl Gap {
    // `libs` pairs each soname with why ldconfig does not cache it, if it does not.
    fn note(&self, libs: &[GapLib]) -> String {
        let (tag, owner) = (self.tag, printable(&self.owner));
        let cached: Vec<String> = libs
            .iter()
            .filter(|(_, miss)| miss.is_none())
            .map(|(s, _)| format!("`{}`", escape_for_display(s)))
            .collect();
        let loads = if cached.len() == 1 { "loads" } else { "load" };
        let (entry, why) = match self.kind {
            GapKind::Empty => (
                format!("{owner} has an empty {tag} string"),
                "it ignores an empty string".to_string(),
            ),
            GapKind::Token => (
                format!(
                    "{tag} entry `{}` of {owner}",
                    escape_for_display(&self.entry)
                ),
                "it expands `$ORIGIN`, `$LIB` and `$PLATFORM` only when no letter, digit or `_` \
                 follows the name"
                    .to_string(),
            ),
            GapKind::Relative => (
                format!(
                    "{tag} entry `{}` of {owner}",
                    escape_for_display(&self.entry)
                ),
                "it reads a relative entry against the working directory, not the object's \
                 directory"
                    .to_string(),
            ),
            GapKind::LibFallback => {
                let (old, glibc) = self.lib.clone().unwrap_or_default();
                (
                    format!(
                        "{tag} entry `{}` of {owner}, with `$LIB` as `{}`",
                        escape_for_display(&self.entry),
                        escape_for_display(&old)
                    ),
                    format!(
                        "it expands `$LIB` to `{}`, the directory of the host glibc",
                        escape_for_display(&glibc)
                    ),
                )
            }
        };
        let mut note = format!("{entry}: ld.so does not search this entry, because {why}");
        if !cached.is_empty() {
            let _ = write!(
                note,
                ", so {} {loads} only through the image's ld.so.cache",
                cached.join(", ")
            );
        }
        for (soname, miss) in libs {
            if let Some(miss) = miss {
                let _ = write!(
                    note,
                    ". The image's ld.so cannot find `{}` either, because ldconfig does not \
                     cache it under that name: {miss}",
                    escape_for_display(soname)
                );
            }
        }
        note
    }
}

// One `Option<Gap>` per entry of `lib_entries(raw, libs)`, in the same order as `build_dirs`.
fn entry_gaps(
    raw: &[String],
    tag: &'static str,
    owner: &Path,
    root_info: &ElfInfo,
    libs: &[String],
) -> Vec<Option<Gap>> {
    let origin_dir = owner.parent().unwrap_or(Path::new("/"));
    lib_entries(raw, libs)
        .map(|(entry, lib)| {
            let kind = if entry.is_empty() {
                // `search_entries` drops an empty entry of a list, so this is a whole string.
                GapKind::Empty
            } else if holds_unknown_token(entry) {
                GapKind::Token
            } else if !Path::new(&expand_tokens(entry, origin_dir, root_info, lib)).is_absolute() {
                GapKind::Relative
            } else if lib != libs[0] {
                // `lib_entries` gives an entry a second value only when it names `$LIB`.
                GapKind::LibFallback
            } else {
                return None;
            };
            Some(Gap {
                owner: owner.to_path_buf(),
                tag,
                entry: entry.to_owned(),
                kind,
                lib: (kind == GapKind::LibFallback).then(|| (lib.to_owned(), libs[0].clone())),
            })
        })
        .collect()
}

// True when `$ORIGIN`, `$LIB` or `$PLATFORM` is followed by a letter, digit or `_`, which
// `expand_tokens` expands and glibc's `is_dst` (elf/dl-load.c, 2.41) keeps literal.
fn holds_unknown_token(entry: &str) -> bool {
    entry.match_indices('$').any(|(at, _)| {
        ["ORIGIN", "LIB", "PLATFORM"].iter().any(|name| {
            entry[at + 1..].strip_prefix(name).is_some_and(|after| {
                after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        })
    })
}

// The entry a bare `soname` resolved through to `found`, when ld.so would not search it there,
// and that file. A slash soname skips the search list. A hit counts only when neither an entry
// that ld.so does search nor a default directory names the same directory, because then ld.so
// finds the same file.
fn gap_hit<'a>(
    soname: &str,
    found: &Path,
    search: &[PathBuf],
    gaps: &'a [Option<Gap>],
    default_dirs: &[PathBuf],
) -> Option<(&'a Gap, PathBuf)> {
    if !is_bare(soname) {
        return None;
    }
    let at = search.iter().position(|dir| dir.join(soname) == found)?;
    let gap = gaps[at].as_ref()?;
    let dir = &search[at];
    let searched = search
        .iter()
        .zip(gaps)
        .any(|(d, g)| g.is_none() && d == dir)
        || default_dirs.contains(dir);
    (!searched).then(|| (gap, dir.join(soname)))
}

// glibc's own values of `$PLATFORM` on x86_64. On an Intel CPU with the features each one
// needs, `init_cpu_features` (sysdeps/x86/cpu-features.c, 2.26 to 2.41) sets `dl_platform` to
// one of them in place of the kernel's `x86_64`. Decision-018 keeps `x86_64` here, because the
// other copies are optimized builds that not every CPU can run, and staging them grows the
// image. They only earn a hint or a note.
const X86_64_CPU_PLATFORMS: [&str; 2] = ["haswell", "xeon_phi"];

// A search-path entry that names `$PLATFORM` on x86_64, with the directory it names under
// each value in `X86_64_CPU_PLATFORMS`.
#[derive(Debug, Clone)]
struct CpuEntry {
    owner: PathBuf,
    tag: &'static str,
    entry: String,
    dirs: Vec<(&'static str, PathBuf)>,
}

impl CpuEntry {
    fn describe(&self) -> String {
        format!(
            "{} entry `{}` of {}",
            self.tag,
            escape_for_display(&self.entry),
            printable(&self.owner)
        )
    }
}

// One `Option<CpuEntry>` per entry of `lib_entries(raw, libs)`, in the same order as `build_dirs`.
// An entry that ld.so does not search at all is a `Gap` and gets its own note instead. That
// includes an entry expanded with the old `$LIB` value, which ld.so never names.
// `origin_dir` is where `owner` was found, which may be a symlink's directory.
fn cpu_entries(
    raw: &[String],
    tag: &'static str,
    owner: &Path,
    origin_dir: &Path,
    sysroot: &Sysroot,
    root_info: &ElfInfo,
    libs: &[String],
) -> Vec<Option<CpuEntry>> {
    lib_entries(raw, libs)
        .map(|(entry, lib)| {
            let searched = !entry.is_empty()
                && !holds_unknown_token(entry)
                && Path::new(&expand_tokens(entry, origin_dir, root_info, lib)).is_absolute()
                && lib == libs[0];
            (root_info.machine == goblin::elf::header::EM_X86_64
                && names_platform(entry)
                && searched)
                .then(|| CpuEntry {
                    owner: owner.to_path_buf(),
                    tag,
                    entry: entry.to_owned(),
                    dirs: X86_64_CPU_PLATFORMS
                        .iter()
                        .map(|&p| {
                            (
                                p,
                                entry_dir_as(entry, origin_dir, sysroot.root.path(), p, lib),
                            )
                        })
                        .collect(),
                })
        })
        .collect()
}

// One hint for each CPU-specific copy of a missing bare `soname`. `search` and `cpu` are index
// for index, as `dirs` and `gaps` are in a `SearchDirs`.
fn cpu_copy_hints(
    soname: &str,
    search: &[PathBuf],
    cpu: &[Option<CpuEntry>],
    root: &Path,
) -> Vec<String> {
    if !is_bare(soname) {
        return Vec::new();
    }
    let s = escape_for_display(soname);
    search
        .iter()
        .zip(cpu)
        .filter_map(|(dir, entry)| Some((dir, entry.as_ref()?)))
        .flat_map(|(dir, entry)| {
            let s = &s;
            entry
                .dirs
                .iter()
                .filter(|(_, alt)| exists_in(root, &alt.join(soname)))
                .map(move |(name, alt)| {
                    format!(
                        "`{s}` is in {}, which {} names only on an Intel CPU that glibc names \
                         `{name}`. Scratchsmith reads `$PLATFORM` as `x86_64`, as glibc does on \
                         every other x86_64 CPU, so it does not use that copy. Put an `x86_64` \
                         build of `{s}` in {}.",
                        printable(alt),
                        entry.describe(),
                        printable(dir)
                    )
                })
        })
        .collect()
}

// The search list of one object, index for index, for `cpu_copy_note`.
struct CpuReach<'a> {
    search: &'a [PathBuf],
    cpu: &'a [Option<CpuEntry>],
    gaps: &'a [Option<Gap>],
    default_dirs: &'a [PathBuf],
    // The sysroot root: each copy is tested by the walk inside it (`canonical_in`).
    root: &'a Path,
}

// A note when bare `soname` ships from `found` while ld.so, on an Intel CPU that glibc names
// `haswell` or `xeon_phi`, would load another copy through a `$PLATFORM` entry. That search is
// the one ld.so runs on such a CPU: every entry it searches, each `$PLATFORM` read as that name,
// then the default directories. The CPU copy is not staged, so on such a CPU the image's ld.so
// still finds the shipped copy through an entry that names its directory outright, a default
// directory, or its ld.so.cache, if ldconfig caches it under the needed name.
fn cpu_copy_note(
    soname: &str,
    found: &Path,
    reach: &CpuReach,
    source: &dyn LinkInfoSource,
) -> Option<String> {
    if !is_bare(soname) {
        return None;
    }
    let real = canonical_in(reach.root, found)?;
    let searched = || {
        reach
            .search
            .iter()
            .zip(reach.cpu.iter().zip(reach.gaps))
            .filter(|(_, (_, gap))| gap.is_none())
            .map(|(dir, (cpu, _))| (dir, cpu.as_ref()))
    };
    let copies: Vec<(&CpuEntry, &str, PathBuf)> = X86_64_CPU_PLATFORMS
        .iter()
        .enumerate()
        .filter_map(|(i, &name)| {
            let (entry, copy) = searched()
                .map(|(dir, cpu)| match cpu {
                    Some(entry) => (Some(entry), entry.dirs[i].1.join(soname)),
                    None => (None, dir.join(soname)),
                })
                .chain(reach.default_dirs.iter().map(|d| (None, d.join(soname))))
                .find(|(_, copy)| exists_in(reach.root, copy))?;
            // Only a hit through a `$PLATFORM` entry differs by CPU. Any other hit is the same
            // file on every CPU, and a gap there has its own note.
            let entry = entry?;
            (canonical_in(reach.root, &copy).as_ref() != Some(&real)).then_some((entry, name, copy))
        })
        .collect();
    if copies.is_empty() {
        return None;
    }
    let s = escape_for_display(soname);
    let mut note = format!("`{s}` ships from {}", printable(found));
    for (entry, name, copy) in &copies {
        let _ = write!(
            note,
            ". On an Intel CPU that glibc names `{name}`, ld.so reads `$PLATFORM` in {} as \
             `{name}` and loads the copy in {} instead, which the image leaves out",
            entry.describe(),
            printable(copy.parent().unwrap_or(Path::new("/")))
        );
    }
    let shipped_dir = found.parent().unwrap_or(Path::new("/"));
    let direct = searched().any(|(dir, cpu)| cpu.is_none() && dir == shipped_dir)
        || reach.default_dirs.iter().any(|d| d == shipped_dir);
    match cache_miss(soname, found, source, reach.root).filter(|_| !direct) {
        Some(miss) => {
            let _ = write!(
                note,
                ". On such a CPU the image's ld.so cannot find `{s}` at all, because ldconfig does \
                 not cache the shipped copy under that name: {miss}"
            );
        }
        None => note.push_str(". The image loads the shipped copy on every CPU"),
    }
    Some(note)
}

// glibc 2.33 and later search a `glibc-hwcaps/<level>` subdirectory of every directory before the
// directory itself, best level the CPU supports first (`x86-64-v4` to `x86-64-v2` on x86_64,
// `power10` and `power9` on ppc64le, `z16` to `z13` on s390x). Scratchsmith stages the baseline
// copy only: a level copy would tie the image to the build host's CPU (decision-036). So a level
// copy only earns a note or a hint.
const GLIBC_HWCAPS: &str = "glibc-hwcaps";

// What a glibc-hwcaps scan reads with: the binary, to match a copy's arch, and the sysroot root,
// inside which every link is walked (`canonical_in`), so a link out of it lists no host directory.
struct HwcapsAt<'a> {
    source: &'a dyn LinkInfoSource,
    root_info: &'a ElfInfo,
    root: &'a Path,
}

// The level copies of bare `soname` under `dir`, by level name, that fit the binary. Each is the
// name under `dir`, paired with the file it walks to inside the root. Each read is released but
// that of `picked`, the real file the walk takes, which a level copy can link to.
fn hwcaps_copies(
    dir: &Path,
    soname: &str,
    at: &HwcapsAt,
    picked: Option<&Path>,
) -> Vec<(PathBuf, PathBuf)> {
    let hwcaps = dir.join(GLIBC_HWCAPS);
    let Some(Ok(levels)) = canonical_in(at.root, &hwcaps).map(std::fs::read_dir) else {
        return Vec::new();
    };
    let mut copies: Vec<(PathBuf, PathBuf)> = levels
        .filter_map(Result::ok)
        .map(|level| hwcaps.join(level.file_name()).join(soname))
        .filter_map(|copy| Some((canonical_in(at.root, &copy)?, copy)))
        .filter(|(real, _)| {
            let fits = real.is_file() && arch_fits(at.source, at.root, real, at.root_info);
            // Read for a note or a hint only: the walk stages the baseline copy, not this one.
            if Some(real.as_path()) != picked {
                at.source.release(at.root, real);
            }
            fits
        })
        .map(|(real, copy)| (copy, real))
        .collect();
    copies.sort();
    copies
}

// The level names of `copies`, for a message: `x86-64-v3` and `x86-64-v4`.
fn hwcaps_levels(copies: &[(PathBuf, PathBuf)]) -> String {
    let names: Vec<String> = copies
        .iter()
        .filter_map(|(copy, _)| copy.parent()?.file_name())
        .map(|name| format!("`{}`", escape_for_display(&name.to_string_lossy())))
        .collect();
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

// A note when bare `soname` ships from `found` while the host's ld.so, on a CPU that supports a
// glibc-hwcaps level, loads a level copy instead. That copy sits under the first directory ld.so
// searches that holds one, up to and including the shipped copy's own directory.
fn hwcaps_note<'a>(
    soname: &str,
    Hit { real, found }: &Hit,
    searched: impl Iterator<Item = &'a Path>,
    at: &HwcapsAt,
) -> Option<String> {
    if !is_bare(soname) {
        return None;
    }
    let shipped_dir = found.parent().unwrap_or(Path::new("/"));
    let (dir, copies) = searched
        .take_while(|dir| *dir != shipped_dir)
        .map(Path::to_path_buf)
        .chain(std::iter::once(shipped_dir.to_path_buf()))
        .find_map(|dir| {
            let copies: Vec<(PathBuf, PathBuf)> = hwcaps_copies(&dir, soname, at, Some(real))
                .into_iter()
                .filter(|(_, copy_real)| copy_real != real)
                .collect();
            (!copies.is_empty()).then_some((dir, copies))
        })?;
    Some(format!(
        "`{}` ships from {}, its baseline build. On a CPU that supports {}, the host's ld.so \
         loads the copy under {} instead. The image leaves the glibc-hwcaps copies out, so it \
         runs on every CPU of its arch, without their speedup",
        escape_for_display(soname),
        printable(found),
        hwcaps_levels(&copies),
        printable(&dir.join(GLIBC_HWCAPS)),
    ))
}

// One hint for each directory that holds a missing bare `soname` only as glibc-hwcaps copies.
fn hwcaps_hints<'a>(
    soname: &str,
    searched: impl Iterator<Item = &'a Path>,
    source: &dyn LinkInfoSource,
    root_info: &ElfInfo,
    root: &Path,
) -> Vec<String> {
    if !is_bare(soname) {
        return Vec::new();
    }
    let s = escape_for_display(soname);
    let mut hints = Vec::new();
    for dir in searched {
        let at = HwcapsAt {
            source,
            root_info,
            root,
        };
        let copies = hwcaps_copies(dir, soname, &at, None);
        if copies.is_empty() {
            continue;
        }
        push_unique(
            &mut hints,
            format!(
                "`{s}` is in {} only as a copy built for {}, which ld.so loads only on a CPU \
                 that supports it. Scratchsmith stages only a baseline build, so the image runs \
                 on every CPU of its arch. Put a baseline build of `{s}` in {}.",
                printable(&dir.join(GLIBC_HWCAPS)),
                hwcaps_levels(&copies),
                printable(dir)
            ),
        );
    }
    hints
}

// Expand ld.so tokens in a search path against the object that owns it. `$ORIGIN`
// is the owning object's directory — not the top binary's — which is the whole
// point of the token; expanding it wrong is a classic staging bug.
fn expand_tokens(raw: &str, origin_dir: &Path, root: &ElfInfo, lib: &str) -> String {
    expand_tokens_as(raw, origin_dir, root.platform(), lib)
}

// `expand_tokens`, with `platform` as the value of `$PLATFORM`.
fn expand_tokens_as(raw: &str, origin_dir: &Path, platform: &str, lib: &str) -> String {
    let origin = origin_dir.to_string_lossy();
    raw.replace("${ORIGIN}", &origin)
        .replace("$ORIGIN", &origin)
        .replace("${LIB}", lib)
        .replace("$LIB", lib)
        .replace("${PLATFORM}", platform)
        .replace("$PLATFORM", platform)
}

// The values `$LIB` takes, in search order. glibc fixes `$LIB` at build time to the directory
// its libc sits in, without `usr/`: `lib/x86_64-linux-gnu` on Debian, `lib64` on Fedora, `lib`
// on Arch. The libc must match the binary, or a foreign one earlier in the default dirs would
// set the value. The old fixed value follows when it differs, so a library found only there
// still resolves, and it is the only value when the sysroot holds no fitting libc.so.6
// (decision-036, option B).
fn lib_values(sysroot: &Sysroot, root_info: &ElfInfo, source: &dyn LinkInfoSource) -> Vec<String> {
    let fallback = if root_info.is_64 { "lib64" } else { "lib" };
    let root = canonical(sysroot.root.path());
    let glibc = sysroot
        .default_dirs
        .iter()
        .filter_map(|dir| canonical_in(&root, &dir.join("libc.so.6")))
        .find(|libc| libc.is_file() && arch_fits(source, &root, libc, root_info))
        .and_then(|libc| {
            let dir = libc.parent()?.strip_prefix(&root).ok()?.to_path_buf();
            let dir = dir.strip_prefix("usr").unwrap_or(&dir);
            (!dir.as_os_str().is_empty()).then(|| dir.to_string_lossy().into_owned())
        });
    match glibc {
        Some(value) if value != fallback => vec![value, fallback.to_owned()],
        _ => vec![fallback.to_owned()],
    }
}

// `search_entries(raw)`, each with the `$LIB` value to expand it with. An entry that names
// `$LIB` comes once for each of `libs`, in order, and any other entry once.
fn lib_entries<'a>(
    raw: &'a [String],
    libs: &'a [String],
) -> impl Iterator<Item = (&'a str, &'a str)> {
    search_entries(raw).flat_map(move |entry| {
        let names_lib = entry.contains("$LIB") || entry.contains("${LIB}");
        let values = if names_lib { libs } else { &libs[..1] };
        values.iter().map(move |lib| (entry, lib.as_str()))
    })
}

// The entries of RPATH or RUNPATH strings, in order. ld joins several -rpath flags into one
// string, and ld.so splits it on ':' (`decompose_rpath`). An empty entry in a list is the
// working directory at run time to ld.so, which a build cannot know, so it is skipped. A
// string with no ':' stays one entry, exactly as before the split.
fn search_entries(raw: &[String]) -> impl Iterator<Item = &str> {
    raw.iter().flat_map(|list| {
        let is_list = list.contains(':');
        list.split(':')
            .filter(move |entry| !(is_list && entry.is_empty()))
    })
}

// Turn raw RPATH/RUNPATH strings into concrete directories: split them, expand tokens, root
// absolute paths inside the sysroot, and treat anything relative as origin-relative.
fn build_dirs(
    raw: &[String],
    origin_dir: &Path,
    root: &Path,
    root_info: &ElfInfo,
    libs: &[String],
) -> Vec<PathBuf> {
    lib_entries(raw, libs)
        .map(|(entry, lib)| entry_dir(entry, origin_dir, root, root_info, lib))
        .collect()
}

// Each string that holds a ':', read whole as one directory, as 1.x read it. ld.so never
// searches that directory, but the staged ld.so.cache lists every directory a library came
// from, and ldconfig keeps a `:` in a directory name. So a library found only there loads from
// the cache, after RPATH and RUNPATH miss, if ldconfig caches it (`find_cached`). Measured with
// a v1.9.0 image on glibc 2.41.
fn literal_dirs(
    raw: &[String],
    origin_dir: &Path,
    root: &Path,
    root_info: &ElfInfo,
    lib: &str,
) -> Vec<PathBuf> {
    raw.iter()
        .filter(|list| list.contains(':'))
        .map(|list| entry_dir(list, origin_dir, root, root_info, lib))
        .collect()
}

// The first copy of `soname` in a whole-string directory that ld.so finds through the cache.
// glibc 2.41 ldconfig (`search_dir`) caches a file only if its name passes `_dl_is_dso`, and
// keys it by DT_SONAME (the file name only without one), while ld.so looks up the NEEDED name.
// Each copy that fails either rule adds a hint to `not_cached`. A file whose name passes but that
// is not regular, or does not read as an ELF, is kept: the walk refuses it with its own error.
fn find_cached(
    soname: &str,
    dirs: &[PathBuf],
    source: &dyn LinkInfoSource,
    not_cached: &mut Vec<String>,
    root: &Path,
) -> Option<PathBuf> {
    if !is_bare(soname) {
        return None;
    }
    for candidate in dirs.iter().map(|dir| dir.join(soname)) {
        if !exists_in(root, &candidate) {
            continue;
        }
        let Some(why) = cache_miss(soname, &candidate, source, root) else {
            return Some(candidate);
        };
        // ld.so cannot find this copy, so the walk does not take it from this directory.
        source.release(root, &candidate);
        not_cached.push(format!(
            "`{}` is in {}, a directory whose name holds ':'. ld.so splits RPATH and RUNPATH on \
             ':', so only the image's ld.so.cache can find it there, and ldconfig does not cache \
             it under that name: {why}. Move the library to a directory with no ':' in its \
             name, and list that directory in RUNPATH.",
            escape_for_display(soname),
            printable(candidate.parent().unwrap_or(Path::new("/")))
        ));
    }
    None
}

// Why ldconfig would not cache `candidate` under the name `soname`, or `None` when it would.
// A file that is not regular, or does not read as an ELF, counts as cached: the walk refuses
// it with its own error.
fn cache_miss(
    soname: &str,
    candidate: &Path,
    source: &dyn LinkInfoSource,
    root: &Path,
) -> Option<String> {
    // Restates `is_dso` in words; keep the two in step.
    if !is_dso(soname.as_bytes()) {
        return Some(
            "it caches only names that start with `lib` or `ld-` and hold `.so`, or start with \
             `ld.so.` or `ld64.so.`"
                .to_string(),
        );
    }
    #[cfg(test)]
    let _swapped = tests::swap_before("cache_miss");
    // Read through the walk inside the root, so a link out of a sysroot reads no host file.
    let read = canonical_in(root, candidate)
        .filter(|real| real.is_file())
        .map(|real| source.read_regular_in(root, &real));
    match read {
        Some(Ok(Some(ElfInfo {
            soname: Some(own), ..
        }))) if own != soname => Some(format!(
            "it lists the file by its SONAME `{}`",
            escape_for_display(&own)
        )),
        _ => None,
    }
}

// glibc's `_dl_is_dso` (elf/dl-is_dso.h, 2.41): the file names ldconfig puts in the cache.
// Bytes, because `ldcache` feeds it raw directory entries.
pub(crate) fn is_dso(name: &[u8]) -> bool {
    let has_so = name.windows(3).any(|w| w == b".so");
    ((name.starts_with(b"lib") || name.starts_with(b"ld-")) && has_so)
        || name.starts_with(b"ld.so.")
        || name.starts_with(b"ld64.so.")
}

// One search-path entry as a concrete directory.
fn entry_dir(
    entry: &str,
    origin_dir: &Path,
    root: &Path,
    root_info: &ElfInfo,
    lib: &str,
) -> PathBuf {
    entry_dir_as(entry, origin_dir, root, root_info.platform(), lib)
}

// `entry_dir`, with `platform` as the value of `$PLATFORM`.
fn entry_dir_as(entry: &str, origin_dir: &Path, root: &Path, platform: &str, lib: &str) -> PathBuf {
    let from_origin = entry.starts_with("$ORIGIN") || entry.starts_with("${ORIGIN}");
    // For an object under the root, ld.so in a chroot of the root expands `$ORIGIN` to the
    // object's directory as the chroot names it, so the root's own directory is `/`. Expanding
    // the host path instead let `$ORIGIN-x` at the top of `/sr` name the host's `/sr-x`
    // (TASK-364). Expand the chroot name, then put the root back in front.
    if from_origin && !is_host(root) {
        if let Ok(rel) = origin_dir.strip_prefix(root) {
            let chroot_origin = Path::new("/").join(rel);
            let expanded = expand_tokens_as(entry, &chroot_origin, platform, lib);
            let inside = expanded.trim_start_matches('/');
            return root.join(inside);
        }
    }
    let expanded = expand_tokens_as(entry, origin_dir, platform, lib);
    let p = Path::new(&expanded);
    // `origin_dir` is a host path already: under the root for a file found there, or the
    // binary's own directory outside it, which rerooting would send into the root.
    if p.is_absolute() && !from_origin {
        reroot(root, p)
    } else {
        origin_dir.join(p)
    }
}

// Find the first search dir containing `soname`. A soname with a slash is a path,
// not a bare name, and is resolved directly (rerooted / origin-relative).
fn find_lib(soname: &str, search: &[PathBuf], origin_dir: &Path, root: &Path) -> Option<PathBuf> {
    if !is_bare(soname) {
        let candidate = named_path(soname, origin_dir, root);
        return exists_in(root, &candidate).then_some(candidate);
    }
    search
        .iter()
        .map(|dir| dir.join(soname))
        .find(|candidate| exists_in(root, candidate))
}

// The path a soname with a slash names (see `find_lib`).
fn named_path(soname: &str, origin_dir: &Path, root: &Path) -> PathBuf {
    let p = Path::new(soname);
    if p.is_absolute() {
        reroot(root, p)
    } else {
        origin_dir.join(p)
    }
}

// The path glibc's loader opens for a name that starts with `$ORIGIN/` or `${ORIGIN}/`, for an
// object whose origin is `origin_dir`. glibc (2.17 to 2.43) expands each token in a DT_NEEDED or
// dlopen name, and musl (1.2.5) none. A name with a second token is left as it is written.
fn at_origin(name: &str, origin_dir: &Path) -> Option<PathBuf> {
    let rest = name
        .strip_prefix("${ORIGIN}/")
        .or_else(|| name.strip_prefix("$ORIGIN/"))?;
    (!names_token(rest)).then(|| origin_dir.join(rest.trim_start_matches('/')))
}

/// Whether `text` holds `$ORIGIN` or `${ORIGIN}`, also with a name glued to it.
pub(crate) fn names_origin(text: &str) -> bool {
    text.contains("$ORIGIN") || text.contains("${ORIGIN}")
}

/// Whether each `$ORIGIN` of `info` starts its RPATH or RUNPATH entry, or its needed name. Under a
/// `--sysroot` root, the walk expands such a one as a chroot of the root does (`entry_dir_as`,
/// `at_origin`), and any other one to the host directory.
pub(crate) fn origin_only_leads(info: &ElfInfo) -> bool {
    let leads = |entry: &str| {
        entry
            .strip_prefix("${ORIGIN}")
            .or_else(|| entry.strip_prefix("$ORIGIN"))
            .is_some_and(|rest| !names_origin(rest))
    };
    search_entries(&info.rpaths)
        .chain(search_entries(&info.runpaths))
        .all(|entry| !names_origin(entry) || leads(entry))
        && info
            .needed
            .iter()
            .all(|name| !names_origin(name) || at_origin(name, Path::new("/")).is_some())
}

// Whether glibc's loader finds a token to expand in `name`. As in glibc 2.28 and later, an
// unbraced token counts only when no letter, digit or `_` follows.
fn names_token(name: &str) -> bool {
    name.match_indices('$').any(|(at, _)| {
        let after = &name[at + 1..];
        ["ORIGIN", "LIB", "PLATFORM"].iter().any(|token| {
            let braced = after.strip_prefix('{').and_then(|a| a.strip_prefix(token));
            braced.is_some_and(|rest| rest.starts_with('}'))
                || after.strip_prefix(token).is_some_and(|rest| {
                    !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
        })
    })
}

// An --include name for the walk. An absolute path that names no file in the root as it is typed
// can spell the root another way (`--sysroot link --include link/lib/x.so`), so it is spelled
// from `root` when that names one. `exists_in` walks it in the root, so no host file is taken.
fn include_in_root(root: &Path, name: &str) -> String {
    let path = Path::new(name);
    if !path.is_absolute() || exists_in(root, &reroot(root, path)) {
        return name.to_owned();
    }
    under_root(root, path)
        .filter(|inside| exists_in(root, inside))
        .and_then(|inside| Some(inside.to_str()?.to_owned()))
        .unwrap_or_else(|| name.to_owned())
}

/// Whether ld.so looks `name` up on the search path. A name with a `/` is a path, which it
/// opens as named and never searches (glibc's `_dl_map_object`, musl's `load_library`).
pub(crate) fn is_bare(name: &str) -> bool {
    !name.contains('/')
}

/// Whether a search-path entry names `$PLATFORM` or `${PLATFORM}`. A plain substring test, so
/// an entry with a name glued to the token, such as `$PLATFORMx`, counts too. glibc keeps that
/// form literal (see `holds_unknown_token`), so refusing it is a deliberate over-refusal: the
/// pack fails loud instead of guessing.
fn names_platform(entry: &str) -> bool {
    entry.contains("$PLATFORM") || entry.contains("${PLATFORM}")
}

// The file `path` names once its links are walked inside `root` (see `canonical_in`), or
// `None` when it names none. At `/` that is the host's own walk, and `path` is kept as given.
// A caller that reads the file reads the returned path, so the file checked is the file read.
fn real_in(root: &Path, path: &Path) -> Option<PathBuf> {
    let real = if is_host(root) {
        path.to_path_buf()
    } else {
        canonical_in(root, path)?
    };
    real.exists().then_some(real)
}

// Whether `path` names a file once its links are walked inside `root` (see `real_in`).
fn exists_in(root: &Path, path: &Path) -> bool {
    real_in(root, path).is_some()
}

// As `find_lib`, but a bare soname skips a file that `fits` refuses and keeps searching, and
// records it in `skipped`. A name with a `/` is the one file it names, as ld.so takes it.
fn find_fitting(
    soname: &str,
    search: &[PathBuf],
    origin_dir: &Path,
    root: &Path,
    fits: &dyn Fn(&Path) -> bool,
    skipped: &mut Vec<PathBuf>,
) -> Option<PathBuf> {
    if !is_bare(soname) {
        return find_lib(soname, search, origin_dir, root);
    }
    for candidate in search.iter().map(|dir| dir.join(soname)) {
        let Some(real) = real_in(root, &candidate) else {
            continue;
        };
        if fits(&real) {
            return Some(candidate);
        }
        skipped.push(candidate);
    }
    None
}

// True unless `path` is an ELF of another class or machine than `binary`. A file that is not
// an ELF, or cannot be read, fits here, and the checks after the pick report it as before. A
// path that is not a regular file is never opened: a FIFO with no writer blocks the open.
fn arch_fits(source: &dyn LinkInfoSource, root: &Path, path: &Path, binary: &ElfInfo) -> bool {
    #[cfg(test)]
    let _swapped = tests::swap_before("arch_fits");
    if !std::fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
        return true;
    }
    match source.read_regular_in(root, path) {
        Ok(Some(info)) => info.is_64 == binary.is_64 && info.machine == binary.machine,
        _ => true,
    }
}

// Only called on a path that `arch_fits` read and refused, so it is a regular file.
fn arch_of(source: &dyn LinkInfoSource, root: &Path, path: &Path) -> String {
    #[cfg(test)]
    let _swapped = tests::swap_before("arch_of");
    match source.read_regular_in(root, path) {
        Ok(Some(info)) => arch_label(info.is_64, info.machine),
        _ => "different".into(),
    }
}

fn arch_label(is_64: bool, machine: u16) -> String {
    format!(
        "{}-bit {}",
        if is_64 { 64 } else { 32 },
        goblin::elf::header::machine_to_str(machine)
    )
}

// Reroot an absolute path inside the sysroot. Paths already under the root (e.g.
// $ORIGIN results) are left alone so we do not double-root them.
fn reroot(root: &Path, path: &Path) -> PathBuf {
    if is_host(root) || path.starts_with(root) {
        return path.to_path_buf();
    }
    match path.strip_prefix("/") {
        Ok(rel) => root.join(rel),
        Err(_) => path.to_path_buf(),
    }
}

// A list of directories for a `--verbose` line.
fn dirs_for_display(dirs: &[PathBuf]) -> String {
    let shown: Vec<_> = dirs.iter().map(|d| d.display().to_string()).collect();
    shown.join(", ")
}

// A readable name for an ELF `e_type`, for the resolver's refusal messages and the stager's.
pub(crate) fn elf_type_name(e_type: u16) -> String {
    use goblin::elf::header::{ET_CORE, ET_EXEC, ET_REL};
    match e_type {
        ET_EXEC => "an executable (ET_EXEC)".into(),
        ET_CORE => "a core dump (ET_CORE)".into(),
        ET_REL => "an object file (ET_REL)".into(),
        other => format!("an ELF of type {other}"),
    }
}

// Both walks refuse a name out of an ELF (`declared`) that reaches a file that is not a regular
// one, before the read opens it: no library is a FIFO, a device or a socket, and a FIFO with no
// writer blocks the open. An unreadable path is left to the read.
fn refuse_unless_regular(obj: &Path, name: &str, real: &Path, declared: bool) -> Result<()> {
    if declared && std::fs::metadata(real).is_ok_and(|meta| !meta.is_file()) {
        bail!(
            "{} needs `{}`, which resolved to {}, and that is not a regular file. Refusing it, \
             because that name can point at any host file. Rebuild the binary so it names a \
             real library.",
            printable(obj),
            escape_for_display(name),
            printable(real)
        );
    }
    Ok(())
}

// Both walks refuse a name out of an ELF (`declared`) that reached a file the read found is not
// a shared object: a host file the name happened to reach, for example a core dump or a
// credential.
// An --include stays the operator's.
fn refuse_unless_library(
    obj: &Path,
    name: &str,
    real: &Path,
    elf: Option<&ElfInfo>,
    declared: bool,
) -> Result<()> {
    if !declared {
        return Ok(());
    }
    match elf {
        Some(info) if info.e_type != goblin::elf::header::ET_DYN => bail!(
            "{} needs `{}`, which resolved to {}, and that file is {}, not a shared object. \
             Refusing it, because that name can point at any host file. Rebuild the binary so \
             it names a real library.",
            printable(obj),
            escape_for_display(name),
            printable(real),
            elf_type_name(info.e_type)
        ),
        None => bail!(
            "{} needs `{}`, which resolved to {}, and that file is not an ELF. Refusing it, \
             because that name can point at any host file. Rebuild the binary so it names a \
             real library.",
            printable(obj),
            escape_for_display(name),
            printable(real)
        ),
        Some(_) => Ok(()),
    }
}

// What a wrong-arch library costs, for the arch warning of both walks. An --include loads
// later through dlopen, so the image still starts.
fn arch_effect(declared: bool) -> &'static str {
    if declared {
        "the image cannot start"
    } else {
        "the program cannot open it"
    }
}

// Best-effort real path; falls back to the input if canonicalization fails so a
// transient error never silently drops a dependency.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The real path of `path` with `root` taken as `/`, the way a `chroot` into `root` sees it:
/// an absolute link target restarts at `root`, and `..` stops there. A sysroot is a tree the
/// user supplied, so its link values are untrusted: none may lead the walk to a host file.
///
/// With `root` at `/`, or an absolute `path` outside `root`, this is `canonical`, the host's own
/// walk. Under another root it is `None` for a relative `path`, and when a part is missing or
/// the links loop (40 links, the kernel's own limit). The caller takes that as missing: `path` itself may still lead to a
/// host file through a link, so it is never a fallback.
#[must_use]
pub fn canonical_in(root: &Path, path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    const MAX_LINKS: usize = 40;
    if is_host(root) {
        return Some(canonical(path));
    }
    let Ok(rel) = path.strip_prefix(root) else {
        // A relative path names no place in the root, and the host's walk would read it from
        // the working directory (TASK-355). Only an absolute path outside the root is a host
        // file the caller meant.
        return path.is_absolute().then(|| canonical(path));
    };
    let mut todo: Vec<std::ffi::OsString> = rel
        .components()
        .rev()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect();
    let mut done = PathBuf::new();
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            done.pop();
            continue;
        }
        let at = root.join(&done).join(&part);
        let meta = std::fs::symlink_metadata(&at).ok()?;
        if !meta.file_type().is_symlink() {
            done.push(&part);
            continue;
        }
        links += 1;
        let target = std::fs::read_link(&at).ok()?;
        if links > MAX_LINKS {
            return None;
        }
        if target.is_absolute() {
            done = PathBuf::new();
        }
        for c in target.components().rev() {
            match c {
                Component::Normal(n) => todo.push(n.to_os_string()),
                Component::ParentDir => todo.push("..".into()),
                _ => {}
            }
        }
    }
    Some(root.join(done))
}

/// Where a file named on the command line really is, when it may lie under the `--sysroot`
/// root (TASK-331, TASK-339). A path under `root` is walked as [`canonical_in`] walks it, so a
/// link in the root cannot lead to a host file. Any other path, and every path with `root` at
/// `/` (the host), is the host's walk. `None` when it is missing.
#[must_use]
pub fn locate_in(root: &Path, path: &Path) -> Option<PathBuf> {
    match under_root(root, path) {
        Some(abs) => canonical_in(root, &abs),
        None => std::fs::canonicalize(path).ok(),
    }
}

/// [`locate_in`] for a file that must exist, with the error that names it.
///
/// # Errors
///
/// Fails when `path` is missing. Under a `--sysroot` root, [`canonical_in`] follows the links inside
/// the root, so a link whose target is not there, or a link loop, counts as missing.
pub fn locate(root: &Path, path: &Path) -> Result<PathBuf> {
    match under_root(root, path) {
        Some(abs) => canonical_in(root, &abs).ok_or_else(|| {
            anyhow::anyhow!(
                "locating {}: it is not in the --sysroot root, or a link in the root leads \
                 outside it",
                printable(path)
            )
        }),
        None => {
            std::fs::canonicalize(path).with_context(|| format!("locating {}", printable(path)))
        }
    }
}

/// The path the user named for a file under the `--sysroot` root, with its directory walked in
/// the root and its own name kept, for the link back to the binary at the name the user typed.
/// `None` when the path is not under the root, or its directory is not in it.
#[must_use]
pub fn named_in(root: &Path, path: &Path) -> Option<PathBuf> {
    let abs = under_root(root, path)?;
    let name = abs.file_name()?;
    Some(canonical_in(root, abs.parent()?)?.join(name))
}

// `path` made absolute and spelled from `root`, when it lies under a `--sysroot` root other
// than `/`. `root` is canonical, but the path the user typed need not be: a host link on the
// way to the root (`/srv` to `/data`) spells it another way, and that spelling must not take
// the host's walk either. The shortest ancestor whose host walk lands in the root is where
// the root starts, and the rest is walked in the root.
pub(crate) fn under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    // A root that is not absolute (empty, say) holds no absolute path.
    if is_host(root) || !root.is_absolute() {
        return None;
    }
    let abs = std::path::absolute(path).ok()?;
    if abs.starts_with(root) {
        return Some(abs);
    }
    let mut ancestors: Vec<&Path> = abs.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        // A missing ancestor has no deeper one that exists.
        let real = std::fs::canonicalize(ancestor).ok()?;
        if real.starts_with(root) {
            return Some(real.join(abs.strip_prefix(ancestor).ok()?));
        }
    }
    None
}

// The path that the unresolved name of `edge` was read as. `None` when the name says it all: a bare
// name, or an absolute path on the host.
fn read_for_display(edge: &DepEdge, root: &Path) -> Option<String> {
    let name = Path::new(&edge.soname);
    if is_bare(&edge.soname) || (is_host(root) && name.is_absolute()) {
        return None;
    }
    let show = |path: &Path| quoted(&path.to_string_lossy());
    let dir = edge.from.parent().unwrap_or(Path::new("/"));
    let opened = edge.opened.clone();
    let at = opened.unwrap_or_else(|| named_path(&edge.soname, dir, root));
    // Shown as a chroot of the root names it: a link or a `..` in it leads the host elsewhere.
    let in_root = |path: &Path| Some(show(&Path::new("/").join(path.strip_prefix(root).ok()?)));
    let mut read = match in_root(&at).filter(|_| !is_host(root)) {
        Some(mut shown) => {
            // `include_in_root` looks for an absolute --include at a second path.
            let second = (!edge.declared && name.is_absolute())
                .then(|| under_root(root, name))
                .flatten();
            if let Some(second) = second.filter(|second| *second != at) {
                shown.extend(in_root(&second).map(|second| format!(" and {second}")));
            }
            format!("read as {shown} in the --sysroot root {}", show(root))
        }
        None => format!("read as {}", show(&at)),
    };
    // `$ORIGIN` is the directory the object was found in, which can hold only a link to `from`.
    if name.is_relative() && edge.opened.is_none() {
        let _ = write!(read, ", from the directory of {}", show(&edge.from));
    }
    Some(read)
}

/// Append `item` to `v` unless already present. A parent can list a soname twice.
pub(crate) fn push_unique(v: &mut Vec<String>, item: String) {
    if !v.contains(&item) {
        v.push(item);
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests {
    use super::*;
    use crate::display::breaks_a_line;
    use crate::test_support::{dso_bytes, required};

    // TASK-482. Only `/` is the host: a canonical directory is a sysroot, and a resolution
    // with none set reads the host.
    #[test]
    fn only_slash_is_the_host_root() {
        assert!(Root::host().is_host());
        assert!(Root::new("/").is_host());
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        assert!(!Root::new(&dir).is_host());
        assert!(!Sysroot::new(&dir).root().is_host());
        let host = Resolution::default();
        assert!(host.sysroot.is_host());
        assert_eq!(host.root(), Path::new("/"));
    }

    thread_local! {
        // TASK-563: a swap of a directory for a link, armed for one helper's read.
        static SWAP_AT: std::cell::RefCell<Option<(&'static str, PathBuf, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
    }

    thread_local! {
        // TASK-563: the swap a test hook makes: the directory, and the value of the link that
        // replaces it. Set by the pack and stager tests, and read by `swap_once`.
        pub(crate) static SWAP: std::cell::RefCell<Option<(PathBuf, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
    }

    // Swap `dir` for a link to `link`, keeping `dir` beside it as `<dir>.walked`.
    pub(crate) fn swap_dir(dir: &Path, link: &Path) {
        fs::rename(dir, dir.with_extension("walked")).unwrap();
        std::os::unix::fs::symlink(link, dir).unwrap();
    }

    // A hook that makes the swap `SWAP` holds, once.
    pub(crate) fn swap_once(_: &Path) {
        if let Some((dir, link)) = SWAP.with(|swap| swap.borrow_mut().take()) {
            swap_dir(&dir, &link);
        }
    }

    // Called in `cache_miss` (after its name check), `arch_fits` and `arch_of`, before their
    // read. The helper's caller already walked the path, so the swap lands between that walk
    // and the helper's read. It is undone when the helper returns, so the rest of the walk sees
    // the root as it was.
    pub(super) fn swap_before(at: &str) -> Option<Unswap> {
        let (_, dir, link) = SWAP_AT.with(|s| s.borrow_mut().take_if(|(name, ..)| *name == at))?;
        swap_dir(&dir, &link);
        Some(Unswap(dir))
    }

    pub(super) struct Unswap(PathBuf);

    impl Drop for Unswap {
        fn drop(&mut self) {
            // While a panic unwinds, a second one would abort the test and hide the first.
            if std::thread::panicking() {
                return;
            }
            fs::remove_file(&self.0).unwrap();
            fs::rename(self.0.with_extension("walked"), &self.0).unwrap();
        }
    }

    #[test]
    fn push_unique_drops_repeats() {
        let mut v = Vec::new();
        push_unique(&mut v, "a".into());
        push_unique(&mut v, "b".into());
        push_unique(&mut v, "a".into());
        assert_eq!(v, vec!["a".to_string(), "b".to_string()]);
    }

    // TASK-589. A test that panics with a swap in place shows its own panic: the undo, which
    // would fail too, does not panic a second time and abort the run.
    #[test]
    fn an_unswap_during_a_panic_keeps_the_first_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("never-swapped");
        let caught = std::panic::catch_unwind(|| {
            let _undo = Unswap(gone);
            panic!("the test's own failure");
        });
        let payload = caught.unwrap_err();
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"the test's own failure")
        );
    }

    // TASK-563: scripted facts by host path, each read walked in the root it is given. A read
    // through a swapped directory finds nothing in the root but the host's file on the host.
    struct InRoot(HashMap<PathBuf, ElfInfo>);

    impl InRoot {
        fn lookup(&self, root: &Path, path: &Path) -> Option<ElfInfo> {
            canonical_in(root, path).and_then(|real| self.0.get(&real).cloned())
        }
    }

    impl LinkInfoSource for InRoot {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            Ok(self.lookup(Path::new("/"), path))
        }

        fn read_pinned_in(
            &self,
            root: &Path,
            path: &Path,
            _regular_only: bool,
        ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
            Ok((self.lookup(root, path), None))
        }

        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            Ok(self.lookup(root, path))
        }
    }

    // Resolve `exe` in `root` with `at` armed to swap `dir` for a link to `host`.
    fn resolve_swapped(
        exe: &Path,
        root: &Path,
        infos: &[(PathBuf, ElfInfo)],
        swap: Option<(&'static str, PathBuf, PathBuf)>,
    ) -> Resolution {
        SWAP_AT.with(|s| *s.borrow_mut() = swap);
        let source = InRoot(infos.iter().cloned().collect());
        let res = resolve_with(exe, &Sysroot::new(root), &[], &source).unwrap();
        let unused = SWAP_AT.with(|s| s.borrow_mut().take());
        assert!(unused.is_none(), "the swap never ran: {unused:?}");
        res
    }

    // A 64-bit aarch64 library: what the host's copy reads as in the swap tests.
    fn elf_aarch64() -> ElfInfo {
        let mut info = elf(&[], &[], &[], None);
        info.machine = goblin::elf::header::EM_AARCH64;
        info
    }

    // TASK-427 (criterion 1): each copy limit takes exactly its limit and refuses one more.
    #[test]
    fn the_copy_limits_take_exactly_their_limit() {
        Copied::check_len("DT_NEEDED", &"a".repeat(NAME_MAX)).unwrap();
        let err = Copied::check_len("DT_NEEDED", &"a".repeat(NAME_MAX + 1)).unwrap_err();
        assert!(err.to_string().contains("over the limit of 4096"), "{err}");

        let mut copied = Copied::default();
        copied
            .count("DT_NEEDED", &"a".repeat(COPIED_BYTES_MAX))
            .unwrap();
        let err = copied.count("DT_NEEDED", "a").unwrap_err();
        assert!(err.is::<CopyLimit>(), "{err}");

        let mut copied = Copied::default();
        for _ in 0..COPIED_NAMES_MAX {
            copied.count("DT_NEEDED", "").unwrap();
        }
        let err = copied.count("DT_NEEDED", "").unwrap_err();
        assert!(err.is::<CopyLimit>(), "{err}");
    }

    // TASK-424: a 64-bit ELF with one PT_LOAD of `flags` over `payload` and, when `section`
    // is set, a `.go.buildinfo` section of that type over it too. `payload` sits at file
    // offset 0x200 and at address `addr`, so an `addr` off a 16-byte boundary moves where
    // Go's aligned search starts.
    pub(crate) fn go_elf(payload: &[u8], addr: u64, flags: u32, section: Option<u32>) -> Vec<u8> {
        let word = |b: &mut Vec<u8>, v: u64, n: usize| b.extend(&v.to_le_bytes()[..n]);
        let data_at = 0x200u64;
        let shstrtab = b"\0.go.buildinfo\0.shstrtab\0";
        let shstr_at = data_at + payload.len() as u64;
        let sh_at = (shstr_at + shstrtab.len() as u64).next_multiple_of(8);
        let shnum = if section.is_some() { 3 } else { 0 };
        let mut b = b"\x7fELF\x02\x01\x01".to_vec();
        b.resize(16, 0);
        word(&mut b, 2, 2); // ET_EXEC
        word(&mut b, 62, 2); // EM_X86_64
        word(&mut b, 1, 4);
        word(&mut b, 0, 8); // e_entry
        word(&mut b, 64, 8); // e_phoff
        word(&mut b, if shnum > 0 { sh_at } else { 0 }, 8);
        word(&mut b, 0, 4);
        for half in [64, 56, 1, 64, shnum, if shnum > 0 { 2 } else { 0 }] {
            word(&mut b, half, 2);
        }
        word(&mut b, 1, 4); // PT_LOAD
        word(&mut b, u64::from(flags), 4);
        for v in [
            data_at,
            addr,
            addr,
            payload.len() as u64,
            payload.len() as u64,
            16,
        ] {
            word(&mut b, v, 8);
        }
        b.resize(usize::try_from(data_at).unwrap(), 0);
        b.extend(payload);
        b.extend(shstrtab);
        b.resize(usize::try_from(sh_at).unwrap(), 0);
        if let Some(kind) = section {
            b.extend([0u8; 64]);
            // name, type, flags, addr, offset, size, link, info, addralign, entsize
            word(&mut b, 1, 4);
            word(&mut b, u64::from(kind), 4);
            for v in [3, addr, data_at, payload.len() as u64] {
                word(&mut b, v, 8);
            }
            word(&mut b, 0, 8);
            for v in [16, 0] {
                word(&mut b, v, 8);
            }
            word(&mut b, 15, 4);
            word(&mut b, 3, 4); // SHT_STRTAB
            for v in [0, 0, shstr_at, shstrtab.len() as u64] {
                word(&mut b, v, 8);
            }
            word(&mut b, 0, 8);
            for v in [1, 0] {
                word(&mut b, v, 8);
            }
        }
        b
    }

    // `len` bytes with Go's magic at `at`.
    pub(crate) fn go_payload(len: usize, at: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        let magic = b"\xff Go buildinf:";
        p[at..at + magic.len()].copy_from_slice(magic);
        p
    }

    // TASK-425: a file takes a slot only while fewer than the cap are held, and gives it back
    // when it closes. A count of the test's own, so other tests' pins do not race it.
    #[test]
    fn a_pin_takes_a_slot_under_the_cap_and_gives_it_back_on_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static LIVE: AtomicUsize = AtomicUsize::new(0);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lib.so");
        fs::write(&path, b"\x7fELF").unwrap();
        let open = || {
            let file = fs::File::open(&path).unwrap();
            let read = ReadStamp::new(4, &file.metadata().unwrap());
            (file, read)
        };
        let first = PinnedFile::hold_in(&LIVE, open(), 2).expect("a slot is free");
        let second = PinnedFile::hold_in(&LIVE, open(), 2).expect("a slot is free");
        assert_eq!(LIVE.load(Ordering::Acquire), 2);
        assert!(
            PinnedFile::hold_in(&LIVE, open(), 2).is_none(),
            "a third file is held past a cap of 2"
        );
        assert_eq!(LIVE.load(Ordering::Acquire), 2);
        drop(first);
        assert_eq!(LIVE.load(Ordering::Acquire), 1);
        let third = PinnedFile::hold_in(&LIVE, open(), 2).expect("the closed file's slot is free");
        drop((second, third));
        assert_eq!(LIVE.load(Ordering::Acquire), 0);
    }

    // TASK-425: `merge` takes every file the other set holds and, on the same path, keeps the
    // first one kept, as `insert` does.
    #[test]
    fn merging_pins_takes_the_union_and_keeps_the_first() {
        let [a, b, c] = ["/lib/a.so", "/lib/b.so", "/lib/c.so"].map(PathBuf::from);
        let mut ours = Pins::default();
        assert!(ours.is_empty());
        assert_eq!(ours.len(), 0);
        ours.insert(a.clone(), Some(Pin::Digest([1; 32])));
        ours.insert(b.clone(), Some(Pin::Digest([2; 32])));
        assert!(!ours.is_empty());
        assert_eq!(ours.len(), 2);
        let mut theirs = Pins::default();
        theirs.insert(b.clone(), Some(Pin::Digest([3; 32])));
        theirs.insert(c.clone(), Some(Pin::Digest([4; 32])));
        ours.merge(theirs);
        assert_eq!(ours.len(), 3);
        assert_eq!(ours.digest(&a), Some(&[1; 32]));
        assert_eq!(ours.digest(&b), Some(&[2; 32]));
        assert_eq!(ours.digest(&c), Some(&[4; 32]));
    }

    // TASK-425: what a resolution holds open is no fact about the binary, so two resolutions
    // of it compare equal whatever their pins hold.
    #[test]
    fn two_resolutions_compare_equal_whatever_their_pins_hold() {
        let plain = Resolution::default();
        let mut pinned = plain.clone();
        pinned
            .pins
            .insert(PathBuf::from("/lib/libc.so.6"), Some(Pin::Digest([0; 32])));
        assert_eq!(plain, pinned);
    }

    // TASK-425: the glibc walk keeps the ELF type of a library the binary named and of an
    // `--include`d ELF alike, so the stager checks each copy (TASK-370, TASK-405).
    #[test]
    fn a_declared_library_and_an_include_keep_their_elf_type() {
        use goblin::elf::header::{ET_DYN, ET_EXEC};
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let dep = root.join("app/lib/libdep.so.1");
        let plug = root.join("plug/plugin.so");
        for p in [&exe, &dep, &plug] {
            touch(p);
        }
        let mut plugin = elf(&[], &[], &[], None);
        plugin.e_type = ET_EXEC;
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libdep.so.1"], &[], &["$ORIGIN/lib"], None),
            ),
            (canonical(&dep), elf(&[], &[], &[], None)),
            (canonical(&plug), plugin),
        ]);
        let include = plug.display().to_string();
        let res = resolve_with(
            &exe,
            &Sysroot::new(root),
            std::slice::from_ref(&include),
            &MapSource { infos },
        )
        .unwrap();
        assert_eq!(res.elf_types.get(&canonical(&dep)), Some(&ET_DYN));
        assert_eq!(res.elf_types.get(&canonical(&plug)), Some(&ET_EXEC));
    }

    #[test]
    fn go_build_info_is_read_from_a_section_unless_it_holds_no_bytes() {
        use goblin::elf::section_header::{SHT_NOBITS, SHT_PROGBITS};
        let payload = go_payload(64, 16);
        // The section is searched, whatever the PT_LOAD's flags say.
        assert!(has_go_build_info(&go_elf(
            &payload,
            0x1000,
            4,
            Some(SHT_PROGBITS)
        )));
        // A NOBITS section holds no file bytes, so the magic under it does not count, and
        // Go does not fall back to the PT_LOAD when the section is there.
        assert!(!has_go_build_info(&go_elf(
            &payload,
            0x1000,
            6,
            Some(SHT_NOBITS)
        )));
    }

    #[test]
    fn go_build_info_without_a_section_is_in_a_writable_data_pt_load_only() {
        use goblin::elf::program_header::{PF_R, PF_W, PF_X};
        let payload = go_payload(64, 16);
        let found = |flags| has_go_build_info(&go_elf(&payload, 0x1000, flags, None));
        assert!(found(PF_R | PF_W));
        assert!(!found(PF_R | PF_W | PF_X), "executable");
        assert!(!found(PF_R), "read-only");
    }

    #[test]
    fn go_build_info_needs_its_whole_header_past_an_aligned_magic() {
        use goblin::elf::section_header::SHT_PROGBITS;
        // The address sits 8 bytes before a 16-byte boundary, so the search starts 8 bytes in
        // and the fourth chunk (i = 3) begins 56 bytes into the section.
        let at = 8 + 3 * 16;
        let found =
            |len| has_go_build_info(&go_elf(&go_payload(len, at), 0x1008, 4, Some(SHT_PROGBITS)));
        assert!(found(at + 32), "a whole 32-byte header after the magic");
        assert!(!found(at + 31), "one byte short of the header");
        assert!(!found(at + 16), "half the header");
    }

    #[test]
    fn a_host_path_you_typed_is_escaped_when_it_cannot_be_located() {
        // With no --sysroot the path is the host's, and its error escapes it like a root's.
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("John's\napp");
        let err = format!("{:#}", locate(Path::new("/"), &missing).unwrap_err());
        assert!(
            err.contains("locating ") && err.contains("John\\'s\\napp"),
            "{err}"
        );
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn a_file_past_the_cap_is_kept_by_its_digest() {
        // TASK-410. With no slot free the file closes and its bytes' SHA-256 is kept.
        let exe = std::env::current_exe().unwrap();
        let bytes = std::fs::read(&exe).unwrap();
        let held = || {
            let file = std::fs::File::open(&exe).unwrap();
            let read = ReadStamp::new(bytes.len() as u64, &file.metadata().unwrap());
            (file, read)
        };
        match keep(held(), &bytes, 0) {
            Pin::Digest(digest) => assert_eq!(digest, sha256(&bytes)),
            Pin::Open(_) => panic!("a file past the cap is held open"),
        }
        assert!(matches!(keep(held(), &bytes, usize::MAX), Pin::Open(_)));
        let mut pins = Pins::default();
        pins.insert(exe.clone(), Some(Pin::Digest(sha256(&bytes))));
        assert!(pins.get(&exe).is_none(), "a digest is no file to copy from");
        assert_eq!(pins.digest(&exe), Some(&sha256(&bytes)));
    }

    // TASK-456. `read` keeps nothing, so with every slot taken it hashes nothing either.
    #[test]
    fn a_plain_read_takes_no_digest_when_every_pin_slot_is_full() {
        let exe = std::env::current_exe().unwrap();
        PIN_CAP.with(|c| c.set(Some(0)));
        DIGESTS.with(|n| n.set(0));
        let info = GoblinSource.read(&exe).unwrap();
        let info_in = GoblinSource.read_in(Path::new("/"), &exe).unwrap();
        let digests = DIGESTS.with(std::cell::Cell::get);
        // The counter can count: a pinned read past the cap takes a digest.
        let (_, pin) = GoblinSource.read_pinned(&exe).unwrap();
        let pinned_digests = DIGESTS.with(std::cell::Cell::get);
        PIN_CAP.with(|c| c.set(None));
        assert!(info.is_some() && info_in.is_some());
        assert_eq!(digests, 0, "a plain read hashed the file");
        assert!(matches!(pin, Some(Pin::Digest(_))));
        assert_eq!(pinned_digests, 1);
    }

    #[test]
    fn a_glibc_release_is_two_or_three_numbers_and_nothing_else() {
        assert_eq!(glibc_release("GLIBC_2.34"), Some(vec![2, 34]));
        assert_eq!(glibc_release("GLIBC_2.3.4"), Some(vec![2, 3, 4]));
        for name in [
            "GLIBC_PRIVATE",
            "GLIBC_ABI_DT_RELR",
            "GLIBC_2",
            "GLIBC_2.3.4.5",
            "GLIBC_2.+3",
            "GLIBC_2..3",
            "GLIBCXX_3.4.30",
            "2.34",
        ] {
            assert_eq!(glibc_release(name), None, "{name}");
        }
        // Ordered as numbers, not as text: 2.10 is newer than 2.9.
        assert!(glibc_release("GLIBC_2.10") > glibc_release("GLIBC_2.9"));
    }

    #[test]
    fn symbol_versions_read_what_a_real_binary_needs_and_its_libc_defines() {
        let id = required!(std::fs::read("/usr/bin/id").ok(), "no /usr/bin/id to read");
        let needed = symbol_versions(&id).unwrap().needed;
        assert!(
            needed
                .iter()
                .any(|(file, v)| file == "libc.so.6" && glibc_release(v).is_some()),
            "{needed:?}"
        );
        // The libc it runs against defines every GLIBC_ version it needs from libc.so.6.
        let resolution = resolve(Path::new("/usr/bin/id"), &Sysroot::new("/")).unwrap();
        let libc = resolution
            .libs
            .iter()
            .find(|lib| lib.soname == "libc.so.6")
            .expect("id links libc.so.6");
        let defined = symbol_versions(&std::fs::read(&libc.path).unwrap())
            .unwrap()
            .defined;
        for (file, version) in &needed {
            if file == "libc.so.6" {
                assert!(defined.contains(version), "{version} not in {defined:?}");
            }
        }
        // Not an ELF: an error, and no panic.
        assert!(symbol_versions(b"not an elf").is_err());
    }

    #[test]
    fn no_interpreter_and_no_needed_is_static() {
        assert_eq!(elf(&[], &[], &[], None).linking(), Linking::Static);
    }

    #[test]
    fn an_interpreter_means_dynamic() {
        assert_eq!(
            elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")).linking(),
            Linking::Dynamic
        );
    }

    #[test]
    fn needed_libs_mean_dynamic_even_without_an_interpreter() {
        // A shared object has DT_NEEDED but no PT_INTERP; it still needs resolution.
        assert_eq!(
            elf(&["libc.so.6"], &[], &[], None).linking(),
            Linking::Dynamic
        );
    }

    // A 64-bit ET_DYN ELF whose dynamic section holds `needed` DT_NEEDED entries, every one
    // naming the same string of `len` bytes.
    fn elf_naming_one_string(needed: usize, len: usize) -> Vec<u8> {
        elf_with_entries(1, needed, &"a".repeat(len)) // DT_NEEDED
    }

    // A shared object whose DT_SONAME is `soname`, the same on every host.
    fn dso_named(soname: &str) -> Vec<u8> {
        elf_with_entries(14, 1, soname) // DT_SONAME
    }

    // An ELF whose `count` dynamic entries of `tag` all name the one string `name`.
    fn elf_with_entries(tag: u64, count: usize, name: &str) -> Vec<u8> {
        let mut strtab = vec![0u8];
        strtab.extend(name.as_bytes());
        strtab.push(0);
        // All at string offset 1.
        let entries = std::iter::repeat_n((tag, 1), count);
        dso_bytes(goblin::elf::header::EM_X86_64, entries, strtab)
    }

    #[test]
    fn an_elf_whose_entries_share_one_long_string_is_refused() {
        // TASK-367 (F71): each DT_NEEDED entry was copied, so memory grew with entries x length.
        let fine = parse_elf_info(&elf_naming_one_string(3, 16)).unwrap();
        assert_eq!(fine.needed, vec!["a".repeat(16); 3]);
        // A name longer than PATH_MAX.
        let err = parse_elf_info(&elf_naming_one_string(1, NAME_MAX + 1)).unwrap_err();
        assert!(
            format!("{err:#}").contains("DT_NEEDED entry is 4097 bytes"),
            "{err:#}"
        );
        // Names within the length limit that add up past the byte budget: a 1 MiB file that
        // would copy 1 GiB.
        let bytes = elf_naming_one_string(4096, NAME_MAX);
        let err = parse_elf_info(&bytes).unwrap_err();
        assert!(format!("{err:#}").contains("over the limit of"), "{err:#}");
        // And past the count, with empty names.
        let err = parse_elf_info(&elf_naming_one_string(COPIED_NAMES_MAX + 1, 0)).unwrap_err();
        assert!(format!("{err:#}").contains("65536 names"), "{err:#}");
    }

    #[test]
    fn a_search_path_list_is_bounded_per_entry_not_as_a_whole() {
        // ld.so splits DT_RPATH and DT_RUNPATH on ':' and limits no whole list, so a build with
        // one -rpath per dependency can hold a list past PATH_MAX. Only an entry is a path.
        let entry = format!("/nix/store/{}-dep/lib", "a".repeat(32));
        let long_list = vec![entry; 200].join(":");
        assert!(long_list.len() > NAME_MAX);
        for tag in [15, 29] {
            // DT_RPATH, DT_RUNPATH
            let info = parse_elf_info(&elf_with_entries(tag, 1, &long_list)).unwrap();
            let lists = if tag == 15 {
                info.rpaths
            } else {
                info.runpaths
            };
            assert_eq!(lists, vec![long_list.clone()]);
        }
        // One entry of the list past PATH_MAX is refused, as a name is.
        let list = format!("/lib:{}", "a".repeat(NAME_MAX + 1));
        let err = parse_elf_info(&elf_with_entries(29, 1, &list)).unwrap_err();
        assert!(err.is::<CopyLimit>(), "{err:#}");
        assert!(
            format!("{err:#}").contains("DT_RUNPATH entry is 4097 bytes"),
            "{err:#}"
        );
    }

    #[test]
    fn rpath_and_runpath_are_kept_distinct() {
        // One ELF with both tags, each naming its own string.
        let strtab = b"\0/opt/rpath\0/opt/runpath\0".to_vec();
        let entries = [(15, 1), (29, 12)]; // DT_RPATH, DT_RUNPATH
        let bytes = dso_bytes(goblin::elf::header::EM_X86_64, entries, strtab);
        let info = parse_elf_info(&bytes).unwrap();
        assert_eq!(info.rpaths, vec!["/opt/rpath".to_string()]);
        assert_eq!(info.runpaths, vec!["/opt/runpath".to_string()]);
    }

    #[test]
    fn an_elf_past_the_copy_limits_is_not_called_damaged() {
        // The file is intact, so asking for a rebuild or a reinstall would give the same refusal.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("app");
        fs::write(&path, elf_naming_one_string(1, NAME_MAX + 1)).unwrap();
        for err in [
            read_elf_info(&path).unwrap_err(),
            GoblinSource.read(&path).unwrap_err(),
        ] {
            let text = format!("{err:#}");
            assert!(err.is::<CopyLimit>(), "{text}");
            assert!(!err.is::<UnparsableElf>(), "{text}");
            assert!(
                text.contains("not damage") && !text.contains("corrupt"),
                "{text}"
            );
        }
    }

    #[test]
    fn symbol_versions_stops_at_the_copy_budget() {
        // TASK-368 (F72): every version-need entry can point at one shared chain of aux
        // entries, so pairs grow with needs x aux, and each pair copied the file name again.
        let id = fs::read("/usr/bin/id").ok();
        let mut bytes = required!(id, "no /usr/bin/id to build the ELF from");
        let elf = goblin::elf::Elf::parse(&bytes).unwrap();
        let verneed = goblin::elf::section_header::SHT_GNU_VERNEED;
        let at = elf
            .section_headers
            .iter()
            .position(|h| h.sh_type == verneed)
            .filter(|_| elf.is_64 && elf.little_endian);
        let why = "/usr/bin/id is not a 64-bit little-endian ELF with version needs";
        let at = required!(at, why);
        let sh = &elf.section_headers[at];
        let header =
            usize::try_from(elf.header.e_shoff).unwrap() + at * usize::from(elf.header.e_shentsize);
        let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        // The first need's file name and its first version's name, as dynstr offsets.
        let first = usize::try_from(sh.sh_offset).unwrap();
        let file = word(&bytes, first + 4);
        let version = word(&bytes, first + word(&bytes, first + 8) as usize + 8);
        drop(elf);
        assert_ne!(
            symbol_versions(&bytes).unwrap().needed,
            [] as [(String, String); 0]
        );

        // Append 300 needs that each walk one chain of 300 aux entries: 90000 pairs.
        let (needs, auxes) = (300usize, 300usize);
        let start = bytes.len();
        let chain = start + needs * 16;
        for n in 0..needs {
            let here = start + n * 16;
            bytes.extend(1u16.to_le_bytes()); // vn_version
            bytes.extend(u16::try_from(auxes).unwrap().to_le_bytes()); // vn_cnt
            bytes.extend(file.to_le_bytes()); // vn_file
            bytes.extend(u32::try_from(chain - here).unwrap().to_le_bytes()); // vn_aux
            bytes.extend((if n + 1 < needs { 16u32 } else { 0 }).to_le_bytes());
            // vn_next
        }
        for a in 0..auxes {
            bytes.extend([0u8; 8]); // vna_hash, vna_flags, vna_other
            bytes.extend(version.to_le_bytes()); // vna_name
            bytes.extend((if a + 1 < auxes { 16u32 } else { 0 }).to_le_bytes());
            // vna_next
        }
        let size = (bytes.len() - start) as u64;
        // Elf64_Shdr: sh_offset at 24, sh_size at 32, sh_info at 44.
        bytes[header + 24..header + 32].copy_from_slice(&(start as u64).to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&size.to_le_bytes());
        bytes[header + 44..header + 48]
            .copy_from_slice(&u32::try_from(needs).unwrap().to_le_bytes());
        let err = symbol_versions(&bytes).unwrap_err();
        assert!(format!("{err:#}").contains("over the limit of"), "{err:#}");
        // TASK-582: the walk's read of such a library keeps its facts and reads no versions.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lib");
        fs::write(&path, &bytes).unwrap();
        let read = GoblinSource
            .read_object_in(Path::new("/"), &path, true)
            .unwrap();
        assert!(read.info.is_some(), "{read:?}");
        assert_eq!(read.versions, SymbolVersions::default());
    }

    #[test]
    fn non_elf_bytes_are_rejected() {
        let err = parse_elf_info(b"not an elf at all").unwrap_err();
        assert!(err.to_string().contains("ELF"));
    }

    #[test]
    fn musl_is_detected_and_names_its_libc() {
        let musl = elf(&["libc.so"], &[], &[], Some("/lib/ld-musl-x86_64.so.1"));
        assert!(musl.is_musl());
        assert_eq!(musl.uses_libc(), Some(Libc::Musl));
        assert_eq!(elf(&[], &[], &[], None).uses_libc(), None);
        assert_eq!(Libc::Musl.to_string(), "musl");
        assert_eq!(serde_json::to_string(&Libc::Glibc).unwrap(), "\"glibc\"");
    }

    #[test]
    fn the_musl_loader_refusal_escapes_the_interpreter() {
        // PT_INTERP is a raw string out of the packed binary, and main prints this error to
        // the terminal. A newline, a terminal escape, a line separator or a bidi isolate in it
        // must not let the binary forge a line of scratchsmith's own output.
        let mut forged = elf(
            &[],
            &[],
            &[],
            Some("/lib/ld-musl\nerror: forged\r\x1b[2J\u{2028}\u{2067}"),
        );
        forged.is_64 = true;
        forged.machine = goblin::elf::header::EM_X86_64;
        let err = format!(
            "{:#}",
            ensure_packable_musl(Path::new("/app"), &forged).unwrap_err()
        );
        assert!(!err.chars().any(breaks_a_line), "{err:?}");
        assert!(err.contains("which does not have the form"), "{err}");
    }

    #[test]
    fn glibc_is_accepted() {
        let glibc = elf(
            &["libc.so.6"],
            &[],
            &[],
            Some("/lib64/ld-linux-x86-64.so.2"),
        );
        assert!(!glibc.is_musl());
        assert_eq!(glibc.uses_libc(), Some(Libc::Glibc));
    }

    // --- ld.so search-order emulation ------------------------------------------
    // These drive the search logic through a scripted dependency graph so we can
    // exercise RPATH/RUNPATH/$ORIGIN precisely without building real ELF files.

    use std::collections::HashMap;
    use std::fs;

    struct MapSource {
        infos: HashMap<PathBuf, ElfInfo>,
    }

    impl LinkInfoSource for MapSource {
        // A path with no scripted entry is a LEAF, not a read failure. That is what these
        // fixtures always meant; it used to be spelled as an `Err` that the resolver swallowed.
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            Ok(self.infos.get(&canonical(path)).cloned())
        }
    }

    fn elf(needed: &[&str], rpaths: &[&str], runpaths: &[&str], interp: Option<&str>) -> ElfInfo {
        ElfInfo {
            interpreter: interp.map(str::to_owned),
            needed: needed.iter().map(ToString::to_string).collect(),
            rpaths: rpaths.iter().map(ToString::to_string).collect(),
            runpaths: runpaths.iter().map(ToString::to_string).collect(),
            soname: None,
            is_64: true,
            machine: goblin::elf::header::EM_X86_64,
            uses_dlopen: false,
            e_type: goblin::elf::header::ET_DYN,
            libc: None,
        }
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"\x7fELF-ish").unwrap();
    }

    fn has(res: &Resolution, soname: &str) -> bool {
        res.libs.iter().any(|l| l.soname == soname)
    }

    // A source that READS every scripted path but fails on one, to separate the two shapes
    // the resolver must treat differently.
    struct FailingSource {
        infos: HashMap<PathBuf, ElfInfo>,
        unreadable: PathBuf,
    }

    impl LinkInfoSource for FailingSource {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            let key = canonical(path);
            if key == canonical(&self.unreadable) {
                anyhow::bail!("simulated IO failure reading {}", key.display());
            }
            Ok(self.infos.get(&key).cloned())
        }
    }

    // Graph shared by the two tests below: exe -> libmid -> libleaf, all resolvable.
    fn chain_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, HashMap<PathBuf, ElfInfo>) {
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("app/exe");
        let mid = root.join("app/libs/libmid.so");
        let leaf = root.join("app/libs/libleaf.so");
        for p in [&loader, &exe, &mid, &leaf] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libmid.so"],
                &["$ORIGIN/libs"],
                &[],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(canonical(&mid), elf(&["libleaf.so"], &[], &[], None));
        infos.insert(canonical(&leaf), elf(&[], &[], &[], None));
        infos.insert(canonical(&loader), elf(&[], &[], &[], None));
        (exe, mid, leaf, infos)
    }

    // A binary outside `--sysroot` keeps its own directory: its `$ORIGIN` entries are read
    // there, not under the root, while the loader still comes from the root.
    #[test]
    fn origin_of_a_binary_outside_the_sysroot_is_its_own_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = base.join("app/exe");
        let mid = base.join("app/libs/libmid.so");
        for p in [&loader, &exe, &mid] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(
                &["libmid.so"],
                &[],
                &["$ORIGIN/libs"],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(mid.clone(), elf(&[], &[], &[], None));
        infos.insert(loader.clone(), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let found = res.libs.iter().find(|l| l.soname == "libmid.so").unwrap();
        assert_eq!(found.path, mid);
    }

    // TASK-364 (F68): `$ORIGIN` in an object at the top of the root expands as ld.so in a
    // chroot of the root expands it, so it never names a host directory beside the root.
    #[test]
    fn origin_at_the_top_of_the_sysroot_stays_in_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("sr");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("exe");
        for p in [&loader, &exe] {
            touch(p);
        }
        for dir in ["sr-x", "srx"] {
            touch(&base.join(dir).join("libhost.so"));
        }
        let resolve = |runpath: &str| {
            let mut infos = HashMap::new();
            infos.insert(
                exe.clone(),
                elf(
                    &["libhost.so"],
                    &[],
                    &[runpath],
                    Some("/lib64/ld-linux-x86-64.so.2"),
                ),
            );
            infos.insert(loader.clone(), elf(&[], &[], &[], None));
            // Every candidate reads as a library, so only the search decides.
            for lib in [
                base.join("sr-x/libhost.so"),
                base.join("srx/libhost.so"),
                root.join("-x/libhost.so"),
                root.join("lib/libhost.so"),
            ] {
                infos.insert(lib, elf(&[], &[], &[], None));
            }
            resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap()
        };
        for runpath in ["$ORIGIN-x", "${ORIGIN}x", "$ORIGINx"] {
            let res = resolve(runpath);
            assert!(
                res.libs.iter().all(|l| l.path.starts_with(&root)),
                "{runpath}: {:?}",
                res.libs
            );
            assert_eq!(res.missing, ["libhost.so"], "{runpath}");
        }
        // The root's own `/-x` is what ld.so reads in the chroot.
        touch(&root.join("-x/libhost.so"));
        let res = resolve("$ORIGIN-x");
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        assert_eq!(res.libs[0].path, root.join("-x/libhost.so"));
        // `$ORIGIN/..` climbs no higher than the root.
        touch(&root.join("lib/libhost.so"));
        let res = resolve("$ORIGIN/../../lib");
        assert_eq!(res.libs[0].path, root.join("lib/libhost.so"));
    }

    // TASK-355 (F59): a relative PT_INTERP names no file in the root, so it is missing, not
    // read from the host's working directory. TASK-339 (F46): a binary under the root is found
    // as the root sees it.
    #[test]
    fn a_sysroot_never_falls_back_to_the_host_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("sr");
        assert_eq!(canonical_in(&root, Path::new("lib/ld.so")), None);
        assert_eq!(canonical_in(&root, Path::new(".")), None);
        assert!(canonical_in(Path::new("/"), Path::new(".")).is_some());
        let exe = root.join("exe");
        touch(&exe);
        let mut infos = HashMap::new();
        infos.insert(exe.clone(), elf(&[], &[], &[], Some("Cargo.toml")));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, ["Cargo.toml"]);
        assert!(res.interpreter.is_none());

        touch(&base.join("host/app"));
        fs::create_dir_all(root.join("bin")).unwrap();
        std::os::unix::fs::symlink(base.join("host/app"), root.join("bin/abs")).unwrap();
        std::os::unix::fs::symlink("../../host/app", root.join("bin/up")).unwrap();
        for link in ["bin/abs", "bin/up"] {
            let err = locate(&root, &root.join(link)).unwrap_err().to_string();
            assert!(err.contains("not in the --sysroot root"), "{err}");
            assert_eq!(locate_in(&root, &root.join(link)), None);
        }
        std::os::unix::fs::symlink("/exe", root.join("bin/in")).unwrap();
        assert_eq!(locate(&root, &root.join("bin/in")).unwrap(), exe);
        // The root spelled through a host link, to it or to a directory in it, is the root.
        std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
        std::os::unix::fs::symlink(root.join("bin"), base.join("bins")).unwrap();
        for named in ["alias/bin/abs", "alias/bin/up", "bins/abs", "bins/up"] {
            let err = locate(&root, &base.join(named)).unwrap_err().to_string();
            assert!(err.contains("not in the --sysroot root"), "{named}: {err}");
            assert_eq!(locate_in(&root, &base.join(named)), None, "{named}");
        }
        assert_eq!(locate(&root, &base.join("alias/bin/in")).unwrap(), exe);
        assert_eq!(locate(&root, &base.join("bins/in")).unwrap(), exe);
        // The name the user typed, with its directory in the root and its link kept.
        assert_eq!(
            named_in(&root, &base.join("alias/bin/in")),
            Some(root.join("bin/in"))
        );
        assert_eq!(
            named_in(&root, &root.join("bin/../bin/in")),
            Some(root.join("bin/in"))
        );
        assert_eq!(named_in(&root, &base.join("host/app")), None);
        // Outside the root, or with no root, the host's walk.
        assert_eq!(
            locate_in(&root, &base.join("host/app")),
            Some(base.join("host/app"))
        );
        assert_eq!(
            locate_in(Path::new(""), &root.join("bin/abs")),
            Some(base.join("host/app"))
        );
    }

    // TASK-694. Only an absolute --include is looked for at a second path. A relative one is read
    // from the binary's directory alone, also when the working directory is inside the root.
    #[test]
    fn a_relative_include_shows_one_read_from_a_working_directory_in_the_root() {
        const ROOT: &str = "SCRATCHSMITH_RELATIVE_INCLUDE_ROOT";
        let Some(root) = std::env::var_os(ROOT) else {
            let tmp = tempfile::tempdir().unwrap();
            let root = canonical(tmp.path());
            touch(&root.join("app/exe"));
            crate::test_support::rerun(
                "resolver::tests::a_relative_include_shows_one_read_from_a_working_directory_in_the_root",
                [(ROOT, root)],
            )
            .unwrap();
            return;
        };
        let root = PathBuf::from(root);
        std::env::set_current_dir(&root).unwrap();
        let exe = root.join("app/exe");
        let infos = HashMap::from([(exe.clone(), elf(&[], &[], &[], None))]);
        let include = ["lib/x.so".to_owned()];
        let res = resolve_with(&exe, &Sysroot::new(&root), &include, &MapSource { infos }).unwrap();
        let sr = root.to_str().unwrap();
        assert_eq!(
            res.missing_for_display(),
            format!(
                "\"lib/x.so\" (read as \"/app/lib/x.so\" in the --sysroot root \"{sr}\", from the \
                 directory of \"{sr}/app/exe\")"
            )
        );
    }

    // TASK-674: an --include path that spells the root by a host link, as `--sysroot` can, is
    // read in the root. A link in the root still leads to no host file.
    #[test]
    fn an_include_under_a_linked_sysroot_is_read_in_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, alias) = (base.join("sr"), base.join("alias"));
        let exe = root.join("exe");
        let host = base.join("host/libx.so");
        for f in [&exe, &root.join("lib/libx.so"), &host] {
            touch(f);
        }
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        std::os::unix::fs::symlink(&host, root.join("lib/abs.so")).unwrap();
        std::os::unix::fs::symlink("../../host/libx.so", root.join("lib/up.so")).unwrap();
        // A path that names a file in the root as it is typed keeps that meaning.
        let twice = root.join(alias.strip_prefix("/").unwrap()).join("both.so");
        touch(&twice);
        touch(&root.join("both.so"));
        let resolve = |include: PathBuf| {
            let infos = HashMap::from([(exe.clone(), elf(&[], &[], &[], None))]);
            let include = [include.to_str().unwrap().to_owned()];
            resolve_with(&exe, &Sysroot::new(&root), &include, &MapSource { infos }).unwrap()
        };

        let res = resolve(alias.join("lib/libx.so"));
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        assert_eq!(res.libs[0].path, root.join("lib/libx.so"));
        assert_eq!(resolve(alias.join("both.so")).libs[0].path, twice);
        // Missing, and named as the user typed it.
        for outside in [
            "alias/lib/abs.so",
            "alias/lib/up.so",
            "alias/../host/libx.so",
        ] {
            let res = resolve(base.join(outside));
            assert_eq!(res.missing, [base.join(outside).to_str().unwrap()]);
            assert!(res.libs.is_empty(), "{outside}");
        }

        // The error names both reads of a missing one. A DT_NEEDED path is read only as typed.
        let gone = alias.join("lib/gone.so");
        let (gone, sr) = (gone.to_str().unwrap(), root.to_str().unwrap());
        let mut res = resolve(gone.into());
        let end = format!("in the --sysroot root \"{sr}\")");
        assert_eq!(
            res.missing_for_display(),
            format!("\"{gone}\" (read as \"{gone}\" and \"/lib/gone.so\" {end}")
        );
        res.edges[0].declared = true;
        assert_eq!(
            res.missing_for_display(),
            format!("\"{gone}\" (read as \"{gone}\" {end}")
        );
    }

    #[test]
    fn a_library_that_cannot_be_read_fails_the_resolution() {
        // libmid resolves and is staged, but cannot be READ. Swallowing that used to leave
        // libmid in `libs` while libleaf -- its only DT_NEEDED -- was never queued, never
        // resolved and never staged, and never reached `missing` either, because nothing ever
        // asked for it. `graph` then exited 0 reporting a tree with that branch absent, and
        // `pack` failed only later, at the stager's copy of the same file, naming a copy
        // rather than the read.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, mid, leaf, infos) = chain_fixture(root);
        let sysroot = Sysroot::new(root);

        let src = FailingSource {
            infos,
            unreadable: mid.clone(),
        };
        let err = match resolve_with(&exe, &sysroot, &[], &src) {
            Ok(res) => panic!(
                "an unreadable library must fail the resolution, but it returned {} libs \
                 and missing={:?} (libleaf present: {})",
                res.libs.len(),
                res.missing,
                has(&res, "libleaf.so")
            ),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            err.contains(&mid.display().to_string()),
            "the error must name the library that could not be read ({}), got: {err}",
            mid.display()
        );
        // Guard the fixture itself: libleaf must be reachable, so the failure above is the
        // simulated read and not an unresolvable graph.
        let ok = resolve_with(
            &exe,
            &sysroot,
            &[],
            &MapSource {
                infos: chain_fixture(root).3,
            },
        )
        .unwrap();
        assert!(has(&ok, "libleaf.so"), "fixture must resolve {leaf:?}");
    }

    // Scripted facts where the fixture has them, and the real parse of the file's bytes where
    // it does not, so the magic-byte split in `GoblinSource` is what decides.
    struct ScriptedOrGoblin {
        infos: HashMap<PathBuf, ElfInfo>,
    }

    impl LinkInfoSource for ScriptedOrGoblin {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            match self.infos.get(&canonical(path)) {
                Some(info) => Ok(Some(info.clone())),
                None => GoblinSource.read(path),
            }
        }
    }

    #[test]
    fn an_unparsable_elf_library_fails_and_a_data_file_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, mid, _leaf, mut infos) = chain_fixture(root);
        // No scripted facts for libmid, and `touch` wrote the ELF magic into it: an ELF by
        // its own claim that does not parse. Its DT_NEEDED entries are unknown.
        infos.remove(&canonical(&mid));
        let src = ScriptedOrGoblin { infos };

        let err = resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err();
        assert!(err.is::<UnparsableElf>(), "{err:#}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&canonical(&mid).display().to_string())
                && msg.contains("cannot be parsed")
                && msg.contains("Replace it"),
            "the error must name the file and the fix: {msg}"
        );

        // Same graph, but the file makes no claim to be an ELF. The binary's DT_NEEDED picked
        // it, and that name can point at any host file, so it must not ship in the image.
        fs::write(&mid, b"just data").unwrap();
        let err = format!(
            "{:#}",
            resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err()
        );
        assert!(
            err.contains("`libmid.so`")
                && err.contains(&canonical(&mid).display().to_string())
                && err.contains("not an ELF"),
            "{err}"
        );
    }

    // A host file no packed binary may pull into an image, standing in for a credential.
    fn secret(root: &Path) -> PathBuf {
        let p = root.join("home/user/.docker/config.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, br#"{"auths":{"registry.example":{"auth":"c2VjcmV0"}}}"#).unwrap();
        p
    }

    fn resolve_err(exe: &Path, root: &Path, includes: &[String], src: &MapSource) -> String {
        match resolve_with(exe, &Sysroot::new(root), includes, src) {
            Ok(res) => panic!("must fail, but staged {:?}", res.libs),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn a_needed_path_to_a_data_file_fails_the_resolution() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        touch(&exe);
        let secret = secret(root);

        // Absolute, as the finding describes. The sysroot reroots it under `root`.
        let abs = "/home/user/.docker/config.json";
        let infos = HashMap::from([(canonical(&exe), elf(&[abs], &[], &[], None))]);
        let err = resolve_err(&exe, root, &[], &MapSource { infos });
        assert!(
            err.contains(&format!("`{abs}`"))
                && err.contains(&canonical(&secret).display().to_string()),
            "{err}"
        );

        // Origin-relative, the other shape a soname with a slash takes.
        fs::create_dir_all(root.join("app/conf")).unwrap();
        fs::write(root.join("app/conf/token"), b"hunter2").unwrap();
        let infos = HashMap::from([(canonical(&exe), elf(&["conf/token"], &[], &[], None))]);
        let err = resolve_err(&exe, root, &[], &MapSource { infos });
        assert!(err.contains("`conf/token`"), "{err}");

        // A lower object's DT_NEEDED came out of an ELF too, not only the binary's.
        let mid = root.join("usr/lib/libmid.so");
        touch(&mid);
        let infos = HashMap::from([
            (canonical(&exe), elf(&["libmid.so"], &[], &[], None)),
            (canonical(&mid), elf(&[abs], &[], &[], None)),
        ]);
        let err = resolve_err(&exe, root, &[], &MapSource { infos });
        assert!(
            err.contains(&canonical(&mid).display().to_string()) && err.contains(abs),
            "{err}"
        );
    }

    #[test]
    fn origin_of_a_library_reached_through_a_symlink_is_the_symlinks_directory() {
        // TASK-231. A/lib/libbar.so -> ../../B/libbar.so has RUNPATH $ORIGIN/deps, and
        // libdep.so is in A/lib/deps. glibc names A/lib, the directory it found the link in.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("A/bin/app");
        let real_bar = root.join("B/libbar.so");
        let dep = root.join("A/lib/deps/libdep.so");
        for f in [&exe, &real_bar, &dep] {
            touch(f);
        }
        std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libbar.so"], &[], &["$ORIGIN/../lib"], None),
            ),
            (
                canonical(&real_bar),
                elf(&["libdep.so"], &[], &["$ORIGIN/deps"], None),
            ),
            (canonical(&dep), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        // Dedup and staging still use the real file.
        let paths: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
        assert_eq!(paths, [canonical(&real_bar), canonical(&dep)]);
    }

    // TASK-678. glibc expands `$ORIGIN` in a DT_NEEDED or dlopen name, with the directory each
    // object was found in. A file at the path as written still wins, as before 2.7.
    #[test]
    fn origin_in_a_name_is_the_directory_of_the_object() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, bar) = (root.join("A/bin/app"), root.join("B/libbar.so"));
        let (x, y) = (root.join("A/bin/libx.so"), root.join("A/lib/liby.so"));
        // ld.so does not normalize the RUNPATH that finds libbar.so.
        let y_at = root.join("A/bin/../lib/liby.so");
        let literal = root.join("A/bin/$ORIGIN/libx.so");
        for f in [&exe, &bar, &x, &y] {
            touch(f);
        }
        std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
        let resolve = |sysroot: &Path, needed: &[&str], includes: &[&str]| {
            let infos = HashMap::from([
                (exe.clone(), elf(needed, &[], &["$ORIGIN/../lib"], None)),
                (bar.clone(), elf(&["${ORIGIN}/liby.so"], &[], &[], None)),
                (x.clone(), elf(&[], &[], &[], None)),
                (y.clone(), elf(&[], &[], &[], None)),
                (literal.clone(), elf(&[], &[], &[], None)),
            ]);
            let includes: Vec<_> = includes.iter().map(ToString::to_string).collect();
            resolve_with(
                &exe,
                &Sysroot::new(sysroot),
                &includes,
                &MapSource { infos },
            )
            .unwrap()
        };
        let climbs = "$ORIGIN/../../../../../../A/bin/libx.so";
        for sysroot in [Path::new("/"), root] {
            let names = ["$ORIGIN/libx.so", "libbar.so"];
            for res in [
                resolve(sysroot, &names, &[]),
                resolve(sysroot, &names[1..], &names[..1]),
            ] {
                assert!(res.missing.is_empty(), "{:?}", res.missing);
                for (lib, at) in [(&x, &x), (&y, &y_at)] {
                    let edge = res.edges.iter().find(|e| e.to.as_ref() == Some(lib));
                    assert_eq!(edge.unwrap().opened.as_ref(), Some(at));
                }
                // The image can hold libbar.so in B alone, so liby.so is opened there too.
                let opened = res.opened_paths().filter(|(.., to)| *to == y);
                let opened: Vec<_> = opened.map(|(_, at, _)| at).collect();
                assert_eq!(opened, [y_at.clone(), root.join("B/liby.so")]);
            }
            // `..` stops at a sysroot, and on the host it climbs out of the tempdir.
            let found = resolve(sysroot, &[climbs], &[]).missing.is_empty();
            assert_eq!(found, sysroot == root, "{sysroot:?}");
        }

        let res = resolve(root, &["$ORIGIN/gone.so"], &[]);
        assert_eq!(
            res.missing_for_display(),
            format!(
                "\"$ORIGIN/gone.so\" (read as \"/A/bin/gone.so\" in the --sysroot root {})",
                quoted(root.to_str().unwrap())
            )
        );
        assert!(res.hints.is_empty(), "{:?}", res.hints);
        // Read in the directory of the link to libbar.so, so the error does not name B.
        std::fs::remove_file(&y).unwrap();
        assert_eq!(
            resolve(root, &["libbar.so"], &[]).missing_for_display(),
            format!(
                "\"${{ORIGIN}}/liby.so\" (read as \"/A/bin/../lib/liby.so\" in the --sysroot root {})",
                quoted(root.to_str().unwrap())
            )
        );

        touch(&literal);
        let res = resolve(root, &["$ORIGIN/libx.so"], &[]);
        assert_eq!(res.libs[0].path, literal);
        assert_eq!(res.edges[0].opened.as_ref(), Some(&x));
        assert!(res.edges[0].as_written);
        // The loader does not open it at `x`, so the stager must not link it there.
        let opened: Vec<_> = res.opened_paths().map(|(_, at, _)| at).collect();
        assert_eq!(opened, [literal.as_path()]);
        let (_, elsewhere) = res.opened_elsewhere().next().unwrap();
        assert_eq!(elsewhere, [Path::new("/A/bin/libx.so"); 2]);
        // An --include alone says nothing of how the program opens it.
        let res = resolve(root, &[], &["$ORIGIN/libx.so"]);
        assert!(res.edges[0].as_written);
        assert!(res.opened_elsewhere().next().is_none());
    }

    // TASK-724. The walk expands only these as a chroot of the root does.
    #[test]
    fn an_origin_that_does_not_start_its_entry_or_name_is_told_apart() {
        for (path, leads) in [
            ("/lib", true),
            ("$ORIGIN", true),
            ("/a:${ORIGIN}/../lib:$ORIGIN/b", true),
            ("/x/$ORIGIN/lib", false),
            ("$ORIGIN/lib:/x/${ORIGIN}/lib", false),
            ("$ORIGIN/x/$ORIGIN", false),
        ] {
            assert_eq!(
                origin_only_leads(&elf(&[], &[path], &[], None)),
                leads,
                "{path}"
            );
            assert_eq!(
                origin_only_leads(&elf(&[], &[], &[path], None)),
                leads,
                "{path}"
            );
        }
        for (name, leads) in [
            ("libx.so", true),
            ("$ORIGIN/libx.so", true),
            ("/x/$ORIGIN/libx.so", false),
            ("$ORIGIN/$ORIGIN/libx.so", false),
            ("$ORIGIN-x/libx.so", false),
        ] {
            assert_eq!(
                origin_only_leads(&elf(&[name], &[], &[], None)),
                leads,
                "{name}"
            );
        }
    }

    #[test]
    fn only_a_leading_origin_expands_in_a_name() {
        let origin = |name| at_origin(name, Path::new("/app"));
        for (name, at) in [
            ("$ORIGIN/x.so", "/app/x.so"),
            ("${ORIGIN}//lib/x.so", "/app/lib/x.so"),
            ("$ORIGIN/../a$b/$LIBx/x.so", "/app/../a$b/$LIBx/x.so"),
        ] {
            assert_eq!(origin(name).as_deref(), Some(Path::new(at)), "{name}");
        }
        // glibc expands a token in these too. They stay missing, with a hint.
        for name in [
            "$LIB/x.so",
            "lib/$ORIGIN/x.so",
            "$ORIGIN/${LIB}/x.so",
            "x$PLATFORM",
        ] {
            assert_eq!(origin(name), None, "{name}");
            assert!(names_token(name), "{name}");
        }
        // No token to glibc, which opens each as it is written.
        for name in [
            "$ORIGINx/x.so",
            "$ORIGIN_/x.so",
            "${ORIGIN/x.so",
            "$/x.so",
            "lib/x.so",
        ] {
            assert_eq!(origin(name), None, "{name}");
            assert!(!names_token(name), "{name}");
        }

        let tmp = tempfile::tempdir().unwrap();
        let exe = canonical(tmp.path()).join("app/exe");
        touch(&exe);
        let hint = "ld.so expands the token in the name `$LIB/x\\n.so`. Scratchsmith expands only \
                    a `$ORIGIN/` at the start of a name, and no other token after it.";
        let name = "$LIB/x\n.so".to_string();
        for (needed, includes, fix) in [
            (vec![name.as_str()], vec![], ""),
            (
                vec![],
                vec![name.clone()],
                " Give --include a path with no token.",
            ),
        ] {
            let infos = HashMap::from([(exe.clone(), elf(&needed, &[], &[], None))]);
            let root = Sysroot::new(tmp.path());
            let res = resolve_with(&exe, &root, &includes, &MapSource { infos }).unwrap();
            assert_eq!(res.missing, [name.as_str()]);
            assert_eq!(res.hints, [format!("{hint}{fix}")]);
        }
    }

    // The stager links a bare name only where the loader looks for it, so an edge says whether a
    // loaded object answered the name, by its DT_SONAME here.
    #[test]
    fn an_edge_says_who_named_the_library_and_whether_the_loader_looks_for_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let (real, mid) = (root.join("lib/libx.so.1.0"), root.join("lib/libmid.so"));
        for f in [&exe, &real, &mid] {
            touch(f);
        }
        for name in ["libx.so.1", "libx.so.2"] {
            std::os::unix::fs::symlink("libx.so.1.0", root.join("lib").join(name)).unwrap();
        }
        let mut x = elf(&[], &[], &[], None);
        x.soname = Some("libx.so".into());
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libx.so.1", "libmid.so"], &[], &[], None),
            ),
            (real.clone(), x),
            (mid.clone(), elf(&["libx.so"], &[], &[], None)),
        ]);
        let includes = ["libx.so.2".to_string()];
        let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
        let edges: Vec<_> = res
            .edges
            .iter()
            .filter(|e| e.to.as_ref() == Some(&real))
            .map(|e| (e.soname.as_str(), e.declared, e.beside_file))
            .collect();
        assert_eq!(
            edges,
            [
                ("libx.so.1", true, true),
                ("libx.so.2", false, true),
                ("libx.so", true, false),
            ]
        );
    }

    #[test]
    fn a_cpu_copy_beside_a_symlinked_library_is_noted_from_the_links_directory() {
        // The `$PLATFORM` probes take `$ORIGIN` from the link's directory too, as the search does.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("A/bin/app");
        let real_bar = root.join("B/libbar.so");
        let dep = root.join("A/lib/x86_64/libdep.so");
        for f in [&exe, &real_bar, &dep, &root.join("A/lib/haswell/libdep.so")] {
            touch(f);
        }
        std::os::unix::fs::symlink("../../B/libbar.so", root.join("A/lib/libbar.so")).unwrap();
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libbar.so"], &[], &["$ORIGIN/../lib"], None),
            ),
            (
                canonical(&real_bar),
                elf(&["libdep.so"], &[], &["$ORIGIN/$PLATFORM"], None),
            ),
            (canonical(&dep), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        // The binary's `$ORIGIN/../lib` is not normalized, as ld.so does not normalize it.
        let haswell = canonical(&exe).parent().unwrap().join("../lib/haswell");
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains(&format!("loads the copy in {} instead", haswell.display())),
            "{}",
            res.notes[0]
        );
    }

    #[test]
    fn a_bare_needed_found_through_the_binarys_search_path_must_be_an_elf() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        secret(root);

        // The binary sets the directory and names the file in it: through RPATH, then RUNPATH.
        let dir = ["/home/user/.docker"];
        for (rpaths, runpaths) in [(&dir[..], &[][..]), (&[][..], &dir[..])] {
            let infos = HashMap::from([(
                canonical(&exe),
                elf(&["config.json"], rpaths, runpaths, None),
            )]);
            let err = resolve_err(&exe, root, &[], &MapSource { infos });
            assert!(
                err.contains("`config.json`") && err.contains("not an ELF"),
                "rpaths={rpaths:?} runpaths={runpaths:?}: {err}"
            );
        }

        // The same search reaching an ELF still resolves, so the check is on content alone.
        let lib = root.join("home/user/.docker/libok.so");
        touch(&lib);
        let infos = HashMap::from([
            (canonical(&exe), elf(&["libok.so"], &dir, &[], None)),
            (canonical(&lib), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(has(&res, "libok.so"));
    }

    #[test]
    fn a_needed_elf_that_is_not_a_shared_object_fails_but_an_include_stays() {
        use goblin::elf::header::{ET_CORE, ET_EXEC, ET_REL};
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, mid, _leaf, base) = chain_fixture(root);
        for (e_type, what) in [
            (ET_CORE, "a core dump (ET_CORE)"),
            (ET_EXEC, "an executable (ET_EXEC)"),
            (ET_REL, "an object file (ET_REL)"),
            (0xfe00, "an ELF of type 65024"),
        ] {
            // libmid parses as an ELF, but not as a shared object: the binary's DT_NEEDED
            // reached a host file such as a core dump.
            let mut infos = base.clone();
            infos.get_mut(&canonical(&mid)).unwrap().e_type = e_type;
            let err = resolve_with(
                &exe,
                &Sysroot::new(root),
                &[],
                &MapSource {
                    infos: infos.clone(),
                },
            )
            .expect_err("a non-shared-object library is refused");
            let msg = format!("{err:#}");
            assert!(msg.contains(what) && msg.contains("not a shared"), "{msg}");

            // The same file named with --include is the operator's choice and stages.
            let mut infos = base.clone();
            infos.get_mut(&canonical(&exe)).unwrap().needed.clear();
            infos.get_mut(&canonical(&mid)).unwrap().e_type = e_type;
            let include = mid.display().to_string();
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                std::slice::from_ref(&include),
                &MapSource { infos },
            )
            .expect("an --include of any ELF stages");
            assert!(has(&res, &include), "{:?}", res.libs);
            // TASK-405: its type is kept, so a staged copy by path is checked against it.
            assert_eq!(res.elf_types.get(&canonical(&mid)), Some(&e_type));
        }
    }

    #[test]
    fn a_pt_interp_the_kernel_cannot_load_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
        let loader = canonical(&root.join("lib64/ld-linux-x86-64.so.2"));
        let mut core = elf(&[], &[], &[], None);
        core.e_type = goblin::elf::header::ET_CORE;
        infos.insert(loader.clone(), core);
        let err = resolve_with(
            &exe,
            &Sysroot::new(root),
            &[],
            &MapSource {
                infos: infos.clone(),
            },
        )
        .expect_err("a core dump as PT_INTERP is refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("PT_INTERP") && msg.contains("a core dump (ET_CORE)"),
            "{msg}"
        );

        // The kernel loads an ET_EXEC interpreter, so a static non-PIE loader still stages.
        let mut exec = elf(&[], &[], &[], None);
        exec.e_type = goblin::elf::header::ET_EXEC;
        infos.insert(loader.clone(), exec);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.interpreter.map(|i| i.source), Some(loader));
    }

    #[test]
    fn a_pt_interp_that_does_not_parse_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
        let loader = canonical(&root.join("lib64/ld-linux-x86-64.so.2"));
        infos.remove(&loader);
        // The loader's bytes go through `GoblinSource`, which fails them as corrupt. No
        // library in this graph lists the loader as DT_NEEDED, so only PT_INTERP reaches it.
        let src = ScriptedOrGoblin { infos };
        let err = resolve_with(&exe, &Sysroot::new(root), &[], &src).unwrap_err();
        assert!(err.is::<UnparsableElf>(), "{err:#}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("PT_INTERP")
                && msg.contains(&format!(
                    "{} starts like an ELF and cannot be parsed",
                    loader.display()
                )),
            "{msg}"
        );
    }

    #[test]
    fn an_include_of_a_data_file_stays_a_quiet_leaf_and_a_corrupt_elf_fails() {
        // --include is the operator's own choice, and it is how a non-ELF plugin asset ships.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        let data = root.join("usr/lib/plugin.conf");
        fs::create_dir_all(data.parent().unwrap()).unwrap();
        fs::write(&data, b"just data").unwrap();
        // The binary's own DT_NEEDED comes first, so the include sits past it in `needed`.
        let lib = root.join("usr/lib/libok.so");
        touch(&lib);
        let infos = HashMap::from([
            (canonical(&exe), elf(&["libok.so"], &[], &[], None)),
            (canonical(&lib), elf(&[], &[], &[], None)),
        ]);
        let src = ScriptedOrGoblin { infos };

        for include in ["plugin.conf".to_string(), data.display().to_string()] {
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                std::slice::from_ref(&include),
                &src,
            )
            .unwrap();
            assert!(has(&res, &include), "{include}: {:?}", res.libs);
        }

        // The operator's choice does not cover a corrupt ELF: its own DT_NEEDED are unknown.
        let corrupt = root.join("usr/lib/plugin.so");
        touch(&corrupt);
        let err =
            resolve_with(&exe, &Sysroot::new(root), &["plugin.so".to_string()], &src).unwrap_err();
        assert!(err.is::<UnparsableElf>(), "{err:#}");
    }

    #[test]
    fn the_interpreter_must_be_a_regular_elf_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        touch(&exe);
        secret(root);
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        touch(&loader);
        let resolve_interp = |interp: &str| {
            let infos = HashMap::from([
                (canonical(&exe), elf(&[], &[], &[], Some(interp))),
                (canonical(&loader), elf(&[], &[], &[], None)),
            ]);
            resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
        };

        let res = resolve_interp("/lib64/ld-linux-x86-64.so.2").unwrap();
        let interp = res.interpreter.expect("a real loader resolves");
        assert_eq!(interp.source, canonical(&loader));

        // A data file, then a directory.
        for bad in ["/home/user/.docker/config.json", "/home/user/.docker"] {
            let err = format!("{:#}", resolve_interp(bad).unwrap_err());
            assert!(
                err.contains(&format!("`{bad}`")) && err.contains("not an ELF"),
                "{err}"
            );
        }

        // An absent loader is still reported as missing, not as an error.
        let res = resolve_interp("/lib64/ld-absent.so.2").unwrap();
        assert_eq!(res.missing, ["/lib64/ld-absent.so.2"]);
    }

    #[test]
    fn a_fifo_interpreter_fails_without_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        let fifo = root.join("lib64/ld-fifo.so.2");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            crate::test_support::skip_required("mkfifo unavailable");
            return;
        }
        let infos = HashMap::from([(
            canonical(&exe),
            elf(&[], &[], &[], Some("/lib64/ld-fifo.so.2")),
        )]);
        let err = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap_err();
        assert!(format!("{err:#}").contains("not an ELF"), "{err:#}");
    }

    #[test]
    fn a_dotdot_path_to_a_real_elf_still_resolves() {
        // `..` reads nothing an absolute path cannot, so content is the only thing checked.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let lib = root.join("lib/libfoo.so");
        for p in [&exe, &loader, &lib] {
            touch(p);
        }
        let interp = "/lib64/../lib64/ld-linux-x86-64.so.2";
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["../lib/libfoo.so"], &[], &[], Some(interp)),
            ),
            (canonical(&lib), elf(&[], &[], &[], None)),
            (canonical(&loader), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        let resolved = res
            .interpreter
            .as_ref()
            .expect("in-tree `..` loader resolves");
        assert_eq!(resolved.image_path, PathBuf::from(interp));
        assert_eq!(resolved.source, canonical(&loader));
        assert!(has(&res, "../lib/libfoo.so"), "{:?}", res.libs);
        assert_eq!(res.missing, [] as [String; 0]);
    }

    // TASK-503: the loader is read, and returned, at the path the in-root walk found. Here the
    // root is reached through a link, so a host re-walk would return the real/ path, not a
    // path under the given root.
    #[test]
    fn the_loader_is_read_at_the_path_the_in_root_walk_found() {
        struct Recording(std::cell::RefCell<Vec<PathBuf>>);
        impl LinkInfoSource for Recording {
            fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
                self.0.borrow_mut().push(path.to_path_buf());
                Ok(Some(elf(&[], &[], &[], None)))
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        touch(&real.join("lib64/ld-linux-x86-64.so.2"));
        let root = tmp.path().join("alias");
        std::os::unix::fs::symlink(&real, &root).unwrap();
        let source = Recording(std::cell::RefCell::default());
        let (found, _, _) = find_loader(
            &Sysroot::new(&root),
            "/lib64/ld-linux-x86-64.so.2",
            &root.join("app/exe"),
            &source,
        )
        .unwrap()
        .expect("the loader is in the sysroot");
        assert_eq!(*source.0.borrow(), std::slice::from_ref(&found));
        assert!(found.starts_with(&root), "{}", found.display());
    }

    // TASK-558: a source that swaps `dir` in the root for a link to `link` right before it
    // reads `target`, after the in-root walk found it there.
    struct SwapBeforeRead {
        exe: PathBuf,
        info: ElfInfo,
        target: PathBuf,
        dir: PathBuf,
        link: PathBuf,
    }

    impl LinkInfoSource for SwapBeforeRead {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            if path == self.exe {
                Ok(Some(self.info.clone()))
            } else {
                GoblinSource.read(path)
            }
        }

        fn read_pinned_in(
            &self,
            root: &Path,
            path: &Path,
            regular_only: bool,
        ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
            self.swap(path);
            GoblinSource.read_pinned_in(root, path, regular_only)
        }

        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            if path == self.exe {
                return Ok(Some(self.info.clone()));
            }
            GoblinSource.read_in(root, path)
        }
    }

    impl SwapBeforeRead {
        // Swap once, before the read of `target`.
        fn swap(&self, path: &Path) {
            if path == self.target && !self.dir.is_symlink() {
                swap_dir(&self.dir, &self.link);
            }
        }
    }

    // The swapped read must fail to open: no byte of the host file is read.
    pub(crate) fn assert_not_found(err: &anyhow::Error) {
        let io = err.root_cause().downcast_ref::<std::io::Error>();
        assert_eq!(
            io.map(std::io::Error::kind),
            Some(std::io::ErrorKind::NotFound),
            "{err:#}"
        );
    }

    // Each swap test runs through openat2, then through `walk_in_root`, its fallback.
    fn with_both_opens(test: impl Fn(&str)) {
        for (walk, how) in [(false, "openat2"), (true, "walk_in_root")] {
            FORCE_WALK.with(|force| force.set(walk));
            test(how);
        }
        FORCE_WALK.with(|force| force.set(false));
    }

    #[test]
    fn a_loader_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = root.join("app/exe");
            let loader = root.join("lib64/ld-linux-x86-64.so.2");
            for p in [&exe, &loader] {
                touch(p);
            }
            fs::create_dir_all(&host).unwrap();
            fs::write(host.join("ld-linux-x86-64.so.2"), b"HOST SECRET").unwrap();
            let src = SwapBeforeRead {
                exe: exe.clone(),
                info: elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")),
                target: loader,
                dir: root.join("lib64"),
                link: host,
            };
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
            let err = res.expect_err(&format!(
                "{how}: a loader swapped for a host file is refused"
            ));
            assert_not_found(&err);
        });
    }

    #[test]
    fn a_library_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = root.join("app/exe");
            let lib = root.join("app/libs/libswap.so");
            for p in [&exe, &lib] {
                touch(p);
            }
            // A real shared object on the host side (the test binary is a PIE, so ET_DYN),
            // which every check after the read accepts.
            fs::create_dir_all(&host).unwrap();
            fs::copy(std::env::current_exe().unwrap(), host.join("libswap.so")).unwrap();
            let src = SwapBeforeRead {
                exe: exe.clone(),
                // Named by path, so the swap lands after the walk's last walk of the path, at the
                // first read of the library (the arch check's since TASK-455).
                info: elf(&[lib.to_str().unwrap()], &[], &[], None),
                target: lib.clone(),
                dir: root.join("app/libs"),
                link: host,
            };
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
            let err = res.expect_err(&format!(
                "{how}: a library swapped for a host file is refused"
            ));
            assert_not_found(&err);
        });
    }

    // TASK-582. The arch check reads the library whole, then `dir` is swapped for a link out of
    // the root before the walk's own read: that read fails, and reads no host byte.
    #[test]
    fn a_library_read_that_fails_after_the_pick_reads_no_host_byte() {
        struct SwapAfterRead {
            exe: PathBuf,
            info: ElfInfo,
            target: PathBuf,
            dir: PathBuf,
            link: PathBuf,
            read: std::cell::Cell<bool>,
        }
        impl LinkInfoSource for SwapAfterRead {
            fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
                GoblinSource.read(path)
            }
            fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
                if path == self.exe {
                    Ok(Some(self.info.clone()))
                } else {
                    GoblinSource.read_in(root, path)
                }
            }
            fn read_object_in(
                &self,
                root: &Path,
                path: &Path,
                regular_only: bool,
            ) -> Result<ObjectRead> {
                let read = GoblinSource.read_object_in(root, path, regular_only);
                if path == self.target && !self.dir.is_symlink() {
                    assert!(read.as_ref().is_ok_and(|r| r.info.is_some()), "{read:?}");
                    self.read.set(true);
                    swap_dir(&self.dir, &self.link);
                }
                read
            }
        }
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = root.join("app/exe");
            let lib = root.join("app/libs/libswap.so");
            touch(&exe);
            let dso = crate::test_support::dso_bytes(goblin::elf::header::EM_X86_64, [], vec![0]);
            fs::create_dir_all(lib.parent().unwrap()).unwrap();
            fs::write(&lib, &dso).unwrap();
            // A shared object on the host side too, which every check after the read accepts.
            fs::create_dir_all(&host).unwrap();
            fs::write(host.join("libswap.so"), &dso).unwrap();
            let src = SwapAfterRead {
                exe: exe.clone(),
                // Named by path, so no walk of the path follows the arch check's read.
                info: elf(&[lib.to_str().unwrap()], &[], &[], None),
                target: lib.clone(),
                dir: root.join("app/libs"),
                link: host,
                read: std::cell::Cell::default(),
            };
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src);
            assert!(src.read.get(), "{how}: the arch check read the library");
            let err = res.expect_err(&format!(
                "{how}: a library swapped for a host file after its pick is refused"
            ));
            assert_not_found(&err);
        });
    }

    // TASK-563. A root whose `d` climbs out of it: inside the root, `..` stops at the root, so
    // `d` names `<root>/host`, which is not there. Through the host, `d` names `<base>/host`.
    pub(crate) fn climbing_root() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host) = (base.join("root"), base.join("host"));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&host).unwrap();
        std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
        (tmp, root, host)
    }

    // TASK-563. `read_elf_info_in` opens the file inside the root.
    #[test]
    fn read_elf_info_in_reads_no_host_file() {
        with_both_opens(|how| {
            let (_tmp, root, host) = climbing_root();
            let exe = std::env::current_exe().unwrap();
            fs::copy(&exe, host.join("exe")).unwrap();
            fs::create_dir_all(root.join("in")).unwrap();
            fs::copy(&exe, root.join("in/exe")).unwrap();
            read_elf_info_in(&root, &root.join("in/exe"))
                .unwrap_or_else(|e| panic!("{how}: {e:#}"));
            let err = read_elf_info_in(&root, &root.join("d/exe")).unwrap_err();
            assert_not_found(&err);
        });
    }

    // TASK-614. The one read of a packed file opens it inside the root, and only a regular file.
    #[test]
    fn read_start_reads_a_regular_file_in_the_root() {
        with_both_opens(|how| {
            let (_tmp, root, host) = climbing_root();
            let exe = std::env::current_exe().unwrap();
            fs::copy(&exe, host.join("exe")).unwrap();
            fs::create_dir_all(root.join("in")).unwrap();
            fs::copy(&exe, root.join("in/exe")).unwrap();
            let read = |path: &Path| read_start(&root, path, path);
            let (start, bytes) =
                read(&root.join("in/exe")).unwrap_or_else(|e| panic!("{how}: {e:#}"));
            assert_eq!(start.path, root.join("in/exe"));
            assert_eq!(start.object.info, parse_elf_info(&bytes).unwrap());
            assert_eq!(start.object.versions, symbol_versions(&bytes).unwrap());
            let err = read(&root.join("d/exe")).unwrap_err();
            assert_not_found(&err);
            let err = read(&root.join("in")).unwrap_err();
            assert!(
                err.to_string().ends_with("in is not a regular file"),
                "{err:#}"
            );
        });
    }

    // TASK-614. An `--include` can name the packed binary, and then takes the one read of it too.
    // With no pin slot free, each read takes a digest.
    #[test]
    fn an_include_of_the_start_file_takes_the_one_read_of_it() {
        let exe = canonical(&std::env::current_exe().unwrap());
        let name = format!("./{}", exe.file_name().unwrap().to_str().unwrap());
        let (start, _) = read_start(Path::new("/"), &exe, &exe).unwrap();
        let reads = |includes: &[String]| {
            PIN_CAP.with(|c| c.set(Some(0)));
            DIGESTS.with(|n| n.set(0));
            let res = resolve_start(&start, &Sysroot::new("/"), includes);
            PIN_CAP.with(|c| c.set(None));
            (res.unwrap(), DIGESTS.with(std::cell::Cell::get))
        };
        let (_, without) = reads(&[]);
        let (res, with) = reads(std::slice::from_ref(&name));
        let edge = res.edges.iter().find(|e| e.soname == name);
        assert_eq!(edge.unwrap().to.as_ref(), Some(&exe));
        assert!(without > 0);
        assert_eq!(with, without, "the include read the file again");
    }

    // TASK-614. An added file can need the packed binary. The merge keeps our pin of it and drops
    // the record from the added file's walk, so our own walk must have left one.
    #[test]
    fn the_packed_binary_that_an_added_file_needs_keeps_its_record() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (app, tool) = (base.join("app"), base.join("tool"));
        fs::write(&app, dso_named("app")).unwrap();
        let needs_app = elf_with_entries(1, 1, app.to_str().unwrap()); // DT_NEEDED
        fs::write(&tool, needs_app).unwrap();
        let walk = |path: &Path| {
            let (start, _) = read_start(Path::new("/"), path, path).unwrap();
            resolve_start(&start, &Sysroot::new("/"), &[]).unwrap()
        };
        let mut res = walk(&app);
        res.merge(walk(&tool));
        assert!(res.libs.iter().any(|lib| lib.path == app));
        assert_eq!(
            res.objects.get(&app).map(|o| o.info.soname.as_deref()),
            Some(Some("app"))
        );
    }

    // TASK-563. musl's path file is read inside the root.
    #[test]
    fn the_musl_path_file_is_read_in_the_root() {
        with_both_opens(|how| {
            let (_tmp, root, host) = climbing_root();
            let file = Path::new("/etc/ld-musl-x86_64.path");
            fs::create_dir_all(host.join("etc")).unwrap();
            fs::write(host.join("etc/ld-musl-x86_64.path"), b"/host-only\n").unwrap();
            fs::create_dir_all(root.join("in/etc")).unwrap();
            fs::write(root.join("in/etc/ld-musl-x86_64.path"), b"/root-only\n").unwrap();
            let dirs = musl_system_dirs(&root.join("in"), file);
            assert_eq!(dirs, [PathBuf::from("/root-only")], "{how}");
            std::os::unix::fs::symlink("d/etc", root.join("etc")).unwrap();
            let dirs = musl_system_dirs(&root, file);
            assert!(
                !dirs.contains(&PathBuf::from("/host-only")),
                "{how}: {dirs:?}"
            );
        });
    }

    // TASK-563: a scripted source that refuses any read through another root than `root`, so a
    // call that opens through the host fails where it reads as the root's.
    struct RootSpy {
        root: PathBuf,
        infos: HashMap<PathBuf, ElfInfo>,
    }

    impl RootSpy {
        fn new(root: &Path, infos: &[(PathBuf, ElfInfo)]) -> Self {
            Self {
                root: root.to_path_buf(),
                infos: infos.iter().cloned().collect(),
            }
        }

        fn checked(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            if root != self.root {
                anyhow::bail!("{} was read through {}", path.display(), root.display());
            }
            Ok(self.infos.get(path).cloned())
        }
    }

    impl LinkInfoSource for RootSpy {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.checked(Path::new("/"), path)
        }

        fn read_pinned_in(
            &self,
            root: &Path,
            path: &Path,
            _regular_only: bool,
        ) -> Result<(Option<ElfInfo>, Option<Pin>)> {
            Ok((self.checked(root, path)?, None))
        }

        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            self.checked(root, path)
        }
    }

    // A 32-bit x86 library: of another arch than the 64-bit test binaries.
    fn elf_32() -> ElfInfo {
        let mut info = elf(&[], &[], &[], None);
        info.is_64 = false;
        info.machine = goblin::elf::header::EM_386;
        info
    }

    // TASK-563. The arch and cache checks read a library through the `--sysroot` root.
    #[test]
    fn the_arch_and_cache_checks_read_through_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let lib = root.join("lib/libfoo.so.1");
        touch(&lib);
        let mut other = elf(&[], &[], &[], None);
        other.soname = Some("libbar.so.1".into());
        let spy = RootSpy::new(&root, &[(lib.clone(), other)]);
        let why = cache_miss("libfoo.so.1", &lib, &spy, &root);
        assert!(why.is_some_and(|w| w.contains("libbar.so.1")));
        let spy = RootSpy::new(&root, &[(lib.clone(), elf_32())]);
        assert_eq!(arch_of(&spy, &root, &lib), "32-bit 386");
    }

    // TASK-563. A cached copy is found and read inside the root, through a link that climbs out.
    #[test]
    fn a_cached_copy_is_found_and_read_in_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        // Inside the root, `d` names `<root>/host`. Through the host it names `<base>/host`,
        // which is not there.
        touch(&root.join("host/libfoo.so.1"));
        std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
        let mut other = elf(&[], &[], &[], None);
        other.soname = Some("libbar.so.1".into());
        let spy = RootSpy::new(&root, &[(root.join("host/libfoo.so.1"), other)]);
        let mut not_cached = Vec::new();
        let found = find_cached(
            "libfoo.so.1",
            &[root.join("d")],
            &spy,
            &mut not_cached,
            &root,
        );
        assert_eq!(found, None);
        assert_eq!(not_cached.len(), 1, "{not_cached:?}");
        // The search finds it there too, by name and by path.
        let lib = Some(root.join("d/libfoo.so.1"));
        assert_eq!(
            find_lib("libfoo.so.1", &[root.join("d")], &root, &root),
            lib
        );
        assert_eq!(find_lib("/d/libfoo.so.1", &[], &root, &root), lib);
    }

    // TASK-563. `$LIB`'s value comes from the libc that fits, read through the root.
    #[test]
    fn the_lib_value_reads_libc_through_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let (wrong, right) = (
            root.join("lib64/libc.so.6"),
            root.join("lib/x86_64-linux-gnu/libc.so.6"),
        );
        touch(&wrong);
        touch(&right);
        let spy = RootSpy::new(
            &root,
            &[(wrong, elf_32()), (right, elf(&[], &[], &[], None))],
        );
        let values = lib_values(&Sysroot::new(&root), &elf(&[], &[], &[], None), &spy);
        assert_eq!(values, ["lib/x86_64-linux-gnu", "lib64"]);
    }

    // TASK-563. A glibc-hwcaps copy is judged by its arch read through the root.
    #[test]
    fn a_hwcaps_copy_is_judged_through_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let copy = root.join("lib/glibc-hwcaps/x86-64-v3/libfoo.so.1");
        touch(&copy);
        let spy = RootSpy::new(&root, &[(copy, elf_32())]);
        let binary = elf(&[], &[], &[], None);
        let at = HwcapsAt {
            source: &spy,
            root_info: &binary,
            root: &root,
        };
        assert_eq!(
            hwcaps_copies(&root.join("lib"), "libfoo.so.1", &at, None),
            []
        );
    }

    // TASK-563. The glibc walk's arch warning and gap note read the library through the root.
    #[test]
    fn the_glibc_walks_arch_warning_and_gap_note_read_through_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("a/exe");
        let lib = root.join("a/lib/libx.so.1");
        for f in [&loader, &exe, &lib] {
            touch(f);
        }
        let mut copy = elf_32();
        copy.soname = Some("libother.so.1".into());
        let interp = Some("/lib64/ld-linux-x86-64.so.2");
        let spy = RootSpy::new(
            &root,
            &[
                (
                    exe.clone(),
                    elf(&["libx.so.1"], &["lib:$ORIGIN/lib64"], &[], interp),
                ),
                (lib, copy),
                (loader, elf(&[], &[], &[], None)),
            ],
        );
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
        assert!(
            res.arch_warnings
                .iter()
                .any(|w| w.contains("32-bit 386 library")),
            "{:?}",
            res.arch_warnings
        );
        assert!(
            res.notes.iter().any(|n| n.contains("libother.so.1")),
            "{:?}",
            res.notes
        );
    }

    // TASK-563. A CPU copy is found, and the shipped copy's cache entry read, inside the root.
    #[test]
    fn a_cpu_copy_note_finds_and_reads_through_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        let exe = root.join("a/exe");
        let shipped = root.join("a/x86_64/libfoo.so.1");
        touch(&exe);
        touch(&shipped);
        // Inside the root, `a/haswell` names `<root>/cpu`. Through the host it names
        // `<base>/cpu`, which is not there.
        touch(&root.join("cpu/libfoo.so.1"));
        std::os::unix::fs::symlink("../../cpu", root.join("a/haswell")).unwrap();
        let mut own = elf(&[], &[], &[], None);
        own.soname = Some("libother.so.1".into());
        let spy = RootSpy::new(
            &root,
            &[
                (
                    exe.clone(),
                    elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
                ),
                (shipped, own),
                (root.join("cpu/libfoo.so.1"), elf(&[], &[], &[], None)),
            ],
        );
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
        let [note] = &res.notes[..] else {
            panic!("one note: {:?}", res.notes);
        };
        assert!(note.contains("`haswell`"), "{note}");
        assert!(note.contains("cannot find `libfoo.so.1` at all"), "{note}");
    }

    // The glibc fixture of the gap note and arch warning, with `a/lib` in the root, a host copy
    // of `libx.so.1` beside the root, and `at` armed to swap `a/lib` for a link to it.
    fn glibc_gap_swapped(at: Option<&'static str>, ours: ElfInfo, host: ElfInfo) -> Resolution {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host_dir) = (base.join("root"), base.join("host"));
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("a/exe");
        let lib = root.join("a/lib/libx.so.1");
        for f in [&loader, &exe, &lib, &host_dir.join("libx.so.1")] {
            touch(f);
        }
        let interp = Some("/lib64/ld-linux-x86-64.so.2");
        let infos = [
            (
                exe.clone(),
                elf(&["libx.so.1"], &["lib:$ORIGIN/lib64"], &[], interp),
            ),
            (lib, ours),
            (host_dir.join("libx.so.1"), host),
            (loader, elf(&[], &[], &[], None)),
        ];
        let swap = at.map(|at| (at, root.join("a/lib"), host_dir));
        resolve_swapped(&exe, &root, &infos, swap)
    }

    // TASK-563. The gap note's cache check reads the library inside the root: with its
    // directory swapped for a host link after the walk, it reads nothing, not the host's copy.
    #[test]
    fn the_gap_notes_cache_check_reads_no_host_copy_after_a_swap() {
        let mut other = elf(&[], &[], &[], None);
        other.soname = Some("libother.so.1".into());
        let names_other = |res: &Resolution| res.notes.iter().any(|n| n.contains("libother.so.1"));
        let res = glibc_gap_swapped(None, other.clone(), elf(&[], &[], &[], None));
        assert!(names_other(&res), "{:?}", res.notes);
        let res = glibc_gap_swapped(Some("cache_miss"), elf(&[], &[], &[], None), other);
        assert!(!names_other(&res), "{:?}", res.notes);
    }

    // TASK-563. The glibc arch warning names the arch it reads inside the root, never the
    // host's copy behind a directory swapped after the walk.
    #[test]
    fn the_glibc_arch_warning_reads_no_host_copy_after_a_swap() {
        let res = glibc_gap_swapped(Some("arch_of"), elf_32(), elf_aarch64());
        assert!(
            res.arch_warnings
                .iter()
                .any(|w| w.contains("which is a different library")),
            "{:?}",
            res.arch_warnings
        );
        assert!(
            !res.arch_warnings.iter().any(|w| w.contains("AARCH64")),
            "{:?}",
            res.arch_warnings
        );
    }

    // The CPU-copy fixture: `a/x86_64` ships `libfoo.so.1`, and `a/haswell` links to `cpu`.
    fn cpu_copy_swapped(
        haswell: &str,
        at: Option<&'static str>,
        ours: ElfInfo,
        host: ElfInfo,
    ) -> Resolution {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let (root, host_dir) = (base.join("root"), base.join("host"));
        let exe = root.join("a/exe");
        let shipped = root.join("a/x86_64/libfoo.so.1");
        for f in [&exe, &shipped, &root.join("cpu/libfoo.so.1")] {
            touch(f);
        }
        touch(&host_dir.join("libfoo.so.1"));
        std::os::unix::fs::symlink(haswell, root.join("a/haswell")).unwrap();
        let infos = [
            (
                exe.clone(),
                elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
            ),
            (shipped, ours),
            (root.join("cpu/libfoo.so.1"), elf(&[], &[], &[], None)),
            (host_dir.join("libfoo.so.1"), host),
        ];
        let swap = at.map(|at| (at, root.join("a/x86_64"), host_dir));
        resolve_swapped(&exe, &root, &infos, swap)
    }

    // TASK-563. The CPU note's cache check reads the shipped copy inside the root, never the
    // host's copy behind a directory swapped after the walk.
    #[test]
    fn the_cpu_notes_cache_check_reads_no_host_copy_after_a_swap() {
        let mut other = elf(&[], &[], &[], None);
        other.soname = Some("libother.so.1".into());
        let plain = || elf(&[], &[], &[], None);
        let res = cpu_copy_swapped("../../cpu", Some("cache_miss"), plain(), other);
        let [note] = &res.notes[..] else {
            panic!("one note: {:?}", res.notes);
        };
        assert!(
            note.contains("loads the shipped copy on every CPU"),
            "{note}"
        );
    }

    // TASK-563. A `$PLATFORM` copy that is the shipped file inside the root is no CPU copy,
    // though through the host its link names another place.
    #[test]
    fn a_cpu_entry_that_is_the_shipped_file_in_the_root_has_no_note() {
        let plain = || elf(&[], &[], &[], None);
        let res = cpu_copy_swapped("../../a/x86_64", None, plain(), plain());
        assert!(res.notes.is_empty(), "{:?}", res.notes);
        let res = cpu_copy_swapped("../../cpu", None, plain(), plain());
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
    }

    // TASK-563: a source that swaps `dir` in the root for a link to `link` right before its
    // `read_in` of `target`, after `locate` walked the path in the root.
    struct SwapBeforeReadIn {
        target: PathBuf,
        dir: PathBuf,
        link: PathBuf,
    }

    impl LinkInfoSource for SwapBeforeReadIn {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            GoblinSource.read(path)
        }

        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            if path == self.target && !self.dir.is_symlink() {
                swap_dir(&self.dir, &self.link);
            }
            GoblinSource.read_in(root, path)
        }
    }

    // TASK-563. The binary is read inside the root, also when its directory is swapped for a
    // host link after `locate` found it.
    #[test]
    fn a_binary_dir_swapped_for_a_host_link_after_locate_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = std::env::current_exe().unwrap();
            for dir in [root.join("app"), host.clone()] {
                fs::create_dir_all(&dir).unwrap();
                fs::copy(&exe, dir.join("exe")).unwrap();
            }
            let src = SwapBeforeReadIn {
                target: root.join("app/exe"),
                dir: root.join("app"),
                link: host,
            };
            let res = resolve_with(&root.join("app/exe"), &Sysroot::new(&root), &[], &src);
            assert_not_found(&res.expect_err(how));
        });
    }

    // TASK-589. `graph` and `pack` locate a `--sysroot` binary before they resolve it, and the
    // walk locates it again, so a caller that skipped that step still cannot name a host file
    // through a link that climbs out of the root. Inside the root, `d/exe` is `<root>/host/exe`,
    // which is not there.
    #[test]
    fn a_binary_behind_a_climbing_link_is_not_located_on_the_host() {
        with_both_opens(|how| {
            let (_tmp, root, host) = climbing_root();
            fs::copy(std::env::current_exe().unwrap(), host.join("exe")).unwrap();
            let err = resolve_with(
                &root.join("d/exe"),
                &Sysroot::new(&root),
                &[],
                &GoblinSource,
            )
            .expect_err(how);
            assert!(
                err.to_string().contains("not in the --sysroot root"),
                "{how}: {err:#}"
            );
        });
    }

    // TASK-589. The same for the program of `--add-binary`'s musl walk.
    #[test]
    fn a_musl_program_behind_a_climbing_link_is_not_located_on_the_host() {
        with_both_opens(|how| {
            let (_tmp, root, host) = climbing_root();
            fs::copy(std::env::current_exe().unwrap(), host.join("exe")).unwrap();
            let program = root.join("d/exe");
            let err =
                resolve_musl_library_with(&program, &program, &Sysroot::new(&root), &GoblinSource)
                    .expect_err(how);
            assert!(
                err.to_string().contains("not in the --sysroot root"),
                "{how}: {err:#}"
            );
        });
    }

    // TASK-563. The program of `--add-binary`'s musl walk is read inside the root.
    #[test]
    fn a_musl_programs_dir_swapped_for_a_host_link_after_locate_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = std::env::current_exe().unwrap();
            for dir in [root.join("app"), host.clone()] {
                fs::create_dir_all(&dir).unwrap();
                fs::copy(&exe, dir.join("exe")).unwrap();
            }
            touch(&root.join("lib/libadded.so"));
            let src = SwapBeforeReadIn {
                target: root.join("app/exe"),
                dir: root.join("app"),
                link: host,
            };
            let res = resolve_musl_library_with(
                &root.join("lib/libadded.so"),
                &root.join("app/exe"),
                &Sysroot::new(&root),
                &src,
            );
            assert_not_found(&res.expect_err(how));
        });
    }

    // TASK-563. A CPU copy is compared with the shipped library as the root sees it. Through a
    // link that climbs out of the root, the host would see one file where the root has two.
    #[test]
    fn a_cpu_copy_is_compared_with_the_library_as_the_root_sees_it() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        let exe = root.join("a/exe");
        touch(&exe);
        let haswell = root.join("a/haswell/libfoo.so.1");
        touch(&haswell);
        // Inside the root, `..` stops at the root: the shipped copy is `<root>/root/a/...`.
        touch(&root.join("root/a/haswell/libfoo.so.1"));
        fs::create_dir_all(root.join("a/x86_64")).unwrap();
        std::os::unix::fs::symlink(
            "../../../root/a/haswell/libfoo.so.1",
            root.join("a/x86_64/libfoo.so.1"),
        )
        .unwrap();
        let leaf = elf(&[], &[], &[], None);
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
            ),
            (root.join("root/a/haswell/libfoo.so.1"), leaf.clone()),
            (haswell.clone(), leaf),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{res:?}");
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(res.notes[0].contains("`haswell`"), "{:?}", res.notes);
    }

    // TASK-563. `lstat_in` reads an entry from its directory opened in the root: a directory
    // that is a host link shows no host entry, and an entry in the root keeps its value.
    #[test]
    fn lstat_in_reads_the_entry_in_the_root_not_through_a_host_link() {
        use rustix::fs::FileType;
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::create_dir_all(&host).unwrap();
            std::os::unix::fs::symlink("/HOST SECRET", host.join("l")).unwrap();
            std::os::unix::fs::symlink(&host, root.join("swapped")).unwrap();
            std::os::unix::fs::symlink("v", root.join("etc/l")).unwrap();
            std::os::unix::fs::symlink("top", root.join("l")).unwrap();
            std::os::unix::fs::symlink("etc", root.join("alias")).unwrap();
            fs::write(root.join("etc/f"), b"").unwrap();
            let err = lstat_in(&root, &root.join("swapped/l")).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{how}");
            let link = (FileType::Symlink, Some(PathBuf::from("v")));
            assert_eq!(lstat_in(&root, &root.join("etc/l")).unwrap(), link, "{how}");
            // A directory link in the root is followed there.
            assert_eq!(
                lstat_in(&root, &root.join("alias/l")).unwrap(),
                link,
                "{how}"
            );
            let err = lstat_in(&root, &root.join("etc/f/x")).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(rustix::io::Errno::NOTDIR.raw_os_error()),
                "{how}"
            );
            let top = (FileType::Symlink, Some(PathBuf::from("top")));
            assert_eq!(lstat_in(&root, &root.join("l")).unwrap(), top, "{how}");
            let file = (FileType::RegularFile, None);
            assert_eq!(lstat_in(&root, &root.join("etc/f")).unwrap(), file, "{how}");
            // The root, and a path in it that ends in `..`, are directories with no value.
            let dir = (FileType::Directory, None);
            assert_eq!(lstat_in(&root, &root).unwrap(), dir, "{how}");
            assert_eq!(lstat_in(&root, &root.join("etc/..")).unwrap(), dir, "{how}");
            let err = lstat_in(&root, &root.join("swapped/..")).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{how}");
            // A relative root is refused for an entry at its top, the root itself, and a path
            // outside it, each of which skips the open in the root.
            for path in ["root/l", "root", "elsewhere"] {
                let err = lstat_in(Path::new("root"), Path::new(path)).unwrap_err();
                assert!(
                    err.to_string().contains("is not an absolute path"),
                    "{how} {path}: {err}"
                );
            }
            // Outside the root, the host's own entry.
            let host_link = (FileType::Symlink, Some(PathBuf::from("/HOST SECRET")));
            assert_eq!(
                lstat_in(&root, &host.join("l")).unwrap(),
                host_link,
                "{how}"
            );
        });
    }

    // TASK-563. While a root is held, its opens start from the held directory: a directory
    // renamed in at the root's path is not read, and the path is not looked up again.
    #[test]
    fn a_held_root_is_opened_once_and_a_root_swapped_in_after_is_not_read() {
        use std::io::Read;
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("f"), b"HELD").unwrap();
        let read = |root: &Path| {
            let mut bytes = Vec::new();
            open_in(root, &root.join("f"), false)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            bytes
        };
        let opens = || ROOT_OPENS.with(std::cell::Cell::get);
        let held = hold_root(&root);
        fs::rename(&root, base.join("moved")).unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("f"), b"SWAPPED").unwrap();
        let before = opens();
        assert_eq!(read(&root), b"HELD");
        assert_eq!(
            lstat_in(&root, &root.join("f")).unwrap().0,
            rustix::fs::FileType::RegularFile
        );
        assert_eq!(opens(), before, "the held root is not opened again");
        drop(held);
        assert_eq!(read(&root), b"SWAPPED");
        assert_eq!(opens(), before + 1);
    }

    // `Some` where openat2 answers under `root`. Without it (before Linux 5.6, or blocked by
    // seccomp) the walk has nothing to be compared with. CI guarantees it, so `required!`
    // fails the test there. One expression, so the skip is no missed line of its own.
    fn openat2_answers(root: &Path) -> Option<()> {
        let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC;
        both_ways(root, Path::new("."), flags, drop)
            .unwrap()
            .map(drop)
    }

    const NO_OPENAT2: &str = "openat2 is unavailable, so the walk is not compared with it";

    // What `walk_in_root` and openat2 read at `rel` under `root`, in that order. The caller
    // checked `openat2_answers` first.
    fn read_both_ways(root: &Path, rel: &str) -> [rustix::io::Result<Vec<u8>>; 2] {
        use rustix::fs::OFlags;
        use std::io::Read;
        let read = |fd: rustix::fd::OwnedFd| {
            let mut bytes = Vec::new();
            std::fs::File::from(fd).read_to_end(&mut bytes).unwrap();
            bytes
        };
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        both_ways(root, Path::new(rel), flags, read)
            .unwrap()
            .expect("openat2 answered the probe")
    }

    #[test]
    fn the_walk_in_the_root_keeps_dotdot_and_absolute_links_inside_it() {
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        fs::create_dir_all(root.join("a/b")).unwrap();
        required!(openat2_answers(&root), NO_OPENAT2);
        fs::write(base.join("f"), b"HOST").unwrap();
        fs::write(root.join("f"), b"ROOT").unwrap();
        let link = |at: &str, to: &str| std::os::unix::fs::symlink(to, root.join(at)).unwrap();
        link("a/up", "../../../../f");
        link("a/abs", "/f");
        link("a/b/dir", "../../..");
        link("a/host", &base.join("f").display().to_string());
        for rel in ["a/../../f", "a/up", "a/abs", "a/b/dir/f", "../f"] {
            let [walked, kernel] = read_both_ways(&root, rel);
            assert_eq!(walked.as_deref(), Ok(&b"ROOT"[..]), "{rel}");
            assert_eq!(walked, kernel, "{rel}");
        }
        // An absolute link to the host path names `root/<that path>`, which is not there.
        let [walked, kernel] = read_both_ways(&root, "a/host");
        assert_eq!(walked, Err(rustix::io::Errno::NOENT));
        assert_eq!(walked, kernel);
    }

    // As in the kernel, a `.` part and a trailing `/` need a directory before them, and `/`
    // names the root. Found by the `walk_in_root` fuzz target.
    #[test]
    fn the_walk_keeps_dot_parts_and_a_trailing_slash_as_the_kernel_does() {
        use rustix::io::Errno;
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        required!(openat2_answers(&root), NO_OPENAT2);
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("d/f"), b"ROOT").unwrap();
        for (at, to) in [("slash", "d/f/"), ("dot", "d/f/."), ("dir", "d/.")] {
            std::os::unix::fs::symlink(to, root.join(at)).unwrap();
        }
        for rel in ["d/f/", "d/f/.", "slash", "dot", "d/f/..", "dir/f/"] {
            let [walked, kernel] = read_both_ways(&root, rel);
            assert_eq!(walked, Err(Errno::NOTDIR), "{rel}");
            assert_eq!(walked, kernel, "{rel}");
        }
        for rel in ["dir/f", "./d/./f", "d//f"] {
            let [walked, kernel] = read_both_ways(&root, rel);
            assert_eq!(walked.as_deref(), Ok(&b"ROOT"[..]), "{rel}");
            assert_eq!(walked, kernel, "{rel}");
        }
        // The root itself, opened both ways.
        let root_ino = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&root).unwrap());
        for rel in [".", "/", "d/.."] {
            let [walked, kernel] = open_both_ways(&root, Path::new(rel), true)
                .unwrap()
                .expect("openat2 answered the probe");
            assert_eq!(walked.map(|(_, ino)| ino), Ok(root_ino), "{rel}");
            assert_eq!(walked, kernel, "{rel}");
        }
        let [walked, kernel] = read_both_ways(&root, "");
        assert_eq!(walked, Err(Errno::NOENT));
        assert_eq!(walked, kernel);
    }

    // openat2 fails with EAGAIN when a rename races a `..` step, and with ENOSYS or EPERM where
    // it is missing or blocked: each takes the walk. Any other error is the answer.
    #[test]
    fn an_openat2_that_fails_to_try_takes_the_walk_and_any_other_failure_stands() {
        use rustix::io::Errno;
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        fs::write(root.join("f"), b"IN ROOT").unwrap();
        let read = |errno| {
            OPENAT2_ERRNO.with(|e| e.set(Some(errno)));
            let read = open_in(&root, &root.join("f"), false).map(|mut file| {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
                bytes
            });
            OPENAT2_ERRNO.with(|e| e.set(None));
            read
        };
        for errno in [Errno::AGAIN, Errno::NOSYS, Errno::PERM] {
            assert_eq!(read(errno).unwrap(), b"IN ROOT", "{errno:?}");
        }
        assert_eq!(
            read(Errno::ACCESS).unwrap_err().raw_os_error(),
            Some(Errno::ACCESS.raw_os_error())
        );
    }

    // With `regular_only`, a device is never read: `/dev/zero` would fill the cap and fail.
    #[test]
    fn a_regular_only_read_of_a_device_reads_no_byte() {
        let (bytes, file) =
            read_bounded_open(Path::new("/"), Path::new("/dev/zero"), true, TEST_CAP).unwrap();
        assert!(bytes.is_empty() && file.is_none());
        assert!(
            read_bounded_open(Path::new("/"), Path::new("/dev/zero"), false, TEST_CAP).is_err()
        );
    }

    // TASK-562. `read_in_root` opens inside the root: a file behind a directory swapped for a
    // host link is not read, through openat2 and its fallback walk.
    #[test]
    fn read_in_root_under_a_dir_swapped_for_a_host_link_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            touch(&root.join("lib/f"));
            fs::create_dir_all(&host).unwrap();
            fs::write(host.join("f"), b"HOST").unwrap();
            swap_dir(&root.join("lib"), &host);
            assert_not_found(&read_in_root(&root, &root.join("lib/f")).expect_err(how));
        });
    }

    // A FIFO in the root is refused unread: the bytes its writer put in it are still there.
    #[test]
    fn read_in_root_refuses_a_fifo_unread() {
        use rustix::fs::{Mode, OFlags};
        use std::io::{Read, Write};
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let fifo = root.join("fifo");
        mkfifo(&fifo);
        // Held read-write, so the FIFO has a writer and never ends.
        let held: fs::File =
            rustix::fs::open(&fifo, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())
                .unwrap()
                .into();
        (&held).write_all(b"DATA").unwrap();
        let err =
            returns(move || read_in_root(&root, &fifo).map_err(|e| format!("{e:#}"))).unwrap_err();
        assert!(err.contains("is not a regular file"), "{err}");
        let mut left = [0u8; 8];
        let n = (&held).read(&mut left).unwrap();
        assert_eq!(&left[..n], b"DATA");
    }

    #[test]
    fn a_relative_root_is_refused_not_read_from_the_working_directory() {
        let err = open_in(Path::new("root"), Path::new("root/lib/libc.so.6"), false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    }

    #[test]
    fn the_walk_in_the_root_follows_40_links_and_fails_the_41st_with_eloop() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        required!(openat2_answers(&root), NO_OPENAT2);
        fs::write(root.join("f"), b"END").unwrap();
        // l0 -> l1 -> ... -> l40 -> f: from l(41-n), the read follows n links.
        for i in 0..=40 {
            let to = if i == 40 {
                "f".to_string()
            } else {
                format!("l{}", i + 1)
            };
            std::os::unix::fs::symlink(to, root.join(format!("l{i}"))).unwrap();
        }
        let [walked, kernel] = read_both_ways(&root, "l1");
        assert_eq!(walked.as_deref(), Ok(&b"END"[..]));
        assert_eq!(walked, kernel);
        let [walked, kernel] = read_both_ways(&root, "l0");
        assert_eq!(walked, Err(rustix::io::Errno::LOOP));
        assert_eq!(walked, kernel);
    }

    #[test]
    fn read_in_under_a_dir_swapped_for_a_host_link_reads_no_host_byte() {
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            touch(&root.join("lib/libx.so"));
            fs::create_dir_all(&host).unwrap();
            fs::copy(std::env::current_exe().unwrap(), host.join("libx.so")).unwrap();
            swap_dir(&root.join("lib"), &host);
            let read = GoblinSource.read_in(&root, &root.join("lib/libx.so"));
            assert_not_found(&read.expect_err(how));
        });
    }

    // The smallest 32-bit x86 ELF header: an ET_DYN with no program or section headers.
    fn elf32() -> Vec<u8> {
        let mut header = b"\x7fELF\x01\x01\x01".to_vec();
        header.resize(16, 0);
        for half in [3u16, 3] {
            header.extend(half.to_le_bytes()); // e_type ET_DYN, e_machine EM_386
        }
        header.extend(1u32.to_le_bytes()); // e_version
        header.extend([0u8; 16]); // e_entry, e_phoff, e_shoff, e_flags
        for half in [52u16, 32, 0, 40, 0, 0] {
            header.extend(half.to_le_bytes());
        }
        header
    }

    // The arch check reads each candidate through the walk's one pinned read. A host read there
    // would see the host's 32-bit copy and skip `lib` for `lib64`, so the resolution would pass.
    #[test]
    fn a_dir_swapped_before_the_arch_check_reads_no_host_byte() {
        let parsed = parse_elf_info(&elf32()).unwrap();
        assert!(!parsed.is_64 && parsed.machine == goblin::elf::header::EM_386);
        with_both_opens(|how| {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host) = (base.join("root"), base.join("host"));
            let exe = root.join("a/exe");
            touch(&exe);
            let lib = root.join("a/lib/libx.so.1");
            for copy in [&lib, &root.join("a/lib64/libx.so.1")] {
                fs::create_dir_all(copy.parent().unwrap()).unwrap();
                fs::copy(std::env::current_exe().unwrap(), copy).unwrap();
            }
            fs::create_dir_all(&host).unwrap();
            fs::write(host.join("libx.so.1"), elf32()).unwrap();
            let src = SwapBeforeRead {
                exe: exe.clone(),
                info: elf(&["libx.so.1"], &["$ORIGIN/lib:$ORIGIN/lib64"], &[], None),
                target: lib,
                dir: root.join("a/lib"),
                link: host,
            };
            // The confined read of `lib` fails, so it fits, and the walk after the pick no
            // longer finds it: missing, with no host copy read and no `lib64` picked.
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap();
            assert!(
                res.libs.is_empty() && res.missing == ["libx.so.1"],
                "{how}: {res:?}"
            );
        });
    }

    #[test]
    fn a_loader_swapped_for_a_data_file_in_the_root_is_refused_by_its_one_read() {
        // The file the walk found starts like an ELF. The swap leads to a data file that stays
        // in the root, so only the bytes of the read can refuse it.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("app/exe");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        for p in [&exe, &loader] {
            touch(p);
        }
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(root.join("data/ld-linux-x86-64.so.2"), b"just data").unwrap();
        let src = SwapBeforeRead {
            exe: exe.clone(),
            info: elf(&[], &[], &[], Some("/lib64/ld-linux-x86-64.so.2")),
            target: loader,
            dir: root.join("lib64"),
            link: PathBuf::from("data"),
        };
        let err = resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap_err();
        assert!(format!("{err:#}").contains("not an ELF"), "{err:#}");
    }

    // PT_INTERP can name a device, whose open alone has effects: /dev/ptmx makes a pty, and
    // /dev/watchdog arms a reboot timer. A stat refuses it before any open.
    #[test]
    fn a_device_pt_interp_is_refused_without_an_open() {
        struct Recording(std::cell::RefCell<Vec<PathBuf>>);
        impl LinkInfoSource for Recording {
            fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
                self.0.borrow_mut().push(path.to_path_buf());
                Ok(Some(elf(&[], &[], &[], None)))
            }
        }
        let source = Recording(std::cell::RefCell::default());
        let res = find_loader(
            &Sysroot::new("/"),
            "/dev/null",
            Path::new("/app/exe"),
            &source,
        );
        let err = format!("{:#}", res.expect_err("a device is no loader"));
        assert!(err.contains("not an ELF"), "{err}");
        assert!(
            source.0.borrow().is_empty(),
            "opened {:?}",
            source.0.borrow()
        );
    }

    #[test]
    fn a_rejected_name_is_escaped_in_the_error() {
        // Both strings come out of the packed binary; neither may forge a line of output.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        let evil = root.join("data\nerror: forged\x1b[2J");
        fs::write(&evil, b"just data").unwrap();
        let name = "/data\nerror: forged\x1b[2J";

        let as_needed = HashMap::from([(canonical(&exe), elf(&[name], &[], &[], None))]);
        let as_interp = HashMap::from([(canonical(&exe), elf(&[], &[], &[], Some(name)))]);
        for infos in [as_needed, as_interp] {
            let err = resolve_err(&exe, root, &[], &MapSource { infos });
            assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
            assert!(err.contains("data\\nerror: forged\\u{1b}[2J"), "{err:?}");
        }
    }

    #[test]
    fn goblin_source_fails_a_corrupt_or_unreadable_file_and_keeps_a_data_file() {
        let tmp = tempfile::tempdir().unwrap();
        let junk = tmp.path().join("libjunk.so");
        fs::write(&junk, b"\x7fELF then nothing an ELF parser accepts").unwrap();
        let err = GoblinSource.read(&junk).unwrap_err();
        assert!(err.is::<UnparsableElf>(), "{err:#}");

        let data = tmp.path().join("plugin.conf");
        fs::write(&data, b"key = value").unwrap();
        assert_eq!(GoblinSource.read(&data).unwrap(), None);

        let absent = tmp.path().join("absent.so");
        assert!(GoblinSource.read(&absent).is_err());
    }

    #[test]
    fn read_elf_info_keeps_the_parse_cause_and_advises_a_rebuild_for_a_truncated_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("app");
        fs::write(&exe, b"\x7fELF and then the file ends").unwrap();
        let msg = format!("{:#}", read_elf_info(&exe).unwrap_err());
        assert!(
            msg.contains("starts like an ELF and cannot be parsed")
                && msg.contains("Rebuild the binary")
                && msg.contains("not a valid ELF binary:")
                && !msg.contains("reinstall"),
            "{msg}"
        );
        fs::write(&exe, b"not an elf").unwrap();
        let msg = format!("{:#}", read_elf_info(&exe).unwrap_err());
        assert!(
            msg.contains("parsing ") && !msg.contains("starts like an ELF"),
            "{msg}"
        );
    }

    // A small device cap, so a test that reads an endless device to it allocates little.
    const TEST_CAP: u64 = 64 << 10;

    // Scripted facts for the binary, real reads for everything it resolves to.
    struct ScriptedRoot {
        root: PathBuf,
        info: ElfInfo,
    }

    impl LinkInfoSource for ScriptedRoot {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            if canonical(path) == canonical(&self.root) {
                return Ok(Some(self.info.clone()));
            }
            GoblinSource.read(path)
        }
    }

    fn mkfifo(path: &Path) {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
    }

    // Run `f` on a thread, and fail rather than hang the suite if it never returns.
    fn returns<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(30))
            .expect("the read blocked")
    }

    #[test]
    fn a_needed_fifo_with_no_writer_fails_without_opening_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let exe = root.join("app/exe");
        touch(&exe);
        let fifo = root.join("usr/lib/libfifo.so");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        mkfifo(&fifo);
        // The library goes through GoblinSource, so a read that ran would open the FIFO.
        let src = ScriptedRoot {
            root: exe.clone(),
            info: elf(&["/usr/lib/libfifo.so"], &[], &[], None),
        };
        let err = returns(move || {
            format!(
                "{:#}",
                resolve_with(&exe, &Sysroot::new(&root), &[], &src).unwrap_err()
            )
        });
        assert!(
            err.contains("`/usr/lib/libfifo.so`") && err.contains("not a regular file"),
            "{err}"
        );
    }

    // An --include is the operator's: a FIFO named there is not refused as a declared name.
    #[test]
    fn an_included_fifo_is_not_refused_as_a_declared_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        touch(&exe);
        let fifo = root.join("plug/plugin.fifo");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        mkfifo(&fifo);
        // The scripted read opens nothing and finds no ELF, so the FIFO is a leaf.
        let infos = HashMap::from([(canonical(&exe), elf(&[], &[], &[], None))]);
        let res = resolve_with(
            &exe,
            &Sysroot::new(root),
            &["/plug/plugin.fifo".to_string()],
            &MapSource { infos },
        )
        .unwrap();
        assert_eq!(res.libs.len(), 1, "{res:?}");
    }

    #[test]
    fn an_included_fifo_that_starts_like_an_elf_fails_in_2_0() {
        // 1.x did not warn for a file that is not a regular file, and kept it as a leaf.
        // The bytes decide now, so a FIFO whose writer sends the ELF magic and junk fails.
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("plugin.fifo");
        mkfifo(&fifo);
        let writer = fifo.clone();
        std::thread::spawn(move || {
            let _ = fs::write(&writer, b"\x7fELF and junk");
        });
        let err = returns(move || GoblinSource.read(&fifo).unwrap_err());
        assert!(err.is::<UnparsableElf>(), "{err:#}");
    }

    // A FIFO loader is refused by the stat before its open, so it cannot block, inside a sysroot
    // and at `/`.
    #[test]
    fn a_fifo_loader_is_refused_by_the_stat_before_any_open() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let fifo = root.join("lib64/ld-fifo.so.2");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        mkfifo(&fifo);
        let host = fifo.display().to_string();
        for (at, interp) in [
            (root.clone(), "/lib64/ld-fifo.so.2".to_string()),
            ("/".into(), host),
        ] {
            let exe = at.join("app/exe");
            let err = returns(move || {
                find_loader(&Sysroot::new(&at), &interp, &exe, &GoblinSource)
                    .map(|_| ())
                    .map_err(|e| format!("{e:#}"))
            })
            .unwrap_err();
            assert!(err.contains("not an ELF"), "{err}");
        }
    }

    // A FIFO swapped in after that stat reaches the one read: the open does not wait for a
    // writer, and the read is no ELF and keeps no pin. Through openat2, the walk, and at `/`.
    #[test]
    fn the_loaders_read_opens_a_fifo_without_blocking_and_reads_no_elf() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let fifo = root.join("lib64/ld-fifo.so.2");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        mkfifo(&fifo);
        for (at, walk) in [(root.clone(), false), (root, true), ("/".into(), false)] {
            let fifo = fifo.clone();
            let read = returns(move || {
                FORCE_WALK.with(|force| force.set(walk));
                GoblinSource
                    .read_pinned_in(&at, &fifo, true)
                    .map(|(info, pin)| (info.is_none(), pin.is_none()))
                    .map_err(|e| format!("{e:#}"))
            });
            assert_eq!(read, Ok((true, true)), "walk: {walk}");
        }
    }

    #[test]
    fn an_endless_device_fails_at_the_cap() {
        for dev in ["/dev/zero", "/dev/urandom"] {
            let err = read_bounded(Path::new(dev), TEST_CAP).unwrap_err();
            assert!(
                err.to_string()
                    .contains("is a device or a FIFO that yields more than 65536 bytes"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_elf_that_names_dev_zero_fails_instead_of_exhausting_memory() {
        // The read of /dev/zero used to grow one buffer until the host ran out of memory. A
        // name out of an ELF is now refused before the read; the cap still bounds --include.
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join("exe");
        touch(&exe);
        // A DT_NEEDED path, and a search dir plus a bare soname: both reach /dev/zero.
        for info in [
            elf(&["/dev/zero"], &[], &[], None),
            elf(&["zero"], &["/dev"], &[], None),
        ] {
            let src = ScriptedRoot {
                root: exe.clone(),
                info,
            };
            let err = resolve_with(&exe, &Sysroot::new("/"), &[], &src).unwrap_err();
            assert!(
                format!("{err:#}").contains("/dev/zero, and that is not a regular file"),
                "{err:#}"
            );
        }
    }

    #[test]
    fn a_procfs_file_reads_past_its_reported_length() {
        // A regular file that reports a length of 0, as every procfs file does.
        let path = Path::new("/proc/self/status");
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
        let bytes = read_bounded(path, DEVICE_READ_CAP).unwrap();
        assert!(bytes.starts_with(b"Name:"), "{bytes:?}");
    }

    #[test]
    fn a_regular_file_past_its_length_and_the_cap_fails() {
        // A small cap stands in for a file that grows without end, like a tracefs pipe.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("grows");
        fs::write(&path, [0u8; 64]).unwrap();
        assert_eq!(
            read_bounded(&path, 16).unwrap().len(),
            64,
            "its own length is fine"
        );
        let err = read_bounded(Path::new("/proc/self/status"), 16).unwrap_err();
        assert!(err.to_string().contains("more than 16 bytes"), "{err}");
    }

    #[test]
    fn a_finite_device_and_a_directory_read_as_before() {
        // /dev/null reads empty, as a plain read made it: a leaf, not an error.
        assert_eq!(
            read_bounded(Path::new("/dev/null"), 0).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(GoblinSource.read(Path::new("/dev/null")).unwrap(), None);
        let tmp = tempfile::tempdir().unwrap();
        assert!(GoblinSource.read(tmp.path()).is_err());
    }

    #[test]
    fn a_fifo_whose_writer_starts_late_is_read_whole() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("liblate.so");
        mkfifo(&fifo);
        // An ELF (this test binary), bigger than the pipe buffer, and under the read cap.
        let exe = fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(
            (exe.len() as u64) < DEVICE_READ_CAP,
            "the test binary outgrew the cap"
        );
        let want = parse_elf_info(&exe).unwrap();
        let writer_fifo = fifo.clone();
        // The writer opens only after the read has begun, and pauses mid-stream. If the read
        // returned first, this thread waits forever in its open, and the test still fails.
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            let mut w = fs::OpenOptions::new()
                .write(true)
                .open(&writer_fifo)
                .unwrap();
            let (head, tail) = exe.split_at(exe.len() / 2);
            let _ = w.write_all(head);
            std::thread::sleep(std::time::Duration::from_millis(100));
            let _ = w.write_all(tail);
        });
        let got = returns(move || GoblinSource.read(&fifo).map_err(|e| e.to_string()));
        assert_eq!(got, Ok(Some(want)));
    }

    #[test]
    fn a_fifo_fed_then_closed_reads_byte_identical() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("libfed.so");
        mkfifo(&fifo);
        // Bigger than the pipe buffer.
        let exe: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
        // A reader that never reads, so the writer opens at once and is mid-write (the data is
        // bigger than the pipe buffer) when the real read opens.
        let _hold = fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&fifo)
            .unwrap();
        let mut w = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        let data = exe.clone();
        std::thread::spawn(move || {
            let _ = w.write_all(&data);
        });
        let got = returns(move || read_bounded(&fifo, 2 << 20).map_err(|e| e.to_string()));
        let got = got.unwrap();
        assert!(got == exe, "read {} of {} bytes", got.len(), exe.len());
    }

    #[test]
    fn an_endless_fifo_fails_at_the_cap() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("libyes.so");
        mkfifo(&fifo);
        let writer_fifo = fifo.clone();
        // `yes > fifo`: the writer never closes, so only the cap ends the read.
        std::thread::spawn(move || {
            let mut w = fs::OpenOptions::new()
                .write(true)
                .open(&writer_fifo)
                .unwrap();
            while w.write_all(&[b'y'; 4096]).is_ok() {}
        });
        let err = returns(move || read_bounded(&fifo, TEST_CAP).unwrap_err().to_string());
        assert!(
            err.contains("is a device or a FIFO that yields more than 65536 bytes"),
            "{err}"
        );
    }

    #[test]
    fn a_regular_file_is_read_whole() {
        let tmp = tempfile::tempdir().unwrap();
        // Bigger than any one read, so stopping at a chunk boundary would show.
        let big = tmp.path().join("big");
        let data: Vec<u8> = (0..3 * 1024 * 1024 + 7u32)
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(&big, &data).unwrap();
        // The device cap does not apply to a regular file.
        assert!(read_bounded(&big, 0).unwrap() == fs::read(&big).unwrap());
        let empty = tmp.path().join("empty");
        fs::write(&empty, b"").unwrap();
        assert_eq!(read_bounded(&empty, 0).unwrap(), Vec::<u8>::new());

        // A real ELF (this test binary) yields the facts a plain read yields.
        let exe = std::env::current_exe().unwrap();
        let plain = fs::read(&exe).unwrap();
        assert!(read_bounded(&exe, 0).unwrap() == plain);
        assert_eq!(
            GoblinSource.read(&exe).unwrap(),
            Some(parse_elf_info(&plain).unwrap())
        );
    }

    #[test]
    fn a_regular_file_too_big_to_hold_fails_as_a_plain_read_does() {
        // Sparse, and bigger than any 64-bit address space maps, so the reserve always fails.
        // tmpfs holds that length, while ext4 caps a file far below it, so skip without tmpfs.
        let shm = tempfile::tempdir_in("/dev/shm").ok();
        let tmp = required!(shm, "no writable /dev/shm");
        let huge = tmp.path().join("huge");
        let held = fs::File::create(&huge).unwrap().set_len(1 << 62).ok();
        required!(held, "/dev/shm is not tmpfs");
        let err = read_bounded(&huge, 0).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("reading {}: out of memory", huge.display())
        );
    }

    #[test]
    fn a_platform_token_fails_only_where_it_has_no_value() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        touch(&exe);
        // `Err` carries the error text, `Ok` a resolution that went through.
        let resolve_with_needed =
            |machine: u16, needed: &[&str], rpaths: &[&str], runpaths: &[&str]| {
                // One bare soname, so the object has a search to run. It need not resolve.
                let mut info = elf(needed, rpaths, runpaths, None);
                info.machine = machine;
                let infos = HashMap::from([(canonical(&exe), info)]);
                resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
                    .map(|_| ())
                    .map_err(|e| format!("{e:#}"))
            };
        let resolve_as = |machine: u16, rpaths: &[&str], runpaths: &[&str]| {
            resolve_with_needed(machine, &["libx.so"], rpaths, runpaths)
        };
        let clean = |r: Result<(), String>| r.is_ok();
        let riscv = goblin::elf::header::EM_RISCV;

        let e = resolve_as(riscv, &[], &["/opt/$PLATFORM/lib", "/opt/plain"]).unwrap_err();
        assert!(e.contains("`/opt/$PLATFORM/lib`"), "{e}");
        // It names the architecture, the file, the directory searched in its place, and the fix.
        assert!(
            e.contains("(RISCV)")
                && e.contains(&canonical(&exe).display().to_string())
                && e.contains("as `/opt//lib`")
                && e.contains("Write the directory name"),
            "{e}"
        );
        assert!(resolve_as(riscv, &["/opt/${PLATFORM}"], &[]).is_err());
        // A name glued to the token still names it, so the entry is refused too.
        assert!(resolve_as(riscv, &[], &["/opt/$PLATFORMx"]).is_err());

        // The entry is text from an untrusted binary. It must not reach the terminal raw.
        let e = resolve_as(riscv, &[], &["/opt/$PLATFORM\nwarning forged\x1b[2J"]).unwrap_err();
        assert!(!e.contains('\n') && !e.contains('\x1b'), "{e}");
        assert!(e.contains("\\nwarning forged\\u{1b}[2J"), "{e}");

        // No bare soname means no search: nothing is needed, or the one entry is a path.
        let tokened = ["/opt/$PLATFORM/lib"];
        assert!(clean(resolve_with_needed(riscv, &[], &[], &tokened)));
        assert!(clean(resolve_with_needed(
            riscv,
            &["/abs/libx.so"],
            &[],
            &tokened
        )));
        // RPATH differs: a child inherits it, so one path-style entry is enough to fail.
        assert!(resolve_with_needed(riscv, &["/abs/libx.so"], &tokened, &[]).is_err());
        assert!(clean(resolve_with_needed(riscv, &[], &tokened, &[])));

        // A named architecture expands the token, so there is nothing to refuse.
        let x86 = goblin::elf::header::EM_X86_64;
        assert!(clean(resolve_as(x86, &[], &["/opt/$PLATFORM/lib"])));
        // glibc ignores RPATH when RUNPATH is set, so the token in it is never searched.
        assert!(clean(resolve_as(
            riscv,
            &["/opt/$PLATFORM"],
            &["/opt/plain"]
        )));
    }

    #[test]
    fn rpath_is_inherited_but_runpath_is_not() {
        // Graph: exe -> libmid -> libleaf. libleaf sits in a dir only reachable from
        // the exe's search path, so it resolves only when that path is transitive.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (exe, _mid, _leaf, mut infos) = chain_fixture(root);
        let sysroot = Sysroot::new(root);

        // RPATH on the exe is inherited by libmid's own lookups, so libleaf resolves.
        let source = MapSource {
            infos: infos.clone(),
        };
        let res = resolve_with(&exe, &sysroot, &[], &source).unwrap();
        assert!(res.missing.is_empty(), "rpath variant: {:?}", res.missing);
        assert!(has(&res, "libleaf.so"));
        assert!(res.interpreter.is_some(), "loader should resolve");

        // Same graph, but the exe uses RUNPATH. It applies to libmid (the exe's own
        // NEEDED) yet must NOT carry to libmid's search for libleaf.
        infos.insert(
            canonical(&exe),
            elf(
                &["libmid.so"],
                &[],
                &["$ORIGIN/libs"],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        let res = resolve_with(&exe, &sysroot, &[], &MapSource { infos }).unwrap();
        assert!(has(&res, "libmid.so"), "runpath resolves the direct dep");
        assert!(
            res.missing.contains(&"libleaf.so".to_string()),
            "runpath must not be inherited by children"
        );
    }

    #[test]
    fn an_rpath_beside_a_runpath_is_ignored_and_not_inherited() {
        // Graph: exe -> libmid (RUNPATH run, RPATH rp) -> libown, and -> libleaf -> libdeep.
        // glibc ignores the RPATH of an object that also has RUNPATH, for that object and
        // for everything below it. libown and libdeep are only in the RPATH directory: libmid
        // itself does not find the first, and libleaf does not inherit a path to the second.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        let mid = root.join("usr/lib/libmid.so");
        let leaf = root.join("usr/lib/run/libleaf.so");
        let deep = root.join("usr/lib/rp/libdeep.so");
        let own = root.join("usr/lib/rp/libown.so");
        for p in [&exe, &mid, &leaf, &deep, &own] {
            touch(p);
        }
        let infos = HashMap::from([
            (canonical(&exe), elf(&["libmid.so"], &[], &[], None)),
            (
                canonical(&mid),
                elf(
                    &["libleaf.so", "libown.so"],
                    &["$ORIGIN/rp"],
                    &["$ORIGIN/run"],
                    None,
                ),
            ),
            (canonical(&leaf), elf(&["libdeep.so"], &[], &[], None)),
            (canonical(&deep), elf(&[], &[], &[], None)),
            (canonical(&own), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();

        let sonames: Vec<&str> = res.libs.iter().map(|l| l.soname.as_str()).collect();
        assert_eq!(sonames, ["libmid.so", "libleaf.so"]);
        let mut missing = res.missing.clone();
        missing.sort();
        assert_eq!(missing, ["libdeep.so", "libown.so"]);
    }

    #[test]
    fn an_object_with_runpath_does_not_search_an_inherited_rpath() {
        // Graph: exe (RPATH app/libs) -> libmid (RUNPATH elsewhere) -> libleaf.
        // glibc skips every RPATH, the ancestors' included, for an object that has RUNPATH.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let mid = root.join("app/libs/libmid.so");
        let rpath_leaf = root.join("app/libs/libleaf.so");
        let system_leaf = root.join("usr/lib/libleaf.so");
        for p in [&exe, &mid, &rpath_leaf] {
            touch(p);
        }
        let graph = |mid_runpaths: &[&str]| {
            HashMap::from([
                (
                    canonical(&exe),
                    elf(&["libmid.so"], &["$ORIGIN/libs"], &[], None),
                ),
                (
                    canonical(&mid),
                    elf(&["libleaf.so"], &[], mid_runpaths, None),
                ),
                // Both copies are plain parsable leaves, wherever they are found.
                (canonical(&rpath_leaf), elf(&[], &[], &[], None)),
                (root.join("usr/lib/libleaf.so"), elf(&[], &[], &[], None)),
            ])
        };
        let resolve = |infos| resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });
        let leaf_path = |res: &Resolution| {
            res.libs
                .iter()
                .find(|l| l.soname == "libleaf.so")
                .map(|l| l.path.clone())
        };

        // Only the RPATH copy exists. The loader would not find it, so the program cannot
        // start on the host: unresolved, with no fallback to the old search.
        let res = resolve(graph(&["/opt/elsewhere"])).unwrap();
        assert_eq!(leaf_path(&res), None);
        assert_eq!(res.missing, ["libleaf.so"]);
        // The exe's own lookup still searches its RPATH.
        assert!(has(&res, "libmid.so"));
        // One hint names the cause and the fix: the dir, the object, RUNPATH.
        assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
        let hint = &res.hints[0];
        let libs_dir = root.join("app/libs").display().to_string();
        assert!(
            hint.contains("`libleaf.so`")
                && hint.contains(&format!("is in {libs_dir},"))
                && hint.contains(&canonical(&mid).display().to_string())
                && hint.contains(&format!("a RUNPATH that lists {libs_dir}")),
            "{hint}"
        );
        assert!(!hint.chars().any(breaks_a_line), "{hint:?}");

        // A second copy sits in a default directory. That is the one the loader uses, so it
        // is the one to stage: the old search staged the RPATH copy, a different file than
        // the program runs with on the host. Found the faithful way, so no warning.
        touch(&system_leaf);
        let res = resolve(graph(&["/opt/elsewhere"])).unwrap();
        assert_eq!(leaf_path(&res), Some(canonical(&system_leaf)));
        assert!(res.hints.is_empty(), "{:?}", res.hints);

        // Without RUNPATH on libmid the inherited RPATH is in force and comes first, as it
        // always did, with nothing to warn about.
        let res = resolve(graph(&[])).unwrap();
        assert_eq!(leaf_path(&res), Some(canonical(&rpath_leaf)));
    }

    #[test]
    fn a_child_of_a_runpath_object_still_inherits_the_ancestors_rpath() {
        // Graph: exe (RPATH app/libs) -> libmid (RUNPATH elsewhere) -> libchild (no tags)
        // -> libleaf, only in app/libs. RUNPATH stops RPATH for libmid's own lookups only:
        // glibc walks libchild's loader chain past libmid to the exe's RPATH.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let mid = root.join("usr/lib/libmid.so");
        let child = root.join("usr/lib/libchild.so");
        let leaf = root.join("app/libs/libleaf.so");
        for p in [&exe, &mid, &child, &leaf] {
            touch(p);
        }
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libmid.so"], &["$ORIGIN/libs"], &[], None),
            ),
            (
                canonical(&mid),
                elf(&["libchild.so"], &[], &["/opt/elsewhere"], None),
            ),
            (canonical(&child), elf(&["libleaf.so"], &[], &[], None)),
            (canonical(&leaf), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        let leaf_path = res
            .libs
            .iter()
            .find(|l| l.soname == "libleaf.so")
            .map(|l| l.path.clone());
        assert_eq!(leaf_path, Some(canonical(&leaf)));
        assert!(res.missing.is_empty(), "{:?}", res.missing);
    }

    // Where one direct dep of app/exe resolved to, for the colon-list tests below.
    fn resolve_one(root: &Path, rpaths: &[&str], runpaths: &[&str]) -> Option<PathBuf> {
        let exe = root.join("app/exe");
        touch(&exe);
        let mut infos =
            HashMap::from([(canonical(&exe), elf(&["libfoo.so"], rpaths, runpaths, None))]);
        // Every copy the tests place is a parsable leaf.
        for dir in ["app", "app/a", "app/b", "app/x86_64", "app/x", "app/x:y"] {
            infos.insert(
                canonical(&root.join(dir).join("libfoo.so")),
                elf(&[], &[], &[], None),
            );
        }
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        res.libs.first().map(|l| l.path.clone())
    }

    #[test]
    fn each_colon_entry_of_rpath_and_runpath_is_searched_in_order() {
        // ld joins several -rpath flags into one string, and ld.so splits it on ':'
        // (`decompose_rpath`). A missing first entry does not hide a later one.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let a = root.join("app/a/libfoo.so");
        touch(&a);
        for list in [
            "/opt/none:$ORIGIN/a",
            "$ORIGIN/a:/opt/none",
            "${ORIGIN}/a/:/x",
        ] {
            assert_eq!(
                resolve_one(root, &[list], &[]),
                Some(canonical(&a)),
                "RPATH {list}"
            );
            assert_eq!(
                resolve_one(root, &[], &[list]),
                Some(canonical(&a)),
                "RUNPATH {list}"
            );
        }
        // A library in two entries comes from the first, as the loader takes it.
        let b = root.join("app/b/libfoo.so");
        touch(&b);
        for (list, first) in [("$ORIGIN/a:$ORIGIN/b", &a), ("$ORIGIN/b:$ORIGIN/a", &b)] {
            assert_eq!(
                resolve_one(root, &[list], &[]),
                Some(canonical(first)),
                "{list}"
            );
            assert_eq!(
                resolve_one(root, &[], &[list]),
                Some(canonical(first)),
                "{list}"
            );
        }
        // Each entry expands its own tokens: `$PLATFORM` here, `$ORIGIN` in the next one.
        let arch = root.join("app/x86_64/libfoo.so");
        touch(&arch);
        let list = "/opt/none:$ORIGIN/$PLATFORM:$ORIGIN/a";
        assert_eq!(resolve_one(root, &[], &[list]), Some(canonical(&arch)));
    }

    #[test]
    fn an_empty_colon_entry_is_not_searched() {
        // To ld.so an empty entry (a leading, trailing or doubled ':') is the working
        // directory the program starts in, which a build cannot know. So it is skipped, and
        // in particular it does not stand for the object's own directory.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let beside = root.join("app/libfoo.so");
        touch(&beside);
        for list in [":/opt/none", "/opt/none:", "/opt/none::/x", ":"] {
            assert_eq!(resolve_one(root, &[list], &[]), None, "RPATH {list}");
            assert_eq!(resolve_one(root, &[], &[list]), None, "RUNPATH {list}");
        }
        // The entries around an empty one are still searched.
        let a = root.join("app/a/libfoo.so");
        touch(&a);
        for list in [":$ORIGIN/a", "$ORIGIN/a:", "/opt/none::$ORIGIN/a"] {
            assert_eq!(
                resolve_one(root, &[list], &[]),
                Some(canonical(&a)),
                "RPATH {list}"
            );
            assert_eq!(
                resolve_one(root, &[], &[list]),
                Some(canonical(&a)),
                "RUNPATH {list}"
            );
        }
    }

    #[test]
    fn a_platform_token_is_judged_per_colon_entry() {
        // The `$PLATFORM` refusal names the one entry that holds the token, not the list.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        let resolve_riscv = |rpaths: &[&str], runpaths: &[&str]| {
            let mut info = elf(&["libx.so"], rpaths, runpaths, None);
            info.machine = goblin::elf::header::EM_RISCV;
            let infos = HashMap::from([(canonical(&exe), info)]);
            resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos })
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
        for (rpaths, runpaths) in [
            (&["/opt/plain:/opt/$PLATFORM/lib"][..], &[][..]),
            (&[][..], &["/opt/plain:/opt/$PLATFORM/lib:$ORIGIN"][..]),
        ] {
            let e = resolve_riscv(rpaths, runpaths).unwrap_err();
            assert!(
                e.contains("search path `/opt/$PLATFORM/lib` in") && e.contains("as `/opt//lib`"),
                "{e}"
            );
        }
        // A list with no token in any entry is not refused.
        assert!(resolve_riscv(&[], &["/opt/plain:$ORIGIN::"]).is_ok());
    }

    #[test]
    fn an_inherited_rpath_list_is_split_too() {
        // Graph: exe (RPATH "/opt/none:$ORIGIN/libs") -> libmid -> libleaf, both in app/libs.
        // The child searches the split list it inherits. With RUNPATH on libmid it searches
        // none of it, and the hint names the one directory that holds the library.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let mid = root.join("app/libs/libmid.so");
        let leaf = root.join("app/libs/libleaf.so");
        for p in [&exe, &mid, &leaf] {
            touch(p);
        }
        let graph = |mid_runpaths: &[&str]| {
            HashMap::from([
                (
                    canonical(&exe),
                    elf(&["libmid.so"], &["/opt/none:$ORIGIN/libs"], &[], None),
                ),
                (
                    canonical(&mid),
                    elf(&["libleaf.so"], &[], mid_runpaths, None),
                ),
                (canonical(&leaf), elf(&[], &[], &[], None)),
            ])
        };
        let resolve = |infos| resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos });

        let res = resolve(graph(&[])).unwrap();
        assert!(has(&res, "libleaf.so") && res.missing.is_empty(), "{res:?}");

        let res = resolve(graph(&["/opt/a:/opt/b"])).unwrap();
        assert_eq!(res.missing, ["libleaf.so"]);
        let libs_dir = root.join("app/libs").display().to_string();
        assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
        assert!(
            res.hints[0].contains(&format!("is in {libs_dir},")),
            "{}",
            res.hints[0]
        );
    }

    #[test]
    fn a_directory_named_with_a_colon_is_still_found_after_the_split_misses() {
        // ld.so splits `$ORIGIN/x:y` into `$ORIGIN/x` and `y`, but the image's ld.so.cache
        // lists the staged `x:y` directory, so 1.x images with it start. Keep that result.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let colon = root.join("app/x:y/libfoo.so");
        touch(&colon);
        let list = "$ORIGIN/x:y";
        assert_eq!(
            resolve_one(root, &[list], &[]),
            Some(canonical(&colon)),
            "RPATH"
        );
        assert_eq!(
            resolve_one(root, &[], &[list]),
            Some(canonical(&colon)),
            "RUNPATH"
        );
        // A copy that a split entry reaches comes first, as the loader takes it.
        let split = root.join("app/x/libfoo.so");
        touch(&split);
        assert_eq!(resolve_one(root, &[], &[list]), Some(canonical(&split)));

        // An inherited RPATH keeps the whole-string reading for the child too.
        let exe = root.join("app/exe");
        let mid = root.join("app/x:y/libmid.so");
        let leaf = root.join("app/x:y/libleaf.so");
        for p in [&mid, &leaf] {
            touch(p);
        }
        let infos = HashMap::from([
            (canonical(&exe), elf(&["libmid.so"], &[list], &[], None)),
            (canonical(&mid), elf(&["libleaf.so"], &[], &[], None)),
            (canonical(&leaf), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(has(&res, "libleaf.so") && res.missing.is_empty(), "{res:?}");
    }

    // Resolve app/exe, which needs `needed` through the search path `list` (RPATH or
    // RUNPATH), with the only copy at app/x:y/<needed>, whose DT_SONAME is `file_soname`.
    fn resolve_in_colon_dir(
        root: &Path,
        needed: &str,
        file_soname: Option<&str>,
        rpath: bool,
    ) -> Resolution {
        let exe = root.join("app/exe");
        let lib = root.join("app/x:y").join(needed);
        touch(&exe);
        touch(&lib);
        let list = ["$ORIGIN/x:y"];
        let (rpaths, runpaths): (&[&str], &[&str]) =
            if rpath { (&list, &[]) } else { (&[], &list) };
        let mut lib_info = elf(&[], &[], &[], None);
        lib_info.soname = file_soname.map(str::to_owned);
        let infos = HashMap::from([
            (canonical(&exe), elf(&[needed], rpaths, runpaths, None)),
            (canonical(&lib), lib_info),
        ]);
        resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap()
    }

    #[test]
    fn is_dso_is_the_names_ldconfig_caches() {
        for name in [
            "libc.so.6",
            "libx.so",
            "libfoo.sox",
            "libfoo-2.0.so",
            "ld-linux.so.2",
            "ld-2.12.so",
            "ld.so.1",
            "ld64.so.2",
        ] {
            assert!(is_dso(name.as_bytes()), "{name}");
        }
        for name in [
            "c.so.6",
            "foo.so",
            "libc.a",
            "ld-linux",
            "ld.so",
            "ld64.so",
            "notes.txt",
        ] {
            assert!(!is_dso(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn the_whole_string_fallback_finds_only_names_that_ldconfig_caches() {
        // A library in a directory named `x:y` loads only through the image's ld.so.cache,
        // and glibc's ldconfig (`_dl_is_dso`) caches only `lib*.so*`, `ld-*.so*`, `ld.so.*`
        // and `ld64.so.*`. Measured on glibc 2.41: `foo.so` there packed and exited 127.
        for needed in [
            "libfoo.so",
            "libfoo.so.1",
            "libfoo-2.0.so",
            "libfoo.sox",
            "ld-linux-x86-64.so.2",
            "ld-2.12.so",
            "ld.so.1",
            "ld64.so.1",
        ] {
            for rpath in [true, false] {
                let tmp = tempfile::tempdir().unwrap();
                let root = &canonical(tmp.path());
                let res = resolve_in_colon_dir(root, needed, None, rpath);
                assert!(
                    has(&res, needed) && res.missing.is_empty() && res.hints.is_empty(),
                    "{needed} (rpath {rpath}): {res:?}"
                );
            }
        }
        for needed in [
            "foo.so",
            "foo.so.1",
            "libfoo",
            "libfoo.a",
            "ld.so",
            "ld64.so",
            "ld-linux",
            "Libfoo.so",
            "xlibfoo.so",
        ] {
            for rpath in [true, false] {
                let tmp = tempfile::tempdir().unwrap();
                let root = &canonical(tmp.path());
                let res = resolve_in_colon_dir(root, needed, None, rpath);
                assert_eq!(res.missing, [needed], "{needed} (rpath {rpath}): {res:?}");
                assert!(res.libs.is_empty(), "{needed}: {res:?}");
                let dir = root.join("app/x:y").display().to_string();
                assert_eq!(res.hints.len(), 1, "{needed}: {:?}", res.hints);
                let hint = &res.hints[0];
                assert!(
                    hint.contains(&format!("`{needed}` is in {dir}, a directory"))
                        && hint.contains("ld.so splits")
                        && hint.contains("caches only names that start with `lib` or `ld-`"),
                    "{hint}"
                );
                assert!(!hint.chars().any(breaks_a_line), "{hint:?}");
            }
        }
    }

    #[test]
    fn the_whole_string_fallback_needs_the_soname_that_ldconfig_keys_on() {
        // ldconfig keys the cache by DT_SONAME, and by the file name only when there is none.
        // ld.so looks up the NEEDED name, so a file with another SONAME is not found.
        for (soname, found) in [(None, true), (Some("libfoo.so"), true)] {
            let tmp = tempfile::tempdir().unwrap();
            let res = resolve_in_colon_dir(tmp.path(), "libfoo.so", soname, false);
            assert_eq!(has(&res, "libfoo.so"), found, "{soname:?}: {res:?}");
            assert!(res.hints.is_empty(), "{:?}", res.hints);
        }
        for rpath in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let res = resolve_in_colon_dir(tmp.path(), "libfoo.so", Some("libbar.so.1"), rpath);
            assert_eq!(res.missing, ["libfoo.so"], "{res:?}");
            assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
            assert!(
                res.hints[0].contains("its SONAME `libbar.so.1`"),
                "{}",
                res.hints[0]
            );
        }
    }

    #[test]
    fn an_inherited_whole_string_rpath_applies_the_ldconfig_rule_too() {
        // exe (RPATH `$ORIGIN/x:y`) -> libmid in x:y -> foo.so, also in x:y. libmid loads
        // from the cache, foo.so has no cache entry, so it is missing.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        let mid = root.join("app/x:y/libmid.so");
        let leaf = root.join("app/x:y/foo.so");
        for p in [&exe, &mid, &leaf] {
            touch(p);
        }
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libmid.so"], &["$ORIGIN/x:y"], &[], None),
            ),
            (canonical(&mid), elf(&["foo.so"], &[], &[], None)),
            (canonical(&leaf), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(has(&res, "libmid.so"), "{res:?}");
        assert_eq!(res.missing, ["foo.so"], "{res:?}");
        assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
    }

    #[test]
    fn a_name_ldconfig_skips_in_a_colon_dir_comes_from_a_default_dir() {
        // The skipped copy does not hide a copy in a default directory, which ld.so finds.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let colon = root.join("app/x:y/foo.so");
        let default = root.join("usr/lib/foo.so");
        for p in [&exe, &colon, &default] {
            touch(p);
        }
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["foo.so"], &[], &["$ORIGIN/x:y"], None),
            ),
            (canonical(&colon), elf(&[], &[], &[], None)),
            (canonical(&default), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(
            res.libs.first().map(|l| l.path.clone()),
            Some(canonical(&default)),
            "{res:?}"
        );
        assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
    }

    #[test]
    fn an_include_in_a_colon_dir_stages_whatever_its_name_and_soname() {
        // --include is the operator's request to stage a file, which the program may open by
        // path or by its SONAME. So the ldconfig rule for DT_NEEDED names does not apply: a
        // data file, a plugin with a non-lib name and a dev name with another SONAME all
        // stage from x:y, as in 1.x, and a same-named default-dir copy does not take over.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/exe");
        let conf = root.join("app/x:y/app.conf");
        let plugin = root.join("app/x:y/plugin.so");
        let default_plugin = root.join("usr/lib/plugin.so");
        let devname = root.join("app/x:y/libfoo.so");
        for p in [&exe, &conf, &plugin, &default_plugin, &devname] {
            touch(p);
        }
        let mut dev_info = elf(&[], &[], &[], None);
        dev_info.soname = Some("libfoo.so.1".into());
        // app.conf has no facts: the source reads it as a file that is not an ELF.
        let infos = HashMap::from([
            (canonical(&exe), elf(&[], &[], &["$ORIGIN/x:y"], None)),
            (canonical(&plugin), elf(&[], &[], &[], None)),
            (canonical(&default_plugin), elf(&[], &[], &[], None)),
            (canonical(&devname), dev_info),
        ]);
        let includes = ["app.conf", "plugin.so", "libfoo.so"].map(String::from);
        let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
        let staged: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
        assert_eq!(
            staged,
            [canonical(&conf), canonical(&plugin), canonical(&devname)],
            "{res:?}"
        );
    }

    #[test]
    fn the_runpath_hint_does_not_advise_a_colon_dir_that_ldconfig_skips() {
        // exe (RPATH `$ORIGIN/x:y`) -> libmid (RUNPATH elsewhere) -> foo.so and libbar.so,
        // both only in x:y. A RUNPATH that lists x:y would find libbar.so through the cache,
        // but not foo.so, so only libbar.so gets that advice.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        let mid = root.join("app/x:y/libmid.so");
        let foo = root.join("app/x:y/foo.so");
        let bar = root.join("app/x:y/libbar.so");
        for p in [&exe, &mid, &foo, &bar] {
            touch(p);
        }
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libmid.so"], &["$ORIGIN/x:y"], &[], None),
            ),
            (
                canonical(&mid),
                elf(&["foo.so", "libbar.so"], &[], &["/opt/none"], None),
            ),
            (canonical(&foo), elf(&[], &[], &[], None)),
            (canonical(&bar), elf(&[], &[], &[], None)),
        ]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, ["foo.so", "libbar.so"], "{res:?}");
        assert_eq!(res.hints.len(), 1, "{:?}", res.hints);
        assert!(
            res.hints[0].starts_with("`libbar.so` is in ")
                && res.hints[0].contains("a RUNPATH that lists"),
            "{}",
            res.hints[0]
        );
    }

    // decision-019: an entry ld.so does not search resolves as before and earns one note.
    // Returns the resolution, the exe's path and the library's.
    fn resolve_through(
        rpaths: &[&str],
        runpaths: &[&str],
        lib_dir: &str,
    ) -> (Resolution, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        let lib = root.join(lib_dir).join("libfoo.so.1");
        touch(&exe);
        touch(&lib);
        let mut infos = HashMap::new();
        infos.insert(exe.clone(), elf(&["libfoo.so.1"], rpaths, runpaths, None));
        infos.insert(lib.clone(), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        (res, exe, lib)
    }

    #[test]
    fn an_entry_ld_so_does_not_search_resolves_as_before_and_is_noted_once() {
        let skip = "ld.so does not search this entry, because";
        let cache = "so `libfoo.so.1` loads only through the image's ld.so.cache";
        let empty = "it ignores an empty string";
        let relative =
            "it reads a relative entry against the working directory, not the object's directory";
        let token = "it expands `$ORIGIN`, `$LIB` and `$PLATFORM` only when no letter, digit or \
                     `_` follows the name";
        let cases: [(&[&str], &[&str], &str, &str); 7] = [
            (
                &[""],
                &[],
                "a",
                "{exe} has an empty RPATH string: {skip} {empty}, {cache}",
            ),
            (
                &[],
                &[""],
                "a",
                "{exe} has an empty RUNPATH string: {skip} {empty}, {cache}",
            ),
            (
                &["lib"],
                &[],
                "a/lib",
                "RPATH entry `lib` of {exe}: {skip} {relative}, {cache}",
            ),
            (
                &[],
                &["lib"],
                "a/lib",
                "RUNPATH entry `lib` of {exe}: {skip} {relative}, {cache}",
            ),
            (
                &[],
                &["$ORIGINX"],
                "aX",
                "RUNPATH entry `$ORIGINX` of {exe}: {skip} {token}, {cache}",
            ),
            (
                &[],
                &["$ORIGIN_x"],
                "a_x",
                "RUNPATH entry `$ORIGIN_x` of {exe}: {skip} {token}, {cache}",
            ),
            (
                &[],
                &["/$LIBx"],
                "lib64x",
                "RUNPATH entry `/$LIBx` of {exe}: {skip} {token}, {cache}",
            ),
        ];
        for (rpaths, runpaths, lib_dir, note) in cases {
            let (res, exe, lib) = resolve_through(rpaths, runpaths, lib_dir);
            // The result is what it always was: the library resolves where it sits.
            assert!(
                res.missing.is_empty(),
                "{rpaths:?} {runpaths:?}: {:?}",
                res.missing
            );
            assert_eq!(res.libs.len(), 1, "{rpaths:?} {runpaths:?}");
            assert_eq!(res.libs[0].path, lib, "{rpaths:?} {runpaths:?}");
            let want = note
                .replace("{exe}", &printable(&exe))
                .replace("{skip}", skip)
                .replace("{empty}", empty)
                .replace("{relative}", relative)
                .replace("{token}", token)
                .replace("{cache}", cache);
            assert_eq!(res.notes, vec![want], "{rpaths:?} {runpaths:?}");
        }
    }

    #[test]
    fn an_entry_ld_so_searches_gets_no_note() {
        // `${ORIGIN}x` expands in glibc too, and an absolute entry is searched as written.
        for (runpaths, lib_dir) in [(&["${ORIGIN}x"][..], "ax"), (&["$ORIGIN/lib"], "a/lib")] {
            let (res, ..) = resolve_through(&[], runpaths, lib_dir);
            assert!(
                res.missing.is_empty() && res.notes.is_empty(),
                "{runpaths:?}: {res:?}"
            );
        }
        // An empty string beside `$ORIGIN`: ld.so finds the same file through `$ORIGIN`.
        let (res, ..) = resolve_through(&["", "$ORIGIN"], &[], "a");
        assert!(res.missing.is_empty() && res.notes.is_empty(), "{res:?}");
    }

    #[test]
    fn a_noted_library_ldconfig_does_not_cache_is_named_as_unloadable() {
        // The note promises the image's ld.so.cache, so it must hold only where ldconfig
        // caches the file under the needed name. The result is still the same.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        let plugin = root.join("a/lib/foo.so");
        let other = root.join("a/lib/libbar.so.1");
        for p in [&exe, &plugin, &other] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(&["foo.so", "libbar.so.1"], &[], &["lib"], None),
        );
        infos.insert(plugin.clone(), elf(&[], &[], &[], None));
        let mut bar = elf(&[], &[], &[], None);
        bar.soname = Some("libbar.so.2".into());
        infos.insert(other.clone(), bar);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 2, "{res:?}");
        assert_eq!(
            res.notes,
            vec![format!(
                "RUNPATH entry `lib` of {}: ld.so does not search this entry, because it reads a \
                 relative entry against the working directory, not the object's directory. The \
                 image's ld.so cannot find `foo.so` either, because ldconfig does not cache it \
                 under that name: it caches only names that start with `lib` or `ld-` and hold \
                 `.so`, or start with `ld.so.` or `ld64.so.`. The image's ld.so cannot find \
                 `libbar.so.1` either, because ldconfig does not cache it under that name: it \
                 lists the file by its SONAME `libbar.so.2`",
                printable(&exe)
            )]
        );
    }

    #[test]
    fn an_entry_that_names_a_default_directory_gets_no_note() {
        // ld.so searches the default directories after RUNPATH, on the host and in the image.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("usr/lib64/exe");
        let lib = root.join("usr/lib64/libfoo.so.1");
        touch(&exe);
        touch(&lib);
        let mut infos = HashMap::new();
        infos.insert(exe.clone(), elf(&["libfoo.so.1"], &[], &[""], None));
        infos.insert(lib.clone(), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 1);
        assert!(res.notes.is_empty(), "{:?}", res.notes);
    }

    // Resolve `a/exe`, which needs `needed`, with `files` (relative to the root) present.
    fn resolve_files(
        needed: &str,
        rpaths: &[&str],
        runpaths: &[&str],
        files: &[&str],
    ) -> (Resolution, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        touch(&exe);
        let mut infos = HashMap::new();
        infos.insert(exe.clone(), elf(&[needed], rpaths, runpaths, None));
        for file in files {
            let path = root.join(file);
            touch(&path);
            infos.insert(path, elf(&[], &[], &[], None));
        }
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        (res, root)
    }

    #[test]
    fn a_missing_library_under_a_cpu_platform_name_gets_a_hint() {
        // decision-018: `$PLATFORM` stays `x86_64`, so the library is still missing, and the
        // hint names the copy that glibc would load on some Intel CPUs.
        let cases: [(&[&str], &[&str], &str, &str); 3] = [
            (
                &[],
                &["$ORIGIN/$PLATFORM"],
                "haswell",
                "RUNPATH entry `$ORIGIN/$PLATFORM`",
            ),
            (
                &["$ORIGIN/${PLATFORM}"],
                &[],
                "xeon_phi",
                "RPATH entry `$ORIGIN/${PLATFORM}`",
            ),
            (
                &[],
                &["/opt/none:$ORIGIN/$PLATFORM/lib"],
                "haswell",
                "RUNPATH entry `$ORIGIN/$PLATFORM/lib`",
            ),
        ];
        for (rpaths, runpaths, name, entry) in cases {
            let sub = if entry.ends_with("lib`") { "/lib" } else { "" };
            let (res, root) = resolve_files(
                "libfoo.so.1",
                rpaths,
                runpaths,
                &[&format!("a/{name}{sub}/libfoo.so.1")],
            );
            assert_eq!(res.missing, ["libfoo.so.1"], "{entry}");
            assert!(
                res.libs.is_empty() && res.notes.is_empty(),
                "{entry}: {res:?}"
            );
            let a = root.join("a");
            let want = format!(
                "`libfoo.so.1` is in {}, which {entry} of {} names only on an Intel CPU that \
                 glibc names `{name}`. Scratchsmith reads `$PLATFORM` as `x86_64`, as glibc does \
                 on every other x86_64 CPU, so it does not use that copy. Put an `x86_64` build \
                 of `libfoo.so.1` in {}.",
                a.join(format!("{name}{sub}")).display(),
                a.join("exe").display(),
                a.join(format!("x86_64{sub}")).display(),
            );
            assert_eq!(res.hints, [want], "{entry}");
        }
    }

    #[test]
    fn a_cpu_copy_under_the_old_lib_value_gets_no_cpu_hint() {
        // ld.so expands `$LIB` to glibc's value only, so on a Debian layout it names neither
        // `lib64/haswell` nor `lib64/x86_64`: a hint that points there would be wrong.
        let hints_for = |copy: &str| {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            fs::create_dir_all(root.join("usr/lib")).unwrap();
            std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
            touch(&root.join("usr/lib/x86_64-linux-gnu/libc.so.6"));
            let exe = root.join("opt/app/bin/exe");
            touch(&exe);
            let lib = root.join("opt/app").join(copy).join("libfoo.so.1");
            touch(&lib);
            let mut infos = HashMap::new();
            infos.insert(
                canonical(&exe),
                elf(&["libfoo.so.1"], &[], &["$ORIGIN/../$LIB/$PLATFORM"], None),
            );
            infos.insert(canonical(&lib), elf(&[], &[], &[], None));
            let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
            assert_eq!(res.missing, ["libfoo.so.1"], "{copy}: {res:?}");
            res.hints
        };
        assert_eq!(hints_for("lib64/haswell"), [] as [String; 0]);
        // The glibc value still gets its hint.
        let hints = hints_for("lib/x86_64-linux-gnu/haswell");
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(
            hints[0].contains("lib/x86_64-linux-gnu/x86_64"),
            "{hints:?}"
        );
    }

    #[test]
    fn a_shipped_library_notes_an_unused_cpu_platform_copy_next_to_it() {
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/$PLATFORM"],
            &["a/x86_64/libfoo.so.1", "a/haswell/libfoo.so.1"],
        );
        let a = root.join("a");
        // Staged as before: the x86_64 copy only.
        assert_eq!(res.libs.len(), 1);
        assert_eq!(res.libs[0].path, a.join("x86_64/libfoo.so.1"));
        assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
        let want = format!(
            "`libfoo.so.1` ships from {}. On an Intel CPU that glibc names `haswell`, ld.so reads \
             `$PLATFORM` in RUNPATH entry `$ORIGIN/$PLATFORM` of {} as `haswell` and loads the \
             copy in {} instead, which the image leaves out. The image loads the shipped copy on \
             every CPU",
            a.join("x86_64/libfoo.so.1").display(),
            a.join("exe").display(),
            a.join("haswell").display(),
        );
        assert_eq!(res.notes, [want]);
    }

    #[test]
    fn an_unused_cpu_copy_of_a_name_ldconfig_does_not_cache_says_the_image_cannot_load_it() {
        let files = ["a/x86_64/foo.so", "a/xeon_phi/foo.so"];
        let (res, _) = resolve_files("foo.so", &[], &["$ORIGIN/$PLATFORM"], &files);
        assert_eq!(res.libs.len(), 1);
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains("`xeon_phi`")
                && res.notes[0].ends_with(
                    ". On such a CPU the image's ld.so cannot find `foo.so` at all, because \
                     ldconfig does not cache the shipped copy under that name: it caches only \
                     names that start with `lib` or `ld-` and hold `.so`, or start with `ld.so.` \
                     or `ld64.so.`"
                ),
            "{}",
            res.notes[0]
        );
        // An entry that names the shipped directory outright still finds it on such a CPU.
        let (res, _) = resolve_files("foo.so", &[], &["$ORIGIN/$PLATFORM:$ORIGIN/x86_64"], &files);
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].ends_with(". The image loads the shipped copy on every CPU"),
            "{}",
            res.notes[0]
        );
    }

    #[test]
    fn a_cpu_platform_copy_that_ld_so_reaches_later_is_noted_too() {
        // On `haswell`, ld.so reads every `$PLATFORM` entry so, so it can miss the entry that
        // found the shipped copy and load a copy through a later one.
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/$PLATFORM:/opt/$PLATFORM"],
            &["a/x86_64/libfoo.so.1", "opt/haswell/libfoo.so.1"],
        );
        assert_eq!(res.libs[0].path, root.join("a/x86_64/libfoo.so.1"));
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains(&format!(
                "in RUNPATH entry `/opt/$PLATFORM` of {} as `haswell` and loads the copy in {} \
                 instead",
                root.join("a/exe").display(),
                root.join("opt/haswell").display()
            )),
            "{}",
            res.notes[0]
        );
        // A library that ships from a default directory, with a CPU copy that only a `$PLATFORM`
        // entry names. The image finds the shipped copy there on every CPU.
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/$PLATFORM"],
            &["a/haswell/libfoo.so.1", "usr/lib64/libfoo.so.1"],
        );
        assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].starts_with(&format!(
                "`libfoo.so.1` ships from {}. On an Intel CPU that glibc names `haswell`",
                root.join("usr/lib64/libfoo.so.1").display()
            )) && res.notes[0].ends_with(". The image loads the shipped copy on every CPU"),
            "{}",
            res.notes[0]
        );
    }

    #[test]
    fn a_shipped_library_notes_the_glibc_hwcaps_copies_next_to_it() {
        // TASK-244, decision-036: the baseline copy stages, and a note names the level copies.
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/lib"],
            &[
                "a/lib/libfoo.so.1",
                "a/lib/glibc-hwcaps/x86-64-v4/libfoo.so.1",
                "a/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1",
            ],
        );
        let lib = root.join("a/lib");
        assert_eq!(res.libs.len(), 1, "{res:?}");
        assert_eq!(res.libs[0].path, lib.join("libfoo.so.1"));
        assert!(res.missing.is_empty() && res.hints.is_empty(), "{res:?}");
        let want = format!(
            "`libfoo.so.1` ships from {}, its baseline build. On a CPU that supports `x86-64-v3` \
             and `x86-64-v4`, the host's ld.so loads the copy under {} instead. The image leaves \
             the glibc-hwcaps copies out, so it runs on every CPU of its arch, without their \
             speedup",
            lib.join("libfoo.so.1").display(),
            lib.join("glibc-hwcaps").display(),
        );
        assert_eq!(res.notes, [want]);
    }

    #[test]
    fn a_glibc_hwcaps_copy_in_an_earlier_or_default_directory_is_noted() {
        // From a default directory.
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &[],
            &[
                "usr/lib64/libfoo.so.1",
                "usr/lib64/glibc-hwcaps/x86-64-v2/libfoo.so.1",
            ],
        );
        assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains("supports `x86-64-v2`,"),
            "{}",
            res.notes[0]
        );
        // ld.so tries the level copy in /opt/lib before the baseline copy further on.
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["/opt/lib"],
            &[
                "opt/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1",
                "usr/lib64/libfoo.so.1",
            ],
        );
        assert_eq!(res.libs[0].path, root.join("usr/lib64/libfoo.so.1"));
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains(&format!(
                "loads the copy under {} instead",
                root.join("opt/lib/glibc-hwcaps").display()
            )),
            "{}",
            res.notes[0]
        );
        // A directory after the shipped one is never reached.
        let (res, _) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/lib"],
            &[
                "a/lib/libfoo.so.1",
                "usr/lib64/glibc-hwcaps/x86-64-v3/libfoo.so.1",
            ],
        );
        assert!(res.notes.is_empty(), "{:?}", res.notes);
    }

    #[test]
    fn a_library_found_only_as_a_glibc_hwcaps_copy_is_missing_with_a_hint() {
        let (res, root) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/lib"],
            &["a/lib/glibc-hwcaps/x86-64-v3/libfoo.so.1"],
        );
        let lib = root.join("a/lib");
        assert_eq!(res.missing, ["libfoo.so.1"]);
        assert!(res.libs.is_empty() && res.notes.is_empty(), "{res:?}");
        let want = format!(
            "`libfoo.so.1` is in {} only as a copy built for `x86-64-v3`, which ld.so loads only \
             on a CPU that supports it. Scratchsmith stages only a baseline build, so the image \
             runs on every CPU of its arch. Put a baseline build of `libfoo.so.1` in {}.",
            lib.join("glibc-hwcaps").display(),
            lib.display(),
        );
        assert_eq!(res.hints, [want]);
    }

    #[test]
    fn a_glibc_hwcaps_copy_that_is_the_shipped_file_or_another_arch_gets_no_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        let lib = root.join("a/lib");
        let other = lib.join("glibc-hwcaps/x86-64-v3/libfoo.so.1");
        for f in [&exe, &lib.join("libfoo.so.1"), &other] {
            touch(f);
        }
        // A link back to the baseline copy is the same file.
        fs::create_dir_all(lib.join("glibc-hwcaps/x86-64-v4")).unwrap();
        std::os::unix::fs::symlink(
            "../../libfoo.so.1",
            lib.join("glibc-hwcaps/x86-64-v4/libfoo.so.1"),
        )
        .unwrap();
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/lib"], None),
        );
        infos.insert(lib.join("libfoo.so.1"), elf(&[], &[], &[], None));
        // ld.so skips a level copy of another machine.
        let mut arm = elf(&[], &[], &[], None);
        arm.machine = goblin::elf::header::EM_AARCH64;
        infos.insert(other, arm);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 1, "{res:?}");
        assert!(res.notes.is_empty(), "{:?}", res.notes);
    }

    // A source that records every path it reads, for tests that a walk under a sysroot never
    // reads a host file.
    struct Recording {
        map: MapSource,
        reads: std::sync::Mutex<Vec<PathBuf>>,
    }

    impl Recording {
        // The paths read whose real path is under `dir`.
        fn reads_under(&self, dir: &Path) -> Vec<PathBuf> {
            let mut reads = self.reads.lock().unwrap().clone();
            reads.retain(|p| canonical(p).starts_with(dir));
            reads
        }
    }

    impl LinkInfoSource for Recording {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.reads.lock().unwrap().push(path.to_path_buf());
            self.map.read(path)
        }
    }

    #[test]
    fn links_out_of_a_sysroot_name_and_read_no_host_file_in_hints_or_warnings() {
        // TASK-349 (F53), TASK-365 (F69), TASK-366 (F70). Each link below leads out of the
        // root to a "host" directory beside it. Before the fix, the glibc-hwcaps hint listed the
        // host directory's level names, the `$PLATFORM` hint said whether a host file exists,
        // the arch warning read a host ELF and printed its machine, and the whole-string dir
        // hint read a host ELF's SONAME. Now each walks inside the root, finds nothing, and the
        // library is just missing.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let root = base.join("root");
        let host = base.join("host");
        let exe = root.join("a/exe");
        touch(&exe);
        for f in [
            "hw/x86-64-v3/libhw.so.1",
            "copy/libhw.so.1",
            "haswell/libcpu.so.1",
            "libarch.so.1",
            "libcolon.so.1",
        ] {
            touch(&host.join(f));
        }
        let lib = root.join("a/lib");
        fs::create_dir_all(lib.join("glibc-hwcaps/x86-64-v4")).unwrap();
        // The whole glibc-hwcaps dir of one search dir, and one level copy of another.
        fs::create_dir_all(root.join("a/hw")).unwrap();
        symlink(host.join("hw"), root.join("a/hw/glibc-hwcaps")).unwrap();
        symlink(
            host.join("copy/libhw.so.1"),
            lib.join("glibc-hwcaps/x86-64-v4/libhw.so.1"),
        )
        .unwrap();
        // A `$PLATFORM` dir, by a relative link that climbs out.
        symlink("../../host/haswell", root.join("a/haswell")).unwrap();
        // A wrong-arch copy and a whole-string dir copy, by absolute links.
        symlink(host.join("libarch.so.1"), lib.join("libarch.so.1")).unwrap();
        fs::create_dir_all(root.join("a/x:y")).unwrap();
        symlink(host.join("libcolon.so.1"), root.join("a/x:y/libcolon.so.1")).unwrap();

        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(
                &[
                    "libhw.so.1",
                    "libcpu.so.1",
                    "libarch.so.1",
                    "libcolon.so.1",
                    "libcolon2.so.1",
                ],
                &[],
                &[
                    "$ORIGIN/hw:$ORIGIN/lib:$ORIGIN/$PLATFORM:$ORIGIN/arch",
                    "$ORIGIN/x:y",
                ],
                None,
            ),
        );
        for f in [
            "hw/x86-64-v3/libhw.so.1",
            "copy/libhw.so.1",
            "haswell/libcpu.so.1",
        ] {
            infos.insert(host.join(f), elf(&[], &[], &[], None));
        }
        let mut arm = elf(&[], &[], &[], None);
        arm.machine = goblin::elf::header::EM_AARCH64;
        infos.insert(host.join("libarch.so.1"), arm.clone());
        // An absolute link means one place in the root and another on the host. The copy it
        // names in the root fits, so it resolves; the host's walk reached a 64-bit ARM file.
        let in_root = root.join(host.strip_prefix("/").unwrap());
        touch(&in_root.join("libarch.so.1"));
        infos.insert(in_root.join("libarch.so.1"), elf(&[], &[], &[], None));
        symlink(&host, root.join("a/arch")).unwrap();
        // A whole-string dir copy of another arch, named under the name it is needed by.
        touch(&host.join("libcolon2.so.1"));
        symlink(
            host.join("libcolon2.so.1"),
            root.join("a/x:y/libcolon2.so.1"),
        )
        .unwrap();
        infos.insert(host.join("libcolon2.so.1"), arm);
        let mut renamed = elf(&[], &[], &[], None);
        renamed.soname = Some("libsecret.so.9".into());
        infos.insert(host.join("libcolon.so.1"), renamed);
        let source = Recording {
            map: MapSource { infos },
            reads: std::sync::Mutex::default(),
        };
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &source).unwrap();

        assert_eq!(
            res.missing,
            [
                "libhw.so.1",
                "libcpu.so.1",
                "libcolon.so.1",
                "libcolon2.so.1"
            ],
            "{res:?}"
        );
        let arch = res.libs.iter().find(|l| l.soname == "libarch.so.1");
        assert_eq!(
            arch.map(|l| l.path.clone()),
            Some(in_root.join("libarch.so.1")),
            "{res:?}"
        );
        assert!(res.hints.is_empty(), "{:?}", res.hints);
        assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
        assert!(res.notes.is_empty(), "{:?}", res.notes);
        assert_eq!(source.reads_under(&host), [] as [PathBuf; 0]);
    }

    #[test]
    fn hints_and_notes_still_follow_links_that_stay_in_the_sysroot() {
        // The same shapes as above with every link inside the root: each hint and the arch
        // warning still come, read from the file in the root.
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        touch(&exe);
        let store = root.join("store");
        for f in [
            "hw/x86-64-v3/libhw.so.1",
            "haswell/libcpu.so.1",
            "libarch.so.1",
        ] {
            touch(&store.join(f));
        }
        fs::create_dir_all(root.join("a/hw")).unwrap();
        fs::create_dir_all(root.join("a/lib")).unwrap();
        // Absolute targets restart at the root.
        symlink("/store/hw", root.join("a/hw/glibc-hwcaps")).unwrap();
        symlink("/store/haswell", root.join("a/haswell")).unwrap();
        symlink("/store/libarch.so.1", root.join("a/lib/libarch.so.1")).unwrap();
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(
                &["libhw.so.1", "libcpu.so.1", "libarch.so.1"],
                &[],
                &["$ORIGIN/hw:$ORIGIN/lib:$ORIGIN/$PLATFORM"],
                None,
            ),
        );
        for f in ["hw/x86-64-v3/libhw.so.1", "haswell/libcpu.so.1"] {
            infos.insert(store.join(f), elf(&[], &[], &[], None));
        }
        let mut arm = elf(&[], &[], &[], None);
        arm.machine = goblin::elf::header::EM_AARCH64;
        infos.insert(store.join("libarch.so.1"), arm);
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, ["libhw.so.1", "libcpu.so.1"], "{res:?}");
        assert_eq!(res.hints.len(), 2, "{:?}", res.hints);
        assert!(res.hints[0].contains("`x86-64-v3`"), "{:?}", res.hints);
        assert!(res.hints[1].contains("`haswell`"), "{:?}", res.hints);
        assert_eq!(res.arch_warnings.len(), 1, "{:?}", res.arch_warnings);
        assert!(
            res.arch_warnings[0].contains("64-bit AARCH64"),
            "{:?}",
            res.arch_warnings
        );
    }

    #[test]
    fn glibc_hwcaps_levels_read_as_a_list() {
        let copies: Vec<(PathBuf, PathBuf)> = ["v2", "v3", "v4"]
            .iter()
            .map(|v| PathBuf::from(format!("/l/glibc-hwcaps/x86-64-{v}/libfoo.so.1")))
            .map(|copy| (copy.clone(), copy))
            .collect();
        assert_eq!(
            hwcaps_levels(&copies),
            "`x86-64-v2`, `x86-64-v3` and `x86-64-v4`"
        );
        assert_eq!(hwcaps_levels(&[]), "");
    }

    #[test]
    fn a_cpu_platform_name_with_no_other_copy_gets_no_hint_or_note() {
        // No CPU-specific copy.
        let (res, _) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/$PLATFORM"],
            &["a/x86_64/libfoo.so.1"],
        );
        assert!(res.notes.is_empty() && res.hints.is_empty(), "{res:?}");
        // The CPU-specific name is a link to the shipped copy, so it is the same file.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        let lib = root.join("a/x86_64/libfoo.so.1");
        touch(&exe);
        touch(&lib);
        std::os::unix::fs::symlink("x86_64", root.join("a/haswell")).unwrap();
        let mut infos = HashMap::new();
        infos.insert(
            exe.clone(),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None),
        );
        infos.insert(lib, elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 1);
        assert!(res.notes.is_empty(), "{:?}", res.notes);
        // A name glued to the token is an entry ld.so does not search, noted on its own.
        let (res, _) = resolve_files(
            "libfoo.so.1",
            &[],
            &["$ORIGIN/$PLATFORMx"],
            &["a/x86_64x/libfoo.so.1", "a/haswellx/libfoo.so.1"],
        );
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].contains("ld.so does not search this entry"),
            "{}",
            res.notes[0]
        );
    }

    #[test]
    fn a_cpu_platform_copy_on_another_arch_gets_no_hint_or_note() {
        // Only x86_64 glibc swaps `$PLATFORM` for a CPU name.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let exe = root.join("a/exe");
        let lib = root.join("a/aarch64/libfoo.so.1");
        touch(&exe);
        touch(&lib);
        touch(&root.join("a/haswell/libfoo.so.1"));
        let mut arm = elf(&["libfoo.so.1"], &[], &["$ORIGIN/$PLATFORM"], None);
        arm.machine = goblin::elf::header::EM_AARCH64;
        let mut infos = HashMap::new();
        infos.insert(exe.clone(), arm);
        infos.insert(lib, elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(&root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 1);
        assert!(res.notes.is_empty() && res.hints.is_empty(), "{res:?}");
    }

    #[test]
    fn two_libraries_through_one_entry_share_one_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("a/exe");
        for p in [
            &exe,
            &root.join("a/lib/libfoo.so.1"),
            &root.join("a/lib/libbar.so.1"),
        ] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(&["libfoo.so.1", "libbar.so.1"], &[], &["lib"], None),
        );
        for lib in ["libfoo.so.1", "libbar.so.1"] {
            infos.insert(
                canonical(&root.join("a/lib").join(lib)),
                elf(&[], &[], &[], None),
            );
        }
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.libs.len(), 2);
        assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
        assert!(
            res.notes[0].ends_with(
                "so `libfoo.so.1`, `libbar.so.1` load only through the image's ld.so.cache"
            ),
            "{}",
            res.notes[0]
        );
    }

    // An exe with RPATH `$ORIGIN/lib:$ORIGIN/lib64` that needs libx.so.1, and a copy of it in
    // each of `dirs` with the given class. Returns the exe and the resolution.
    fn resolve_with_copies(
        root: &Path,
        needed: &str,
        copies: &[(&str, bool)],
    ) -> (PathBuf, Resolution) {
        resolve_with_copies_on(root, "$ORIGIN/lib:$ORIGIN/lib64", &[needed], &[], copies)
    }

    // As `resolve_with_copies`, with the exe's RPATH string, its needed list and the
    // `--include` names given.
    fn resolve_with_copies_on(
        root: &Path,
        rpath: &str,
        needed: &[&str],
        includes: &[String],
        copies: &[(&str, bool)],
    ) -> (PathBuf, Resolution) {
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("a/exe");
        touch(&loader);
        touch(&exe);
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(needed, &[rpath], &[], Some("/lib64/ld-linux-x86-64.so.2")),
        );
        for (dir, is_64) in copies {
            let lib = root.join("a").join(dir).join("libx.so.1");
            touch(&lib);
            let mut info = elf(&[], &[], &[], None);
            info.is_64 = *is_64;
            if !is_64 {
                info.machine = goblin::elf::header::EM_386;
            }
            infos.insert(canonical(&lib), info);
        }
        infos.insert(canonical(&loader), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), includes, &MapSource { infos }).unwrap();
        (exe, res)
    }

    // Counts the reads of each real path. Every other read of a scripted source ends in `read`.
    struct Counting<S> {
        inner: S,
        reads: std::cell::RefCell<HashMap<PathBuf, usize>>,
    }

    impl<S> Counting<S> {
        fn new(inner: S) -> Self {
            Counting {
                inner,
                reads: std::cell::RefCell::default(),
            }
        }

        // The paths read more than once, with their counts.
        fn again(&self) -> Vec<(PathBuf, usize)> {
            let reads = self.reads.borrow();
            reads
                .iter()
                .filter(|(_, n)| **n > 1)
                .map(|(p, n)| (p.clone(), *n))
                .collect()
        }
    }

    impl<S: LinkInfoSource> LinkInfoSource for Counting<S> {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            *self.reads.borrow_mut().entry(canonical(path)).or_default() += 1;
            self.inner.read(path)
        }

        // As a real source, a read of a regular file says so, so the cache can tell.
        fn read_object_in(
            &self,
            root: &Path,
            path: &Path,
            regular_only: bool,
        ) -> Result<ObjectRead> {
            let (info, pin) = self.read_pinned_in(root, path, regular_only)?;
            Ok(ObjectRead {
                info,
                pin,
                versions: SymbolVersions::default(),
                regular: fs::metadata(path).is_ok_and(|meta| meta.is_file()),
            })
        }
    }

    // Holds each file it reads open, as a real source does, and records, at the first read of
    // each path, which paths' pins were still open.
    pub(super) struct Pinning<S> {
        inner: S,
        pins: std::cell::RefCell<Vec<(PathBuf, std::sync::Weak<PinnedFile>)>>,
        pub(super) open_at: std::cell::RefCell<HashMap<PathBuf, Vec<PathBuf>>>,
    }

    // The count `Pinning`'s pins take a slot in, apart from `LIVE_PINS`. No test reads it.
    static UNCAPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    impl<S> Pinning<S> {
        pub(super) fn new(inner: S) -> Self {
            Pinning {
                inner,
                pins: std::cell::RefCell::default(),
                open_at: std::cell::RefCell::default(),
            }
        }

        // The paths whose pins are open now.
        pub(super) fn open(&self) -> Vec<PathBuf> {
            let pins = self.pins.borrow();
            let open = pins.iter().filter(|(_, pin)| pin.strong_count() > 0);
            open.map(|(path, _)| path.clone()).collect()
        }
    }

    impl<S: LinkInfoSource> LinkInfoSource for Pinning<S> {
        fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
            self.inner.read(path)
        }

        fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
            self.inner.read_in(root, path)
        }

        fn read_object_in(
            &self,
            root: &Path,
            path: &Path,
            regular_only: bool,
        ) -> Result<ObjectRead> {
            let open = self.open();
            self.open_at
                .borrow_mut()
                .entry(path.to_path_buf())
                .or_insert(open);
            let mut read = self.inner.read_object_in(root, path, regular_only)?;
            let file = fs::File::open(path)?;
            let stamp = ReadStamp::new(0, &file.metadata()?);
            let pin = PinnedFile::hold_in(&UNCAPPED, (file, stamp), usize::MAX).unwrap();
            let weak = std::sync::Arc::downgrade(&pin);
            self.pins.borrow_mut().push((path.to_path_buf(), weak));
            read.pin = Some(Pin::Open(pin));
            read.regular = true;
            Ok(read)
        }
    }

    #[test]
    fn a_read_that_took_any_file_does_not_answer_a_regular_only_read() {
        // An --include reads any file. A read of a regular file answers every later read of the
        // path. A read that took another file answers only a read as strict as it was.
        let tmp = tempfile::tempdir().unwrap();
        let lib = canonical(tmp.path()).join("libx.so.1");
        let fifo = canonical(tmp.path()).join("libfifo.so.1");
        touch(&lib);
        mkfifo(&fifo);
        let infos = HashMap::from([
            (lib.clone(), elf(&[], &[], &[], None)),
            (fifo.clone(), elf(&[], &[], &[], None)),
        ]);
        let root = Path::new("/");
        let cases = [
            (&lib, false, true, 1),
            (&lib, true, false, 1),
            (&fifo, false, true, 2),
            (&fifo, true, false, 2),
            (&fifo, false, false, 1),
        ];
        for (path, first, then, reads) in cases {
            let counting = Counting::new(MapSource {
                infos: infos.clone(),
            });
            let once = OnceSource::new(&counting);
            once.read_object_in(root, path, first).unwrap();
            once.read_object_in(root, path, then).unwrap();
            let n = counting.reads.borrow()[path];
            assert_eq!(n, reads, "{}: {first} then {then}", path.display());
        }
    }

    #[test]
    fn a_link_flipped_during_a_read_files_no_other_bytes_under_the_walked_path() {
        // The cache opens the path it walked, not the path it was asked by. At `/` the arch
        // check asks by the search path, a link here, which a flip during the read points at
        // another library for that read only.
        struct Flip {
            exe: PathBuf,
            link: PathBuf,
        }
        impl LinkInfoSource for Flip {
            fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
                GoblinSource.read(path)
            }
            fn read_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
                if path == self.exe {
                    Ok(Some(elf(&["libx.so"], &[], &["$ORIGIN/lib"], None)))
                } else {
                    GoblinSource.read_in(root, path)
                }
            }
            fn read_object_in(
                &self,
                root: &Path,
                path: &Path,
                regular: bool,
            ) -> Result<ObjectRead> {
                if path != self.link {
                    return GoblinSource.read_object_in(root, path, regular);
                }
                let point = |to: &str| {
                    fs::remove_file(&self.link).unwrap();
                    std::os::unix::fs::symlink(to, &self.link).unwrap();
                };
                point("../../evil/libx.so");
                let read = GoblinSource.read_object_in(root, path, regular);
                point("../../good/libx.so");
                read
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let exe = base.join("app/exe");
        touch(&exe);
        for (name, soname) in [("good", "libz.so.1"), ("evil", "libm.so.6")] {
            fs::create_dir_all(base.join(name)).unwrap();
            fs::write(base.join(name).join("libx.so"), dso_named(soname)).unwrap();
        }
        let link = base.join("app/lib/libx.so");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../../good/libx.so", &link).unwrap();
        let source = Flip {
            exe: exe.clone(),
            link,
        };
        let res = resolve_with(&exe, &Sysroot::new("/"), &[], &source).unwrap();
        let lib = &res.libs[0].path;
        assert_eq!(lib, &base.join("good/libx.so"));
        let soname = res.objects[lib].info.soname.as_deref();
        assert_eq!(
            soname,
            Some("libz.so.1"),
            "another file's read is filed under {lib:?}"
        );
    }

    #[test]
    fn a_path_read_twice_is_judged_by_the_read_whose_pin_is_held() {
        // The glibc walk reads the loader, then again when a library names it. The resolution
        // keeps the first pin, so the facts must be those of the first read, even when a swap
        // between the two reads leads the second to another file.
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        for (dir, soname) in [("a", "libz.so.1"), ("b", "libm.so.6")] {
            fs::create_dir_all(base.join(dir)).unwrap();
            fs::write(base.join(dir).join("l.so"), dso_named(soname)).unwrap();
        }
        let path = base.join("a/l.so");
        let once = OnceSource::new(&GoblinSource);
        let mut res = Resolution::default();
        let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
        res.pins.insert(path.clone(), pin);
        fs::rename(base.join("a"), base.join("a.read")).unwrap();
        std::os::unix::fs::symlink("b", base.join("a")).unwrap();
        let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
        res.pins.insert(path.clone(), pin);
        res.libs.push(ResolvedLib {
            soname: "l.so".into(),
            path: path.clone(),
        });
        once.keep_objects(&mut res);
        let soname = res.objects[&path].info.soname.as_deref();
        assert_eq!(
            soname,
            Some("libz.so.1"),
            "judged another read than the pinned one"
        );
    }

    #[test]
    fn a_later_read_whose_pin_is_held_is_judged_over_an_earlier_one() {
        // Whichever read's pin the resolution holds is the one judged: here the first read of a
        // path is in the record, but the resolution holds only a later read's pin.
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        for (dir, soname) in [("a", "libz.so.1"), ("b", "libm.so.6")] {
            fs::create_dir_all(base.join(dir)).unwrap();
            fs::write(base.join(dir).join("l.so"), dso_named(soname)).unwrap();
        }
        let path = base.join("a/l.so");
        let once = OnceSource::new(&GoblinSource);
        let mut res = Resolution::default();
        drop(once.read_pinned_in(Path::new("/"), &path, true).unwrap());
        fs::rename(base.join("a"), base.join("a.read")).unwrap();
        std::os::unix::fs::symlink("b", base.join("a")).unwrap();
        let (_, pin) = once.read_pinned_in(Path::new("/"), &path, true).unwrap();
        res.pins.insert(path.clone(), pin);
        res.libs.push(ResolvedLib {
            soname: "l.so".into(),
            path: path.clone(),
        });
        once.keep_objects(&mut res);
        let soname = res.objects[&path].info.soname.as_deref();
        assert_eq!(
            soname,
            Some("libm.so.6"),
            "judged another read than the pinned one"
        );
    }

    #[test]
    fn a_skipped_copy_of_another_arch_keeps_no_pin() {
        // The arch check's read of a copy it skips takes a pin in the cache. The resolution
        // never holds it, and it closes once the walk picks another copy, before the walk reads
        // the next library.
        let tmp = tempfile::tempdir().unwrap();
        let base = canonical(tmp.path());
        let exe = base.join("app/exe");
        let (skipped, picked) = (base.join("app/lib/libx.so"), base.join("app/lib64/libx.so"));
        let next = base.join("app/lib64/liby.so");
        for path in [&exe, &skipped, &picked, &next] {
            touch(path);
        }
        let mut wrong_arch = elf(&[], &[], &[], None);
        wrong_arch.is_64 = false;
        wrong_arch.machine = goblin::elf::header::EM_386;
        let program = elf(
            &["libx.so", "liby.so"],
            &[],
            &["$ORIGIN/lib:$ORIGIN/lib64"],
            None,
        );
        let infos = HashMap::from([
            (exe.clone(), program),
            (skipped.clone(), wrong_arch),
            (picked.clone(), elf(&[], &[], &[], None)),
            (next.clone(), elf(&[], &[], &[], None)),
        ]);
        let source = Pinning::new(MapSource { infos });
        let res = resolve_with(&exe, &Sysroot::new("/"), &[], &source).unwrap();
        assert_eq!(res.libs[0].path, picked);
        assert!(res.pins.get(&picked).is_some(), "the picked copy is held");
        let skipped_pin = res.pins.get(&skipped).is_some() || res.pins.digest(&skipped).is_some();
        assert!(!skipped_pin, "the skipped copy's pin is held");
        let open_at_next = &source.open_at.borrow()[&next];
        assert!(!open_at_next.contains(&skipped), "{open_at_next:?}");
        assert!(open_at_next.contains(&picked), "{open_at_next:?}");
        // When the walk ends, only the pins the resolution holds are open.
        let mut open = source.open();
        open.sort();
        assert_eq!(open, [picked, next]);
    }

    #[test]
    fn a_link_swapped_after_the_walk_does_not_lose_the_entry_of_a_library() {
        // The entry is found by the path the walk read, not by a walk of it after the walk.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let lib = root.join("a/lib/libx.so.1");
        touch(&lib);
        touch(&root.join("b/lib/libx.so.1"));
        let infos = HashMap::from([(lib.clone(), elf(&[], &[], &[], None))]);
        let source = MapSource { infos };
        let once = OnceSource::new(&source);
        once.read_pinned_in(&root, &lib, true).unwrap();
        swap_dir(&root.join("a"), Path::new("b"));
        let mut res = Resolution::default();
        res.libs.push(ResolvedLib {
            soname: "libx.so.1".into(),
            path: lib.clone(),
        });
        once.keep_objects(&mut res);
        assert!(res.objects.contains_key(&lib), "{:?}", res.objects);
    }

    #[test]
    fn the_glibc_walk_reads_each_file_once() {
        // TASK-455. The arch check, the walk and the warning used to read a library up to four
        // times. A 32-bit copy is skipped for the 64-bit one, then is the only copy.
        for copies in [&[("lib", false), ("lib64", true)][..], &[("lib", false)]] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let loader = root.join("lib64/ld-linux-x86-64.so.2");
            let exe = root.join("a/exe");
            touch(&loader);
            touch(&exe);
            let rpath = "$ORIGIN/lib:$ORIGIN/lib64";
            let interp = Some("/lib64/ld-linux-x86-64.so.2");
            let mut infos = HashMap::from([
                (canonical(&exe), elf(&["libx.so.1"], &[rpath], &[], interp)),
                (canonical(&loader), elf(&[], &[], &[], None)),
            ]);
            for (dir, is_64) in copies {
                let lib = root.join("a").join(dir).join("libx.so.1");
                touch(&lib);
                let mut info = elf(&[], &[], &[], None);
                if !is_64 {
                    info.is_64 = false;
                    info.machine = goblin::elf::header::EM_386;
                }
                infos.insert(canonical(&lib), info);
            }
            let source = Counting::new(MapSource { infos });
            let res = resolve_with(&exe, &Sysroot::new(root), &[], &source).unwrap();
            assert_eq!(res.libs.len(), 1, "{res:?}");
            // The lone 32-bit copy still stages, with its warning.
            assert_eq!(res.arch_warnings.len(), 2 - copies.len(), "{res:?}");
            assert!(source.again().is_empty(), "{:?}", source.again());
            assert_eq!(source.reads.borrow().len(), 2 + copies.len());
            // The library and the loader keep the read whose pin the walk kept, a cache hit
            // after the arch check's read too.
            let lib = &res.libs[0].path;
            let loader = &res.interpreter.as_ref().unwrap().source;
            assert!(res.objects.contains_key(lib), "{:?}", res.objects);
            assert!(res.objects.contains_key(loader), "{:?}", res.objects);
        }
    }

    #[test]
    fn a_glibc_hwcaps_link_to_the_picked_library_does_not_read_it_twice() {
        // TASK-582. The hwcaps note reads each level copy and lets go of it, but a level copy
        // that links to the picked baseline is that very file: letting it go would make the
        // walk open it again, and the arch check would no longer judge the read that ships.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("a/exe");
        let lib = root.join("a/lib/libx.so.1");
        touch(&exe);
        touch(&lib);
        let level = root.join("a/lib/glibc-hwcaps/x86-64-v2/libx.so.1");
        fs::create_dir_all(level.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../../libx.so.1", &level).unwrap();
        let infos = HashMap::from([
            (
                canonical(&exe),
                elf(&["libx.so.1"], &["$ORIGIN/lib"], &[], None),
            ),
            (canonical(&lib), elf(&[], &[], &[], None)),
        ]);
        let source = Counting::new(MapSource { infos });
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &source).unwrap();
        assert_eq!(res.libs[0].path, canonical(&lib), "{res:?}");
        assert!(source.again().is_empty(), "{:?}", source.again());
    }

    #[test]
    fn a_glibc_hwcaps_copy_keeps_no_pin_unless_it_is_the_picked_file() {
        // TASK-582. A level copy is read for a note only, so its pin closes at once. A level
        // copy that links to the picked file keeps that file's read for the walk.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let dir = root.join("lib");
        let picked = dir.join("libfoo.so.1");
        let v3 = dir.join("glibc-hwcaps/x86-64-v3/libfoo.so.1");
        touch(&picked);
        touch(&v3);
        let v2 = dir.join("glibc-hwcaps/x86-64-v2/libfoo.so.1");
        fs::create_dir_all(v2.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../../libfoo.so.1", &v2).unwrap();
        let infos = HashMap::from([
            (picked.clone(), elf(&[], &[], &[], None)),
            (v3.clone(), elf(&[], &[], &[], None)),
        ]);
        let pinning = Pinning::new(MapSource { infos });
        let once = OnceSource::new(&pinning);
        let binary = elf(&[], &[], &[], None);
        let at = HwcapsAt {
            source: &once,
            root_info: &binary,
            root: &root,
        };
        let copies = hwcaps_copies(&dir, "libfoo.so.1", &at, Some(&picked));
        assert_eq!(copies.len(), 2, "{copies:?}");
        assert!(
            pinning.open_at.borrow().contains_key(&v3),
            "the note read v3"
        );
        assert_eq!(pinning.open(), std::slice::from_ref(&picked));
        // With no pick, as for a hint about a missing library, every copy lets go.
        hwcaps_copies(&dir, "libfoo.so.1", &at, None);
        assert_eq!(pinning.open(), Vec::<PathBuf>::new());
    }

    #[test]
    fn the_glibc_hwcaps_note_keeps_the_read_of_the_file_the_walk_picked() {
        // TASK-614. The walk picked `picked`, and the link it was found at names another file
        // since. The note still keeps the read of the pick, which the walk takes next.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let dir = root.join("lib");
        let picked = root.join("real/libfoo.so.1.0");
        let other = root.join("real/libfoo.so.1.1");
        touch(&picked);
        touch(&other);
        let level = dir.join("glibc-hwcaps/x86-64-v2/libfoo.so.1");
        fs::create_dir_all(level.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../../../real/libfoo.so.1.0", &level).unwrap();
        std::os::unix::fs::symlink("../real/libfoo.so.1.1", dir.join("libfoo.so.1")).unwrap();
        let infos = HashMap::from([(picked.clone(), elf(&[], &[], &[], None))]);
        let pinning = Pinning::new(MapSource { infos });
        let once = OnceSource::new(&pinning);
        let binary = elf(&[], &[], &[], None);
        let at = HwcapsAt {
            source: &once,
            root_info: &binary,
            root: &root,
        };
        let hit = Hit {
            real: picked.clone(),
            found: dir.join("libfoo.so.1"),
        };
        let searched = std::iter::once(dir.as_path());
        assert_eq!(hwcaps_note("libfoo.so.1", &hit, searched, &at), None);
        assert_eq!(pinning.open(), [picked]);
    }

    #[test]
    fn a_release_keeps_the_read_the_walk_took() {
        // TASK-614. One file can be a copy one search skips and the library another took. A
        // later check of it shares the walk's read.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let (taken, skipped) = (root.join("libx.so.1"), root.join("liby.so.1"));
        touch(&taken);
        touch(&skipped);
        let info = || elf(&[], &[], &[], None);
        let source = Counting::new(MapSource {
            infos: HashMap::from([(taken.clone(), info()), (skipped.clone(), info())]),
        });
        let once = OnceSource::new(&source);
        once.read_pinned_in(&root, &taken, true).unwrap();
        for path in [&taken, &skipped] {
            once.read_regular_in(&root, path).unwrap();
            once.release(&root, path);
            once.read_regular_in(&root, path).unwrap();
        }
        assert_eq!(source.again(), [(skipped, 2)]);
    }

    #[test]
    fn a_whole_string_dir_copy_ldconfig_would_not_cache_keeps_no_pin() {
        // TASK-582. The cache check reads the copy, and the walk does not take it.
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let copy = root.join("a:b/libfoo.so.1");
        touch(&copy);
        let mut other = elf(&[], &[], &[], None);
        other.soname = Some("libbar.so.1".into());
        let pinning = Pinning::new(MapSource {
            infos: HashMap::from([(copy.clone(), other)]),
        });
        let once = OnceSource::new(&pinning);
        let mut not_cached = Vec::new();
        let dirs = [root.join("a:b")];
        let found = find_cached("libfoo.so.1", &dirs, &once, &mut not_cached, &root);
        assert_eq!(found, None);
        assert_eq!(not_cached.len(), 1, "{not_cached:?}");
        assert!(
            pinning.open_at.borrow().contains_key(&copy),
            "the check read the copy"
        );
        assert_eq!(pinning.open(), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_library_of_another_class_is_skipped_and_the_search_goes_on() {
        // TASK-213. ld.so skips a 32-bit copy in `lib` and loads the 64-bit one in `lib64`.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (_, res) = resolve_with_copies(root, "libx.so.1", &[("lib", false), ("lib64", true)]);
        let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
        assert_eq!(lib.path, canonical(&root.join("a/lib64/libx.so.1")));
        assert!(
            res.missing.is_empty() && res.arch_warnings.is_empty(),
            "{res:?}"
        );
    }

    #[test]
    fn a_library_of_another_class_that_is_the_only_copy_stages_with_a_warning() {
        // TASK-213, decision: no refusal. The pick is the one copy, as before, and a warning
        // names it and says the image cannot load it.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, res) = resolve_with_copies(root, "libx.so.1", &[("lib", false)]);
        let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
        assert_eq!(lib.path, canonical(&root.join("a/lib/libx.so.1")));
        assert!(res.missing.is_empty(), "{res:?}");
        let [warning] = &res.arch_warnings[..] else {
            panic!("one warning: {:?}", res.arch_warnings);
        };
        for part in [
            "`libx.so.1` resolved to",
            "a/lib/libx.so.1, the only copy found, which is a 32-bit 386 library",
            &format!("{} is 64-bit X86_64", canonical(&exe).display()),
            "Put a 64-bit X86_64 copy on the search path",
        ] {
            assert!(warning.contains(part), "{part:?} in {warning}");
        }
    }

    #[test]
    fn a_wrong_arch_copy_skipped_in_a_gap_entry_raises_no_gap_note() {
        // Review nit on PR 551. `lib` is relative, a gap entry. Its 32-bit copy is skipped, so
        // the pick is the 64-bit one in `$ORIGIN/lib64`, which ld.so searches: no note.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (_, res) = resolve_with_copies_on(
            root,
            "lib:$ORIGIN/lib64",
            &["libx.so.1"],
            &[],
            &[("lib", false), ("lib64", true)],
        );
        let lib = res.libs.iter().find(|l| l.soname == "libx.so.1").unwrap();
        assert_eq!(lib.path, canonical(&root.join("a/lib64/libx.so.1")));
        assert!(res.notes.is_empty(), "{:?}", res.notes);
        // With only the 32-bit copy, the pick is in the gap entry, so the note stays.
        let tmp = tempfile::tempdir().unwrap();
        let (_, res) = resolve_with_copies_on(
            tmp.path(),
            "lib:$ORIGIN/lib64",
            &["libx.so.1"],
            &[],
            &[("lib", false)],
        );
        assert!(
            res.notes.iter().any(|n| n.contains("RPATH entry `lib`")),
            "{:?}",
            res.notes
        );
    }

    #[test]
    fn a_wrong_arch_include_warns_that_the_program_cannot_open_it() {
        // Review nit on PR 551. An --include loads later through dlopen, so the image starts.
        let tmp = tempfile::tempdir().unwrap();
        let (_, res) = resolve_with_copies_on(
            tmp.path(),
            "$ORIGIN/lib",
            &[],
            &["libx.so.1".to_string()],
            &[("lib", false)],
        );
        let [warning] = &res.arch_warnings[..] else {
            panic!("one warning: {:?}", res.arch_warnings);
        };
        assert!(
            warning.contains("will not load it and the program cannot open it"),
            "{warning}"
        );
    }

    #[test]
    fn a_library_of_another_class_named_by_path_stages_with_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let path = root.join("a/lib/libx.so.1");
        let (_, res) = resolve_with_copies(
            root,
            path.to_str().unwrap(),
            &[("lib", false), ("lib64", true)],
        );
        assert!(
            res.libs.iter().any(|l| l.path == canonical(&path)),
            "{res:?}"
        );
        assert!(
            res.arch_warnings.len() == 1 && res.arch_warnings[0].contains("named by path"),
            "{:?}",
            res.arch_warnings
        );
    }

    #[test]
    fn origin_expands_relative_to_the_owning_object() {
        // libmid's $ORIGIN must be libmid's own dir (a/lib), not the exe's (a).
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("a/exe");
        let mid = root.join("a/lib/libmid.so");
        let leaf = root.join("a/lib/deep/libleaf.so");
        for p in [&loader, &exe, &mid, &leaf] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libmid.so"],
                &["$ORIGIN/lib"],
                &[],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(
            canonical(&mid),
            elf(&["libleaf.so"], &["$ORIGIN/deep"], &[], None),
        );
        infos.insert(canonical(&leaf), elf(&[], &[], &[], None));
        infos.insert(canonical(&loader), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(
            res.missing.is_empty(),
            "origin should be object-local: {:?}",
            res.missing
        );
        assert!(has(&res, "libleaf.so"));
    }

    #[test]
    fn ld_library_path_is_ignored() {
        // The lib exists only in a dir named by LD_LIBRARY_PATH; resolution must miss
        // it, proving the host environment never influences the result. The variable is
        // set only on a child run of this test: set here, it would leak to the tests (and
        // their children) that run alongside in this process.
        const ROOT: &str = "SCRATCHSMITH_LD_LIBRARY_PATH_ROOT";
        let Some(root) = std::env::var_os(ROOT) else {
            let tmp = tempfile::tempdir().unwrap();
            crate::test_support::rerun(
                "resolver::tests::ld_library_path_is_ignored",
                [
                    (ROOT, tmp.path().to_path_buf()),
                    ("LD_LIBRARY_PATH", tmp.path().join("elsewhere")),
                ],
            )
            .unwrap();
            return;
        };
        let root = std::path::Path::new(&root);
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let exe = root.join("bin/exe");
        let stray_dir = root.join("elsewhere");
        let stray = stray_dir.join("libonlyhere.so");
        assert_eq!(
            std::env::var_os("LD_LIBRARY_PATH").as_deref(),
            Some(stray_dir.as_os_str())
        );
        for p in [&loader, &exe, &stray] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libonlyhere.so"],
                &[],
                &[],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(canonical(&stray), elf(&[], &[], &[], None));
        infos.insert(canonical(&loader), elf(&[], &[], &[], None));

        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(
            res.missing.contains(&"libonlyhere.so".to_string()),
            "LD_LIBRARY_PATH must be ignored"
        );
    }

    #[test]
    fn diamond_dependencies_resolve_shared_lib_once() {
        // exe -> {a, b}; a -> c; b -> c. c is a single real file, so the closed set
        // must contain it exactly once (dedup by real path).
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let dir = root.join("usr/lib/x86_64-linux-gnu");
        let loader = root.join("lib64/ld-linux-x86-64.so.2");
        let (exe, a, b, c) = (
            root.join("bin/exe"),
            dir.join("liba.so"),
            dir.join("libb.so"),
            dir.join("libc_shared.so"),
        );
        for p in [&loader, &exe, &a, &b, &c] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["liba.so", "libb.so"],
                &[],
                &[],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(canonical(&a), elf(&["libc_shared.so"], &[], &[], None));
        infos.insert(canonical(&b), elf(&["libc_shared.so"], &[], &[], None));
        infos.insert(canonical(&c), elf(&[], &[], &[], None));
        infos.insert(canonical(&loader), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let count = res
            .libs
            .iter()
            .filter(|l| l.soname == "libc_shared.so")
            .count();
        assert_eq!(count, 1, "shared dep must appear once, got {count}");
        // ...but the graph edges keep BOTH parents' edge to it, so a diamond can be
        // reconstructed even though the file is staged once.
        let edges_to_c = res
            .edges
            .iter()
            .filter(|e| e.to.as_deref() == Some(canonical(&c).as_path()))
            .count();
        assert_eq!(
            edges_to_c, 2,
            "both a and b must keep an edge to c, got {edges_to_c}"
        );
    }

    // A sysroot whose glibc sits in `libc_dir` (with `lib` and `lib64` as the usual symlinks),
    // and an app with RUNPATH `$ORIGIN/../$LIB` and a copy of libfoo.so.1 under each of
    // `copies`, relative to the app. Returns where libfoo.so.1 resolved, or None if missing.
    fn lib_token_case(libc_dir: Option<&str>, copies: &[&str]) -> Option<PathBuf> {
        lib_token_notes(libc_dir, copies).0
    }

    // `lib_token_case`, with the resolution's notes, and the app's path to name them by.
    fn lib_token_notes(
        libc_dir: Option<&str>,
        copies: &[&str],
    ) -> (Option<PathBuf>, Vec<String>, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
        if let Some(dir) = libc_dir {
            touch(&root.join(dir).join("libc.so.6"));
            if dir == "usr/lib64" {
                std::os::unix::fs::symlink("usr/lib64", root.join("lib64")).unwrap();
            }
        }
        let exe = root.join("opt/app/bin/exe");
        touch(&exe);
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/../$LIB"], None),
        );
        for copy in copies {
            let lib = root.join("opt/app").join(copy).join("libfoo.so.1");
            touch(&lib);
            infos.insert(canonical(&lib), elf(&[], &[], &[], None));
        }
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        let found = res
            .libs
            .iter()
            .find(|l| l.soname == "libfoo.so.1")
            .map(|found| found.path.strip_prefix(root).unwrap().to_path_buf());
        (found, res.notes, canonical(&exe))
    }

    #[test]
    fn lib_token_follows_a_debian_layout() {
        let found = lib_token_case(Some("usr/lib/x86_64-linux-gnu"), &["lib/x86_64-linux-gnu"]);
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib/x86_64-linux-gnu/libfoo.so.1"))
        );
    }

    #[test]
    fn lib_token_follows_a_fedora_layout() {
        let found = lib_token_case(Some("usr/lib64"), &["lib64"]);
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib64/libfoo.so.1"))
        );
    }

    #[test]
    fn lib_token_follows_an_arch_layout() {
        // Arch keeps libc in usr/lib, so glibc's `$LIB` is `lib`.
        let found = lib_token_case(Some("usr/lib"), &["lib"]);
        assert_eq!(found.as_deref(), Some(Path::new("opt/app/lib/libfoo.so.1")));
    }

    #[test]
    fn lib_token_falls_back_without_a_libc() {
        let found = lib_token_case(None, &["lib64"]);
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib64/libfoo.so.1"))
        );
    }

    #[test]
    fn a_library_found_only_through_the_old_lib_value_gets_a_note() {
        // TASK-257. On a Debian layout ld.so expands `$LIB` to `lib/x86_64-linux-gnu` only, so
        // the copy under lib64 loads only through the image's ld.so.cache.
        let (found, notes, exe) = lib_token_notes(Some("usr/lib/x86_64-linux-gnu"), &["lib64"]);
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib64/libfoo.so.1"))
        );
        assert_eq!(
            notes,
            [format!(
                "RUNPATH entry `$ORIGIN/../$LIB` of {}, with `$LIB` as `lib64`: ld.so does not \
                 search this entry, because it expands `$LIB` to `lib/x86_64-linux-gnu`, the \
                 directory of the host glibc, so `libfoo.so.1` loads only through the image's \
                 ld.so.cache",
                exe.display()
            )]
        );
        // Found through glibc's own `$LIB` directory, or with no glibc to take it from: the
        // search is the one ld.so makes, so nothing is said.
        for (libc_dir, copies) in [
            (
                Some("usr/lib/x86_64-linux-gnu"),
                &["lib/x86_64-linux-gnu"][..],
            ),
            (
                Some("usr/lib/x86_64-linux-gnu"),
                &["lib64", "lib/x86_64-linux-gnu"][..],
            ),
            (Some("usr/lib64"), &["lib64"][..]),
            (None, &["lib64"][..]),
        ] {
            let (found, notes, _) = lib_token_notes(libc_dir, copies);
            assert!(
                found.is_some() && notes.is_empty(),
                "{libc_dir:?} {copies:?}: {notes:?}"
            );
        }
    }

    #[test]
    fn lib_token_keeps_the_old_value_as_a_second_directory() {
        // Option B (decision-036): a copy only under lib64 still resolves on a Debian layout,
        // because the image's ld.so.cache finds it there.
        let found = lib_token_case(Some("usr/lib/x86_64-linux-gnu"), &["lib64"]);
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib64/libfoo.so.1"))
        );
    }

    #[test]
    fn lib_token_prefers_the_copy_the_loader_uses() {
        let found = lib_token_case(
            Some("usr/lib/x86_64-linux-gnu"),
            &["lib64", "lib/x86_64-linux-gnu"],
        );
        assert_eq!(
            found.as_deref(),
            Some(Path::new("opt/app/lib/x86_64-linux-gnu/libfoo.so.1"))
        );
    }

    #[test]
    fn lib_token_skips_a_libc_of_another_architecture() {
        // An aarch64 libc in usr/lib64 comes first in the default dirs, but cannot be the
        // x86_64 binary's glibc.
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let foreign = root.join("usr/lib64/libc.so.6");
        let native = root.join("usr/lib/x86_64-linux-gnu/libc.so.6");
        let exe = root.join("opt/app/bin/exe");
        let lib = root.join("opt/app/usr/lib/x86_64-linux-gnu/libfoo.so.1");
        for p in [&foreign, &native, &exe, &lib] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(&["libfoo.so.1"], &[], &["$ORIGIN/../usr/$LIB"], None),
        );
        infos.insert(
            canonical(&foreign),
            ElfInfo {
                machine: goblin::elf::header::EM_AARCH64,
                ..elf(&[], &[], &[], None)
            },
        );
        infos.insert(canonical(&lib), elf(&[], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        assert!(res.libs.iter().any(|l| l.path == canonical(&lib)));
    }

    // exe (RUNPATH $ORIGIN/../lib) -> {libbar, libfoo}; libbar -> libfoo, with no search path.
    fn app_layout(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let exe = root.join("app/bin/exe");
        let bar = root.join("app/lib/libbar.so.1");
        let foo = root.join("app/lib/libfoo.so.1");
        for p in [&exe, &bar, &foo, &root.join("lib64/ld-linux-x86-64.so.2")] {
            touch(p);
        }
        (exe, bar, foo)
    }

    #[test]
    fn a_soname_already_loaded_resolves_without_a_search() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let (exe, bar, foo) = app_layout(root);
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libbar.so.1", "libfoo.so.1"],
                &[],
                &["$ORIGIN/../lib"],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[], None));
        infos.insert(canonical(&foo), elf(&[], &[], &[], None));
        infos.insert(
            canonical(&root.join("lib64/ld-linux-x86-64.so.2")),
            elf(&[], &[], &[], None),
        );
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let count = res
            .libs
            .iter()
            .filter(|l| l.soname == "libfoo.so.1")
            .count();
        assert_eq!(count, 1, "{:?}", res.libs);
        let to_foo = res
            .edges
            .iter()
            .filter(|e| e.to.as_deref() == Some(canonical(&foo).as_path()))
            .count();
        assert_eq!(to_foo, 2, "{:?}", res.edges);
    }

    #[test]
    fn an_edge_to_a_loaded_object_gets_no_search_note() {
        // libbar's empty RUNPATH entry would be a gap note if ld.so searched for libfoo.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let (exe, bar, foo) = app_layout(root);
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libbar.so.1", "libfoo.so.1"],
                &[],
                &["$ORIGIN/../lib"],
                Some("/lib64/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[""], None));
        infos.insert(canonical(&foo), elf(&[], &[], &[], None));
        infos.insert(
            canonical(&root.join("lib64/ld-linux-x86-64.so.2")),
            elf(&[], &[], &[], None),
        );
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        assert!(res.notes.is_empty(), "{:?}", res.notes);
    }

    #[test]
    fn a_loaded_object_matches_by_its_dt_soname() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/bin/exe");
        let bar = root.join("app/lib/libbar.so.1");
        let foo = root.join("app/lib/libfoo.so");
        for p in [&exe, &bar, &foo] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libfoo.so", "libbar.so.1"],
                &[],
                &["$ORIGIN/../lib"],
                None,
            ),
        );
        infos.insert(canonical(&bar), elf(&["libfoo.so.1"], &[], &[], None));
        infos.insert(
            canonical(&foo),
            ElfInfo {
                soname: Some("libfoo.so.1".into()),
                ..elf(&[], &[], &[], None)
            },
        );
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let edge = res
            .edges
            .iter()
            .find(|e| e.from == canonical(&bar) && e.soname == "libfoo.so.1")
            .unwrap();
        assert_eq!(edge.to.as_deref(), Some(canonical(&foo).as_path()));
    }

    #[test]
    fn the_loader_matches_by_its_soname_and_no_host_copy_is_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &canonical(tmp.path());
        let exe = root.join("app/bin/exe");
        let loader = root.join("opt/glibc/lib/ld-linux-x86-64.so.2");
        let libdir = root.join("usr/lib/x86_64-linux-gnu");
        let (libc, host_loader) = (
            libdir.join("libc.so.6"),
            libdir.join("ld-linux-x86-64.so.2"),
        );
        for p in [&exe, &loader, &libc, &host_loader] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(
                &["libc.so.6"],
                &[],
                &[],
                Some("/opt/glibc/lib/ld-linux-x86-64.so.2"),
            ),
        );
        infos.insert(
            canonical(&loader),
            ElfInfo {
                soname: Some("ld-linux-x86-64.so.2".into()),
                ..elf(&[], &[], &[], None)
            },
        );
        infos.insert(
            canonical(&libc),
            elf(&["ld-linux-x86-64.so.2"], &[], &[], None),
        );
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert!(res.missing.is_empty(), "{:?}", res.missing);
        let edge = res
            .edges
            .iter()
            .find(|e| e.from == canonical(&libc))
            .unwrap();
        assert_eq!(edge.to.as_deref(), Some(canonical(&loader).as_path()));
        assert!(
            !res.libs.iter().any(|l| l.path == canonical(&host_loader)),
            "{:?}",
            res.libs
        );
    }

    #[test]
    fn an_include_does_not_count_as_loaded() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/bin/exe");
        let bar = root.join("app/lib/libbar.so.1");
        let plug = root.join("app/lib/libplug.so");
        for p in [&exe, &bar, &plug] {
            touch(p);
        }
        let mut infos = HashMap::new();
        infos.insert(
            canonical(&exe),
            elf(&["libbar.so.1"], &[], &["$ORIGIN/../lib"], None),
        );
        infos.insert(canonical(&bar), elf(&["libplug.so"], &[], &[], None));
        let includes = ["libplug.so".to_string()];
        let res = resolve_with(&exe, &Sysroot::new(root), &includes, &MapSource { infos }).unwrap();
        assert!(res.missing.contains(&"libplug.so".to_string()), "{res:?}");
    }

    #[test]
    fn missing_dependency_is_reported_not_fatal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("bin/exe");
        touch(&exe);
        let mut infos = HashMap::new();
        infos.insert(canonical(&exe), elf(&["libghost.so"], &[], &[], None));
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        assert_eq!(res.missing, vec!["libghost.so".to_string()]);
    }

    #[test]
    fn missing_sonames_are_escaped_for_display_and_stay_raw_in_the_list() {
        // A DT_NEEDED entry that does not resolve, holding a newline and a terminal escape.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let exe = root.join("app/exe");
        touch(&exe);
        let evil = "libx.so\nerror: forged\x1b[2J";
        let infos = HashMap::from([(canonical(&exe), elf(&[evil, "libok.so"], &[], &[], None))]);
        let res = resolve_with(&exe, &Sysroot::new(root), &[], &MapSource { infos }).unwrap();
        // The list keeps the real soname: `--require` and `--deny` match on it.
        assert_eq!(res.missing, [evil, "libok.so"]);
        let shown = res.missing_for_display();
        assert!(
            !shown.contains('\n') && !shown.contains('\x1b'),
            "{shown:?}"
        );
        assert_eq!(shown, r#""libx.so\nerror: forged\u{1b}[2J", "libok.so""#);
        // A comma inside one name stays inside its quotes: one library, not two.
        let two = Resolution {
            missing: vec!["liba.so, libb.so".to_string()],
            ..Resolution::default()
        };
        assert_eq!(two.missing_for_display(), r#""liba.so, libb.so""#);
    }

    #[test]
    fn a_missing_path_shows_where_it_was_read() {
        let app = Path::new("/srv/root/app/exe");
        let lib = Path::new("/srv/root/lib/liba.so");
        let outside = Path::new("/work/exe");
        let shown = |needs: &[(&Path, &str)], root: &str| {
            let mut res = Resolution {
                sysroot: Root::new(root),
                ..Resolution::default()
            };
            for (from, name) in needs {
                push_unique(&mut res.missing, name.to_string());
                res.edges.push(DepEdge {
                    from: from.to_path_buf(),
                    soname: name.to_string(),
                    ..DepEdge::default()
                });
            }
            res.missing_for_display()
        };
        // On the host, mixed with names that say it all. An object that lists a name twice shows
        // once.
        assert_eq!(
            shown(
                &[
                    (app, "libbare.so"),
                    (app, "../x.so"),
                    (lib, "../x.so"),
                    (lib, "../x.so"),
                    (app, "/opt/y.so"),
                ],
                "/"
            ),
            r#""libbare.so", "../x.so" (read as "/srv/root/app/../x.so", from the directory of "/srv/root/app/exe"; read as "/srv/root/lib/../x.so", from the directory of "/srv/root/lib/liba.so"), "/opt/y.so""#
        );
        // Under a sysroot, `..` stops at the root, so the host's spelling would name another file.
        let in_root = r#"in the --sysroot root "/srv/root""#;
        for (from, name, want) in [
            (app, "libbare.so", String::new()),
            (
                app,
                "../../x.so",
                format!(
                    r#" (read as "/app/../../x.so" {in_root}, from the directory of "/srv/root/app/exe")"#
                ),
            ),
            (
                app,
                "/opt/y.so",
                format!(r#" (read as "/opt/y.so" {in_root})"#),
            ),
            (
                app,
                "/srv/root/opt/y.so",
                format!(r#" (read as "/opt/y.so" {in_root})"#),
            ),
            (
                outside,
                "sub/x.so",
                r#" (read as "/work/sub/x.so", from the directory of "/work/exe")"#.to_string(),
            ),
        ] {
            assert_eq!(
                shown(&[(from, name)], "/srv/root"),
                format!("\"{name}\"{want}")
            );
        }
        // A crafted path forges no line and no second library.
        assert_eq!(
            shown(&[(outside, "d/a\n\"), \"b.so")], "/"),
            r#""d/a\n\"), \"b.so" (read as "/work/d/a\n\"), \"b.so", from the directory of "/work/exe")"#
        );
    }

    #[test]
    fn platform_maps_the_machine() {
        let mut e = elf(&[], &[], &[], None);
        e.machine = goblin::elf::header::EM_AARCH64;
        assert_eq!(e.platform(), "aarch64");
        e.machine = goblin::elf::header::EM_X86_64;
        assert_eq!(e.platform(), "x86_64");
        e.machine = 0xffff; // anything else → empty, rather than guessing wrong
        assert_eq!(e.platform(), "");
    }

    #[test]
    fn a_read_error_quotes_the_path_escaped() {
        // TASK-345 (F26). A library path comes out of the packed ELF or a --sysroot root.
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("lib\nerror: forged\x1b[2J.so");
        let err = format!("{:#}", read_bounded(&gone, 0).unwrap_err());
        assert!(err.contains("lib\\nerror: forged\\u{1b}[2J.so"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err}");
    }

    // TASK-051: a sysroot is walked as a chroot sees it. An absolute link restarts at the
    // root, `..` stops at it, and a loop or a missing part gives the path back unchanged.
    #[test]
    fn canonical_in_walks_links_inside_the_root() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("root");
        let lib = root.join("usr/lib/aarch64-linux-gnu");
        std::fs::create_dir_all(&lib).unwrap();
        touch(&lib.join("libz.so.1.3"));
        symlink("usr/lib", root.join("lib")).unwrap();
        // Absolute, as Debian writes some: on the host it would name /usr/lib/....
        symlink(
            "/usr/lib/aarch64-linux-gnu/libz.so.1.3",
            lib.join("libz.so.1"),
        )
        .unwrap();
        symlink("../../../../../../../../etc/passwd", lib.join("escape")).unwrap();
        symlink("loop2", lib.join("loop1")).unwrap();
        symlink("loop1", lib.join("loop2")).unwrap();
        let real = lib.join("libz.so.1.3");
        for given in [
            "lib/aarch64-linux-gnu/libz.so.1",
            "usr/lib/aarch64-linux-gnu/libz.so.1",
            "lib/../lib/aarch64-linux-gnu/./libz.so.1.3",
        ] {
            assert_eq!(
                canonical_in(&root, &root.join(given)),
                Some(real.clone()),
                "{given}"
            );
        }
        // `..` past the root stays at the root, so the escape names <root>/etc/passwd, which
        // is not there yet. An absolute link to a file the host has, but the root lacks, is
        // missing too: the host's `exists` would follow either one out of the root.
        let escape = lib.join("escape");
        symlink("/etc/passwd", lib.join("host")).unwrap();
        for dangling in [&escape, &lib.join("host")] {
            assert!(dangling.exists(), "{}", dangling.display());
            assert_eq!(
                canonical_in(&root, dangling),
                None,
                "{}",
                dangling.display()
            );
            assert!(!exists_in(&root, dangling), "{}", dangling.display());
        }
        std::fs::create_dir_all(root.join("etc")).unwrap();
        touch(&root.join("etc/passwd"));
        assert_eq!(canonical_in(&root, &escape), Some(root.join("etc/passwd")));
        assert!(exists_in(&root, &lib.join("host")));
        assert_eq!(canonical_in(&root, &lib.join("loop1")), None);
        // At `/`, or outside the root, it is the host's own canonical path.
        assert_eq!(
            canonical_in(Path::new("/"), &lib.join("libz.so.1.3")),
            Some(real)
        );
        assert_eq!(
            canonical_in(&lib, &root.join("lib")),
            Some(root.join("usr/lib"))
        );
    }

    #[test]
    fn reroot_handles_sysroot_and_relative_paths() {
        // Root "/" leaves the path unchanged.
        assert_eq!(
            reroot(Path::new("/"), Path::new("/usr/lib/x")),
            PathBuf::from("/usr/lib/x")
        );
        // A path already under the sysroot is not double-rooted.
        assert_eq!(
            reroot(Path::new("/sr"), Path::new("/sr/lib/x")),
            PathBuf::from("/sr/lib/x")
        );
        // A normal absolute path is joined under the sysroot.
        assert_eq!(
            reroot(Path::new("/sr"), Path::new("/lib/x")),
            PathBuf::from("/sr/lib/x")
        );
        // A relative path (no leading "/") is returned as-is (the strip_prefix Err arm).
        assert_eq!(
            reroot(Path::new("/sr"), Path::new("rel/x")),
            PathBuf::from("rel/x")
        );
    }

    #[test]
    fn is_bare_takes_a_name_with_a_slash_as_a_path() {
        // ld.so searches only a name with no `/`. An empty name has none, so it counts as bare.
        assert!(is_bare(""));
        assert!(is_bare("libc.so.6"));
        assert!(!is_bare("./x"));
        assert!(!is_bare("a/b"));
    }

    #[test]
    fn find_fitting_skips_a_copy_that_does_not_fit_and_keeps_searching() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(tmp.path());
        let (wrong, right) = (root.join("lib32/libx.so"), root.join("lib64/libx.so"));
        touch(&wrong);
        touch(&right);
        // A link out of the root walks to a file the root does not hold, so it is no candidate.
        std::fs::create_dir_all(root.join("out")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("out/libx.so")).unwrap();
        // A directory without the name holds no candidate either.
        let search = [
            root.join("out"),
            root.join("empty"),
            root.join("lib32"),
            root.join("lib64"),
        ];
        let lib32 = root.join("lib32");
        let fits = |path: &Path| !path.starts_with(&lib32);
        // The wrong copy is skipped and the search goes on to the right one.
        let mut skipped = Vec::new();
        let found = find_fitting("libx.so", &search, &root, &root, &fits, &mut skipped);
        assert_eq!(found, Some(right.clone()));
        assert_eq!(skipped, std::slice::from_ref(&wrong));
        // No copy fits: every copy found is skipped, in search order.
        let mut skipped = Vec::new();
        let none = |_: &Path| false;
        assert_eq!(
            find_fitting("libx.so", &search, &root, &root, &none, &mut skipped),
            None
        );
        assert_eq!(skipped, [wrong.clone(), right.clone()]);
        // A name with a slash is the one file it names, fit or not, and skips the search.
        let mut skipped = Vec::new();
        assert_eq!(
            find_fitting("/lib32/libx.so", &search, &root, &root, &none, &mut skipped),
            Some(wrong.clone())
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        // A candidate that is a link: `fits` reads the file it walks to, and the pick is the
        // link path, which the caller walks again to stage.
        std::fs::create_dir_all(root.join("link")).unwrap();
        std::os::unix::fs::symlink("../lib64/libx.so", root.join("link/libx.so")).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let record = |path: &Path| {
            seen.borrow_mut().push(path.to_path_buf());
            true
        };
        let mut skipped = Vec::new();
        assert_eq!(
            find_fitting(
                "libx.so",
                &[root.join("link")],
                &root,
                &root,
                &record,
                &mut skipped
            ),
            Some(root.join("link/libx.so"))
        );
        assert_eq!(*seen.borrow(), std::slice::from_ref(&right));
        // At `/` the host's own walk runs, and the candidate is the path as given.
        let mut skipped = Vec::new();
        let host = [root.join("empty"), root.join("lib32"), root.join("lib64")];
        assert_eq!(
            find_fitting("libx.so", &host, &root, Path::new("/"), &fits, &mut skipped),
            Some(right)
        );
        assert_eq!(skipped, [wrong]);
    }

    #[test]
    fn find_lib_resolves_slash_sonames_and_search_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let libdir = tmp.path().join("lib");
        std::fs::create_dir_all(&libdir).unwrap();
        let lib = libdir.join("libx.so.1");
        touch(&lib);

        // Bare soname found by scanning the search dirs.
        assert_eq!(
            find_lib(
                "libx.so.1",
                std::slice::from_ref(&libdir),
                Path::new("/"),
                Path::new("/")
            ),
            Some(lib.clone())
        );
        // A missing bare soname is None.
        assert_eq!(
            find_lib(
                "libmissing.so",
                std::slice::from_ref(&libdir),
                Path::new("/"),
                Path::new("/")
            ),
            None
        );
        // A slash-soname with an absolute path is rerooted (root "/" → unchanged).
        assert_eq!(
            find_lib(lib.to_str().unwrap(), &[], Path::new("/"), Path::new("/")),
            Some(lib.clone())
        );
        // A slash-soname with a relative path resolves against origin_dir.
        assert_eq!(
            find_lib("./libx.so.1", &[], &libdir, Path::new("/")),
            Some(libdir.join("./libx.so.1"))
        );
    }

    // The musl walk (decision-043). The loader sits where Alpine puts it, with no path file, so
    // the system dirs are musl's defaults unless a test writes one.
    mod musl {
        use super::*;

        // TASK-425: the musl walk keeps the ELF type of a library the binary named and of an
        // `--include`d ELF alike, so the stager checks each copy (TASK-370, TASK-405).
        #[test]
        fn a_declared_library_and_an_include_keep_their_elf_type() {
            use goblin::elf::header::{ET_DYN, ET_EXEC};
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let dep = root.join("lib/libdep.so.1");
            let plug = root.join("plug/plugin.so");
            touch(&dep);
            touch(&plug);
            let mut plugin = elf(&[], &[], &[], None);
            plugin.e_type = ET_EXEC;
            let infos = HashMap::from([
                (canonical(&exe), bin(&["libdep.so.1"], &[], &[])),
                (canonical(&plug), plugin),
            ]);
            let include = plug.display().to_string();
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                std::slice::from_ref(&include),
                &with_leaves(root, infos),
            )
            .unwrap();
            assert!(res.musl.is_some(), "{res:?}");
            assert_eq!(res.elf_types.get(&canonical(&dep)), Some(&ET_DYN));
            assert_eq!(res.elf_types.get(&canonical(&plug)), Some(&ET_EXEC));
        }

        const LOADER: &str = "/lib/ld-musl-x86_64.so.1";

        // A sysroot with the binary at `/app/exe` and the musl loader in place.
        fn setup(root: &Path) -> PathBuf {
            let exe = root.join("app/exe");
            touch(&exe);
            touch(&root.join(LOADER.trim_start_matches('/')));
            exe
        }

        fn bin(needed: &[&str], rpaths: &[&str], runpaths: &[&str]) -> ElfInfo {
            elf(needed, rpaths, runpaths, Some(LOADER))
        }

        // Resolve, with every touched file that has no facts of its own scripted as a leaf.
        fn resolve(exe: &Path, root: &Path, infos: HashMap<PathBuf, ElfInfo>) -> Resolution {
            resolve_with(exe, &Sysroot::new(root), &[], &with_leaves(root, infos)).unwrap()
        }

        // `infos`, with every touched file under `root` that has none scripted as a leaf.
        fn with_leaves(root: &Path, mut infos: HashMap<PathBuf, ElfInfo>) -> MapSource {
            fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
                for entry in fs::read_dir(dir).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        walk(&path, out);
                    } else if fs::read(&path).is_ok_and(|b| b.starts_with(b"\x7fELF")) {
                        out.push(canonical(&path));
                    }
                }
            }
            let mut files = Vec::new();
            walk(root, &mut files);
            for file in files {
                infos
                    .entry(file)
                    .or_insert_with(|| elf(&[], &[], &[], None));
            }
            MapSource { infos }
        }

        // TASK-678. musl opens a name as it is written, `$ORIGIN` included.
        #[test]
        fn origin_in_a_name_is_not_expanded() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("app/libx.so"));
            let name = "$ORIGIN/libx.so";
            let run = || {
                let infos = HashMap::from([(exe.clone(), bin(&[name], &[], &[]))]);
                resolve(&exe, root, infos)
            };
            let res = run();
            assert_eq!(res.missing, [name]);
            let hint = "musl expands no `$` token in the name of a library";
            assert!(res.hints[0].starts_with(hint), "{:?}", res.hints);
            assert!(res.hints[0].ends_with("in RUNPATH."), "{:?}", res.hints);
            // An --include is no name to link by.
            let infos = HashMap::from([(exe.clone(), bin(&[], &[], &[]))]);
            let source = with_leaves(root, infos);
            let includes = [name.to_string()];
            let res = resolve_with(&exe, &Sysroot::new(root), &includes, &source).unwrap();
            assert_eq!(res.missing, [name]);
            let fix = "Give --include a path with no token.";
            assert!(res.hints[0].ends_with(fix), "{:?}", res.hints);
            let literal = root.join("app/$ORIGIN/libx.so");
            touch(&literal);
            assert_eq!(run().libs[0].path, literal);
        }

        // TASK-582: the program walk's pins close before the library walk reads a file of its
        // own. The program's own resolution holds the ones that ship.
        #[test]
        fn an_added_library_walk_holds_no_pin_of_the_program_walk() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let plug = root.join("plug/libplug.so");
            let own = root.join("app/own/libown.so.1");
            let dep = root.join("deps/libdep.so.1");
            for path in [&plug, &own, &dep] {
                touch(path);
            }
            let infos = HashMap::from([
                (
                    canonical(&exe),
                    bin(&["libown.so.1"], &[], &["$ORIGIN/own:/deps"]),
                ),
                (canonical(&plug), elf(&["libdep.so.1"], &[], &[], None)),
            ]);
            let source = super::Pinning::new(with_leaves(root, infos));
            let res = resolve_musl_library_with(&plug, &exe, &Sysroot::new(root), &source).unwrap();
            assert_eq!(res.libs[0].path, dep, "{res:?}");
            let open_at = source.open_at.borrow();
            assert!(
                open_at.contains_key(&own),
                "the program walk read its library"
            );
            assert!(!open_at[&dep].contains(&own), "{:?}", open_at[&dep]);
        }

        // TASK-563. A library musl finds in a system directory is walked inside the root: a
        // link that climbs out of it stays in the root, as `..` stops there.
        #[test]
        fn a_musl_library_through_a_climbing_link_is_the_roots() {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let root = base.join("root");
            let exe = setup(&root);
            touch(&root.join("host/libx.so.1"));
            touch(&base.join("host/libx.so.1"));
            std::os::unix::fs::symlink("../../host/libx.so.1", root.join("lib/libx.so.1")).unwrap();
            let infos = HashMap::from([(canonical(&exe), bin(&["libx.so.1"], &[], &[]))]);
            let res = resolve(&exe, &root, infos);
            let paths: Vec<_> = res.libs.iter().map(|l| l.path.clone()).collect();
            assert_eq!(paths, [root.join("host/libx.so.1")], "{res:?}");
        }

        // TASK-563. musl's search finds a library, reads it and judges its arch inside the root.
        #[test]
        fn the_musl_walk_finds_reads_and_judges_a_library_through_the_root() {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let root = base.join("root");
            let exe = setup(&root);
            // Inside the root, the link names `<root>/host/libx.so.1`. Through the host it names
            // `<base>/host/libx.so.1`, which is not there.
            touch(&root.join("host/libx.so.1"));
            std::os::unix::fs::symlink("../../host/libx.so.1", root.join("lib/libx.so.1")).unwrap();
            let loader = root.join(LOADER.trim_start_matches('/'));
            let spy = super::RootSpy::new(
                &root,
                &[
                    (exe.clone(), bin(&["libx.so.1"], &[], &[])),
                    (root.join("host/libx.so.1"), super::elf_32()),
                    (loader, elf(&[], &[], &[], None)),
                ],
            );
            let res = resolve_with(&exe, &Sysroot::new(&root), &[], &spy).unwrap();
            assert!(res.missing.is_empty(), "{res:?}");
            assert!(
                res.arch_warnings
                    .iter()
                    .any(|w| w.contains("32-bit 386 library")),
                "{:?}",
                res.arch_warnings
            );
        }

        // musl's fixture with `libx.so.1` in `usr/lib`, a host copy beside the root, and `at`
        // armed to swap `usr/lib` for a link to it.
        fn musl_swapped(at: Option<&'static str>, ours: ElfInfo, host: ElfInfo) -> Resolution {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical(tmp.path());
            let (root, host_dir) = (base.join("root"), base.join("host"));
            let exe = setup(&root);
            let lib = root.join("usr/lib/libx.so.1");
            touch(&lib);
            touch(&host_dir.join("libx.so.1"));
            let infos = [
                (exe.clone(), bin(&["libx.so.1"], &[], &[])),
                (lib, ours),
                (host_dir.join("libx.so.1"), host),
                (
                    root.join(LOADER.trim_start_matches('/')),
                    elf(&[], &[], &[], None),
                ),
            ];
            let swap = at.map(|at| (at, root.join("usr/lib"), host_dir));
            let res = super::resolve_swapped(&exe, &root, &infos, swap);
            assert!(res.missing.is_empty(), "{res:?}");
            res
        }

        // TASK-563. musl's arch check reads the library inside the root, never the host's copy
        // behind a directory swapped after the walk.
        #[test]
        fn the_musl_arch_check_reads_no_host_copy_after_a_swap() {
            let res = musl_swapped(None, super::elf_32(), elf(&[], &[], &[], None));
            assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
            let res = musl_swapped(Some("arch_fits"), elf(&[], &[], &[], None), super::elf_32());
            assert!(res.arch_warnings.is_empty(), "{:?}", res.arch_warnings);
        }

        // TASK-563. musl's arch warning names the arch it reads inside the root.
        #[test]
        fn the_musl_arch_warning_reads_no_host_copy_after_a_swap() {
            let res = musl_swapped(Some("arch_of"), super::elf_32(), super::elf_aarch64());
            let [warning] = &res.arch_warnings[..] else {
                panic!("one warning: {:?}", res.arch_warnings);
            };
            assert!(
                warning.contains("which is a different library"),
                "{warning}"
            );
        }

        #[test]
        fn the_musl_walk_reads_each_file_once() {
            // TASK-455, with TASK-457: the arch check takes the walk's own read of a library.
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let exe = setup(root);
            // libbaz is an --include: read as any file, then by the arch check as a regular one.
            for lib in ["libfoo.so.1", "libbar.so.1", "libbaz.so.1"] {
                touch(&root.join("app/lib").join(lib));
            }
            let mut bar = elf(&[], &[], &[], None);
            bar.is_64 = false;
            bar.machine = goblin::elf::header::EM_386;
            let infos = HashMap::from([
                (
                    canonical(&exe),
                    bin(&["libfoo.so.1", "libbar.so.1"], &[], &["$ORIGIN/lib"]),
                ),
                (canonical(&root.join("app/lib/libbar.so.1")), bar),
            ]);
            let source = super::Counting::new(with_leaves(root, infos));
            let include = ["libbaz.so.1".to_string()];
            let res = resolve_with(&exe, &Sysroot::new(root), &include, &source).unwrap();
            assert_eq!(res.libs.len(), 3, "{res:?}");
            assert_eq!(res.arch_warnings.len(), 1, "{res:?}");
            assert!(source.again().is_empty(), "{:?}", source.again());
            // The program, its loader and the three libraries.
            assert_eq!(
                source.reads.borrow().len(),
                5,
                "{:?}",
                source.reads.borrow()
            );
        }

        // TASK-278 (decision-045, Option A): a library added beside a musl program resolves by
        // musl's rules, as the program sees it when it dlopen's the library.
        #[test]
        fn an_added_library_walks_by_musl_rules_with_the_programs_loader() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let plug = root.join("plug/libplug.so");
            touch(&plug);
            // Reached only through the program's RUNPATH, which musl's needed_by chain passes
            // to a library the program dlopen's. glibc's walk of the library alone misses it.
            touch(&root.join("deps/libdep.so.1"));
            // Loaded by the program at start, through a search path the library cannot see.
            touch(&root.join("app/own/libown.so.1"));
            // Its DT_SONAME is `libb.so`, which musl never matches: `libb.so` is its own file.
            touch(&root.join("lib/liba.so"));
            touch(&root.join("real/libb.so"));
            fs::create_dir_all(root.join("usr/lib")).unwrap();
            std::os::unix::fs::symlink("../../real/libb.so", root.join("usr/lib/libb.so")).unwrap();
            let mut infos = HashMap::from([
                (
                    canonical(&exe),
                    bin(&["libown.so.1"], &[], &["$ORIGIN/own:/deps"]),
                ),
                (
                    canonical(&plug),
                    // A `$LIB` entry drops the library's whole search path.
                    elf(
                        &[
                            "libdep.so.1",
                            "libown.so.1",
                            "liba.so",
                            "libb.so",
                            "libc.so",
                        ],
                        &[],
                        &["/opt/$LIB"],
                        None,
                    ),
                ),
            ]);
            let mut a = elf(&[], &[], &[], None);
            a.soname = Some("libb.so".into());
            infos.insert(canonical(&root.join("lib/liba.so")), a);
            let source = with_leaves(root, infos);
            let res = resolve_musl_library_with(&plug, &exe, &Sysroot::new(root), &source).unwrap();
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            let paths: Vec<PathBuf> = res.libs.iter().map(|l| l.path.clone()).collect();
            assert_eq!(
                paths,
                [
                    canonical(&root.join("deps/libdep.so.1")),
                    canonical(&root.join("lib/liba.so")),
                    canonical(&root.join("real/libb.so")),
                ]
            );
            // The program loaded `libown.so.1`: the edge names its copy, which the program's
            // own resolution stages.
            let own = res
                .edges
                .iter()
                .find(|e| e.soname == "libown.so.1")
                .unwrap();
            assert_eq!(own.to, Some(canonical(&root.join("app/own/libown.so.1"))));
            // `libc.so` is the program's loader.
            assert_eq!(
                res.interpreter.as_ref().map(|i| i.image_path.clone()),
                Some(PathBuf::from(LOADER))
            );
            let libc = res.edges.iter().find(|e| e.soname == "libc.so").unwrap();
            assert_eq!(libc.to, Some(canonical(&root.join(&LOADER[1..]))));
            let musl = res.musl.unwrap();
            assert_eq!(musl.path_file, PathBuf::from("/etc/ld-musl-x86_64.path"));
            assert_eq!(
                musl.system_dirs,
                [PathBuf::from("/lib"), PathBuf::from("/usr/lib")]
            );
            assert_eq!(
                musl.links,
                [(
                    root.join("usr/lib/libb.so"),
                    canonical(&root.join("real/libb.so"))
                )]
            );
            assert_eq!(res.notes.len(), 1, "{:?}", res.notes);
            assert!(
                res.notes[0].starts_with("musl ignores the search path \"/opt/$LIB\" in "),
                "{}",
                res.notes[0]
            );
        }

        #[test]
        fn an_added_library_needs_a_musl_program_and_no_loader_of_its_own() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let plug = root.join("plug/libplug.so");
            touch(&plug);
            let glibc_exe = root.join("app/gexe");
            touch(&glibc_exe);
            let lib = root.join("app/libx.so");
            touch(&lib);
            let infos = HashMap::from([
                (canonical(&exe), bin(&[], &[], &[])),
                (
                    canonical(&glibc_exe),
                    elf(&[], &[], &[], Some("/lib64/ld.so")),
                ),
                (canonical(&plug), bin(&[], &[], &[])),
                (canonical(&lib), elf(&[], &[], &[], None)),
            ]);
            let source = with_leaves(root, infos);
            let sysroot = Sysroot::new(root);
            let err = resolve_musl_library_with(&plug, &exe, &sysroot, &source).unwrap_err();
            assert!(
                format!("{err:#}").contains("names its own loader"),
                "{err:#}"
            );
            let err = resolve_musl_library_with(&lib, &glibc_exe, &sysroot, &source).unwrap_err();
            assert!(
                format!("{err:#}").contains("does not load through musl"),
                "{err:#}"
            );
            let err = resolve_musl_library_with(&root.join("nope.so"), &exe, &sysroot, &source)
                .unwrap_err();
            assert!(format!("{err:#}").contains("locating"), "{err:#}");
        }

        fn path_of(res: &Resolution, soname: &str) -> PathBuf {
            res.libs
                .iter()
                .find(|l| l.soname == soname)
                .unwrap_or_else(|| panic!("`{soname}` not staged: {:?}", res.libs))
                .path
                .clone()
        }

        #[test]
        fn the_path_file_splits_on_colons_and_newlines_and_ends_at_a_nul() {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(
                parse_musl_path_file(b"/lib/a:/usr/lib/b\n\n/opt/c::\nrel\0/after-nul"),
                ["/lib/a", "/usr/lib/b", "/opt/c", "rel"].map(PathBuf::from)
            );
            assert_eq!(parse_musl_path_file(b""), [] as [PathBuf; 0]);
            assert_eq!(parse_musl_path_file(b":\n:"), [] as [PathBuf; 0]);
            // A file name may hold any byte but NUL and `/`.
            let odd = parse_musl_path_file(b"/x\xff");
            assert_eq!(odd[0].as_os_str().as_bytes(), b"/x\xff");
        }

        #[test]
        fn the_path_file_is_named_from_pt_interp_without_its_last_two_parts() {
            let named = |interp: &str| musl_path_file(interp, musl_arch(interp).unwrap());
            assert_eq!(
                named("/lib/ld-musl-x86_64.so.1"),
                Path::new("/etc/ld-musl-x86_64.path")
            );
            // Fewer than two parts, and a relative PT_INTERP, give no prefix. Both measured
            // with musl 1.2.5 on Alpine 3.21.
            assert_eq!(
                named("/ld-musl-x86_64.so.1"),
                Path::new("/etc/ld-musl-x86_64.path")
            );
            assert_eq!(
                named("lib/ld-musl-x86_64.so.1"),
                Path::new("/etc/ld-musl-x86_64.path")
            );
            assert_eq!(
                named("/opt/musl/lib/ld-musl-x86_64.so.1"),
                Path::new("/opt/musl/etc/ld-musl-x86_64.path")
            );
            assert_eq!(musl_arch("/lib/ld-musl-aarch64.so.1"), Some("aarch64"));
            assert_eq!(musl_arch("/lib/libc.musl-x86_64.so.1"), None);
            assert_eq!(musl_arch("/lib/ld-musl-.so.1"), None);
        }

        #[test]
        fn a_missing_path_file_gives_the_defaults_and_an_empty_one_gives_nothing() {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let file = Path::new("/etc/ld-musl-x86_64.path");
            assert_eq!(
                musl_system_dirs(root, file),
                MUSL_DEFAULT_DIRS.map(PathBuf::from)
            );
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::write(root.join("etc/ld-musl-x86_64.path"), b"").unwrap();
            assert_eq!(musl_system_dirs(root, file), [] as [PathBuf; 0]);
            // Relative entries are under the working directory, which a pack cannot know.
            fs::write(root.join("etc/ld-musl-x86_64.path"), b"lib\n/usr/lib/x\n").unwrap();
            assert_eq!(musl_system_dirs(root, file), [PathBuf::from("/usr/lib/x")]);
            // A path file that is not a regular file cannot be read, and musl searches nothing.
            fs::remove_file(root.join("etc/ld-musl-x86_64.path")).unwrap();
            fs::create_dir(root.join("etc/ld-musl-x86_64.path")).unwrap();
            assert_eq!(musl_system_dirs(root, file), [] as [PathBuf; 0]);
        }

        #[test]
        fn the_reserved_libc_names_are_the_loader_and_are_not_searched() {
            for name in [
                "libc.so",
                "libc.musl-x86_64.so.1",
                "libm.so",
                "libpthread.so.0",
                "libc.so.6",
                "libdl.so.2",
                "libutil.so.1",
                "libxnet.so",
                "librt.so.1",
            ] {
                assert!(musl_reserved(name), "{name}");
            }
            for name in [
                "libcrypt.so.1",
                "libz.so.1",
                "libmagic.so.1",
                "c.so",
                "libc",
            ] {
                assert!(!musl_reserved(name), "{name}");
            }

            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            // A file of a reserved name on the search path is never reached. A glibc linker
            // script named libc.so is what Debian has there.
            fs::create_dir_all(root.join("usr/lib")).unwrap();
            fs::write(root.join("usr/lib/libc.so"), b"/* GNU ld script */").unwrap();
            touch(&root.join("lib/libcrypt.so.1"));
            let infos = HashMap::from([(
                canonical(&exe),
                bin(&["libc.so", "libm.so", "libcrypt.so.1", LOADER], &[], &[]),
            )]);
            let res = resolve(&exe, root, infos);
            let loader = canonical(&root.join(LOADER.trim_start_matches('/')));
            assert_eq!(res.libs.len(), 1, "{:?}", res.libs);
            assert_eq!(
                path_of(&res, "libcrypt.so.1"),
                canonical(&root.join("lib/libcrypt.so.1"))
            );
            for name in ["libc.so", "libm.so", LOADER] {
                let edge = res.edges.iter().find(|e| e.soname == name).unwrap();
                assert_eq!(edge.to.as_deref(), Some(loader.as_path()), "{name}");
            }
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            assert_eq!(
                res.interpreter.as_ref().map(|i| i.image_path.clone()),
                Some(PathBuf::from(LOADER))
            );
        }

        #[test]
        fn runpath_wins_over_rpath_and_is_inherited_by_every_dependency_below() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("opt/run/liba.so.1"));
            touch(&root.join("opt/rpath/liba.so.1"));
            // libb is needed two levels down, by liba's own child, and only the program's
            // RUNPATH reaches it. glibc would not search it there.
            touch(&root.join("opt/run/libb.so.1"));
            touch(&root.join("opt/mid/libmid.so.1"));
            let mut infos = HashMap::from([(
                canonical(&exe),
                bin(&["liba.so.1"], &["/opt/rpath"], &["/opt/run"]),
            )]);
            infos.insert(
                canonical(&root.join("opt/run/liba.so.1")),
                elf(&["libmid.so.1"], &[], &["/opt/mid"], None),
            );
            infos.insert(
                canonical(&root.join("opt/mid/libmid.so.1")),
                elf(&["libb.so.1"], &[], &[], None),
            );
            let res = resolve(&exe, root, infos);
            assert_eq!(
                path_of(&res, "liba.so.1"),
                canonical(&root.join("opt/run/liba.so.1"))
            );
            assert_eq!(
                path_of(&res, "libb.so.1"),
                canonical(&root.join("opt/run/libb.so.1"))
            );
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            // Nothing came from the system dirs, so the image needs no path file entry.
            assert_eq!(res.musl.unwrap().system_dirs, [] as [PathBuf; 0]);
        }

        #[test]
        fn origin_expands_and_any_other_token_drops_the_whole_search_path() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("app/libs/liba.so.1"));
            touch(&root.join("app/more/libb.so.1"));
            touch(&root.join("app/x86_64/libc2.so.1"));
            let infos = HashMap::from([(
                canonical(&exe),
                bin(
                    &["liba.so.1", "libb.so.1"],
                    &[],
                    &["$ORIGIN/libs:${ORIGIN}/more"],
                ),
            )]);
            let res = resolve(&exe, root, infos);
            assert!(
                has(&res, "liba.so.1") && has(&res, "libb.so.1"),
                "{:?}",
                res.libs
            );
            assert!(res.notes.is_empty(), "{:?}", res.notes);

            // `$PLATFORM` is not expanded, so the `$ORIGIN` entry beside it is dropped too.
            let infos = HashMap::from([(
                canonical(&exe),
                bin(&["liba.so.1"], &[], &["$ORIGIN/libs:/x/$PLATFORM\n"]),
            )]);
            let res = resolve(&exe, root, infos);
            assert_eq!(res.missing, ["liba.so.1"]);
            assert_eq!(
                res.notes,
                [format!(
                    "musl ignores the search path \"$ORIGIN/libs:/x/$PLATFORM\\n\" in {}, \
                     because it holds $PLATFORM. Only $ORIGIN is expanded.",
                    canonical(&exe).display()
                )]
            );
            assert_eq!(dollar_token("${LIB}/x"), "${LIB}");
            assert_eq!(dollar_token("$LIB/x"), "$LIB");
            assert_eq!(dollar_token("$"), "$");
        }

        // musl expands in one pass, so a `$ORIGIN` in the origin directory itself stays as is.
        #[test]
        fn origin_expands_in_one_pass() {
            let obj = bin(&[], &[], &["$ORIGIN/a:${ORIGIN}x:/b"]);
            let mut notes = Vec::new();
            let dirs = musl_object_dirs(
                &obj,
                Path::new("/srv/$ORIGIN/exe"),
                Path::new("/srv/$ORIGIN"),
                Path::new("/"),
                &mut notes,
            );
            assert!(notes.is_empty(), "{notes:?}");
            assert_eq!(
                dirs,
                [
                    PathBuf::from("/srv/$ORIGIN/a"),
                    PathBuf::from("/srv/$ORIGINx"),
                    PathBuf::from("/b"),
                ]
            );
        }

        #[test]
        fn the_path_file_sets_the_system_dirs_and_records_the_ones_used() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::write(
                root.join("etc/ld-musl-x86_64.path"),
                b"/usr/lib/x86_64-linux-musl\n/opt/sys\n",
            )
            .unwrap();
            touch(&root.join("opt/sys/libz.so.1"));
            touch(&root.join("app/libs/libown.so.1"));
            // On the default list, which the path file replaces.
            touch(&root.join("usr/lib/libgone.so.1"));
            let infos = HashMap::from([(
                canonical(&exe),
                bin(
                    &["libz.so.1", "libown.so.1", "libgone.so.1"],
                    &[],
                    &["$ORIGIN/libs"],
                ),
            )]);
            let res = resolve(&exe, root, infos);
            assert_eq!(
                path_of(&res, "libz.so.1"),
                canonical(&root.join("opt/sys/libz.so.1"))
            );
            assert_eq!(res.missing, ["libgone.so.1"]);
            let musl = res.musl.unwrap();
            assert_eq!(musl.path_file, Path::new("/etc/ld-musl-x86_64.path"));
            assert_eq!(musl.system_dirs, [PathBuf::from("/opt/sys")]);
        }

        // As the glibc walk's edges, but musl reads no cache, so a name found in another
        // directory than the file's needs its link there (`MuslSearch::links`), not beside it.
        #[test]
        fn an_edge_says_who_named_the_library_and_whether_it_is_beside_its_file() {
            use std::os::unix::fs::symlink;
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let real = root.join("lib/libx.so.1.0");
            let mid = root.join("lib/libmid.so");
            touch(&real);
            touch(&mid);
            symlink("libx.so.1.0", root.join("lib/libx.so.1")).unwrap();
            symlink("libx.so.1.0", root.join("lib/libx.so")).unwrap();
            symlink("../lib/libx.so.1.0", root.join("app/libx.so.2")).unwrap();
            let needed = ["libx.so.1", "libx.so.2", "libmid.so"];
            let infos = HashMap::from([
                (canonical(&exe), bin(&needed, &[], &["$ORIGIN"])),
                (mid.clone(), elf(&["libx.so.1"], &[], &[], None)),
            ]);
            let includes = ["libx.so".to_string()];
            let source = with_leaves(root, infos);
            let res = resolve_with(&exe, &Sysroot::new(root), &includes, &source).unwrap();
            let edges: Vec<_> = res
                .edges
                .iter()
                .filter(|e| e.to.as_ref() == Some(&real))
                .map(|e| (e.soname.as_str(), e.declared, e.beside_file))
                .collect();
            assert_eq!(
                edges,
                [
                    ("libx.so.1", true, true),
                    ("libx.so.2", true, false),
                    ("libx.so", false, true),
                    // Loaded under this name already.
                    ("libx.so.1", true, false),
                ]
            );
        }

        // musl opens a library by the path its search found, and reads no cache, so a path that
        // is not beside the real file is recorded for the stager: a search dir that is a link,
        // and a library that is a link into another dir. A link beside its file is not.
        #[test]
        fn a_found_path_away_from_the_real_file_is_recorded() {
            use std::os::unix::fs::symlink;
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            fs::create_dir_all(root.join("etc")).unwrap();
            fs::write(root.join("etc/ld-musl-x86_64.path"), b"/usr/lib64\n/lib\n").unwrap();
            touch(&root.join("usr/lib/libz.so.1"));
            symlink("lib", root.join("usr/lib64")).unwrap();
            touch(&root.join("opt/other/libown.so.1.0"));
            fs::create_dir_all(root.join("app/libs")).unwrap();
            symlink(
                "../../opt/other/libown.so.1.0",
                root.join("app/libs/libown.so.1"),
            )
            .unwrap();
            touch(&root.join("lib/libnear.so.1.2"));
            symlink("libnear.so.1.2", root.join("lib/libnear.so.1")).unwrap();
            let infos = HashMap::from([(
                canonical(&exe),
                bin(
                    &["libz.so.1", "libown.so.1", "libnear.so.1"],
                    &[],
                    &["$ORIGIN/libs"],
                ),
            )]);
            let res = resolve(&exe, root, infos);
            assert!(res.missing.is_empty(), "{:?}", res.missing);
            let musl = res.musl.unwrap();
            assert_eq!(
                musl.links,
                [
                    (
                        root.join("usr/lib64/libz.so.1"),
                        canonical(&root.join("usr/lib/libz.so.1"))
                    ),
                    (
                        canonical(&root.join("app/libs")).join("libown.so.1"),
                        canonical(&root.join("opt/other/libown.so.1.0"))
                    ),
                ]
            );
            assert_eq!(
                musl.system_dirs,
                [PathBuf::from("/usr/lib64"), PathBuf::from("/lib")]
            );
        }

        #[test]
        fn a_loader_under_a_prefix_reads_the_path_file_under_that_prefix() {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let exe = root.join("app/exe");
            touch(&exe);
            let loader = "/opt/musl/lib/ld-musl-x86_64.so.1";
            touch(&root.join(loader.trim_start_matches('/')));
            fs::create_dir_all(root.join("opt/musl/etc")).unwrap();
            fs::write(
                root.join("opt/musl/etc/ld-musl-x86_64.path"),
                b"/opt/musl/lib",
            )
            .unwrap();
            touch(&root.join("opt/musl/lib/libz.so.1"));
            let infos =
                HashMap::from([(canonical(&exe), elf(&["libz.so.1"], &[], &[], Some(loader)))]);
            let res = resolve(&exe, root, infos);
            assert!(has(&res, "libz.so.1"), "{:?}", res.missing);
            let musl = res.musl.unwrap();
            assert_eq!(
                musl.path_file,
                Path::new("/opt/musl/etc/ld-musl-x86_64.path")
            );
            assert_eq!(musl.system_dirs, [PathBuf::from("/opt/musl/lib")]);
        }

        #[test]
        fn a_loaded_file_name_is_not_searched_again_and_the_soname_is_never_read() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("app/libs/libz.so.1"));
            touch(&root.join("lib/libz.so.1"));
            touch(&root.join("lib/liba.so.1"));
            touch(&root.join("lib/libalias.so"));
            let mut infos = HashMap::from([(
                canonical(&exe),
                bin(&["libz.so.1", "liba.so.1"], &[], &["$ORIGIN/libs"]),
            )]);
            // liba has no search path that reaches app/libs, so only the loaded name finds
            // that copy. Its DT_SONAME names another library, which musl never matches.
            let mut z = elf(&[], &[], &[], None);
            z.soname = Some("libalias.so".into());
            infos.insert(canonical(&root.join("app/libs/libz.so.1")), z);
            infos.insert(
                canonical(&root.join("lib/liba.so.1")),
                elf(&["libz.so.1", "libalias.so"], &[], &[], None),
            );
            let res = resolve(&exe, root, infos);
            let z_edges: Vec<_> = res
                .edges
                .iter()
                .filter(|e| e.soname == "libz.so.1")
                .collect();
            assert_eq!(z_edges.len(), 2);
            assert!(z_edges
                .iter()
                .all(|e| e.to == Some(canonical(&root.join("app/libs/libz.so.1")))));
            assert_eq!(
                path_of(&res, "libalias.so"),
                canonical(&root.join("lib/libalias.so"))
            );
        }

        #[test]
        fn the_same_file_under_two_names_is_one_object() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("lib/libz.so.1"));
            fs::hard_link(root.join("lib/libz.so.1"), root.join("lib/libz-alias.so")).unwrap();
            let infos = HashMap::from([(
                canonical(&exe),
                bin(&["libz.so.1", "libz-alias.so"], &[], &[]),
            )]);
            let res = resolve(&exe, root, infos);
            assert_eq!(res.libs.len(), 1, "{:?}", res.libs);
            let alias = res
                .edges
                .iter()
                .find(|e| e.soname == "libz-alias.so")
                .unwrap();
            assert_eq!(alias.to, Some(canonical(&root.join("lib/libz.so.1"))));
        }

        #[test]
        fn a_glibc_libc_fails_and_a_musl_libc_is_the_loader() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("lib/libg.so.6"));
            let mut glibc = elf(&[], &[], &[], None);
            glibc.libc = Some(Libc::Glibc);
            let infos = HashMap::from([
                (canonical(&exe), bin(&["libg.so.6"], &[], &[])),
                (canonical(&root.join("lib/libg.so.6")), glibc),
            ]);
            let err = format!(
                "{:#}",
                resolve_with(&exe, &Sysroot::new(root), &[], &with_leaves(root, infos))
                    .unwrap_err()
            );
            assert_eq!(
                err,
                format!(
                    "{} is a glibc libc, and {} uses musl. musl loads its own libc in its \
                     place. Build the dependency against musl.",
                    canonical(&root.join("lib/libg.so.6")).display(),
                    canonical(&exe).display()
                )
            );

            touch(&root.join("lib/libmuslcopy.so"));
            let mut musl = elf(&["libnever.so.1"], &[], &[], None);
            musl.libc = Some(Libc::Musl);
            let infos = HashMap::from([
                (
                    canonical(&exe),
                    bin(&["libmuslcopy.so", "libz.so.1"], &[], &[]),
                ),
                (canonical(&root.join("lib/libmuslcopy.so")), musl),
                (
                    canonical(&root.join("lib/libz.so.1")),
                    elf(&["libmuslcopy.so"], &[], &[], None),
                ),
            ]);
            touch(&root.join("lib/libz.so.1"));
            let res = resolve(&exe, root, infos);
            assert!(res.missing.is_empty(), "{res:?}");
            assert_eq!(res.libs.len(), 1, "{res:?}");
            // The second request, from libz, lands on the loader too, so no edge dangles.
            let loader = Some(canonical(&root.join(LOADER.trim_start_matches('/'))));
            let copy_edges: Vec<_> = res
                .edges
                .iter()
                .filter(|e| e.soname == "libmuslcopy.so")
                .collect();
            assert_eq!(copy_edges.len(), 2, "{res:?}");
            assert!(copy_edges.iter().all(|e| e.to == loader), "{res:?}");
        }

        #[test]
        fn the_first_file_of_a_name_is_used_even_of_another_class() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            touch(&root.join("lib/libz.so.1"));
            touch(&root.join("usr/lib/libz.so.1"));
            let mut i386 = elf(&[], &[], &[], None);
            i386.is_64 = false;
            i386.machine = goblin::elf::header::EM_386;
            let infos = HashMap::from([
                (canonical(&exe), bin(&["libz.so.1"], &[], &[])),
                (canonical(&root.join("lib/libz.so.1")), i386),
            ]);
            let res = resolve(&exe, root, infos);
            // musl 1.2.5 opens the first file and fails on it, where glibc keeps searching.
            assert_eq!(
                path_of(&res, "libz.so.1"),
                canonical(&root.join("lib/libz.so.1"))
            );
            assert_eq!(res.arch_warnings.len(), 1, "{:?}", res.arch_warnings);
            assert!(
                res.arch_warnings[0].contains("the first file of that name on the search path"),
                "{:?}",
                res.arch_warnings
            );
        }

        #[test]
        fn only_x86_64_musl_is_resolved() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = root.join("app/exe");
            touch(&exe);
            let err = |info: ElfInfo| {
                let infos = HashMap::from([(canonical(&exe), info)]);
                resolve_err(&exe, root, &[], &MapSource { infos })
            };
            let shown = canonical(&exe).display().to_string();
            assert_eq!(
                err(elf(&[], &[], &[], Some("/lib/ld-musl-aarch64.so.1"))),
                format!(
                    "{shown} uses musl on aarch64. scratchsmith packs x86_64 musl binaries only."
                )
            );
            assert_eq!(
                err(elf(&[], &[], &[], Some("/lib/libc.musl-x86_64.so.1"))),
                format!(
                    "{shown} uses musl through the loader /lib/libc.musl-x86_64.so.1, which \
                     does not have the form ld-musl-<arch>.so.1, so the search path file \
                     cannot be named."
                )
            );
            let mut arm = elf(&[], &[], &[], Some(LOADER));
            arm.machine = goblin::elf::header::EM_AARCH64;
            assert_eq!(
                err(arm),
                format!(
                    "{shown} uses musl on 64-bit AARCH64. scratchsmith packs x86_64 musl binaries only."
                )
            );
        }

        #[test]
        fn a_missing_loader_is_missing_once_and_its_names_resolve_to_nothing() {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let exe = root.join("app/exe");
            touch(&exe);
            let infos =
                HashMap::from([(canonical(&exe), bin(&["libc.musl-x86_64.so.1"], &[], &[]))]);
            let res = resolve(&exe, root, infos);
            assert_eq!(res.missing, [LOADER]);
            assert_eq!(res.edges[0].to, None);
            assert!(res.interpreter.is_none());
        }

        // A DT_NEEDED equal to a relative PT_INTERP is the loader, so no file was read for it.
        #[test]
        fn a_name_answered_by_a_missing_loader_shows_no_path() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = root.join("app/exe");
            touch(&exe);
            let loader = "lib2/ld-musl-x86_64.so.1";
            let needed = [loader, "lib2/libx.so"];
            let infos = HashMap::from([(exe.clone(), elf(&needed, &[], &[], Some(loader)))]);
            let res = resolve(&exe, root, infos);
            assert_eq!(res.missing, needed);
            let want = format!(
                "\"{loader}\", \"lib2/libx.so\" (read as \"/app/lib2/libx.so\" in the --sysroot \
                 root \"{}\", from the directory of \"{}\")",
                root.display(),
                exe.display()
            );
            assert_eq!(res.missing_for_display(), want);
        }

        #[test]
        fn a_needed_name_that_reaches_a_data_file_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let secret = secret(root);
            let infos = HashMap::from([(
                canonical(&exe),
                bin(&["/home/user/.docker/config.json"], &[], &[]),
            )]);
            let err = resolve_err(&exe, root, &[], &with_leaves(root, infos));
            assert!(
                err.contains("that file is not an ELF")
                    && err.contains(&canonical(&secret).display().to_string()),
                "{err}"
            );
            // The operator's --include may still name a data file, which stays a leaf.
            let infos = HashMap::from([(canonical(&exe), bin(&[], &[], &[]))]);
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                &["/home/user/.docker/config.json".to_string()],
                &with_leaves(root, infos),
            )
            .unwrap();
            assert_eq!(res.libs.len(), 1);
        }

        // TASK-471: the musl walk shares the glibc walk's refusals.
        #[test]
        fn a_needed_name_that_reaches_a_fifo_is_refused_unread() {
            // Scripted facts for the binary and the loader, real reads for the rest, so a read
            // that ran would open the FIFO and block.
            struct ScriptedOrRead(HashMap<PathBuf, ElfInfo>);
            impl LinkInfoSource for ScriptedOrRead {
                fn read(&self, path: &Path) -> Result<Option<ElfInfo>> {
                    match self.0.get(&canonical(path)) {
                        Some(info) => Ok(Some(info.clone())),
                        None => GoblinSource.read(path),
                    }
                }
            }
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let fifo = root.join("lib/libfifo.so.1");
            mkfifo(&fifo);
            let src = ScriptedOrRead(HashMap::from([
                (canonical(&exe), bin(&["libfifo.so.1"], &[], &[])),
                (
                    canonical(&root.join(LOADER.trim_start_matches('/'))),
                    elf(&[], &[], &[], None),
                ),
            ]));
            let (exe2, root2) = (exe.clone(), root.clone());
            let err = returns(move || {
                format!(
                    "{:#}",
                    resolve_with(&exe2, &Sysroot::new(&root2), &[], &src).unwrap_err()
                )
            });
            assert_eq!(
                err,
                format!(
                    "{} needs `libfifo.so.1`, which resolved to {}, and that is not a regular \
                     file. Refusing it, because that name can point at any host file. Rebuild \
                     the binary so it names a real library.",
                    canonical(&exe).display(),
                    fifo.display()
                )
            );
        }

        #[test]
        fn a_needed_elf_that_is_not_a_shared_object_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let lib = root.join("lib/libexec.so.1");
            touch(&lib);
            let mut exec = elf(&[], &[], &[], None);
            exec.e_type = goblin::elf::header::ET_EXEC;
            let infos = HashMap::from([
                (canonical(&exe), bin(&["libexec.so.1"], &[], &[])),
                (canonical(&lib), exec),
            ]);
            let err = resolve_err(&exe, root, &[], &with_leaves(root, infos));
            assert_eq!(
                err,
                format!(
                    "{} needs `libexec.so.1`, which resolved to {}, and that file is an \
                     executable (ET_EXEC), not a shared object. Refusing it, because that name \
                     can point at any host file. Rebuild the binary so it names a real library.",
                    canonical(&exe).display(),
                    lib.display()
                )
            );
        }

        // An --include is the operator's: a FIFO named there is not refused as a declared name.
        #[test]
        fn an_included_fifo_is_not_refused_as_a_declared_name() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let fifo = root.join("plug/plugin.fifo");
            fs::create_dir_all(fifo.parent().unwrap()).unwrap();
            mkfifo(&fifo);
            // No leaf scan: it would read the FIFO. The scripted read finds no ELF, a leaf.
            let infos = HashMap::from([
                (canonical(&exe), bin(&[], &[], &[])),
                (
                    canonical(&root.join(LOADER.trim_start_matches('/'))),
                    elf(&[], &[], &[], None),
                ),
            ]);
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                &["/plug/plugin.fifo".to_string()],
                &MapSource { infos },
            )
            .unwrap();
            assert_eq!(res.libs.len(), 1, "{res:?}");
        }

        #[test]
        fn a_wrong_arch_library_warns_by_how_it_loads() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let i386 = || {
                let mut info = elf(&[], &[], &[], None);
                info.is_64 = false;
                info.machine = goblin::elf::header::EM_386;
                info
            };
            touch(&root.join("lib/libz.so.1"));
            touch(&root.join("plug/plugin.so"));
            let infos = HashMap::from([
                (canonical(&exe), bin(&["libz.so.1"], &[], &[])),
                (canonical(&root.join("lib/libz.so.1")), i386()),
                (canonical(&root.join("plug/plugin.so")), i386()),
            ]);
            let res = resolve_with(
                &exe,
                &Sysroot::new(root),
                &["/plug/plugin.so".to_string()],
                &with_leaves(root, infos),
            )
            .unwrap();
            let warns = &res.arch_warnings;
            assert_eq!(warns.len(), 2, "{warns:?}");
            assert!(
                warns.iter().any(|w| w.starts_with("`libz.so.1`")
                    && w.contains("musl will not load it and the image cannot start")),
                "{warns:?}"
            );
            assert!(
                warns.iter().any(|w| w.starts_with("`/plug/plugin.so`")
                    && w.contains("musl will not load it and the program cannot open it")),
                "{warns:?}"
            );
        }

        // The libc check comes before the type refusal: a libc of any ELF type is musl's call.
        #[test]
        fn a_libc_that_is_not_a_shared_object_is_still_told_apart() {
            let tmp = tempfile::tempdir().unwrap();
            let root = &canonical(tmp.path());
            let exe = setup(root);
            let libc = root.join("lib/libg.so.6");
            touch(&libc);
            let libc_of = |kind| {
                let mut info = elf(&[], &[], &[], None);
                info.e_type = goblin::elf::header::ET_EXEC;
                info.libc = Some(kind);
                HashMap::from([
                    (canonical(&exe), bin(&["libg.so.6"], &[], &[])),
                    (canonical(&libc), info),
                ])
            };
            let err = resolve_err(&exe, root, &[], &with_leaves(root, libc_of(Libc::Glibc)));
            assert!(err.ends_with("Build the dependency against musl."), "{err}");
            let res = resolve(&exe, root, libc_of(Libc::Musl));
            assert!(res.libs.is_empty(), "{res:?}");
            let loader = Some(canonical(&root.join(LOADER.trim_start_matches('/'))));
            assert_eq!(res.edges[0].to, loader, "{res:?}");
        }

        #[test]
        fn a_glibc_binary_carries_no_musl_facts() {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let exe = root.join("app/exe");
            touch(&exe);
            let infos = HashMap::from([(canonical(&exe), elf(&[], &[], &[], None))]);
            assert_eq!(resolve(&exe, root, infos).musl, None);
        }

        #[test]
        fn a_real_libc_is_told_apart_by_its_versions() {
            let glibc = [
                "/lib/x86_64-linux-gnu/libc.so.6",
                "/lib64/libc.so.6",
                "/usr/lib/libc.so.6",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_file());
            let Some(glibc) = glibc else {
                crate::test_support::skip_required("no glibc libc.so.6 on this host");
                return;
            };
            assert_eq!(
                read_elf_info(Path::new(glibc)).unwrap().libc,
                Some(Libc::Glibc)
            );
            let id = Path::new("/usr/bin/id");
            required!(id.is_file().then_some(()), "no /usr/bin/id");
            assert_eq!(read_elf_info(id).unwrap().libc, None);
            let musl = Path::new("/usr/lib/x86_64-linux-musl/libc.so");
            required!(musl.is_file().then_some(()), "musl-tools is not installed");
            assert_eq!(read_elf_info(musl).unwrap().libc, Some(Libc::Musl));
        }
    }
}
