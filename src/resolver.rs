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

mod musl;

pub use self::musl::{
    ensure_packable_musl, parse_musl_path_file, resolve_musl_library_with, MuslSearch,
    MUSL_DEFAULT_DIRS,
};
pub(crate) use self::musl::{musl_image_dirs, musl_lists, other_token, MuslOpener};

use self::musl::{resolve_musl, MuslStart};
use crate::display::{escape_for_display, printable, quoted};
use crate::elf::Elf;
use crate::ldcache::cached_name;
use anyhow::{bail, Context, Result};
use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped
use std::hash::{BuildHasher, RandomState};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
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
#[allow(clippy::struct_excessive_bools)] // Each is a fact of its own.
pub struct ElfInfo {
    /// Program interpreter (`PT_INTERP`) — the dynamic loader. Absent for static
    /// binaries and shared objects. Not listed in `DT_NEEDED`, so it must be staged
    /// explicitly; omitting it is the "exit 127 in an empty container" bug.
    pub interpreter: Option<String>,
    /// The name that the loader of a program takes for itself, only if it is not `interpreter`: the
    /// kernel and the loader can read `PT_INTERP` at two places. The loader takes a needed name that
    /// equals it for itself, and musl's finds its search path file by it. It can be any bytes.
    pub loader_name: Option<OsString>,
    /// `DT_NEEDED`: direct shared-library dependencies, by soname.
    pub needed: Vec<String>,
    /// `DT_RPATH`: deprecated search paths; searched transitively, only when no RUNPATH.
    /// Of several such entries in a file, glibc and musl use only the last (`last_list`).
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
    /// `DF_1_PIE`, the mark of a position-independent program, which glibc's `dlopen` refuses.
    pub pie: bool,
    /// `DF_1_NOOPEN` (`-z nodlopen`), which glibc's `dlopen` refuses too.
    pub no_open: bool,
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

    // The name by which the loader knows itself.
    fn loader_calls_itself(&self) -> Option<&OsStr> {
        let interpreter = self.interpreter.as_ref().map(OsStr::new);
        self.loader_name.as_deref().or(interpreter)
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
/// Fails when the file cannot be read, does not parse as an ELF, is past the [`CopyLimit`], or is
/// an ELF that the loader can read in another way.
pub fn read_elf_info(path: &Path) -> Result<ElfInfo> {
    let bytes = read_elf(path).with_context(|| format!("reading {}", printable(path)))?;
    elf_info_of(path, &bytes)
}

/// [`read_elf_info`] with the open confined to `root`, as [`read_in_root`] opens it.
///
/// # Errors
///
/// Fails as [`read_elf_info`] and [`read_in_root`] do.
pub fn read_elf_info_in(root: &Path, path: &Path) -> Result<ElfInfo> {
    elf_info_of(path, &read_in_root_as(root, path, true)?)
}

/// The file at `path`, or only its first bytes if they do not start an ELF. The parse of those
/// gives the same error as the parse of the whole file.
pub(crate) fn read_elf(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    if starts_elf(&file, &mut bytes)? {
        file.read_to_end(&mut bytes)?;
    }
    Ok(bytes)
}

// Reads the first bytes of `file` into `bytes`, and tells whether they start an ELF.
fn starts_elf(file: &std::fs::File, bytes: &mut Vec<u8>) -> std::io::Result<bool> {
    use goblin::elf::header::{ELFMAG, SIZEOF_IDENT};
    use std::io::Read;
    file.take(SIZEOF_IDENT as u64).read_to_end(bytes)?;
    Ok(bytes.starts_with(ELFMAG))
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
    read_in_root_as(root, path, false)
}

// `read_in_root`, and with `elf_only` as `read_elf` reads a file.
fn read_in_root_as(root: &Path, path: &Path, elf_only: bool) -> Result<Vec<u8>> {
    if is_host(root) {
        let read = if elf_only {
            read_elf(path)
        } else {
            std::fs::read(path)
        };
        return read.with_context(|| format!("reading {}", printable(path)));
    }
    match read_bounded_open(root, path, path, true, DEVICE_READ_CAP, elf_only)? {
        (bytes, Some(_)) => Ok(bytes),
        (_, None) => bail!("{} is not a regular file", printable(path)),
    }
}

fn elf_info_of(path: &Path, bytes: &[u8]) -> Result<ElfInfo> {
    Ok(user_elf_of(path, bytes, false)?.info)
}

// `parse_elf` of the file at `path`, which the user named, with an error that names it.
fn user_elf_of(path: &Path, bytes: &[u8], with_versions: bool) -> Result<Object> {
    match parse_elf(bytes, with_versions) {
        Err(e) if e.is::<CopyLimit>() => Err(over_copy_limit(path, e)),
        Err(e) if e.is::<TwoReadings>() => Err(two_readings(path, e)),
        Err(e) if bytes.starts_with(b"\x7fELF") => Err(damaged_binary(path, &format!("{e:#}"))),
        parsed => parsed.with_context(|| format!("parsing {} as ELF", printable(path))),
    }
}

// The user's own binary, not a library: keep the parser's cause and advise a rebuild.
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

/// An ELF that the kernel or a loader can read in another way than scratchsmith does.
#[derive(Debug)]
pub(crate) struct TwoReadings(String);

impl std::fmt::Display for TwoReadings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TwoReadings {}

fn two_readings(path: &Path, err: anyhow::Error) -> anyhow::Error {
    err.context(format!(
        "the loader can read {} in another way than scratchsmith does. Refusing it, because the \
         image could then lack what it needs",
        printable(path)
    ))
}

/// Parse ELF dynamic-linking facts from in-memory bytes. Split from `read_elf_info` so it is
/// unit-testable — and fuzzable — on arbitrary input (this is the untrusted binary a user packs).
///
/// # Errors
///
/// Fails when `bytes` do not parse as an ELF, are past the [`CopyLimit`], or can be read in
/// another way by the loader.
pub fn parse_elf_info(bytes: &[u8]) -> Result<ElfInfo> {
    Ok(parse_elf(bytes, false)?.info)
}

// `parse_elf_info`, and with `with_versions` the symbol versions from the same parse. A version
// list that `symbol_versions` refuses reads as none, as pack's own read of it did (TASK-455).
fn parse_elf(bytes: &[u8], with_versions: bool) -> Result<Object> {
    use goblin::elf::dynamic::{DF_1_NOOPEN, DF_1_PIE, DT_NEEDED, DT_RPATH, DT_RUNPATH};
    let elf = Elf::parse(bytes).context("not a valid ELF binary")?;
    if let Some(why) = crate::lint::loads_in_another_way(&elf, bytes) {
        return Err(TwoReadings(why).into());
    }
    let mut copied = Copied::default();
    let needed = elf
        .dynamic_strings(DT_NEEDED)
        .map(|name| copied.take("DT_NEEDED", name))
        .collect::<Result<_>>()?;
    let mut lists = |what: &str, tag: u64| -> Result<Vec<String>> {
        elf.dynamic_strings(tag)
            .map(|list| copied.take_list(what, list))
            .collect()
    };
    let rpaths = lists("DT_RPATH", DT_RPATH)?;
    let runpaths = lists("DT_RUNPATH", DT_RUNPATH)?;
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
    // A longer name can equal no needed name and lead to no file.
    let loader_name = elf
        .loader_name()
        .map(|name| OsStr::from_bytes(&name[..name.len().min(NAME_MAX + 1)]).to_owned());
    let flags_1 = elf.dynamic.as_ref().map_or(0, |d| d.info.flags_1);
    let info = ElfInfo {
        interpreter,
        loader_name,
        needed,
        rpaths,
        runpaths,
        soname,
        is_64: elf.is_64,
        machine: elf.header.e_machine,
        uses_dlopen: references_dlopen(&elf),
        e_type: elf.header.e_type,
        pie: flags_1 & DF_1_PIE != 0,
        no_open: flags_1 & DF_1_NOOPEN != 0,
        libc: libc_kind(&elf),
    };
    let other_loads = other_loads_of(&elf);
    Ok(Object {
        info,
        versions,
        other_loads,
    })
}

/// The libraries that glibc's loader loads for a file through an entry other than `DT_NEEDED`: those
/// of `DT_FILTER` and `DT_AUXILIARY`, and from 2.32 on those of `DT_AUDIT` and `DT_DEPAUDIT` of a
/// program. The resolver does not follow these: `pack` and `graph` only warn. musl reads none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OtherLoads {
    /// The type of each entry and the name in it, which can be any text. `DT_AUDIT` and
    /// `DT_DEPAUDIT` hold a list with `:` between the names.
    pub entries: Vec<(&'static str, String)>,
    /// Whether the file has more such entries than are kept here.
    pub more: bool,
    /// Whether the file names a loader, so that it can start as a program. Some libraries do too.
    pub program: bool,
}

/// How many entries [`OtherLoads`] keeps of one file.
pub const OTHER_LOADS_MAX: usize = 16;

/// Read the [`OtherLoads`] of an ELF. The bytes are untrusted, and no name of them is a refusal.
///
/// # Errors
///
/// Fails when `bytes` do not parse as an ELF.
pub fn other_loads(bytes: &[u8]) -> Result<OtherLoads> {
    Ok(other_loads_of(
        &Elf::parse(bytes).context("not a valid ELF binary")?,
    ))
}

fn other_loads_of(elf: &Elf) -> OtherLoads {
    use goblin::elf::dynamic::{DT_AUDIT, DT_DEPAUDIT};
    // goblin does not name these two.
    const DT_AUXILIARY: u64 = 0x7fff_fffd;
    const DT_FILTER: u64 = 0x7fff_ffff;
    let program = elf.interpreter.is_some();
    let entries = || elf.dynamic.iter().flat_map(crate::elf::Dynamic::entries);
    // glibc reads the audit entries of the program only, and the last one of a type.
    let audits = [DT_AUDIT, DT_DEPAUDIT].into_iter();
    let audits = audits
        .filter(|_| program)
        .filter_map(|tag| entries().filter(|entry| entry.d_tag == tag).last());
    let filters = entries().filter(|entry| matches!(entry.d_tag, DT_AUXILIARY | DT_FILTER));
    let mut kept: Vec<goblin::elf::dynamic::Dyn> = Vec::new();
    let mut more = false;
    for entry in audits.chain(filters) {
        if kept.contains(&entry) {
            continue;
        }
        if kept.len() == OTHER_LOADS_MAX {
            more = true;
            break;
        }
        kept.push(entry);
    }
    let named = kept.iter().filter_map(|entry| {
        let kind = match entry.d_tag {
            DT_AUDIT => "DT_AUDIT",
            DT_DEPAUDIT => "DT_DEPAUDIT",
            DT_AUXILIARY => "DT_AUXILIARY",
            _ => "DT_FILTER",
        };
        let name = elf.entry_name(entry)?;
        // No file has a longer path. The mark tells that the name goes on.
        let mut text = String::from_utf8_lossy(&name[..name.len().min(NAME_MAX)]).into_owned();
        if name.len() > NAME_MAX {
            text.push_str("...");
        }
        let empty_list = is_audit(kind) && text.bytes().all(|b| b == b':');
        (!empty_list).then_some((kind, text))
    });
    OtherLoads {
        entries: named.collect(),
        more,
        program,
    }
}

fn is_audit(kind: &str) -> bool {
    matches!(kind, "DT_AUDIT" | "DT_DEPAUDIT")
}

impl OtherLoads {
    /// The warning for one of `entries`, of the file at `from`.
    #[must_use]
    pub fn warning(&self, from: &Path, kind: &str, name: &str) -> String {
        const ADD: &str = "If the image needs it, add it with --include";
        let from = printable(from);
        let effect = match (kind, self.program) {
            ("DT_FILTER", false) => {
                format!("The loader cannot load {from} without that library. {ADD}")
            }
            ("DT_AUXILIARY", false) => {
                format!("The loader loads that library too, if it finds it. {ADD}")
            }
            // The crash was seen with glibc 2.41, 2.43 and 2.44. Linkers write such an entry only in
            // a library.
            ("DT_FILTER", true) => format!(
                "{from} does not start without that library, and the loader can crash if it finds \
                 it. Link the program without the entry"
            ),
            ("DT_AUXILIARY", true) => format!(
                "The loader can crash at the start of {from} if it finds that library. Link the \
                 program without the entry"
            ),
            _ => format!(
                "At the start of {from}, the loader of glibc 2.32 or later loads that as an audit \
                 module. If it does not find it, it prints an error and goes on. {ADD}"
            ),
        };
        format!(
            "{from} names `{}` in a {kind} entry, which scratchsmith does not follow. {effect}",
            escape_for_display(name)
        )
    }
}

// musl's loader refuses a second libc by these two symbols, both defined (`dynlink.c`,
// `load_library`). glibc's libc defines versions named `GLIBC_*`, and musl's defines none. A name
// past the string table does not count, as up to 2.7.4: musl looks the two up in the hash table, where
// such a library need not list them. Such a library loads, and to count it as a libc would leave it
// out of the image.
fn libc_kind(elf: &Elf) -> Option<Libc> {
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
fn references_dlopen(elf: &Elf) -> bool {
    elf.symbols()
        .any(|(_, name)| name == b"dlopen" || name == b"dlmopen")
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
    let Ok(elf) = Elf::parse(bytes) else {
        return false;
    };
    let section = elf
        .sections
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
    /// the version, such as `GLIBC_2.34`. A weak need is left out: ld.so starts the program
    /// without that version.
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
    versions_of(&Elf::parse(bytes).context("not a valid ELF binary")?)
}

fn versions_of(elf: &Elf) -> Result<SymbolVersions> {
    let name = |offset: usize| elf.dynstrtab.get_at(offset);
    let mut copied = Copied::default();
    let mut versions = SymbolVersions::default();
    for need in elf.verneed.iter().flatten() {
        let Some(file) = name(need.vn_file) else {
            continue;
        };
        for aux in &need {
            // lld marks a version weak when only weak symbols use it, as Rust's std does.
            let weak = aux.vna_flags & goblin::elf::symver::VER_FLG_WEAK != 0;
            let Some(version) = name(aux.vna_name).filter(|_| !weak) else {
                // Every need can walk one shared chain, so a skipped entry counts as a name too.
                copied.count("DT_VERNEED", "")?;
                continue;
            };
            let pair = (
                copied.take("DT_VERNEED", file)?,
                copied.take("DT_VERNEED", version)?,
            );
            versions.needed.push(pair);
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

    /// The loader's default search dirs, as the image names them.
    pub(crate) fn image_default_dirs(&self) -> Vec<PathBuf> {
        let dirs = self.default_dirs.iter();
        let dirs = dirs.filter_map(|dir| dir.strip_prefix(self.root.path()).ok());
        dirs.map(|dir| Path::new("/").join(dir)).collect()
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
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
    /// on the host, also when no file is there. `None` for any other name and for musl, except for
    /// one of [`Resolution::build_includes`], which has the path there with either loader.
    pub opened: Option<PathBuf>,
    /// For a found name with any other token that glibc's loader expands: the names it opens
    /// instead, as the image has them. More than one when `$PLATFORM` depends on the CPU.
    pub expanded: Vec<String>,
    /// Whether `to` is a file found at the name as written, which glibc's loader does not open,
    /// because `opened` or `expanded` is another one.
    pub as_written: bool,
    /// The `DST` of `from`, when that is an `--add-binary` file and this edge is `as_written`.
    pub placed: Option<PathBuf>,
    /// The path on the host, links not followed, at which the walk of a glibc object found a bare
    /// name in a directory of an RPATH or RUNPATH that the loader searches. For an
    /// `--add-binary` file, without a `..` right after its directory. `None` if the walk found the
    /// name elsewhere.
    pub searched: Option<PathBuf>,
    /// Whether the loader in the image looks at `searched`.
    pub image_looks: ImageLooks,
    /// The place in the image of the packed binary or the `--add-binary` file whose walk found the
    /// name. Empty for a name of the packed binary that no glibc walk found.
    pub program: PathBuf,
}

/// Where the loader in the image looks for a name that the walk found in a directory of an RPATH or
/// RUNPATH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ImageLooks {
    /// In that directory.
    #[default]
    There,
    /// In another one, for example because the entry spells the path of the `--sysroot` root on the
    /// host, which is no directory in the image.
    Elsewhere,
}

impl DepEdge {
    /// [`DepEdge::searched`], if the loader in the image looks there.
    pub(crate) fn searched_in_image(&self) -> Option<&Path> {
        let there = self.image_looks == ImageLooks::There;
        self.searched.as_deref().filter(|_| there)
    }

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
    /// A relative `PT_INTERP` and the current directory, which a pack from the host reads it
    /// from. `None` for an absolute one, and under a `--sysroot` root, where it names no file.
    pub relative_loader: Option<(String, PathBuf)>,
    /// Each relative `--include` of `pack go`, with the path that it gives from the directory of the
    /// build, also when no file is there. Deprecated: 3.0 reads it from the program's place in the
    /// image.
    pub build_includes: Vec<(String, PathBuf)>,
    /// Whether the binary reaches a library only through a `$ORIGIN` read as its host directory
    /// under a `--sysroot`, and the image's ld.so.cache cannot load it either. The binary then
    /// loads it only from that directory, prefix included. Always false for a `StartFile` that
    /// `keeps_host_dir`, whose walk has only that reading.
    pub needs_host_dir: bool,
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
    /// changes what resolves or stages. Callers print them with `print_notes`. An entry through a file
    /// (`GapKind::ThroughFile`) is in `arch_warnings`.
    pub notes: Vec<String>,
    /// A staged library of another ELF class or machine than the binary, one line each. ld.so will
    /// not load it: it is the only copy found, or the binary names it by path. musl takes the first
    /// file of the name, and refuses it or can crash on it. `pack` prints them with
    /// `print_arch_warnings`, and stages the library as it did before. `graph` lists them in its
    /// report. Also, if only the old order finds every library (`walk_in_order`), each library that
    /// the loader's order misses, or the file that it meets and that is refused. For musl, also those
    /// of `MuslWalk::opened_in`. For glibc, also each file outside the `--sysroot` root that `Outside`
    /// refuses while another copy of the name ships, and each search path entry through a file
    /// (`GapKind::ThroughFile`) that leads to a library.
    pub arch_warnings: Vec<String>,
    /// Those of `arch_warnings` that 3.0 makes an error. Only `graph` reads them, to print them on
    /// standard error too.
    pub deprecated: Vec<String>,
    /// Whether one of `deprecated` is of `walk_in_order`: 3.0 refuses the pack if the program cannot
    /// start.
    pub start_refused: bool,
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
    /// A library added to a musl image has no entry of its own: only its `StartFile` holds it.
    pub pins: Pins,
    /// What the resolver read from each library and the loader that is an ELF, by real path, and
    /// what `pack` read from the packed binary and from an `--add-binary` file, except a library
    /// added to a musl image, as in `pins`. [`resolve_with`], which `graph` uses, adds the program
    /// with no symbol versions.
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
    /// them, when the source reads none, or for the program of [`resolve_with`].
    pub versions: SymbolVersions,
    /// What the loader also loads for it. Empty when the source reads none.
    pub other_loads: OtherLoads,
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
    /// As in [`Object`].
    pub other_loads: OtherLoads,
    /// Whether a regular file was read, and whole if it is no ELF.
    pub regular: bool,
}

/// The packed binary or an `--add-binary` file, from the one read of it (TASK-614). `pack`'s
/// checks, the walk of its libraries and its staged copy all take it from here, so a file
/// swapped in at the path after that read changes none of them.
#[derive(Debug, Clone)]
pub(crate) struct StartFile {
    /// Its real path, or its place in the image under the root ([`StartFile::place_at`]).
    pub(crate) path: PathBuf,
    /// Its dynamic-linking facts and symbol versions.
    pub(crate) object: Object,
    /// What was kept of it, for the copy.
    pub(crate) pin: Pin,
    /// Whether it keeps the directory of its host path in the image, a `--sysroot` prefix
    /// included, as an `--add-binary` file with no `DST` does.
    pub(crate) keeps_host_dir: bool,
    /// Whether the `$ORIGIN` check of `--add-binary` takes it only in that directory.
    pub(crate) needs_host_dir: bool,
    /// Whether `path` is the place in the image of a program from a source.
    pub(crate) placed: bool,
    /// Its real path in the directory where `pack go` built it, for [`Resolution::build_includes`].
    pub(crate) built_at: Option<PathBuf>,
}

impl StartFile {
    /// Walk the libraries of a program in a temporary directory from `at`, its place in the image.
    /// `$ORIGIN` and a relative path then never lead to a file beside that directory, where every
    /// local user can write by default, except a relative `--include` with `built_at`. The program
    /// is never opened at `at`, because the host can have another file there.
    pub(crate) fn place_at(&mut self, root: &Path, at: &Path) {
        self.path = root.join(at.strip_prefix("/").unwrap_or(at));
        self.placed = true;
    }
}

/// Read the packed binary or an `--add-binary` file at `path`, its real path ([`locate`]), with
/// the open confined to `root`. Anything but a regular file is refused unread, and an error calls
/// the file `shown`. Returns the bytes too, for a check that needs them, as a [`StartFile`] does
/// not hold them.
pub(crate) fn read_start(root: &Path, path: &Path, shown: &Path) -> Result<(StartFile, Vec<u8>)> {
    let (bytes, held) = read_bounded_open(root, path, shown, true, DEVICE_READ_CAP, true)?;
    let held = held.with_context(|| format!("{} is not a regular file", printable(shown)))?;
    let object = user_elf_of(shown, &bytes, true)?;
    let start = StartFile {
        path: path.to_path_buf(),
        object,
        pin: keep(held, &bytes, pin_cap()),
        keeps_host_dir: false,
        needs_host_dir: false,
        placed: false,
        built_at: None,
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
    /// with the paths it can open, in the image, and how many of those a message names. That is
    /// one, or all when the CPU decides which one it opens.
    pub(crate) fn opened_elsewhere(&self) -> impl Iterator<Item = (&DepEdge, Vec<PathBuf>, usize)> {
        let edges = self.edges.iter().filter(|e| e.declared && e.as_written);
        edges.map(|e| {
            if !e.expanded.is_empty() {
                let paths = e.expanded.iter().map(PathBuf::from).collect();
                return (e, paths, e.expanded.len());
            }
            let paths = e.origin_paths().into_iter().flatten();
            // At its host path, a `--sysroot` prefix included, the loader expands `$ORIGIN` to that.
            let placed = e.placed.as_deref();
            let keeps_host_dir = placed.is_some_and(|dst| dst.parent() == e.from.parent());
            let in_image = |at: PathBuf| {
                if keeps_host_dir {
                    at
                } else {
                    self.image_path(&at)
                }
            };
            (e, paths.map(in_image).collect(), 1)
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
        let relative = self.relative_loader.as_ref();
        let relative = relative.filter(|_| self.interpreter.is_none());
        let shown = self.missing.iter().map(|soname| {
            let mut reads = Vec::new();
            if let Some((_, dir)) = relative.filter(|(name, _)| name == soname) {
                let at = dir.join(soname);
                let at = quoted(&at.to_string_lossy());
                reads.push(format!("read from the current directory as {at}"));
            }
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

    /// Print the deprecation of a relative `PT_INTERP` that names a file (decision-132), and of each
    /// of `build_includes` that names a file.
    pub fn print_deprecations(&self) {
        let found = |name: &str| {
            let mut includes = self.edges.iter().filter(|e| !e.declared && e.to.is_some());
            includes.any(|e| e.soname == name)
        };
        for (name, at) in self.build_includes.iter().filter(|(name, _)| found(name)) {
            // An absolute path is read under the root, where it can name another file or none.
            let root = self.root();
            let absolute = include_in_root(root, &at.to_string_lossy());
            let read = canonical_in(root, &reroot(root, Path::new(&absolute)));
            let fix = if read == canonical_in(root, at) {
                "Write that absolute path instead"
            } else if is_host(root) {
                // `$TMPDIR` is not UTF-8, and `--include` takes no such path.
                "Write an absolute path instead"
            } else {
                "Copy the file into the --sysroot root and write its absolute path instead"
            };
            crate::stderr::once(format_args!(
                "warning: the --include (or `include` key) path {} is relative, so it was read from \
                 the temporary directory of the Go build, as {}. This is deprecated, and 3.0 will \
                 read it from /usr/local/bin, the program's directory in the image. {fix}",
                quoted(name),
                printable(at)
            ));
        }
        if let (Some((interp, dir)), Some(_)) = (&self.relative_loader, &self.interpreter) {
            crate::stderr::once(format_args!(
                "warning: the loader path (PT_INTERP) `{}` is relative, so it was read from the \
                 current directory, {}. This is deprecated, and 3.0 will refuse such a program. \
                 Link it with an absolute loader path",
                escape_for_display(interp),
                printable(dir)
            ));
        }
    }

    /// Print each note as one stderr line, the way `print_hints` does.
    pub fn print_notes(&self) {
        for n in &self.notes {
            crate::stderr::line(format_args!("note: {n}"));
        }
    }

    /// Print each of `arch_warnings` as one stderr line. `graph` has them in its report instead, and
    /// prints only `deprecated`.
    pub fn print_arch_warnings(&self) {
        for w in &self.arch_warnings {
            crate::stderr::once(format_args!("warning: {w}"));
        }
    }

    /// Print a warning for each of the [`OtherLoads`] of each file, except for a library that the
    /// image holds where the loader looks for it. A `DT_FILTER` or `DT_AUXILIARY` entry of a program
    /// always gives one.
    pub fn print_other_loads(&self) {
        for warning in self.other_load_warnings() {
            crate::stderr::once(format_args!("warning: {warning}"));
        }
    }

    fn other_load_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.musl.is_some() {
            return warnings;
        }
        let held = HeldNames::new(self);
        for (from, object) in &self.objects {
            let loads = &object.other_loads;
            let mut own = Vec::new();
            for (kind, name) in &loads.entries {
                let holds = |name: &str| held.hold(from, &object.info, name);
                let is_held = if is_audit(kind) {
                    let mut names = name.split(':').filter(|name| !name.is_empty());
                    // A longer list gets the warning, so its names cost nothing.
                    names.by_ref().take(OTHER_LOADS_MAX).all(holds) && names.next().is_none()
                } else {
                    // A program is worse off with the library.
                    !loads.program && holds(name)
                };
                if !is_held {
                    push_unique(&mut own, loads.warning(from, kind, name));
                }
            }
            warnings.append(&mut own);
            if loads.more {
                warnings.push(format!(
                    "{} has more than {OTHER_LOADS_MAX} entries of the types DT_AUDIT, DT_DEPAUDIT, \
                     DT_FILTER and DT_AUXILIARY. Scratchsmith shows no warning for the others",
                    printable(from)
                ));
            }
        }
        warnings
    }

    /// Fold an added ELF's resolution into this one, the packed binary's. The libraries stage
    /// at their own host paths, so one real path is one file in the image: keep the first.
    /// Every field is named, so a new field does not compile until it gets a merge rule.
    pub(crate) fn merge(&mut self, theirs: Resolution) {
        let Resolution {
            // One loader per image: `pack` refuses an added program whose loader differs.
            interpreter: _,
            relative_loader: _,
            // Only the packed binary's walk takes an `--include`.
            build_includes: _,
            // Judged for the place of the added file alone.
            needs_host_dir: _,
            libs,
            missing,
            edges,
            hints,
            notes,
            arch_warnings,
            // `graph` merges no walks.
            deprecated: _,
            // Of a walk with an `--include`, as above.
            start_refused: _,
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
        // One loader, which reads one path file for each name that a program gives it: the added
        // program's system dirs join those for the same name.
        // Its found-path links join too, or musl cannot open those libraries in the image.
        // With no musl loader of ours, theirs is dropped: no loader in the image reads a path
        // file, and `pack` refuses an added program that loads through musl when ours does not.
        if let (Some(ours), Some(theirs)) = (&mut self.musl, musl) {
            let MuslSearch {
                path_file,
                system_dirs,
                links,
                other_path_files,
            } = theirs;
            for (path_file, dirs) in [(path_file, system_dirs)]
                .into_iter()
                .chain(other_path_files)
            {
                let known = ours.dirs_of(path_file);
                for dir in dirs {
                    if !known.contains(&dir) {
                        known.push(dir);
                    }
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

// The names by which glibc's loader finds a library in the image. It can lack one that the image holds.
struct HeldNames<'a> {
    // What the walk found, for the object that needs it.
    found: HashSet<(&'a Path, &'a str)>,
    // What the image's ld.so.cache lists, for the class and machine of the library.
    cached: HashSet<(bool, u16, &'a OsStr)>,
}

impl<'a> HeldNames<'a> {
    fn new(resolution: &'a Resolution) -> Self {
        // An `--include` path that is relative starts at the binary, and the loader's does not.
        let same_file = |e: &&DepEdge| {
            let fixed = is_bare(&e.soname) || e.soname.starts_with('/');
            fixed && e.to.is_some() && !e.as_written
        };
        let found = resolution.edges.iter().filter(same_file);
        let cached = resolution.libs.iter().filter_map(|lib| {
            let info = &resolution.objects.get(&lib.path)?.info;
            let own = info.soname.as_deref().map(str::as_bytes);
            let name = cached_name(lib.path.file_name()?.as_bytes(), own, false)?;
            Some((info.is_64, info.machine, OsStr::from_bytes(name)))
        });
        Self {
            found: found.map(|e| (e.from.as_path(), &*e.soname)).collect(),
            cached: cached.collect(),
        }
    }

    fn hold(&self, from: &Path, info: &ElfInfo, name: &str) -> bool {
        self.found.contains(&(from, name))
            || self
                .cached
                .contains(&(info.is_64, info.machine, OsStr::new(name)))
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
    /// Fails when the file cannot be read, is a damaged ELF, is past the [`CopyLimit`], or is an ELF
    /// that the loader can read in another way.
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
    /// the same open reads anything but a regular file as `Ok(None)`, keeps nothing of a file that
    /// is no ELF, and does not wait on a FIFO. A scripted source opens nothing, so it reads as
    /// [`LinkInfoSource::read_pinned`].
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

    /// [`LinkInfoSource::read_in`] of the program, and its [`OtherLoads`]. A scripted source reads
    /// none.
    ///
    /// # Errors
    ///
    /// Fails as [`LinkInfoSource::read`] does.
    fn read_program_in(&self, root: &Path, path: &Path) -> Result<Option<(ElfInfo, OtherLoads)>> {
        let info = self.read_in(root, path)?;
        Ok(info.map(|info| (info, OtherLoads::default())))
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
            ..ObjectRead::default()
        })
    }

    /// Let go of what an earlier read of `path` kept for later reads, its pin included: the walk
    /// does not take that file. A source that keeps nothing has nothing to let go.
    fn release(&self, _root: &Path, _path: &Path) {}
}

/// The production source: parse the real file.
pub struct GoblinSource;

impl GoblinSource {
    // One read of `path`: what its bytes parse to, the bytes, and the file if it is regular.
    // Keeping the file is the caller's choice, so a read that keeps nothing hashes nothing.
    fn read_open(
        root: &Path,
        path: &Path,
        regular_only: bool,
    ) -> Result<(Option<Object>, Vec<u8>, Option<Held>)> {
        // Decide from the bytes already read, not a second open: a FIFO cannot be read twice,
        // and an IO error on a re-read would let a corrupt ELF pass as a data file.
        let (bytes, file) =
            read_bounded_open(root, path, path, regular_only, DEVICE_READ_CAP, true)?;
        Ok((object_of(path, &bytes, false)?, bytes, file))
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
        let read = self.read_program_in(root, path)?;
        Ok(read.map(|(info, _)| info))
    }

    fn read_program_in(&self, root: &Path, path: &Path) -> Result<Option<(ElfInfo, OtherLoads)>> {
        let read = Self::read_open(root, path, false)?.0;
        Ok(read.map(|read| (read.info, read.other_loads)))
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
        // A read that is not `regular_only` is of an `--include` file, which ships, ELF or not.
        let elf_only = regular_only;
        let (bytes, file) =
            read_bounded_open(root, path, path, regular_only, DEVICE_READ_CAP, elf_only)?;
        let (info, versions, other_loads) = match object_of(path, &bytes, true)? {
            Some(read) => (Some(read.info), read.versions, read.other_loads),
            None => Default::default(),
        };
        // Only the first bytes of this one were read: nothing to keep, and no answer for a read
        // that needs them all.
        let file = file.filter(|_| info.is_some() || !elf_only);
        // A FIFO or a device has nothing left to copy, so only a regular file is kept: held open
        // under the cap, else by the digest of what was read (TASK-410).
        let regular = file.is_some();
        let pin = file.map(|held| keep(held, &bytes, pin_cap()));
        Ok(ObjectRead {
            info,
            pin,
            versions,
            other_loads,
            regular,
        })
    }

    // A walk reads through `OnceSource`, whose `read_regular_in` calls `read_object_in`. This
    // serves a direct caller only.
    fn read_regular_in(&self, root: &Path, path: &Path) -> Result<Option<ElfInfo>> {
        link_info_of(
            path,
            &read_bounded_open(root, path, path, true, DEVICE_READ_CAP, true)?.0,
        )
    }
}

// What a read makes of the bytes: `None` for a file that is no ELF at all.
fn link_info_of(path: &Path, bytes: &[u8]) -> Result<Option<ElfInfo>> {
    Ok(object_of(path, bytes, false)?.map(|read| read.info))
}

// `link_info_of`, and with `with_versions` the symbol versions too.
fn object_of(path: &Path, bytes: &[u8], with_versions: bool) -> Result<Option<Object>> {
    match parse_elf(bytes, with_versions) {
        Ok(read) => Ok(Some(read)),
        Err(e) if e.is::<CopyLimit>() => Err(over_copy_limit(path, e)),
        Err(e) if e.is::<TwoReadings>() => Err(two_readings(path, e)),
        // Keep the parser's cause in the chain for the top-level binary's message.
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
// for a writer. With `elf_only`, a file that does not start an ELF reads as its first bytes,
// whatever its size, and the stamp counts only those. The errors call the file `shown`.
fn read_bounded_open(
    root: &Path,
    path: &Path,
    shown: &Path,
    regular_only: bool,
    device_cap: u64,
    elf_only: bool,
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
    if elf_only && !starts_elf(&file, &mut bytes).with_context(reading)? {
        let read = ReadStamp::new(bytes.len() as u64, &meta);
        return Ok((bytes, meta.is_file().then_some((file, read))));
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
    // The root `hold_root` opened for this `pack` or `graph`, and that path.
    static HELD_ROOT: std::cell::RefCell<Option<(PathBuf, rustix::fd::OwnedFd)>> =
        const { std::cell::RefCell::new(None) };
}

/// Holds the `--sysroot` root open while it lives, so each [`open_in`] and [`lstat_in`] in the
/// root during one `pack` or `graph` starts from this directory, not a second lookup of the path
/// (TASK-563).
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
    Ok(read_bounded_open(Path::new("/"), path, path, false, device_cap, false)?.0)
}

/// Resolve a binary's transitive dependencies against a sysroot.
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
/// Fails when `binary` is not an ELF, when an ELF that the walk needs cannot be read, is damaged,
/// is past the [`CopyLimit`] or can be read in another way by the loader, and for input that the
/// walk refuses, such as a name in an ELF that leads to a file that must not ship, or a glibc libc
/// under a musl binary. A name that is not found is no error: [`Resolution::missing`] lists it.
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
    walk_start(start, sysroot, includes, false)
}

/// [`resolve_start`] for a library, as if a program with no RPATH opens it that has loaded nothing. It
/// prints no `--verbose` line.
pub(crate) fn resolve_library_alone(library: &StartFile, sysroot: &Sysroot) -> Result<Resolution> {
    walk_start(library, sysroot, &[], true)
}

/// What a glibc program has loaded at its start, and the RPATH that it hands to each library it
/// opens with `dlopen`. That library then loads in the same way as an `--include` one.
pub(crate) struct Opener {
    program: PathBuf,
    at_start: LoadedAtStart,
}

impl Opener {
    /// The walk of `program` stages nothing, so it prints no `--verbose` line.
    ///
    /// # Errors
    ///
    /// Fails as [`resolve_with`] does.
    pub(crate) fn new(program: &StartFile, sysroot: &Sysroot) -> Result<Self> {
        let once = started(program);
        let info = &program.object.info;
        let how = (program.keeps_host_dir, true, Order::AsLoaded);
        let root = (program.path.as_path(), info, info.needed.len());
        let start = LoadedAtStart::default();
        let (_, at_start) = walk_glibc(root, how, sysroot, &[], start, &once)?;
        Ok(Self {
            program: program.path.clone(),
            at_start,
        })
    }

    /// Resolve `library`, which the program opens by its path after others, so that each name of `loaded`
    /// needs no search. The result does not have the files of `staged` as libraries.
    ///
    /// # Errors
    ///
    /// Fails as [`resolve_with`] does.
    pub(crate) fn resolve(
        &self,
        library: &StartFile,
        sysroot: &Sysroot,
        loaded: &HashMap<String, PathBuf>,
        staged: &HashSet<PathBuf>,
    ) -> Result<Resolution> {
        let once = started(library);
        crate::verbose::line(|| {
            let (library, program) = (library.path.display(), self.program.display());
            format!("the search for {library} as {program} opens it")
        });
        // The program's loader opens it, whatever loader it names itself.
        let info = ElfInfo {
            interpreter: None,
            ..library.object.info.clone()
        };
        let how = (library.keeps_host_dir, false, Order::AsLoaded);
        let root = (library.path.as_path(), &info, info.needed.len());
        let mut start = LoadedAtStart {
            own_name: OwnName::First,
            staged: staged.clone(),
            ..self.at_start.clone()
        };
        for (name, file) in loaded {
            let known = start.loaded.entry(name.clone());
            known.or_insert_with(|| file.clone());
        }
        let walked = walk_glibc(root, how, sysroot, &[], start, &once)?;
        Ok(with_start(walked.0, library, &once))
    }
}

/// [`Resolution::needs_host_dir`] of a file at its place without the `--sysroot` prefix. Its walk
/// stages nothing, so it prints no `--verbose` line.
pub(crate) fn needs_host_dir_there(start: &StartFile, sysroot: &Sysroot) -> bool {
    let mut there = StartFile {
        keeps_host_dir: false,
        ..start.clone()
    };
    // The walk of the libraries does not need the loader, whose read prints a line.
    there.object.info.interpreter = None;
    // A failure of that walk would fail the pack there.
    walk_start(&there, sysroot, &[], true).map_or(true, |walked| walked.needs_host_dir)
}

fn walk_start(
    start: &StartFile,
    sysroot: &Sysroot,
    includes: &[String],
    quiet: bool,
) -> Result<Resolution> {
    let once = started(start);
    let info = start.object.info.clone();
    let how = (start.keeps_host_dir, quiet);
    let includes = Includes::new(includes, Some(start), sysroot.root.path());
    let resolution = walk_from(&start.path, info, how, sysroot, includes, &once)?;
    Ok(with_start(resolution, start, &once))
}

// The reads of a walk from `start`, which holds the read of it: an `--include` or a library can name
// this file too.
fn started(start: &StartFile) -> OnceSource<'static> {
    let once = OnceSource::new(&GoblinSource);
    let read = ObjectRead {
        info: Some(start.object.info.clone()),
        pin: Some(start.pin.clone()),
        versions: start.object.versions.clone(),
        other_loads: start.object.other_loads.clone(),
        regular: true,
    };
    let entry = (true, read.into());
    once.reads.borrow_mut().insert(start.path.clone(), entry);
    once
}

// The resolution of a walk from `start`, with what was read of it and of each library.
fn with_start(mut resolution: Resolution, start: &StartFile, once: &OnceSource) -> Resolution {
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
    resolution
}

// Each file a walk reads, by real path, so the arch check, the walk and pack share one read
// (TASK-455). It holds what was read and kept, never the bytes. A failed regular-only read is
// not kept, so it fails again where the walk reads the file. The walk releases the read of a copy
// of another arch it skipped for another copy, of a glibc-hwcaps copy that is not the picked file,
// and of a whole-string-dir copy ldconfig would not cache, so each pin closes then. Any other pin of a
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
    // Each `--include` path whose read by the walk failed, of whatever file type. That error ends
    // the walk, and the walk in the other order must not read the path again: from a FIFO it gets
    // only the rest of the stream, or waits for a writer that is gone.
    spent: std::cell::RefCell<HashSet<PathBuf>>,
}

impl<'a> OnceSource<'a> {
    fn new(inner: &'a dyn LinkInfoSource) -> Self {
        OnceSource {
            inner,
            reads: std::cell::RefCell::default(),
            kept: std::cell::RefCell::default(),
            spent: std::cell::RefCell::default(),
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
                    other_loads: read.other_loads.clone(),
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
        // A whole read of a regular file answers any read. A read of another file, or of only the
        // first bytes of one that is no ELF, answers only a read as strict as it was.
        let hit = self.reads.borrow().get(&key).cloned();
        let answers = |(strict, read): &(bool, std::rc::Rc<ObjectRead>)| {
            read.regular || *strict == regular_only
        };
        if let Some((_, read)) = hit.filter(answers) {
            return Ok(read);
        }
        if self.spent.borrow().contains(&key) {
            bail!("the read of {} failed before", printable(&key));
        }
        // The open takes the walked path, so the entry is of the file its key names: a link
        // flipped after the walk cannot file another file's bytes under this key.
        let read = self.inner.read_object_in(root, &key, regular_only);
        // The arch check drops the error of its regular-only read, so the walk's read must fail with
        // the reason. That read takes nothing out of a FIFO.
        if read.is_err() && !regular_only {
            self.spent.borrow_mut().insert(key.clone());
        }
        let read = std::rc::Rc::new(read?);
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

    fn read_program_in(&self, root: &Path, path: &Path) -> Result<Option<(ElfInfo, OtherLoads)>> {
        self.inner.read_program_in(root, path)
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
/// objects above it: its `RpathView`, which for musl is the
/// `needed_by` search path.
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
    /// Whether the names it needs count as loaded, so that they answer later ones with no search.
    /// False only in the walk of [`Order::Merged`], for an object reached only through an --include.
    loaded: bool,
}

impl<I> WalkItem<I> {
    /// The queue item for `child`, read at `real` and found at `found`.
    fn child_of(real: PathBuf, found: PathBuf, child: ElfInfo, inherited: I, loaded: bool) -> Self {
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
            loaded,
        }
    }
}

/// When a walk takes the `--include` libraries, which the program opens after its start.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Order {
    /// As the loader does: first all that the program loads at its start, then each `--include` as
    /// if the program opened only that one. So each object is searched through the chain that
    /// loads it.
    #[default]
    AsLoaded,
    /// As releases to 2.7.0 did: all in one walk, where the first object to reach a file decides
    /// its search path (TASK-785).
    Merged,
}

// Walk in the loader's order. If a library is then missing, or a file is refused, and the old order
// finds every library, stage exactly what the old order found, and warn: a file that packed before
// must pack until 3.0 (COMPATIBILITY.md). None of the loader's order joins that image. The missing
// name can load a library that this walk never saw, so one more file can stop a program that ran
// without it. `cached` says whether the image's ld.so.cache leads the loader to a library of the
// walk by a name.
fn walk_in_order(
    root_path: &Path,
    includes: bool,
    cached: impl Fn(&Resolution, &str) -> bool,
    walk: impl Fn(Order) -> Result<Resolution>,
) -> Result<Resolution> {
    let resolution = walk(Order::AsLoaded);
    if !includes || resolution.as_ref().is_ok_and(|r| r.missing.is_empty()) {
        return resolution;
    }
    crate::verbose::line(|| {
        let why = match &resolution {
            Ok(_) => "a library is missing".to_owned(),
            Err(e) => format!("the walk failed ({e:#})"),
        };
        format!(
            "{why} in the order of the loader, so walk the --include libraries together with the \
             program too"
        )
    });
    let Some(mut merged) = walk(Order::Merged).ok().filter(|r| r.missing.is_empty()) else {
        return resolution;
    };
    // Each with whether 3.0 refuses the pack.
    let warnings = match &resolution {
        Err(e) => vec![(refused_in_order(e), true)],
        Ok(r) if opens_only_files_of(r, &merged) => {
            missing_in_order(r, |name| cached(&merged, name), root_path)
        }
        Ok(r) => {
            let missed = r.edges.iter().filter(|e| e.to.is_none());
            missed.map(|miss| (lost_in_order(miss), true)).collect()
        }
    };
    for (warning, deprecated) in warnings {
        if deprecated {
            merged.start_refused = true;
            merged.deprecated.push(warning.clone());
        }
        merged.arch_warnings.push(warning);
    }
    for warnings in [&mut merged.arch_warnings, &mut merged.deprecated] {
        keep_new(warnings, 0, &mut HashSet::new());
    }
    Ok(merged)
}

// The warning for a file that the walk in the loader's order refused, and the old order never met.
// The image can hold another copy that the loader finds, so the effect is only possible.
fn refused_in_order(error: &anyhow::Error) -> String {
    let error = format!("{error:#}");
    format!(
        "only a search for the program and all --include libraries together leads past a file that \
         Scratchsmith refuses: {}. The program can load another copy of a library than the loader's \
         search leads to, or fail to start or to open an --include library. {NO_START} Replace or \
         remove that file",
        error.trim_end_matches('.')
    )
}

// For a warning that cannot tell whether the program starts.
const NO_START: &str = "A pack of a program that cannot start for this reason is deprecated, and \
                        3.0 will refuse it.";

// Whether the image of `merged` has each file that `resolution` found, at each path where the loader
// opens it. Only then is the effect of a missing name known.
fn opens_only_files_of(resolution: &Resolution, merged: &Resolution) -> bool {
    let paths = |walk: &Resolution| -> HashSet<(PathBuf, PathBuf)> {
        let files = walk.libs.iter().map(|l| (l.path.clone(), l.path.clone()));
        let opened = walk.opened_paths().map(|(_, at, to)| (at, to.to_owned()));
        let links = walk.musl.iter().flat_map(|musl| musl.links.clone());
        files.chain(opened).chain(links).collect()
    };
    paths(resolution).is_subset(&paths(merged))
}

// The warning for a name that the walk in the loader's order did not find, when that walk found a
// file that the image does not hold.
fn lost_in_order(miss: &DepEdge) -> String {
    let (name, from) = (escape_for_display(&miss.soname), printable(&miss.from));
    format!(
        "{from} needs `{name}`, which the loader's search can fail to find. So the image holds the \
         libraries that a search for the program and all --include libraries together finds. The \
         program can load another copy of a library than the loader's search leads to, or fail to \
         start or to open an --include library. {NO_START} Put a copy of `{name}` in a directory \
         that the loader searches for what {from} needs"
    )
}

// A warning for each name that the walk in the loader's order did not find, with what that costs in
// the image. An --include library that finds it can be opened first, and then the object is loaded
// with it, so only a name that the start needs stops the program. What else can answer the name is not
// known here: an added file, an NSS module, LD_LIBRARY_PATH, or a DT_SONAME of the program. The flag
// says whether 3.0 refuses the pack, as when the program cannot start.
fn missing_in_order(
    resolution: &Resolution,
    cached: impl Fn(&str) -> bool,
    root_path: &Path,
) -> Vec<(String, bool)> {
    let at_start = loaded_at_start(&resolution.edges, root_path);
    let missed = resolution.edges.iter().filter(|e| e.to.is_none());
    let warn = |miss: &DepEdge| {
        let (name, from) = (escape_for_display(&miss.soname), printable(&miss.from));
        let cached = cached(&miss.soname);
        let starts = miss.from != root_path && !at_start.contains(miss.from.as_path());
        let deprecated = !cached && !starts;
        let effect = if cached {
            "The loader finds a copy only through the image's /etc/ld.so.cache".to_owned()
        } else {
            let fails = if deprecated {
                "start. This is deprecated, and 3.0 will refuse such a pack".to_owned()
            } else {
                format!(
                    "open an --include library that loads {from}, unless another one has loaded \
                     {from} before"
                )
            };
            format!(
                "If nothing else supplies that library, such as --add-file or LD_LIBRARY_PATH, the \
                 program cannot {fails}"
            )
        };
        let warning = format!(
            "{from} needs `{name}`, which only an --include library leads to. {effect}. \
             Put a copy in a directory that the loader searches for what {from} needs"
        );
        (warning, deprecated)
    };
    missed.map(warn).collect()
}

// Whether ldconfig caches a library of `walk` under `name`.
fn caches(walk: &Resolution, name: &str, root_info: &ElfInfo, source: &dyn LinkInfoSource) -> bool {
    let root = walk.root();
    let libs = &walk.libs;
    let image = |host: &Path| walk.image_path(host);
    // The image's ld.so.conf lists the directory of each library and of the loader
    // (`generate_ld_cache`).
    let loader = walk.interpreter.iter().map(|i| i.image_path.clone());
    let files = libs.iter().map(|lib| image(&lib.path)).chain(loader);
    let dirs: HashSet<PathBuf> = files.filter_map(|f| Some(f.parent()?.to_owned())).collect();
    let files = libs
        .iter()
        .map(|lib| (lib.path.clone(), lib.path.as_path()));
    // The stager also links a bare name, or one behind `./`, beside the real file (`stage_lib`).
    let beside = libs.iter().filter_map(|lib| {
        let bare = lib.soname.strip_prefix("./").unwrap_or(&lib.soname);
        is_bare(bare).then(|| (lib.path.with_file_name(bare), lib.path.as_path()))
    });
    let links = walk.opened_paths().map(|(_, at, real)| (at, real));
    let mut names = files.chain(beside).chain(links).map(|(at, real)| {
        // The stager walks a `..` in the image, which has no link of the host on the way.
        let at = crate::stager::lexical_image_path(Path::new("/"), &image(&at));
        (at, real, image(real))
    });
    let mut taken = HashSet::new();
    names.any(|(at, real, real_image)| {
        // No link replaces a file.
        if !taken.insert(at.clone()) {
            return false;
        }
        // The stager links a name with a slash at its own path, which can be in no listed directory.
        if !at.parent().is_some_and(|dir| dirs.contains(dir)) {
            return false;
        }
        let file = at.file_name().unwrap_or_default().as_bytes();
        if cached_name(file, None, false).is_none() || !arch_fits(source, root, real, root_info) {
            return false;
        }
        let Ok(Some(info)) = source.read_regular_in(root, real) else {
            return false;
        };
        let own = info.soname.as_deref().map(str::as_bytes);
        cached_name(file, own, at != real_image) == Some(name.as_bytes())
    })
}

// Drop each item from `start` on that `seen` holds, and add the others to it.
pub(crate) fn keep_new<T: Clone + Eq + std::hash::Hash>(
    items: &mut Vec<T>,
    start: usize,
    seen: &mut HashSet<T>,
) {
    let new = items.split_off(start);
    items.extend(new.into_iter().filter(|item| seen.insert(item.clone())));
}

// The longest path that the kernel opens, with the NUL at its end.
const PATH_MAX: usize = 4096;

// The longest name of one file, with the `/` before it.
const FILE_NAME_MAX: usize = 256;

// The longest path that an entry or a whole list expands to. The kernel opens none past PATH_MAX. The
// walk in a `--sysroot` root does, because it goes one part at a time, and a library found there can
// load through the image's ld.so.cache. There the limit is only for memory: an ELF holds no list
// longer than COPIED_BYTES_MAX, and it takes about 1,000 `$ORIGIN` in one path to get past four times
// that.
fn expanded_max(root: &Path) -> usize {
    if is_host(root) {
        PATH_MAX
    } else {
        4 * COPIED_BYTES_MAX
    }
}

// The entries of some RPATH or RUNPATH lists, each text once: a repeat finds nothing new.
#[derive(Clone, Default)]
struct Entries {
    // Joined with `:`, or with a NUL for whole lists. `None` for no entry, because one can be empty.
    joined: Option<String>,
    // Whether each entry is a whole list that holds a `:` (see `SearchPath::whole_dirs`).
    whole: bool,
    // Those for `Reading::twice` second. Each made once, when the walk first goes over the list.
    places: [OnceCell<Places>; 2],
}

// The readings of some entries, in order. Most of a long list names nothing, and each needed name goes
// over it several times, so a search looks up each directory once.
#[derive(Clone)]
struct Places {
    hasher: RandomState,
    // Empty once each is looked up: then `Looked::found` has all that can lead to a file.
    all: RefCell<Vec<Place>>,
    looked: RefCell<Looked>,
}

// A `Reading` of the entry at `start..end` of `Entries::joined`. It holds no path, because the paths
// of a list of 1 MiB can take gigabytes.
#[derive(Clone, Copy)]
struct Place {
    start: u32,
    end: u32,
    // The hash of the directory, as a `Path`.
    dir: u64,
    // The index in `Expand::libs`.
    lib: u8,
    origin: Origin,
    old: Option<GapKind>,
    twice: bool,
}

impl Place {
    fn reading<'a>(&self, entries: &'a Entries, by: Expand<'a>) -> Option<Reading<'a>> {
        let joined = entries.joined.as_deref()?;
        Some(Reading {
            entry: joined.get(self.start as usize..self.end as usize)?,
            lib: by.libs.get(usize::from(self.lib))?,
            origin: self.origin,
            old: self.old,
            twice: self.twice,
        })
    }
}

// What the searches looked up so far: a search goes no further than its hit, because a directory
// after it can be on a mount that does not answer.
#[derive(Clone, Default)]
struct Looked {
    // How many of `Places::all`.
    count: usize,
    // Those that can lead to a file.
    found: Vec<Found>,
    // The length of the shortest path of each directory.
    shortest: HashMap<u64, usize>,
    // For the walks of the directories.
    way: Way,
    folders: Folders,
    // What `is_kept` counts of `Found::real`.
    real_bytes: usize,
    // The lookups of a name since `names` last grew.
    lookups: usize,
    names: Names,
}

#[derive(Clone)]
struct Found {
    place: Place,
    // Whether the directory exists and no earlier one finds the same files in it.
    first: bool,
    // See `GapKind::ThroughFile`.
    through_file: bool,
    // As `known_real` gives it. `None` too for one that is not `first`, over the limit of `is_kept`, and
    // for a `$PLATFORM` entry, which can stand for other directories too.
    real: Option<std::rc::Rc<Path>>,
}

// The names in the directories of the first `count` of `Looked::found`, for a quick search for many
// names. With another value of `$PLATFORM` too.
#[derive(Clone, Default)]
struct Names {
    count: usize,
    // The hash of each name with the number of its directory, sorted.
    listed: Vec<(u64, u32)>,
    // The number of each directory, by the hash of its real path. `None` for one that `names_of` does
    // not list. A file in it can still open.
    dirs: HashMap<u64, Option<u32>>,
    // For the number of a directory, the indexes in `Looked::found` that lead to it.
    places: Vec<Vec<u32>>,
    // The indexes of those with a directory that is not listed.
    unlisted: Vec<u32>,
}

// The lookups in the directories of one search path after which the walk lists them.
const LOOKUPS_MAX: usize = 10_000;

// The same for each directory of a path with few of them. A list of a directory with thousands of names
// takes about as long.
#[cfg(not(fuzzing))]
const LOOKUPS_PER_DIR: usize = 500;

/// `LOOKUPS_MAX` for the `resolve_graph` fuzz target, which compares a walk that never lists the
/// directories with one that soon does.
#[cfg(fuzzing)]
#[doc(hidden)]
pub static FUZZ_LOOKUPS_MAX: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(LOOKUPS_MAX);

fn lookups_max(#[cfg_attr(fuzzing, allow(unused_variables))] dirs: usize) -> usize {
    #[cfg(fuzzing)]
    return FUZZ_LOOKUPS_MAX.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(fuzzing))]
    LOOKUPS_MAX.min(dirs.saturating_mul(LOOKUPS_PER_DIR))
}

// The hash of each name in `dir`. An error if a lookup there could find a file that has another name in
// the list, or none: the caller must then look up each name.
fn names_of(hasher: &RandomState, dir: &std::fs::File) -> rustix::io::Result<Vec<u64>> {
    use rustix::fs::{statat, AtFlags, FsWord};
    // ext2 to ext4, XFS, Btrfs and tmpfs. They compare a name byte for byte, or ignore case in the whole
    // directory, which the lookup below shows. A network, FUSE or FAT file system has its own rules, and
    // an overlay can join two kinds.
    const LISTED: [FsWord; 4] = [0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994];
    if !LISTED.contains(&rustix::fs::fstatfs(dir)?.f_type) {
        return Err(rustix::io::Errno::NOTSUP);
    }
    let mut names = Vec::new();
    // A name in the other case. Only an ASCII one, because a file system can compare a name that is not
    // UTF-8 byte for byte although it ignores the case of the others.
    let mut other_case: Option<Vec<u8>> = None;
    let mut is_empty = true;
    for name in rustix::fs::Dir::read_from(dir)? {
        let name = name?;
        let name = name.file_name().to_bytes();
        #[cfg(test)]
        let name = &*tests::listed_as(name);
        names.push(hasher.hash_one(name));
        is_empty &= matches!(name, b"." | b"..");
        if other_case.is_none() && name.is_ascii() && name.iter().any(u8::is_ascii_alphabetic) {
            let swap = |c: &u8| c ^ (u8::from(c.is_ascii_alphabetic()) << 5);
            other_case = Some(name.iter().map(swap).collect());
        }
    }
    let Some(other_case) = other_case else {
        let known = is_empty.then_some(names);
        return known.ok_or(rustix::io::Errno::NOTSUP);
    };
    match statat(dir, &*other_case, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(names),
        // Two files with names that differ only in case.
        Ok(_) if names.contains(&hasher.hash_one(&*other_case)) => Ok(names),
        _ => Err(rustix::io::Errno::NOTSUP),
    }
}

impl Names {
    fn add(
        &mut self,
        hasher: &RandomState,
        root: &Path,
        (index, dir): (u32, &Path),
        known: Option<&Path>,
        way: &mut Way,
    ) {
        let real = known.map(Path::to_path_buf);
        let Some(real) = real.or_else(|| canonical_by(root, dir, way)) else {
            return;
        };
        let next = self.places.len();
        let number = match self.dirs.entry(hasher.hash_one(&real)) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(new) => {
                let number = u32::try_from(next).unwrap_or(u32::MAX);
                // A file holds no name, and neither does a directory that is gone.
                // openat2 takes no empty path, so it does not find the root itself.
                let empty = |e| match e {
                    rustix::io::Errno::NOTDIR => true,
                    rustix::io::Errno::NOENT => real != root,
                    _ => false,
                };
                let names = match open_dir(root, &real).and_then(|dir| names_of(hasher, &dir)) {
                    Err(e) if empty(e) => Some(Vec::new()),
                    names => names.ok(),
                };
                *new.insert(names.map(|names| {
                    self.listed
                        .extend(names.into_iter().map(|name| (name, number)));
                    self.places.push(Vec::new());
                    number
                }))
            }
        };
        match number.and_then(|number| self.places.get_mut(number as usize)) {
            Some(places) => places.push(index),
            None => self.unlisted.push(index),
        }
    }

    // The indexes in `Looked::found` that can lead to a file by one of `names`, in order.
    fn leading(&self, hasher: &RandomState, names: &[&str]) -> Vec<u32> {
        let mut found = self.unlisted.clone();
        for name in names {
            let hash = hasher.hash_one(name.as_bytes());
            let from = self.listed.partition_point(|(h, _)| *h < hash);
            let listed = self.listed[from..].iter().take_while(|(h, _)| *h == hash);
            let places = listed.filter_map(|(_, number)| self.places.get(*number as usize));
            found.extend(places.flatten());
        }
        found.sort_unstable();
        found.dedup();
        found
    }
}

impl Entries {
    fn of(raw: &[String]) -> Self {
        let mut seen = HashSet::new();
        let entries: Vec<&str> = search_entries(raw)
            .filter(|entry| seen.insert(*entry))
            .collect();
        Self {
            joined: (!entries.is_empty()).then(|| entries.join(":")),
            ..Self::default()
        }
    }

    fn whole(raw: &[String]) -> Self {
        let mut seen = HashSet::new();
        let lists = raw.iter().map(String::as_str);
        let lists: Vec<&str> = lists
            .filter(|list| list.contains(':') && seen.insert(*list))
            .collect();
        Self {
            joined: (!lists.is_empty()).then(|| lists.join("\0")),
            whole: true,
            ..Self::default()
        }
    }

    fn iter(&self) -> impl Iterator<Item = &str> {
        let separator = if self.whole { '\0' } else { ':' };
        let joined = self.joined.iter();
        joined.flat_map(move |joined| joined.split(separator))
    }

    // The readings of `entry`, which is one of these, in order.
    fn readings<'a>(
        &self,
        entry: &'a str,
        by: Expand<'a>,
        origins: &'static [Origin],
        twice: bool,
    ) -> impl Iterator<Item = Reading<'a>> + use<'a> {
        let whole = self.whole.then(|| Reading {
            entry,
            lib: &by.libs[0],
            origin: Origin::Host,
            old: None,
            twice,
        });
        let split = (!self.whole).then(|| readings(std::iter::once(entry), by.libs, origins));
        let split = split.into_iter().flatten();
        whole
            .into_iter()
            .chain(split.map(move |reading| Reading { twice, ..reading }))
    }
}

/// The RPATH or the RUNPATH of one glibc object, as the file has it. The walk makes one directory
/// at a time and keeps none, because a list of 1 MiB can expand to gigabytes.
#[derive(Clone, Default)]
struct SearchPath {
    owner: PathBuf,
    tag: &'static str,
    /// The directory `$ORIGIN` names for the owner.
    origin_dir: PathBuf,
    /// The readings of a `$ORIGIN` after the start of an entry.
    origins: &'static [Origin],
    /// The entries of the last list, the only one that ld.so uses.
    last: Entries,
    /// The last list, if it holds a `:`, for the whole-string fallback (see `whole_dirs`).
    last_whole: Entries,
    /// The entries of the lists before the last one. They are searched after all that ld.so searches.
    earlier: Entries,
    /// As `last_whole`, for those lists.
    earlier_whole: Entries,
}

// What the directory of an entry depends on, besides its owner.
#[derive(Clone, Copy)]
struct Expand<'a> {
    root: &'a Path,
    root_info: &'a ElfInfo,
    // The `$LIB` values (see `lib_values`).
    libs: &'a [String],
    which: Which<'a>,
}

// The directories of a search path to go over. Those with names can leave out one that has no file by any
// of the names, as `Names` says after many lookups, or `surely_lacks`.
#[derive(Clone, Copy)]
enum Which<'a> {
    // Also those that do not exist. This looks up none.
    Every,
    // Those that exist, or that exist with another `$PLATFORM` value.
    Existing(&'a [&'a str]),
    // Those that exist, without a second path of one directory.
    Once(&'a [&'a str]),
    // Those of `Every` that can be this path. The caller compares.
    At(&'a Path),
}

// A directory that one reading of an entry names.
struct SearchDir<'a> {
    path: PathBuf,
    list: &'a SearchPath,
    reading: Reading<'a>,
    // Set if this resolver searches it but ld.so does not.
    gap: Option<GapKind>,
    // Whether the loader in the image looks there. Not for an entry that spells the path of the
    // `--sysroot` root on the host, which the image does not have.
    in_image: bool,
}

impl SearchPath {
    fn is_empty(&self) -> bool {
        let entries = [
            &self.last,
            &self.last_whole,
            &self.earlier,
            &self.earlier_whole,
        ];
        entries.iter().all(|entries| entries.joined.is_none())
    }

    fn dirs<'a>(
        &'a self,
        entries: &'a Entries,
        by: Expand<'a>,
        twice: bool,
    ) -> Box<dyn Iterator<Item = SearchDir<'a>> + 'a> {
        if entries.joined.is_none() {
            return Box::new(std::iter::empty());
        }
        let (names, once) = match by.which {
            Which::Every => {
                let readings = entries
                    .iter()
                    .flat_map(move |entry| entries.readings(entry, by, self.origins, twice));
                return Box::new(readings.filter_map(move |reading| self.dir(reading, by)));
            }
            Which::At(dir) => {
                let places = self.places(entries, by, twice);
                let at = places.at(places.hasher.hash_one(dir)).into_iter();
                return Box::new(at.filter_map(move |(place, through_file)| {
                    self.found_dir(place, through_file, entries, by)
                }));
            }
            Which::Existing(names) => (names, false),
            Which::Once(names) => (names, true),
        };
        let places = self.places(entries, by, twice);
        // `Names` lists no path of a directory itself.
        let counts =
            !names.is_empty() && !names.iter().any(|name| matches!(*name, "" | "." | ".."));
        let (listed, mut next) = if counts {
            self.listed(places, names, entries, by)
        } else {
            (Vec::new(), 0)
        };
        let listed = listed.into_iter();
        let listed =
            listed.filter_map(move |index| self.looked(places, index as usize, entries, by));
        let rest = std::iter::from_fn(move || {
            let found = self.looked(places, next, entries, by)?;
            next += 1;
            if counts && (found.first || !once) {
                places.looked.borrow_mut().lookups += 1;
            }
            Some(found)
        });
        let lacks = move |found: &Found| {
            let real = found.real.as_deref().filter(|_| counts);
            real.is_some_and(|real| names.iter().all(|name| surely_lacks(by.root, real, name)))
        };
        let found = listed.chain(rest);
        let found = found.filter(move |found| (found.first || !once) && !lacks(found));
        Box::new(found.filter_map(move |found| {
            self.found_dir(found.place, Some(found.through_file), entries, by)
        }))
    }

    fn found_dir<'a>(
        &'a self,
        place: Place,
        through_file: Option<bool>,
        entries: &'a Entries,
        by: Expand<'a>,
    ) -> Option<SearchDir<'a>> {
        let mut dir = self.dir(place.reading(entries, by)?, by)?;
        if dir.gap.is_none()
            && through_file.unwrap_or_else(|| goes_through_file(by.root, &dir.path))
        {
            dir.gap = Some(GapKind::ThroughFile);
        }
        Some(dir)
    }

    fn places<'a>(&self, entries: &'a Entries, by: Expand, twice: bool) -> &'a Places {
        entries.places[usize::from(twice)].get_or_init(|| {
            let hasher = RandomState::new();
            let mut all = Vec::new();
            let mut start = 0;
            for entry in entries.iter() {
                // An ELF holds no list longer than COPIED_BYTES_MAX.
                let end = start + u32::try_from(entry.len()).unwrap_or(u32::MAX);
                for reading in entries.readings(entry, by, self.origins, twice) {
                    let lib = by.libs.iter().position(|lib| lib == reading.lib);
                    all.extend(self.dir(reading, by).map(|dir| Place {
                        start,
                        end,
                        dir: hasher.hash_one(&dir.path),
                        lib: lib.and_then(|lib| lib.try_into().ok()).unwrap_or_default(),
                        origin: reading.origin,
                        old: reading.old,
                        twice,
                    }));
                }
                start = end + 1;
            }
            Places {
                hasher,
                all: RefCell::new(all),
                looked: RefCell::default(),
            }
        })
    }

    // The indexes in `Looked::found` that can lead to a file by one of `names`, and how many of `found`
    // they are of. The rest has no list yet.
    fn listed(
        &self,
        places: &Places,
        names: &[&str],
        entries: &Entries,
        by: Expand,
    ) -> (Vec<u32>, usize) {
        let mut looked = places.looked.borrow_mut();
        let looked = &mut *looked;
        if looked.lookups >= lookups_max(looked.found.len()) {
            looked.lookups = 0;
            let mut way = Way::default();
            for index in looked.names.count..looked.found.len() {
                let reading = looked.found[index].place.reading(entries, by);
                let Some(dir) = reading.and_then(|reading| self.dir(reading, by)) else {
                    continue;
                };
                let on_other_cpu = dir.cpu_entry(by).into_iter().flat_map(|entry| entry.dirs);
                let dirs = on_other_cpu.map(|(_, dir)| dir).chain([dir.path]);
                // One with a `real` has no `on_other_cpu`.
                let known = looked.found[index].real.as_deref();
                for dir in dirs {
                    let index = u32::try_from(index).unwrap_or(u32::MAX);
                    looked
                        .names
                        .add(&places.hasher, by.root, (index, &dir), known, &mut way);
                }
            }
            looked.names.count = looked.found.len();
            looked.names.listed.sort_unstable();
        }
        if looked.names.count == 0 {
            return (Vec::new(), 0);
        }
        (
            looked.names.leading(&places.hasher, names),
            looked.names.count,
        )
    }

    // `Looked::found` at `index`, after a look at as many more places as that takes.
    fn looked(
        &self,
        places: &Places,
        index: usize,
        entries: &Entries,
        by: Expand,
    ) -> Option<Found> {
        let mut looked = places.looked.borrow_mut();
        let looked = &mut *looked;
        while looked.found.len() <= index {
            let place = places.all.borrow().get(looked.count).copied();
            let Some(place) = place else {
                looked.count = 0;
                looked.shortest = HashMap::new();
                looked.way = Way::default();
                looked.folders = Folders::default();
                places.all.take();
                return None;
            };
            looked.count += 1;
            let reading = place.reading(entries, by);
            let Some(dir) = reading.and_then(|reading| self.dir(reading, by)) else {
                continue;
            };
            let known = looked.folders.dir(by.root, &dir.path);
            let way = &mut looked.way;
            way.through_file = false;
            let real = match &known {
                RealDir::Missing => None,
                RealDir::At(real) => Some(real.to_path_buf()),
                RealDir::Unsure => real_by(by.root, &dir.path, way),
            };
            // One walk tells both for a path in the root.
            let in_root = !is_host(by.root) && dir.path.starts_with(by.root);
            let through_file = in_root && way.through_file;
            let real = real.and_then(|real| {
                if in_root || matches!(known, RealDir::At(_)) {
                    return Some(real);
                }
                if !is_host(by.root) || !real.is_absolute() {
                    return canonical_in(by.root, &real);
                }
                // `real` exists, so this finds what the walk of the host does.
                Some(walk_links(by.root, &real, None, way).unwrap_or(real))
            });
            let on_other_cpu = || {
                let entry = dir.cpu_entry(by);
                entry.is_some_and(|e| e.dirs.iter().any(|(_, at)| exists_in(by.root, at)))
            };
            if let Some(real) = real {
                let through_file = dir.gap.is_none()
                    && (through_file || !in_root && goes_through_file(by.root, &dir.path));
                // ld.so searches no gap, so one stands in for no other entry.
                let key = (&real, dir.gap.is_none(), through_file);
                let key = places.hasher.hash_one(key);
                let len = dir.path.as_os_str().len();
                let before = looked.shortest.get(&key).copied().unwrap_or(usize::MAX);
                looked.shortest.insert(key, len.min(before));
                // Where the name of a file makes a path too long, a shorter one can open it.
                let first = len < before && before.saturating_add(FILE_NAME_MAX) >= PATH_MAX;
                let real = (first && dir.cpu_entry(by).is_none()).then_some(real);
                let bytes = &mut looked.real_bytes;
                let real = real.and_then(|real| match known {
                    RealDir::At(real) => is_kept(&dir.path, &real, bytes).then_some(real),
                    _ => known_real(by.root, &dir.path, real, bytes),
                });
                looked.found.push(Found {
                    place,
                    first,
                    through_file,
                    real,
                });
            } else if on_other_cpu() {
                looked.found.push(Found {
                    place,
                    first: false,
                    through_file: false,
                    real: None,
                });
            }
        }
        looked.found.get(index).cloned()
    }

    fn dir<'a>(&'a self, reading: Reading<'a>, by: Expand) -> Option<SearchDir<'a>> {
        let dir = entry_dir_as(&reading, &self.origin_dir, by.root, by.root_info.platform())?;
        let gap = if reading.twice {
            Some(GapKind::Twice)
        } else if reading.entry.is_empty() {
            // `search_entries` drops an empty entry of a list, so this is a whole string.
            Some(GapKind::Empty)
        } else if holds_unknown_token(reading.entry) {
            Some(GapKind::Token)
        } else if !dir.absolute {
            Some(GapKind::Relative)
        } else {
            reading.old
        };
        Some(SearchDir {
            path: dir.path,
            list: self,
            reading,
            gap,
            // The image has an added file at its host path, prefix included, and `$ORIGIN` is
            // then that directory.
            in_image: dir.in_image
                && !(self.origins == [Origin::Host] && leads_with_origin(reading.entry)),
        })
    }

    // The directories of `whole`, one of `last_whole` and `earlier_whole`: each string that holds a
    // ':', read whole as one directory, as 1.x read it. ld.so never
    // searches that directory, but the staged ld.so.cache lists every directory a library came
    // from, and ldconfig keeps a `:` in a directory name. So a library found only there loads from
    // the cache, after RPATH and RUNPATH miss, if ldconfig caches it (`find_cached`). Measured with
    // a v1.9.0 image on glibc 2.41.
    fn whole_dirs<'a>(
        &'a self,
        whole: &'a Entries,
        by: Expand<'a>,
        twice: bool,
    ) -> impl Iterator<Item = (&'a Self, PathBuf)> + 'a {
        self.dirs(whole, by, twice).map(move |dir| (self, dir.path))
    }

    // Whether a value that a token stands for can hold a token itself (see `GapKind::Twice`).
    fn nests_tokens(&self, by: Expand) -> bool {
        let in_origin = self.origin_dir.as_os_str().as_encoded_bytes();
        in_origin.contains(&b'$') || by.libs.iter().any(|lib| lib.contains('$'))
    }
}

impl Places {
    // Each place with the directory of the hash `dir` that can lead to a file, with
    // `Found::through_file` if it is known.
    fn at(&self, dir: u64) -> Vec<(Place, Option<bool>)> {
        let looked = self.looked.borrow();
        let found = looked.found.iter();
        let found = found.map(|found| (found.place, Some(found.through_file)));
        let all = self.all.borrow();
        let rest = all[looked.count..].iter().map(|place| (*place, None));
        let places = found.chain(rest);
        places.filter(|(place, _)| place.dir == dir).collect()
    }
}

impl SearchDir<'_> {
    // The note for a library found here, if ld.so does not search it.
    fn describe_gap(&self, by: Expand) -> Option<Gap> {
        let kind = self.gap?;
        let values = match kind {
            GapKind::LibFallback => Some((self.reading.lib.to_owned(), by.libs[0].clone())),
            GapKind::HostOrigin => {
                let origin_dir = &self.list.origin_dir;
                let image = Path::new("/").join(origin_dir.strip_prefix(by.root).ok()?);
                let shown = |dir: &Path| dir.to_string_lossy().into_owned();
                Some((shown(origin_dir), shown(&image)))
            }
            _ => None,
        };
        Some(Gap {
            owner: self.list.owner.clone(),
            tag: self.list.tag,
            entry: self.reading.entry.to_owned(),
            kind,
            values,
        })
    }

    // The directories under the other `$PLATFORM` values, if the entry names `$PLATFORM` on x86_64.
    // An entry that ld.so does not search at all is a `Gap` and gets its own note instead. That
    // includes an old reading, such as one with the old `$LIB` value, which ld.so never names.
    fn cpu_entry(&self, by: Expand) -> Option<CpuEntry> {
        let entry = self.reading.entry;
        let names_cpu = by.root_info.machine == goblin::elf::header::EM_X86_64
            && names_platform(entry)
            && self.gap.is_none();
        let dir = |platform| {
            let origin_dir = &self.list.origin_dir;
            entry_dir_as(&self.reading, origin_dir, by.root, platform)
        };
        names_cpu.then(|| CpuEntry {
            owner: self.list.owner.clone(),
            tag: self.list.tag,
            entry: entry.to_owned(),
            dirs: X86_64_CPU_PLATFORMS
                .iter()
                .filter_map(|&platform| Some((platform, dir(platform)?.path)))
                .collect(),
        })
    }
}

// The search path an object hands to its children: its own entries (for glibc those of RPATH only,
// because RUNPATH is not inherited), then the view it inherits. Each list `L` is held once, however
// many objects inherit it: a copy per object is gigabytes for a long RPATH over many libraries.
#[derive(Clone, Default)]
struct RpathView<L>(Option<std::rc::Rc<RpathLink<L>>>);

struct RpathLink<L> {
    own: L,
    above: RpathView<L>,
}

impl<L> RpathView<L> {
    // This view behind the entries of `own`.
    fn below(self, own: L) -> Self {
        Self(Some(std::rc::Rc::new(RpathLink { own, above: self })))
    }

    // Each list of the view, the nearest object's first.
    fn lists(&self) -> impl Iterator<Item = &L> {
        let links = std::iter::successors(self.0.as_deref(), |link| link.above.0.as_deref());
        links.map(|link| &link.own)
    }
}

// A loop, because the default drop recurses once per link, and a long chain of libraries would
// overflow the stack.
impl<L> Drop for RpathView<L> {
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut link) = next.and_then(std::rc::Rc::into_inner) {
            next = link.above.0.take();
        }
    }
}

// A file a walk found for one name: its real path, and the path the loader opens it at.
#[derive(Clone)]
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
    quiet: bool,
) -> Result<Option<(PathBuf, ElfInfo)>> {
    if sysroot.root.is_host() && Path::new(interp).is_relative() {
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        resolution.relative_loader = Some((interp.to_owned(), dir));
    }
    let Some((loader, info, pin)) = find_loader(sysroot, interp, source)? else {
        if !quiet {
            crate::verbose::line(|| format!("the interpreter {interp} is not in the sysroot"));
        }
        resolution.missing.push(interp.to_owned());
        return Ok(None);
    };
    if !quiet {
        crate::verbose::line(|| {
            format!(
                "{} loads through the interpreter {interp}, found at {}",
                root_path.display(),
                loader.display()
            )
        });
    }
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
    let (root_info, other_loads) = source
        .read_program_in(sysroot.root.path(), &root_path)
        .map_err(|e| {
            if !e.is::<UnparsableElf>() {
                return e;
            }
            let cause: Vec<_> = e.chain().skip(1).map(ToString::to_string).collect();
            damaged_binary(&root_path, &cause.join(": "))
        })?
        .ok_or_else(|| anyhow::anyhow!("{} is not a valid ELF binary", printable(&root_path)))?;
    let object = Object {
        info: root_info.clone(),
        versions: SymbolVersions::default(),
        other_loads,
    };
    let mut resolution = walk_from(
        &root_path,
        root_info,
        (false, false),
        sysroot,
        Includes::new(includes, None, sysroot.root.path()),
        source,
    )?;
    resolution.objects.insert(root_path, object);
    Ok(resolution)
}

// The `--include` names for a walk.
struct Includes {
    names: Vec<String>,
    // As `Resolution::build_includes`.
    from_build: Vec<(String, PathBuf)>,
}

impl Includes {
    // `start` is the packed program, for one that can come from a source.
    fn new(given: &[String], start: Option<&StartFile>, root: &Path) -> Self {
        let mut names = Vec::new();
        let mut from_build: Vec<(String, PathBuf)> = Vec::new();
        let placed = start.filter(|start| start.placed);
        for name in given {
            let relative = !is_bare(name) && Path::new(name).is_relative();
            if let Some(start) = placed.filter(|_| relative) {
                let program = start.built_at.as_ref().unwrap_or(&start.path);
                let at = from_program(program, name);
                // The program itself ships in any case. Its place in the image can hold no file.
                let real = canonical_in(root, &at).filter(|_| exists_in(root, &at));
                if real.as_ref() == Some(program) || (start.built_at.is_none() && at == *program) {
                    continue;
                }
                // An `$ORIGIN/` name says where it starts, and 2.6.5 did not read it.
                let deprecated = start.built_at.is_some() && at_origin(name, &at).is_none();
                if deprecated && !from_build.iter().any(|(n, _)| n == name) {
                    from_build.push((name.clone(), at));
                }
            }
            names.push(include_in_root(root, name));
        }
        Self { names, from_build }
    }
}

// The path that the relative `name` gives from the directory of `program`: `$TMPDIR/<random>/bin`,
// where `pack go` built it, or `/usr/local/bin` in the image for `pack github`. The first two `..`
// leave the two directories of the build, so `../../lib` gives the image no random name. The rest
// stays as it is written: the image gets a library at the path that names it, and whether a path is
// under the root is a question of how it is spelled.
fn from_program(program: &Path, name: &str) -> PathBuf {
    let mut dir = program.to_path_buf();
    dir.pop();
    let (mut rest, mut ups) = (name, 0);
    while let Some((first, after)) = rest.split_once('/') {
        match first {
            "" | "." => {}
            ".." if ups < 2 => {
                dir.pop();
                ups += 1;
            }
            _ => break,
        }
        rest = after;
    }
    dir.join(rest)
}

// The path of `name` in `build_includes`. `None` for a `declared` name: a library that an ELF names
// never comes from there.
fn from_build(build_includes: &[(String, PathBuf)], name: &str, declared: bool) -> Option<PathBuf> {
    let mut found = build_includes.iter().filter(|_| !declared);
    found.find(|(n, _)| n == name).map(|(_, at)| at.clone())
}

// The hint for one of `build_includes` that names no file.
fn build_include_hint(name: &str, root: &Path) -> String {
    let place = if is_host(root) {
        ""
    } else {
        " in the --sysroot root"
    };
    format!(
        "the --include (or `include` key) path {} is relative, so it is read from the temporary \
         directory of the Go build, and it names no file there. Write an absolute path{place} instead",
        quoted(name)
    )
}

// `walk` from the binary's real path and what was read of it. `keeps_host_dir` is as in `StartFile`,
// and a `quiet` walk prints no `--verbose` line.
fn walk_from(
    root_path: &Path,
    mut root_info: ElfInfo,
    (keeps_host_dir, quiet): (bool, bool),
    sysroot: &Sysroot,
    includes: Includes,
    source: &dyn LinkInfoSource,
) -> Result<Resolution> {
    // Treat --include entries as extra direct dependencies of the binary, so they and
    // their own transitive deps are resolved and staged like anything else. They go after
    // the binary's own DT_NEEDED, so the count of those tells the two apart below.
    let declared_needed = root_info.needed.len();
    root_info.needed.extend(includes.names);
    let has_includes = root_info.needed.len() > declared_needed;
    // musl has no cache.
    let cached = |walk: &Resolution, name: &str| {
        !root_info.is_musl() && is_bare(name) && caches(walk, name, &root_info, source)
    };
    walk_in_order(root_path, has_includes, cached, |order| {
        let build_includes = includes.from_build.clone();
        // musl's loader searches by other rules (decision-043, D1), so a musl binary takes the
        // musl walk and none of the glibc one.
        if root_info.is_musl() {
            let start = MuslStart::program(build_includes, order);
            let walked = resolve_musl(
                root_path,
                &root_info,
                declared_needed,
                start,
                sysroot,
                source,
            );
            return walked.map(|(resolution, _)| resolution);
        }
        let how = (keeps_host_dir, quiet, order);
        let root = (root_path, &root_info, declared_needed);
        // With an --include, a name that is missing here can still come from `Order::Merged`.
        let own_name = if quiet || has_includes {
            OwnName::Unused
        } else {
            OwnName::Fallback
        };
        let start = LoadedAtStart {
            own_name,
            ..LoadedAtStart::default()
        };
        let walked = walk_glibc(root, how, sysroot, &build_includes, start, source);
        walked.map(|(resolution, _)| resolution)
    })
}

// What a file under a `--sysroot` root may lead to outside it. The root is untrusted. So a library whose
// real file is under it, found through a link outside, takes a file outside the root only from a folder
// that the program, or a library whose real file is outside, searches or names in a needed path. The
// folder of an `--include` path that is relative or starts with `$ORIGIN/` counts too, because the user
// names it.
#[derive(Clone, Default)]
struct Outside {
    // Those folders, by their real path.
    folders: HashSet<PathBuf>,
    // The files that the walk did not take.
    refused: Vec<Refused>,
}

struct Passed {
    refused: Refused,
    // The real path of the refused file.
    real: PathBuf,
    // The file that the walk took.
    copy: PathBuf,
}

impl Passed {
    fn warning(&self, program: &Path) -> String {
        self.refused.hint(program, Some(&self.copy))
    }
}

// The most warnings of one walk for a refused file (`GlibcWalk::passed`), as `OTHER_LOADS_MAX`.
const PASSED_SHOWN: usize = 16;

#[derive(Clone)]
struct Refused {
    // The object that needs `soname`, by its real path.
    from: PathBuf,
    soname: String,
    at: PathBuf,
    folder: PathBuf,
}

impl Refused {
    // For a name that the walk did not find, or found only as `copy`.
    fn hint(&self, program: &Path, copy: Option<&Path>) -> String {
        let (name, from) = (escape_for_display(&self.soname), printable(&self.from));
        let (taken, or) = match copy.map(printable) {
            Some(copy) => (
                format!(" Scratchsmith takes {copy} instead."),
                format!("put it in the place of {copy}"),
            ),
            None => (
                String::new(),
                format!("copy it into a directory in the root that {from} searches"),
            ),
        };
        format!(
            "{from} needs `{name}`, and its own search path leads to {}, outside the --sysroot \
             root.{taken} A library in the root can take a file outside it only from a directory that {} or \
             another file outside the root searches or names in a path. If you want that file, add \
             its directory to the RUNPATH of {1} as a path from `$ORIGIN`, or {or}.",
            printable(&self.at),
            printable(program)
        )
    }
}

impl Outside {
    // Whether the object `owner` can name a file outside the root that nobody else named. Under its
    // `origin_dir` in the root, every path stays in the root.
    fn guards(root: &Path, owner: &Path, origin_dir: &Path) -> bool {
        !is_host(root) && owner.starts_with(root) && !origin_dir.starts_with(root)
    }

    // The folder outside the root in which `at` may not be taken, for a file that the object `owner`
    // names through its `origin_dir`. `None` if the walk may take it, or if there is no such file.
    fn refuses(&self, root: &Path, owner: &Path, origin_dir: &Path, at: &Path) -> Option<PathBuf> {
        if !Self::guards(root, owner, origin_dir) || real_in(root, at)?.starts_with(root) {
            return None;
        }
        let folder = canonical_in(root, at.parent()?)?;
        (!self.folders.contains(&folder)).then_some(folder)
    }

    // Whether the walk may read the directory `dir`, which `owner` names in the same way.
    fn opens(&self, root: &Path, owner: &Path, origin_dir: &Path, dir: &Path) -> bool {
        !Self::guards(root, owner, origin_dir)
            || canonical_in(root, dir)
                .is_some_and(|dir| dir.starts_with(root) || self.folders.contains(&dir))
    }

    // Whether a walk that starts with `folders` can take a file that this one refused: an object that
    // came later searches its folder.
    fn grew(&self) -> bool {
        self.refused
            .iter()
            .any(|refused| self.folders.contains(&refused.folder))
    }
}

// What the root of a glibc walk finds in the process: nothing for a program, and for a library that
// one opens after its start what that program loaded.
#[derive(Clone, Default)]
struct LoadedAtStart {
    // As in `GlibcWalk`.
    loaded: HashMap<String, PathBuf>,
    // The RPATH that the root inherits.
    inherited: RpathView<SearchPath>,
    // As in `Outside`.
    folders: HashSet<PathBuf>,
    own_name: OwnName,
    // Files that the image gets in another way, so the walk does not take them.
    staged: HashSet<PathBuf>,
}

// Whether the DT_SONAME of the root answers a need. glibc has loaded the root before what it needs, so
// there it always does, unless the program has loaded another object with that name before.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum OwnName {
    #[default]
    Unused,
    // If no search finds the name. The image keeps a copy that a search finds, as before 2.7.6.
    Fallback,
    // As glibc does. But if a search finds the root too, that path counts, as before 2.7.6.
    First,
}

// `walk_from` for a glibc binary. `root_info.needed` already holds the --include entries after its
// first `declared_needed` names. Returns also what a library finds that the root opens later, if there
// is no --include.
fn walk_glibc(
    root: (&Path, &ElfInfo, usize),
    (keeps_host_dir, quiet, order): (bool, bool, Order),
    sysroot: &Sysroot,
    build_includes: &[(String, PathBuf)],
    start: LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<(Resolution, LoadedAtStart)> {
    let walk = |old_files, start| {
        let how = How {
            keeps_host_dir,
            quiet,
            order,
            old_files,
            round: WhichRound::First,
        };
        walk_rounds(root, how, sysroot, build_includes, start, source)
    };
    let found_all = |round: &Round| {
        let walked = round.walked.as_ref();
        walked.is_ok_and(|(resolution, _)| resolution.missing.is_empty())
    };
    let mut round = walk(false, start.clone())?;
    // Up to 2.7.6 such a program could pack, so it must within 2.x (COMPATIBILITY.md).
    if round.passed_file && !found_all(&round) {
        round = Some(walk(true, start)?).filter(found_all).unwrap_or(round);
    }
    for line in round.lines {
        crate::verbose::line(|| line);
    }
    round.walked
}

// The rounds of `walk_glibc`, until one trusts from its start each folder that it finds. A crafted chain
// can open one folder a round, so its time grows with the square of its length. `Memo` makes a round
// cheap, and that is enough: each level needs its own folder outside the root that the walk refuses first,
// and no real program has more than a few.
fn walk_rounds(
    root: (&Path, &ElfInfo, usize),
    how: How,
    sysroot: &Sysroot,
    build_includes: &[(String, PathBuf)],
    mut start: LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<Round> {
    let memo = RefCell::default();
    let (mut how, mut passed_file) = (how, false);
    loop {
        let includes = build_includes.to_vec();
        let mut round = walk_glibc_once(root, how, sysroot, includes, start.clone(), source)?;
        // A search that the memo answers does not tell it.
        passed_file |= round.passed_file;
        round.passed_file = passed_file;
        // The walk went on from each file that it had refused too early, so it knows the folders, and a
        // second round in the loader's order is normally the last. Each round adds a folder that exists,
        // so this ends. Only the last one counts, so those after the second only look for folders.
        if round.outside.grew() {
            start.folders = round.outside.folders;
            how.round = match how.round {
                WhichRound::First => WhichRound::Full(&memo),
                _ => WhichRound::Scout(&memo),
            };
        } else if how.scouts() {
            how.round = WhichRound::Full(&memo);
        } else {
            return Ok(round);
        }
    }
}

// How to walk a glibc program.
#[derive(Clone, Copy)]
struct How<'a> {
    // As in `StartFile`.
    keeps_host_dir: bool,
    quiet: bool,
    order: Order,
    // Whether a `GapKind::ThroughFile` entry counts in its place, as up to 2.7.6.
    old_files: bool,
    round: WhichRound<'a>,
}

#[derive(Clone, Copy)]
enum WhichRound<'a> {
    First,
    Full(&'a RefCell<Memo>),
    // Only the folders of the round count: it makes no edge, note or warning.
    Scout(&'a RefCell<Memo>),
}

impl<'a> How<'a> {
    fn scouts(&self) -> bool {
        matches!(self.round, WhichRound::Scout(_))
    }

    fn memo(&self) -> Option<&'a RefCell<Memo>> {
        match self.round {
            WhichRound::First => None,
            WhichRound::Full(memo) | WhichRound::Scout(memo) => Some(memo),
        }
    }
}

// What the rounds after the first one have in common: each has the same objects, and each search finds
// the same file unless the walk has come to trust a folder that it refused.
#[derive(Default)]
struct Memo {
    objects: HashMap<ObjectKey, std::rc::Rc<GlibcObject>>,
    // By the object, which `objects` keeps, and the index of the name.
    picks: HashMap<(*const GlibcObject, usize), (Pick, Option<Hit>)>,
    // Each file that passed `refuse_and_pin`, with its `declared`.
    children: HashMap<(PathBuf, bool), Option<ElfInfo>>,
}

// The real path of an object, the path that the walk found it at, the RPATH that it inherits, and
// `declared` and `loaded` of its `WalkItem`.
type ObjectKey = (
    PathBuf,
    PathBuf,
    Option<*const RpathLink<SearchPath>>,
    usize,
    bool,
);

// One round of `walk_glibc`.
struct Round {
    // The inner error is of the walk itself: a round that refused a file can meet another one that fails.
    walked: Result<(Resolution, LoadedAtStart)>,
    outside: Outside,
    // Whether a search passed over a `GapKind::ThroughFile` entry.
    passed_file: bool,
    // The `--verbose` lines under a `--sysroot` root, where only one round prints.
    lines: Vec<String>,
}

fn walk_glibc_once(
    (root_path, root_info, declared_needed): (&Path, &ElfInfo, usize),
    how: How,
    sysroot: &Sysroot,
    build_includes: Vec<(String, PathBuf)>,
    LoadedAtStart {
        mut loaded,
        inherited,
        folders,
        own_name,
        staged,
    }: LoadedAtStart,
    source: &dyn LinkInfoSource,
) -> Result<Round> {
    #[cfg(test)]
    tests::ROUNDS.set(tests::ROUNDS.get() + 1);
    let libs = lib_values(sysroot, root_info, source);
    // The first round prints these lines.
    let loader_told = how.quiet || how.memo().is_some() || how.old_files;

    let mut resolution = Resolution {
        sysroot: sysroot.root.clone(),
        build_includes,
        ..Resolution::default()
    };

    // Each name a loaded object answers to, with its real file. The first object loaded wins.
    // The loader answers to its own name and its DT_SONAME.
    // The loader is named by PT_INTERP, not DT_NEEDED, so resolve it separately.
    // Keep the verbatim PT_INTERP path (where it must live) alongside the real file.
    if let Some(interp) = &root_info.interpreter {
        if let Some((loader, info)) = load_interpreter(
            &mut resolution,
            sysroot,
            interp,
            root_path,
            source,
            loader_told,
        )? {
            let own = root_info
                .loader_calls_itself()
                .unwrap_or(OsStr::new(interp));
            // A name that is not UTF-8 equals no needed name.
            if let Some(own) = own.to_str() {
                loaded.insert(own.to_owned(), loader.clone());
            }
            if let Some(name) = info.soname {
                loaded.entry(name).or_insert(loader);
            }
        }
    }
    let own_name = match &root_info.soname {
        Some(name) if !loaded.contains_key(name) => own_name,
        _ => OwnName::Unused,
    };
    // Breadth-first walk. Each item carries the RPATH state it inherits (`RpathView`).
    let mut walk = GlibcWalk {
        sysroot,
        source,
        root_path,
        how,
        root_info,
        libs: &libs,
        resolution,
        visited: staged.into_iter().chain([root_path.into()]).collect(),
        taken: HashSet::new(),
        loaded,
        own_name,
        queue: VecDeque::new(),
        gaps: Vec::new(),
        cpu_notes: Vec::new(),
        hwcaps_notes: Vec::new(),
        misfits: Vec::new(),
        outside: Outside {
            folders,
            refused: Vec::new(),
        },
        told: HashSet::new(),
        waiting: Vec::new(),
        passed: Vec::new(),
        held: None,
        passed_file: Cell::new(false),
        lines: RefCell::default(),
        named: RefCell::default(),
        default_dirs: OnceCell::new(),
    };
    walk.log(|| {
        format!(
            "the default library dirs are {}",
            dirs_for_display(&sysroot.default_dirs)
        )
    });
    let walked = walk.program(WalkItem {
        obj_path: root_path.to_path_buf(),
        found_at: root_path.to_path_buf(),
        obj: root_info.clone(),
        inherited,
        declared: declared_needed,
        loaded: true,
    });
    let outside = std::mem::take(&mut walk.outside);
    let (passed_file, lines) = (walk.passed_file.get(), walk.lines.take());
    let walked = walk.held.take().map_or(walked, Err);
    let walked = walked.map(|inherited| {
        let at_start = LoadedAtStart {
            loaded: std::mem::take(&mut walk.loaded),
            inherited,
            folders: outside.folders.clone(),
            own_name: OwnName::Unused,
            staged: HashSet::new(),
        };
        (walk.finish(), at_start)
    });
    Ok(Round {
        walked,
        outside,
        passed_file,
        lines,
    })
}

// The glibc walk: what it reads against, and what it has found so far.
struct GlibcWalk<'a> {
    sysroot: &'a Sysroot,
    source: &'a dyn LinkInfoSource,
    root_path: &'a Path,
    how: How<'a>,
    root_info: &'a ElfInfo,
    // The `$LIB` values (see `lib_values`).
    libs: &'a [String],
    resolution: Resolution,
    // The files that the walk need not take again: with `Order::AsLoaded`, what the program loads
    // at its start and what the `--include` being walked has led to.
    visited: HashSet<PathBuf>,
    // Every file in `resolution.libs`.
    taken: HashSet<PathBuf>,
    // Each name a loaded object answers to, with its real file. The first object loaded wins. It
    // holds the names of the loader too, and with `Order::Merged` only those of what the program
    // loads at its start.
    loaded: HashMap<String, PathBuf>,
    // `Unused` too if `loaded` held the DT_SONAME of the root from the start.
    own_name: OwnName,
    queue: VecDeque<WalkItem<RpathView<SearchPath>>>,
    // Each entry that ld.so does not search, with the sonames found only through it, in the
    // order they were found, and why ldconfig would not cache one. One note per entry
    // (decision-019: no behavior change).
    gaps: Vec<(Gap, Vec<GapLib>)>,
    // A library that ships while ld.so loads another copy on some Intel CPUs (decision-018).
    cpu_notes: Vec<String>,
    // A library that ships as its baseline build while ld.so loads a glibc-hwcaps copy on a
    // newer CPU (decision-036).
    hwcaps_notes: Vec<String>,
    // In the order the walk found them.
    misfits: Vec<GlibcMisfit>,
    outside: Outside,
    // The refused files that a `--verbose` line named.
    told: HashSet<PathBuf>,
    // Each search that refused a file outside the root: the object, the index of the name, and the
    // folders. It goes again if the walk comes to trust one of them (`drain`).
    waiting: Vec<(std::rc::Rc<GlibcObject>, usize, Vec<PathBuf>)>,
    // Each refused file whose name another file answers. Each file and name once.
    passed: Vec<Passed>,
    // The first error after a refused file (see `hold`).
    held: Option<anyhow::Error>,
    // As in `Round`.
    passed_file: Cell<bool>,
    lines: RefCell<Vec<String>>,
    // The folders of the needed names with a slash.
    named: RefCell<Folders>,
    // The default directories: for a `--sysroot` root those that exist, each with its `known_real`, and
    // for the host all of them, with `None`.
    default_dirs: OnceCell<Vec<(PathBuf, Option<std::rc::Rc<Path>>)>>,
}

// A library of another arch, with its warning less the effect, which waits for the whole walk: a
// plugin can lead to a library before the program's own needs do.
struct GlibcMisfit {
    real: PathBuf,
    found: String,
    advice: String,
}

// One glibc object off the walk's queue, with the dirs it searches for its names.
struct GlibcObject {
    obj_path: PathBuf,
    obj: ElfInfo,
    declared: usize,
    // As in `WalkItem`.
    loaded: bool,
    // False when the object declares RUNPATH, so it searches no RPATH (see `search_list`).
    searches_rpath: bool,
    // The RPATH view it inherits from its ancestors.
    inherited: RpathView<SearchPath>,
    // The directory `$ORIGIN` names for it.
    origin_dir: PathBuf,
    runpath: SearchPath,
    // The RPATH view its children inherit.
    for_children: RpathView<SearchPath>,
    // What it adds to `Outside::folders`.
    folders: OnceCell<Vec<PathBuf>>,
}

impl GlibcObject {
    fn obj_dir(&self) -> &Path {
        self.obj_path.parent().unwrap_or(Path::new("/"))
    }

    // The lists it searches before the default dirs, in order: RPATH (own, then ancestors' —
    // transitive), then RUNPATH (this object only). LD_LIBRARY_PATH is deliberately omitted, and so
    // is the host's /etc/ld.so.cache: resolution never trusts the host's loader state.
    fn lists(&self) -> impl Iterator<Item = &SearchPath> {
        let rpaths = self.searches_rpath.then(|| self.for_children.lists());
        rpaths.into_iter().flatten().chain([&self.runpath])
    }

    // The split entries of `lists`. The whole-string fallbacks come after them, in the same order.
    fn dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        self.lists()
            .flat_map(move |list| list.dirs(&list.last, by, false))
    }

    // Those of the lists that ld.so does not use, because they are not the last one of their file.
    fn earlier_dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        let dirs = self
            .lists()
            .flat_map(move |list| list.dirs(&list.earlier, by, false));
        dirs.map(|dir| SearchDir {
            gap: dir.gap.or(Some(GapKind::EarlierList)),
            ..dir
        })
    }

    // The entries of all the lists again, each expanded as `GapKind::Twice` says.
    fn twice_dirs<'a>(&'a self, by: Expand<'a>) -> impl Iterator<Item = SearchDir<'a>> {
        let lists = self.lists().filter(move |list| list.nests_tokens(by));
        lists.flat_map(move |list| {
            let entries = [&list.last, &list.earlier].into_iter();
            entries.flat_map(move |entries| list.dirs(entries, by, true))
        })
    }

    // The whole-string fallback that `whole` picks of each list.
    fn whole_dirs<'a>(
        &'a self,
        whole: fn(&SearchPath) -> &Entries,
        by: Expand<'a>,
    ) -> impl Iterator<Item = (&'a SearchPath, PathBuf)> + 'a {
        let lists = self.lists();
        lists.flat_map(move |list| list.whole_dirs(whole(list), by, false))
    }

    // As `twice_dirs`, for the whole strings.
    fn twice_whole_dirs<'a>(
        &'a self,
        by: Expand<'a>,
    ) -> impl Iterator<Item = (&'a SearchPath, PathBuf)> + 'a {
        let lists = self.lists().filter(move |list| list.nests_tokens(by));
        lists.flat_map(move |list| {
            let whole = [&list.last_whole, &list.earlier_whole].into_iter();
            whole.flat_map(move |whole| list.whole_dirs(whole, by, true))
        })
    }

    // The directories ld.so searches for this object's bare names, in order: every split
    // entry it searches, then the default dirs. Whole-string dirs load only through the
    // cache, so they are left out.
    fn searched_dirs<'a>(
        &'a self,
        by: Expand<'a>,
        default_dirs: &'a [PathBuf],
    ) -> impl Iterator<Item = PathBuf> + 'a {
        let own = self.dirs(by).filter(|dir| dir.gap.is_none());
        own.map(|dir| dir.path).chain(default_dirs.iter().cloned())
    }

    // Whether a list that ld.so uses names `$PLATFORM`.
    fn names_cpu(&self) -> bool {
        let names_cpu = |list: &SearchPath| list.last.joined.as_deref().is_some_and(names_platform);
        self.lists().any(names_cpu)
    }

    // The line for `--verbose`.
    fn describe_search(&self, by: Expand) -> String {
        // The most directories that the line shows.
        const SHOWN_DIRS: usize = 64;
        let hidden = !self.obj.rpaths.is_empty()
            || self
                .inherited
                .lists()
                .any(|list| list.last.joined.is_some());
        let skipped = if !self.searches_rpath && hidden {
            ", and no RPATH, because it has RUNPATH"
        } else {
            ""
        };
        // Whole-string dirs (a `:` inside one entry) are searched after the
        // split ones, so list them in that order.
        let split = self.dirs(by).map(|dir| (false, dir.path));
        let whole = self
            .lists()
            .flat_map(|list| list.whole_dirs(&list.last_whole, by, false));
        let mut dirs = split.chain(whole.map(|(_, dir)| (true, dir)));
        let (whole, split): (Vec<_>, Vec<_>) = dirs
            .by_ref()
            .take(SHOWN_DIRS)
            .map(|(whole, dir)| (whole, cut_for_display(&dir)))
            .partition(|(whole, _)| *whole);
        let join = |dirs: Vec<(bool, String)>| {
            let dirs: Vec<_> = dirs.into_iter().map(|(_, dir)| dir).collect();
            dirs.join(", ")
        };
        let mut shown = join(split);
        if !whole.is_empty() {
            let then = if shown.is_empty() { "" } else { ", then " };
            shown = format!("{shown}{then}the whole-string dirs {}", join(whole));
        }
        if dirs.next().is_some() {
            shown.push_str(" and more");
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
    }
}

// Where the search for one name of an object landed.
#[derive(Clone, Default)]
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
    // Each copy outside the root that the search may not take.
    refused: Vec<Refused>,
}

impl<'a> GlibcWalk<'a> {
    fn root(&self) -> &'a Path {
        self.sysroot.root.path()
    }

    fn expand<'w>(&self, which: Which<'w>) -> Expand<'w>
    where
        'a: 'w,
    {
        Expand {
            root: self.root(),
            root_info: self.root_info,
            libs: self.libs,
            which,
        }
    }

    // For the entries in whose directory a search for the bare `soname` finds `found`.
    fn expand_at<'w>(&self, soname: &str, found: &'w Path) -> Expand<'w>
    where
        'a: 'w,
    {
        // `found` itself for the name `.` or an empty one.
        let mut dirs = found.ancestors().take(2);
        let dir = dirs.find(|dir| dir.join(soname) == found);
        self.expand(Which::At(dir.unwrap_or(found)))
    }

    fn log(&self, build: impl FnOnce() -> String) {
        if self.how.quiet || self.how.scouts() {
            return;
        }
        if is_host(self.root()) {
            crate::verbose::line(build);
        } else if crate::verbose::on() {
            self.lines.borrow_mut().push(build());
        }
    }

    // The whole walk, from the program or the added library at its root. Returns the RPATH that the
    // root hands on.
    fn program(&mut self, root: WalkItem<RpathView<SearchPath>>) -> Result<RpathView<SearchPath>> {
        let object = self.search_list(root)?;
        let (declared, includes) = object.obj.needed.split_at(object.declared);
        for (i, soname) in declared.iter().enumerate() {
            self.needed(&object, i, soname)?;
        }
        if self.how.order == Order::Merged {
            for (i, soname) in includes.iter().enumerate() {
                self.needed(&object, declared.len() + i, soname)?;
            }
            self.drain()?;
            return Ok(object.for_children.clone());
        }
        self.drain()?;
        let at_start = (self.visited.clone(), self.loaded.clone());
        let mut seen = HashSet::new();
        for (i, soname) in includes.iter().enumerate() {
            (self.visited, self.loaded) = at_start.clone();
            let edges = self.resolution.edges.len();
            self.needed(&object, declared.len() + i, soname)?;
            self.drain()?;
            keep_new(&mut self.resolution.edges, edges, &mut seen);
        }
        Ok(object.for_children.clone())
    }

    // After a search goes again, `Outside::grew` is true, and `walk_glibc` drops this round's result.
    fn drain(&mut self) -> Result<()> {
        loop {
            while let Some(item) = self.queue.pop_front() {
                self.object(item)?;
            }
            let trusted = |folder: &PathBuf| self.outside.folders.contains(folder);
            let waiting = std::mem::take(&mut self.waiting).into_iter();
            let (again, waiting): (Vec<_>, Vec<_>) =
                waiting.partition(|(_, _, folders)| folders.iter().any(trusted));
            self.waiting = waiting;
            if again.is_empty() {
                return Ok(());
            }
            #[cfg(test)]
            tests::count_retry();
            for (object, i, _) in again {
                let soname = &object.obj.needed[i];
                // Not the file that the walk took in its place, so that this one opens its folders too.
                self.loaded.remove(soname);
                self.needed(&object, i, soname)?;
            }
        }
    }

    // One object off the queue: its search list, then each name it needs, in order.
    fn object(&mut self, item: WalkItem<RpathView<SearchPath>>) -> Result<()> {
        let file = item.obj_path.clone();
        let object = match self.search_list(item) {
            Ok(object) => object,
            Err(error) => return self.hold(error, &file),
        };
        for (i, soname) in object.obj.needed.iter().enumerate() {
            self.needed(&object, i, soname)?;
        }
        Ok(())
    }

    // The dirs the object searches for its names, in ld.so's order, and the RPATH view its
    // children inherit.
    fn search_list(
        &mut self,
        item: WalkItem<RpathView<SearchPath>>,
    ) -> Result<std::rc::Rc<GlibcObject>> {
        let key = self.how.memo().map(|memo| {
            let inherited = item.inherited.0.as_ref().map(std::rc::Rc::as_ptr);
            let (at, found_at) = (item.obj_path.clone(), item.found_at.clone());
            let key = (at, found_at, inherited, item.declared, item.loaded);
            (memo, key)
        });
        let known = key.as_ref();
        let known = known.and_then(|(memo, key)| memo.borrow().objects.get(key).cloned());
        let object = match known {
            Some(object) => object,
            None => std::rc::Rc::new(self.read_search_list(item)?),
        };
        if let Some((memo, key)) = key {
            memo.borrow_mut().objects.insert(key, object.clone());
        }
        if !object.obj.needed.is_empty() {
            self.log(|| object.describe_search(self.expand(Which::Every)));
        }
        let folders = object.folders.get_or_init(|| self.folders_of(&object));
        self.outside.folders.extend(folders.iter().cloned());
        Ok(object)
    }

    fn read_search_list(&self, item: WalkItem<RpathView<SearchPath>>) -> Result<GlibcObject> {
        let WalkItem {
            obj_path,
            found_at,
            obj,
            inherited,
            declared,
            loaded,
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
        // Children inherit the RPATH view this object searched (own + ancestors'), never its
        // RUNPATH — that is the "RUNPATH is not inherited" rule. An object with RUNPATH
        // still passes its ANCESTORS' RPATH on. Its OWN RPATH, if it carries both tags, is
        // not passed on, and glibc agrees. `elf_get_dynamic_info` (elf/get-dynamic-info.h):
        // "If both RUNPATH and RPATH are given, the latter is ignored", and it clears the
        // DT_RPATH entry there, so no later ancestor walk sees it. Measured on glibc 2.41.
        let for_children = if own.is_empty() {
            inherited.clone()
        } else {
            inherited.clone().below(own)
        };
        Ok(GlibcObject {
            obj_path,
            obj,
            declared,
            loaded,
            searches_rpath,
            inherited,
            origin_dir: origin_dir.to_path_buf(),
            runpath,
            for_children,
            folders: OnceCell::new(),
        })
    }

    // The folders outside the root that `object` searches, if its real file is outside.
    fn folders_of(&self, object: &GlibcObject) -> Vec<PathBuf> {
        let (root, by) = (self.root(), self.expand(Which::Once(&[])));
        if is_host(root) || object.obj_path.starts_with(root) {
            return Vec::new();
        }
        let split = object.dirs(by).chain(object.earlier_dirs(by));
        let split = split.chain(object.twice_dirs(by));
        let split = split.map(|dir| (dir.list, dir.path));
        let whole = object.lists().flat_map(|list| {
            let whole = [&list.last_whole, &list.earlier_whole].into_iter();
            whole.flat_map(move |whole| list.whole_dirs(whole, by, false))
        });
        let dirs = split.chain(whole).chain(object.twice_whole_dirs(by));
        // A list that it inherits from a file under the root names no folder for others.
        let dirs = dirs.filter(|(list, _)| !list.owner.starts_with(root));
        let real = dirs.filter_map(|(_, dir)| canonical_in(root, &dir));
        let real = real.filter(|dir| !dir.starts_with(root) && dir.is_dir());
        real.collect::<HashSet<_>>().into_iter().collect()
    }

    // The directories that ld.so searches for the names of `object` (see `searched_dirs`), without those
    // that `Outside` closes or that cannot have one of `names`.
    fn searched<'o>(
        &'o self,
        object: &'o GlibcObject,
        names: &'o [&'o str],
    ) -> impl Iterator<Item = PathBuf> + 'o {
        let own = object.dirs(self.expand(Which::Once(names))).filter(|dir| {
            let list = dir.list;
            let opens = |root| {
                self.outside
                    .opens(root, &list.owner, &list.origin_dir, &dir.path)
            };
            dir.gap.is_none() && opens(self.root())
        });
        let own = own.map(|dir| dir.path);
        own.chain(self.default_dirs(names))
    }

    // The default directories that can have a file with one of the bare `names`.
    fn default_dirs<'o>(&'o self, names: &'o [&'o str]) -> impl Iterator<Item = PathBuf> + 'o {
        let (root, all) = (self.root(), &self.sysroot.default_dirs);
        let known = self.default_dirs.get_or_init(|| {
            // Those of the host lead through a link or two at most.
            let there = |dir: &&PathBuf| is_host(root) || exists_in(root, dir);
            let real = |dir: &Path| walk_real(root, dir, &mut Way::default(), &mut 0);
            let real = |dir| (!is_host(root)).then(|| real(dir)).flatten();
            let dirs = all.iter().filter(there);
            dirs.map(|dir| (dir.clone(), real(dir))).collect()
        });
        let lacks = move |real: &std::rc::Rc<Path>| {
            let mut names = names.iter();
            names.all(|name| surely_lacks(root, real, name))
        };
        let known = known
            .iter()
            .filter(move |(_, real)| !real.as_ref().is_some_and(lacks));
        known.map(|(dir, _)| dir.clone())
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

    // One tag's lists of `owner`, found at `origin_dir`.
    fn entries(
        &self,
        raw: &[String],
        tag: &'static str,
        owner: &Path,
        origin_dir: &Path,
    ) -> SearchPath {
        let root = self.root();
        let origins: &[Origin] = if is_host(root) || !origin_dir.starts_with(root) {
            &[Origin::Image]
        } else if self.how.keeps_host_dir && owner == self.root_path {
            &[Origin::Host]
        } else {
            &[Origin::Image, Origin::Host]
        };
        let last = last_list(raw);
        let earlier = &raw[..raw.len() - last.len()];
        SearchPath {
            owner: owner.to_path_buf(),
            tag,
            origin_dir: origin_dir.to_path_buf(),
            origins,
            last: Entries::of(last),
            last_whole: Entries::whole(last),
            earlier: Entries::of(earlier),
            earlier_whole: Entries::whole(earlier),
        }
    }

    // One name the object needs: find it, note what ld.so does with it, then refuse, pin and
    // queue the file it names. `i` is its index in the object's `needed`.
    fn needed(&mut self, object: &std::rc::Rc<GlibcObject>, i: usize, soname: &str) -> Result<()> {
        let declared = i < object.declared;
        let (pick, hit) = self.pick(object, i, soname);
        if !self.how.scouts() {
            self.note_gap(object, soname, &pick);
        }
        let Pick {
            matched,
            not_cached,
            refused,
            ..
        } = pick;
        for new in &refused {
            // Once per file, however many objects need it.
            if !self.how.scouts() && self.told.insert(new.at.clone()) {
                self.log(|| {
                    let (from, at) = (new.from.display(), new.at.display());
                    format!(
                        "{from} needs `{soname}`: not {at}, which is outside the --sysroot root"
                    )
                });
            }
        }
        if !refused.is_empty() {
            let folders = refused.iter().map(|refused| refused.folder.clone());
            self.waiting.push((object.clone(), i, folders.collect()));
        }
        if let Some(hit) = hit.as_ref().filter(|_| !self.how.scouts()) {
            self.note_passed(&refused, &hit.real);
        }
        self.outside.refused.extend(refused);
        if !self.how.scouts() {
            self.note_misfit(soname, matched, hit.as_ref());
        }
        let Some(hit) = hit else {
            if !self.how.scouts() {
                self.note_miss(object, declared, soname, not_cached);
            }
            return Ok(());
        };
        // See `Outside`.
        let from_root = declared && object.obj_path.starts_with(self.root());
        if !is_bare(soname) && !from_root {
            let folder = hit.found.parent();
            let folder = folder.and_then(|folder| canonical_in(self.root(), folder));
            let folder = folder.filter(|folder| !folder.starts_with(self.root()));
            self.outside.folders.extend(folder);
        }
        // The program can open an --include by its path, so its name here answers no other. Its
        // DT_SONAME does.
        let loaded = self.how.order == Order::AsLoaded || (object.loaded && declared);
        if !self.record_hit(object, soname, &hit, matched, declared) {
            return Ok(());
        }
        match self.refuse_and_pin(object, soname, &hit.real, declared) {
            Ok(Some(child)) => self.queue_child(object, hit, child, loaded),
            Ok(None) => {}
            Err(error) => return self.hold(error, &hit.real),
        }
        Ok(())
    }

    // What the search for one name finds, and the file that the walk takes for it.
    fn pick(
        &self,
        object: &std::rc::Rc<GlibcObject>,
        i: usize,
        soname: &str,
    ) -> (Pick, Option<Hit>) {
        let declared = i < object.declared;
        let key = (std::rc::Rc::as_ptr(object), i);
        // `find` tells of no refused folder for a name that ldconfig does not cache.
        let searches = !declared || is_dso(soname.as_bytes()) && !self.loaded.contains_key(soname);
        let memo = self.how.memo().filter(|_| searches);
        if let Some(memo) = memo {
            let refuses = |refused: &Refused| !self.outside.folders.contains(&refused.folder);
            let known = memo.borrow().picks.get(&key).cloned();
            if let Some(known) = known.filter(|(pick, _)| pick.refused.iter().all(refuses)) {
                return known;
            }
        }
        let build = from_build(&self.resolution.build_includes, soname, declared);
        let pick = match build {
            Some(at) => Pick {
                found: exists_in(self.root(), &at).then_some(at),
                ..Pick::default()
            },
            None if is_bare(soname) => self.find(object, declared, soname),
            None => self.find_named(object, soname),
        };
        let hit = self.walk_pick(pick.found.clone(), &pick.skipped);
        if let Some(memo) = memo {
            let known = (pick.clone(), hit.clone());
            memo.borrow_mut().picks.insert(key, known);
        }
        (pick, hit)
    }

    fn note_passed(&mut self, refused: &[Refused], copy: &Path) {
        for new in refused {
            // One more than the warnings that show.
            if self.passed.len() > PASSED_SHOWN {
                return;
            }
            let real = real_in(self.root(), &new.at).unwrap_or_else(|| new.at.clone());
            let same = |old: &Passed| old.real == real && old.refused.soname == new.soname;
            if real != copy && !self.passed.iter().any(same) {
                self.passed.push(Passed {
                    refused: new.clone(),
                    real,
                    copy: copy.to_path_buf(),
                });
            }
        }
    }

    fn passed_warnings(&self) -> impl Iterator<Item = String> + '_ {
        let shown = self.passed.iter().take(PASSED_SHOWN);
        let shown = shown.map(|passed| passed.warning(self.root_path));
        let more = (self.passed.len() > PASSED_SHOWN).then(|| {
            format!(
                "{} needs more than {PASSED_SHOWN} libraries for which Scratchsmith takes another copy \
                 than one outside the --sysroot root. It shows no warning for the others",
                printable(self.root_path)
            )
        });
        shown.chain(more)
    }

    // An error after a refused file can come from a copy that a round with more folders does not take. So
    // the walk goes on to find them, and returns the first error at its end. Before a refused file, each
    // round meets the same error.
    fn hold(&mut self, error: anyhow::Error, file: &Path) -> Result<()> {
        if self.outside.refused.is_empty() {
            return Err(error);
        }
        if self.held.is_none() {
            let why = self.copy_above(file);
            let why = why.map(|passed| passed.warning(self.root_path));
            self.held = Some(match why {
                Some(why) => error.context(why.trim_end_matches('.').to_owned()),
                None => error,
            });
        }
        Ok(())
    }

    // Why the walk took `file`, if it is a copy that stands in for a refused file or was reached through one.
    fn copy_above(&self, file: &Path) -> Option<&Passed> {
        // The first edge to a file led the walk there.
        let mut above: HashMap<&Path, &Path> = HashMap::new();
        for edge in &self.resolution.edges {
            if let Some(to) = &edge.to {
                above.entry(to).or_insert(&edge.from);
            }
        }
        let mut at = Some(file);
        while let Some(file) = at {
            let mut passed = self.passed.iter();
            if let Some(passed) = passed.find(|passed| passed.copy == file) {
                return Some(passed);
            }
            // Without the edge, so that a cycle ends.
            at = above.remove(file);
        }
        None
    }

    // Whether the DT_SONAME of the root answers `soname`, which a search finds at `found`.
    fn is_own_name(&self, soname: &str, found: Option<&Path>) -> bool {
        let root = self.sysroot.root().path();
        let is_root = |at: &Path| canonical_in(root, at).as_deref() == Some(self.root_path);
        self.root_info.soname.as_deref() == Some(soname)
            && match self.own_name {
                OwnName::Unused => false,
                OwnName::Fallback => found.is_none(),
                OwnName::First => !found.is_some_and(is_root),
            }
    }

    // The one file that `soname` names, which has a slash, or the one that `$ORIGIN/` leads to. ld.so never
    // opens a `$ORIGIN/` name as written, and `pack` warns when the file at that name won.
    fn find_named(&self, object: &GlibcObject, soname: &str) -> Pick {
        let root = self.root();
        let mut refused = Vec::new();
        let found = find_lib(soname, &[], object.obj_dir(), root, &self.named).or_else(|| {
            let (owner, origin_dir) = (&object.obj_path, &object.origin_dir);
            let at =
                at_origin(soname, origin_dir).filter(|at| self.named.borrow_mut().has(root, at))?;
            let Some(folder) = self.outside.refuses(root, owner, origin_dir, &at) else {
                return Some(at);
            };
            refused.push(Refused {
                from: owner.clone(),
                soname: soname.to_owned(),
                at,
                folder,
            });
            None
        });
        Pick {
            found,
            refused,
            ..Pick::default()
        }
    }

    // The file ld.so takes for the bare `soname`, or none.
    fn find(&self, object: &GlibcObject, declared: bool, soname: &str) -> Pick {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let mut not_taken = NotTaken::default();
        let refused = std::cell::RefCell::new(Vec::new());
        // ld.so uses an object that is already loaded under this name and does not search,
        // so the notes about a search (a gap entry, a CPU copy) do not apply to the edge.
        let already = declared.then(|| self.loaded.get(soname).cloned()).flatten();
        let matched = already.is_some();
        // ld.so skips a file of another class or machine and keeps searching (glibc's
        // open_verify), so a 32-bit copy early on the path does not hide the right one.
        // When every copy is of another arch, the first stays the pick, as before, and a
        // warning says the image cannot load it: refusing would fail a pack that passes.
        let mut skipped = Vec::new();
        let fits = |path: &Path| arch_fits(source, root, path, root_info);
        let names = [soname];
        let by = self.expand(Which::Once(&names));
        let may = |owner: &Path, origin_dir: &Path, at: PathBuf| {
            let Some(folder) = self.outside.refuses(root, owner, origin_dir, &at) else {
                return true;
            };
            refused.borrow_mut().push(Refused {
                from: object.obj_path.clone(),
                soname: soname.to_owned(),
                at,
                folder,
            });
            false
        };
        let split = |dir: SearchDir| {
            let list = dir.list;
            may(&list.owner, &list.origin_dir, dir.path.join(soname)).then_some(dir.path)
        };
        let through_file = |dir: &SearchDir| dir.gap == Some(GapKind::ThroughFile);
        let in_place = |dir: &SearchDir| {
            let passes = !self.how.old_files && through_file(dir);
            self.passed_file.set(self.passed_file.get() || passes);
            !passes
        };
        // ldconfig caches no such name, so no copy outside the root is refused for it.
        let may_cache = !declared || is_dso(soname.as_bytes());
        let whole = |(list, dir): (&SearchPath, PathBuf)| {
            if !may_cache && Outside::guards(root, &list.owner, &list.origin_dir) {
                let opens = self
                    .outside
                    .opens(root, &list.owner, &list.origin_dir, &dir);
                return opens.then_some(dir);
            }
            may(&list.owner, &list.origin_dir, dir.join(soname)).then_some(dir)
        };
        let found = already
            .or_else(|| {
                let dirs = object.dirs(by).filter(in_place).filter_map(split);
                find_fitting(soname, dirs, root, &fits, &mut skipped)
            })
            .or_else(|| {
                let dirs = object.whole_dirs(|list| &list.last_whole, by);
                let dirs = dirs.filter_map(whole);
                self.in_whole_dirs(declared, soname, dirs, &mut not_taken)
            })
            .or_else(|| {
                let dirs = self.default_dirs(&names);
                find_fitting(soname, dirs, root, &fits, &mut skipped)
            })
            .or_else(|| {
                let earlier = object.earlier_dirs(by).filter_map(split);
                find_fitting(soname, earlier, root, &fits, &mut skipped)
            })
            .or_else(|| {
                let dirs = object.whole_dirs(|list| &list.earlier_whole, by);
                let dirs = dirs.filter_map(whole);
                self.in_whole_dirs(declared, soname, dirs, &mut not_taken)
            })
            .or_else(|| {
                let twice = object.twice_dirs(by).filter_map(split);
                find_fitting(soname, twice, root, &fits, &mut skipped)
            })
            .or_else(|| {
                let dirs = object.twice_whole_dirs(by).filter_map(whole);
                self.in_whole_dirs(declared, soname, dirs, &mut not_taken)
            })
            // Up to 2.7.6 the walk searched it in its place.
            .or_else(|| {
                let dirs = object.dirs(by).filter(through_file).filter_map(split);
                find_fitting(soname, dirs, root, &fits, &mut skipped)
            })
            .or_else(|| skipped.first().cloned());
        if declared && !matched && self.is_own_name(soname, found.as_deref()) {
            return Pick {
                found: Some(self.root_path.to_path_buf()),
                matched: true,
                skipped,
                ..Pick::default()
            };
        }
        Pick {
            found: found.or(not_taken.late),
            matched,
            skipped,
            not_cached: not_taken.hints,
            refused: refused.into_inner(),
        }
    }

    // A DT_NEEDED name in a whole-string dir loads only through the cache. An
    // --include is the operator's file, which the program may open by path or by its
    // SONAME, so it stages from there as in 1.x.
    fn in_whole_dirs(
        &self,
        declared: bool,
        soname: &str,
        dirs: impl Iterator<Item = PathBuf>,
        not_taken: &mut NotTaken,
    ) -> Option<PathBuf> {
        if declared {
            find_cached(soname, dirs, self.source, not_taken, self.root())
        } else {
            let any = |_: &Path| true;
            find_fitting(soname, dirs, self.root(), &any, &mut Vec::new())
        }
    }

    // The gap note is about the copy that was picked, so a wrong-arch copy skipped in a
    // gap entry does not raise one.
    fn note_gap(&mut self, object: &GlibcObject, soname: &str, pick: &Pick) {
        let Some(hit) = pick.found.as_ref().filter(|_| !pick.matched) else {
            return;
        };
        let Some(gap) = self.gap_hit(object, soname, hit) else {
            return;
        };
        // The note says the image's cache loads it, so check that ldconfig caches it.
        let lib = (
            soname.to_owned(),
            cache_miss(soname, hit, self.source, self.root()),
        );
        match self.gaps.iter_mut().find(|(g, _)| *g == gap) {
            Some((_, libs)) if !libs.iter().any(|(s, _)| s == soname) => libs.push(lib),
            Some(_) => {}
            None => self.gaps.push((gap, vec![lib])),
        }
    }

    // The entry a bare `soname` resolved through to `found`, when ld.so would not search it there.
    // A slash soname skips the search list. A hit counts only when neither an entry that ld.so does
    // search nor a default directory names the same directory, because then ld.so finds the same file.
    fn gap_hit(&self, object: &GlibcObject, soname: &str, found: &Path) -> Option<Gap> {
        if !is_bare(soname) {
            return None;
        }
        let by = self.expand_at(soname, found);
        let mut entries = object
            .dirs(by)
            .chain(object.earlier_dirs(by))
            .chain(object.twice_dirs(by));
        let hit = entries.find(|dir| dir.path.join(soname) == found)?;
        let gap = hit.describe_gap(by)?;
        let mut searched = object.searched_dirs(by, &self.sysroot.default_dirs);
        (!searched.any(|dir| dir == hit.path)).then_some(gap)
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

    // A warning when the pick is of another arch, which the loader will not load. What that costs
    // waits for the end of the walk (`arch_warnings`).
    fn note_misfit(&mut self, soname: &str, matched: bool, hit: Option<&Hit>) {
        let (source, root, root_info) = (self.source, self.root(), self.root_info);
        let Some(Hit { real, found: path }) =
            hit.filter(|hit| !matched && !arch_fits(source, root, &hit.real, root_info))
        else {
            return;
        };
        // ld.so searches for no copy of a name with a slash.
        let (how, place) = if is_bare(soname) {
            ("the only copy found", "on the search path")
        } else {
            ("named by path", "at that path")
        };
        let ours = arch_label(root_info.is_64, root_info.machine);
        self.misfits.push(GlibcMisfit {
            real: real.clone(),
            found: format!(
                "`{}` resolved to {}, {how}, which is a {} library. {} is {ours}",
                escape_for_display(soname),
                printable(path),
                arch_of(source, root, real),
                printable(self.root_path),
            ),
            advice: format!("Put a {ours} copy {place}."),
        });
    }

    // The warning for each library of another arch, which 3.0 refuses. A root with no loader is a
    // static program, which loads only an `--include` library, or a library that a program opens after
    // its start, such as an `--add-binary` one. So nothing it needs stops the start.
    fn arch_warnings(&self) -> Vec<String> {
        if self.misfits.is_empty() {
            return Vec::new();
        }
        let at_start = if self.root_info.interpreter.is_some() {
            loaded_at_start(&self.resolution.edges, self.root_path)
        } else {
            HashSet::new()
        };
        let mut warnings = Vec::new();
        for misfit in &self.misfits {
            let effect = if at_start.contains(misfit.real.as_path()) {
                "cannot start"
            } else {
                "cannot open it"
            };
            let warning = format!(
                "{}, so the loader will not load it and the program {effect}. {REFUSED_LIBRARY} {}",
                misfit.found, misfit.advice
            );
            push_unique(&mut warnings, warning);
        }
        warnings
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
        let names = [soname];
        let by = self.expand(Which::Once(&names));
        let refused = self.outside.refused.iter();
        let mut refused = refused.filter(|r| r.from == object.obj_path && r.soname == soname);
        hints.extend(
            refused
                .next()
                .map(|refused| refused.hint(self.root_path, None)),
        );
        hints.extend(cpu_copy_hints(
            soname,
            object,
            self.expand(Which::Existing(&names)),
            &self.outside,
        ));
        let searched = self.searched(object, &[GLIBC_HWCAPS]);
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
        let built = from_build(&self.resolution.build_includes, soname, declared);
        hints.extend(built.iter().map(|_| build_include_hint(soname, root)));
        // RUNPATH hides an ancestor's RPATH from this object. If the library sits
        // there, say so, so the user is not told only that it is missing. The probe
        // names the cause and nothing more: the soname stays missing. An inherited
        // whole-string dir counts only as a RUNPATH entry of this object would count.
        if !object.searches_rpath && built.is_none() && is_bare(soname) {
            let lists = || object.inherited.lists();
            let dirs = lists().flat_map(|list| list.dirs(&list.last, by, false));
            let may = |list: &SearchPath, dir: &Path| {
                let at = dir.join(soname);
                let (outside, owner) = (&self.outside, &list.owner);
                outside
                    .refuses(root, owner, &list.origin_dir, &at)
                    .is_none()
            };
            let dirs = dirs.filter(|dir| may(dir.list, &dir.path));
            let dirs = dirs.map(|dir| dir.path);
            let any = |_: &Path| true;
            let probe = find_fitting(soname, dirs, root, &any, &mut Vec::new());
            let probe = probe.or_else(|| {
                let whole = lists().flat_map(|list| list.whole_dirs(&list.last_whole, by, false));
                let whole = whole.filter(|(list, dir)| may(list, dir));
                let whole = whole.map(|(_, dir)| dir);
                self.in_whole_dirs(declared, soname, whole, &mut NotTaken::default())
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
        self.log(|| format!("{} needs `{soname}`: not found", object.obj_path.display()));
        self.resolution.missing.push(soname.to_owned());
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            declared,
            opened: built.or(opened),
            ..DepEdge::default()
        });
    }

    // A name that resolved: what ld.so would load on another CPU, the edge, and the library,
    // once per real file. False when the walk need not take the file (`visited`).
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
        if object.loaded && declared {
            self.loaded
                .entry(soname.to_owned())
                .or_insert_with(|| real.clone());
        }
        if self.how.scouts() {
            return self.visited.insert(real.clone());
        }
        if !matched {
            let names = [soname, GLIBC_HWCAPS];
            let default_dirs = &self.sysroot.default_dirs;
            if let Some(note) = cpu_copy_note(
                soname,
                found,
                object,
                (self.expand(Which::Existing(&names)), &self.outside),
                default_dirs,
                source,
            ) {
                push_unique(&mut self.cpu_notes, note);
            }
            let at = HwcapsAt {
                source,
                root_info,
                root,
            };
            let searched = self.searched(object, &names);
            if let Some(note) = hwcaps_note(soname, hit, searched, &at) {
                push_unique(&mut self.hwcaps_notes, note);
            }
        }
        self.log(|| {
            let how = if matched { ", already loaded" } else { "" };
            format!(
                "{} needs `{soname}`: {}{how}",
                object.obj_path.display(),
                real.display()
            )
        });
        // Record the edge before the visited check, so a diamond or a repeat keeps its
        // edge even though the target is staged only once.
        let opened = from_build(&self.resolution.build_includes, soname, declared)
            .or_else(|| at_origin(soname, &object.origin_dir));
        let expanded = if opened.is_none() && names_token(soname) {
            let origin_dir = if self.how.keeps_host_dir && object.obj_path == self.root_path {
                object.origin_dir.clone()
            } else {
                self.resolution.image_path(&object.origin_dir)
            };
            expanded_names(soname, &origin_dir, root_info, &self.libs[0])
        } else {
            Vec::new()
        };
        // Each entry that names the place, by whether the loader in the image looks there.
        let mut entries = object
            .dirs(self.expand_at(soname, found))
            .filter(|dir| is_bare(soname) && dir.gap.is_none() && dir.path.join(soname) == *found)
            .map(|dir| dir.in_image);
        let first = entries.next();
        let opens = self.resolution.image_path(found).as_os_str().len() < PATH_MAX;
        let in_image = opens && (first == Some(true) || entries.any(|in_image| in_image));
        self.resolution.edges.push(DepEdge {
            from: object.obj_path.clone(),
            soname: soname.to_owned(),
            to: Some(real.clone()),
            declared,
            beside_file: !matched,
            as_written: opened
                .as_ref()
                .map_or(!expanded.is_empty(), |at| at != found),
            opened,
            expanded,
            placed: None,
            searched: first.map(|_| found.clone()),
            image_looks: if first.is_none() || in_image {
                ImageLooks::There
            } else {
                ImageLooks::Elsewhere
            },
            program: self.resolution.image_path(self.root_path),
        });
        if !self.visited.insert(real.clone()) {
            return false;
        }
        if self.taken.insert(real.clone()) {
            self.resolution.libs.push(ResolvedLib {
                soname: soname.to_owned(),
                path: real.clone(),
            });
        }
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
        let known = self
            .how
            .memo()
            .map(|memo| (memo, (real.to_path_buf(), declared)));
        if let Some((memo, key)) = known.as_ref().filter(|_| self.how.scouts()) {
            if let Some(info) = memo.borrow().children.get(key) {
                return Ok(info.clone());
            }
        }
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
        if let Some((memo, key)) = known {
            memo.borrow_mut().children.insert(key, info.clone());
        }
        Ok(info)
    }

    // Queue a library the walk took, to walk its own names in turn.
    fn queue_child(&mut self, object: &GlibcObject, hit: Hit, child: ElfInfo, loaded: bool) {
        // An --include'd ELF too: a copy with no pin entry is checked like any other.
        self.resolution
            .elf_types
            .insert(hit.real.clone(), child.e_type);
        if let (true, Some(name)) = (loaded, &child.soname) {
            self.loaded
                .entry(name.clone())
                .or_insert_with(|| hit.real.clone());
        }
        // Each `$ORIGIN` of a search entry puts the whole directory into the next path, so a chain of
        // libraries could double it each time. The loader opens no path this long, and the walk leads
        // from the real directory to the same files.
        let found = if hit.found.as_os_str().len() < PATH_MAX {
            hit.found
        } else {
            let dir = hit
                .found
                .parent()
                .and_then(|dir| canonical_in(self.root(), dir));
            let short = dir.and_then(|dir| Some(dir.join(hit.found.file_name()?)));
            short.unwrap_or(hit.found)
        };
        self.queue.push_back(WalkItem::child_of(
            hit.real,
            found,
            child,
            object.for_children.clone(),
            loaded,
        ));
    }

    // The resolution, with the notes in their order: the gap notes, then the CPU copy notes,
    // then the glibc-hwcaps notes.
    fn finish(self) -> Resolution {
        let mut arch_warnings = self.arch_warnings();
        let deprecated = arch_warnings.clone();
        arch_warnings.extend(self.passed_warnings());
        let mut resolution = self.resolution;
        keep_new(&mut resolution.missing, 0, &mut HashSet::new());
        resolution.deprecated = deprecated;
        resolution.arch_warnings = arch_warnings;
        resolution.needs_host_dir = self.gaps.iter().any(|(gap, libs)| {
            gap.kind == GapKind::HostOrigin
                && gap.owner == self.root_path
                && libs.iter().any(|(_, miss)| miss.is_some())
        });
        for (gap, sonames) in &self.gaps {
            let note = gap.note(sonames);
            if gap.kind == GapKind::ThroughFile {
                resolution.arch_warnings.push(note);
            } else {
                resolution.notes.push(note);
            }
        }
        resolution.notes.extend(self.cpu_notes);
        resolution.notes.extend(self.hwcaps_notes);
        resolution
    }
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

// The loader's real path, what it read as, and what was kept of it: the file held open or its
// digest.
type FoundLoader = (PathBuf, ElfInfo, Option<Pin>);

// The loader that PT_INTERP names, with its parsed facts, or `None` when the sysroot lacks it.
// Both backends stage it, so both refuse the same files here.
fn find_loader(
    sysroot: &Sysroot,
    interp: &str,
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
    Ok(Some((loader, info, pin)))
}

// A search-path entry that this resolver searches but ld.so does not. Decision-019 keeps the
// search as it is, because the image's ld.so.cache lists the directory and still loads the
// library, so a pack that works today keeps working. The entry only earns a note. One exception:
// `GapKind::ThroughFile` is searched last, or in its place if the libraries cannot all be found
// otherwise (`How::old_files`), and earns a warning.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gap {
    owner: PathBuf,
    tag: &'static str,
    entry: String,
    kind: GapKind,
    // For `LibFallback` and `HostOrigin`: the old value of the token, then ld.so's own.
    values: Option<(String, String)>,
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
    // An entry with `$ORIGIN` after its start, of an object under a `--sysroot` root, expanded with
    // the host directory after the image's own. Up to 2.6.5 that was its only reading, and the
    // image could load such a library through its ld.so.cache (TASK-744).
    HostOrigin,
    // An entry of a list that is not the last RPATH or RUNPATH of its file. Up to 2.7.4 it was
    // searched before the last list.
    EarlierList,
    // An entry whose expanded text is expanded again, so a token in the name of the directory that
    // `$ORIGIN` stands for counts too. ld.so expands an entry once. Up to 2.7.5 this was the only
    // reading.
    Twice,
    // An entry in a `--sysroot` root that a `..` leads on from a file, such as `/lib/libv.so.1/..`. The
    // kernel follows no such path, and `canonical_in` does. Up to 2.7.6 it was searched in its place.
    ThroughFile,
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
        let plain = format!(
            "{tag} entry `{}` of {owner}",
            escape_for_display(&self.entry)
        );
        let (entry, why) = match self.kind {
            GapKind::Empty => (
                format!("{owner} has an empty {tag} string"),
                "it ignores an empty string".to_string(),
            ),
            GapKind::Token => (
                plain,
                "it expands `$ORIGIN`, `$LIB` and `$PLATFORM` only when no letter, digit or `_` \
                 follows the name"
                    .to_string(),
            ),
            GapKind::Relative => (
                plain,
                "it reads a relative entry against the working directory, not the object's \
                 directory"
                    .to_string(),
            ),
            GapKind::LibFallback => {
                let (old, glibc) = self.values.clone().unwrap_or_default();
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
            GapKind::HostOrigin => {
                let (host, image) = self.values.clone().unwrap_or_default();
                (
                    format!(
                        "{tag} entry `{}` of {owner}, with `$ORIGIN` as `{}`",
                        escape_for_display(&self.entry),
                        escape_for_display(&host)
                    ),
                    format!(
                        "it expands `$ORIGIN` to `{}`, the directory in the image",
                        escape_for_display(&image)
                    ),
                )
            }
            GapKind::EarlierList => (
                plain,
                format!("the file has more than one {tag} list and it uses only the last"),
            ),
            GapKind::Twice => (
                format!(
                    "{tag} entry `{}` of {owner}, expanded twice",
                    escape_for_display(&self.entry)
                ),
                "it expands an entry once, so a token in the name of the object's own directory \
                 stays as it is"
                    .to_string(),
            ),
            GapKind::ThroughFile => (
                plain,
                "it goes on with `..` from a file, not from a directory".to_string(),
            ),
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
                    ". The image's ld.so cannot find `{}` through its cache either, because ldconfig \
                     does not cache it under that name: {miss}",
                    escape_for_display(soname)
                );
            }
        }
        note
    }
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
    // Not for a value that makes the entry too long to search (`expanded_max`).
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

    // The directory with `platform` as the value. `None` if that makes the entry too long to search.
    fn dir_of(&self, platform: &str) -> Option<&PathBuf> {
        let mut dirs = self.dirs.iter();
        dirs.find(|(name, _)| *name == platform).map(|(_, dir)| dir)
    }
}

// One hint for each CPU-specific copy of a missing bare `soname`.
fn cpu_copy_hints(
    soname: &str,
    object: &GlibcObject,
    by: Expand,
    outside: &Outside,
) -> Vec<String> {
    if !is_bare(soname) || !object.names_cpu() {
        return Vec::new();
    }
    let s = escape_for_display(soname);
    object
        .dirs(by)
        .filter_map(|dir| Some((dir.cpu_entry(by)?, dir.path, dir.list)))
        .flat_map(|(entry, dir, list)| {
            let copies = entry.dirs.iter().filter(|(_, alt)| {
                let at = alt.join(soname);
                let refused = outside.refuses(by.root, &list.owner, &list.origin_dir, &at);
                refused.is_none() && exists_in(by.root, &at)
            });
            copies
                .map(|(name, alt)| {
                    format!(
                        "`{s}` is in {}, which {} names only on an Intel CPU that glibc names \
                         `{name}`. Scratchsmith reads `$PLATFORM` as `x86_64`, as glibc does on \
                         every other x86_64 CPU, so it does not use that copy. Put an `x86_64` \
                         build of `{s}` in {}.",
                        printable(alt),
                        entry.describe(),
                        printable(&dir)
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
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
    object: &GlibcObject,
    (by, outside): (Expand, &Outside),
    default_dirs: &[PathBuf],
    source: &dyn LinkInfoSource,
) -> Option<String> {
    if !is_bare(soname) || !object.names_cpu() {
        return None;
    }
    let real = canonical_in(by.root, found)?;
    let searched = |which| {
        let dirs = object.dirs(which).filter(|dir| dir.gap.is_none());
        dirs.map(|dir| (dir.cpu_entry(by), dir.path, dir.list))
    };
    let copies: Vec<(CpuEntry, &str, PathBuf)> = X86_64_CPU_PLATFORMS
        .iter()
        .filter_map(|&name| {
            let (entry, copy) = searched(by)
                .filter_map(|(cpu, dir, list)| {
                    let dir = match &cpu {
                        Some(entry) => entry.dir_of(name)?,
                        None => &dir,
                    };
                    let copy = dir.join(soname);
                    let refused = outside.refuses(by.root, &list.owner, &list.origin_dir, &copy);
                    refused.is_none().then_some((cpu, copy))
                })
                .chain(default_dirs.iter().map(|d| (None, d.join(soname))))
                .find(|(_, copy)| exists_in(by.root, copy))?;
            // Only a hit through a `$PLATFORM` entry differs by CPU. Any other hit is the same
            // file on every CPU, and a gap there has its own note.
            let entry = entry?;
            (canonical_in(by.root, &copy).as_ref() != Some(&real)).then_some((entry, name, copy))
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
    let at = Expand {
        which: Which::At(shipped_dir),
        ..by
    };
    let direct = searched(at).any(|(cpu, dir, _)| cpu.is_none() && dir == shipped_dir)
        || default_dirs.iter().any(|d| d == shipped_dir);
    match cache_miss(soname, found, source, by.root).filter(|_| !direct) {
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
    let Some(Ok(levels)) = real_in(at.root, &hwcaps).map(std::fs::read_dir) else {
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
fn hwcaps_note(
    soname: &str,
    Hit { real, found }: &Hit,
    searched: impl Iterator<Item = PathBuf>,
    at: &HwcapsAt,
) -> Option<String> {
    if !is_bare(soname) {
        return None;
    }
    let shipped_dir = found.parent().unwrap_or(Path::new("/"));
    let (dir, copies) = searched
        .take_while(|dir| dir != shipped_dir)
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
fn hwcaps_hints(
    soname: &str,
    searched: impl Iterator<Item = PathBuf>,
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
        let copies = hwcaps_copies(&dir, soname, &at, None);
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
                printable(&dir)
            ),
        );
    }
    hints
}

// Expand ld.so tokens in a search path against the object that owns it. `$ORIGIN`
// is the owning object's directory — not the top binary's — which is the whole
// point of the token; expanding it wrong is a classic staging bug.
fn expand_tokens(raw: &str, origin_dir: &Path, root: &ElfInfo, lib: &str) -> String {
    expand_tokens_as(raw, origin_dir, root.platform(), lib, usize::MAX).unwrap_or_default()
}

// `expand_tokens`, with `platform` as the value of `$PLATFORM`. `None` past `max` bytes. One pass, as
// in glibc, so a token inside the origin itself is copied, not expanded again.
fn expand_tokens_as(
    raw: &str,
    origin_dir: &Path,
    platform: &str,
    lib: &str,
    max: usize,
) -> Option<String> {
    let origin = origin_dir.to_string_lossy();
    let values = [("ORIGIN", &*origin), ("LIB", lib), ("PLATFORM", platform)];
    let mut expanded = String::new();
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once('$') {
        expanded.push_str(before);
        let token = values.iter().find_map(|(name, value)| {
            let braced = after.strip_prefix('{').and_then(|t| t.strip_prefix(name));
            let braced = braced.and_then(|t| t.strip_prefix('}'));
            Some((value, braced.or_else(|| after.strip_prefix(name))?))
        });
        let (value, after) = token.unwrap_or((&"$", after));
        expanded.push_str(value);
        rest = after;
        if expanded.len() > max {
            return None;
        }
    }
    expanded.push_str(rest);
    (expanded.len() <= max).then_some(expanded)
}

// The old reading of an entry (see `GapKind::Twice`): one token after the other, each in the text that
// the last one left. `None` if that text goes past `max` bytes.
fn expand_twice(
    raw: &str,
    origin_dir: &Path,
    platform: &str,
    lib: &str,
    max: usize,
) -> Option<String> {
    let origin = origin_dir.to_string_lossy();
    let tokens = [
        ("${ORIGIN}", &*origin),
        ("$ORIGIN", &*origin),
        ("${LIB}", lib),
        ("$LIB", lib),
        ("${PLATFORM}", platform),
        ("$PLATFORM", platform),
    ];
    let mut tokens = tokens.into_iter();
    tokens.try_fold(raw.to_owned(), |text, (token, value)| {
        let found = text.matches(token).count();
        let len = text.len() - found * token.len() + found * value.len();
        (len <= max).then(|| text.replace(token, value))
    })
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

// The directory that a `$ORIGIN` after the start of an entry stands for, for an object under a
// `--sysroot` root: as the image names it, or as the host does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Image,
    Host,
}

// One way to read a search entry: the entry, and the values to expand it with.
#[derive(Clone, Copy)]
struct Reading<'a> {
    entry: &'a str,
    lib: &'a str,
    origin: Origin,
    // Set for a reading that only this resolver has.
    old: Option<GapKind>,
    // Whether to expand the tokens as `GapKind::Twice` says.
    twice: bool,
}

// The readings of `entries`, in search order. An entry that names `$LIB` comes once for each of
// `libs`, one with `$ORIGIN` in its middle once for each of `origins`, and any other once.
fn readings<'a>(
    entries: impl Iterator<Item = &'a str>,
    libs: &'a [String],
    origins: &'static [Origin],
) -> impl Iterator<Item = Reading<'a>> {
    entries.flat_map(move |entry| {
        let names_lib = entry.contains("$LIB") || entry.contains("${LIB}");
        let all = if origin_in_middle(entry) {
            origins.len()
        } else {
            1
        };
        let libs = &libs[..if names_lib { libs.len() } else { 1 }];
        origins[..all].iter().flat_map(move |&origin| {
            libs.iter().map(move |lib| Reading {
                entry,
                lib,
                origin,
                old: if origin == origins[0] {
                    (*lib != libs[0]).then_some(GapKind::LibFallback)
                } else {
                    Some(GapKind::HostOrigin)
                },
                twice: false,
            })
        })
    })
}

// The entries of RPATH or RUNPATH strings, in order. ld joins several -rpath flags into one
// string, and ld.so splits it on ':' (`decompose_rpath`). An empty entry in a list is the
// working directory at run time to ld.so, which a build cannot know, so it is skipped. A
// string with no ':' stays one entry, exactly as before the split.
pub(crate) fn search_entries(raw: &[String]) -> impl Iterator<Item = &str> {
    raw.iter().flat_map(|list| {
        let is_list = list.contains(':');
        list.split(':')
            .filter(move |entry| !(is_list && entry.is_empty()))
    })
}

/// Of the RPATH lists of one file, or of its RUNPATH lists, the one that glibc and musl use.
pub(crate) fn last_list(raw: &[String]) -> &[String] {
    &raw[raw.len().saturating_sub(1)..]
}

// The first copy of `soname` in a whole-string directory that ld.so finds through the cache.
// ld.so looks up the NEEDED name there. Each copy that ldconfig does not cache under it adds a hint to
// `not_taken`, but one whose name ldconfig skips is taken (`Cached::Skipped`), and `pack` warns. A file
// whose name passes but that is not regular, or does not read as an ELF, is kept: the walk refuses it
// with its own error.
fn find_cached(
    soname: &str,
    dirs: impl IntoIterator<Item = impl AsRef<Path>>,
    source: &dyn LinkInfoSource,
    not_taken: &mut NotTaken,
    root: &Path,
) -> Option<PathBuf> {
    if !is_bare(soname) {
        return None;
    }
    let candidates = dirs.into_iter().map(|dir| dir.as_ref().join(soname));
    for candidate in candidates {
        if !exists_in(root, &candidate) {
            continue;
        }
        let why = match cached_as(soname, &candidate, source, root) {
            // Up to 2.7.6 the walk did not know that ldconfig skips the name.
            Cached::Listed | Cached::Skipped => return Some(candidate),
            Cached::ByOtherName => {
                source.release(root, &candidate);
                not_taken.late.get_or_insert(candidate);
                continue;
            }
            Cached::No(why) => why,
        };
        // ld.so cannot find this copy, so the walk does not take it from this directory.
        source.release(root, &candidate);
        not_taken.hints.push(format!(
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

// What `find_cached` passes over.
#[derive(Default)]
struct NotTaken {
    // Why ldconfig would not cache a copy.
    hints: Vec<String>,
    // The first copy that is `Cached::ByOtherName`.
    late: Option<PathBuf>,
}

// Whether ldconfig caches a library under a needed name.
enum Cached {
    Listed,
    // By a rule that the walk did not know up to 2.7.6: the name is a `.so` link that starts the
    // DT_SONAME, or the DT_SONAME of a file whose link ldconfig skips. The walk takes such a copy only
    // where it found none before.
    ByOtherName,
    // Not, because `ldcache::cached_name` skips the name.
    Skipped,
    No(String),
}

// Why ldconfig would not cache `candidate` under the name `soname`, or `None` when it would.
fn cache_miss(
    soname: &str,
    candidate: &Path,
    source: &dyn LinkInfoSource,
    root: &Path,
) -> Option<String> {
    match cached_as(soname, candidate, source, root) {
        Cached::Listed | Cached::ByOtherName => None,
        Cached::Skipped => Some(
            "it skips a name that holds `;` or ends as a temporary file of prelink, rpm or dpkg \
             does"
                .to_owned(),
        ),
        Cached::No(why) => Some(why),
    }
}

// Whether ldconfig caches `candidate` under the name `soname`. The image has the real file with a link
// `soname` beside it. A file that is not regular, or does not read as an ELF, has no DT_SONAME here: the
// walk refuses it with its own error.
fn cached_as(soname: &str, candidate: &Path, source: &dyn LinkInfoSource, root: &Path) -> Cached {
    #[cfg(test)]
    let _swapped = tests::swap_before("cache_miss");
    // Read through the walk inside the root, so a link out of a sysroot reads no host file.
    let file = canonical_in(root, candidate).filter(|file| file.is_file());
    let read = file.as_ref().map(|file| source.read_regular_in(root, file));
    let own = match read {
        Some(Ok(Some(info))) => info.soname,
        _ => None,
    };
    let is_own = own.as_ref().is_none_or(|own| own == soname);
    let cached = |name: &[u8], is_link| {
        let own = own.as_deref().map(str::as_bytes);
        cached_name(name, own, is_link) == Some(soname.as_bytes())
    };
    let file = file.as_deref().and_then(Path::file_name);
    let file = file.map_or(soname.as_bytes(), OsStr::as_bytes);
    let cached = cached(soname.as_bytes(), file != soname.as_bytes()) || cached(file, false);
    let is_dso = is_dso(soname.as_bytes());
    match (cached, is_dso && is_own) {
        (true, true) => Cached::Listed,
        (true, false) => Cached::ByOtherName,
        (false, true) => Cached::Skipped,
        // Restates `is_dso` in words; keep the two in step.
        (false, false) if !is_dso => Cached::No(
            "it caches only names that start with `lib` or `ld-` and hold `.so`, or start with \
             `ld.so.` or `ld64.so.`"
                .to_owned(),
        ),
        (false, false) => {
            let own = escape_for_display(own.as_deref().unwrap_or_default());
            Cached::No(format!("it lists the file by its SONAME `{own}`"))
        }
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

// The directory that a reading of an entry names.
struct EntryDir {
    path: PathBuf,
    // Whether the entry expands to an absolute path.
    absolute: bool,
    // As in `SearchDir`.
    in_image: bool,
}

// One reading of a search-path entry as a concrete directory: tokens expanded, an absolute path rooted
// inside the sysroot, and anything relative taken as origin-relative. `platform` is the value of
// `$PLATFORM`. `None` if it expands to more than `expanded_max`.
fn entry_dir_as(
    reading: &Reading,
    origin_dir: &Path,
    root: &Path,
    platform: &str,
) -> Option<EntryDir> {
    #[cfg(test)]
    tests::EXPANDED.set(tests::EXPANDED.get() + 1);
    let Reading { entry, lib, .. } = *reading;
    let expand = if reading.twice {
        expand_twice
    } else {
        expand_tokens_as
    };
    let max = expanded_max(root);
    let from_origin = leads_with_origin(entry);
    // For an object under the root, ld.so in a chroot of the root expands `$ORIGIN` to the
    // object's directory as the chroot names it, so the root's own directory is `/`. Expanding
    // the host path instead let `$ORIGIN-x` at the top of `/sr` name the host's `/sr-x`
    // (TASK-364). Expand the chroot name, then put the root back in front.
    let as_image = from_origin || (origin_in_middle(entry) && reading.origin == Origin::Image);
    if as_image && !is_host(root) {
        if let Ok(rel) = origin_dir.strip_prefix(root) {
            let chroot_origin = Path::new("/").join(rel);
            let expanded = expand(entry, &chroot_origin, platform, lib, max)?;
            let inside = expanded.trim_start_matches('/');
            return Some(EntryDir {
                path: root.join(inside),
                absolute: true,
                in_image: true,
            });
        }
    }
    let expanded = expand(entry, origin_dir, platform, lib, max)?;
    let p = Path::new(&expanded);
    // `origin_dir` is a host path already: under the root for a file found there, or the
    // binary's own directory outside it, which rerooting would send into the root.
    let path = if p.is_absolute() && !from_origin {
        reroot(root, p)
    } else {
        origin_dir.join(p)
    };
    Some(EntryDir {
        path,
        absolute: p.is_absolute(),
        in_image: is_host(root) || !p.starts_with(root),
    })
}

// Find the first search dir containing `soname`. A soname with a slash is a path,
// not a bare name, and is resolved directly (rerooted / origin-relative).
fn find_lib(
    soname: &str,
    search: &[PathBuf],
    origin_dir: &Path,
    root: &Path,
    named: &RefCell<Folders>,
) -> Option<PathBuf> {
    if !is_bare(soname) {
        let candidate = named_path(soname, origin_dir, root);
        return named
            .borrow_mut()
            .has(root, &candidate)
            .then_some(candidate);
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

fn leads_with_origin(entry: &str) -> bool {
    entry.starts_with("$ORIGIN") || entry.starts_with("${ORIGIN}")
}

// Whether an absolute entry holds `$ORIGIN`, which is then after its start.
fn origin_in_middle(entry: &str) -> bool {
    entry.starts_with('/') && names_origin(entry)
}

/// Whether a search entry of `info` holds `$ORIGIN` after its start.
pub(crate) fn origin_in_an_entry(info: &ElfInfo) -> bool {
    search_entries(&info.rpaths)
        .chain(search_entries(&info.runpaths))
        .any(origin_in_middle)
}

/// The paths that glibc's loader reads a search entry or a needed name as, for an object that the
/// image holds at `at`. `lib` is the value of `$LIB`.
pub(crate) fn loader_paths(text: &str, at: &Path, info: &ElfInfo, lib: &str) -> Vec<PathBuf> {
    let dir = at.parent().unwrap_or(Path::new("/"));
    let paths = expanded_names(text, dir, info, lib).into_iter();
    paths.map(PathBuf::from).collect()
}

/// Where a copy at `DIR/glibc-hwcaps/<level>/<name>` stands in for the library: `DIR/<name>`.
pub(crate) fn hwcaps_baseline(copy: &Path) -> Option<PathBuf> {
    let hwcaps = copy.parent()?.parent()?;
    let dir = hwcaps.parent().filter(|_| hwcaps.ends_with(GLIBC_HWCAPS))?;
    Some(dir.join(copy.file_name()?))
}

/// The value of `$LIB` in the image (see `lib_values`).
pub(crate) fn lib_value(sysroot: &Sysroot, info: &ElfInfo) -> String {
    lib_values(sysroot, info, &GoblinSource).swap_remove(0)
}

/// Whether each needed name of `info` that holds `$ORIGIN` starts with `$ORIGIN/` and has no other
/// token. The walk expands such a name (`at_origin`), and leaves any other as written.
pub(crate) fn origin_leads(info: &ElfInfo) -> bool {
    info.needed
        .iter()
        .all(|name| !names_origin(name) || at_origin(name, Path::new("/")).is_some())
}

// Whether glibc's loader finds a token to expand in `name`.
fn names_token(name: &str) -> bool {
    name.match_indices('$')
        .any(|(at, _)| token_after(&name[at + 1..]).is_some())
}

// The token that the text after a `$` starts with, and the text after that token. As in glibc 2.28
// and later, an unbraced token counts only when no letter, digit or `_` follows.
fn token_after(text: &str) -> Option<(&'static str, &str)> {
    ["ORIGIN", "LIB", "PLATFORM"].into_iter().find_map(|token| {
        let braced = text.strip_prefix('{').and_then(|t| t.strip_prefix(token));
        let rest = braced.and_then(|t| t.strip_prefix('}')).or_else(|| {
            text.strip_prefix(token)
                .filter(|t| !t.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        })?;
        Some((token, rest))
    })
}

// What glibc's loader opens for `name`, in one pass as it expands it, for an object in `origin_dir`:
// one name for each value that `$PLATFORM` has on some CPU, the usual one first. Each edge keeps
// its names, and a name can hold many tokens, so a name is cut past the longest path that opens.
fn expanded_names(name: &str, origin_dir: &Path, info: &ElfInfo, lib: &str) -> Vec<String> {
    const PATH_MAX: usize = 4096;
    let origin = origin_dir.to_string_lossy();
    let expand = |platform: &str| {
        let (mut expanded, mut rest) = (String::new(), name);
        while let Some((before, after)) = rest.split_once('$') {
            if expanded.len() > PATH_MAX {
                break;
            }
            expanded.push_str(before);
            let Some((token, tail)) = token_after(after) else {
                expanded.push('$');
                rest = after;
                continue;
            };
            expanded.push_str(match token {
                "ORIGIN" => &origin,
                "LIB" => lib,
                _ => platform,
            });
            rest = tail;
        }
        expanded.push_str(rest);
        if expanded.len() > PATH_MAX {
            expanded.truncate(expanded.floor_char_boundary(PATH_MAX));
            expanded.push_str("...");
        }
        expanded
    };
    let mut names = vec![expand(match info.platform() {
        // Not a value, but a text that says so in a message, and that names no file.
        "" => "<platform>",
        platform => platform,
    })];
    if info.machine == goblin::elf::header::EM_X86_64 && names_platform(name) {
        for platform in X86_64_CPU_PLATFORMS {
            push_unique(&mut names, expand(platform));
        }
    }
    names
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
    real_by(root, path, &mut Way::default())
}

// `real_in`, with `way` as in `canonical_by`.
fn real_by(root: &Path, path: &Path, way: &mut Way) -> Option<PathBuf> {
    #[cfg(test)]
    tests::LOOKUPS.set(tests::LOOKUPS.get() + 1);
    if is_host(root) {
        return path.exists().then(|| path.to_path_buf());
    }
    if surely_missing(root, path) {
        return None;
    }
    canonical_by(root, path, way).filter(|real| real.exists())
}

// Whether the kernel, asked for the whole `path` in `root` at once, finds that a part of it is missing.
// Most paths of a search name no file, and `canonical_in` takes a call for each part of one. openat2
// takes no empty path, so the root itself goes to the walk.
pub(crate) fn surely_missing(root: &Path, path: &Path) -> bool {
    let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC;
    path.starts_with(root)
        && path != root
        && open_flags_in(root, path, flags, |_| Err(std::io::ErrorKind::Other.into()))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

// Whether `path` names a file once its links are walked inside `root` (see `real_in`).
fn exists_in(root: &Path, path: &Path) -> bool {
    real_in(root, path).is_some()
}

// As `find_lib` for a bare soname, but it skips a file that `fits` refuses and keeps searching, and
// records it in `skipped`.
fn find_fitting(
    soname: &str,
    search: impl IntoIterator<Item = impl AsRef<Path>>,
    root: &Path,
    fits: &dyn Fn(&Path) -> bool,
    skipped: &mut Vec<PathBuf>,
) -> Option<PathBuf> {
    let candidates = search.into_iter().map(|dir| dir.as_ref().join(soname));
    for candidate in candidates {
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

// `dir` for a message, cut after the longest path that opens.
fn cut_for_display(dir: &Path) -> String {
    let shown = dir.to_string_lossy();
    if shown.len() <= PATH_MAX {
        return shown.into_owned();
    }
    format!("{}...", &shown[..shown.floor_char_boundary(PATH_MAX)])
}

// A list of directories for a `--verbose` line.
fn dirs_for_display(dirs: &[PathBuf]) -> String {
    let shown: Vec<_> = dirs.iter().map(|dir| cut_for_display(dir)).collect();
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

// Each file that the declared needs of the program at `root_path` lead to, whichever object led
// the walk there first.
fn loaded_at_start<'a>(edges: &'a [DepEdge], root_path: &'a Path) -> HashSet<&'a Path> {
    let mut needs: HashMap<&Path, Vec<&Path>> = HashMap::new();
    for edge in edges.iter().filter(|e| e.declared) {
        if let Some(to) = &edge.to {
            needs.entry(&edge.from).or_default().push(to);
        }
    }
    let mut reached = HashSet::new();
    let mut next = vec![root_path];
    while let Some(object) = next.pop() {
        for to in needs.remove(object).unwrap_or_default() {
            reached.insert(to);
            next.push(to);
        }
    }
    reached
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
/// One thing differs. The kernel follows no `..`, `.` or trailing `/` after a regular file, and this
/// walk reads `file/..` as the directory that holds the file. A library that only such a path leads to
/// is staged at its real path, where the image's loader finds it through ld.so.cache, so a stricter
/// walk would fail a pack whose image works. The glibc walk searches such an entry only if the program's
/// libraries cannot all be found without it (`GapKind::ThroughFile`).
///
/// With `root` at `/`, or an absolute `path` outside `root`, this is `canonical`, the host's own
/// walk. But if that walk meets a link in `root` and ends outside it, `path` is walked in `root` from
/// the first such link, also when a `..` of `path` and not the link leads out.
/// Under another root it is `None` for a relative `path`, and when a part is missing or
/// the links loop (40 links, the kernel's own limit). The caller takes that as missing: `path` itself may still lead to a
/// host file through a link, so it is never a fallback.
#[must_use]
pub fn canonical_in(root: &Path, path: &Path) -> Option<PathBuf> {
    canonical_by(root, path, &mut Way::default())
}

// `canonical_in`. `way` is for the walk of a `path` under a `--sysroot` root.
fn canonical_by(root: &Path, path: &Path, way: &mut Way) -> Option<PathBuf> {
    if is_host(root) {
        return Some(canonical(path));
    }
    let Ok(rel) = path.strip_prefix(root) else {
        // A relative path names no place in the root, and the host's walk would read it from
        // the working directory (TASK-355). Only an absolute path outside the root is a host
        // file the caller meant.
        if !path.is_absolute() {
            return None;
        }
        // The host's walk stands if it ends in the root, or met no link there. After such a link, the
        // rest is walked as in a chroot, so the link leads to no host file (TASK-955).
        let real = canonical(path);
        if real.starts_with(root) {
            return Some(real);
        }
        return match link_in(root, path) {
            Some(link) => walk_links(
                root,
                link.strip_prefix(root).ok()?,
                None,
                &mut Way::default(),
            ),
            None => Some(real),
        };
    };
    walk_links(root, rel, None, way)
}

// What `walk_links` met. One value can serve many walks in one root, one after the other. A walk does not
// ask again for `dirs` or a directory above it.
#[derive(Clone, Default)]
struct Way {
    // Whether a `..` followed a file.
    through_file: bool,
    // The last directory met, less the root. No part of it is a link. Only one, so it is never longer than
    // PATH_MAX.
    dirs: PathBuf,
}

impl Way {
    // Whether `dir` is `dirs` or above it. By bytes, because `Path` compares part by part.
    fn is_known(&self, dir: &Path) -> bool {
        let rest = self.dirs.as_os_str().as_bytes();
        let rest = rest.strip_prefix(dir.as_os_str().as_bytes());
        rest.is_some_and(|rest| matches!(rest.first(), None | Some(b'/')))
    }
}

// The walk of `canonical_in`. With `stop_in`, it returns the first link that it meets inside that
// directory, with the rest of the path joined on, and `None` if it meets none.
fn walk_links(root: &Path, rel: &Path, stop_in: Option<&Path>, way: &mut Way) -> Option<PathBuf> {
    const MAX_LINKS: usize = 40;
    // The paths left to walk, the next one last, each with how much of it is done. A part is taken only
    // when the walk gets to it: a crafted search path can make a path of megabytes.
    let mut todo = vec![(Cow::Borrowed(rel.as_os_str().as_bytes()), 0)];
    let mut done = PathBuf::new();
    let mut links = 0;
    let mut in_file = false;
    while let Some(part) = next_part(&mut todo) {
        if part == ".." {
            way.through_file |= std::mem::take(&mut in_file);
            done.pop();
            continue;
        }
        done.push(&part);
        if way.is_known(&done) {
            continue;
        }
        let mut at = root.join(&done);
        #[cfg(test)]
        tests::PARTS.set(tests::PARTS.get() + 1);
        let meta = std::fs::symlink_metadata(&at).ok()?;
        if !meta.file_type().is_symlink() {
            in_file = !meta.is_dir();
            if !in_file {
                way.dirs.clone_from(&done);
            }
            continue;
        }
        done.pop();
        if stop_in.is_some_and(|dir| at.starts_with(dir)) {
            at.extend(std::iter::from_fn(|| next_part(&mut todo)));
            return Some(at);
        }
        links += 1;
        let target = std::fs::read_link(&at).ok()?;
        if links > MAX_LINKS {
            return None;
        }
        if target.is_absolute() {
            done = PathBuf::new();
        }
        todo.push((Cow::Owned(target.into_os_string().into_vec()), 0));
    }
    stop_in.is_none().then(|| root.join(done))
}

// Whether `canonical_in` goes on with a `..` from a file on the way of `path` through `root`, which the
// kernel does not.
fn goes_through_file(root: &Path, path: &Path) -> bool {
    if is_host(root) {
        return false;
    }
    let mut way = Way::default();
    let link;
    let inside = if path.starts_with(root) {
        path
    } else {
        link = walk_links(Path::new("/"), path, Some(root), &mut way);
        link.as_deref().unwrap_or(root)
    };
    let rel = inside.strip_prefix(root).unwrap_or(Path::new(""));
    // Not the directories of the walk from `/`.
    way.dirs = PathBuf::new();
    walk_links(root, rel, None, &mut way);
    way.through_file
}

// The limit of `is_kept` for one count of bytes. A `Looked` has one, and a `Dirs` of musl has two.
const REAL_BYTES_MAX: usize = 1 << 16;

// Whether there is room for `real`, the real path of `dir`. One of a usual length that is no longer than
// the path as written is free.
fn is_kept(dir: &Path, real: &Path, bytes: &mut usize) -> bool {
    let free = dir.as_os_str().len().min(256);
    *bytes += real.as_os_str().len().saturating_sub(free);
    *bytes <= REAL_BYTES_MAX
}

// `real`, where the walk of `dir` ends, for `surely_lacks`. `None` if it saves nothing, if `bytes` gets
// too large, or if it can be another directory: the text of a link in `/proc` need not lead where the
// link does, and a directory outside a `--sysroot` root has rules of its own (see `canonical_in`).
fn known_real(
    root: &Path,
    dir: &Path,
    real: PathBuf,
    bytes: &mut usize,
) -> Option<std::rc::Rc<Path>> {
    use rustix::fs::{statx, AtFlags, StatxFlags, CWD};
    if real == dir || !is_kept(dir, &real, bytes) {
        return None;
    }
    let id = |path: &Path| {
        let mask = StatxFlags::INO | StatxFlags::MNT_ID;
        let at = statx(CWD, path, AtFlags::empty(), mask).ok()?;
        let known = at.stx_mask & mask.bits() == mask.bits();
        known.then_some((
            at.stx_dev_major,
            at.stx_dev_minor,
            at.stx_ino,
            at.stx_mnt_id,
        ))
    };
    let same = if is_host(root) {
        id(dir).is_some_and(|dir| Some(dir) == id(&real))
    } else {
        dir.starts_with(root)
    };
    same.then(|| real.into())
}

// `known_real` for a directory that no walk has met.
fn walk_real(
    root: &Path,
    dir: &Path,
    way: &mut Way,
    bytes: &mut usize,
) -> Option<std::rc::Rc<Path>> {
    if *bytes >= REAL_BYTES_MAX {
        return None;
    }
    let real = walk_links(root, dir.strip_prefix(root).ok()?, None, way)?;
    known_real(root, dir, real, bytes)
}

// Whether the directory that `known_real` gave `real` for has no file `name`, a link that leads nowhere
// included. This tells only of a miss. A file that is there is looked up by the path as written, which
// can be too long or have too many links to open.
fn surely_lacks(root: &Path, real: &Path, name: impl AsRef<Path>) -> bool {
    let at = real.join(name);
    if !is_host(root) {
        return surely_missing(root, &at);
    }
    std::fs::metadata(&at).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

// Where a directory is.
#[derive(Clone)]
enum RealDir {
    Missing,
    // The real path, as in `known_real`.
    At(std::rc::Rc<Path>),
    // Only a look-up of the path as written tells.
    Unsure,
}

// The folders of the directories of a search path, or of the needed names with a slash, each walked when
// it comes again. Many of them are often in one folder.
#[derive(Clone, Default)]
struct Folders {
    known: HashMap<PathBuf, OnceCell<RealDir>>,
    asked: usize,
}

impl Folders {
    // Where the directory `dir` is, by its real folder.
    fn dir(&mut self, root: &Path, dir: &Path) -> RealDir {
        // An ordinary search path has no more.
        const FEW: usize = 8;
        self.asked += 1;
        let (Some(folder), Some(name)) = (dir.parent(), dir.file_name()) else {
            return RealDir::Unsure;
        };
        let bytes = dir.as_os_str().as_bytes();
        // Not `name/` or `name/.`, which need more than the name.
        let plain = bytes.len() < PATH_MAX && bytes.ends_with(name.as_bytes());
        if self.asked <= FEW || !plain {
            return RealDir::Unsure;
        }
        let folder = match self.folder(root, folder) {
            RealDir::At(folder) => folder,
            other => return other,
        };
        let at = folder.join(name);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.is_dir() => RealDir::At(at.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => RealDir::Missing,
            _ => RealDir::Unsure,
        }
    }

    // `exists_in` for the path that a needed name with a slash gives.
    fn has(&mut self, root: &Path, path: &Path) -> bool {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return exists_in(root, path);
        };
        match self.folder(root, folder) {
            RealDir::Missing => false,
            RealDir::At(real) if surely_lacks(root, &real, name) => false,
            _ => exists_in(root, path),
        }
    }

    fn folder(&mut self, root: &Path, folder: &Path) -> RealDir {
        const FOLDERS_MAX: usize = 16;
        // `known` takes `d/./e` for `d/e`, but the kernel opens no text past PATH_MAX.
        if !folder.starts_with(root) || folder.as_os_str().len() >= PATH_MAX {
            return RealDir::Unsure;
        }
        let Some(known) = self.known.get(folder) else {
            if self.known.len() >= FOLDERS_MAX {
                self.known.clear();
            }
            self.known.insert(folder.to_path_buf(), OnceCell::new());
            return RealDir::Unsure;
        };
        let known = known.get_or_init(|| {
            // Then nothing is in it.
            if !exists_in(root, folder) {
                return RealDir::Missing;
            }
            let mut way = Way::default();
            let inside = folder.strip_prefix(root).unwrap_or(folder);
            let real = walk_links(root, inside, None, &mut way).filter(|_| !way.through_file);
            let real = real.and_then(|real| {
                if real == folder {
                    return Some(real.into());
                }
                known_real(root, folder, real, &mut 0)
            });
            real.map_or(RealDir::Unsure, RealDir::At)
        });
        known.clone()
    }
}

// The directory `dir`, to list, opened as a file in the root is.
pub(crate) fn open_dir(root: &Path, dir: &Path) -> rustix::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let host = |path: &Path| Ok(rustix::fs::open(path, flags, Mode::empty())?.into());
    let opened = open_flags_in(root, dir, flags, host);
    opened.map_err(|e| rustix::io::Errno::from_io_error(&e).unwrap_or(rustix::io::Errno::IO))
}

// The next part of the paths in `todo` (see `walk_links`), without `.` and an empty one.
fn next_part(todo: &mut Vec<(Cow<[u8]>, usize)>) -> Option<OsString> {
    loop {
        let (path, at) = todo.last_mut()?;
        let rest = &path[*at..];
        if rest.is_empty() {
            todo.pop();
            continue;
        }
        let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        let part = &rest[..end];
        *at = path.len().min(*at + end + 1);
        if !matches!(part, b"" | b".") {
            return Some(OsStr::from_bytes(part).to_os_string());
        }
    }
}

/// Where a file named on the command line really is, when it may lie under the `--sysroot`
/// root (TASK-331, TASK-339). A path under `root`, or one that a link in `root` leads out again, is
/// walked as [`canonical_in`] walks it, so a link in the root cannot lead to a host file. Any other
/// path, and every path with `root` at `/` (the host), is the host's walk. `None` when it is
/// missing.
#[must_use]
pub fn locate_in(root: &Path, path: &Path) -> Option<PathBuf> {
    match under_root(root, path) {
        Some(abs) => canonical_in(root, &abs),
        None => std::fs::canonicalize(path).ok(),
    }
}

/// Why a path under the `--sysroot` root names no file, for an error.
pub(crate) const NOT_IN_ROOT: &str =
    "it is not in the --sysroot root, or a link in the root leads outside it";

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
                "locating {}: {NOT_IN_ROOT}. If it is a link, give the path of the file itself",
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
/// `None` when the path is not under the root and no link in the root leads its directory out again,
/// or when its directory is not in the root.
#[must_use]
pub fn named_in(root: &Path, path: &Path) -> Option<PathBuf> {
    let abs = entry_under_root(root, path)?;
    let name = abs.file_name()?;
    Some(canonical_in(root, abs.parent()?)?.join(name))
}

// `path` made absolute and spelled from `root`, when it lies under a `--sysroot` root other
// than `/`. `root` is canonical, but the path the user typed need not be: a host link on the
// way to the root (`/srv` to `/data`) spells it another way, and that spelling must not take
// the host's walk either. The shortest ancestor whose host walk lands in the root is where
// the root starts, and the rest is walked in the root. If none lands there, a link in the root can
// have led the host's walk out again, so the path is spelled from the first such link.
pub(crate) fn under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    spelled_from(root, path, |abs| link_in(root, abs))
}

/// [`under_root`] for a caller that can keep the link `path` itself: a link outside the root whose
/// target the root leads out again is the user's own, so it is `None` here.
pub(crate) fn entry_under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    spelled_from(root, path, |abs| {
        Some(link_in(root, abs.parent()?)?.join(abs.file_name()?))
    })
}

// The first link inside `root` that the host's walk of `path` meets, with the rest of the path.
fn link_in(root: &Path, path: &Path) -> Option<PathBuf> {
    walk_links(Path::new("/"), path, Some(root), &mut Way::default())
}

// The walk of `under_root`. `led_out` spells the path when no ancestor lands in the root.
fn spelled_from(
    root: &Path,
    path: &Path,
    led_out: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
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
        let Ok(real) = std::fs::canonicalize(ancestor) else {
            break;
        };
        if real.starts_with(root) {
            return Some(real.join(abs.strip_prefix(ancestor).ok()?));
        }
    }
    led_out(&abs)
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
    // The host shows a file there, so say why it does not count.
    if !at.starts_with(root) && at.exists() && !exists_in(root, &at) {
        let _ = write!(read, ": {NOT_IN_ROOT}");
    }
    Some(read)
}

// In the warning for a library of another arch than the binary (TASK-247).
const REFUSED_LIBRARY: &str = "This is deprecated, and 3.0 will refuse the library.";

/// Append `item` to `v` unless already present.
pub(crate) fn push_unique(v: &mut Vec<String>, item: String) {
    if !v.contains(&item) {
        v.push(item);
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(crate) mod tests;
