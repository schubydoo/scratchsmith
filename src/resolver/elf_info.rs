//! What the resolver reads out of one ELF, whose bytes are untrusted: the dynamic-linking facts
//! (`parse_elf_info`), the symbol versions and the other entries that load a library (`OtherLoads`).
//! Each of the three copies only a limited amount of text out of the file. `read_elf` and
//! `read_in_root`, which read a file from disk, are here too.

use super::{is_host, read_bounded_open, Object, DEVICE_READ_CAP};
use crate::display::{escape_for_display, printable, printable_all};
use crate::elf::{Elf, LoaderFault};
use anyhow::{bail, Context, Result};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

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
    /// Whether the byte order (`EI_DATA`) is big-endian.
    pub big_endian: bool,
    /// `EF_ARM_ABI_FLOAT_SOFT` and `EF_ARM_ABI_FLOAT_HARD` of a 32-bit ARM file with EABI version 5,
    /// the only ones that have them. 0 for a file that says neither.
    pub arm_float: u32,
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
    /// Whether `interpreter` is an absolute path to a file that the kernel takes as it is. Copy it
    /// only together with that path (`take_loader`).
    pub plain_loader: bool,
    /// What is wrong with the bytes of `PT_INTERP`, also if `interpreter` is `None` for it.
    pub loader_fault: Option<LoaderFault>,
    /// Why musl's loader could read an arm64 file in another way than this reader. Such a file for
    /// x86_64 does not parse. Only the musl walk reads this, and refuses the file if the program is
    /// for arm64 too.
    pub musl_fault: Option<String>,
    /// Set when the object defines both `__libc_start_main` and `stdin`, the two symbols musl's
    /// loader takes as the mark of a C library: `Glibc` when it also defines a `GLIBC_` symbol
    /// version, `Musl` otherwise. musl loads its own libc in place of any such file.
    pub libc: Option<Libc>,
}

// The bits of `ElfInfo::arm_float`: soft and hard.
const ARM_FLOAT: u32 = 0x200 | 0x400;

fn arm_float(machine: u16, flags: u32) -> u32 {
    let eabi5 = flags & 0xff00_0000 == 0x0500_0000;
    if machine == goblin::elf::header::EM_ARM && eabi5 {
        flags & ARM_FLOAT
    } else {
        0
    }
}

/// How a library differs from a program of the same class and machine.
pub(super) struct AbiMisfit {
    pub(super) theirs: &'static str,
    pub(super) ours: &'static str,
    /// The ARM float type differs, and not the byte order.
    pub(super) float: bool,
}

fn floats_fit(file: u32, program: u32) -> bool {
    file | program != ARM_FLOAT
}

/// Whether glibc's loader passes over `file` in a search for a library of `program` and looks further,
/// by its header alone: the rule of `ElfInfo::has_arch_of` and `ElfInfo::has_abi_of`. It stops at a file
/// that is no ELF or is too short. `false` too for a read that fails.
pub(crate) fn passed_over(file: impl std::io::Read, program: &ElfInfo) -> bool {
    use goblin::elf::header::{EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2MSB, ELFMAG};
    use std::io::Read;
    let mut bytes = Vec::new();
    let length = if program.is_64 { 64 } else { 52 };
    let read = file.take(64).read_to_end(&mut bytes);
    if read.is_err() || bytes.len() < length || !bytes.starts_with(ELFMAG) {
        return false;
    }
    if (bytes[EI_CLASS] == ELFCLASS64) != program.is_64 {
        return true;
    }
    // This refuses any other byte order.
    let Ok(header) = goblin::elf::Elf::parse_header(&bytes) else {
        return false;
    };
    let float = arm_float(header.e_machine, header.e_flags);
    header.e_machine != program.machine
        || (header.e_ident[EI_DATA] == ELFDATA2MSB) != program.big_endian
        || !floats_fit(float, program.arm_float)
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

    // Load through the loader of `other`.
    pub(crate) fn take_loader(&mut self, other: &ElfInfo) {
        self.interpreter.clone_from(&other.interpreter);
        self.loader_name.clone_from(&other.loader_name);
        self.plain_loader = other.plain_loader;
        self.loader_fault = other.loader_fault;
    }

    pub(super) fn has_arch_of(&self, program: &ElfInfo) -> bool {
        self.is_64 == program.is_64 && self.machine == program.machine
    }

    // Whether glibc's loader takes this file for `program`, by the byte order and the ARM float type.
    // Debian's and Ubuntu's loader skips a file that differs, and upstream's stops there. A file with
    // neither float flag fits both types (`VALID_FLOAT_ABI`).
    pub(super) fn has_abi_of(&self, program: &ElfInfo) -> bool {
        self.big_endian == program.big_endian && floats_fit(self.arm_float, program.arm_float)
    }

    /// Both of these: whether glibc's loader takes this library for `program`.
    pub(crate) fn fits(&self, program: &ElfInfo) -> bool {
        self.has_arch_of(program) && self.has_abi_of(program)
    }

    // What differs if not `has_abi_of`.
    pub(super) fn abi_misfit(&self, program: &ElfInfo) -> Option<AbiMisfit> {
        if self.has_abi_of(program) {
            return None;
        }
        let float = self.big_endian == program.big_endian;
        let label = |info: &ElfInfo| match (float, info.big_endian, info.arm_float) {
            (false, true, _) => "big-endian",
            (false, false, _) => "little-endian",
            (true, _, 0x200) => "soft-float",
            (true, _, 0x400) => "hard-float",
            // Only a crafted file has both flags.
            (true, ..) => "mixed-float",
        };
        Some(AbiMisfit {
            theirs: label(self),
            ours: label(program),
            float,
        })
    }

    // The name by which the loader knows itself.
    pub(super) fn loader_calls_itself(&self) -> Option<&OsStr> {
        let interpreter = self.interpreter.as_ref().map(OsStr::new);
        self.loader_name.as_deref().or(interpreter)
    }

    /// True when the interpreter is the musl loader. musl differs from glibc (no NSS, no
    /// ld.so.cache, libc is the loader), so a musl binary takes the musl resolver walk. Only the
    /// file name of the loader tells: a glibc loader can be in a folder such as `ld-musl-tools`.
    /// If the path is not a `plain_loader`, all of it counts, as in 2.8.0: no program that cannot
    /// start may pack because of its folder.
    #[must_use]
    pub fn is_musl(&self) -> bool {
        self.interpreter
            .as_deref()
            .and_then(|path| {
                if self.plain_loader {
                    Path::new(path).file_name()?.to_str()
                } else {
                    Some(path)
                }
            })
            .is_some_and(|name| name.contains("ld-musl") || name.contains("libc.musl"))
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
    pub(super) fn platform(&self) -> &'static str {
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
pub(super) fn starts_elf(file: &std::fs::File, bytes: &mut Vec<u8>) -> std::io::Result<bool> {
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
pub(super) fn user_elf_of(path: &Path, bytes: &[u8], with_versions: bool) -> Result<Object> {
    match parse_elf(bytes, with_versions) {
        Err(e) if e.is::<CopyLimit>() => Err(over_copy_limit(path, e)),
        Err(e) if e.is::<TwoReadings>() => Err(two_readings(path, e)),
        Err(e) if bytes.starts_with(b"\x7fELF") => Err(damaged_binary(path, &format!("{e:#}"))),
        parsed => parsed.with_context(|| format!("parsing {} as ELF", printable(path))),
    }
}

// The user's own binary, not a library: keep the parser's cause and advise a rebuild.
pub(super) fn damaged_binary(path: &Path, cause: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{} starts like an ELF and cannot be parsed (truncated or corrupt): {}. Rebuild the \
         binary or replace it with an intact copy",
        printable(path),
        cause.trim_end_matches('.')
    )
}

// What `parse_elf_info` and `symbol_versions` may copy out of one ELF. Every entry of a crafted
// file can name one long string, so copying each is quadratic in the file's size (TASK-367,
// TASK-368). A name longer than PATH_MAX cannot be opened, so NAME_MAX bounds each name and
// each `:`-separated entry of a DT_RPATH or DT_RUNPATH list. ld.so splits such a list and sets
// no limit on the whole of it, so only the byte and count budget bounds a list.
pub(super) const NAME_MAX: usize = 4096;
pub(super) const COPIED_BYTES_MAX: usize = 1 << 20;
pub(super) const COPIED_NAMES_MAX: usize = 1 << 16;

#[derive(Default)]
pub(super) struct Copied {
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

    pub(super) fn check_len(what: &str, name: &str) -> Result<()> {
        if name.len() > NAME_MAX {
            return Err(CopyLimit(format!(
                "a {what} entry is {} bytes long, over the limit of {NAME_MAX}",
                name.len()
            ))
            .into());
        }
        Ok(())
    }

    pub(super) fn count(&mut self, what: &str, name: &str) -> Result<String> {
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
pub(super) fn over_copy_limit(path: &Path, err: anyhow::Error) -> anyhow::Error {
    err.context(format!(
        "{} holds more, or longer, names than scratchsmith reads from one ELF. This is a \
         limit on the input, not damage, so a rebuild or a reinstall gives the same refusal",
        printable(path)
    ))
}

/// An ELF that the kernel or a loader can read in another way than scratchsmith does.
#[derive(Debug)]
pub(crate) struct TwoReadings(pub(super) String);

impl std::fmt::Display for TwoReadings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TwoReadings {}

pub(super) fn two_readings(path: &Path, err: anyhow::Error) -> anyhow::Error {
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
pub(super) fn parse_elf(bytes: &[u8], with_versions: bool) -> Result<Object> {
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
        big_endian: !elf.little_endian,
        arm_float: arm_float(elf.header.e_machine, elf.header.e_flags),
        uses_dlopen: references_dlopen(&elf),
        e_type: elf.header.e_type,
        pie: flags_1 & DF_1_PIE != 0,
        no_open: flags_1 & DF_1_NOOPEN != 0,
        plain_loader: elf.plain_loader,
        loader_fault: elf.loader_fault,
        musl_fault: elf.musl_differs(bytes),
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

pub(super) fn is_audit(kind: &str) -> bool {
    matches!(kind, "DT_AUDIT" | "DT_DEPAUDIT")
}

impl OtherLoads {
    /// The warning for one of `entries`, of the file at `from`.
    #[must_use]
    pub fn warning(&self, from: &Path, kind: &str, name: &str) -> String {
        const ADD: &str = "If the image needs it, add it with --include";
        let [from, again] = printable_all([from, from]);
        let effect = match (kind, self.program) {
            ("DT_FILTER", false) => {
                format!("The loader cannot load {again} without that library. {ADD}")
            }
            ("DT_AUXILIARY", false) => {
                format!("The loader loads that library too, if it finds it. {ADD}")
            }
            // The crash was seen with glibc 2.41, 2.43 and 2.44. Linkers write such an entry only in
            // a library.
            ("DT_FILTER", true) => format!(
                "{again} does not start without that library, and the loader can crash if it finds \
                 it. Link the program without the entry"
            ),
            ("DT_AUXILIARY", true) => format!(
                "The loader can crash at the start of {again} if it finds that library. Link the \
                 program without the entry"
            ),
            _ => format!(
                "At the start of {again}, the loader of glibc 2.32 or later loads that as an audit \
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
