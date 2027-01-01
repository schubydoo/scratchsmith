//! ELF hardening checks (PIE/RELRO/NX/canary/fortify) read through [`crate::elf`].
//!
//! Each property is derived from the exact ELF structure that encodes it.

use crate::elf::{Dynamic, Elf};
use anyhow::{bail, Context, Result};
use goblin::elf::{dynamic, header, program_header, section_header, Sym};
use std::path::Path;

/// A hardening weakness that can gate a build (`--fail-on`). Each variant fails when
/// the corresponding mitigation is missing (or, for `partial-relro`, not full).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[non_exhaustive] // may gain hardening gates in a minor; not a stable exhaustive library API
pub enum Gate {
    NoPie,
    NoRelro,
    PartialRelro,
    NoNx,
    NoCanary,
    NoFortify,
}

/// RELRO protects the GOT: `Partial` marks the relocations read-only after load,
/// `Full` also resolves them eagerly (`BIND_NOW`) so the GOT itself is read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")] // as the text report and the `--fail-on` values spell it
pub enum Relro {
    Full,
    Partial,
    None,
}

impl Relro {
    /// The name the text report prints; the JSON value matches it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Relro::Full => "full",
            Relro::Partial => "partial",
            Relro::None => "none",
        }
    }
}

/// A binary's exploit-mitigation posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[allow(clippy::struct_excessive_bools)] // each field is part of the `--format json` contract
pub struct Hardening {
    /// Position-independent executable (ASLR for the main image).
    pub pie: bool,
    pub relro: Relro,
    /// Non-executable stack.
    pub nx: bool,
    /// Stack-smashing protector present.
    pub canary: bool,
    /// `_FORTIFY_SOURCE` buffer-overflow checks present.
    pub fortify: bool,
}

/// Analyze the hardening posture of the ELF at `path`.
///
/// # Errors
///
/// Fails if the file cannot be read, is not an ELF, or the loader can read it in another way.
pub fn analyze(path: &Path) -> Result<Hardening> {
    Ok(analyze_read(path, &read(path)?)?.0)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    crate::resolver::read_elf(path)
        .with_context(|| format!("reading {}", crate::display::printable(path)))
}

// The two `postures` of the file, and whether it is static. `path` only names it in the error.
fn analyze_read(path: &Path, bytes: &[u8]) -> Result<(Hardening, Hardening, bool)> {
    let elf = Elf::parse(bytes)
        .with_context(|| format!("parsing {}", crate::display::printable(path)))?;
    if let Some(why) = loads_in_another_way(&elf, bytes) {
        bail!(
            "cannot judge the hardening of {}: {why}",
            crate::display::printable(path)
        );
    }
    let (hardening, next) = postures(&elf);
    // One linked with `--no-dynamic-linker` names no loader either, but takes symbols from libraries.
    let mut entries = elf.dynamic.iter().flat_map(Dynamic::entries);
    let needs_library = entries.any(|entry| entry.d_tag == dynamic::DT_NEEDED);
    Ok((hardening, next, is_static(&elf) && !needs_library))
}

// The posture, and the one that 3.0 will report.
fn postures(elf: &Elf) -> (Hardening, Hardening) {
    let hardening = analyze_elf(elf);
    let next = Hardening {
        relro: if is_static_without_glibc(elf) {
            Relro::None
        } else {
            hardening.relro
        },
        canary: has_dynsym(elf, |symbol, name| is_import(symbol) && is_canary(name)),
        fortify: has_dynsym(elf, |symbol, name| is_import(symbol) && is_fortified(name)),
        ..hardening
    };
    (hardening, next)
}

fn has_loader(elf: &Elf) -> bool {
    let mut headers = elf.program_headers.iter();
    headers.any(|ph| ph.p_type == program_header::PT_INTERP)
}

fn has_pie_flag(elf: &Elf) -> bool {
    let flags_1 = elf.dynamic.as_ref().map_or(0, |d| d.info.flags_1);
    elf.header.e_type == header::ET_DYN && flags_1 & dynamic::DF_1_PIE != 0
}

/// Whether this is a program with no loader. Most shared libraries have none either, and no `DF_1_PIE`. A
/// static PIE of a linker that does not set the flag reads as a library.
fn is_static(elf: &Elf) -> bool {
    !has_loader(elf) && (elf.header.e_type == header::ET_EXEC || has_pie_flag(elf))
}

/// Whether this is a program with no loader, whose own start code would have to protect the RELRO
/// range, and it has neither note of the start code that does: glibc's ABI tag (glibc protects it
/// since 2.31, which the note does not tell) or Android's. musl's start code does not. The loader of
/// a shared library protects it.
fn is_static_without_glibc(elf: &Elf) -> bool {
    const ABI_TAG: u64 = 1; // Android's note has the same type
    let protects = |(name, kind): (&[u8], _)| {
        kind == ABI_TAG && matches!(name, b"GNU\0" | b"Android\0" | b"LinuxBionic\0")
    };
    is_static(elf) && !elf.notes().any(protects)
}

/// Why the kernel or a loader could read the file in another way than `Elf` does, if one could.
pub(crate) fn loads_in_another_way(elf: &Elf, bytes: &[u8]) -> Option<String> {
    if loads_by_another_layout((elf.is_64, elf.little_endian), bytes) {
        return Some(format!(
            "its first bytes declare a {}-bit {}-endian ELF, but a kernel can load it by another \
             layout. Strip it if it is a genuine file of 12 GiB or more",
            if elf.is_64 { 64 } else { 32 },
            if elf.little_endian { "little" } else { "big" },
        ));
    }
    if let Some(entry) = elf.ambiguous_entry(bytes) {
        return Some(format!(
            "it has more than one {entry} program header, and they differ"
        ));
    }
    if let Some(path) = elf.unreadable_interpreter(bytes) {
        // A kernel takes no path of more than 4096 bytes, so a longer one is not worth its lines.
        let path = &path[..path.len().min(4096)];
        let path = crate::display::escape_for_display(&String::from_utf8_lossy(path));
        return Some(format!(
            "its loader path (PT_INTERP) `{path}` is not UTF-8. Link it with another path"
        ));
    }
    elf.tables_differ(bytes)
}

/// Analyze hardening from in-memory ELF bytes; `None` if the bytes are not a parseable ELF, or
/// the loader can read them in another way. A byte-level entry point for fuzzing.
#[must_use]
pub fn hardening_from_bytes(bytes: &[u8]) -> Option<Hardening> {
    Some(postures_from_bytes(bytes)?.0)
}

/// As [`hardening_from_bytes`], with the posture that 3.0 will report after it.
#[must_use]
pub fn postures_from_bytes(bytes: &[u8]) -> Option<(Hardening, Hardening)> {
    let elf = Elf::parse(bytes).ok()?;
    loads_in_another_way(&elf, bytes)
        .is_none()
        .then(|| postures(&elf))
}

/// Whether a kernel could load the file by a layout other than the declared one, which is the one
/// `Elf` reads. A layout is (64-bit, little-endian). A kernel need not read `EI_CLASS` and
/// `EI_DATA`, and on x86 and arm64 it does not. `e_machine` is left out on purpose: an x32 program
/// is a true 32-bit `EM_X86_64` file, and without it the check covers every architecture.
fn loads_by_another_layout(declared: (bool, bool), bytes: &[u8]) -> bool {
    [(true, true), (true, false), (false, true), (false, false)]
        .into_iter()
        .any(|layout| layout != declared && loads_as(layout, bytes).unwrap_or(false))
}

/// Whether the header fields fit this layout, and the program header table lies inside the file
/// and holds a `PT_INTERP`, or a `PT_LOAD` with an address or a size in memory. `None` if a header
/// lies outside the file. The fields alone are not enough: in a 64-bit file over 4 GiB, `e_shoff`
/// can hold the 32-bit `e_phentsize` and `e_phnum`. A known limit: a genuine little-endian
/// 64-bit file is refused if bits 16 to 31 of `e_shoff` are 0x20 and that table reaches a counted
/// entry. That takes an `e_shoff` of about 12 GiB if `PT_INTERP` is the first program header, and
/// about 40 GiB in the usual order. A big-endian one can meet it from about 128 GiB, if bits 32 to
/// 47 are 0x20.
///
/// A table with neither entry can still start a process. No byte of the file is mapped, so none
/// of its code runs, and lint does not count it.
fn loads_as((is_64, little_endian): (bool, bool), bytes: &[u8]) -> Option<bool> {
    let int = |at: usize, len: usize| {
        let raw = bytes.get(at..at.checked_add(len)?)?;
        let push = |n: u64, b: &u8| n << 8 | u64::from(*b);
        Some(if little_endian {
            raw.iter().rev().fold(0, push)
        } else {
            raw.iter().fold(0, push)
        })
    };
    // Where e_phoff, e_phentsize and the fields of a program header are, and the size of a word.
    let (phoff, phentsize, size, word) = if is_64 {
        (32, 54, 56, 8)
    } else {
        (28, 42, 32, 4)
    };
    let e_type = int(16, 2)?;
    if e_type != u64::from(header::ET_EXEC) && e_type != u64::from(header::ET_DYN)
        || int(phentsize, 2)? != size as u64
    {
        return Some(false);
    }
    let phnum = usize::try_from(int(phentsize + 2, 2)?).ok()?;
    let table = usize::try_from(int(phoff, word)?).ok()?;
    bytes.get(table..table.checked_add(phnum * size)?)?;
    let mut loads = false;
    for at in (0..phnum).map(|i| table + i * size) {
        // p_offset, p_vaddr, p_paddr, p_filesz, p_memsz follow each other in both classes.
        let field = |i: usize| int(at + word + i * word, word);
        loads |= match u32::try_from(int(at, 4)?).ok()? {
            // The interpreter runs with the stack that this file's PT_GNU_STACK asks for.
            program_header::PT_INTERP => true,
            // With no size, the kernel can still map from the start of the address's page. The
            // size of a page differs between kernels, so any address counts.
            program_header::PT_LOAD => field(4)? != 0 || field(1)? != 0,
            _ => false,
        };
    }
    Some(loads)
}

fn analyze_elf(elf: &Elf) -> Hardening {
    let flags = elf.dynamic.as_ref().map_or(0, |d| d.info.flags);
    let flags_1 = elf.dynamic.as_ref().map_or(0, |d| d.info.flags_1);

    // PIE: an ET_DYN program. A shared library is ET_DYN too, and only newer linkers set DF_1_PIE. A
    // linker writes DT_DEBUG for a program and not for a library, and a library that starts as a
    // program, such as libc.so.6, has a PT_INTERP too. So without the flag, a PIE has both.
    let has = |tag| {
        let mut entries = elf.dynamic.iter().flat_map(Dynamic::entries);
        entries.any(|entry| entry.d_tag == tag)
    };
    let pie = has_pie_flag(elf)
        || elf.header.e_type == header::ET_DYN && has_loader(elf) && has(dynamic::DT_DEBUG);

    // RELRO: the loader makes the pages of the PT_GNU_RELRO segment read-only after it relocates
    // them; BIND_NOW upgrades that to full RELRO by resolving the GOT eagerly. glibc and musl keep
    // the last of several entries.
    let has_relro = elf
        .program_headers
        .iter()
        .rfind(|ph| ph.p_type == program_header::PT_GNU_RELRO)
        .is_some_and(|ph| protects_a_page(elf.is_64, ph.p_vaddr, ph.p_memsz));
    // glibc looks only for the DT_BIND_NOW entry, whose value linkers leave at 0.
    let bind_now = flags & dynamic::DF_BIND_NOW != 0
        || flags_1 & dynamic::DF_1_NOW != 0
        || has(dynamic::DT_BIND_NOW);
    let relro = match (has_relro, bind_now) {
        (true, true) => Relro::Full,
        (true, false) => Relro::Partial,
        (false, _) => Relro::None,
    };

    // NX: the PT_GNU_STACK segment's flags tell whether the stack is executable. No
    // such segment means the old executable-stack default, i.e. NX off. The kernel and ld.so
    // honour the last of several, so NX holds only when none of them carries PF_X.
    let mut stacks = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == program_header::PT_GNU_STACK)
        .peekable();
    let nx = stacks.peek().is_some() && stacks.all(|ph| ph.p_flags & program_header::PF_X == 0);

    // Also a symbol that the file defines itself, until 3.0 (TASK-822).
    let canary = has_dynsym(elf, |_, name| is_canary(name));
    let fortify = has_dynsym(elf, |_, name| is_fortified(name));

    Hardening {
        pie,
        relro,
        nx,
        canary,
        fortify,
    }
}

/// Whether a loader protects any page of a `PT_GNU_RELRO` range. glibc and musl round both ends down
/// to a page and skip an empty range. 4 KiB is the smallest page of the kernels that run these
/// files: a range that is empty with it is empty with any larger page. The reverse does not hold,
/// so an arm64 file linked for 4 KiB pages counts, though a kernel with 64 KiB pages may protect
/// none of it. The end wraps around at the word size of the file's class, as in the loaders. In the
/// page of the start, it leaves an empty range. Below that page, `mprotect` fails and the program
/// does not start.
fn protects_a_page(is_64: bool, vaddr: u64, memsz: u64) -> bool {
    const PAGE: u64 = 4096;
    let word = if is_64 { u64::MAX } else { u32::MAX.into() };
    vaddr / PAGE < (vaddr.wrapping_add(memsz) & word) / PAGE
}

impl Hardening {
    /// Which of the requested gates this binary violates.
    #[must_use]
    pub fn violations(&self, gates: &[Gate]) -> Vec<Gate> {
        gates
            .iter()
            .copied()
            .filter(|g| self.violates(*g))
            .collect()
    }

    fn violates(self, gate: Gate) -> bool {
        match gate {
            Gate::NoPie => !self.pie,
            Gate::NoRelro => self.relro == Relro::None,
            Gate::PartialRelro => self.relro != Relro::Full,
            Gate::NoNx => !self.nx,
            Gate::NoCanary => !self.canary,
            Gate::NoFortify => !self.fortify,
        }
    }
}

fn gate_name(gate: Gate) -> String {
    use clap::ValueEnum;
    // `to_possible_value` returns None only for a `#[value(skip)]` variant, and Gate has none:
    // every variant IS the --fail-on surface. An empty fallback would report "hardening gate
    // failed:" with no gate named, which is the one thing the message exists to say.
    gate.to_possible_value()
        .expect("every Gate variant is a clap value")
        .get_name()
        .to_string()
}

fn has_dynsym(elf: &Elf, pred: impl Fn(&Sym, &[u8]) -> bool) -> bool {
    elf.symbols().any(|(symbol, name)| pred(&symbol, name))
}

// Whether the file takes the symbol from a library, and does not define it.
fn is_import(symbol: &Sym) -> bool {
    symbol.st_shndx == section_header::SHN_UNDEF as usize
}

fn is_canary(name: &[u8]) -> bool {
    name == b"__stack_chk_fail" || name == b"__stack_chk_guard"
}

// Fortified libc wrappers are named `*_chk` (e.g. __printf_chk, __memcpy_chk).
fn is_fortified(name: &[u8]) -> bool {
    name.ends_with(b"_chk")
}

impl std::fmt::Display for Hardening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_rows(*self, (true, true), f)
    }
}

// The text report. musl's fortify-headers check in inline code and leave no `*_chk` symbol,
// so for a musl binary the fortify row says it cannot tell, not "no". Only a static program has a canary
// that cannot be read, and no fortify either.
fn write_rows(
    h: Hardening,
    (canary_detectable, fortify_detectable): (bool, bool),
    f: &mut impl std::fmt::Write,
) -> std::fmt::Result {
    const STATIC: &str = "unknown (a static program takes no symbol from a library)";
    let yn = |b: bool| if b { "yes" } else { "no" };
    let canary = if canary_detectable {
        yn(h.canary)
    } else {
        STATIC
    };
    let fortify = match (canary_detectable, fortify_detectable) {
        (_, true) => yn(h.fortify),
        (true, false) => "unknown (musl's fortify-headers leave no symbol)",
        (false, false) => STATIC,
    };
    writeln!(f, "  PIE:     {}", yn(h.pie))?;
    writeln!(f, "  RELRO:   {}", h.relro.as_str())?;
    writeln!(f, "  NX:      {}", yn(h.nx))?;
    writeln!(f, "  Canary:  {canary}")?;
    write!(f, "  Fortify: {fortify}")
}

/// Analyze the binary into the hardening report (the `lint` subcommand). The caller prints
/// it, then calls [`check_gates`], so a failing gate still leaves the whole report on stdout.
/// `no-fortify` cannot be checked on a musl binary, so without a `*_chk` symbol the report counts
/// it as a violation there, as in 2.2.0, and `check_gates` fails on it. The same goes for `no-canary`
/// and `no-fortify` on a static program. This prints a warning that says why.
///
/// # Errors
///
/// Fails if [`analyze`] would. A failing gate is not an error here.
pub fn run(binary: &Path, gates: &[Gate]) -> Result<crate::report::LintReport> {
    // One read feeds both verdicts, so a file swapped mid-run cannot mix them.
    let bytes = read(binary)?;
    let (hardening, next, is_static) = analyze_read(binary, &bytes)?;
    // The libc only decides whether fortify can be read. A file that parses and that the
    // resolver cannot classify keeps the glibc report, as before. The resolver parses again,
    // so its copy limits still apply.
    let libc = crate::resolver::parse_elf_info(&bytes)
        .ok()
        .and_then(|info| info.uses_libc());
    let report = report(binary, hardening, is_static, libc, gates);
    let next: Vec<String> = next.violations(gates).into_iter().map(gate_name).collect();
    let mut turned = report.fail_on.clone();
    turned.retain(|gate| next.contains(gate) && !report.violations.contains(gate));
    let musl_passes =
        !is_static && !report.fortify_detectable && turned.contains(&gate_name(Gate::NoFortify));
    if is_static {
        let of_symbols = [Gate::NoCanary, Gate::NoFortify].map(gate_name);
        let mut failed = report.violations.clone();
        failed.retain(|gate| of_symbols.contains(gate));
        if !failed.is_empty() {
            let failed = failed.join(" and ");
            crate::stderr::line(format_args!(
                "warning: --fail-on {failed} cannot be checked for {}: it is a static program, which \
                 takes no symbol from a library, so the gate fails with or without the protection. \
                 Drop {failed} for static programs.",
                crate::display::printable(binary)
            ));
        }
    } else if !report.fortify_detectable && report.violations.contains(&gate_name(Gate::NoFortify))
    {
        // A musl binary with no `*_chk` symbol fails, fortified or not. It kept 2.2.0's exit `1`,
        // since a usage error would change an exit code in a minor.
        crate::stderr::line(format_args!(
            "warning: --fail-on no-fortify cannot be checked for {}: it uses musl, and musl's \
             fortify-headers leave no symbol to find, so the gate always fails. Drop no-fortify \
             for musl binaries.",
            crate::display::printable(binary)
        ));
    }
    let of_relro = [Gate::NoRelro, Gate::PartialRelro].map(gate_name);
    let (relro, turned): (Vec<_>, Vec<_>) =
        turned.into_iter().partition(|gate| of_relro.contains(gate));
    if !relro.is_empty() {
        crate::stderr::line(format_args!(
            "warning: {} passes --fail-on {}, but it is a static program without glibc, such as a \
             musl one, which seldom protects its RELRO range. This is deprecated, and 3.0 will report \
             no RELRO for it, so the gate will fail. Drop the gate, or link the program dynamically, \
             or statically with glibc 2.31 or later. For partial-relro, also link with -z now, and a \
             static program as a static PIE",
            crate::display::printable(binary),
            relro.join(" and "),
        ));
    }
    if !turned.is_empty() {
        let mut advice = Vec::new();
        if is_static {
            advice.push("Drop the gate for static programs, which it cannot check");
        } else if !musl_passes || turned.len() > 1 {
            advice.push(
                "Rename or remove that symbol and build with the protection, or drop the gate",
            );
        }
        if musl_passes {
            advice.push("Drop no-fortify for musl binaries, which it cannot check");
        }
        crate::stderr::line(format_args!(
            "warning: {} passes --fail-on {} only through a symbol that it defines itself. This is \
             deprecated, and 3.0 will count only a symbol that it takes from a library, so the gate \
             will fail. {}",
            crate::display::printable(binary),
            turned.join(" and "),
            advice.join(". ")
        ));
    }
    Ok(report)
}

/// Fail (non-zero) if the report violates any `--fail-on` gate, naming the offending checks.
/// Without a gate, this always succeeds: lint only reports.
///
/// # Errors
///
/// Fails if the report lists a violation.
pub fn check_gates(report: &crate::report::LintReport) -> Result<()> {
    if !report.violations.is_empty() {
        bail!("hardening gate failed: {}", report.violations.join(", "));
    }
    Ok(())
}

// `detectable`: whether canary and fortify could be read.
pub(crate) fn text(hardening: Hardening, detectable: (bool, bool)) -> String {
    let mut out = String::new();
    write_rows(hardening, detectable, &mut out).expect("writing to a String cannot fail");
    out
}

// A gate given twice is asked for once, so the report lists it once, in the order first given.
fn report(
    binary: &Path,
    hardening: Hardening,
    is_static: bool,
    libc: Option<crate::resolver::Libc>,
    gates: &[Gate],
) -> crate::report::LintReport {
    let mut asked: Vec<Gate> = Vec::new();
    for gate in gates {
        if !asked.contains(gate) {
            asked.push(*gate);
        }
    }
    crate::report::LintReport {
        binary: binary.to_string_lossy().into_owned(),
        hardening,
        violations: hardening
            .violations(&asked)
            .into_iter()
            .map(gate_name)
            .collect(),
        fail_on: asked.into_iter().map(gate_name).collect(),
        libc,
        canary_detectable: !is_static,
        fortify_detectable: !is_static && libc != Some(crate::resolver::Libc::Musl),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::TextReport;
    use crate::test_support::required;

    fn strong() -> Hardening {
        Hardening {
            pie: true,
            relro: Relro::Full,
            nx: true,
            canary: true,
            fortify: true,
        }
    }

    #[test]
    fn the_report_lists_each_gate_once_in_the_order_given() {
        let weak = Hardening {
            fortify: false,
            relro: Relro::Partial,
            ..strong()
        };
        let gates = [
            Gate::NoFortify,
            Gate::NoPie,
            Gate::NoFortify,
            Gate::PartialRelro,
            Gate::NoPie,
        ];
        let r = report(
            Path::new("./app"),
            weak,
            false,
            Some(crate::resolver::Libc::Glibc),
            &gates,
        );
        assert_eq!(r.binary, "./app");
        assert_eq!(r.fail_on, ["no-fortify", "no-pie", "partial-relro"]);
        assert_eq!(r.violations, ["no-fortify", "partial-relro"]);
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["hardening"]["relro"], "partial");
        let none = report(Path::new("./app"), strong(), false, None, &[]);
        assert!(none.fail_on.is_empty() && none.violations.is_empty());
        for (relro, name) in [(Relro::Full, "full"), (Relro::None, "none")] {
            assert_eq!(serde_json::to_value(relro).unwrap(), name);
        }
        // The text report's names are the JSON values.
        for relro in [Relro::Full, Relro::Partial, Relro::None] {
            assert_eq!(serde_json::to_value(relro).unwrap(), relro.as_str());
        }
    }

    #[test]
    fn each_gate_flags_its_own_weakness() {
        // A binary weak on NX/canary/fortify with only partial RELRO: every matching gate fires.
        let weak = Hardening {
            pie: true,
            relro: Relro::Partial,
            nx: false,
            canary: false,
            fortify: false,
        };
        let gates = [
            Gate::NoNx,
            Gate::NoCanary,
            Gate::NoFortify,
            Gate::PartialRelro,
        ];
        assert_eq!(weak.violations(&gates), gates.to_vec());
        // A strong binary violates none of them.
        assert_eq!(strong().violations(&gates), [] as [Gate; 0]);
    }

    #[test]
    fn no_pie_gate_fires_only_without_pie() {
        let no_pie = Hardening {
            pie: false,
            ..strong()
        };
        assert_eq!(no_pie.violations(&[Gate::NoPie]), vec![Gate::NoPie]);
        assert_eq!(strong().violations(&[Gate::NoPie]), [] as [Gate; 0]);
    }

    #[test]
    fn display_renders_partial_relro_and_flags() {
        let partial = Hardening {
            pie: false,
            relro: Relro::Partial,
            nx: true,
            canary: false,
            fortify: true,
        };
        let out = partial.to_string();
        assert!(out.contains("RELRO:   partial"), "{out}");
        assert!(out.contains("PIE:     no"), "{out}");
        assert!(out.contains("NX:      yes"), "{out}");
        assert!(out.contains("Canary:  no"), "{out}");
        assert!(out.contains("Fortify: yes"), "{out}");
    }

    #[test]
    fn the_text_report_is_exactly_five_rows() {
        let glibc = Hardening {
            pie: false,
            relro: Relro::Partial,
            nx: true,
            canary: false,
            fortify: true,
        };
        assert_eq!(
            text(glibc, (true, true)),
            "  PIE:     no\n  RELRO:   partial\n  NX:      yes\n  Canary:  no\n  Fortify: yes"
        );
        let musl = Hardening {
            relro: Relro::None,
            fortify: false,
            ..strong()
        };
        assert_eq!(
            text(musl, (true, false)),
            "  PIE:     yes\n  RELRO:   none\n  NX:      yes\n  Canary:  yes\n  \
             Fortify: unknown (musl's fortify-headers leave no symbol)"
        );
        // Also with a symbol of its own.
        assert_eq!(
            text(strong(), (false, false)),
            "  PIE:     yes\n  RELRO:   full\n  NX:      yes\n  \
             Canary:  unknown (a static program takes no symbol from a library)\n  \
             Fortify: unknown (a static program takes no symbol from a library)"
        );
    }

    #[test]
    fn nx_needs_every_gnu_stack_entry_to_lack_pf_x() {
        // A second PT_GNU_STACK with PF_X: the kernel honours the last one, so reading only
        // the first would report NX for a binary that runs with an executable stack.
        let id = std::fs::read("/usr/bin/id").ok();
        let mut bytes = required!(id, "no /usr/bin/id to build the ELF from");
        assert!(
            hardening_from_bytes(&bytes).is_some_and(|h| h.nx),
            "/usr/bin/id has NX"
        );
        let elf = Elf::parse(&bytes).unwrap();
        let phoff = usize::try_from(elf.header.e_phoff).unwrap();
        let phentsize = usize::from(elf.header.e_phentsize);
        let types: Vec<u32> = elf.program_headers.iter().map(|ph| ph.p_type).collect();
        let stack = types
            .iter()
            .position(|&t| t == program_header::PT_GNU_STACK);
        let note = types.iter().position(|&t| t == program_header::PT_NOTE);
        let pair = stack.zip(note).filter(|_| elf.is_64 && elf.little_endian);
        let why = "/usr/bin/id is not a 64-bit little-endian ELF with PT_GNU_STACK and PT_NOTE";
        let (stack, note) = required!(pair, why);
        // Turn the PT_NOTE into a second PT_GNU_STACK. Whichever of the two comes later
        // carries PF_X, and the earlier one does not.
        let rw = program_header::PF_R | program_header::PF_W;
        let (first, last) = if note < stack {
            (note, stack)
        } else {
            (stack, note)
        };
        let set = |bytes: &mut [u8], at: usize, flags: u32| {
            let entry = phoff + at * phentsize;
            bytes[entry..entry + 4].copy_from_slice(&program_header::PT_GNU_STACK.to_le_bytes());
            bytes[entry + 4..entry + 8].copy_from_slice(&flags.to_le_bytes());
        };
        set(&mut bytes, first, rw);
        set(&mut bytes, last, rw | program_header::PF_X);
        let h = hardening_from_bytes(&bytes).expect("still an ELF");
        assert!(!h.nx, "the last PT_GNU_STACK makes the stack executable");
        // The other order too: an executable entry before a clean one still fails NX.
        set(&mut bytes, first, rw | program_header::PF_X);
        set(&mut bytes, last, rw);
        assert!(!hardening_from_bytes(&bytes).unwrap().nx);
    }

    // An ELF whose only program headers are PT_GNU_RELRO entries of these (p_vaddr, p_memsz).
    fn with_relro((is_64, little): (bool, bool), entries: &[(u64, u64)]) -> Vec<u8> {
        let (ehsize, size, word) = if is_64 { (64, 56, 8) } else { (52, 32, 4) };
        let mut b = vec![0u8; ehsize + entries.len() * size];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if is_64 { 2 } else { 1 };
        b[5] = if little { 1 } else { 2 };
        b[6] = 1;
        let mut put = |at: usize, len: usize, v: u64| {
            let (le, be) = (v.to_le_bytes(), v.to_be_bytes());
            b[at..at + len].copy_from_slice(if little { &le[..len] } else { &be[8 - len..] });
        };
        put(16, 2, 3); // ET_DYN
        put(24 + word, word, ehsize as u64); // e_phoff
        put(if is_64 { 54 } else { 42 }, 2, size as u64); // e_phentsize
        put(if is_64 { 56 } else { 44 }, 2, entries.len() as u64); // e_phnum
        for (i, (vaddr, memsz)) in entries.iter().enumerate() {
            let at = ehsize + i * size;
            put(at, 4, u64::from(program_header::PT_GNU_RELRO));
            put(at + 2 * word, word, *vaddr);
            put(at + 5 * word, word, *memsz);
        }
        b
    }

    #[test]
    fn relro_needs_a_page_that_the_loader_protects() {
        let relro = |layout, entries: &[(u64, u64)]| {
            hardening_from_bytes(&with_relro(layout, entries))
                .expect("an ELF")
                .relro
        };
        let page = (0x3000, 0x1000);
        let empty = (0x3000, 0);
        for (entries, want) in [
            (&[page][..], Relro::Partial),
            // The range that GNU ld writes: it starts inside a page and ends at a page.
            (&[(0x3dd0, 0x230)], Relro::Partial),
            (&[empty], Relro::None),
            (&[(0x3dd0, 0)], Relro::None),
            (&[(0x3000, 0xfff)], Relro::None),
            (&[(0x3010, 0x40)], Relro::None),
            // An end that wraps around, to an earlier page and to the page of the start.
            (&[(0x3000, u64::MAX - 0x1000)], Relro::None),
            (&[(0x3010, u64::MAX - 0xf)], Relro::None),
            // The last entry counts, in both orders.
            (&[page, empty], Relro::None),
            (&[empty, page], Relro::Partial),
        ] {
            assert_eq!(relro((true, true), entries), want, "{entries:x?}");
        }
        // The fields lie elsewhere in the other layouts.
        for layout in [(true, false), (false, true), (false, false)] {
            assert_eq!(relro(layout, &[page]), Relro::Partial, "{layout:?}");
            assert_eq!(relro(layout, &[empty]), Relro::None, "{layout:?}");
        }
        // A 32-bit end wraps around at 32 bits. The same range is a real one in a 64-bit file.
        let wraps = (0x3010, 0xffff_fff0);
        for (layout, want) in [
            ((false, true), Relro::None),
            ((false, false), Relro::None),
            ((true, true), Relro::Partial),
        ] {
            assert_eq!(relro(layout, &[wraps]), want, "{layout:?}");
        }
    }

    #[test]
    fn the_notes_of_each_layout_tell_glibc_from_musl() {
        for (is_64, little) in [(true, true), (true, false), (false, true), (false, false)] {
            let (table, word) = if is_64 { (64, 8) } else { (52, 4) };
            let next = |kind: u64| {
                // The first of the two entries becomes a PT_NOTE of a note that has this type.
                let mut b = with_relro((is_64, little), &[(0, 0), (0x3000, 0x1000)]);
                let end = b.len();
                b.resize(end + 32, 0);
                b[end + 12..][..4].copy_from_slice(b"GNU\0");
                for (at, len, v) in [
                    (16, 2, 2), // ET_EXEC
                    (table, 4, u64::from(program_header::PT_NOTE)),
                    (table + word, word, end as u64),
                    (table + 4 * word, word, 32),
                    (end, 4, 4),
                    (end + 4, 4, 16),
                    (end + 8, 4, kind),
                ] {
                    let (le, be) = (v.to_le_bytes(), v.to_be_bytes());
                    b[at..at + len].copy_from_slice(if little {
                        &le[..len]
                    } else {
                        &be[8 - len..]
                    });
                }
                let (now, next, _) = analyze_read(Path::new("app"), &b).unwrap();
                assert_eq!(now.relro, Relro::Partial);
                next.relro
            };
            assert_eq!(next(1), Relro::Partial, "{is_64} {little}");
            assert_eq!(next(3), Relro::None, "{is_64} {little}");
        }
    }

    #[test]
    fn hardening_from_bytes_parses_an_elf_and_rejects_junk() {
        // Junk bytes never panic; they return None (this is the fuzzed entry point).
        assert!(hardening_from_bytes(b"definitely not an ELF").is_none());
        // A real dynamic ELF from the host exercises the Some path.
        let bytes = required!(std::fs::read("/usr/bin/id").ok(), "no /usr/bin/id to parse");
        assert!(hardening_from_bytes(&bytes).is_some());
    }

    // The headers of the smallest file that loads by one layout: one PT_LOAD of the whole file.
    fn loadable((is_64, little): (bool, bool), vaddr: u64) -> Vec<u8> {
        let (ehsize, size, word) = if is_64 { (64, 56, 8) } else { (52, 32, 4) };
        let mut b = vec![0u8; ehsize + size];
        let len = b.len() as u64;
        let mut put = |at: usize, len: usize, v: u64| {
            let (le, be) = (v.to_le_bytes(), v.to_be_bytes());
            b[at..at + len].copy_from_slice(if little { &le[..len] } else { &be[8 - len..] });
        };
        put(16, 2, 2); // ET_EXEC
        put(24 + word, word, ehsize as u64); // e_phoff
        put(if is_64 { 54 } else { 42 }, 2, size as u64); // e_phentsize
        put(if is_64 { 56 } else { 44 }, 2, 1); // e_phnum
        put(ehsize, 4, 1); // PT_LOAD
        put(ehsize + if is_64 { 4 } else { 24 }, 4, 5); // p_flags
        for (i, v) in [0, vaddr, vaddr, len, len].into_iter().enumerate() {
            put(ehsize + word + i * word, word, v);
        }
        b
    }

    #[test]
    fn only_a_layout_that_is_not_declared_counts() {
        let layouts = [(true, true), (true, false), (false, true), (false, false)];
        for declared in layouts {
            for loads in layouts {
                let another = loads_by_another_layout(declared, &loadable(loads, 0x40_0000));
                assert_eq!(
                    another,
                    declared != loads,
                    "{declared:?}, loads as {loads:?}"
                );
            }
        }
    }

    #[test]
    fn a_layout_that_maps_nothing_of_the_file_does_not_count() {
        // Declared 64-bit, with 32-bit headers that each fail one condition.
        for (what, at, value) in [
            ("e_type", 16, 1),
            ("e_phoff past the end", 28, 53),
            ("e_phentsize", 42, 56),
            ("e_phnum", 44, 0),
            ("neither a PT_LOAD nor a PT_INTERP", 52, 4),
        ] {
            let mut b = loadable((false, true), 0x40_0000);
            b[at] = value;
            assert!(!loads_by_another_layout((true, true), &b), "{what}");
        }
    }

    #[test]
    fn an_interpreter_counts_in_each_layout() {
        for (is_64, little) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut b = loadable((is_64, little), 0);
            // The low byte of p_type, in the first program header.
            b[if is_64 { 64 } else { 52 } + if little { 0 } else { 3 }] = 3;
            assert!(
                loads_by_another_layout((!is_64, little), &b),
                "{is_64} {little}"
            );
        }
    }

    #[test]
    fn a_load_with_only_an_address_counts() {
        let mut b = loadable((false, true), 0x1000);
        b[68..76].fill(0); // p_filesz and p_memsz
        assert!(loads_by_another_layout((true, true), &b));
    }

    #[test]
    fn a_large_64_bit_file_loads_by_one_layout() {
        // Bits 16 to 31 of e_shoff are the 32-bit e_phentsize, and bits 32 to 47 its e_phnum. From
        // three entries on, that table reaches the PT_LOAD of a file with or without PIE.
        for vaddr in [0x40_0000, 0] {
            for phnum in 1..=3u64 {
                let mut b = loadable((true, true), vaddr);
                b[40..48].copy_from_slice(&(phnum << 32 | 0x20_8000).to_le_bytes());
                assert!(
                    !loads_by_another_layout((true, true), &b),
                    "{vaddr:#x} {phnum}"
                );
            }
        }
    }

    #[test]
    fn gates_flag_only_real_weaknesses() {
        let weak = Hardening {
            pie: false,
            relro: Relro::None,
            nx: false,
            canary: false,
            fortify: false,
        };
        assert_eq!(weak.violations(&[Gate::NoRelro]), vec![Gate::NoRelro]);
        assert_eq!(
            strong().violations(&[Gate::NoRelro, Gate::NoPie]),
            [] as [Gate; 0]
        );
    }

    #[test]
    fn partial_relro_gate_requires_full() {
        let partial = Hardening {
            relro: Relro::Partial,
            ..strong()
        };
        assert_eq!(
            partial.violations(&[Gate::PartialRelro]),
            vec![Gate::PartialRelro]
        );
        assert_eq!(strong().violations(&[Gate::PartialRelro]), [] as [Gate; 0]);
    }

    #[test]
    fn a_musl_binary_reports_fortify_as_unknown() {
        let musl = report(
            Path::new("./app"),
            Hardening {
                fortify: false,
                ..strong()
            },
            false,
            Some(crate::resolver::Libc::Musl),
            &[Gate::NoPie],
        );
        assert!(!musl.fortify_detectable);
        let json = serde_json::to_value(&musl).unwrap();
        assert_eq!(json["libc"], "musl");
        assert_eq!(json["fortify_detectable"], false);
        assert_eq!(json["hardening"]["fortify"], false);
        let out = musl.to_text();
        assert!(
            out.ends_with("\n  Fortify: unknown (musl's fortify-headers leave no symbol)"),
            "{out}"
        );
        assert!(out.contains("Canary:  yes"), "{out}");
        assert!(musl.canary_detectable);
        // A shared library can have no libc to name, and its reads stand.
        let library = report(Path::new("./lib"), strong(), false, None, &[]);
        assert!(library.canary_detectable && library.fortify_detectable);
        assert_eq!(
            serde_json::to_value(&library).unwrap()["libc"],
            serde_json::Value::Null
        );
        assert_eq!(library.to_text(), library.hardening.to_string());
    }

    // The facts that tell a PIE, a static program and a library apart, in each layout.
    #[test]
    fn a_pie_and_a_static_program_are_told_from_a_library() {
        const DT_FLAGS_1: u64 = 0x6fff_fffb;
        let pie = (DT_FLAGS_1, 0x0800_0000);
        let debug = (21, 0);
        let (exec, shared) = (2, 3);
        for (e_type, loader, entry, is_pie, is_static) in [
            (shared, true, Some(pie), true, false),
            // A PIE of a linker that does not set DF_1_PIE.
            (shared, true, Some(debug), true, false),
            // Such as libc.so.6, and an ordinary library.
            (shared, true, None, false, false),
            (shared, false, None, false, false),
            (shared, false, Some(debug), false, false),
            // DF_1_NOW alone.
            (shared, true, Some((DT_FLAGS_1, 1)), false, false),
            (shared, false, Some(pie), true, true),
            (exec, true, Some(debug), false, false),
            (exec, false, None, false, true),
        ] {
            for (is_64, little) in [(true, true), (true, false), (false, true), (false, false)] {
                let (table, size, word) = if is_64 { (64, 56, 8) } else { (52, 32, 4) };
                // The two entries become the PT_DYNAMIC and the PT_INTERP.
                let mut b = with_relro((is_64, little), &[(0, 0), (0, 0)]);
                let dynamic = b.len();
                let path = dynamic + 4 * word;
                b.resize(path, 0);
                b.extend(b"/lib/ld.so\0");
                let mut put = |at: usize, len: usize, v: u64| {
                    let (le, be) = (v.to_le_bytes(), v.to_be_bytes());
                    b[at..at + len].copy_from_slice(if little {
                        &le[..len]
                    } else {
                        &be[8 - len..]
                    });
                };
                put(16, 2, e_type);
                let loader_type = if loader { program_header::PT_INTERP } else { 0 };
                for (i, kind, at, len) in [
                    (0, program_header::PT_DYNAMIC, dynamic, 4 * word),
                    (1, loader_type, path, 11),
                ] {
                    let header = table + i * size;
                    put(header, 4, kind.into());
                    for field in [1, 2] {
                        put(header + field * word, word, at as u64); // p_offset, p_vaddr
                    }
                    put(header + 4 * word, word, len as u64); // p_filesz
                }
                let (tag, value) = entry.unwrap_or((0, 0));
                put(dynamic, word, tag);
                put(dynamic + word, word, value);
                let (now, _, found) = analyze_read(Path::new("app"), &b).unwrap();
                let what = format!("{e_type} {loader} {entry:x?} {is_64} {little}");
                assert_eq!((now.pie, found), (is_pie, is_static), "{what}");
            }
        }
    }

    #[test]
    fn gate_names_are_kebab_case() {
        assert_eq!(gate_name(Gate::NoRelro), "no-relro");
    }
}
