//! ELF hardening checks (PIE/RELRO/NX/canary/fortify) read from goblin.
//!
//! Each property is derived from the exact ELF structure that encodes it, so the
//! report matches what checksec-style tools show.

use anyhow::{bail, Context, Result};
use goblin::elf::{dynamic, header, program_header, Elf};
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
/// Fails if the file cannot be read, is not an ELF, or loads by another layout than its
/// identification bytes declare.
pub fn analyze(path: &Path) -> Result<Hardening> {
    analyze_read(path, &read(path)?)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", crate::display::printable(path)))
}

// `path` only names the file in the error.
fn analyze_read(path: &Path, bytes: &[u8]) -> Result<Hardening> {
    let elf = Elf::parse(bytes)
        .with_context(|| format!("parsing {}", crate::display::printable(path)))?;
    if loads_by_another_layout(&elf, bytes) {
        bail!(
            "cannot judge the hardening of {}: its first bytes declare a {}-bit {}-endian ELF, but \
             a kernel can load it by another layout",
            crate::display::printable(path),
            if elf.is_64 { 64 } else { 32 },
            if elf.little_endian { "little" } else { "big" },
        );
    }
    Ok(analyze_elf(&elf))
}

/// Analyze hardening from in-memory ELF bytes; `None` if the bytes are not a parseable ELF, or
/// load by another layout than they declare. A byte-level entry point for fuzzing.
#[must_use]
pub fn hardening_from_bytes(bytes: &[u8]) -> Option<Hardening> {
    let elf = Elf::parse(bytes).ok()?;
    (!loads_by_another_layout(&elf, bytes)).then(|| analyze_elf(&elf))
}

/// Whether a kernel could load the file by a layout (class and byte order) other than the one
/// goblin read. goblin takes the layout from `EI_CLASS` and `EI_DATA`. A kernel need not read
/// those bytes, and on x86 and arm64 it does not: it applies its own layout, and goes on if
/// `e_type`, `e_phentsize` and `e_phnum` hold up there. The machine cannot decide the class,
/// because an x32 program is a true 32-bit `EM_X86_64` file. No linker's output passes in two
/// layouts: the other class reads its two fields from the first program header or from the
/// section table's offset.
fn loads_by_another_layout(elf: &Elf, bytes: &[u8]) -> bool {
    let layouts = [(true, true), (true, false), (false, true), (false, false)];
    layouts
        .into_iter()
        .filter(|&layout| layout != (elf.is_64, elf.little_endian))
        .any(|(is_64, little_endian)| {
            let half = |at: usize| {
                let raw = [*bytes.get(at)?, *bytes.get(at + 1)?];
                Some(if little_endian {
                    u16::from_le_bytes(raw)
                } else {
                    u16::from_be_bytes(raw)
                })
            };
            // e_phnum follows e_phentsize in both classes.
            let (phentsize_at, phentsize) = if is_64 { (54, 56) } else { (42, 32) };
            matches!(half(16), Some(header::ET_EXEC | header::ET_DYN))
                && half(phentsize_at) == Some(phentsize)
                && half(phentsize_at + 2).is_some_and(|phnum| phnum > 0)
        })
}

fn analyze_elf(elf: &Elf) -> Hardening {
    let flags = elf.dynamic.as_ref().map_or(0, |d| d.info.flags);
    let flags_1 = elf.dynamic.as_ref().map_or(0, |d| d.info.flags_1);

    // PIE: an ET_DYN executable that declares DF_1_PIE. ET_DYN alone is ambiguous
    // (a shared library is also ET_DYN), so the flag is what distinguishes a PIE.
    let pie = elf.header.e_type == header::ET_DYN && flags_1 & dynamic::DF_1_PIE != 0;

    // RELRO: the PT_GNU_RELRO segment makes relocations read-only; BIND_NOW upgrades
    // that to full RELRO by resolving the GOT eagerly.
    let has_relro = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == program_header::PT_GNU_RELRO);
    let bind_now = flags & dynamic::DF_BIND_NOW != 0 || flags_1 & dynamic::DF_1_NOW != 0;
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

    let canary = has_dynsym(elf, |name| {
        name == "__stack_chk_fail" || name == "__stack_chk_guard"
    });
    // Fortified libc wrappers are named `*_chk` (e.g. __printf_chk, __memcpy_chk).
    let fortify = has_dynsym(elf, |name| name.ends_with("_chk"));

    Hardening {
        pie,
        relro,
        nx,
        canary,
        fortify,
    }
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

fn has_dynsym(elf: &Elf, pred: impl Fn(&str) -> bool) -> bool {
    elf.dynsyms
        .iter()
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
        .any(pred)
}

impl std::fmt::Display for Hardening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_rows(*self, true, f)
    }
}

// The text report. musl's fortify-headers check in inline code and leave no `*_chk` symbol,
// so for a musl binary the fortify row says it cannot tell, not "no".
fn write_rows(
    h: Hardening,
    fortify_detectable: bool,
    f: &mut impl std::fmt::Write,
) -> std::fmt::Result {
    let yn = |b: bool| if b { "yes" } else { "no" };
    let fortify = if fortify_detectable {
        yn(h.fortify)
    } else {
        "unknown (musl's fortify-headers leave no symbol)"
    };
    writeln!(f, "  PIE:     {}", yn(h.pie))?;
    writeln!(f, "  RELRO:   {}", h.relro.as_str())?;
    writeln!(f, "  NX:      {}", yn(h.nx))?;
    writeln!(f, "  Canary:  {}", yn(h.canary))?;
    write!(f, "  Fortify: {fortify}")
}

/// Analyze the binary into the hardening report (the `lint` subcommand). The caller prints
/// it, then calls [`check_gates`], so a failing gate still leaves the whole report on stdout.
/// `no-fortify` cannot be checked on a musl binary, so the report counts it as a violation
/// there, as in 2.2.0, and `check_gates` fails on it. This prints a warning that says why.
///
/// # Errors
///
/// Fails if [`analyze`] would. A failing gate is not an error here.
pub fn run(binary: &Path, gates: &[Gate]) -> Result<crate::report::LintReport> {
    // One read feeds both verdicts, so a file swapped mid-run cannot mix them.
    let bytes = read(binary)?;
    let hardening = analyze_read(binary, &bytes)?;
    // The libc only decides whether fortify can be read. A file goblin parses that the
    // resolver cannot classify keeps the glibc report, as before. The resolver parses again,
    // so its copy limits still apply.
    let libc = crate::resolver::parse_elf_info(&bytes)
        .ok()
        .and_then(|info| info.uses_libc());
    let report = report(binary, hardening, libc, gates);
    if !report.fortify_detectable && gates.contains(&Gate::NoFortify) {
        // The gate fails every musl binary, fortified or not. It kept 2.2.0's report and exit
        // `1` rather than become a usage error, which would change an exit code in a minor.
        crate::stderr::line(format_args!(
            "warning: --fail-on no-fortify cannot be checked for {}: it uses musl, and musl's \
             fortify-headers leave no symbol to find, so the gate always fails. Drop no-fortify \
             for musl binaries.",
            crate::display::printable(binary)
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

pub(crate) fn text(hardening: Hardening, fortify_detectable: bool) -> String {
    let mut out = String::new();
    write_rows(hardening, fortify_detectable, &mut out).expect("writing to a String cannot fail");
    out
}

// A gate given twice is asked for once, so the report lists it once, in the order first given.
fn report(
    binary: &Path,
    hardening: Hardening,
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
        fortify_detectable: libc != Some(crate::resolver::Libc::Musl),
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
            Some(crate::resolver::Libc::Glibc),
            &gates,
        );
        assert_eq!(r.binary, "./app");
        assert_eq!(r.fail_on, ["no-fortify", "no-pie", "partial-relro"]);
        assert_eq!(r.violations, ["no-fortify", "partial-relro"]);
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["hardening"]["relro"], "partial");
        let none = report(Path::new("./app"), strong(), None, &[]);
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
            text(glibc, true),
            "  PIE:     no\n  RELRO:   partial\n  NX:      yes\n  Canary:  no\n  Fortify: yes"
        );
        let musl = Hardening {
            relro: Relro::None,
            fortify: false,
            ..strong()
        };
        assert_eq!(
            text(musl, false),
            "  PIE:     yes\n  RELRO:   none\n  NX:      yes\n  Canary:  yes\n  \
             Fortify: unknown (musl's fortify-headers leave no symbol)"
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

    #[test]
    fn hardening_from_bytes_parses_an_elf_and_rejects_junk() {
        // Junk bytes never panic; they return None (this is the fuzzed entry point).
        assert!(hardening_from_bytes(b"definitely not an ELF").is_none());
        // A real dynamic ELF from the host exercises the Some path.
        let bytes = required!(std::fs::read("/usr/bin/id").ok(), "no /usr/bin/id to parse");
        assert!(hardening_from_bytes(&bytes).is_some());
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
        // A static binary has no libc to name, and its fortify read stands.
        let st = report(Path::new("./app"), strong(), None, &[]);
        assert!(st.fortify_detectable);
        assert_eq!(
            serde_json::to_value(&st).unwrap()["libc"],
            serde_json::Value::Null
        );
        assert_eq!(text(st.hardening, true), st.hardening.to_string());
    }

    #[test]
    fn gate_names_are_kebab_case() {
        assert_eq!(gate_name(Gate::NoRelro), "no-relro");
    }
}
