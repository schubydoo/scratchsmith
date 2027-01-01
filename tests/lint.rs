//! Verify the hardening analyzer against binaries compiled with known flags.
//! Skipped when no C compiler is available.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::lint::{analyze, Relro};
use std::path::Path;
use std::process::Command;
mod common;
use common::{cc, cc_available, skip_required, write_program};

fn compile(dir: &Path, name: &str, extra: &[&str]) -> std::path::PathBuf {
    let src = dir.join("m.c");
    // printf with a format string yields a __printf_chk under _FORTIFY_SOURCE.
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(void){printf(\"%d\\n\", 42);return 0;}",
    )
    .unwrap();
    let out = dir.join(name);
    let mut args: Vec<String> = vec![
        src.to_string_lossy().into(),
        "-o".into(),
        out.to_string_lossy().into(),
    ];
    args.extend(extra.iter().map(ToString::to_string));
    cc(&args);
    out
}

#[test]
fn hardened_binary_reports_all_mitigations() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let bin = compile(
        tmp.path(),
        "hardened",
        &[
            "-O2",
            "-fPIE",
            "-pie",
            "-fstack-protector-all",
            "-D_FORTIFY_SOURCE=2",
            "-Wl,-z,relro,-z,now",
        ],
    );
    let h = analyze(&bin).unwrap();
    assert!(h.pie, "should be PIE");
    assert_eq!(h.relro, Relro::Full, "-z now should give full RELRO");
    assert!(h.nx, "stack should be non-executable");
    assert!(h.canary, "stack-protector-all should add a canary");
    assert!(h.fortify, "_FORTIFY_SOURCE should add _chk symbols");
}

#[test]
fn unhardened_binary_reports_missing_mitigations() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let bin = compile(
        tmp.path(),
        "weak",
        &[
            "-O0",
            "-no-pie",
            "-fno-stack-protector",
            "-U_FORTIFY_SOURCE",
            "-Wl,-z,norelro",
            "-Wl,-z,execstack",
        ],
    );
    let h = analyze(&bin).unwrap();
    assert!(!h.pie, "no-pie should not be PIE");
    assert_eq!(h.relro, Relro::None, "norelro should give no RELRO");
    assert!(!h.nx, "execstack should leave the stack executable");
    assert!(!h.canary, "no stack protector => no canary");
}

// As gold 2.29 links it (TASK-1107).
#[test]
fn a_pie_without_the_flag_passes_no_pie() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = compile(tmp.path(), "app", &["-fPIE", "-pie", "-Wl,-z,now"]);
    let mut bytes = std::fs::read(&app).unwrap();
    let at = dynamic_entry(&bytes, 0x6fff_fffb) + 8; // DT_FLAGS_1
    assert_eq!(bytes[at + 3] & 8, 8, "the linker sets DF_1_PIE");
    bytes[at + 3] &= !8;
    write_program(&app, &bytes);
    assert!(Command::new(&app).status().unwrap().success());
    // A library that names a loader, as libc.so.6 does, and has no soname.
    let library = tmp.path().join("library");
    let source = tmp.path().join("library.c");
    let text = "const char loader[] __attribute__((section(\".interp\"))) = \"/lib/ld.so\";";
    std::fs::write(&source, text).unwrap();
    let paths = [&library, &source].map(|p| p.to_str().unwrap());
    cc(&["-shared", "-fPIC", "-o", paths[0], paths[1]]);
    entry(&std::fs::read(&library).unwrap(), PT_INTERP);
    for (path, pie) in [(&app, true), (&library, false)] {
        assert_eq!(analyze(path).unwrap().pie, pie, "{}", path.display());
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["lint", "--fail-on", "no-pie"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(i32::from(!pie)), "{out:?}");
    }
}

// Its calls leave no name to look for, so "no" would be a guess (TASK-1107).
#[test]
fn a_static_program_reports_canary_and_fortify_as_unknown() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("app");
    let lint = |bytes: &[u8], args: &[&str]| {
        std::fs::write(&path, bytes).unwrap();
        let mut lint = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        let out = lint.arg("lint").args(args).arg(&path).output().unwrap();
        let [stdout, stderr] = [out.stdout, out.stderr].map(|o| String::from_utf8(o).unwrap());
        (out.status.code(), stdout, stderr)
    };
    let tag = note(b"GNU\0", 1, &[0; 16], 4);
    let interp = (PT_INTERP, [0x5000, 0x5000, 11, 11]);
    let mut dynamic = program(Some(PIE), &tag, &[interp]);
    dynamic[0x5000..][..11].copy_from_slice(b"/lib/ld.so\0");
    for (name, bytes, is_static) in [
        ("static", program(None, &tag, &[]), true),
        ("static musl", program(None, &[], &[]), true),
        ("static PIE", program(Some(PIE), &tag, &[]), true),
        // A static PIE without the flag reads as a library.
        ("library", program(Some(NOW), &tag, &[]), false),
        ("dynamic", dynamic, false),
    ] {
        let (code, stdout, stderr) = lint(&bytes, &["--format", "json"]);
        assert_eq!((code, &*stderr), (Some(0), ""), "{name}");
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        for what in ["canary", "fortify"] {
            assert_eq!(report["hardening"][what], false, "{name}");
            assert_eq!(report[format!("{what}_detectable")], !is_static, "{name}");
        }
        let (_, text, _) = lint(&bytes, &[]);
        let unknown = "unknown (a static program takes no symbol from a library)";
        let shown = if is_static { unknown } else { "no" };
        let rows = format!("\n  Canary:  {shown}\n  Fortify: {shown}\n");
        assert!(text.ends_with(&rows), "{name}: {text}");
        // The gates fail as before, and now say that they cannot be checked.
        for (gates, named) in [
            (&["no-canary"][..], "no-canary"),
            (&["no-fortify"], "no-fortify"),
            (
                &["no-nx", "no-fortify", "no-canary"],
                "no-fortify and no-canary",
            ),
        ] {
            let args: Vec<&str> = gates.iter().flat_map(|gate| ["--fail-on", gate]).collect();
            let (code, _, stderr) = lint(&bytes, &args);
            assert_eq!(code, Some(1), "{name}: {stderr}");
            let want = format!(
                "warning: --fail-on {named} cannot be checked for {}: it is a static program, which \
                 takes no symbol from a library, so the gate fails with or without the protection. \
                 Drop {named} for static programs.\n",
                path.display()
            );
            let error = stderr.strip_prefix(if is_static { &want } else { "" });
            assert!(error.is_some_and(|e| e.starts_with("error: ")), "{stderr}");
        }
    }
}

// Started as `ld.so ./app`. It names no loader, but its canary and fortified calls show.
#[test]
fn a_program_with_libraries_and_no_loader_is_not_static() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    for pie in ["-no-pie", "-pie"] {
        let app = compile(
            tmp.path(),
            "app",
            &[
                pie,
                "-fPIE",
                "-O2",
                "-U_FORTIFY_SOURCE",
                "-D_FORTIFY_SOURCE=2",
                "-fstack-protector-all",
                "-Wl,--no-dynamic-linker",
            ],
        );
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["lint", "--format", "json"])
            .arg(&app)
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        for what in ["canary", "fortify"] {
            assert_eq!(report["hardening"][what], true, "{pie}: {report}");
            assert_eq!(
                report[format!("{what}_detectable")],
                true,
                "{pie}: {report}"
            );
        }
    }
}

#[test]
fn fail_on_gate_controls_the_exit_code() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let weak = compile(tmp.path(), "weak", &["-no-pie", "-Wl,-z,norelro"]);
    let ss = env!("CARGO_BIN_EXE_scratchsmith");

    // With the gate, a no-RELRO binary fails and names the check.
    let gated = Command::new(ss)
        .args(["lint", "--fail-on", "no-relro", weak.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(gated.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&gated.stderr).contains("hardening gate failed"));

    // Without a gate, lint only reports and exits 0.
    let ungated = Command::new(ss)
        .args(["lint", weak.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ungated.status.success());
}

// TASK-822. Until 3.0, a gate passes on a symbol that the program defines itself, with a warning. The
// posture in the report does not change.
#[test]
fn a_gate_that_only_an_own_symbol_passes_warns_of_3_0() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, own) = (tmp.path().join("own.c"), tmp.path().join("own"));
    let body = "int my_own_chk(void){return 0;}\nvoid __stack_chk_fail(void){for(;;);}\n\
                int main(void){return my_own_chk();}";
    std::fs::write(&src, body).unwrap();
    let paths = [&src, Path::new("-o"), &own].map(|p| p.to_str().unwrap().to_string());
    let flags = [
        "-rdynamic",
        "-U_FORTIFY_SOURCE",
        "-fno-stack-protector",
        "-Wl,-z,norelro",
    ];
    cc(&[&paths[..], &flags.map(ToString::to_string)].concat());
    let hardened = ["-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-all"];
    let hardened = compile(tmp.path(), "hardened", &hardened);

    let lint = |path: &Path, gates: &[&str], violations: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["lint", "--format", "json"])
            .args(gates.iter().flat_map(|gate| ["--fail-on", gate]))
            .arg(path)
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        let code = i32::from(!violations.is_empty());
        assert_eq!(out.status.code(), Some(code), "{gates:?}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["hardening"]["fortify"], true, "{report}");
        assert_eq!(report["hardening"]["canary"], true, "{report}");
        assert_eq!(report["violations"], serde_json::json!(violations));
        let warnings = stderr.lines().filter(|l| l.starts_with("warning: "));
        warnings.map(ToString::to_string).collect::<Vec<_>>()
    };
    let both = ["no-canary", "no-fortify", "no-canary"];
    for (gates, violations, named) in [
        (&["no-fortify"][..], &[][..], "no-fortify"),
        (&["no-canary"], &[], "no-canary"),
        (&both, &[], "no-canary and no-fortify"),
        (&["no-relro", "no-canary"], &["no-relro"], "no-canary"),
    ] {
        let want = format!(
            "warning: {} passes --fail-on {named} only through a symbol that it defines itself. This \
             is deprecated, and 3.0 will count only a symbol that it takes from a library, so the \
             gate will fail. Rename or remove that symbol and build with the \
             protection, or drop the gate",
            own.display()
        );
        assert_eq!(lint(&own, gates, violations), [want]);
    }
    assert_eq!(lint(&hardened, &both, &[]), [""; 0]);
    // No gate, or one that judges no symbol.
    assert_eq!(lint(&own, &[], &[]), [""; 0]);
    assert_eq!(lint(&own, &["no-relro"], &["no-relro"]), [""; 0]);
}

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PT_GNU_RELRO: u32 = 0x6474_e552;

// A note as a 64-bit little-endian file holds it, padded to `align`.
fn note(name: &[u8], kind: u32, text: &[u8], align: usize) -> Vec<u8> {
    let mut b = Vec::new();
    for word in [name.len(), text.len()] {
        b.extend(u32::try_from(word).unwrap().to_le_bytes());
    }
    b.extend(kind.to_le_bytes());
    for part in [name, text] {
        b.extend(part);
        b.resize(b.len().next_multiple_of(align), 0);
    }
    b
}

// A program with a RELRO range, a PT_NOTE of `notes` and these entries more: ET_EXEC with partial
// RELRO, or ET_DYN with full RELRO and this DT_FLAGS_1.
fn program(flags_1: Option<u64>, notes: &[u8], more: &[(u32, [u64; 4])]) -> Vec<u8> {
    const NOTES: usize = 0x4000;
    let size = notes.len() as u64;
    let mut list = vec![
        (PT_LOAD, [0, 0, 0x1_4000, 0x1_4000]),
        (PT_GNU_RELRO, [0x2000, 0x2000, 0x1000, 0x1000]),
        (PT_NOTE, [NOTES as u64, NOTES as u64, size, size]),
    ];
    list.extend(flags_1.map(|_| (PT_DYNAMIC, [0x2100, 0x2100, 32, 32])));
    list.extend(more);
    let mut b = segments(62, &list);
    b[NOTES..][..notes.len()].copy_from_slice(notes);
    if let Some(flags) = flags_1 {
        b[0x2100..][..8].copy_from_slice(&0x6fff_fffb_u64.to_le_bytes()); // DT_FLAGS_1
        b[0x2108..][..8].copy_from_slice(&flags.to_le_bytes());
    } else {
        b[16] = 2; // ET_EXEC
    }
    b
}

const NOW: u64 = 1;
const PIE: u64 = 0x0800_0000;
const PROPERTY: u32 = 5;

// The lines that start with `warning: ` for the file at `path`, whose report and exit code are those of
// 2.7: the violations are `failed`.
fn relro_warnings(path: &Path, gates: &[&str], relro: &str, failed: &[&str]) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["lint", "--format", "json"])
        .args(gates.iter().flat_map(|gate| ["--fail-on", gate]))
        .arg(path)
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let code = i32::from(!failed.is_empty());
    let name = path.display();
    assert_eq!(out.status.code(), Some(code), "{name} {gates:?}: {stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["hardening"]["relro"], relro, "{name}: {report}");
    assert_eq!(report["violations"], serde_json::json!(failed), "{name}");
    let warnings = stderr.lines().filter(|l| l.starts_with("warning: "));
    warnings.map(ToString::to_string).collect()
}

// TASK-1066. Until 3.0, a RELRO gate passes on the headers of a static program without glibc, whose
// start code leaves the range writable, with a warning.
#[test]
fn a_relro_gate_that_a_static_program_without_glibc_passes_warns_of_3_0() {
    let tmp = tempfile::tempdir().unwrap();
    let want = |path: &Path, gates: &str| {
        format!(
            "warning: {} passes --fail-on {gates}, but it is a static program without glibc, such \
             as a musl one, which seldom protects its RELRO range. This is deprecated, and 3.0 will \
             report no RELRO for it, so the gate will fail. Drop the gate, or link the program \
             dynamically, or statically with glibc 2.31 or later. For partial-relro, also link with \
             -z now, and a static program as a static PIE",
            path.display()
        )
    };
    let build_id = note(b"GNU\0", 3, &[7; 20], 4);
    let path = tmp.path().join("static-pie");
    std::fs::write(&path, program(Some(NOW | PIE), &build_id, &[])).unwrap();
    let both = ["partial-relro", "no-pie", "no-relro", "no-relro"];
    for (gates, named) in [
        (&["no-relro"][..], "no-relro"),
        (&["partial-relro"], "partial-relro"),
        (&both, "partial-relro and no-relro"),
    ] {
        let lines = relro_warnings(&path, gates, "full", &[]);
        assert_eq!(lines, [want(&path, named)]);
    }
    assert_eq!(relro_warnings(&path, &[], "full", &[]), [""; 0]);
    assert_eq!(relro_warnings(&path, &["no-pie"], "full", &[]), [""; 0]);

    let path = tmp.path().join("static");
    std::fs::write(&path, program(None, &build_id, &[])).unwrap();
    let partial = ["partial-relro"];
    // This gate fails today already.
    assert_eq!(
        relro_warnings(&path, &partial, "partial", &partial),
        [""; 0]
    );
    let lines = relro_warnings(&path, &["no-relro", "partial-relro"], "partial", &partial);
    assert_eq!(lines, [want(&path, "no-relro")]);
}

// A program that both kinds of gate pass wrongly gets one line for each kind.
#[test]
fn a_relro_gate_and_an_own_symbol_gate_give_a_line_each() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (src, own) = (tmp.path().join("own.c"), tmp.path().join("own"));
    std::fs::write(
        &src,
        "void __stack_chk_fail(void){for(;;);}\nint main(void){return 0;}",
    )
    .unwrap();
    let paths = [&src, Path::new("-o"), &own].map(|p| p.to_str().unwrap().to_string());
    let flags = [
        "-pie",
        "-fPIE",
        "-rdynamic",
        "-fno-stack-protector",
        "-nostdlib",
        "-Wl,-e,main,-z,relro,-z,now",
    ];
    cc(&[&paths[..], &flags.map(ToString::to_string)].concat());
    // Without the loader's and the notes' headers, it reads as a static PIE without glibc.
    let mut bytes = std::fs::read(&own).unwrap();
    let table = usize::try_from(u64::from_le_bytes(bytes[32..40].try_into().unwrap())).unwrap();
    let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into().unwrap()));
    for at in (0..count).map(|n| table + n * 56) {
        let kind = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        if [PT_INTERP, PT_NOTE].contains(&kind) {
            bytes[at..at + 4].fill(0);
        }
    }
    std::fs::write(&own, bytes).unwrap();
    let lines = relro_warnings(&own, &["no-canary", "no-relro"], "full", &[]);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("passes --fail-on no-relro, but"));
    assert!(lines[1].contains("passes --fail-on no-canary only through"));
    let advice = "the gate will fail. Drop the gate for static programs, which it cannot check";
    assert!(lines[1].ends_with(advice), "{lines:?}");
}

#[test]
fn a_relro_gate_warns_only_for_a_static_program_without_glibc() {
    let tmp = tempfile::tempdir().unwrap();
    let count = |name: &str, bytes: &[u8]| {
        let path = tmp.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let relro = if bytes[16] == 2 { "partial" } else { "full" };
        relro_warnings(&path, &["no-relro"], relro, &[]).len()
    };
    let pie = Some(NOW | PIE);
    let tag = note(b"GNU\0", 1, &[0; 16], 4);
    // The two before it in glibc's file, and both paddings in one segment.
    let property = note(b"GNU\0", PROPERTY, &[1; 16], 8);
    let build_id = note(b"GNU\0", 3, &[7; 20], 4);
    let odd = note(b"stapsdt\0", 3, &[7; 20], 8);
    let interp = (PT_INTERP, [0x5000, 0x5000, 25, 25]);
    let mut dynamic = program(pie, &build_id, &[interp]);
    dynamic[0x5000..][..25].copy_from_slice(b"/lib/ld-musl-x86_64.so.1\0");
    let second = (PT_NOTE, [0x6000, 0x6000, 32, 32]);
    let mut later = program(pie, &property, &[second]);
    later[0x6000..][..32].copy_from_slice(&tag);
    for (name, bytes) in [
        ("shared-library", program(Some(NOW), &build_id, &[])),
        ("static-glibc", program(None, &tag, &[])),
        ("static-pie-glibc", program(pie, &tag, &[])),
        (
            "padded-to-4",
            program(pie, &[&build_id[..], &tag].concat(), &[]),
        ),
        ("padded-to-8", program(pie, &[&odd[..], &tag].concat(), &[])),
        ("later-segment", later),
        (
            "android",
            program(None, &note(b"Android\0", 1, &[35; 4], 4), &[]),
        ),
        (
            "bionic",
            program(None, &note(b"LinuxBionic\0", 1, &[35; 4], 4), &[]),
        ),
        ("dynamic-musl", dynamic),
    ] {
        assert_eq!(count(name, &bytes), 0, "{name}");
    }

    // Notes that are cut or that lie about their sizes. None of them holds the tag.
    let word = |at: usize, value: u32| {
        let mut notes = tag.clone();
        notes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        notes
    };
    for (name, notes) in [
        ("none", vec![]),
        ("cut-header", tag[..11].to_vec()),
        ("cut-name", tag[..14].to_vec()),
        ("cut-text", tag[..31].to_vec()),
        ("large-name", word(0, u32::MAX)),
        ("large-text", word(4, u32::MAX)),
        ("other-type", word(8, 2)),
        ("other-name", note(b"GNUX", 1, &[0; 16], 4)),
        ("zeros", vec![0; 4096]),
    ] {
        assert_eq!(count(name, &program(pie, &notes, &[])), 1, "{name}");
    }
    // A segment that lies outside the file, or whose end overflows.
    for (name, place) in [
        ("outside", [0x1_4000, 0x1_4000, 32, 32]),
        ("overflow", [u64::MAX - 8, 0, 32, 32]),
        ("huge", [0x4000, 0x4000, u64::MAX, u64::MAX]),
    ] {
        let bytes = program(pie, &build_id, &[(PT_NOTE, place)]);
        assert_eq!(count(name, &bytes), 1, "{name}");
    }

    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let app = compile(tmp.path(), "app", &["-pie", "-fPIE", "-Wl,-z,relro,-z,now"]);
    assert_eq!(count("dynamic-glibc", &std::fs::read(app).unwrap()), 0);
}

// Each segment holds the same small notes. Without a limit, this takes over a minute in a debug build.
#[test]
fn notes_that_share_their_bytes_take_no_long_time() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("many");
    let mut bytes = program(Some(NOW | PIE), &[], &[]);
    let table = bytes.len();
    let old = bytes[64..64 + 4 * 56].to_vec();
    bytes.extend(old);
    let size = 0xf000;
    for _ in 4..0xffff_u32 {
        let at = bytes.len();
        bytes.resize(at + 56, 0);
        put_entry(&mut bytes, at, PT_NOTE, 0x4000, size);
    }
    bytes[32..40].copy_from_slice(&(table as u64).to_le_bytes());
    bytes[56..58].copy_from_slice(&0xffff_u16.to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let start = std::time::Instant::now();
    let lines = relro_warnings(&path, &["no-relro"], "full", &[]);
    assert_eq!(lines.len(), 1);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn lint_names_the_read_or_parse_that_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    let junk = tmp.path().join("junk");
    std::fs::write(&junk, [b'x'; 200]).unwrap();
    for (path, want) in [
        (
            &missing,
            format!("reading {}: No such file", missing.display()),
        ),
        (
            &junk,
            format!("parsing {}: Invalid magic number", junk.display()),
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("lint")
            .arg(path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(&want), "want {want:?} in {stderr}");
    }
}

// A 64-bit ET_DYN ELF with a musl PT_INTERP and `needed` DT_NEEDED entries, all naming one
// empty string: goblin parses it, and past COPIED_NAMES_MAX the resolver refuses it.
fn musl_elf_with_needed(needed: usize) -> Vec<u8> {
    let interp = b"/lib/ld-musl-x86_64.so.1\0";
    let mut dynamic: Vec<(u64, u64)> = vec![(5, 0), (10, 0)]; // DT_STRTAB, DT_STRSZ
    dynamic.extend(std::iter::repeat_n((1, 0), needed)); // DT_NEEDED at offset 0
    dynamic.push((0, 0));
    let interp_off = 64 + 3 * 56;
    let dyn_off = (interp_off + interp.len()).next_multiple_of(8);
    let str_off = dyn_off + dynamic.len() * 16;
    dynamic[0].1 = str_off as u64;
    dynamic[1].1 = 1;
    let total = (str_off + 1) as u64;
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    b.extend(3u16.to_le_bytes()); // ET_DYN
    b.extend(62u16.to_le_bytes()); // EM_X86_64
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes()); // e_entry
    b.extend(64u64.to_le_bytes()); // e_phoff
    b.extend(0u64.to_le_bytes()); // e_shoff
    b.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 3, 64, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    let (i, il) = (interp_off as u64, interp.len() as u64);
    let (d, dl) = (dyn_off as u64, (dynamic.len() * 16) as u64);
    for (p_type, p_flags, words) in [
        (3u32, 4u32, [i, i, i, il, il, 1]),      // PT_INTERP
        (1, 5, [0, 0, 0, total, total, 0x1000]), // PT_LOAD
        (2, 6, [d, d, d, dl, dl, 8]),            // PT_DYNAMIC
    ] {
        b.extend(p_type.to_le_bytes());
        b.extend(p_flags.to_le_bytes());
        for word in words {
            b.extend(word.to_le_bytes());
        }
    }
    b.extend(interp);
    b.resize(dyn_off, 0);
    for (tag, val) in dynamic {
        b.extend(tag.to_le_bytes());
        b.extend(val.to_le_bytes());
    }
    b.push(0); // the string table: one empty name
    b
}

#[test]
fn an_elf_the_resolver_refuses_keeps_the_glibc_report() {
    // The libc comes from the resolver, whose copy limits apply, and a refusal there falls
    // back to the glibc report rather than to the musl PT_INTERP that lint's own parse sees.
    let tmp = tempfile::tempdir().unwrap();
    let ss = env!("CARGO_BIN_EXE_scratchsmith");
    let lint = |name: &str, needed: usize| {
        let path = tmp.path().join(name);
        std::fs::write(&path, musl_elf_with_needed(needed)).unwrap();
        let out = Command::new(ss)
            .args(["lint", "--format", "json"])
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        json
    };
    // Within the limits, the same shape of file reads as musl: the builder's interpreter counts.
    let small = lint("small", 2);
    assert_eq!(small["libc"], "musl");
    assert_eq!(small["fortify_detectable"], false);
    let over = lint("over", 65_537); // COPIED_NAMES_MAX + 1
    assert_eq!(over["libc"], serde_json::Value::Null);
    assert_eq!(over["fortify_detectable"], true);
}

// An x86_64 program that the kernel loads by its 64-bit little-endian header, with an executable
// stack and nothing else. Its ident bytes declare a 32-bit file of the given byte order, and the
// headers of that layout describe a program with every mitigation but PIE.
fn two_layouts(little: bool) -> Vec<u8> {
    let half = |v: u16| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    let word = |v: u32| {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    // Each offset is read in both orders, as a file offset and as part of an address.
    let (decoy, phoff) = if little {
        (0x1000u32, 0x2000u32)
    } else {
        (0x1_0000, 0x2_0000)
    };
    let mut b = vec![0u8; 0x2_1000];
    let put = |b: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        b[at..at + bytes.len()].copy_from_slice(bytes);
    };

    // The 64-bit header. The high half of e_entry is e_phoff in the 32-bit layout.
    let base = u64::from(u32::from_le_bytes(word(decoy))) << 32;
    put(&mut b, 0, b"\x7fELF\x01");
    b[5] = if little { 1 } else { 2 };
    b[6] = 1;
    put(&mut b, 16, &2u16.to_le_bytes()); // ET_EXEC
    put(&mut b, 18, &62u16.to_le_bytes()); // EM_X86_64
    put(&mut b, 20, &1u32.to_le_bytes());
    put(&mut b, 24, &(base + 0x800).to_le_bytes()); // e_entry
    put(&mut b, 32, &u64::from(phoff).to_le_bytes());
    put(&mut b, 54, &56u16.to_le_bytes()); // e_phentsize
    put(&mut b, 56, &3u16.to_le_bytes()); // e_phnum
    put(&mut b, 0x800, b"\xb8\x3c\0\0\0\x31\xff\x0f\x05"); // exit(0)
    for (i, (p_type, p_flags, words)) in [
        (0u32, 0u32, [0u64; 6]), // PT_NULL, an empty section header to the 32-bit layout
        (1, 5, [0, base, base, 0x1000, 0x1000, 0x1000]), // PT_LOAD
        (0x6474_e551, 7, [0, 0, 0, 0, 0, 16]), // PT_GNU_STACK, executable
    ]
    .into_iter()
    .enumerate()
    {
        let at = phoff as usize + i * 56;
        put(&mut b, at, &p_type.to_le_bytes());
        put(&mut b, at + 4, &p_flags.to_le_bytes());
        for (j, w) in words.into_iter().enumerate() {
            put(&mut b, at + 8 + j * 8, &w.to_le_bytes());
        }
    }

    // The 32-bit layout: the end of its header lies in the 64-bit e_shoff and e_flags.
    for (i, v) in [52u16, 32, 4, 40, 1, 0].into_iter().enumerate() {
        put(&mut b, 40 + i * 2, &half(v));
    }
    let (dynamic, strings, symbols) = (decoy + 0x100, decoy + 0x200, decoy + 0x300);
    let names = b"\0__stack_chk_fail\0__printf_chk\0";
    let table = [
        [5, strings],               // DT_STRTAB
        [10, 32],                   // DT_STRSZ
        [6, symbols],               // DT_SYMTAB
        [11, 16],                   // DT_SYMENT
        [4, decoy + 0x380],         // DT_HASH
        [30, 8],                    // DT_FLAGS: DF_BIND_NOW
        [0x6fff_fffb, 0x0800_0001], // DT_FLAGS_1: DF_1_NOW, DF_1_PIE
        [0, 0],
    ];
    let headers = [
        [1, 0, 0, 0, 0x2_1000, 0x2_1000, 4, 4],       // PT_LOAD
        [2, dynamic, dynamic, dynamic, 64, 64, 6, 4], // PT_DYNAMIC
        [0x6474_e551, 0, 0, 0, 0, 0, 6, 4],           // PT_GNU_STACK
        [0x6474_e552, dynamic, dynamic, dynamic, 0x1000, 0x1000, 4, 4], // PT_GNU_RELRO, one page
    ];
    let words = |b: &mut Vec<u8>, at: u32, values: &[u32]| {
        for (i, v) in values.iter().enumerate() {
            put(b, at as usize + i * 4, &word(*v));
        }
    };
    words(&mut b, decoy, headers.as_flattened());
    words(&mut b, dynamic, table.as_flattened());
    put(&mut b, strings as usize, names);
    // Symbol 0 is empty; st_name 1 and 18 are the two names.
    words(&mut b, symbols + 16, &[1]);
    words(&mut b, symbols + 32, &[18]);
    words(&mut b, decoy + 0x380, &[1, 3, 1, 0, 2, 0]); // DT_HASH: three symbols
    b
}

#[test]
fn a_file_that_loads_by_another_layout_fails_each_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("app");
    let lint = |bytes: &[u8], gate: &str| {
        std::fs::write(&path, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["lint", "--fail-on", gate])
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), stderr)
    };
    for (little, order) in [(true, "little"), (false, "big")] {
        let both = two_layouts(little);
        // The control: with no 64-bit e_phentsize, no layout but the declared one can load. It is
        // ET_EXEC, so no-pie would fail it too and is left out.
        let mut declared_only = both.clone();
        declared_only[54..56].fill(0);
        // With a PT_INTERP in place of the PT_LOAD, the kernel runs the interpreter with this
        // file's stack permission.
        let mut interp = both.clone();
        let entry = if little { 0x2000 } else { 0x2_0000 } + 56;
        let interp_path = b"/lib64/ld-linux-x86-64.so.2\0";
        interp[0x900..0x900 + interp_path.len()].copy_from_slice(interp_path);
        interp[entry..entry + 8].copy_from_slice(&[3, 0, 0, 0, 4, 0, 0, 0]);
        let len = interp_path.len() as u64;
        for (i, v) in [0x900, 0, 0, len, len, 1].into_iter().enumerate() {
            let at = entry + 8 + i * 8;
            interp[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        for gate in [
            "no-nx",
            "no-relro",
            "partial-relro",
            "no-canary",
            "no-fortify",
        ] {
            for bytes in [&both, &interp] {
                let (code, stderr) = lint(bytes, gate);
                assert_eq!(code, Some(1), "{order} {gate}: {stderr}");
                let want = format!("declare a 32-bit {order}-endian ELF");
                assert!(stderr.contains(&want), "want {want:?} in {stderr}");
            }
            let (code, stderr) = lint(&declared_only, gate);
            assert_eq!(code, Some(0), "{order} {gate}: {stderr}");
        }
    }
}

// A real x32 program, exit(0): `as --x32`, then `ld -m elf32_x86_64 -z noseparate-code -s`. Kept
// as text, because not every host has a linker with that target.
const X32: &str = "\
7f454c4601010100000000000000000002003e00010000007400400034000000900000000000000034002000\
0200280003000200010000000000000000004000000040007d0000007d000000050000000010000051e57464\
00000000000000000000000000000000000000000600000010000000b83c00000031ff0f05002e7368737472\
746162002e746578740000000000000000000000000000000000000000000000000000000000000000000000\
00000000000000000b0000000100000006000000740040007400000009000000000000000000000001000000\
00000000010000000300000000000000000000007d0000001100000000000000000000000100000000000000\
";

#[test]
fn an_x32_program_keeps_its_report() {
    let bytes: Vec<u8> = (0..X32.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&X32[i..i + 2], 16).unwrap())
        .collect();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("x32");
    std::fs::write(&path, bytes).unwrap();
    let h = analyze(&path).unwrap();
    assert!(h.nx, "{h:?}");
    assert_eq!(h.relro, Relro::None);
    assert!(!h.pie && !h.canary && !h.fortify, "{h:?}");
}

// Where the first program header of this type is, in a 64-bit little-endian file.
fn entry(bytes: &[u8], kind: u32) -> usize {
    let int = |at: usize, len: usize| {
        let raw = bytes[at..at + len].iter().rev();
        raw.fold(0, |n, b| n << 8 | usize::from(*b))
    };
    (0..int(56, 2))
        .map(|i| int(32, 8) + i * 56)
        .find(|at| int(*at, 4) == kind as usize)
        .unwrap()
}

fn put_entry(bytes: &mut [u8], at: usize, kind: u32, offset: u64, size: u64) {
    bytes[at..at + 4].copy_from_slice(&kind.to_le_bytes());
    for (i, v) in [offset, offset, offset, size, size].into_iter().enumerate() {
        bytes[at + 8 + i * 8..][..8].copy_from_slice(&v.to_le_bytes());
    }
}

// `bytes` with its PT_INTERP, or a second one in place of PT_GNU_STACK, naming `path`.
fn with_interp(bytes: &[u8], replaces: u32, path: &str) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let offset = bytes.len() as u64;
    bytes.extend(path.as_bytes());
    bytes.push(0);
    let at = entry(&bytes, replaces);
    put_entry(&mut bytes, at, 3, offset, path.len() as u64 + 1);
    bytes
}

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;

fn run(args: &[&str], path: &Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .arg(path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr)
}

// Each command refuses `bytes`, alone and as a file added to `app`, and says `why`. With no `why`,
// each accepts it.
fn check(app: &Path, name: &str, bytes: &[u8], why: Option<&str>) {
    let dir = app.parent().unwrap();
    let path = dir.join(name);
    write_program(&path, bytes);
    let output = dir.join("out");
    let pack = ["pack", "--no-build", "--output", output.to_str().unwrap()];
    let add = format!("--add-binary={}", path.display());
    let added = [&pack[..], &[&add]].concat();
    for (args, path) in [
        (&["lint"][..], &*path),
        (&["graph"], &path),
        (&pack, &path),
        (&added, app),
    ] {
        let _ = std::fs::remove_dir_all(&output);
        let (code, stderr) = run(args, path);
        let want = Some(i32::from(why.is_some()));
        assert_eq!(code, want, "{name} {args:?}: {stderr}");
        let said = stderr.contains(why.unwrap_or(""));
        assert!(said, "{name} {args:?}: {stderr}");
    }
}

#[test]
fn a_file_that_can_load_in_another_way_is_refused() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let app = compile(dir, "app", &[]);
    let good = std::fs::read(&app).unwrap();
    let interpreter = scratchsmith::resolver::parse_elf_info(&good)
        .unwrap()
        .interpreter
        .unwrap();
    let check = |name: &str, bytes: &[u8], why: Option<&str>| check(&app, name, bytes, why);
    let output = dir.join("out");
    let pack = ["pack", "--no-build", "--output", output.to_str().unwrap()];

    // The class of the file is not the one that the kernel loads it by.
    let other_class = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        bytes[4] = 1;
        bytes
    };
    let declared = |order: &str| format!("declare a 32-bit {order}-endian ELF");
    check("class", &other_class(&good), Some(&declared("little")));
    for (little, order) in [(true, "little"), (false, "big")] {
        let path = dir.join(order);
        std::fs::write(&path, two_layouts(little)).unwrap();
        for args in [&["graph"][..], &pack] {
            let (code, stderr) = run(args, &path);
            assert_eq!(code, Some(1), "{order} {args:?}: {stderr}");
            assert!(stderr.contains(&declared(order)), "{args:?}: {stderr}");
        }
    }
    // The same for the loader. `lint` does not read it.
    let loader = dir.join("loader");
    std::fs::write(&loader, other_class(&std::fs::read(&interpreter).unwrap())).unwrap();
    let path = dir.join("other-loader");
    let bytes = with_interp(&good, PT_INTERP, loader.to_str().unwrap());
    std::fs::write(&path, bytes).unwrap();
    for args in [&["graph"][..], &pack] {
        let (code, stderr) = run(args, &path);
        assert_eq!(code, Some(1), "loader {args:?}: {stderr}");
        assert!(stderr.contains(&declared("little")), "{args:?}: {stderr}");
    }

    // A second entry is refused only if it says something else.
    let two = |kind: &str| format!("more than one {kind} program header, and they differ");
    let interp = with_interp(&good, PT_GNU_STACK, "/other/loader");
    check("two-interp", &interp, Some(&two("PT_INTERP")));
    let interp = with_interp(&good, PT_GNU_STACK, &interpreter);
    check("same-interp", &interp, None);
    let (first, second) = (entry(&good, PT_DYNAMIC), entry(&good, PT_GNU_STACK));
    let mut dynamic = good.clone();
    dynamic.copy_within(first..first + 56, second);
    check("same-dynamic", &dynamic, None);
    dynamic[second + 16] ^= 16; // p_vaddr
    check("two-dynamic", &dynamic, Some(&two("PT_DYNAMIC")));

    // A path that is not UTF-8 is shown escaped.
    let mut raw = with_interp(&good, PT_INTERP, "/lib/ld\n?.so");
    let at = raw.len() - 5;
    raw[at] = 0xff;
    check(
        "raw-interp",
        &raw,
        Some("`/lib/ld\\n\u{fffd}.so` is not UTF-8"),
    );
    // Only as much of a long one as a kernel takes.
    let mut long = with_interp(&good, PT_INTERP, &format!("/{}", "a".repeat(9000)));
    let end = long.len() - 5;
    long[end] = 0xff;
    let shown = format!("`/{}` is not UTF-8", "a".repeat(4095));
    check("long-interp", &long, Some(&shown));

    // Bytes that are no path, as a separate debug file can have there.
    raw[at - "/lib/ld\n".len()] = 0;
    check("no-path-interp", &raw, None);
}

#[test]
fn a_dynamic_table_that_can_load_from_another_place_is_refused() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = compile(tmp.path(), "app", &[]);
    let good = std::fs::read(&app).unwrap();
    let check = |name: &str, bytes: &[u8], why: Option<&str>| check(&app, name, bytes, why);
    let (first, second) = (entry(&good, PT_DYNAMIC), entry(&good, PT_GNU_STACK));
    // One entry whose address leads elsewhere, and one with another segment on its page.
    let elsewhere = Some("PT_DYNAMIC program header can lead to different bytes");
    let mut moved = good.clone();
    moved[first + 16] ^= 16; // p_vaddr
    check("moved-dynamic", &moved, elsewhere);
    moved[first + 16..][..8].copy_from_slice(&0x4000_0000u64.to_le_bytes()); // in no segment
    check("unmapped-dynamic", &moved, elsewhere);
    let mut covered = good.clone();
    let field = |i: usize| u64::from_le_bytes(good[first + i..][..8].try_into().unwrap());
    let page = field(16) & !0xfff;
    put_entry(&mut covered, second, 1, page + 0x1_0000, 0x1000);
    covered[second + 16..][..8].copy_from_slice(&page.to_le_bytes());
    check("covered-dynamic", &covered, elsewhere);
    // The same on the page of the program headers.
    put_entry(&mut covered, second, 1, 0x1_0000, 0x1000);
    covered[second + 16..][..8].fill(0);
    let headers = Some("can read its program headers, or what they name, from another place");
    check("covered-headers", &covered, headers);
    // One that ends before the table and zeroes the rest of the page.
    let mut zeroed = good.clone();
    let start = field(16) & !0xfff;
    put_entry(&mut zeroed, second, 1, start - (field(16) - field(8)), 0);
    zeroed[second + 16..][..8].copy_from_slice(&start.to_le_bytes());
    zeroed[second + 40..][..8].copy_from_slice(&1u64.to_le_bytes()); // p_memsz
    check("zeroed-dynamic", &zeroed, elsewhere);
}

// The loader starts each of these programs, and reads the entries and names that the file hides.
#[test]
fn entries_and_names_past_their_declared_sizes_are_refused() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = compile(tmp.path(), "app", &[]);
    let good = std::fs::read(&app).unwrap();
    let field = |at: usize| u64::from_le_bytes(good[at..][..8].try_into().unwrap());
    let header = entry(&good, PT_DYNAMIC);
    let table = usize::try_from(field(header + 8)).unwrap();
    let names = (table..).step_by(16).find(|at| field(*at) == 10).unwrap(); // DT_STRSZ
    let more = "can read more dynamic entries than the size";
    for (name, at, size, why) in [
        ("cut-dynamic", header + 32, 16, more), // p_filesz
        ("empty-dynamic", header + 32, 0, more),
        (
            "cut-names",
            names + 8,
            1,
            "does not end in its string table",
        ),
    ] {
        let mut bytes = good.clone();
        bytes[at..][..8].copy_from_slice(&u64::to_le_bytes(size));
        check(&app, name, &bytes, Some(why));
        let path = tmp.path().join(name);
        assert!(
            Command::new(&path)
                .output()
                .is_ok_and(|out| out.status.success()),
            "{name}"
        );
    }
}

// Where the first dynamic entry with this tag is, in a 64-bit little-endian file.
fn dynamic_entry(bytes: &[u8], tag: u64) -> usize {
    let field = |at: usize| u64::from_le_bytes(bytes[at..][..8].try_into().unwrap());
    let table = usize::try_from(field(entry(bytes, PT_DYNAMIC) + 8)).unwrap();
    (table..).step_by(16).find(|at| field(*at) == tag).unwrap()
}

#[test]
fn program_headers_of_another_size_are_refused() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = compile(tmp.path(), "app", &[]);
    let mut bytes = std::fs::read(&app).unwrap();
    bytes[54] = 112; // e_phentsize
    let why = "gives a program header the size of 112 bytes";
    check(&app, "phentsize", &bytes, Some(why));
}

// glibc binds every symbol at the start for a DT_BIND_NOW entry of any value, with no flag.
#[test]
fn a_bind_now_entry_alone_gives_full_relro() {
    const DT_DEBUG: u64 = 21;
    const DT_BIND_NOW: u64 = 24;
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let app = compile(tmp.path(), "app", &["-Wl,-z,relro,-z,lazy"]);
    assert_eq!(analyze(&app).unwrap().relro, Relro::Partial);
    let mut bytes = std::fs::read(&app).unwrap();
    let at = dynamic_entry(&bytes, DT_DEBUG);
    bytes[at..][..8].copy_from_slice(&DT_BIND_NOW.to_le_bytes());
    std::fs::write(&app, &bytes).unwrap();
    assert_eq!(analyze(&app).unwrap().relro, Relro::Full);
}

// The loader starts the program, so it reads the name of the function where the symbol puts it: in
// another segment than the string table, and past the table's size.
#[test]
fn a_symbol_name_outside_the_string_table_counts() {
    const DT_STRTAB: u64 = 5;
    const DT_SYMTAB: u64 = 6;
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("n.c");
    let text = "void __stack_chk_fail(void);\n\
                char copy[] = \"@__stack_chk_fail\";\n\
                int main(int c, char **v) { if (c > 5) __stack_chk_fail(); return copy[c] == 0; }";
    std::fs::write(&source, text).unwrap();
    let app = tmp.path().join("app");
    let flags = ["-fno-stack-protector", "-Wl,-z,now", "-o"];
    let paths = [app.to_str().unwrap(), source.to_str().unwrap()];
    cc(&[&flags[..], &paths].concat());
    let mut bytes = std::fs::read(&app).unwrap();
    let field = |at: usize| u64::from_le_bytes(bytes[at..][..8].try_into().unwrap());
    let find = |text: &[u8]| bytes.windows(text.len()).position(|w| w == text).unwrap();
    // The tables are where their addresses say, in the first segment. The copy is in the last one.
    let strings = field(dynamic_entry(&bytes, DT_STRTAB) + 8);
    let symbols = usize::try_from(field(dynamic_entry(&bytes, DT_SYMTAB) + 8)).unwrap();
    let name = |at: usize| u64::from(u32::from_le_bytes(bytes[at..][..4].try_into().unwrap()));
    let old = find(b"\0__stack_chk_fail\0") as u64 + 1 - strings;
    let symbol = (symbols..).step_by(24).find(|at| name(*at) == old).unwrap();
    let copy = find(b"@__stack_chk_fail\0") as u64 + 1;
    let data = entry(&bytes, 0x6474_e552); // PT_GNU_RELRO, in the segment of the data
    let address = copy + field(data + 16) - field(data + 8);
    let offset = u32::try_from(address - strings).unwrap();
    bytes[symbol..][..4].copy_from_slice(&offset.to_le_bytes());
    // Not at its old place any more.
    let old = usize::try_from(old + strings).unwrap();
    bytes[old..old + 4].copy_from_slice(b"gone");
    write_program(&app, &bytes);
    assert!(Command::new(&app).status().unwrap().success());
    assert!(analyze(&app).unwrap().canary);
}

// A 64-bit little-endian file with these segments: p_type, p_offset, p_vaddr, p_filesz, p_memsz.
fn segments(machine: u16, list: &[(u32, [u64; 4])]) -> Vec<u8> {
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(0x1_4000, 0);
    let count = u16::try_from(list.len()).unwrap();
    for (at, v) in [
        (16, 3),
        (18, machine),
        (32, 64),
        (52, 64),
        (54, 56),
        (56, count),
    ] {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    for (i, (kind, [offset, address, size, memory])) in list.iter().enumerate() {
        let at = 64 + i * 56;
        put_entry(&mut b, at, *kind, *offset, *size);
        b[at + 16..][..8].copy_from_slice(&address.to_le_bytes());
        b[at + 40..][..8].copy_from_slice(&memory.to_le_bytes());
    }
    b
}

#[test]
fn a_dynamic_table_counts_as_moved_only_on_a_page_that_the_machine_has() {
    const X86_64: u16 = 62;
    const AARCH64: u16 = 183;
    const LOAD: u32 = 1;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("lib.so");
    let table = (PT_DYNAMIC, [0x2100, 0x2100, 64, 64]);
    let holder = (LOAD, [0x2000, 0x2000, 0x800, 0x800]);
    // As the tools that repair a Python wheel write it: a segment that zeroes the end of its last
    // page, then the one with the table, on the next 4 KiB page.
    let wheel = [(LOAD, [0x1000, 0x1000, 0x800, 0x900]), holder, table];
    // A later segment with other bytes, on the next 4 KiB page: a conflict only on larger pages.
    let far = [holder, (LOAD, [0x1_3000, 0x3000, 64, 64]), table];
    // One that ends before the table and zeroes the rest of the page.
    let tail = [holder, (LOAD, [0x2000, 0x2000, 0x80, 0x90]), table];
    // One with no bytes in the file, which the kernel zeroes from the start of its page.
    let empty = [holder, (LOAD, [0x2800, 0x2800, 0, 8]), table];
    // musl maps the page of the lowest address once, for the first entry there. That entry has other
    // bytes here, and the table is on a later page of its segment.
    let long = (LOAD, [0x2400, 0x400, 0x1400, 0x1400]);
    let late = (PT_DYNAMIC, [0x3100, 0x1100, 64, 64]);
    let lowest = [(LOAD, [0, 0, 0x200, 0x200]), long, late];
    // The same with an offset that does not fit the page, which musl does not check.
    let unfit = [
        (LOAD, [0, 0, 0x200, 0x200]),
        (LOAD, [0x2000, 0x400, 0x800, 0x800]),
        (PT_DYNAMIC, [0x2100, 0x500, 64, 64]),
    ];
    // And away from the lowest page.
    let unfit_above = [
        (LOAD, [0, 0, 0x200, 0x200]),
        (LOAD, [0x2000, 0x1400, 0x800, 0x800]),
        (PT_DYNAMIC, [0x2100, 0x1500, 64, 64]),
    ];
    // An earlier segment that zeroes the end of that page, and one on a later page.
    let zeroed = [(LOAD, [0x2000, 0x2000, 0x80, 0x90]), holder, table];
    let long = (LOAD, [0, 0, 0x1800, 0x1800]);
    let late = (PT_DYNAMIC, [0x1100, 0x1100, 64, 64]);
    let over = [(LOAD, [0x3000, 0x1000, 0x800, 0x800]), long, late];
    for (name, machine, list, refused) in [
        ("lowest", X86_64, &lowest[..], true),
        ("unfit", X86_64, &unfit, true),
        ("unfit_above", X86_64, &unfit_above, true),
        ("zeroed", X86_64, &zeroed, true),
        ("over", X86_64, &over, true),
        ("wheel", X86_64, &wheel, false),
        ("wheel", AARCH64, &wheel, false),
        ("far", X86_64, &far, false),
        ("far", AARCH64, &far, true),
        ("tail", X86_64, &tail, true),
        ("empty", X86_64, &empty, true),
    ] {
        std::fs::write(&path, segments(machine, list)).unwrap();
        for command in ["lint", "graph"] {
            let (code, stderr) = run(&[command], &path);
            let want = Some(i32::from(refused));
            assert_eq!(code, want, "{name} {machine} {command}: {stderr}");
        }
    }
}
