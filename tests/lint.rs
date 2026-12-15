//! Verify the hardening analyzer against binaries compiled with known flags.
//! Skipped when no C compiler is available.

use scratchsmith::lint::{analyze, Relro};
use std::path::Path;
use std::process::Command;
mod common;
use common::{cc_available, skip_required};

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
    args.extend(extra.iter().map(|s| s.to_string()));
    let status = Command::new("cc").args(&args).output().expect("run cc");
    assert!(
        status.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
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
