//! Full pipeline against a real binary: resolve the scratchsmith binary, stage it,
//! and confirm the rootfs has the loader, libc, and a regenerated ld.so.cache.
//! Requires ldconfig (present on any glibc host, including CI).

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::resolver::{resolve, Sysroot};
use scratchsmith::stager::{
    stage, stage_default_includes, stage_with_includes, strip_and_measure_with, NssSelection,
    Placement, SizeOptions, StageOptions, SymlinkMode,
};
use std::path::Path;

mod common;
use common::{
    cc, cc_available, skip_required, small_fixture, strip_available, upx_available, walk_contains,
};

#[test]
fn stages_a_real_binary_into_a_runnable_tree() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");
    assert!(resolution.missing.is_empty(), "deps must resolve first");

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let tree =
        stage(bin, &resolution, &dest, SymlinkMode::CopyAll).expect("staging should succeed");

    // The loader must exist at its verbatim PT_INTERP path, or the image won't exec.
    let interp = resolution.interpreter.as_ref().unwrap();
    let staged_loader = dest.join(interp.image_path.strip_prefix("/").unwrap());
    assert!(staged_loader.exists(), "loader missing at PT_INTERP path");

    // libc must be present somewhere in the staged tree.
    assert!(
        resolution
            .libs
            .iter()
            .any(|l| dest.join(l.path.strip_prefix("/").unwrap()).exists()),
        "no resolved library was staged"
    );

    // The regenerated cache must exist and be non-empty.
    let cache = dest.join("etc/ld.so.cache");
    assert!(cache.exists(), "ld.so.cache was not generated");
    assert!(
        std::fs::metadata(&cache).unwrap().len() > 0,
        "ld.so.cache is empty"
    );

    // The entrypoint is the binary's own path, and it was staged there.
    assert!(dest
        .join(tree.entrypoint.strip_prefix("/").unwrap())
        .exists());
}

#[test]
fn default_includes_add_nss_and_passwd_from_host() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let report =
        stage_default_includes(&resolution, &dest, &NssSelection::default()).expect("includes");

    assert!(dest.join("etc/nsswitch.conf").exists(), "nsswitch missing");
    assert!(dest.join("etc/passwd").exists(), "passwd missing");
    // The version-matched NSS module for DNS must land beside the staged libc.
    assert!(
        walk_contains(&dest, "libnss_dns.so.2"),
        "libnss_dns.so.2 was not staged (warnings: {:?})",
        report.warnings
    );
}

#[test]
fn the_cache_lists_the_nss_modules() {
    // TASK-242: the cache is built after the NSS modules are staged, so it lists them.
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let (_, report) = stage_with_includes(
        bin,
        &resolution,
        &dest,
        StageOptions {
            place: Placement {
                symlinks: SymlinkMode::CopyAll,
                at: None,
                named: None,
            },
            nss: &NssSelection::default(),
        },
    )
    .expect("staging");
    assert!(
        report.staged.iter().any(|p| p.ends_with("libnss_dns.so.2")),
        "no NSS module staged: {:?}",
        report.warnings
    );
    let cache = dest.join("etc/ld.so.cache");
    let listed = ["ldconfig", "/usr/sbin/ldconfig", "/sbin/ldconfig"]
        .iter()
        .find_map(|prog| {
            std::process::Command::new(prog)
                .arg("-C")
                .arg(&cache)
                .arg("-p")
                .output()
                .ok()
        })
        .expect("ldconfig");
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.contains("libnss_dns.so.2"), "{listed}");
}

#[test]
fn strip_reduces_payload_size() {
    if !strip_available() {
        skip_required("no strip");
        return;
    }
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let tree = stage(bin, &resolution, &dest, SymlinkMode::CopyAll).expect("stage");

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &resolution,
        SizeOptions {
            extra: &[],
            strip: Some("strip"),
            upx: false,
        },
    )
    .expect("strip+measure");
    assert!(report.stripped);
    assert!(!report.entries.is_empty(), "should measure staged files");
    assert!(
        report.total_after < report.total_before,
        "strip should shrink the payload: {} -> {}",
        report.total_before,
        report.total_after
    );
}

#[test]
fn a_batched_strip_matches_a_strip_per_file_byte_for_byte() {
    // TASK-460: one strip call over every file must write what one call per file wrote.
    // Our own unstripped test build, so at least one file really changes.
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    if !strip_available() {
        skip_required("no strip");
        return;
    }
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");
    let tmp = tempfile::tempdir().unwrap();
    let batched = tmp.path().join("batched");
    let single = tmp.path().join("single");
    let tree = stage(bin, &resolution, &batched, SymlinkMode::CopyAll).expect("stage");
    stage(bin, &resolution, &single, SymlinkMode::CopyAll).expect("stage");

    let report = strip_and_measure_with(
        &batched,
        &tree,
        &resolution,
        SizeOptions {
            extra: &[],
            strip: Some("strip"),
            upx: false,
        },
    )
    .expect("strip");
    assert!(report.entries.len() >= 3, "{:?}", report.entries);
    let mut stripped = 0;
    for entry in &report.entries {
        let rel = entry.path.trim_start_matches('/');
        let (a, b) = (batched.join(rel), single.join(rel));
        let status = std::process::Command::new("strip")
            .arg("--strip-unneeded")
            .arg(&b)
            .status()
            .unwrap();
        assert!(status.success(), "{}", b.display());
        assert_eq!(
            std::fs::read(&a).unwrap(),
            std::fs::read(&b).unwrap(),
            "{}",
            entry.path
        );
        stripped += usize::from(entry.after < entry.before);
    }
    assert!(stripped >= 1, "{:?}", report.entries);
}

#[test]
fn strip_and_the_size_report_cover_the_nss_modules() {
    // TASK-243: the modules ship in the image, so they are stripped and counted too.
    if !strip_available() || !cc_available() {
        skip_required("no strip or no C compiler");
        return;
    }
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let (tree, includes) = stage_with_includes(
        bin,
        &resolution,
        &dest,
        StageOptions {
            place: Placement {
                symlinks: SymlinkMode::CopyAll,
                at: None,
                named: None,
            },
            nss: &NssSelection::default(),
        },
    )
    .expect("stage");
    // A distro strips its modules, so one built here, with symbols, takes the staged one's place.
    let staged = walkdir::WalkDir::new(&dest)
        .into_iter()
        .filter_map(Result::ok)
        .find(|e| e.file_type().is_file() && e.file_name() == "libnss_dns.so.2")
        .expect("no staged NSS module");
    let src = tmp.path().join("nss.c");
    std::fs::write(&src, "int scratchsmith_nss(void) { return 0; }\n").unwrap();
    let built = tmp.path().join("libnss_dns.so.2");
    cc(&[
        "-g".as_ref(),
        "-shared".as_ref(),
        "-fPIC".as_ref(),
        "-o".as_ref(),
        built.as_os_str(),
        src.as_os_str(),
    ]);
    std::fs::copy(&built, staged.path()).unwrap();
    let report = strip_and_measure_with(
        &dest,
        &tree,
        &resolution,
        SizeOptions {
            extra: &includes.staged,
            strip: Some("strip"),
            upx: false,
        },
    )
    .expect("strip+measure");
    let module = report
        .entries
        .iter()
        .find(|e| e.path.ends_with("libnss_dns.so.2"))
        .unwrap_or_else(|| panic!("no NSS module in the report: {:?}", report.entries));
    assert!(module.after < module.before, "{module:?}");
    // nsswitch.conf and passwd are not shared objects, so they are neither stripped nor listed.
    assert!(
        !report.entries.iter().any(|e| e.path.ends_with("passwd")),
        "{:?}",
        report.entries
    );
}

#[test]
fn upx_compresses_the_binary_only() {
    // The small fixture is a real dynamic binary, fast to compress, so this stays quick where
    // a 40 MB self-pack would not.
    if !upx_available() {
        skip_required("no upx");
        return;
    }
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let resolution = resolve(bin, &Sysroot::new("/")).expect("resolution");

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let tree = stage(bin, &resolution, &dest, SymlinkMode::CopyAll).expect("stage");

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &resolution,
        SizeOptions {
            extra: &[],
            strip: None,
            upx: true,
        },
    )
    .expect("upx");
    assert!(report.upx, "report should flag upx");
    // The binary is the first target; UPX must shrink it. The loader/libs (later entries)
    // are deliberately left uncompressed, so the binary is the only one that changes.
    let binary = &report.entries[0];
    assert!(
        binary.after < binary.before,
        "upx should shrink the binary: {} -> {}",
        binary.before,
        binary.after
    );
}

// TASK-703: `--strip` with `--upx`. The strip comes first, since strip refuses a program that
// upx compressed, and the result still runs.
#[test]
fn strip_and_upx_together_give_a_program_that_runs() {
    if !upx_available() || !strip_available() || !cc_available() {
        skip_required("no upx, strip or C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("app.c");
    // Data that compresses, since upx refuses a program it cannot make smaller.
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         static const char pad[1 << 18] = {1};\n\
         __attribute__((noinline)) static int only_in_symtab(int i) { return pad[i]; }\n\
         int main(int argc, char **argv) { (void)argv; printf(\"runs %d\\n\", only_in_symtab(argc)); }\n",
    )
    .unwrap();
    let bin = tmp.path().join("app");
    cc(&["-o".as_ref(), bin.as_os_str(), src.as_os_str()]);
    let resolution = resolve(&bin, &Sysroot::new("/")).expect("resolution");
    let dest = tmp.path().join("rootfs");
    let tree = stage(&bin, &resolution, &dest, SymlinkMode::CopyAll).expect("stage");

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &resolution,
        SizeOptions {
            extra: &[],
            strip: Some("strip"),
            upx: true,
        },
    )
    .expect("strip and upx");

    assert!(report.stripped && report.upx);
    let app = dest.join(tree.entrypoint.strip_prefix("/").unwrap());
    let has = |path: &Path, text: &[u8]| {
        let bytes = std::fs::read(path).unwrap();
        bytes.windows(text.len()).any(|w| w == text)
    };
    assert!(has(&app, b"UPX!"), "upx did not compress the program");
    let ran = std::process::Command::new(&app).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "runs 0\n", "{ran:?}");
    // Unpacked again, it is the stripped program.
    let plain = tmp.path().join("plain");
    let unpacked = std::process::Command::new("upx")
        .args(["-q", "-d", "-o"])
        .args([&plain, &app])
        .output()
        .unwrap();
    assert!(unpacked.status.success(), "{unpacked:?}");
    assert!(has(&bin, b"only_in_symtab"));
    assert!(
        !has(&plain, b"only_in_symtab"),
        "the symbols are still there"
    );
}
