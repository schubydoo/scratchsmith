//! TASK-051: pack an arm64 binary on an amd64 host from an arm64 `--sysroot`, then run what
//! was packed. CI installs the cross toolchain (`gcc-aarch64-linux-gnu`, whose root is
//! `/usr/aarch64-linux-gnu`) and `qemu-user` in both suite jobs, so these tests never skip
//! there. `qemu-aarch64 -L <rootfs>` runs the program against the staged tree, its loader cache
//! included, with no binfmt handler and no privileges.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::pack::PackOptions;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{docker_available, own_name, skip_optional, skip_required, tool_available};

const CROSS_ROOT: &str = "/usr/aarch64-linux-gnu";
const CROSS_CC: &str = "aarch64-linux-gnu-gcc";

// The arm64 program and its library, built in `dir`. The program finds the library through a
// RUNPATH of `$ORIGIN/lib64` and libc through the loader cache. A second program finds its
// library through `$ORIGIN/$PLATFORM`, which the resolver must expand to `aarch64`.
struct Built {
    greet: PathBuf,
    plat: PathBuf,
}

fn build(dir: &Path) -> Option<Built> {
    if !tool_available(CROSS_CC) || !Path::new(CROSS_ROOT).join("lib/libc.so.6").exists() {
        skip_required("no arm64 cross toolchain (gcc-aarch64-linux-gnu)");
        return None;
    }
    let cc = |args: &[&str]| {
        let out = Command::new(CROSS_CC).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{CROSS_CC} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let app = dir.join("app");
    for sub in ["lib64", "aarch64"] {
        std::fs::create_dir_all(app.join(sub)).unwrap();
    }
    let src = |name: &str, body: &str| {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let lib = src(
        "greet.c",
        "const char *greet(void) { return \"hello from arm64\"; }\n",
    );
    let main = src(
        "main.c",
        "#include <stdio.h>\nconst char *greet(void);\nint main(void) { puts(greet()); return 0; }\n",
    );
    let at = |rel: &str| app.join(rel).to_str().unwrap().to_owned();
    for (out, soname) in [
        ("lib64/libgreet.so.1", "libgreet.so.1"),
        ("aarch64/libgreet.so.1", "libgreet.so.1"),
    ] {
        cc(&[
            "-shared",
            "-fPIC",
            &format!("-Wl,-soname,{soname}"),
            "-o",
            &at(out),
            &lib,
        ]);
    }
    // The link-time name, removed again so only the soname file ships.
    std::fs::copy(app.join("lib64/libgreet.so.1"), dir.join("libgreet.so")).unwrap();
    let dir_s = dir.to_str().unwrap();
    for (out, runpath) in [("greet", "$ORIGIN/lib64"), ("plat", "$ORIGIN/$PLATFORM")] {
        cc(&[
            "-o",
            &at(out),
            &main,
            "-L",
            dir_s,
            "-lgreet",
            "-Wl,--enable-new-dtags",
            &format!("-Wl,-rpath,{runpath}"),
        ]);
    }
    Some(Built {
        greet: app.join("greet"),
        plat: app.join("plat"),
    })
}

fn opts() -> PackOptions {
    PackOptions {
        sysroot: scratchsmith::resolver::Root::new(CROSS_ROOT),
        ..Default::default()
    }
}

// The staged tree runs under qemu-user: the arm64 loader from the root, libc through the cache
// that scratchsmith wrote in the arm64 format, and the program's own library by RUNPATH.
#[test]
fn an_arm64_binary_packed_from_an_arm64_root_runs_under_qemu() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    if !tool_available("qemu-aarch64") {
        return skip_required("no qemu-aarch64 (qemu-user)");
    }
    let rootfs = dir.join("rootfs");
    let report = scratchsmith::pack::stage_only(&built.greet, &rootfs, &opts()).unwrap();
    // The cache is in the arm64 format: the host's ldconfig would have written none of it.
    let cache = std::fs::read(rootfs.join("etc/ld.so.cache")).unwrap();
    let entries = scratchsmith::ldcache::parse(&cache).unwrap();
    let libc = entries.iter().find(|e| e.soname == b"libc.so.6");
    assert_eq!(libc.map(|e| e.flags), Some(0x0a03), "{entries:?}");
    let entry = rootfs.join(report.entrypoint.trim_start_matches('/'));
    let out = Command::new("qemu-aarch64")
        .arg("-L")
        .arg(&rootfs)
        .arg(&entry)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hello from arm64\n");
}

// Two copies of libgreet in one image: the packed program finds its own over a link in RUNPATH that the
// image lacks, so through the cache, and the added program finds the other one by RUNPATH. Each loads
// the copy that it resolved to, whichever directory sorts first.
#[test]
fn each_program_loads_the_copy_it_resolved_to_in_an_arm64_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    if !tool_available("qemu-aarch64") {
        return skip_required("no qemu-aarch64 (qemu-user)");
    }
    let app = dir.join("app");
    // `greet` searches lib64, which becomes a link to a directory that sorts after `aarch64`.
    std::fs::rename(app.join("lib64"), app.join("zz")).unwrap();
    std::os::unix::fs::symlink("zz", app.join("lib64")).unwrap();
    let src = dir.join("other.c");
    std::fs::write(
        &src,
        "const char *greet(void) { return \"the other copy\"; }\n",
    )
    .unwrap();
    let made = Command::new(CROSS_CC)
        .args(["-shared", "-fPIC", "-Wl,-soname,libgreet.so.1", "-o"])
        .args([&app.join("aarch64/libgreet.so.1"), &src])
        .status();
    assert!(made.unwrap().success());
    let rootfs = dir.join("rootfs");
    let opts = PackOptions {
        add_binaries: vec![
            scratchsmith::stager::AddFile::parse(built.plat.to_str().unwrap()).unwrap(),
        ],
        ..opts()
    };
    scratchsmith::pack::stage_only(&built.greet, &rootfs, &opts).unwrap();
    for (program, want) in [
        (&built.greet, "hello from arm64\n"),
        (&built.plat, "the other copy\n"),
    ] {
        let out = Command::new("qemu-aarch64")
            .arg("-L")
            .arg(&rootfs)
            .arg(rootfs.join(program.strip_prefix("/").unwrap()))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{out:?}");
    }
}

// TASK-1198. As for an image of the host: no CPU has the level `none`.
#[test]
fn an_arm64_loader_takes_the_baseline_and_not_a_hwcaps_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(_) = build(&dir) else { return };
    if !tool_available("qemu-aarch64") {
        return skip_required("no qemu-aarch64 (qemu-user)");
    }
    // An absolute --include is read under the root.
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("lib")).unwrap();
    for name in ["ld-linux-aarch64.so.1", "libc.so.6", "libdl.so.2"] {
        let lib = Path::new("lib").join(name);
        std::fs::copy(Path::new(CROSS_ROOT).join(&lib), root.join(&lib)).unwrap();
    }
    let (copy, baseline) = ("/a/glibc-hwcaps/none/libv.so", "/b/libv.so");
    let in_root = |path: &str| root.join(path.trim_start_matches('/'));
    let source = dir.join("v.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\nint value(void){return VALUE;}\n\
         int main(void){void*h=dlopen(\"libv.so\",RTLD_NOW);\
         return h?((int(*)(void))dlsym(h,\"value\"))():9;}",
    )
    .unwrap();
    let cc = |args: &[&str], out: &Path| {
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        let made = Command::new(CROSS_CC)
            .args(args)
            .arg("-o")
            .args([out, &source])
            .arg("-ldl")
            .status();
        assert!(made.unwrap().success());
    };
    let shared = ["-shared", "-fPIC", "-Wl,-soname,libv.so"];
    cc(&[&shared[..], &["-DVALUE=3"]].concat(), &in_root(copy));
    cc(&[&shared[..], &["-DVALUE=4"]].concat(), &in_root(baseline));
    let program = dir.join("v");
    cc(&["-DVALUE=5"], &program);
    for (includes, want) in [(vec![copy, baseline], 4), (vec![copy], 3)] {
        let rootfs = dir.join(format!("rootfs{want}"));
        let opts = PackOptions {
            sysroot: scratchsmith::resolver::Root::new(&root),
            includes: includes.into_iter().map(String::from).collect(),
            ..Default::default()
        };
        let report = scratchsmith::pack::stage_only(&program, &rootfs, &opts).unwrap();
        let warned = report
            .warnings
            .iter()
            .any(|w| w.contains(r#" for "libv.so""#));
        assert_eq!(warned, want == 3, "{:?}", report.warnings);
        let out = Command::new("qemu-aarch64")
            .arg("-L")
            .arg(&rootfs)
            .arg(rootfs.join(program.strip_prefix("/").unwrap()))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(want), "{out:?}");
    }
}

// glibc's loader compares a number in a library name as a C `int`, which wraps, and searches the cache by
// that order. The program finds each library over a link in RUNPATH that the image lacks, so only through
// the cache. In the order of the full numbers, the loader misses a name of the list in the file.
#[test]
fn the_loader_finds_each_library_with_a_number_past_int() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(_) = build(&dir) else { return };
    if !tool_available("qemu-aarch64") {
        return skip_required("no qemu-aarch64 (qemu-user)");
    }
    let app = dir.join("numbers");
    std::fs::create_dir_all(app.join("zz")).unwrap();
    std::os::unix::fs::symlink("zz", app.join("lib64")).unwrap();
    let empty = dir.join("empty.c");
    std::fs::write(&empty, "").unwrap();
    let main = dir.join("numbers.c");
    std::fs::write(&main, "int main(void) { return 0; }\n").unwrap();
    let names = ["libq0.so", "libq1500000000.so", "libq3000000000.so"]
        .into_iter()
        .chain(include_str!("wrapped-sonames.txt").lines());
    let mut libs = Vec::new();
    for name in names {
        let lib = app.join("zz").join(name);
        let made = Command::new(CROSS_CC)
            .args(["-shared", "-nostdlib", &format!("-Wl,-soname,{name}"), "-o"])
            .args([&lib, &empty])
            .status();
        assert!(made.unwrap().success());
        libs.push(lib);
    }
    let program = app.join("numbers");
    let made = Command::new(CROSS_CC)
        .args(["-Wl,--no-as-needed", "-Wl,--enable-new-dtags"])
        .args(["-Wl,-rpath,$ORIGIN/lib64", "-o"])
        .args([&program, &main])
        .args(&libs)
        .status();
    assert!(made.unwrap().success());
    let rootfs = dir.join("rootfs");
    scratchsmith::pack::stage_only(&program, &rootfs, &opts()).unwrap();
    let out = Command::new("qemu-aarch64")
        .arg("-L")
        .arg(&rootfs)
        .arg(rootfs.join(program.strip_prefix("/").unwrap()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

// `$PLATFORM` in an arm64 RUNPATH expands to `aarch64`, the loader's own value there.
#[test]
fn platform_in_an_arm64_runpath_expands_to_aarch64() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    let root = scratchsmith::resolver::Sysroot::new(CROSS_ROOT);
    let resolution = scratchsmith::resolver::resolve(&built.plat, &root).unwrap();
    assert!(resolution.missing.is_empty(), "{:?}", resolution.missing);
    let greet = resolution
        .libs
        .iter()
        .find(|l| l.soname == "libgreet.so.1")
        .unwrap();
    assert_eq!(greet.path, dir.join("app/aarch64/libgreet.so.1"));
}

// TASK-706. The user added the loader, so only libc comes with tini. The host's ldconfig would leave it
// out of the cache.
#[test]
fn a_dynamic_arm64_tini_gets_an_arm64_cache() {
    if !tool_available(CROSS_CC) || !Path::new(CROSS_ROOT).join("lib/libc.so.6").exists() {
        return skip_required("no arm64 cross toolchain (gcc-aarch64-linux-gnu)");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let root = dir.join("root");
    for sub in ["lib", "usr/bin"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    let loader = "lib/ld-linux-aarch64.so.1";
    for file in [loader, "lib/libc.so.6"] {
        std::fs::copy(Path::new(CROSS_ROOT).join(file), root.join(file)).unwrap();
    }
    let source = dir.join("main.c");
    std::fs::write(&source, "int main(void) { return 0; }\n").unwrap();
    for (out, link) in [("prog", "-static"), ("usr/bin/tini", "-pie")] {
        let mut cc = Command::new(CROSS_CC);
        cc.args([link, "-o"]).args([&root.join(out), &source]);
        let built = cc.output().unwrap();
        assert!(built.status.success(), "{built:?}");
    }
    let rootfs = dir.join("rootfs");
    let add = format!("{}:/{loader}", root.join(loader).display());
    let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--init", "-n", "--add-file", &add, "--sysroot"])
        .args([&root, Path::new("-o"), &rootfs, &root.join("prog")])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout) + String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{said}");
    assert!(!said.contains("/tini is not a static binary"), "{said}");
    let cache = std::fs::read(rootfs.join("etc/ld.so.cache")).unwrap();
    let entries = scratchsmith::ldcache::parse(&cache).unwrap();
    let libc = entries.iter().find(|e| e.soname == b"libc.so.6");
    assert_eq!(libc.map(|e| e.flags), Some(0x0a03), "{entries:?}");
}

// The OCI config names the binary's architecture, not the host's.
#[test]
fn an_arm64_pack_is_an_arm64_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    let archive = dir.join("image.tar");
    scratchsmith::pack::pack(
        &built.greet,
        &opts(),
        scratchsmith::pack::Sink::OciArchive(archive.clone()),
    )
    .unwrap();
    let config = oci_config(&archive);
    assert_eq!(config["architecture"], "arm64", "{config}");
    assert_eq!(config["os"], "linux", "{config}");
}

// `--smoke` runs the arm64 image with `--platform linux/arm64`. With an arm64 emulator
// registered (the test job's setup-qemu step), it runs. Without one (the coverage job), it
// fails with the fix named, as a host fact rather than a usage error. On a busy host (TASK-1206),
// docker may not end the run within the smoke run's 15 seconds. Without a clear answer of docker, that
// only warns, so try again.
#[test]
fn a_smoke_run_of_an_arm64_image_runs_it_or_names_the_missing_emulator() {
    if !docker_available() {
        return skip_required("no Docker daemon");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    let mut opts = PackOptions {
        smoke: true,
        ..opts()
    };
    // Else the pack warns of the link of `own_name`, and a warning can turn the error into a pass.
    opts.image.entrypoint = vec![built.greet.display().to_string()];
    let emulated = Path::new("/proc/sys/fs/binfmt_misc/qemu-aarch64").exists();
    let (_own, greet) = own_name(&built.greet);
    let name = greet.file_name().unwrap().to_str().unwrap();
    let tag = &*format!("scratchsmith/{name}:packed");
    let at_limit = |report: &scratchsmith::report::PackReport| {
        report.smoke_start_unproven || report.timings.smoke_ms.is_some_and(|ms| ms >= 15_000)
    };
    let run = || {
        // The warning of an earlier try does not count.
        scratchsmith::stderr::new_round();
        scratchsmith::pack::run(&greet, &opts)
    };
    let mut packed = run();
    for _ in 0..2 {
        if !emulated && packed.as_ref().is_ok_and(at_limit) {
            packed = run();
        }
    }
    match packed {
        Ok(report) if !emulated && at_limit(&report) => {
            skip_optional("docker did not end a smoke run in 15 seconds, three times");
        }
        Ok(report) => {
            assert!(emulated, "ran with no emulator registered");
            assert_eq!(report.tag.as_deref(), Some(tag));
            assert_eq!(report.smoke_ok, Some(true));
        }
        Err(err) => {
            let text = format!("{err:#}");
            assert!(!emulated, "{text}");
            assert!(text.contains("linux/arm64"), "{text}");
            assert!(text.contains("no emulator registered"), "{text}");
            assert!(
                err.downcast_ref::<scratchsmith::error::UsageError>()
                    .is_none(),
                "{text}"
            );
        }
    }
}

// The config of the one image in an OCI archive.
fn oci_config(archive: &Path) -> serde_json::Value {
    let (blobs, manifest) = common::read_oci_archive(archive);
    common::oci_blob(&blobs, &manifest["config"]["digest"])
}
