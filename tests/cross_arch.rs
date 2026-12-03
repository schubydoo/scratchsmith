//! TASK-051: pack an arm64 binary on an amd64 host from an arm64 `--sysroot`, then run what
//! was packed. CI installs the cross toolchain (`gcc-aarch64-linux-gnu`, whose root is
//! `/usr/aarch64-linux-gnu`) and `qemu-user` in both suite jobs, so these tests never skip
//! there. `qemu-aarch64 -L <rootfs>` runs the program against the staged tree, its loader cache
//! included, with no binfmt handler and no privileges.

use scratchsmith::pack::PackOptions;
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::{docker_available, skip_required, tool_available};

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
        sysroot: Some(PathBuf::from(CROSS_ROOT)),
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
// fails with the fix named, as a host fact rather than a usage error.
#[test]
fn a_smoke_run_of_an_arm64_image_runs_it_or_names_the_missing_emulator() {
    if !docker_available() {
        return skip_required("no Docker daemon");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(built) = build(&dir) else { return };
    let opts = PackOptions {
        smoke: true,
        ..opts()
    };
    let emulated = Path::new("/proc/sys/fs/binfmt_misc/qemu-aarch64").exists();
    match scratchsmith::pack::run(&built.greet, &opts) {
        Ok(report) => {
            assert!(emulated, "ran with no emulator registered");
            assert_eq!(report.smoke_ok, Some(true));
            if let Some(tag) = report.tag {
                let _ = Command::new("docker").args(["rmi", "-f", &tag]).output();
            }
        }
        Err(err) => {
            let text = format!("{err:#}");
            assert!(!emulated, "{text}");
            assert!(text.contains("linux/arm64"), "{text}");
            assert!(text.contains("no emulator registered"), "{text}");
            assert!(
                err.downcast_ref::<scratchsmith::cli::UsageError>()
                    .is_none(),
                "{text}"
            );
        }
    }
}

// The config of the one image in an OCI archive.
fn oci_config(archive: &Path) -> serde_json::Value {
    let mut blobs = std::collections::HashMap::new();
    let mut ar = tar::Archive::new(std::fs::File::open(archive).unwrap());
    for entry in ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
        blobs.insert(path.trim_start_matches("./").to_owned(), bytes);
    }
    let json = |name: &str| -> serde_json::Value {
        serde_json::from_slice(blobs.get(name).unwrap_or_else(|| panic!("no {name}"))).unwrap()
    };
    let blob = |digest: &serde_json::Value| {
        json(&format!(
            "blobs/{}",
            digest.as_str().unwrap().replacen(':', "/", 1)
        ))
    };
    let index = json("index.json");
    let manifest = blob(&index["manifests"][0]["digest"]);
    blob(&manifest["config"]["digest"])
}
