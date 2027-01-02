//! Packs against a `--sysroot` root, and other packs that check where each library comes from.
//! No test here needs a Docker daemon or the network. Most copy the loader and the libraries of
//! `/usr/bin/id` into a root (`mirror_libraries`) and skip without that program. One also needs
//! `cc` and the host's CA bundle. On a musl host most of them fail, because they look for glibc.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::pack::PackOptions;
use scratchsmith::resolver::{host_machine, resolve, Root, Sysroot};
use scratchsmith::stager::{AddFile, SymlinkMode};
use std::path::{Path, PathBuf};
use std::process::Command;

mod common;
use common::differential::{chroot_available, in_rootfs, text};
use common::{
    big_endian, cc, cc_available, dso_bytes, fake_rpm, fake_tools, fake_tools_dir, glibc_fixture,
    landlock_available, musl_gcc, refuse_system_call, settles, skip_optional, skip_required,
    small_fixture, small_program, static_cc_available, strip_available, tool_available,
    with_small_tmpdir, FAKE_SYFT,
};

// Copy `path` from the host into `root` at the same path, recreating every link on the way
// with its own value, so the copy resolves the way the host does. An absolute link value is
// kept as it is: `--sysroot` must resolve it inside the root.
fn mirror(path: &Path, root: &Path) {
    use std::path::{Component, PathBuf};
    let mut at = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(name) => at.push(name),
            // `at` is a real directory here, so `..` is its parent.
            Component::ParentDir => {
                at.pop();
                continue;
            }
            _ => continue,
        }
        let copy = root.join(at.strip_prefix("/").unwrap());
        let md = std::fs::symlink_metadata(&at).unwrap();
        if md.file_type().is_symlink() {
            let value = std::fs::read_link(&at).unwrap();
            if std::fs::symlink_metadata(&copy).is_err() {
                std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&value, &copy).unwrap();
            }
            mirror(&at.parent().unwrap().join(&value), root);
            // The rest of the walk goes on through the link's target.
            at = std::fs::canonicalize(&at).unwrap();
        } else if md.is_dir() {
            std::fs::create_dir_all(&copy).unwrap();
        } else if std::fs::symlink_metadata(&copy).is_err() {
            std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
            std::fs::copy(&at, &copy).unwrap();
        }
    }
}

// Every entry under `dir`: its path, and a link's value or a file's bytes.
fn tree(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            let md = std::fs::symlink_metadata(&path).unwrap();
            let what = if md.file_type().is_symlink() {
                format!("-> {}", std::fs::read_link(&path).unwrap().display())
            } else if md.is_dir() {
                todo.push(path.clone());
                "dir".to_string()
            } else {
                let bytes = std::fs::read(&path).unwrap();
                format!(
                    "{} bytes, sum {}",
                    bytes.len(),
                    bytes.iter().map(|&b| u64::from(b)).sum::<u64>()
                )
            };
            out.push((path.strip_prefix(dir).unwrap().display().to_string(), what));
        }
    }
    out.sort();
    out
}

// Mirror into `root` the loader, the libraries and the NSS modules that `bin` loads on the
// host, and return the host's resolution.
fn mirror_libraries(bin: &Path, root: &Path) -> scratchsmith::resolver::Resolution {
    let resolution = resolve(bin, &Sysroot::new("/")).unwrap();
    let interp = resolution.interpreter.as_ref().expect("a dynamic fixture");
    mirror(Path::new(&interp.image_path), root);
    for lib in &resolution.libs {
        mirror(&lib.path, root);
        // The name the loader searches for, a link to the versioned file.
        let soname = lib.path.parent().unwrap().join(&lib.soname);
        if soname.exists() {
            mirror(&soname, root);
        }
    }
    for module in NSS_MODULES {
        let path = libc_dir(&resolution).join(module);
        if path.exists() {
            mirror(&path, root);
        }
    }
    resolution
}

const NSS_MODULES: [&str; 3] = ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"];

fn libc_dir(resolution: &scratchsmith::resolver::Resolution) -> std::path::PathBuf {
    let libc = resolution
        .libs
        .iter()
        .find(|l| l.soname.starts_with("libc.so"));
    libc.unwrap().path.parent().unwrap().to_path_buf()
}

fn mode(at: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(at).unwrap().permissions().mode() & 0o7777
}

fn chmod(at: &Path, to: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(to)).unwrap();
    // A chmod can drop a setgid bit without an error.
    assert_eq!(mode(at), to, "{}", at.display());
}

// A root in `base` with `app/prog`, a locale and the libraries of `bin`, and three files beside
// the root to add. Returns each file with a special bit: its image path, its mode and the bits.
fn root_with_setuid_files(bin: &Path, base: &Path) -> Vec<(String, u32, &'static str)> {
    let root = base.join("root");
    let resolution = mirror_libraries(bin, &root);
    let real = |path: &Path| {
        let real = std::fs::canonicalize(path).unwrap();
        real.strip_prefix("/").unwrap().display().to_string()
    };
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::copy(bin, root.join("app/prog")).unwrap();
    let locale = "usr/lib/locale/xx_XX.UTF-8/LC_MESSAGES/SYS_LC_MESSAGES";
    std::fs::create_dir_all(root.join(locale).parent().unwrap()).unwrap();
    std::fs::write(root.join(locale), "m").unwrap();
    for (name, mode) in [("data", 0o1640), ("tool", 0o2711), ("plain", 0o751)] {
        std::fs::copy(bin, base.join(name)).unwrap();
        chmod(&base.join(name), mode);
    }
    let libc = libc_dir(&resolution);
    let mut files = vec![
        ("app/prog".to_string(), 0o6755, "setuid and setgid bits"),
        (real(&libc.join("libc.so.6")), 0o4755, "setuid bit"),
        (real(&libc.join("libnss_files.so.2")), 0o2644, "setgid bit"),
        (locale.to_string(), 0o1644, "sticky bit"),
    ];
    for (at, to, _) in &files {
        chmod(&root.join(at), *to);
    }
    // The loader is staged at the name in the program, which can be a link.
    let loader = &resolution.interpreter.as_ref().unwrap().image_path;
    chmod(&root.join(real(loader)), 0o4755);
    let loader = loader.strip_prefix("/").unwrap().display().to_string();
    files.push((loader, 0o4755, "setuid bit"));
    files.push(("opt/data".into(), 0o1640, "sticky bit"));
    files.push(("opt/tool".into(), 0o2711, "setgid bit"));
    files
}

// TASK-830: a staged file belongs to the user who packs, so a setuid bit of its source would give
// that user's identity to whoever runs it. A root holds such files, as a distro's `su`.
#[test]
fn a_rootfs_holds_no_setuid_setgid_or_sticky_file() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no dynamic glibc id binary to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let want = root_with_setuid_files(Path::new(bin), &base);

    let pack = |args: &[&str], missing_tmpdir: bool| {
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.current_dir(&base)
            .args(["pack", "--sysroot", "root", "--packages", "none", "--tmp"])
            .args(["--locale", "xx_XX.UTF-8", "--add-file"])
            .arg(format!("{}:/opt/data", base.join("data").display()))
            .arg("--add-file")
            .arg(format!("{}:/opt/plain", base.join("plain").display()))
            .arg("--add-binary")
            .arg(format!("{}:/opt/tool", base.join("tool").display()))
            .args(args)
            .arg("root/app/prog");
        if missing_tmpdir {
            pack.env("TMPDIR", base.join("missing"));
        }
        pack.output().unwrap()
    };
    let json = ["--format", "json"];
    let too_big = ["--max-size", "1"];
    for (name, args, missing_tmpdir, code) in [
        ("copied", &json, false, 0),
        ("in-place", &json, true, 0),
        ("failed", &too_big, false, 1),
        ("failed-in-place", &too_big, true, 1),
    ] {
        let run = pack(&[&["-n", "-o", name], &args[..]].concat(), missing_tmpdir);
        let err = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(code), "{name}: {err}");
        assert_eq!(
            err.contains("the pack stages it in"),
            missing_tmpdir,
            "{name}: {err}"
        );
        let said: Vec<String> = if code == 0 {
            let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
            let warnings = report["warnings"].as_array().unwrap().iter();
            warnings.map(|w| w.as_str().unwrap().to_string()).collect()
        } else {
            err.lines().map(String::from).collect()
        };
        let staged = base.join(name);
        for (at, was, bits) in &want {
            assert_eq!(mode(&staged.join(at)), was & 0o777, "{name}: {at}");
            let line = format!("cleared the {bits} of /{at} (its source has mode {was:04o})");
            let count = said.iter().filter(|w| w.contains(&line)).count();
            assert_eq!(count, 1, "{name}: {line}: {said:#?}");
        }
        let all = said.iter().filter(|w| w.contains("cleared the")).count();
        assert_eq!(all, want.len(), "{name}: {said:#?}");
        assert_eq!(mode(&staged.join("opt/plain")), 0o751, "{name}");
        assert_eq!(mode(&staged.join("tmp")), 0o1777, "{name}");
        for (at, what) in tree(&staged) {
            if what.contains("bytes") {
                assert_eq!(mode(&staged.join(&at)) & 0o7000, 0, "{name}: {at}");
            }
        }
    }

    // An image layer sets its own modes, so there is nothing to say.
    let run = pack(&["--oci-archive", "app.tar"], false);
    let said = text(&run);
    assert!(run.status.success(), "{said}");
    assert!(!said.contains("cleared the"), "{said}");
}

// TASK-1039, on the root's own database.
#[test]
fn a_dpkg_lookup_under_a_sysroot_that_exits_1_with_its_own_error_is_a_failed_lookup() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
    mirror_libraries(bin, &root);
    let admin = root.join("var/lib/dpkg");
    std::fs::create_dir_all(admin.join("info")).unwrap();
    std::fs::write(admin.join("status"), "Package: libc6\n").unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=fakeroot\n").unwrap();
    let base = ["--sysroot".as_ref(), root.as_os_str()];
    common::check_locked_dpkg_lookup(tmp.path(), &base, bin);
}

// An absolute link under `--sysroot` whose target the root lacks is missing, even when the
// host has a file there: the host's copy would ship without a word, and for an NSS module it
// would not match the staged libc.
#[test]
fn a_sysroot_link_to_a_file_only_the_host_has_is_missing() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
    let resolution = mirror_libraries(bin, &root);
    // Each file moves out of the root to a host directory, and its place in the root becomes
    // an absolute link to the new host path, which the root does not have.
    let host_only = tmp.path().join("host-only");
    std::fs::create_dir_all(&host_only).unwrap();
    let relink = |host: &Path| {
        let name = host.file_name().unwrap();
        let in_root = root.join(host.strip_prefix("/").unwrap());
        std::fs::rename(&in_root, host_only.join(name)).unwrap();
        let target = std::fs::canonicalize(host_only.join(name)).unwrap();
        std::os::unix::fs::symlink(&target, &in_root).unwrap();
        assert!(in_root.exists(), "the host follows {}", in_root.display());
    };
    let opts = PackOptions {
        sysroot: Root::new(root.clone()),
        ..Default::default()
    };
    let module = libc_dir(&resolution).join("libnss_files.so.2");
    if module.exists() {
        relink(&std::fs::canonicalize(&module).unwrap());
        let report = scratchsmith::pack::stage_only(bin, &tmp.path().join("nss"), &opts).unwrap();
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w == "NSS module not found: libnss_files.so.2"),
            "{:?}",
            report.warnings
        );
    } else {
        skip_required("no libnss_files.so.2 beside libc, so the NSS module half does not run");
    }
    let lib = resolution
        .libs
        .iter()
        .find(|l| !l.soname.starts_with("libc.so"))
        .unwrap_or(&resolution.libs[0]);
    relink(&lib.path);
    let err = scratchsmith::pack::stage_only(bin, &tmp.path().join("lib"), &opts).unwrap_err();
    assert!(format!("{err:#}").contains(&lib.soname), "{err:#}");
}

// TASK-310 (F1): under `--sysroot`, an NSS module that is a link to a file in the root that
// glibc cannot load, here a registry credential, refuses the pack and does not ship.
#[test]
fn a_sysroot_nss_module_linked_to_a_secret_refuses_the_pack() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
    let resolution = mirror_libraries(bin, &root);
    let module = root.join(
        libc_dir(&resolution)
            .join("libnss_dns.so.2")
            .strip_prefix("/")
            .unwrap(),
    );
    std::fs::create_dir_all(root.join("root/.docker")).unwrap();
    let secret: &[u8] = b"{\"auths\":{\"registry\":\"secret-token-nss\"}}";
    std::fs::write(root.join("root/.docker/config.json"), secret).unwrap();
    let _ = std::fs::remove_file(&module);
    std::fs::create_dir_all(module.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/root/.docker/config.json", &module).unwrap();
    let opts = PackOptions {
        sysroot: Root::new(root.clone()),
        ..Default::default()
    };
    let out = tmp.path().join("out");
    let err = scratchsmith::pack::stage_only(bin, &out, &opts).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("`libnss_dns.so.2`") && err.contains("not an ELF"),
        "{err}"
    );
    assert!(
        !walkdir::WalkDir::new(&out)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .any(|e| std::fs::read(e.path()).is_ok_and(|b| b == secret)),
        "the secret shipped"
    );
}

// TASK-370 (F74), TASK-405: a library swapped for a link to a secret after its dependencies
// were resolved, and before the stager copies it, does not ship. The resolver holds each file
// it read open, so the copy is the library it read.
#[test]
fn a_library_swapped_for_a_secret_after_resolution_does_not_ship() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
    mirror_libraries(bin, &root);
    let resolution = resolve(bin, &Sysroot::new(&root)).unwrap();
    for lib in &resolution.libs {
        assert!(
            resolution.pins.get(&lib.path).is_some(),
            "{lib:?} is not held"
        );
    }
    if let Some(interp) = &resolution.interpreter {
        assert!(
            resolution.pins.get(&interp.source).is_some(),
            "the loader is not held"
        );
    }
    let lib = &resolution.libs[0];
    let original = std::fs::read(&lib.path).unwrap();
    std::fs::create_dir_all(root.join("root/.docker")).unwrap();
    let secret = root.join("root/.docker/config.json");
    std::fs::write(&secret, b"{\"auths\":{}}").unwrap();
    std::fs::remove_file(&lib.path).unwrap();
    std::os::unix::fs::symlink(&secret, &lib.path).unwrap();
    let out = tmp.path().join("out");
    scratchsmith::stager::stage(bin, &resolution, &out, SymlinkMode::default()).unwrap();
    let shipped = walkdir::WalkDir::new(&out)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .any(|e| std::fs::read(e.path()).is_ok_and(|b| b == b"{\"auths\":{}}"));
    assert!(!shipped, "the secret shipped");
    let staged = walkdir::WalkDir::new(&out)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .any(|e| std::fs::read(e.path()).is_ok_and(|b| b == original));
    assert!(staged, "the library the resolver read was not staged");
}

// TASK-409: an `--include`d file, an ELF or a data file, swapped for a link to a secret after
// the resolution and before the copy does not ship. The resolver holds it open like a library.
#[test]
fn an_include_swapped_for_a_secret_after_resolution_does_not_ship() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let libc = resolve(bin, &Sysroot::new(Path::new("/")))
        .unwrap()
        .libs
        .into_iter()
        .find(|l| l.soname == "libc.so.6")
        .expect("id links libc");
    let elf = base.join("plugins/libplugin.so");
    let data = base.join("plugins/plugin.conf");
    std::fs::create_dir_all(elf.parent().unwrap()).unwrap();
    std::fs::copy(&libc.path, &elf).unwrap();
    std::fs::write(&data, b"plugin = on\n").unwrap();
    let includes = [elf.display().to_string(), data.display().to_string()];
    let resolution = scratchsmith::resolver::resolve_with_includes(
        bin,
        &Sysroot::new(Path::new("/")),
        &includes,
    )
    .unwrap();
    for path in [&elf, &data] {
        assert!(resolution.pins.get(path).is_some(), "{path:?} is not held");
    }
    let originals = [std::fs::read(&elf).unwrap(), std::fs::read(&data).unwrap()];
    let secret = base.join("secret.json");
    std::fs::write(&secret, b"{\"auths\":{}}").unwrap();
    for path in [&elf, &data] {
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(&secret, path).unwrap();
    }
    let out = base.join("out");
    scratchsmith::stager::stage(bin, &resolution, &out, SymlinkMode::default()).unwrap();
    let files: Vec<Vec<u8>> = walkdir::WalkDir::new(&out)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| std::fs::read(e.path()).ok())
        .collect();
    assert!(
        !files.iter().any(|b| b == b"{\"auths\":{}}"),
        "the secret shipped"
    );
    // Each at its own image path: the ELF include is a copy of libc, which stages anyway.
    for (path, original) in [&elf, &data].into_iter().zip(&originals) {
        let staged = out.join(resolution.image_path(path).strip_prefix("/").unwrap());
        assert_eq!(
            &std::fs::read(&staged).unwrap(),
            original,
            "{path:?} was not staged from what the resolver read"
        );
    }
}

// TASK-339 (F46), TASK-331 (F18): a binary, `--add-binary` or `--add-file` named inside
// `--sysroot` is found as the root sees it. A link in the root that leads to a host file
// refuses the pack, and the host file does not ship.
#[test]
fn a_sysroot_link_to_a_host_file_refuses_the_pack() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(bin, &root);
    // A host ELF and a host secret outside the root, and links in the root that name them by
    // their host paths, absolute and through `..`.
    let host_elf = base.join("host/app");
    std::fs::create_dir_all(host_elf.parent().unwrap()).unwrap();
    std::fs::copy(bin, &host_elf).unwrap();
    std::fs::write(base.join("host/secret"), b"secret").unwrap();
    std::fs::create_dir_all(root.join("opt")).unwrap();
    std::os::unix::fs::symlink(&host_elf, root.join("opt/abs")).unwrap();
    std::os::unix::fs::symlink("../../host/app", root.join("opt/up")).unwrap();
    std::os::unix::fs::symlink(base.join("host/secret"), root.join("opt/secret")).unwrap();
    let packs = |binary: &Path, opts: PackOptions| {
        let out = tmp.path().join("out");
        let _ = std::fs::remove_dir_all(&out);
        let got = scratchsmith::pack::stage_only(binary, &out, &opts);
        let shipped = walkdir::WalkDir::new(&out)
            .into_iter()
            .flatten()
            .any(|e| e.file_name() == "secret" || e.path().ends_with("host/app"));
        (got.map(|_| ()), shipped)
    };
    let sysroot = || PackOptions {
        sysroot: Root::new(root.clone()),
        ..Default::default()
    };
    // The root spelled through a host link to it takes the root's walk too.
    std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
    // And so does a host link to the link in the root.
    for link in ["abs", "up", "secret"] {
        std::os::unix::fs::symlink(root.join("opt").join(link), base.join(link)).unwrap();
    }
    for link in [
        "alias/opt/abs",
        "alias/opt/up",
        "root/opt/abs",
        "root/opt/up",
        "abs",
        "up",
    ] {
        let (got, shipped) = packs(&base.join(link), sysroot());
        let err = format!("{:#}", got.expect_err(link));
        assert!(err.contains("not in the --sysroot root"), "{link}: {err}");
        assert!(!shipped, "{link}");
        let (got, shipped) = packs(
            bin,
            PackOptions {
                add_binaries: vec![scratchsmith::stager::AddFile {
                    src: base.join(link),
                    dst: "/usr/local/bin/extra".into(),
                    bare: false,
                }],
                ..sysroot()
            },
        );
        let err = format!("{:#}", got.expect_err(link));
        assert!(err.contains("--add-binary"), "{link}: {err}");
        assert!(!shipped, "{link}");
    }
    for link in ["root/opt/secret", "secret"] {
        let (got, shipped) = packs(
            bin,
            PackOptions {
                add_files: vec![scratchsmith::stager::AddFile {
                    src: base.join(link),
                    dst: "/etc/secret".into(),
                    bare: false,
                }],
                symlinks: scratchsmith::stager::SymlinkMode::CopyAll,
                ..sysroot()
            },
        );
        let err = format!("{:#}", got.expect_err(link));
        assert!(err.contains("--add-file"), "{link}: {err}");
        assert!(!shipped, "{link}");
    }
    // A link that stays in the root still packs, from the root's own file.
    std::fs::create_dir_all(root.join("srv")).unwrap();
    std::fs::copy(bin, root.join("srv/app")).unwrap();
    std::os::unix::fs::symlink("/srv/app", root.join("opt/inside")).unwrap();
    let (got, _) = packs(&root.join("opt/inside"), sysroot());
    got.expect("a link inside the root packs");
    // With links kept, the name the user typed links back to the binary, also when the root
    // is spelled another way.
    for named in [root.join("opt/inside"), base.join("alias/opt/inside")] {
        let (got, _) = packs(
            &named,
            PackOptions {
                symlinks: scratchsmith::stager::SymlinkMode::Preserve,
                ..sysroot()
            },
        );
        got.expect("a link inside the root packs");
        let out = tmp.path().join("out");
        let link = std::fs::read_link(out.join("opt/inside"))
            .unwrap_or_else(|e| panic!("{}: no link back: {e}", named.display()));
        assert_eq!(link, Path::new("../srv/app"), "{}", named.display());
    }
}

// TASK-051 slice 2: a copy of the host's libraries under `--sysroot` stages the same tree as
// the host itself, so every file read under the root lands at its path without the prefix. Only the host's
// own pack has the cache of its `ldconfig`, and both caches list the same.
#[test]
fn a_sysroot_with_a_copy_of_the_host_libraries_stages_the_same_tree() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    mirror_libraries(bin, &root);

    let host = tmp.path().join("host");
    let report = scratchsmith::pack::stage_only(bin, &host, &PackOptions::default()).unwrap();
    assert_eq!(report.sysroot, "/");
    let under = tmp.path().join("under");
    let opts = PackOptions {
        sysroot: Root::new(std::fs::canonicalize(&root).unwrap()),
        ..Default::default()
    };
    let report = scratchsmith::pack::stage_only(bin, &under, &opts).unwrap();
    assert_eq!(
        report.sysroot,
        std::fs::canonicalize(&root).unwrap().display().to_string()
    );
    let [own, ldconfig] = [&under, &host].map(|image| {
        let cache = image.join("etc/ld.so.cache");
        let listed = scratchsmith::ldcache::parse(&std::fs::read(&cache).unwrap()).unwrap();
        std::fs::remove_file(cache).unwrap();
        listed
    });
    assert_eq!(own, ldconfig);
    assert_eq!(tree(&under), tree(&host));
}

// TASK-486: the order of the report's `warnings`, with one each from the CLI, the binary, its
// libraries, the staged tree, the files the flags add, the package lookup and the image config.
// tests/cli.rs has the order of the package-record warnings.
#[test]
fn the_report_lists_its_warnings_in_the_order_of_the_pack_steps() {
    if !cc_available() || glibc_fixture().is_none() {
        return skip_required("no C compiler, or no glibc host");
    }
    if !Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
        return skip_required("no CA bundle at /etc/ssl/certs/ca-certificates.crt");
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("root");
    let app = root.join("app");
    std::fs::create_dir_all(&app).unwrap();
    let source = tmp.path().join("prog.c");
    std::fs::write(
        &source,
        "#include <dlfcn.h>\nint main(void){return dlopen(\"x\",2)?0:0;}",
    )
    .unwrap();
    let prog = app.join("prog");
    cc(&[
        source.as_os_str(),
        "-o".as_ref(),
        prog.as_ref(),
        "-ldl".as_ref(),
    ]);
    let resolution = mirror_libraries(&prog, &root);
    let _ = std::fs::remove_file(
        root.join(libc_dir(&resolution).strip_prefix("/").unwrap())
            .join("libnss_dns.so.2"),
    );
    // One needed version becomes GLIBC_2.99, at the same length.
    let mut bytes = std::fs::read(&prog).unwrap();
    let at = bytes
        .windows(11)
        .position(|w| {
            w.starts_with(b"GLIBC_2.") && w[8..10].iter().all(u8::is_ascii_digit) && w[10] == 0
        })
        .expect("a two-digit GLIBC_2.x version");
    bytes[at + 8..at + 10].copy_from_slice(b"99");
    std::fs::write(&prog, bytes).unwrap();
    let link = app.join("link");
    std::os::unix::fs::symlink("prog", &link).unwrap();
    let gone = app.join("gone");
    std::os::unix::fs::symlink("nowhere", &gone).unwrap();
    std::fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    std::fs::write(root.join("var/lib/dpkg/status"), "Package: a\n").unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[
            ("upx", "exit 0"),
            // The target directory is the last argument.
            ("localedef", r#"for a; do :; done; mkdir -p "$a""#),
            // It answers the probe and fails every lookup.
            ("dpkg-query", r#"[ "$1" = --version ] || exit 2"#),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--format", "json", "--upx", "--ca-certs"])
        .args(["--user", "0", "--locale", "en_US.UTF-8"])
        // `sbom` has no reader here, and `report` asks for the lookup.
        .args(["--packages", "report,sbom", "--sbom-file", "unused.json"])
        .args(["--symlinks", "skip-unsafe", "--add-file"])
        .arg(format!("{}:/etc/gone", gone.display()))
        .arg("--sysroot")
        .arg(&root)
        .arg("--oci-archive")
        .arg(tmp.path().join("image.tar"))
        .arg(&link)
        .env("PATH", &tools)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings: Vec<&str> = report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    let expected = [
        "--sbom-file is set, but --sbom is not on",
        "binary references dlopen",
        "--upx compresses the binary",
        "needs GLIBC_2.99 from ",
        "NSS module not found: libnss_dns.so.2",
        "is a link to ",
        "--ca-certs: --sysroot ",
        "--add-file: skipped /etc/gone",
        "--locale en_US.UTF-8: --sysroot ",
        "staged 1 locale(s), but the image sets no LANG",
        "--packages sbom: neither --sbom nor --scan is on",
        "package lookup failed: ",
        "--user 0 runs the image as root",
    ];
    assert_eq!(warnings.len(), expected.len(), "{warnings:#?}");
    for (warning, part) in warnings.iter().zip(expected) {
        assert!(warning.contains(part), "no {part:?} here: {warnings:#?}");
    }
}

// The data of `en_US` tells its character map, so glibc loads it for `en_US.UTF-8` or refuses it.
#[test]
fn a_staged_locale_is_checked_by_the_character_map_of_its_data() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let root = tmp.path().join("root");
    mirror_libraries(&bin, &root);
    let locale = root.join("usr/lib/locale/en_US");
    std::fs::create_dir_all(&locale).unwrap();
    for (charmap, warns) in [("UTF-8", false), ("ISO-8859-1", true)] {
        // As `localedef` writes it: the magic, a count, two offsets, and the two values.
        let head = b"\x1e\x11\x03\x20\x02\0\0\0\x10\0\0\0\x11\0\0\0\x02";
        let file = [&head[..], charmap.as_bytes(), b"\0"].concat();
        std::fs::write(locale.join("LC_MEASUREMENT"), file).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--format", "json"])
            .args([
                "--locale",
                "en_US",
                "--env",
                "LANG=en_US.UTF-8",
                "--sysroot",
            ])
            .args([&root, Path::new("-o"), &tmp.path().join(charmap), &bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let told = report["warnings"].to_string().contains("en_US");
        assert_eq!(told || stderr.contains("en_US"), warns, "{report} {stderr}");
    }
}

// TASK-286: the recipe in docs/platforms.md ("Unpack the image once") without the network.
// An image stands in for the distro image: `pack --oci-archive` writes one that holds this
// host's libraries, `unpack` extracts it, and a pack against that root stages the same tree
// as a pack against the host.
#[test]
fn a_root_unpacked_from_an_image_packs_like_the_host() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&std::ffi::OsStr]| {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let archive = tmp.path().join("distro.oci.tar");
    let root = tmp.path().join("root");
    let host = tmp.path().join("host");
    let under = tmp.path().join("under");
    run(&[
        "pack".as_ref(),
        "--oci-archive".as_ref(),
        archive.as_os_str(),
        fixture.as_os_str(),
    ]);
    run(&["unpack".as_ref(), archive.as_os_str(), root.as_os_str()]);
    run(&[
        "pack".as_ref(),
        "-n".as_ref(),
        "-o".as_ref(),
        host.as_os_str(),
        fixture.as_os_str(),
    ]);
    run(&[
        "pack".as_ref(),
        "--sysroot".as_ref(),
        root.as_os_str(),
        "-n".as_ref(),
        "-o".as_ref(),
        under.as_os_str(),
        fixture.as_os_str(),
    ]);
    // The image root holds only what the first pack staged, so the host's alias of the
    // loader under the library directory is not in it, and ld.so.cache lists one entry
    // less. Every other file and soname link comes out the same.
    let staged = |dir: &Path| {
        tree(dir)
            .into_iter()
            .filter(|(path, kind)| {
                let name = path.rsplit('/').next().unwrap_or(path);
                path != "etc/ld.so.cache" && !(kind.starts_with("->") && name.starts_with("ld-"))
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(staged(&under), staged(&host));
}

// TASK-802. rpm creates a missing database file through a dangling link, and Berkeley DB makes its
// files where a `DB_CONFIG` file says. The fake rpm does both in the root it is given, so with a
// trap in the root's database, a file outside the root shows that rpm was run on it in place.
#[test]
fn a_trap_in_a_root_s_rpm_database_makes_no_file_outside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    rpm.answer(
        r#"  "--root "*) db="$2$FAKE_DB"; : >> "$db/rpmdb.sqlite"
    if [ -f "$db/DB_CONFIG" ]; then read -r _ dir < "$db/DB_CONFIG"; : > "$dir/Packages"; fi
    case "$*" in
      *"--whatprovides rpm") echo rpm ;;
      *" -qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
      *) echo "package is not installed"; exit 1 ;;
    esac ;;"#,
    );
    let planted = base.join("planted");
    std::fs::create_dir(&planted).unwrap();
    for trap in ["none", "link", "config"] {
        let root = base.join(trap);
        mirror_libraries(&bin, &root);
        let db = root.join("var/lib/rpm");
        std::fs::create_dir_all(&db).unwrap();
        match trap {
            "link" => {
                std::os::unix::fs::symlink(planted.join("db"), db.join("rpmdb.sqlite")).unwrap();
            }
            "config" => {
                let line = format!("set_data_dir {}\n", planted.display());
                std::fs::write(db.join("DB_CONFIG"), line).unwrap();
            }
            _ => {}
        }
        let before = tree(&root);
        let out = rpm
            .command()
            .env("FAKE_DB", "/var/lib/rpm")
            .args(["pack", "--no-build", "--format", "json"])
            .args(["--packages", "report", "--sysroot"])
            .arg(&root)
            .arg("-o")
            .arg(base.join(format!("out-{trap}")))
            .arg(&bin)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{trap}: {stderr}");
        assert_eq!(tree(&planted), [], "{trap}: a file outside the root");
        assert_eq!(tree(&root), before, "{trap}: the root changed");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["packages"][0]["name"], "a", "{trap}: {report}");
    }
    let calls = rpm.calls();
    let roots: Vec<_> = calls.iter().filter(|c| c[2] == "--root").collect();
    assert!(roots.len() > 3, "{calls:#?}");
    assert!(
        roots.iter().all(|c| !Path::new(&c[3]).starts_with(&base)),
        "rpm was given the root itself: {roots:#?}"
    );
}

// The shell line of a fake tool that tries to write the file `name` beside the root.
fn writes_beside(base: &Path, name: &str) -> String {
    format!(
        "{{ echo x > '{}/beside/{name}'; }} 2> /dev/null",
        base.display()
    )
}

// A root under `base` with the package database file `db`, and packs of a small program against it
// with the fake tools in `tools`.
struct Confined<'a> {
    base: &'a Path,
    tools: &'a Path,
    bin: PathBuf,
}

impl<'a> Confined<'a> {
    fn new(base: &'a Path, tools: &'a Path, db: &str) -> Option<Self> {
        if !landlock_available() {
            skip_required("no Landlock with TCP rules");
            return None;
        }
        let Some(bin) = small_program(base) else {
            skip_required("no program to pack");
            return None;
        };
        let root = base.join("root");
        mirror_libraries(&bin, &root);
        for (path, bytes) in [(db, "x"), ("etc/os-release", "ID=root\n")] {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), bytes).unwrap();
        }
        Some(Self { base, tools, bin })
    }

    // The outcome of a pack with `args`, the files that the tools made beside the root, and the
    // staged tree. `change` sets up the command first.
    fn pack(
        &self,
        args: &[&str],
        change: impl FnOnce(&mut Command),
    ) -> (std::process::Output, Vec<String>, tempfile::TempDir) {
        let beside = self.base.join("beside");
        std::fs::create_dir(&beside).unwrap();
        let out = tempfile::tempdir_in(self.base).unwrap();
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.env("PATH", self.tools)
            .env("FAKE_DB", "/var/lib/rpm")
            .env("FAKE_HEADERS", self.base.join("headers"))
            .env("FAKE_LOG", self.base.join("log"))
            .env_remove("LD_PRELOAD")
            .args(["pack", "--no-build", "--format", "json", "--sysroot"])
            .args([&self.base.join("root"), Path::new("-o")])
            .args([&out.path().join("out"), &self.bin])
            .args(args);
        change(&mut pack);
        let packed = pack.output().unwrap();
        let mut made: Vec<_> = std::fs::read_dir(&beside)
            .unwrap()
            .map(|made| made.unwrap().file_name().into_string().unwrap())
            .collect();
        made.sort();
        std::fs::remove_dir_all(&beside).unwrap();
        (packed, made, out)
    }
}

const IMAGE: [&str; 4] = ["--packages", "report", "--packages", "image"];

// The fake `tools` each try to write one of the files `tried` beside the root, whose database is the
// file `db`. With `auto` and `on` they cannot. The packages, their record at `record` and the messages
// are the same for each value.
fn tools_write_only_in_the_copy(base: &Path, tools: &Path, tried: &[&str], db: &str, record: &str) {
    let Some(confined) = Confined::new(base, tools, db) else {
        return;
    };
    for (mode, expected) in [
        (&[][..], tried),
        (&["--packages-confine", "off"], tried),
        (&["--packages-confine", "auto"], &[]),
        (&["--packages-confine", "on"], &[]),
    ] {
        let (packed, made, out) = confined.pack(&[&IMAGE[..], mode].concat(), |_| ());
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert!(packed.status.success(), "{mode:?}: {stderr}");
        assert_eq!(stderr, "", "{mode:?}");
        assert_eq!(made, expected, "{mode:?}: files outside the copy");
        let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
        assert_eq!(report["packages"][0]["name"], "a", "{mode:?}: {report}");
        assert_eq!(report["warnings"], serde_json::json!([]), "{mode:?}");
        assert!(out.path().join("out").join(record).is_file(), "{mode:?}");
    }
}

const RPM_DB: &str = "var/lib/rpm/rpmdb.sqlite";

// A fake rpm that tries to write beside the root in each of its two queries.
fn rpm_that_writes(base: &Path) -> common::FakeRpm {
    let rpm = fake_rpm(base);
    let (provider, owner) = (writes_beside(base, "rpm-q"), writes_beside(base, "rpm-qf"));
    rpm.answer(&format!(
        r#"  "--root "*" --whatprovides rpm") {provider}; echo rpm ;;
  "--root "*" -qf "*) {owner}; printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;"#
    ));
    // For a root, the call starts with `--root`.
    rpm.exportdb(":;;\n  --root) /bin/cat \"$FAKE_HEADERS\"");
    rpm
}

#[test]
fn rpm_on_a_root_s_database_writes_only_in_the_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let rpm = rpm_that_writes(&base);
    tools_write_only_in_the_copy(&base, &rpm.tools, &["rpm-q", "rpm-qf"], RPM_DB, RPM_DB);
}

#[test]
fn rpmdb_on_a_root_s_headers_writes_only_in_its_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    let (export, import) = (
        writes_beside(&base, "export"),
        writes_beside(&base, "import"),
    );
    let rpmdb = format!(
        r#"case "$*" in
  "--root "*" --exportdb") {export}; /bin/cat "$FAKE_HEADERS" ;;
  "--importdb --root "*) {import}; /bin/mkdir -p "$3$FAKE_DB"; /bin/cat > "$3$FAKE_DB/rpmdb.sqlite" ;;
esac"#
    );
    fake_tools_dir(&base, &[("rpmdb", &rpmdb)]);
    tools_write_only_in_the_copy(&base, &rpm.tools, &["export", "import"], RPM_DB, RPM_DB);
}

#[test]
fn dpkg_query_on_a_root_s_database_writes_only_in_the_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let write = writes_beside(&base, "dpkg-query");
    let dpkg = format!(
        r#"case " $* " in
  *" -S "*) {write}; echo "a: ${{*##* }}" ;;
  *" -W "*) printf 'a\ta\t1\tall\ta\n' ;;
  *" -s "*) printf 'Package: a\nStatus: install ok installed\nVersion: 1\n' ;;
esac"#
    );
    let tools = fake_tools_dir(&base, &[("dpkg-query", &dpkg)]);
    let (db, record) = ("var/lib/dpkg/status", "var/lib/dpkg/status.d/a");
    tools_write_only_in_the_copy(&base, &tools, &["dpkg-query"], db, record);
}

// What keeps the limit from working: a seccomp filter in place of a kernel or container that refuses
// one of its system calls, and a preloaded library, here none.
#[test]
fn where_the_write_limit_is_not_possible_auto_warns_and_on_fails() {
    type Change = Box<dyn Fn(&mut Command)>;
    let refused = |call| -> Change {
        Box::new(move |pack: &mut Command| refuse_system_call(pack, call, libc::EPERM))
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let rpm = rpm_that_writes(&base);
    let Some(confined) = Confined::new(&base, &rpm.tools, RPM_DB) else {
        return;
    };
    let no_rules = "this kernel or container refuses the Landlock rules: Operation not permitted \
                   (os error 1)";
    for (change, why) in [
        (
            refused(libc::SYS_landlock_create_ruleset),
            "it needs Landlock version 4, from Linux 6.7, and this kernel or container offers none: \
             Operation not permitted (os error 1)",
        ),
        (refused(libc::SYS_close_range), no_rules),
        (refused(libc::SYS_landlock_restrict_self), no_rules),
        (
            Box::new(|pack: &mut Command| {
                pack.env("LD_PRELOAD", " ");
            }),
            "LD_PRELOAD is set, and the library that it names can need more",
        ),
    ] {
        let pack = |args: &[&str]| {
            let (packed, made, _) = confined.pack(args, &change);
            let stderr = String::from_utf8(packed.stderr).unwrap();
            (packed.status.code(), stderr, made)
        };
        let both = vec!["rpm-q".to_string(), "rpm-qf".to_string()];
        let mode = |mode| [&IMAGE[..], &["--packages-confine", mode]].concat();
        assert_eq!(pack(&mode("off")), (Some(0), String::new(), both.clone()));
        let warning = format!(
            "warning: --packages-confine auto does not limit where the package tools write: {why}\n"
        );
        assert_eq!(pack(&mode("auto")), (Some(0), warning, both));
        let error = format!(
            "error: --packages-confine on cannot limit where the package tools write: {why}. To run \
             them without that limit, use --packages-confine off\n"
        );
        // No tool ran, and the default selection fails too.
        assert_eq!(pack(&mode("on")), (Some(1), error.clone(), Vec::new()));
        let default = pack(&["--packages-confine", "on"]);
        assert_eq!(default, (Some(1), error, Vec::new()));
        // Nothing to limit.
        for mode in ["auto", "on"] {
            let none = pack(&["--packages", "none", "--packages-confine", mode]);
            assert_eq!(none, (Some(0), String::new(), Vec::new()), "{mode}");
        }
    }
}

// `off` is accepted, because it is how a command line turns the value of a config file off.
#[test]
fn a_write_limit_with_no_root_to_limit_is_a_usage_error() {
    let Some(bin) = small_fixture() else {
        skip_required("no program to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("scratchsmith.toml");
    std::fs::write(
        &config,
        "packages-confine = \"on\"\n[profile.auto]\npackages-confine = \"auto\"\n\
         [profile.off]\npackages-confine = \"off\"\n",
    )
    .unwrap();
    let config = config.to_str().unwrap();
    let mut made = 0;
    for (args, code) in [
        (&["--packages-confine", "auto"][..], 2),
        (&["--packages-confine", "on"], 2),
        (&["--packages-confine", "on", "--sysroot", "/"], 2),
        (&["--packages-confine", "auto", "--sysroot", "/"], 2),
        (&["--config", config], 2),
        (&["--config", config, "--profile", "auto"], 2),
        (&["--config", config, "--profile", "off"], 0),
        (&["--config", config, "--packages-confine", "off"], 0),
        (&["--packages-confine", "off"], 0),
        (&["--packages-confine", "off", "--sysroot", "/"], 0),
    ] {
        made += 1;
        let out = tmp.path().join(made.to_string());
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "-o"])
            .args([&out, bin])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert_eq!(packed.status.code(), Some(code), "{args:?}: {stderr}");
        assert_eq!(
            stderr.contains("Name another root with --sysroot"),
            code == 2
        );
        assert_eq!(out.exists(), code == 0, "{args:?}");
    }
}

// A root with the libraries of `bin` and, for each of `files`, a file of an rpm database.
fn rpm_root(bin: &Path, root: &Path, files: &[(&str, &[u8])]) {
    mirror_libraries(bin, root);
    let db = root.join("var/lib/rpm");
    std::fs::create_dir_all(&db).unwrap();
    for (name, bytes) in files {
        std::fs::write(db.join(name), bytes).unwrap();
    }
}

// The `case` arms of a fake rpm that finds package `a` as the owner of each file under a root.
const RPM_IN_ROOT: &str = r#"  "--root "*" --whatprovides rpm") echo rpm ;;
  "--root "*" -qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;"#;

// TASK-802. 2.7.0 read the database in place, so it needed no room for a copy. The copy goes to the
// output directory if `$TMPDIR` is unusable, or else to a directory of the system, and is gone at
// the end.
#[test]
fn a_root_s_package_database_needs_no_tmpdir() {
    // The output directory gets the copy only if no other user can replace a directory above it, and
    // with umask 002 the group can do that in a folder for `$TMPDIR`.
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", &vec![b'x'; 12 << 20])]);
    let out = base.join("out");
    std::fs::create_dir(&out).unwrap();
    // Whatever the umask: a group that can write there could swap the copy.
    for dir in [&base, &out] {
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let packed = rpm
        .command()
        .env("FAKE_DB", "/var/lib/rpm")
        .env("TMPDIR", base.join("missing"))
        .args(["pack", "--no-build", "--format", "json"])
        .args(["--packages", "report", "--sysroot"])
        .args([&root, Path::new("-o"), &out, &bin])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&packed.stderr);
    assert!(packed.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
    assert_eq!(report["packages"][0]["name"], "a", "{report}");
    let calls = rpm.calls();
    let asked = calls.iter().filter(|c| c[2] == "--root");
    let roots: Vec<_> = asked.map(|c| Path::new(&c[3])).collect();
    assert!(!roots.is_empty(), "{calls:#?}");
    assert!(roots.iter().all(|r| r.parent() == Some(&*out)), "{roots:?}");
    assert!(roots.iter().all(|r| !r.exists()), "a copy stayed behind");

    // An image: `$TMPDIR` has room for the tree and not for the database too. The mount gives the
    // namespace a `/var/tmp` of its own root, because the host's root is another user there.
    let script = format!(
        "mount -t tmpfs tmpfs /var/tmp && \
         PATH={} FAKE_DB=/var/lib/rpm FAKE_LOG={} \"$0\" pack --oci-archive a.tar --format json \
         --packages report --sysroot root \"$1\"",
        rpm.tools.display(),
        rpm.log.display()
    );
    let path = std::env::var_os("PATH").unwrap();
    let Some(packed) = with_small_tmpdir(&base, "10m", &path, &script, bin.to_str().unwrap())
    else {
        skip_optional("cannot mount a small tmpfs");
        return;
    };
    let stderr = String::from_utf8_lossy(&packed.stderr);
    assert!(packed.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
    assert_eq!(report["packages"][0]["name"], "a", "{report} {stderr}");
}

// A root of another distribution keeps its rpm database at another path than this host's rpm does. The
// copy has it where this rpm looks. A database at the host's path still comes first.
#[test]
fn an_rpm_database_at_another_path_than_the_host_s_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    let owner = r#"read -r name < "$2$FAKE_DB/rpmdb.sqlite"; printf '%s\t0\t1\t1\tx\ta-1-1.src.rpm\n' "$name""#;
    rpm.answer(&format!(
        "  \"--root \"*\" --whatprovides rpm\") echo rpm ;;\n  \"--root \"*\" -qf \"*) {owner} ;;"
    ));
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"old-path\n")]);
    let new = root.join("usr/lib/sysimage/rpm");
    let name = |host_path: &str| {
        let out = tempfile::tempdir_in(&base).unwrap();
        let packed = rpm
            .command()
            .env("FAKE_DB", host_path)
            .args(["pack", "--no-build", "--format", "json"])
            .args(["--packages", "report", "--sysroot"])
            .args([&root, Path::new("-o"), &out.path().join("out"), &bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert!(packed.status.success(), "{stderr}");
        let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
        report["packages"][0]["name"].as_str().map(str::to_string)
    };
    let (old_path, new_path) = ("/var/lib/rpm", "/usr/lib/sysimage/rpm");
    assert_eq!(name(new_path).as_deref(), Some("old-path"));
    // An empty directory at the host's path is no database.
    std::fs::create_dir_all(&new).unwrap();
    assert_eq!(name(new_path).as_deref(), Some("old-path"));
    std::fs::write(new.join("rpmdb.sqlite"), "new-path\n").unwrap();
    assert_eq!(name(new_path).as_deref(), Some("new-path"));
    assert_eq!(name(old_path).as_deref(), Some("old-path"));
}

// The records of a root are where a scanner looks, also if this host's rpm keeps its database in the
// user's home, whose path is not for the image.
#[test]
fn the_rpm_records_of_a_root_are_at_a_path_of_a_distribution() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    // For a root, the call starts with `--root`.
    rpm.exportdb(":;;\n  --root) /bin/cat \"$FAKE_HEADERS\"");
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=root\n").unwrap();
    for (i, (host_path, in_image)) in [
        ("/home/me/.rpmdb", "var/lib/rpm"),
        ("/var/lib/rpm", "var/lib/rpm"),
        ("/usr/lib/sysimage/rpm", "usr/lib/sysimage/rpm"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = base.join(format!("out{i}"));
        let packed = rpm
            .command()
            .env("FAKE_DB", host_path)
            .args(["pack", "--no-build", "--packages", "image", "--sysroot"])
            .args([&root, Path::new("-o"), &out, &bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert!(packed.status.success(), "{host_path}: {stderr}");
        for dir in ["var/lib/rpm", "usr/lib/sysimage/rpm"] {
            let there = out.join(dir).join("rpmdb.sqlite").is_file();
            assert_eq!(there, dir == in_image, "{host_path}: {dir}");
        }
        // The program can be below `/home` itself.
        assert!(!out.join("home/me").exists(), "{host_path}");
    }
}

// An added link or file where the records of a root need a directory. If the root keeps its database at
// another path than this host's rpm does, the default goes on without the records, as 2.7.6 did, which
// found no database there, also with a scan gate. The other roots are in
// `a_link_or_a_file_where_the_records_need_a_directory`.
#[test]
fn a_file_on_the_way_to_the_rpm_records_of_a_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    // For a root, the call starts with `--root`.
    rpm.exportdb(":;;\n  --root) /bin/cat \"$FAKE_HEADERS\"");
    let grype = r#"echo '{"matches":[]}'"#;
    fake_tools(&base, &[("syft", FAKE_SYFT), ("grype", grype)]);
    std::os::unix::fs::symlink("usr", base.join("link")).unwrap();
    std::fs::write(base.join("file"), "x").unwrap();
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=root\n").unwrap();
    let packed = |host_path: &str, kind: &str, at: &str, flags: &[&str]| {
        let out = tempfile::tempdir_in(&base).unwrap();
        rpm.command()
            .env("FAKE_DB", host_path)
            // Where `--sbom` writes its file.
            .current_dir(&base)
            .args(["pack", "--no-build", "--symlinks", "preserve", "--add-file"])
            .arg(format!("{}:{at}", base.join(kind).display()))
            .args(flags)
            .arg("--sysroot")
            .arg(&root)
            .args([Path::new("-o"), &out.path().join("out"), &bin])
            .output()
            .unwrap()
    };
    let home = "/home/me/.rpmdb";
    let host_new = "/usr/lib/sysimage/rpm";
    for kind in ["link", "file"] {
        for (host_path, at) in [
            (home, "/var"),
            (home, "/var/lib"),
            (home, "/var/lib/rpm"),
            (host_new, "/usr/lib/sysimage"),
            (host_new, "/usr/lib/sysimage/rpm"),
        ] {
            for flags in [&["--sbom"][..], &["--scan-fail-on", "low"]] {
                let default = packed(host_path, kind, at, flags);
                let stderr = String::from_utf8_lossy(&default.stderr);
                assert!(default.status.success(), "{kind} {at} {flags:?}: {stderr}");
                let report = String::from_utf8_lossy(&default.stdout);
                let warned = report.contains("the SBOM and the scan see no package records");
                assert!(warned && report.contains(at), "{kind} {at}: {report}");
                // TASK-914: only a scan gate gets the deprecation.
                let gated = flags[0] == "--scan-fail-on";
                let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
                assert_eq!(named.len(), usize::from(gated), "{kind} {at}: {stderr}");
                let start = "warning: the scan gate does not see the packages: ";
                let is_notice = |l: &&str| l.starts_with(start) && l.contains(at);
                assert!(named.iter().all(is_notice), "{kind} {at}: {stderr}");
            }
            for output in ["sbom", "image"] {
                let flags = ["--sbom", "--packages", output];
                let explicit = packed(host_path, kind, at, &flags);
                let stderr = String::from_utf8_lossy(&explicit.stderr);
                assert_eq!(explicit.status.code(), Some(1), "{kind} {at}: {stderr}");
                let way_out = format!("Remove {output} from --packages");
                assert!(stderr.contains(&way_out), "{kind} {at}: {stderr}");
            }
        }
    }
}

// As above, where 2.7.7 failed each pack: the records of dpkg, and those of rpm at the path of this
// host's rpm. Now only a scan gate or an explicit output fails it. grype can have a limit of its own,
// and it can leave it out of its report.
#[allow(clippy::too_many_lines)] // One table, for each manager, root and path.
#[test]
fn a_link_or_a_file_where_the_records_need_a_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let dpkg = r#"case " $* " in
  *" -S "*) echo "a: ${*##* }" ;;
  *" -W "*) printf 'a\ta\t1\tall\ta\n' ;;
  *" -s "*) printf 'Package: a\nStatus: install ok installed\nVersion: 1\n' ;;
esac"#;
    let grype = r#"echo "{\"matches\":[],\"descriptor\":{\"configuration\":{$OWN_LIMIT}}}""#;
    let readers = [("syft", FAKE_SYFT), ("grype", grype)];
    std::os::unix::fs::symlink("usr", base.join("link")).unwrap();
    std::fs::write(base.join("file"), "x").unwrap();
    let project = base.join("project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join(".grype.yaml"), "fail-on-severity: high\n").unwrap();
    let unset = r#""fail-on-severity":"""#;
    // The directory of the pack, its flags, what grype reports of its own limit, and what a failed pack
    // says. Without that, the pack warns.
    let gate = "--scan-fail-on cannot pass this pack: the scan would not see the packages";
    let own = "the scan cannot pass this pack: grype's own configuration sets fail-on-severity";
    let packs: [(&Path, &[&str], &str, Option<&str>); 9] = [
        (&base, &["--sbom"], unset, None),
        (&base, &["--scan"], unset, None),
        (&base, &["--sbom", "--scan"], unset, None),
        (
            &base,
            &["--sbom", "--scan-fail-on", "low"],
            unset,
            Some(gate),
        ),
        (&project, &["--scan"], unset, Some(gate)),
        (
            &base,
            &["--scan"],
            r#""fail-on-severity":"high""#,
            Some(own),
        ),
        (&base, &["--scan"], "", Some(own)),
        (
            &base,
            &["--sbom", "--packages", "sbom"],
            unset,
            Some("Remove sbom from --packages"),
        ),
        (
            &base,
            &["--packages", "image"],
            unset,
            Some("Remove image from --packages"),
        ),
    ];
    let mut wrong = Vec::new();
    for manager in ["dpkg", "rpm"] {
        let dir = base.join(manager);
        std::fs::create_dir(&dir).unwrap();
        let rpm = fake_rpm(&dir);
        rpm.answer(RPM_IN_ROOT);
        rpm.exportdb("/bin/cat \"$FAKE_HEADERS\" ;;\n  --root) /bin/cat \"$FAKE_HEADERS\"");
        fake_tools_dir(&dir, &readers);
        let root = dir.join("root");
        let db = if manager == "dpkg" {
            fake_tools_dir(&dir, &[("dpkg-query", dpkg)]);
            "var/lib/dpkg/status"
        } else {
            "var/lib/rpm/rpmdb.sqlite"
        };
        // In the root, so that a package owns it. A static program without NSS files leaves `/etc` to
        // the records.
        let bin = root.join("usr/bin/program");
        for (path, bytes) in [
            ("usr/bin/program", &common::tiny_static_elf()[..]),
            (db, b"x"),
            ("etc/os-release", b"ID=root\n"),
        ] {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, bytes).unwrap();
        }
        for in_root in [false, true] {
            if manager == "dpkg" && !in_root && !Path::new("/var/lib/dpkg/status").exists() {
                skip_required("needs a dpkg host");
                continue;
            }
            let host_db = if in_root {
                Path::new("/var/lib/rpm")
            } else {
                &rpm.db
            };
            let records = if manager == "dpkg" {
                Path::new("/var")
            } else {
                host_db
            };
            let etc = Path::new("/etc");
            for (at, kind) in [
                (records, "link"),
                (records, "file"),
                (etc, "link"),
                (etc, "file"),
            ] {
                for (cwd, flags, own_limit, fails) in packs {
                    let out = tempfile::tempdir_in(&base).unwrap();
                    let mut pack = rpm.command();
                    pack.env("FAKE_DB", host_db)
                        .env("OWN_LIMIT", own_limit)
                        .env_remove("GRYPE_CONFIG")
                        .env_remove("GRYPE_FAIL_ON_SEVERITY")
                        .current_dir(cwd)
                        .args(["pack", "--no-build", "--nss", "none"])
                        .args(["--symlinks", "preserve", "--add-file"])
                        .arg(format!("{}:{}", base.join(kind).display(), at.display()))
                        .args(flags);
                    if in_root {
                        pack.arg("--sysroot").arg(&root);
                    }
                    pack.args([Path::new("-o"), &out.path().join("out"), &bin]);
                    let packed = pack.output().unwrap();
                    let (stdout, stderr) = (
                        String::from_utf8_lossy(&packed.stdout),
                        String::from_utf8_lossy(&packed.stderr),
                    );
                    let (code, said, want) = match fails {
                        Some(want) => (1, &stderr, want),
                        None => (0, &stdout, "the SBOM and the scan see no package records"),
                    };
                    // The path in the image, not the one in the temporary tree.
                    let place = format!("cannot record packages: {} is a ", at.display());
                    let named = said.contains(want) && said.contains(&place);
                    if packed.status.code() != Some(code) || !named || stderr.contains("3.0") {
                        wrong.push(format!(
                            "{manager} in_root={in_root} {kind} at {}: {flags:?} [{own_limit}] want \
                             {code}, got {:?}: {stderr}",
                            at.display(),
                            packed.status.code()
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

// As above, for the os-release. Only a static program without NSS files leaves `/etc` to the records.
#[test]
fn a_file_at_the_etc_of_the_records_of_a_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    rpm.exportdb(":;;\n  --root) /bin/cat \"$FAKE_HEADERS\"");
    let grype = r#"echo '{"matches":[]}'"#;
    fake_tools(&base, &[("syft", FAKE_SYFT), ("grype", grype)]);
    std::os::unix::fs::symlink("usr", base.join("link")).unwrap();
    std::fs::write(base.join("file"), "x").unwrap();
    let root = base.join("root");
    // In the root, so that a package owns it.
    let bin = root.join("usr/bin/program");
    for (path, bytes) in [
        ("usr/bin/program", &common::tiny_static_elf()[..]),
        ("var/lib/rpm/rpmdb.sqlite", b"x"),
        ("etc/os-release", b"ID=root\n"),
    ] {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    for kind in ["link", "file"] {
        for (n, flags) in [&["--sbom"][..], &["--scan-fail-on", "low"]]
            .into_iter()
            .enumerate()
        {
            let packed = rpm
                .command()
                // Where the host's rpm keeps its database. The root has its own in `/var/lib/rpm`.
                .env("FAKE_DB", "/usr/lib/sysimage/rpm")
                .current_dir(&base)
                .args(["pack", "--no-build", "--nss", "none"])
                .args(flags)
                .args(["--symlinks", "preserve", "--add-file"])
                .arg(format!("{}:/etc", base.join(kind).display()))
                .arg("--sysroot")
                .args([&root, Path::new("-o"), &base.join(format!("{kind}-{n}"))])
                .arg(&bin)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&packed.stderr);
            assert!(packed.status.success(), "{kind} {flags:?}: {stderr}");
            let report = String::from_utf8_lossy(&packed.stdout);
            let warned = report.contains("the SBOM and the scan see no package records");
            assert!(warned && report.contains("/etc"), "{kind}: {report}");
        }
    }
}

// A root whose rpm database is at another path than that of this host's rpm. A write of its records that
// fails stops the pack.
#[test]
fn a_write_error_of_the_rpm_records_of_a_root_stops_the_pack() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    rpm.answer(RPM_IN_ROOT);
    // A database of 64 MiB, which rpmdb writes with no limit.
    let import = r#"ulimit -S -f unlimited; /bin/cat > /dev/null; d="$3$FAKE_DB"; /bin/mkdir -p "$d"
    /usr/bin/truncate -s 64M "$d/rpmdb.sqlite""#;
    // For a root, the call starts with `--root`.
    rpm.exportdb(&format!(
        ":;;\n  --root) /bin/cat \"$FAKE_HEADERS\" ;;\n  --importdb) {import}"
    ));
    fake_tools(&base, &[("syft", FAKE_SYFT)]);
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=root\n").unwrap();
    for host_path in ["/home/me/.rpmdb", "/usr/lib/sysimage/rpm"] {
        // The limit is 16 MiB, in blocks of 512 bytes.
        for (limit, code) in [("unlimited", 0), ("32768", 1)] {
            let out = tempfile::tempdir_in(&base).unwrap();
            let run = format!("trap '' XFSZ; ulimit -S -f {limit}; exec \"$0\" \"$@\"");
            let fakes = rpm.command();
            let env = fakes.get_envs().filter_map(|(k, v)| Some((k, v?)));
            let packed = Command::new("/bin/sh")
                .envs(env)
                .env("FAKE_DB", host_path)
                .current_dir(&base)
                .args(["-c", &run, env!("CARGO_BIN_EXE_scratchsmith")])
                .args(["pack", "--no-build", "--sbom", "--sysroot"])
                .args([&root, Path::new("-o"), &out.path().join("out"), &bin])
                .output()
                .unwrap();
            let said = text(&packed);
            assert_eq!(packed.status.code(), Some(code), "{host_path}: {said}");
            assert!(!said.contains("see no package records"), "{said}");
            let failed = said.contains("rpmdb.sqlite: File too large");
            assert_eq!(failed, code == 1, "{host_path}: {said}");
        }
    }
}

// A root whose links lead to nothing on their own, and a pack of its program that adds some of them.
fn pack_with_links(base: &Path) -> impl Fn(&str, &[&str], &[&str]) -> (String, tempfile::TempDir) {
    let root = base.join("root");
    let status = |name| {
        format!(
            "Package: {name}\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\
             Maintainer: x\nDescription: x\n\n"
        )
    };
    let status = status("app") + &status("foo");
    for (path, bytes) in [
        ("usr/bin/program", &common::tiny_static_elf()[..]),
        ("etc/ssl/certs/ca-certificates.crt", b"ca"),
        ("etc/os-release", b"ID=root\n"),
        ("var/lib/dpkg/status", status.as_bytes()),
        ("var/lib/dpkg/info/app.list", b"/usr/bin/program\n"),
        ("var/lib/dpkg/info/foo.list", b"/opt/f\n"),
        ("opt/f", b"f"),
        ("opt/x/y", b"y"),
        ("etc/plain", b"plain"),
    ] {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, bytes).unwrap();
    }
    for (value, at) in [
        ("ssl/certs", "etc/dd"),
        ("dd/../cert.pem", "etc/ca"),
        ("../opt/x", "etc/d"),
        ("d/../f", "etc/a"),
        ("/etc/d/../f", "etc/pem"),
        ("var", "v"),
    ] {
        std::os::unix::fs::symlink(value, root.join(at)).unwrap();
    }
    let grype = format!(
        "[ -e \"$1/var/lib/dpkg/status.d/app\" ] && : > {}/seen\necho '{{\"matches\":[]}}'",
        base.display()
    );
    let tools = fake_tools(base, &[("syft", FAKE_SYFT), ("grype", &grype)]);
    let base = base.to_path_buf();
    move |mode: &str, flags: &[&str], adds: &[&str]| {
        let out = tempfile::tempdir_in(&base).unwrap();
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.env("PATH", &tools)
            .env_remove("GRYPE_CONFIG")
            .env_remove("GRYPE_FAIL_ON_SEVERITY")
            .current_dir(&base)
            .args(["pack", "--no-build", "--nss=none", "--symlinks", mode])
            .args(flags);
        for add in adds {
            pack.arg("--add-file")
                .arg(format!("{}/{add}", root.display()));
        }
        pack.arg("--sysroot")
            .args([&root, Path::new("-o"), &out.path().join("out")])
            .arg(root.join("usr/bin/program"));
        let packed = pack.output().unwrap();
        assert!(packed.status.success(), "{mode}: {}", text(&packed));
        (text(&packed), out)
    }
}

// TASK-947. 2.7.7 kept such a link, and a later step can still make it work.
#[test]
fn a_kept_link_that_leads_to_nothing_yet_stays() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let pack = pack_with_links(&base);
    for mode in ["copy-unsafe", "skip-unsafe"] {
        let adds = [
            "etc/plain:/etc/cert.pem",
            "etc/dd:/etc/dd",
            "etc/ca:/etc/ca",
        ];
        let (said, out) = pack(mode, &["--ca-certs", "--packages=none"], &adds);
        let kept = std::fs::read_link(out.path().join("out/etc/ca")).ok();
        assert_eq!(kept.as_deref(), Some(Path::new("dd/../cert.pem")), "{said}");
        assert!(!said.contains("/etc/ca is a symlink"), "{said}");
    }
}

// TASK-947.
#[test]
fn a_link_that_2_7_7_skipped_takes_no_path_from_the_ca_links() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let pack = pack_with_links(&base);
    let adds = [
        "opt/x/y:/opt/x/y",
        "opt/f:/opt/f",
        "etc/d:/etc/d",
        "etc/pem:/etc/ssl/cert.pem",
        "etc/pem",
    ];
    let (said, out) = pack("skip-unsafe", &["--ca-certs", "--packages=none"], &adds);
    let out = out.path().join("out");
    let no_dst = base.join("root/etc/pem");
    let link = |at: &Path| std::fs::read_link(at).unwrap();
    assert_eq!(
        link(&out.join("etc/ssl/cert.pem")),
        Path::new("certs/ca-certificates.crt")
    );
    assert!(
        said.contains("cannot keep /etc/ssl/cert.pem as a symlink"),
        "{said}"
    );
    assert_eq!(
        link(&out.join(no_dst.strip_prefix("/").unwrap())),
        Path::new("/etc/d/../f")
    );
    // The deprecation of a SRC with no DST.
    let lands = format!(
        "{} lands in the image at its full host path",
        no_dst.display()
    );
    assert!(said.contains(&lands), "{said}");
}

// TASK-947: a copy in place of the link can need a record where an added file is, and the scan then sees
// no package.
#[test]
fn a_kept_link_that_leads_to_nothing_costs_the_scan_no_records() {
    if !tool_available("dpkg-query") {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let pack = pack_with_links(&base);
    // A copy of `/opt/f` would need a record at the path of the last file.
    let adds = [
        "opt/x/y:/opt/x/y",
        "etc/d:/etc/d",
        "etc/plain:/etc/f",
        "etc/a:/etc/a",
        "etc/plain:/var/x",
        "v:/v",
        "etc/plain:/v/lib/dpkg/status.d/foo",
    ];
    let (said, out) = pack("copy-unsafe", &["--scan-fail-on=critical"], &adds);
    assert!(out.path().join("out/etc/a").is_symlink(), "{said}");
    assert!(said.contains("/etc/a is a symlink to d/../f"), "{said}");
    assert!(
        base.join("seen").exists(),
        "no records for the scan: {said}"
    );
}

// TASK-947: `skip-unsafe` now keeps this link, but not if the database of the records goes to its
// path, which can be any. 2.7.7 accepts this.
#[test]
fn a_link_does_not_take_the_place_of_the_rpm_database_of_the_records() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let rpm = fake_rpm(&base);
    let bin = base.join("program");
    std::fs::write(&bin, common::tiny_static_elf()).unwrap();
    std::fs::write(base.join("f"), "f").unwrap();
    std::os::unix::fs::symlink("../opt/x", base.join("d")).unwrap();
    std::os::unix::fs::symlink("/etc/d/../g", base.join("link")).unwrap();
    let link = format!("link:{}", rpm.db.display());
    for (packages, kept) in [("image", false), ("report", true), ("none", true)] {
        let out = base.join(packages);
        let mut pack = rpm.command();
        pack.args(["pack", "--no-build", "--nss=none", "--packages", packages])
            .args(["--symlinks=skip-unsafe", "-o"])
            .arg(&out);
        for add in ["f:/opt/x/y", "f:/opt/g/f", "d:/etc/d", &link] {
            pack.arg("--add-file")
                .arg(format!("{}/{add}", base.display()));
        }
        let packed = pack.arg(&bin).output().unwrap();
        assert!(packed.status.success(), "{packages}: {}", text(&packed));
        let at = out.join(rpm.db.strip_prefix("/").unwrap());
        assert_eq!(at.is_symlink(), kept, "{packages}");
        assert_eq!(at.join("rpmdb.sqlite").is_file(), !kept, "{packages}");
    }
}

// The same for the record of an apk root, which has two places. A link takes the first from it only if
// the second is free.
#[test]
fn a_link_does_not_take_the_place_of_the_apk_record() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
    std::fs::create_dir(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=alpine\n").unwrap();
    std::fs::write(
        root.join("lib/apk/db/installed"),
        "P:a\nV:1\nF:\nR:program\n\n",
    )
    .unwrap();
    let bin = root.join("program");
    std::fs::write(&bin, common::tiny_static_elf()).unwrap();
    std::fs::write(root.join("f"), "f").unwrap();
    std::os::unix::fs::symlink("../opt/x", root.join("d")).unwrap();
    std::os::unix::fs::symlink("/etc/d/../g", root.join("link")).unwrap();
    let (lib, usr) = ("lib/apk/db", "usr/lib/apk/db");
    // The places of the links, those that stay links, and where the record is.
    let cases: [(&[&str], &[&str], &str); 5] = [
        (&["lib/apk/db/installed"], &[], lib),
        (&[lib], &[], lib),
        (&[usr], &[], lib),
        (&["lib"], &["lib"], usr),
        (&["lib/apk", "usr"], &["lib/apk"], usr),
    ];
    for (links, kept, record) in cases {
        for packages in ["image", "none"] {
            let out = tempfile::tempdir_in(&base).unwrap();
            let out = out.path().join("out");
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "--no-build", "--symlinks=skip-unsafe"])
                .args(["--packages", packages, "--sysroot"])
                .args([&root, Path::new("-o"), &out]);
            let links_at = links.iter().map(|at| format!("link:/{at}"));
            let files = ["f:/opt/x/y", "f:/opt/g/f", "d:/etc/d"].map(String::from);
            for add in files.into_iter().chain(links_at) {
                pack.arg("--add-file")
                    .arg(format!("{}/{add}", root.display()));
            }
            let packed = pack.arg(&bin).output().unwrap();
            let said = text(&packed);
            assert!(packed.status.success(), "{links:?} {packages}: {said}");
            for at in links {
                let stays = packages == "none" || kept.contains(at);
                assert_eq!(out.join(at).is_symlink(), stays, "{links:?} {at}: {said}");
            }
            if packages == "image" {
                let record = std::fs::read(out.join(record).join("installed")).unwrap();
                assert_eq!(record, b"P:a\nV:1\n\n", "{links:?}");
            }
        }
    }
}

// TASK-802 (PKG-5). An image can have the rpm package removed from its database. Its other packages
// are still named. A database that rpm fails on is no longer quiet, and one that reads as empty is.
#[test]
fn an_rpm_database_without_the_rpm_package_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    let none = "echo 'no package provides rpm'; exit 1";
    let file: &[(&str, &[u8])] = &[("rpmdb.sqlite", b"x")];
    let unread = Some("this host's rpm cannot read the database in");
    // The database, the answer for the provider of rpm, the one for `-qa`, then the package and
    // the warning that a default pack gives.
    let cases = [
        (
            "bash",
            file,
            none,
            "echo gpg-pubkey; echo bash",
            Some("a"),
            None,
        ),
        ("empty", file, none, ":", None, None),
        ("key", file, none, "echo gpg-pubkey", None, None),
        (
            "no-files",
            &[],
            none,
            "echo 'cannot open' >&2; exit 1",
            None,
            None,
        ),
        (
            "broken",
            file,
            none,
            "echo 'no database' >&2; exit 1",
            None,
            unread,
        ),
        (
            "format",
            file,
            none,
            ": > \"$2$FAKE_DB/Packages\"",
            None,
            Some("it does not know the format"),
        ),
        (
            "damaged",
            file,
            ":",
            ":",
            Some("a"),
            Some("names no package from the database"),
        ),
    ];
    for (name, files, provider, all, package, warning) in cases {
        rpm.answer(&format!(
            "  \"--root \"*\" --whatprovides rpm\") {provider} ;;\n  \"--root \"*\" -qa \"*) {all} \
             ;;\n{RPM_IN_ROOT}"
        ));
        let root = base.join(name);
        rpm_root(&bin, &root, files);
        let packed = rpm
            .command()
            .env("FAKE_DB", "/var/lib/rpm")
            .args(["pack", "--no-build", "--format", "json", "--sysroot"])
            .args([
                &root,
                Path::new("-o"),
                &base.join(format!("out-{name}")),
                &bin,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert!(packed.status.success(), "{name}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
        assert_eq!(
            report["packages"][0]["name"].as_str(),
            package,
            "{name}: {report}"
        );
        let said = report["warnings"].to_string();
        assert_eq!(said.contains("rpm"), warning.is_some(), "{name}: {said}");
        assert!(said.contains(warning.unwrap_or_default()), "{name}: {said}");
    }
}

// An answer of rpm that names no package, or not every one, is no quiet "owned by nobody".
#[test]
fn an_unusable_answer_from_rpm_is_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    let row = r"\t0\t1\t1\tx\ta-1-1.src.rpm\n";
    let odd = "rpm gave an unusable answer for ";
    let cases = [
        ("good", format!("printf 'a{row}'"), None),
        ("two owners", format!("printf 'a{row}b{row}'"), None),
        ("tab", format!("printf 'a\\tb{row}'"), Some(odd)),
        (
            "rpm's words",
            format!("printf 'is not owned by any package\\tglibc{row}'"),
            Some(odd),
        ),
        ("break", format!("printf 'a\\nb{row}'"), Some(odd)),
        (
            "silent",
            "echo 'error: skipping h# 1' >&2".into(),
            Some("rpm said: error: skipping"),
        ),
        (
            "empty",
            format!("printf '{row}'"),
            Some("rpm gives no name for the package"),
        ),
        (
            "none",
            format!("printf '(none){row}'"),
            Some("rpm gives no name for the package"),
        ),
        (
            "unowned",
            "echo \"file $7 is not owned by any package\"; exit 1".into(),
            Some("rpm finds no owner for any bundled file"),
        ),
    ];
    for (name, answer, warning) in cases {
        rpm.answer(&format!(
            "  \"--root \"*\" --whatprovides rpm\") echo rpm ;;\n  \"--root \"*\" -qf \"*) {answer} ;;"
        ));
        let packed = rpm
            .command()
            .env("FAKE_DB", "/var/lib/rpm")
            .args(["pack", "--no-build", "--format", "json", "--sysroot"])
            .args([&root, Path::new("-o"), &base.join(name), &bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert!(packed.status.success(), "{name}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
        let said: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .filter(|w| w.contains("rpm"))
            .collect();
        assert_eq!(
            said.len(),
            usize::from(warning.is_some()),
            "{name}: {said:?}"
        );
        assert!(
            said.iter().all(|w| w.contains(warning.unwrap())),
            "{name}: {said:?}"
        );
        assert!(report["packages"].is_array(), "{name}: {report}");
    }
}

// The error names the memory limit, which the tool's own words cannot explain.
#[test]
fn a_failed_tool_on_a_root_s_database_names_its_memory_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    let root = base.join("root");
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    let limited = "with its memory limited to 256 MiB by scratchsmith)";
    let owner = r"printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n'";
    for (out, answer, export, failed) in [
        (
            "a",
            "echo why >&2; exit 3",
            "exit 0",
            "rpm -qf failed (exit status: 3, ",
        ),
        (
            "b",
            owner,
            "echo why >&2; exit 3",
            "rpmdb --exportdb failed (exit status: 3, ",
        ),
    ] {
        rpm.answer(&format!(
            "  \"--root \"*\" --whatprovides rpm\") echo rpm ;;\n  \"--root \"*\" -qf \"*) {answer} ;;"
        ));
        // For a root, the call starts with `--root`.
        rpm.exportdb(&format!(":;;\n  --root) {export}"));
        let packed = rpm
            .command()
            .env("FAKE_DB", "/var/lib/rpm")
            .args(["pack", "--no-build", "--packages", "image", "--sysroot"])
            .args([&root, Path::new("-o"), &base.join(out), &bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert_eq!(packed.status.code(), Some(1), "{stderr}");
        let said = format!("{failed}{limited}");
        assert!(stderr.contains(&said) && stderr.contains("why"), "{stderr}");
    }
}

// A signal that ends the pack in the middle of a lookup ends rpm too and removes the private copy.
#[test]
fn a_signal_during_a_lookup_in_a_root_leaves_no_rpm_and_no_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let Some(bin) = small_program(&base) else {
        skip_required("no program to pack");
        return;
    };
    let rpm = fake_rpm(&base);
    let (root, pids, copies) = (base.join("root"), base.join("pids"), base.join("copies"));
    rpm_root(&bin, &root, &[("rpmdb.sqlite", b"x")]);
    std::fs::create_dir(&copies).unwrap();
    // Beside the tree that the pack stages there.
    let left = || {
        let made = std::fs::read_dir(&copies).unwrap();
        made.filter(|made| {
            let name = made.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with("scratchsmith-db-")
        })
        .count()
    };
    // An rpm that ignores the signal.
    rpm.answer(
        r#"  "--root "*" --whatprovides rpm") trap '' TERM; echo $$ > "$PIDS.new"
    /bin/mv "$PIDS.new" "$PIDS"; while :; do /bin/sleep 1; done ;;"#,
    );
    let mut pack = rpm
        .command()
        .env("FAKE_DB", "/var/lib/rpm")
        .env("PIDS", &pids)
        .env("TMPDIR", &copies)
        .args(["pack", "--no-build", "--format", "json", "--sysroot"])
        .args([&root, Path::new("-o"), &base.join("out"), &bin])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !pids.exists() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let asked: i32 = std::fs::read_to_string(&pids)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(left(), 1, "no copy to remove");
    // SAFETY: a plain system call on a child that is not reaped yet.
    assert_eq!(
        unsafe { libc::kill(pack.id().cast_signed(), libc::SIGTERM) },
        0
    );
    let status = pack.wait().unwrap();
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(libc::SIGTERM)
    );
    assert_eq!(left(), 0, "the copy stayed");
    // SAFETY: as above. Signal 0 only checks, and ESRCH is "no such process".
    while unsafe { libc::kill(asked, 0) } == 0 && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(asked, 0) }, -1, "rpm runs on");
}

// `--sysroot` takes a directory, and anything else is a usage error before any pack.
#[test]
fn a_sysroot_that_is_not_a_directory_is_a_usage_error() {
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    for root in [file.clone(), tmp.path().join("missing")] {
        for cmd in ["pack", "graph"] {
            let mut args = vec![cmd, "--sysroot", root.to_str().unwrap()];
            if cmd == "pack" {
                args.extend(["-n", "-o", "/nonexistent/out"]);
            }
            args.push(bin);
            let out = Command::new(bin).args(&args).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{cmd} {}", root.display());
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("is not a directory"), "{err}");
        }
    }
}

// TASK-426 (TASK-331): an `--add-binary` named by a link inside `--sysroot` is read where the
// root's link leads, never where the host would follow it: to a path the host lacks, or to a
// host file at the same path with other content.
#[test]
fn a_sysroot_add_binary_is_read_from_the_root_not_the_host() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(bin, &root);
    let program = std::fs::read(bin).unwrap();
    // `/etc/passwd` is a text file on the host, and an ELF in the root.
    for target in ["/srv/scratchsmith-task-426/app", "/etc/passwd"] {
        assert!(
            !Path::new(target).exists() || std::fs::read(target).unwrap() != program,
            "{target} on the host is the program"
        );
        let inside = root.join(target.trim_start_matches('/'));
        std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
        std::fs::copy(bin, &inside).unwrap();
        let link = root.join("opt/tool");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(target, &link).unwrap();
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let opts = PackOptions {
            sysroot: Root::new(root.clone()),
            add_binaries: vec![AddFile {
                src: link,
                dst: "/usr/local/bin/tool".into(),
                bare: false,
            }],
            ..Default::default()
        };
        scratchsmith::pack::stage_only(bin, &out, &opts)
            .unwrap_or_else(|e| panic!("{target}: {e:#}"));
        assert_eq!(
            std::fs::read(out.join("usr/local/bin/tool")).unwrap(),
            program,
            "{target}"
        );
    }
}

// Build `lib` with the DT_SONAME `soname`, and `prog`, which needs it and exits with its 7.
fn link_with(prog: &Path, lib: &Path, soname: &str, search_path: &str) {
    link_by(|args| cc(args), prog, lib, soname, &[search_path]);
}

fn link_by(cc: fn(&[&str]), prog: &Path, lib: &Path, soname: &str, args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let source = |name: &str, code: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, code).unwrap();
        path.display().to_string()
    };
    let f = source("f.c", "int f(void){return 7;}");
    let main = source("main.c", "int f(void);int main(void){return f();}");
    std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
    std::fs::create_dir_all(prog.parent().unwrap()).unwrap();
    let (lib, prog) = (lib.to_str().unwrap(), prog.to_str().unwrap());
    let soname = format!("-Wl,-soname,{soname}");
    cc(&["-shared", "-fPIC", &soname, "-o", lib, &f]);
    cc(&[&["-o", prog, &main, lib], args].concat());
}

// TASK-955: a program outside the root, and beside it a link of the user to a link in the root that
// leads to a host file. The pack fails, for a relative --include, for a library of the program and
// for one of an added program. The user's own file and link still work.
#[test]
fn a_link_in_the_root_leads_nothing_beside_the_program_to_a_host_file() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let (root, app, host) = (base.join("root"), base.join("app"), base.join("host"));
    mirror_libraries(Path::new(bin), &root);
    std::fs::create_dir_all(root.join("opt")).unwrap();
    let rpath = "-Wl,--enable-new-dtags,-rpath,$ORIGIN/lib";
    link_with(&app.join("prog"), &host.join("libf.so"), "libf.so", rpath);
    std::fs::copy(bin, app.join("plain")).unwrap();
    let link = |to: &Path, at: &Path| {
        let _ = std::fs::remove_file(at);
        std::os::unix::fs::symlink(to, at).unwrap();
    };
    link(&host, &root.join("opt/out"));
    let pack = |program: &str, extra: &[&str]| {
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("pack")
            .arg(app.join(program))
            .args(["--no-build", "--sysroot"])
            .args([&root, Path::new("--output"), &out])
            .args(extra)
            .output()
            .unwrap();
        let shipped = tree(&out)
            .iter()
            .any(|(at, _)| at.ends_with("host/libf.so"));
        let err = String::from_utf8_lossy(&run.stderr).into_owned();
        (run.status.code(), shipped, err)
    };
    let graph = |program: &str, extra: &[&str]| {
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("graph")
            .arg(app.join(program))
            .args([Path::new("--sysroot"), &root])
            .args(extra)
            .output()
            .unwrap();
        run.status.code()
    };
    let added = app.join("prog").display().to_string();
    let cases: [(&str, &[&str], &str); 3] = [
        (
            "plain",
            &["--include", "./lib/libf.so"],
            "a link in the root leads outside it",
        ),
        ("prog", &[], "unresolved dependencies: \"libf.so\""),
        ("plain", &["--add-binary", &added], "\"libf.so\""),
    ];
    for (program, extra, why) in cases {
        link(&root.join("opt/out"), &app.join("lib"));
        let (code, shipped, err) = pack(program, extra);
        assert_eq!(
            (code, shipped),
            (Some(1), false),
            "{program} {extra:?}: {err}"
        );
        assert!(err.contains(why), "{err}");
        // `graph` has no --add-binary.
        let graphed = !extra.contains(&"--add-binary");
        if graphed {
            assert_eq!(graph(program, extra), Some(1), "{program} {extra:?}");
        }
        link(&host, &app.join("lib"));
        if graphed {
            assert_eq!(graph(program, extra), Some(0), "{program} {extra:?}");
        }
        let (code, shipped, err) = pack(program, extra);
        assert_eq!(
            (code, shipped),
            (Some(0), true),
            "{program} {extra:?}: {err}"
        );
    }

    // The root's own file ships where it has one at that path.
    let mut own = std::fs::read(host.join("libf.so")).unwrap();
    own.push(0);
    let place = host.strip_prefix("/").unwrap().join("libf.so");
    std::fs::create_dir_all(root.join(&place).parent().unwrap()).unwrap();
    std::fs::write(root.join(&place), &own).unwrap();
    link(&root.join("opt/out"), &app.join("lib"));
    for (program, extra, _) in cases {
        let (code, _, err) = pack(program, extra);
        assert_eq!(code, Some(0), "{program} {extra:?}: {err}");
        let staged = std::fs::read(base.join("out").join(&place)).unwrap();
        assert!(staged == own, "{program} {extra:?}");
    }
}

// A program `work/prog` outside the root, which finds `libs.so` through a link of the user into the
// root. That library needs `libh.so` (TASK-975).
struct FromOutside {
    _tmp: tempfile::TempDir,
    base: std::path::PathBuf,
}

impl FromOutside {
    // `None` after a skip.
    fn new() -> Option<Self> {
        let Some((bin, _)) = glibc_fixture() else {
            skip_required("no glibc /usr/bin/id to pack");
            return None;
        };
        if !cc_available() {
            skip_required("no C compiler");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        for dir in ["work", "host", "root/opt/lib"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        mirror_libraries(Path::new(bin), &base.join("root"));
        std::os::unix::fs::symlink("../root/opt/lib/libs.so", base.join("work/libs.so")).unwrap();
        std::fs::copy(bin, base.join("work/plain")).unwrap();
        for (name, code) in [
            ("f.c", "int f(void){return 7;}"),
            ("g.c", "int f(void);int g(void){return f();}"),
            ("m.c", "int g(void);int main(void){return g();}"),
        ] {
            std::fs::write(base.join(name), code).unwrap();
        }
        Some(Self { _tmp: tmp, base })
    }

    fn path(&self, name: &str) -> String {
        self.base.join(name).display().to_string()
    }

    // A library with the search path `search`, from the source and libraries `from`.
    fn library(&self, at: &str, soname: &str, search: &str, from: &[&str]) {
        std::fs::create_dir_all(self.base.join(at).parent().unwrap()).unwrap();
        let (at, soname) = (self.path(at), format!("-Wl,-soname,{soname}"));
        let search = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        let from: Vec<_> = from.iter().map(|name| self.path(name)).collect();
        let all = "-Wl,--no-as-needed";
        let mut args = vec!["-shared", "-fPIC", &soname, "-o", &at, &search, all];
        args.extend(from.iter().map(String::as_str));
        cc(&args);
    }

    // `libs.so` needs the library at `at` as `name`, and has the search path `search`.
    fn link(&self, search: &str, name: &str, at: &str) {
        self.library(at, name, "/none", &["f.c"]);
        self.library("root/opt/lib/libs.so", "libs.so", search, &["g.c", at]);
        self.library(at, "libh.so", "/none", &["f.c"]);
    }

    // The program, with its search path, and the libraries that it needs.
    fn program(&self, search: &str, needs: &[&str]) {
        let (at, main) = (self.path("work/prog"), self.path("m.c"));
        let search = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        let needs: Vec<_> = needs.iter().map(|name| self.path(name)).collect();
        let allow = "-Wl,--allow-shlib-undefined,--no-as-needed";
        let mut args = vec!["-o", &at, &main, allow, &search];
        args.extend(needs.iter().map(String::as_str));
        cc(&args);
    }

    // `graph` and `pack` of the program end with `code` and give the warning once.
    fn warns(&self, warning: &str, code: Option<i32>) {
        let (prog, out) = (self.path("work/prog"), self.path("out"));
        let _ = std::fs::remove_dir_all(&out);
        for args in [
            &["graph", &prog][..],
            &["graph", &prog, "--format", "json"],
            &["pack", "-n", "-o", &out, &prog],
        ] {
            let (ended, output) = self.run(args);
            assert_eq!(output.matches(warning).count(), 1, "{args:?}: {output}");
            assert_eq!(ended, code, "{args:?}: {output}");
        }
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .args(["--sysroot", &self.path("root")])
            .output()
            .unwrap();
        (run.status.code(), text(&run))
    }

    // `graph` and `pack` of the program, and `pack` of another one with this one added. Each finds the
    // library at `shipped` in the image, or fails with the hint.
    fn check(&self, shipped: Option<&str>, what: &str) {
        self.check_with(&[], shipped, what);
    }

    // As `check`, with `--include` options for this program.
    fn check_with(&self, include: &[&str], shipped: Option<&str>, what: &str) {
        let (prog, plain, out) = (
            self.path("work/prog"),
            self.path("work/plain"),
            self.path("out"),
        );
        let pack = ["pack", "-n", "-o", &out];
        let added = [&pack[..], &[&plain, "--add-binary", &prog]].concat();
        let mut runs = vec![
            [&["graph", &prog][..], include].concat(),
            [&pack[..], &[&prog], include].concat(),
        ];
        if include.is_empty() {
            runs.push(added);
        }
        for args in &runs {
            let _ = std::fs::remove_dir_all(&out);
            let (code, output) = self.run(args);
            assert_eq!(code, Some(i32::from(shipped.is_none())), "{what}: {output}");
            let hint = "outside the --sysroot root. A library in the root can take";
            assert_eq!(output.contains(hint), shipped.is_none(), "{what}: {output}");
            if args[0] == "graph" {
                continue;
            }
            let ships: Vec<_> = tree(Path::new(&out))
                .into_iter()
                .map(|(at, _)| at)
                .collect();
            let ships: Vec<_> = ships.iter().filter(|at| at.ends_with("libh.so")).collect();
            let shipped = shipped.map(|at| at.trim_start_matches('/'));
            // The image can hold a link to it too, where the loader looks for a name with a path.
            let has = |place: &str| ships.iter().any(|at| at.trim_start_matches('/') == place);
            assert!(shipped.is_none_or(has), "{what}: {ships:?}");
            let host = self.path("host/libh.so");
            let host = host.trim_start_matches('/');
            assert!(shipped == Some(host) || !has(host), "{what}: {ships:?}");
            assert_eq!(ships.is_empty(), shipped.is_none(), "{what}: {output}");
        }
    }
}

// Only `libs.so` names the folder `host` outside the root, so no file of it ships.
#[test]
fn a_library_in_the_root_leads_to_no_file_outside_that_only_it_names() {
    let Some(at) = FromOutside::new() else {
        return;
    };
    for (search, name) in [
        ("$ORIGIN/../host", "libh.so"),
        ("../host", "libh.so"),
        ("/none:$ORIGIN/../host/", "libh.so"),
        ("/none", "$ORIGIN/../host/libh.so"),
    ] {
        at.link(search, name, "host/libh.so");
        at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
        at.check(None, name);
    }
    // The root's own copy stands in.
    at.link("$ORIGIN/../host", "libh.so", "host/libh.so");
    at.library("root/usr/lib/libh.so", "libh.so", "/none", &["f.c"]);
    at.check(Some("/usr/lib/libh.so"), "the root has a copy");
    let warning = format!(
        "{}, outside the --sysroot root. Scratchsmith takes {} instead. A library in the root can",
        at.path("work/../host/libh.so"),
        at.path("root/usr/lib/libh.so")
    );
    at.warns(&warning, Some(0));
    // TASK-1017. An absolute entry is read under the root, so only the way that the text names works.
    let way = "add its directory to the RUNPATH of";
    let (_, graph) = at.run(&["graph", &at.path("work/prog")]);
    let named = format!("{way} {} as a path from `$ORIGIN`,", at.path("work/prog"));
    assert!(graph.contains(&named), "{graph}");
    let absolute = format!("$ORIGIN:{}", at.path("host"));
    at.program(&absolute, &["root/opt/lib/libs.so"]);
    at.warns(&warning, Some(0));
    at.program("$ORIGIN:$ORIGIN/../host", &["root/opt/lib/libs.so"]);
    at.check(
        Some(&at.path("host/libh.so")),
        "the way that the text names",
    );
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    // The copy needs a library that the host's file does not.
    at.library("root/opt/none/libgone.so", "libgone.so", "/none", &["f.c"]);
    let needs = ["f.c", "root/opt/none/libgone.so"];
    at.library("root/usr/lib/libh.so", "libh.so", "/none", &needs);
    at.warns(&warning, Some(1));
    std::fs::remove_file(at.path("root/usr/lib/libh.so")).unwrap();
    // No hint names a glibc-hwcaps copy there either.
    std::fs::create_dir_all(at.path("host/glibc-hwcaps/x86-64-v3")).unwrap();
    let copy = at.path("host/glibc-hwcaps/x86-64-v3/libh.so");
    std::fs::rename(at.path("host/libh.so"), copy).unwrap();
    let (code, graph) = at.run(&["graph", &at.path("work/prog")]);
    assert_eq!(code, Some(1), "{graph}");
    assert!(!graph.contains("glibc-hwcaps"), "{graph}");
}

// The user's own files outside the root still ship, and so does what a link outside leads to in the root.
#[test]
fn a_library_in_the_root_finds_the_files_beside_a_program_outside_it() {
    let Some(at) = FromOutside::new() else {
        return;
    };
    let host = at.path("host/libh.so");
    let named = "$ORIGIN/../host/libh.so";
    for (search, name, program) in [
        ("$ORIGIN/../host", "libh.so", "$ORIGIN:$ORIGIN/../host"),
        ("/none", named, "$ORIGIN:$ORIGIN/../host"),
    ] {
        at.link(search, name, "host/libh.so");
        at.program(program, &["root/opt/lib/libs.so"]);
        at.check(Some(&host), name);
    }
    at.link("$ORIGIN", "libh.so", "work/libh.so");
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    at.check(Some(&at.path("work/libh.so")), "beside the program");

    // The walk meets the library that searches the folder after `libs.so`.
    std::fs::remove_file(at.path("work/libh.so")).unwrap();
    at.link("$ORIGIN/../host", "libh.so", "host/libh.so");
    at.library(
        "work/liblate.so",
        "liblate.so",
        "$ORIGIN/../host",
        &["f.c", "host/libh.so"],
    );
    at.program("$ORIGIN", &["root/opt/lib/libs.so", "work/liblate.so"]);
    at.check(Some(&host), "a later library names the folder");
    let (code, graph) = at.run(&["graph", &at.path("work/prog")]);
    assert!(code == Some(0) && !graph.contains("instead"), "{graph}");
    // The log is of the walk that the result is of, not of the one before it.
    at.library("root/usr/lib/libh.so", "libh.so", "/none", &["f.c"]);
    let (_, log) = at.run(&["graph", "--verbose", &at.path("work/prog")]);
    let of = format!(
        "verbose: {} needs `libh.so`: ",
        at.path("root/opt/lib/libs.so")
    );
    let lines: Vec<_> = log.lines().filter_map(|l| l.strip_prefix(&of)).collect();
    assert_eq!(lines, [host.as_str()], "{log}");

    // Also if the copy in the root, or a library that it needs, is no library.
    let copy = at.path("root/usr/lib/libh.so");
    let script = "GROUP ( libh.so.1 )";
    std::fs::create_dir_all(at.path("root/usr/lib")).unwrap();
    std::fs::write(&copy, script).unwrap();
    at.check(Some(&host), "the copy is a linker script");
    at.library("root/usr/lib/libbad.so", "libbad.so", "/none", &["f.c"]);
    let needs = ["f.c", "root/usr/lib/libbad.so"];
    at.library("root/usr/lib/libh.so", "libh.so", "/none", &needs);
    std::fs::write(at.path("root/usr/lib/libbad.so"), script).unwrap();
    at.check(Some(&host), "the copy needs a linker script");
    // If nothing names the folder, the error says why the copy counts.
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    let (code, graph) = at.run(&["graph", &at.path("work/prog")]);
    let taken = format!("Scratchsmith takes {copy} instead.");
    let told = graph.contains(&taken) && graph.contains("libbad.so");
    assert!(code == Some(1) && told, "{graph}");
    // An error of another library does not.
    at.library("root/usr/lib/libh.so", "libh.so", "/none", &["f.c"]);
    at.library("work/libother.so", "libother.so", "/none", &["f.c"]);
    let needs = ["f.c", "work/libother.so"];
    at.library("work/libmid.so", "libmid.so", "$ORIGIN", &needs);
    at.program("$ORIGIN", &["root/opt/lib/libs.so", "work/libmid.so"]);
    std::fs::write(at.path("work/libother.so"), script).unwrap();
    let (code, graph) = at.run(&["graph", &at.path("work/prog")]);
    let told = graph.contains("libother.so") && !graph.contains(&taken);
    assert!(code == Some(1) && told, "{graph}");
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    std::fs::remove_file(&copy).unwrap();

    // The same file, first by a refused path and then by a link beside the program.
    std::os::unix::fs::symlink(&host, at.path("work/libh.so")).unwrap();
    at.link("$ORIGIN/../host:$ORIGIN", "libh.so", "host/libh.so");
    at.check(Some(&host), "one file at two paths");
    let (_, graph) = at.run(&["graph", &at.path("work/prog")]);
    assert!(!graph.contains("instead"), "{graph}");
    std::fs::remove_file(at.path("work/libh.so")).unwrap();

    // A folder outside that only `libs.so` names, with a link into the root.
    at.link("$ORIGIN/../host", "libh.so", "root/opt/other/libh.so");
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    std::fs::remove_file(&host).unwrap();
    std::os::unix::fs::symlink(at.path("root/opt/other/libh.so"), &host).unwrap();
    at.check(Some("/opt/other/libh.so"), "a link into the root");
}

// A path that the program needs, or that the user includes, names its folder too. One that a library in
// the root needs does not.
#[test]
fn a_path_from_outside_the_root_names_its_folder_for_a_library_in_the_root() {
    let Some(at) = FromOutside::new() else {
        return;
    };
    std::fs::create_dir(at.path("work/sub")).unwrap();
    let libs = at.path("root/opt/lib/libs.so");
    std::os::unix::fs::symlink(&libs, at.path("work/sub/libs.so")).unwrap();
    for (name, dir) in [
        ("$ORIGIN/libs.so", "work"),
        ("$ORIGIN/sub/libs.so", "work/sub"),
    ] {
        at.library("root/opt/lib/libs.so", name, "/none", &["g.c"]);
        at.program("/none", &["root/opt/lib/libs.so"]);
        let beside = format!("{dir}/libh.so");
        at.link("$ORIGIN", "libh.so", &beside);
        at.check(Some(&at.path(&beside)), name);
        std::fs::remove_file(at.path(&beside)).unwrap();
    }
    at.link("$ORIGIN", "libh.so", "work/libh.so");
    std::fs::copy(at.path("work/plain"), at.path("work/prog")).unwrap();
    let include = ["--include", "./libs.so"];
    at.check_with(&include, Some(&at.path("work/libh.so")), "an --include");

    // The library in the root needs a path that leads through the folder back into the root.
    at.library(
        "root/opt/other/libk.so",
        "$ORIGIN/../host/libk.so",
        "/none",
        &["f.c"],
    );
    at.library("host/libh.so", "libh.so", "/none", &["f.c"]);
    let from = ["g.c", "root/opt/other/libk.so", "host/libh.so"];
    at.library("root/opt/lib/libs.so", "libs.so", "$ORIGIN/../host", &from);
    at.library("root/opt/other/libk.so", "libk.so", "/none", &["f.c"]);
    std::os::unix::fs::symlink(at.path("root/opt/other/libk.so"), at.path("host/libk.so")).unwrap();
    at.program("$ORIGIN", &["root/opt/lib/libs.so"]);
    at.check(None, "a path that a library in the root needs");
}

// TASK-724. The loader reads `$ORIGIN` from the program's directory in the image, so an
// `--add-binary` program under the root runs at its place without the root's prefix. With `$ORIGIN`
// after the start of an entry, a library can be only under the host's name of that directory. Then
// the program runs only at the place with the prefix (`old`), or at both if ld.so.cache finds the
// library, as it does no other here (`cached`). musl has no such cache.
#[test]
fn a_sysroot_add_binary_that_uses_origin_runs_at_its_image_place() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
    let host_dir = |name: &str| root.join("opt").join(name);
    let old = format!("x{}/lib", host_dir("old").display());
    let cached = format!("x{}/lib", host_dir("cached").display());
    // The program, its DT_SONAME for the library, where the library is in the root, the value of the
    // search path, and whether the program runs at its image place.
    let cases = [
        ("runpath", "f.so", "opt/runpath/lib", "$ORIGIN/lib", true),
        ("rpath", "f.so", "opt/lib", "/none:${ORIGIN}/../lib", true),
        ("needed", "$ORIGIN/f.so", "opt/needed", "/none", true),
        ("mid", "f.so", "x/opt/mid/lib", "/x/$ORIGIN/lib", true),
        ("old", "f.so", &old, "/x/$ORIGIN/lib", false),
        ("cached", "libf.so", &cached, "/x/$ORIGIN/lib", true),
    ];
    for (name, soname, lib_dir, rpath, at_image) in cases {
        let tags = match name {
            "rpath" => "--disable-new-dtags",
            _ => "--enable-new-dtags",
        };
        let lib = Path::new(soname).file_name().unwrap();
        let lib = root.join(lib_dir).join(lib);
        let prog = host_dir(name).join("prog");
        link_with(&prog, &lib, soname, &format!("-Wl,{tags},-rpath,{rpath}"));
        let out = base.join("out");
        let pack = |src: &Path, dst: &Path| {
            let _ = std::fs::remove_dir_all(&out);
            let added = format!("{}:{}", src.display(), dst.display());
            let args = [
                "--sysroot".as_ref(),
                root.as_os_str(),
                "--add-binary".as_ref(),
                added.as_ref(),
                bin.as_ref(),
            ];
            common::pack_rootfs(&out, &args).map(|_| ())
        };
        let runs = |at: &Path| {
            std::fs::create_dir_all(out.join("proc")).unwrap();
            let ran = in_rootfs(&out, at).output().expect("run unshare");
            assert_eq!(ran.status.code(), Some(7), "{name}: {}", text(&ran));
        };
        let image = Path::new("/").join(prog.strip_prefix(&root).unwrap());
        let place = if at_image { &image } else { &prog };
        for src in [&prog, &base.join("alias/opt").join(name).join("prog")] {
            pack(src, place).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            runs(place);
            let elsewhere = Path::new("/usr/local/bin/prog");
            let refused = [Some(elsewhere), (!at_image).then_some(&*image)];
            for dst in refused.into_iter().flatten() {
                let err = format!("{:#}", pack(src, dst).expect_err(name));
                let mut hint = format!("`--add-binary {}:{}`", src.display(), place.display());
                if !at_image {
                    hint += ", but the program can still fail to start there";
                }
                assert!(err.ends_with(&hint), "{name}: {err}");
            }
        }
        // The place with the prefix stays accepted, also where the program does not start. The
        // loader would look for the library of `mid` under the prefix, where the root has none.
        let kept = pack(&prog, &prog).map_err(|e| format!("{e:#}"));
        let want = match name {
            "mid" => Err("cannot pack: unresolved dependencies: \"f.so\"".to_string()),
            _ => Ok(()),
        };
        assert_eq!(kept, want, "{name}");
    }
}

// TASK-737. A program that keeps the root's prefix in its place gets a warning that names the path the
// loader opens from there, prefix included. The program starts with that file, and not with one at
// the path without the prefix. The warning names the program by its DST. A library of the program is
// the other way round (`y-f.so`), because it is staged without the prefix.
#[test]
fn a_token_warning_for_a_program_at_its_prefixed_place_names_a_path_that_works() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let dir = root.join("opt/p");
    let library = |file: &str| dir.join(file).display().to_string();
    let placed = dir.join("placed");
    for (prog, name, opened) in [
        ("p-f.so", "$ORIGIN/f.so", "p/f.so"),
        ("p-x-f.so", "$ORIGIN-x/f.so", "p-x/f.so"),
        ("y-f.so", "$ORIGIN/f.so", "p/f.so"),
    ] {
        let of_library = prog == "y-f.so";
        let prog = dir.join(prog);
        let lib = dir.join(name);
        link_with(&prog, &lib, name, "-Wl,-rpath,/none");
        if of_library {
            // The program needs `liby.so`, and that needs the name.
            let (y, y_c, main) = (library("liby.so"), library("y.c"), library("main.c"));
            std::fs::write(&y_c, "int f(void);int g(void){return f();}").unwrap();
            std::fs::write(&main, "int g(void);int main(void){return g();}").unwrap();
            let soname = "-Wl,-soname,liby.so";
            cc(&[
                "-shared",
                "-fPIC",
                soname,
                "-o",
                &y,
                &y_c,
                lib.to_str().unwrap(),
            ]);
            let link = ["-Wl,-rpath,/opt/p", "-Wl,--allow-shlib-undefined"];
            cc(&["-o", prog.to_str().unwrap(), &main, &y, link[0], link[1]]);
        }
        // The warnings of a pack, and the exit code of the program in the image.
        let pack = |flag: &str, added: Option<&Path>| {
            let out = base.join("out");
            let _ = std::fs::remove_dir_all(&out);
            let file = added.map(|at| format!("{}:{}", lib.display(), at.display()));
            let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--format", "json", "-n", "-o"])
                .args([
                    &out,
                    Path::new("--sysroot"),
                    &root,
                    Path::new("--add-binary"),
                ])
                .arg(format!("{}:{}", prog.display(), placed.display()))
                .arg(bin)
                .args(file.iter().flat_map(|file| [flag, file]))
                .output()
                .unwrap();
            assert_eq!(packed.status.code(), Some(0), "{name}: {}", text(&packed));
            let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
            let warnings = report["warnings"].as_array().unwrap().iter();
            let warnings: Vec<_> = warnings.filter(|w| w.to_string().contains(name)).collect();
            std::fs::create_dir_all(out.join("proc")).unwrap();
            let ran = in_rootfs(&out, &placed).output().expect("run unshare");
            let warnings: Vec<_> = warnings
                .iter()
                .map(|w| w.as_str().unwrap().into())
                .collect();
            (warnings, ran.status.code())
        };
        let prefixed = root.join("opt").join(opened);
        let plain = Path::new("/opt").join(opened);
        let (from, works, fails) = if of_library {
            (Path::new("/opt/p/liby.so"), plain, prefixed)
        } else {
            (placed.as_path(), prefixed, plain)
        };
        let want = format!(
            "{} needs `{name}`, which the loader opens as \"{}\", and the image has no such file, \
             so it will not start. Add the library with --add-file SRC:DST, where DST is that path",
            from.display(),
            works.display()
        );
        let (warnings, ran): (Vec<String>, _) = pack("--add-file", Some(&fails));
        assert!(warnings.contains(&want), "{warnings:?}");
        assert_eq!(ran, Some(127));
        assert_eq!(pack("", None), (vec![want], Some(127)));
        for flag in ["--add-file", "--add-binary"] {
            assert_eq!(pack(flag, Some(&works)), (vec![], Some(7)));
        }
    }
}

// Pack with `--sysroot base/root` and `args`: the warnings of a library that the loader does not find,
// and the exit code of `at` in the image.
fn unfound(base: &Path, args: &[String], at: &str) -> (Vec<String>, Option<i32>) {
    let out = base.join("out");
    let _ = std::fs::remove_dir_all(&out);
    let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--format", "json", "-n", "-o"])
        .args([&out, Path::new("--sysroot"), &base.join("root")])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(packed.status.code(), Some(0), "{args:?}: {}", text(&packed));
    let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
    let warnings = report["warnings"].as_array().unwrap().iter();
    let warnings = warnings.map(|w| w.as_str().unwrap().to_string());
    let warnings = warnings.filter(|w| w.contains("does not look"));
    std::fs::create_dir_all(out.join("proc")).unwrap();
    let ran = in_rootfs(&out, Path::new(at))
        .output()
        .expect("run unshare");
    (warnings.collect(), ran.status.code())
}

// ld.so does not search an entry that goes on with `..` from a file, so it takes the copy in the default
// directory. `--deny` judges the library that this copy needs.
#[test]
fn a_library_that_the_copy_of_ld_so_brings_is_denied() {
    let Some(from) = FromOutside::new() else {
        return;
    };
    from.library(
        "root/opt/v/libv.so.1",
        "libv.so.1",
        "/none",
        &["f.c", "g.c"],
    );
    from.library("root/usr/lib/libbad.so.1", "libbad.so.1", "/none", &["f.c"]);
    let needs = ["g.c", "root/usr/lib/libbad.so.1"];
    from.library("root/usr/lib/libv.so.1", "libv.so.1", "/none", &needs);
    from.program("/opt/v/libv.so.1/..", &["root/opt/v/libv.so.1"]);
    let out = from.path("out");
    let pack = |extra: &[&str]| {
        let _ = std::fs::remove_dir_all(&out);
        let prog = from.path("work/prog");
        from.run(&[&["pack", "-n", "-o", &out, &prog], extra].concat())
    };
    let (code, said) = pack(&[]);
    assert_eq!(code, Some(0), "{said}");
    let ships = |at: &str| Path::new(&out).join(at).exists();
    let shipped = [
        "usr/lib/libv.so.1",
        "usr/lib/libbad.so.1",
        "opt/v/libv.so.1",
    ]
    .map(ships);
    assert_eq!(shipped, [true, true, false], "{said}");
    let (code, said) = pack(&["--deny", "libbad.so.1"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("libbad.so.1"), "{said}");
    let (code, said) = pack(&["--deny", "libother.so.1"]);
    assert_eq!(code, Some(0), "{said}");
}

// The warning that `from` needs `name`, with `lib` as the library in the image and `add` as the
// `--add-file` for it.
fn unfound_warning(from: &str, name: &str, lib: &str, effect: &str, add: &str) -> String {
    format!(
        "{from} needs `{name}`. The image has it at {lib}, where the loader does not look for it, so \
         {effect}. Put it where the loader looks: `--add-file {add}`"
    )
}

// TASK-748, TASK-774, TASK-782. The resolver finds a library under the root, and the image's loader
// can look elsewhere for it: at a path with the root's prefix, or from another `$ORIGIN`. The pack then
// warns, and only then, and with the --add-file that the warning names the program starts.
#[test]
fn a_sysroot_pack_warns_of_a_library_that_the_images_loader_does_not_find() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    // The directory in `/opt`, the DT_SONAME of the library, where it is under the directory, the
    // search path, and whether the loader misses it from the program at its place without the prefix
    // and at the one with it. It then looks at the library's path with the prefix.
    let (entry, cached) = (format!("{r}/opt/entry"), format!("{r}/opt/cached"));
    let name = format!("{r}/opt/name/f.so");
    for (dir, soname, file, search, plain, prefixed) in [
        ("origin", "f.so", "lib/f.so", "$ORIGIN/lib", false, true),
        ("lib", "libf.so", "lib/libf.so", "$ORIGIN/lib", false, false),
        ("needed", "$ORIGIN/f.so", "f.so", "/none", false, true),
        ("entry", "f.so", "f.so", &entry, true, true),
        ("cached", "libf.so", "libf.so", &cached, false, false),
        ("name", &name, "f.so", "/none", true, true),
    ] {
        let (prog, lib) = (format!("/opt/{dir}/prog"), format!("/opt/{dir}/{file}"));
        let (host, host_lib) = (format!("{r}{prog}"), format!("{r}{lib}"));
        let link = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        link_with(Path::new(&host), Path::new(&host_lib), soname, &link);
        let advised = format!("{host_lib}:{host_lib}");
        let add = |dst: &str| vec!["--add-binary".into(), format!("{host}:{dst}"), bin.into()];
        for (mut args, at, missed) in [
            (vec![host.clone()], &prog, plain),
            (add(&prog), &prog, plain),
            (add(&host), &host, prefixed),
        ] {
            let effect = format!("{at} cannot start");
            let warning = unfound_warning(at, soname, &lib, &effect, &advised);
            let want = if missed {
                (vec![warning], Some(127))
            } else {
                (vec![], Some(7))
            };
            assert_eq!(unfound(&base, &args, at), want, "{dir}");
            args.extend(["--add-file".into(), advised.clone()]);
            assert_eq!(unfound(&base, &args, at), (vec![], Some(7)), "{dir}");
        }
    }
    // The image's LD_LIBRARY_PATH counts too.
    let env = "LD_LIBRARY_PATH=/none:/opt/entry".to_string();
    let args = ["--env".into(), env, format!("{entry}/prog")];
    assert_eq!(unfound(&base, &args, bin).0, Vec::<String>::new());
}

// TASK-1172, TASK-1030. A musl program packs from a root and runs. Its loader answers to some names
// itself and expands `$ORIGINx`, which glibc's does not, so a warning must come only where the program
// does not start.
#[test]
fn a_musl_program_packs_from_a_root_and_runs() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let r = root.display().to_string();
    // Names of glibc's libraries that musl's loader holds itself.
    let reserved = ["libpthread.so.0", "libm.so"].map(|name| {
        let (source, lib) = (base.join("empty.c"), base.join(name));
        std::fs::write(&source, "").unwrap();
        let soname = format!("-Wl,-soname,{name}");
        let (source, lib) = (source.to_str().unwrap(), lib.to_str().unwrap().to_owned());
        musl_gcc(&["-shared", "-fPIC", &soname, "-o", &lib, source]);
        lib
    });
    std::fs::create_dir_all(root.join("opt")).unwrap();
    let (source, plain) = (base.join("plain.c"), format!("{r}/opt/plain"));
    std::fs::write(&source, "int main(void){return 0;}").unwrap();
    musl_gcc(&["-o", &plain, source.to_str().unwrap()]);
    let entry = format!("{r}/opt/entry");
    // The program, its library, the search path, and whether the loader misses the library.
    for (prog, lib, search, missed) in [
        (
            "/opt/origin/prog",
            "/opt/origin/lib/libf.so",
            "$ORIGIN/lib",
            false,
        ),
        ("/opt/glued/prog", "/opt/gluedx/libf.so", "$ORIGINx", false),
        (
            "/opt/default/prog",
            "/usr/lib/libdefault.so",
            "/none",
            false,
        ),
        ("/opt/listed/prog", "/opt/sys/liblisted.so", "/none", false),
        ("/opt/entry/prog", "/opt/entry/libf.so", &entry, true),
    ] {
        let (host, host_lib) = (format!("{r}{prog}"), format!("{r}{lib}"));
        let soname = Path::new(lib).file_name().unwrap().to_str().unwrap();
        let search = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        let args = ["-Wl,--no-as-needed", &reserved[0], &reserved[1], &search];
        link_by(
            |args| musl_gcc(args),
            Path::new(&host),
            Path::new(&host_lib),
            soname,
            &args,
        );
        let loader = scratchsmith::resolver::read_elf_info(Path::new(&host)).unwrap();
        let loader = loader.interpreter.unwrap();
        mirror(Path::new(&loader), &root);
        let list = loader.replace("/lib/", "etc/").replace(".so.1", ".path");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join(list), "/lib\n/usr/lib\n/opt/sys\n").unwrap();

        let advised = format!("{host_lib}:{host_lib}");
        let effect = format!("{prog} cannot start");
        let warning = unfound_warning(prog, soname, lib, &effect, &advised);
        let want = if missed {
            (vec![warning], Some(127))
        } else {
            (vec![], Some(7))
        };
        assert_eq!(
            unfound(&base, std::slice::from_ref(&host), prog),
            want,
            "{prog}"
        );
        for absent in ["etc/ld.so.cache", "etc/nsswitch.conf"] {
            assert!(!base.join("out").join(absent).exists(), "{absent}");
        }
        let add = [
            "--add-binary".into(),
            format!("{host}:{prog}"),
            plain.clone(),
        ];
        assert_eq!(unfound(&base, &add, prog), want, "{prog}");
        let args = [host, "--add-file".into(), advised];
        assert_eq!(unfound(&base, &args, prog), (vec![], Some(7)), "{prog}");
    }
}

// TASK-1172. The program and its loader are of this host, marked as of the other machine, so only the
// staging shows. `--nss` and `--locale` are glibc's.
#[test]
fn a_musl_program_of_the_other_architecture_packs_from_a_root() {
    use goblin::elf::header::{EM_AARCH64, EM_X86_64};
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let (ours, name, machine, arch) = if host_machine() == EM_X86_64 {
        ("x86_64", "aarch64", EM_AARCH64, "arm64")
    } else {
        ("aarch64", "x86_64", EM_X86_64, "amd64")
    };
    let loader = format!("/lib/ld-musl-{name}.so.1");
    let (root, app) = (base.join("root"), base.join("root/app/prog"));
    for dir in ["app", "lib"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let source = base.join("main.c");
    std::fs::write(&source, "int main(void){return 0;}").unwrap();
    musl_gcc(&[
        &format!("-Wl,--dynamic-linker={loader},-z,max-page-size=65536"),
        "-o",
        app.to_str().unwrap(),
        source.to_str().unwrap(),
    ]);
    let own = std::fs::canonicalize(format!("/lib/ld-musl-{ours}.so.1")).unwrap();
    for (from, to) in [(&app, app.clone()), (&own, root.join(&loader[1..]))] {
        let mut bytes = std::fs::read(from).unwrap();
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        std::fs::write(to, bytes).unwrap();
    }
    let archive = base.join("app.tar");
    let pack = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(&base)
            .args(["pack", "--packages", "none", "--sysroot"])
            .args([&root, Path::new("--oci-archive"), &archive])
            .args(args)
            .arg(&app)
            .output()
            .unwrap()
    };
    let out = pack(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(!text(&out).contains("warning"), "{}", text(&out));
    let (blobs, manifest) = common::read_oci_archive(&archive);
    let config = common::oci_blob(&blobs, &manifest["config"]["digest"]);
    assert_eq!(config["architecture"], arch);
    for args in [["--nss", "dns"], ["--locale", "en_US.UTF-8"]] {
        let out = pack(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        assert!(text(&out).contains("musl"), "{args:?}: {}", text(&out));
    }
}

// Two programs, each with its own copy of a library in the directory that `search` names. If the
// image's loader searches neither directory, both programs get the first copy from the cache, and the
// pack says so. If only the second one needs the cache, that leads to its copy.
#[test]
fn a_sysroot_pack_warns_of_a_program_that_gets_the_copy_of_another_one() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let r = root.display().to_string();
    let first = root.join("opt/a/prog");
    let link = |search: &str| format!("-Wl,--enable-new-dtags,-rpath,{search}");
    // Its copy of the library gives 9, and the first one 7.
    let (host, lib) = (format!("{r}/opt/b/prog"), root.join("opt/b/libf.so"));
    let nine = base.join("f.c");
    std::fs::write(&nine, "int f(void){return 9;}").unwrap();
    let (a, b) = (format!("{r}/opt/a"), format!("{r}/opt/b"));
    for (first_search, search, at, own) in [
        (a.as_str(), b.as_str(), "/opt/b/prog", false),
        ("/opt/a", &b, "/opt/b/prog", true),
        (&a, "/opt/b", "/opt/b/prog", true),
        (&a, "$ORIGIN", "/opt/b/prog", true),
        // The program keeps the prefix, and its `$ORIGIN` too. The library does not.
        (&a, "$ORIGIN", &host, false),
        // The loader searches one of the two.
        (&a, &format!("{b}:/opt/b"), "/opt/b/prog", true),
    ] {
        let first_lib = root.join("opt/a/libf.so");
        link_with(&first, &first_lib, "libf.so", &link(first_search));
        link_with(Path::new(&host), &lib, "libf.so", &link(search));
        let so = ["-shared", "-fPIC", "-Wl,-soname,libf.so", "-o"].map(Path::new);
        cc(&[&so[..], &[&lib, &nine]].concat());
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sysroot", &r, "-o"])
            .args([&out, &first])
            .args(["--add-binary", &format!("{host}:{at}")])
            .output()
            .unwrap();
        assert_eq!(packed.status.code(), Some(0), "{}", text(&packed));
        let warning = format!("in the image, {at} loads /opt/a/libf.so for `libf.so`");
        assert_eq!(
            text(&packed).contains(&warning),
            !own,
            "{search}: {}",
            text(&packed)
        );
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let ran = in_rootfs(&out, Path::new(at)).output().unwrap();
        let want = if own { 9 } else { 7 };
        assert_eq!(ran.status.code(), Some(want), "{search} at {at}");
    }
}

// TASK-1172. As above for musl, which has no cache: the directory that the root's path names is not in the
// image, so the loader searches on and can get the library of another program.
#[test]
fn a_musl_pack_from_a_root_warns_of_a_program_that_gets_another_library() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let r = root.display().to_string();
    let nine = base.join("f.c");
    std::fs::write(&nine, "int f(void){return 9;}").unwrap();
    let link = |prog: &str, lib: &str, search: &str| {
        let search = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        let (prog, lib) = (format!("{r}{prog}"), format!("{r}{lib}"));
        let (prog, lib) = (Path::new(&prog), Path::new(&lib));
        link_by(|args| musl_gcc(args), prog, lib, "libf.so", &[&search]);
        let loader = scratchsmith::resolver::read_elf_info(prog).unwrap();
        mirror(Path::new(&loader.interpreter.unwrap()), &root);
    };
    // The library of `/opt/a/prog` gives 7, and the other one 9.
    let (a, prefixed) = ("/opt/a/libf.so", format!("{r}/opt/a"));
    let pair = format!("{prefixed}:/opt/b");
    for (search, other, other_search, wrong) in [
        (prefixed.as_str(), "/usr/local/lib/libf.so", "/none", true),
        (&pair, "/opt/b/libf.so", "/opt/b", true),
        // The same directories, but only the image has this link, which `pack` made.
        ("/opt/c:/opt/a", "/opt/c/libf.so", "/none", true),
        // What the warning says to do, and a path that the image has.
        ("/opt/a", "/usr/local/lib/libf.so", "/none", false),
        ("$ORIGIN", "/opt/b/libf.so", "/opt/b", false),
    ] {
        let _ = std::fs::remove_dir_all(&root);
        link("/opt/a/prog", a, search);
        link("/opt/b/prog", other, other_search);
        let so = ["-shared", "-fPIC", "-Wl,-soname,libf.so", "-o"].map(Path::new);
        musl_gcc(&[&so[..], &[Path::new(&format!("{r}{other}")), &nine]].concat());
        if other == "/opt/c/libf.so" {
            std::fs::rename(root.join("opt/c/libf.so"), root.join("opt/c/libf.so.1.2")).unwrap();
            std::fs::create_dir_all(root.join("usr/local/lib")).unwrap();
            let link = root.join("usr/local/lib/libf.so");
            std::os::unix::fs::symlink("/opt/c/libf.so.1.2", link).unwrap();
        }
        let warning = format!(
            "in the image, /opt/a/prog loads {other} for `libf.so`, not {a}, which `pack` found for it, \
             because the directories that musl's loader searches in the image, or the links in them, are \
             not the same as on this machine. To change that, list /opt/a first in the RPATH of {r}/opt/a/prog, or in its RUNPATH if it has \
             one."
        );
        // The packed program, and the added one.
        for (packed, added) in [
            ("/opt/a/prog", "/opt/b/prog"),
            ("/opt/b/prog", "/opt/a/prog"),
        ] {
            let out = base.join("out");
            let _ = std::fs::remove_dir_all(&out);
            let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "--packages", "none", "--format", "json"])
                .args([
                    "--sysroot",
                    &r,
                    "--add-binary",
                    &format!("{r}{added}:{added}"),
                ])
                .args(["-o", out.to_str().unwrap(), &format!("{r}{packed}")])
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(0), "{}", text(&run));
            let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
            let want = if wrong {
                vec![warning.as_str()]
            } else {
                vec![]
            };
            assert_eq!(report["warnings"], serde_json::json!(want), "{search}");
            std::fs::create_dir_all(out.join("proc")).unwrap();
            for (at, own) in [
                ("/opt/a/prog", if wrong { 9 } else { 7 }),
                ("/opt/b/prog", 9),
            ] {
                let ran = in_rootfs(&out, Path::new(at)).output().unwrap();
                assert_eq!(ran.status.code(), Some(own), "{search}: {at}");
            }
        }
    }
}

// A root with a musl program at `/app/prog`, for the `a_musl_` and `a_link_` tests below.
struct MuslRoot {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    root: PathBuf,
    // PT_INTERP of the program.
    loader: String,
}

impl MuslRoot {
    fn new() -> Option<Self> {
        if !tool_available("musl-gcc") {
            skip_required("no musl-gcc");
            return None;
        }
        if !chroot_available() {
            skip_required("no unprivileged user namespace for `unshare -r chroot`");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        for dir in ["app", "etc", "proc", "lib", "usr/lib", "opt/a", "opt/b"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut made = Self {
            _tmp: tmp,
            base,
            root,
            loader: String::new(),
        };
        made.program("int main(void){return 7;}", &[]);
        let info = scratchsmith::resolver::read_elf_info(&made.at("/app/prog")).unwrap();
        made.loader = info.interpreter.unwrap();
        std::fs::copy(&made.loader, made.at(&made.loader)).unwrap();
        Some(made)
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn source(&self, name: &str, text: &str) -> String {
        let path = self.base.join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    }

    // A library at `at`, whose function `name` returns `value`.
    fn library(&self, at: &str, soname: &str, name: &str, value: i32) -> String {
        let code = format!("int {name}(void){{return {value};}}");
        let (path, code) = (
            self.at(at).display().to_string(),
            self.source("lib.c", &code),
        );
        let soname = format!("-Wl,-soname,{soname}");
        musl_gcc(&["-shared", "-fPIC", &soname, "-o", &path, &code]);
        path
    }

    fn program(&self, code: &str, libs: &[&str]) {
        let (prog, main) = (self.at("/app/prog"), self.source("main.c", code));
        let args = ["-Wl,--no-as-needed", "-o", prog.to_str().unwrap(), &main];
        musl_gcc(&[&args, libs].concat());
    }

    // The image, and what the report warns of.
    fn pack(&self, args: &[String]) -> (PathBuf, serde_json::Value) {
        let out = self.base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--format", "json"])
            .args([Path::new("--sysroot"), &self.root, Path::new("-o"), &out])
            .args(args)
            .arg(self.at("/app/prog"))
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(0), "{}", text(&run));
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        std::fs::create_dir_all(out.join("proc")).unwrap();
        (out, report["warnings"].clone())
    }

    // What the program exits with in the root and in the image. The pack warns only if they differ.
    fn runs(&self, args: &[String]) -> [Option<i32>; 2] {
        let (out, warnings) = self.pack(args);
        let ran = [&self.root, &out].map(|root| {
            let ran = in_rootfs(root, Path::new("/app/prog")).output().unwrap();
            ran.status.code()
        });
        let is_quiet = warnings == serde_json::json!([]);
        assert_eq!(is_quiet, ran[0] == ran[1], "{warnings:#}");
        ran
    }
}

// TASK-1225. Of two libraries with one name, the image loads the one that the root loads.
#[test]
fn a_musl_image_loads_the_library_that_the_root_loads() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    let list = root.loader.replace("/lib/", "/etc/");
    let list = list.replace(".so.1", ".path");
    let libs = ["f", "g"].map(|name| {
        let soname = format!("lib{name}.so");
        root.library(&format!("/opt/b/{soname}"), &soname, name, 0)
    });
    let code = "int f(void),g(void);int main(void){return f()+g();}";
    root.program(code, &[&libs[0], &libs[1]]);
    // The list of the root, the folder of its pick, and the one of the other file and of `libg.so`.
    for (dirs, first, second) in [
        ("/opt/b:/opt/a:/lib", "/opt/b", "/opt/a"),
        ("/lib:/usr/lib:/opt/a", "/usr/lib", "/opt/a"),
        ("/usr/lib:/lib", "/usr/lib", "/lib"),
    ] {
        std::fs::write(root.at(&list), dirs).unwrap();
        for dir in ["/lib", "/usr/lib", "/opt/a", "/opt/b"] {
            for name in ["libf.so", "libg.so"] {
                let _ = std::fs::remove_file(root.at(&format!("{dir}/{name}")));
            }
        }
        root.library(&format!("{first}/libf.so"), "libf.so", "f", 2);
        root.library(&format!("{second}/libf.so"), "libf.so", "f", 3);
        root.library(&format!("{second}/libg.so"), "libg.so", "g", 0);
        let include = ["--include".to_string(), format!("{second}/libf.so")];
        assert_eq!(root.runs(&include), [Some(2); 2], "{dirs}");
        // The user's own file stays where 2.11.0 wrote none.
        if dirs == "/usr/lib:/lib" {
            let theirs = format!("{}:{list}", root.source("list", "/lib:/usr/lib"));
            let args = [&include[..], &["--add-file".into(), theirs]].concat();
            assert_eq!(root.runs(&args), [Some(2), Some(3)]);
        }
    }
}

// TASK-1225. musl's loader opens a copy of its libc, and then uses itself in its place.
#[test]
fn a_musl_program_that_needs_a_copy_of_the_libc_starts() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    let needs = |soname: &str| {
        let copy = root.library("/opt/b/libcopy.so", soname, "f", 0);
        let rpath = "-Wl,--enable-new-dtags,-rpath,/opt/b";
        root.program("int main(void){return 7;}", &[&copy, rpath]);
    };
    let (copy, loader) = (root.at("/opt/b/libcopy.so"), root.at(&root.loader));
    let place = |how: &str| {
        std::fs::remove_file(&copy).unwrap();
        match how {
            "hard" => std::fs::hard_link(&loader, &copy).unwrap(),
            "link" => std::os::unix::fs::symlink(&root.loader, &copy).unwrap(),
            _ => drop(std::fs::copy(&loader, &copy).unwrap()),
        }
    };
    for soname in ["libcopy.so", "/opt/b/libcopy.so"] {
        needs(soname);
        for how in ["copy", "hard", "link"] {
            place(how);
            assert_eq!(root.runs(&[]), [Some(7); 2], "{soname} {how}");
        }
    }
    // What a user could do up to 2.11.0, which had a link only for a name with a path.
    needs("libcopy.so");
    for how in ["copy", "hard"] {
        place(how);
        let theirs = format!("{}:/opt/b/libcopy.so", copy.display());
        assert_eq!(
            root.runs(&["--add-file".into(), theirs]),
            [Some(7); 2],
            "{how}"
        );
    }
    // The loader of the root has another path than PT_INTERP.
    std::fs::rename(root.at("lib"), root.at("usr/real")).unwrap();
    std::os::unix::fs::symlink("usr/real", root.at("lib")).unwrap();
    for how in ["copy", "link"] {
        place(how);
        assert_eq!(root.runs(&[]), [Some(7); 2], "a folder link, {how}");
    }
}

// TASK-1225. The same for a tini of `--init`, beside a program with no loader and one that brings it.
#[test]
fn a_musl_tini_that_needs_a_copy_of_the_libc_starts() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    let copy = root.library("/opt/b/libcopy.so", "libcopy.so", "f", 0);
    let rpath = "-Wl,--enable-new-dtags,-rpath,/opt/b";
    root.program("int main(void){return 9;}", &[&copy, rpath]);
    std::fs::create_dir(root.at("usr/bin")).unwrap();
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    std::fs::copy(root.at(&root.loader), &copy).unwrap();
    for linked in ["-static", "-dynamic", "-rdynamic"] {
        root.program("int main(void){return 7;}", &[linked]);
        if linked == "-rdynamic" {
            // The loader of the root has another path than PT_INTERP.
            std::fs::rename(root.at("lib"), root.at("usr/real")).unwrap();
            std::os::unix::fs::symlink("usr/real", root.at("lib")).unwrap();
        }
        for flag in [None, Some("--add-file"), Some("--add-binary")] {
            let theirs = flag.map(|flag| [flag.to_string(), format!("{copy}:/opt/b/libcopy.so")]);
            let args = theirs.into_iter().flatten().chain(["--init".into()]);
            let (out, warnings) = root.pack(&args.collect::<Vec<_>>());
            let said = warnings.to_string();
            assert!(
                !said.contains("tini") && !said.contains("libcopy"),
                "{said}"
            );
            let ran = in_rootfs(&out, Path::new("/tini")).output().unwrap();
            assert_eq!(ran.status.code(), Some(9), "{linked} {flag:?}");
            // The file of the user stays.
            let there = out.join("opt/b/libcopy.so").symlink_metadata().unwrap();
            assert_eq!(there.is_symlink(), flag.is_none(), "{linked} {flag:?}");
        }
    }

    // With the path file of the user, tini misses `libf.so`. So the image gets nothing for it.
    let list = root.loader.replace("/lib/", "/etc/");
    let list = list.replace(".so.1", ".path");
    std::fs::write(root.at(&list), "/opt/a").unwrap();
    let lib = root.library("/opt/a/libf.so", "libf.so", "f", 9);
    root.library("/opt/b/libcopy.so", "libcopy.so", "g", 0);
    let main = "int f(void);int main(void){return f();}";
    root.program(main, &[&copy, &lib, rpath]);
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    std::fs::copy(root.at(&root.loader), &copy).unwrap();
    root.program("int main(void){return 7;}", &["-static"]);
    let theirs = format!("{}:{list}", root.source("list", "/lib"));
    let (out, warnings) = root.pack(&["--init".into(), "--add-file".into(), theirs]);
    assert!(
        warnings.to_string().contains("did not add them"),
        "{warnings}"
    );
    for at in ["opt", "lib"] {
        assert!(!out.join(at).exists(), "{at}");
    }
}

// TASK-1243. A needed name that is a symlink to the loader: by a path, and in the real folder of the loader.
// With `/lib` as a folder link, the image has the loader only at PT_INTERP.
#[test]
fn a_musl_program_and_a_tini_that_open_the_loader_through_a_symlink_start() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    std::fs::create_dir(root.at("usr/bin")).unwrap();
    let plain = "int main(void){return 7;}";
    for folder in ["/lib", "/usr/real"] {
        if folder == "/usr/real" {
            std::fs::rename(root.at("lib"), root.at("usr/real")).unwrap();
            std::os::unix::fs::symlink("usr/real", root.at("lib")).unwrap();
        }
        let beside = format!("{folder}/libcopy.so");
        for (at, soname) in [
            ("/opt/b/libcopy.so", "/opt/b/libcopy.so"),
            (&beside, "libcopy.so"),
        ] {
            let copy = root.library(at, soname, "f", 0);
            let rpath = format!("-Wl,--enable-new-dtags,-rpath,{folder}");
            root.program("int main(void){return 9;}", &[&copy, &rpath]);
            std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
            root.program(plain, &[&copy, &rpath]);
            std::fs::remove_file(&copy).unwrap();
            std::os::unix::fs::symlink(&root.loader, &copy).unwrap();
            assert_eq!(root.runs(&[]), [Some(7); 2], "{at}");

            // With the folder link, another file of that name keeps the link out, and one warning says so for
            // two programs.
            let added = format!("{}:/app/added", root.at("usr/bin/tini").display());
            let other = format!("{}:/opt/a/libcopy.so", root.source("other", "other"));
            let args = ["--add-binary", &added, "--add-file", &other];
            let (out, warnings) = root.pack(&args.map(String::from));
            if folder == "/usr/real" {
                let said = warnings.to_string();
                assert_eq!(said.matches(ANOTHER_OF_THAT_NAME).count(), 1, "{at} {said}");
                let there = out.join(at.trim_start_matches('/'));
                assert!(there.symlink_metadata().is_err(), "{at}");
            }

            for linked in ["-static", "-dynamic"] {
                root.program(plain, &[linked]);
                let (out, warnings) = root.pack(&["--init".into()]);
                let said = warnings.to_string();
                assert!(
                    !said.contains("tini") && !said.contains("libcopy"),
                    "{at} {linked} {said}"
                );
                for (program, code) in [("/app/prog", 7), ("/tini", 9)] {
                    let ran = in_rootfs(&out, Path::new(program)).output().unwrap();
                    assert_eq!(ran.status.code(), Some(code), "{at} {linked} {program}");
                }
            }
            std::fs::remove_file(&copy).unwrap();
        }
    }
}

// TASK-1225. The loader reads one path file for the program and for tini.
#[test]
fn a_musl_image_finds_the_libraries_of_the_program_and_of_tini() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    let list = root.loader.replace("/lib/", "/etc/");
    let list = list.replace(".so.1", ".path");
    std::fs::create_dir_all(root.at("usr/local/lib")).unwrap();
    std::fs::create_dir(root.at("usr/bin")).unwrap();
    let tini = root.library("/opt/a/libt.so", "libt.so", "t", 9);
    root.program("int t(void);int main(void){return t();}", &[&tini]);
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    // The list of the root, the folder of the program's library, and if that is a copy of the libc.
    for (dirs, dir, is_copy) in [
        (
            "/usr/local/lib:/lib:/usr/lib:/opt/a",
            "/usr/local/lib",
            false,
        ),
        ("/opt/a:/usr/lib:/lib", "/usr/lib", false),
        ("/opt/a:/lib:/opt/b", "/opt/b", false),
        ("/usr/lib:/lib:/opt/a", "/usr/lib", true),
    ] {
        std::fs::write(root.at(&list), dirs).unwrap();
        let at = format!("{dir}/libf.so");
        let lib = root.library(&at, "libf.so", "f", 7);
        let mut args = vec!["--init".to_string()];
        if is_copy {
            root.program("int main(void){return 7;}", &[&lib]);
            std::fs::copy(root.at(&root.loader), &lib).unwrap();
            args.extend(["--add-file".into(), format!("{lib}:{at}")]);
        } else {
            root.program("int f(void);int main(void){return f();}", &[&lib]);
        }
        let (out, warnings) = root.pack(&args);
        assert_eq!(warnings, serde_json::json!([]), "{dirs}");
        let ran = ["/app/prog", "/tini"].map(|program| {
            let ran = in_rootfs(&out, Path::new(program)).output().unwrap();
            ran.status.code()
        });
        assert_eq!(ran, [Some(7), Some(9)], "{dirs}");
        std::fs::remove_file(lib).unwrap();
    }

    // A link that only the program needs has the name of another library that tini finds first.
    std::fs::remove_file(root.at(&list)).unwrap();
    let (copy, own) = ("/lib/libg.so", "/usr/lib/libg.so");
    let lib = root.library(own, "libg.so", "g", 9);
    let rpath = "-Wl,--enable-new-dtags,-rpath,/usr/lib";
    root.program("int g(void);int main(void){return g();}", &[&lib, rpath]);
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    let used = root.library("/usr/local/lib/libf.so", "libf.so", "f", 7);
    root.program("int f(void);int main(void){return f();}", &[&used, &lib]);
    for (of, is_copy) in [
        (root.loader.as_str(), true),
        ("/usr/local/lib/libf.so", false),
    ] {
        let _ = std::fs::remove_file(root.at(copy));
        if is_copy {
            std::fs::copy(root.at(of), root.at(copy)).unwrap();
        } else {
            std::fs::hard_link(root.at(of), root.at(copy)).unwrap();
        }
        let (out, warnings) = root.pack(&["--init".into()]);
        // The program finds the library of tini, as with 2.11.0.
        assert!(
            warnings.to_string().contains(ANOTHER_OF_THAT_NAME),
            "{of} {warnings}"
        );
        assert!(!out.join("lib/libg.so").exists(), "{of}");
        for (program, code) in [("/app/prog", 7), ("/tini", 9)] {
            let ran = in_rootfs(&out, Path::new(program)).output().unwrap();
            assert_eq!(ran.status.code(), Some(code), "{of} {program}");
        }
    }
}

const ANOTHER_OF_THAT_NAME: &str = "it has another file of that name, at ";

// TASK-1225. The program could open a link that only another program needs in place of its own library of
// that name. As with 2.11.0, the image has no such link, and both start.
#[test]
fn a_link_for_a_musl_libc_copy_hides_no_library_of_another_program() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    let list = root.loader.replace("/lib/", "/etc/");
    let list = list.replace(".so.1", ".path");
    std::fs::write(root.at(&list), "/usr/lib:/opt/b").unwrap();
    std::fs::create_dir(root.at("usr/bin")).unwrap();
    let copy = root.library("/opt/b/libf.so", "libf.so", "f", 0);
    let rpath = "-Wl,--enable-new-dtags,-rpath,/opt/b";
    root.program("int main(void){return 9;}", &[&copy, rpath]);
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    std::fs::copy(root.at(&root.loader), &copy).unwrap();
    let lib = root.library("/usr/lib/libf.so", "libf.so", "f", 7);
    root.program("int f(void);int main(void){return f();}", &[&lib]);
    let theirs = format!("{}:{list}", root.source("list", "/opt/b:/usr/lib"));
    let added = format!("{}:/tini", root.at("usr/bin/tini").display());
    let (init, binary) = (vec!["--init"], vec!["--add-binary", &added]);
    let (file, env) = (["--add-file", &theirs], ["--env", "LD_LIBRARY_PATH=/opt/b"]);
    for args in [
        [&init[..], &file].concat(),
        [&binary[..], &file].concat(),
        [&init[..], &env].concat(),
        [&binary[..], &env].concat(),
    ] {
        let args: Vec<String> = args.into_iter().map(String::from).collect();
        let (out, warnings) = root.pack(&args);
        assert!(
            warnings.to_string().contains(ANOTHER_OF_THAT_NAME),
            "{args:?} {warnings}"
        );
        assert!(!out.join("opt/b").exists(), "{args:?}");
        for (program, code) in [("/app/prog", 7), ("/tini", 9)] {
            let mut run = in_rootfs(&out, Path::new(program));
            if args.contains(&env[1].to_string()) {
                run.env("LD_LIBRARY_PATH", "/opt/b");
            }
            let ran = run.output().unwrap();
            assert_eq!(ran.status.code(), Some(code), "{args:?} {program}");
        }
    }
}

// TASK-1225. The second name of the program's library is a library of tini too, so it comes as that file.
#[test]
fn a_musl_tini_brings_the_second_name_of_a_library_of_the_program() {
    let Some(root) = MuslRoot::new() else {
        return;
    };
    std::fs::create_dir_all(root.at("usr/local/lib")).unwrap();
    std::fs::create_dir(root.at("usr/bin")).unwrap();
    let second = root.library("/lib/libg.so", "libg.so", "g", 0);
    let own = root.library("/usr/lib/liby.so", "liby.so", "y", 9);
    root.program("int y(void);int main(void){return y();}", &[&second, &own]);
    std::fs::rename(root.at("app/prog"), root.at("usr/bin/tini")).unwrap();
    let lib = root.library("/usr/local/lib/libf.so", "libf.so", "f", 7);
    root.program("int f(void);int main(void){return f();}", &[&lib, &second]);
    // With the DT_SONAME `libf.so`, `pack` adds nothing for tini, because the image has another file of that name.
    root.library("/usr/local/lib/libf.so", "libg.so", "f", 7);
    std::fs::remove_file(&second).unwrap();
    std::fs::hard_link(&lib, &second).unwrap();
    let (out, warnings) = root.pack(&["--init".into()]);
    assert_eq!(warnings, serde_json::json!([]));
    for (program, code) in [("/app/prog", 7), ("/tini", 9)] {
        let ran = in_rootfs(&out, Path::new(program)).output().unwrap();
        assert_eq!(ran.status.code(), Some(code), "{program}");
    }
}

// TASK-1220. The program opens `libv.so.1` with dlopen, and only `--include` names the library. In the
// image, a library of the root has the path of its soname link. Only glibc's `ldconfig` leads the link to
// a newer version.
#[test]
#[allow(clippy::too_many_lines)] // One fixture, for both loaders.
fn a_sysroot_pack_warns_of_an_included_library_that_lost_its_soname_link() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    for is_musl in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (root, app) = (base.join("root"), base.join("app"));
        let in_root = root.join(app.strip_prefix("/").unwrap());
        let p = |path: &Path| path.to_str().unwrap().to_string();
        let build = |args: &[&str]| if is_musl { musl_gcc(args) } else { cc(args) };
        let source = p(&base.join("s.c"));
        let library = |at: &Path, code: u8| {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&source, format!("int ver(void){{return {code};}}")).unwrap();
            build(&[
                "-shared",
                "-fPIC",
                "-Wl,-soname,libv.so.1",
                "-o",
                &p(at),
                &source,
            ]);
        };
        let program = |at: &Path| {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            let code = "#include <dlfcn.h>\nint main(void){void*z=dlopen(\"libv.so.1\",RTLD_NOW);\
                        return z?((int(*)(void))dlsym(z,\"ver\"))():3;}";
            std::fs::write(&source, code).unwrap();
            build(&["-o", &p(at), &source, "-ldl", "-Wl,-rpath,$ORIGIN/../lib"]);
        };
        let link = |at: &Path| std::os::unix::fs::symlink("libv.so.1.0", at).unwrap();
        // Outside the root, and beside it in the root the other library.
        program(&app.join("bin/open"));
        library(&app.join("lib/libv.so.1.0"), 10);
        link(&app.join("lib/libv.so.1"));
        library(&in_root.join("lib/libv.so.1"), 12);
        library(&in_root.join("lib/libv.so.1.0"), 11);
        // All in the root.
        program(&root.join("opt/bin/open"));
        library(&root.join("opt/lib/libv.so.1.0"), 10);
        library(&root.join("opt/lib/libv.so.1.2"), 12);
        link(&root.join("opt/lib/libv.so.1"));
        if is_musl {
            let loader = scratchsmith::resolver::read_elf_info(&app.join("bin/open")).unwrap();
            mirror(Path::new(&loader.interpreter.unwrap()), &root);
        } else {
            mirror_libraries(Path::new(bin), &root);
        }
        let warning = |link: &str, got: &str, lib: &str, own: &str| {
            format!(
                "in the image, {link} is {got}, not {lib}, to which the link of that name leads on this \
                 machine. A program that opens `libv.so.1` there with dlopen gets {got}. To load \
                 {lib}, open {own}"
            )
        };
        let own = p(&app.join("lib/libv.so.1.0"));
        let place = p(&app.join("lib/libv.so.1"));
        let other = p(&in_root.join("lib/libv.so.1"));
        let replaced = warning(&place, &other, &own, &own);
        // The library itself is not in the image, so only the older warning comes.
        let same_path = format!("{other}.0");
        let gone = format!(
            "the image does not have {own}: {same_path} has the same path there, {own}, and replaced it. A \
             program that needs the first one gets the other one"
        );
        let [old, new] = ["0", "2"].map(|n| format!("/opt/lib/libv.so.1.{n}"));
        let [real_old, real_new] = [&old, &new].map(|lib| format!("{}{lib}", root.display()));
        let newer = warning("/opt/lib/libv.so.1", &real_new, &real_old, &old);
        let (outside, inside) = (p(&app.join("bin/open")), p(&root.join("opt/bin/open")));
        let (relative, in_both) = ("../lib/libv.so.1.0", "/opt/lib/libv.so.1");
        // musl's image has no such link, so the name leads nowhere.
        let by_ldconfig = if is_musl {
            (3, None)
        } else {
            (12, Some(&newer))
        };
        for (packed, at, includes, (code, want)) in [
            (
                &outside,
                &*outside,
                &[relative, &*other][..],
                (12, Some(&replaced)),
            ),
            (
                &outside,
                &*outside,
                &[&*other, relative],
                (12, Some(&replaced)),
            ),
            (
                &outside,
                &*outside,
                &[relative, &*same_path, &*other],
                (12, Some(&gone)),
            ),
            (&inside, "/opt/bin/open", &[&*old, &*new], by_ldconfig),
            (&inside, "/opt/bin/open", &[in_both, &*old], (10, None)),
        ] {
            let out = base.join("out");
            let _ = std::fs::remove_dir_all(&out);
            let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "--packages", "none", "--format", "json"])
                .args(["--sysroot", &p(&root), "-o", &p(&out)])
                .args(includes.iter().flat_map(|lib| ["--include", lib]))
                .arg(packed)
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(0), "{}", text(&run));
            let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
            let all = report["warnings"].as_array().unwrap().iter();
            let all: Vec<_> = all.map(|w| w.as_str().unwrap()).collect();
            let about = |w: &&&str| {
                w.starts_with("in the image, ") || w.starts_with("the image does not have ")
            };
            let ours: Vec<_> = all.iter().filter(about).map(ToString::to_string).collect();
            let want: Vec<_> = want.into_iter().cloned().collect();
            assert_eq!(ours, want, "{is_musl} {includes:?}: {all:#?}");
            std::fs::create_dir_all(out.join("proc")).unwrap();
            let ran = in_rootfs(&out, Path::new(at)).output().unwrap();
            assert_eq!(
                ran.status.code(),
                Some(code),
                "{is_musl} {includes:?}: {}",
                text(&ran)
            );
        }
    }
}

// A copy of the library `lib` for another machine, at `to`.
fn for_another_machine(lib: &Path, to: &Path) {
    let mut bytes = std::fs::read(lib).unwrap();
    // `e_machine`: x86-64, or AArch64 if this host is one of x86-64.
    let other = if bytes[18] == 62 { 183 } else { 62 };
    bytes[18] = other;
    std::fs::write(to, bytes).unwrap();
}

// TASK-1159. ld.so passes over a library for another machine and searches on, so the warnings go on past it
// too. The user puts one first on the search path of the program.
#[test]
fn a_sysroot_pack_warns_past_a_library_of_another_architecture() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let r = root.display().to_string();
    let link = |search: &str| format!("-Wl,--enable-new-dtags,-rpath,{search}");
    let foreign = base.join("foreign.so");
    let add = |dst: &str| format!("{}:{dst}", foreign.display());
    let machine_of = |lib: &Path| std::fs::read(lib).unwrap()[18];

    // The loader misses the library, and the advised place is one where it looks and finds nothing.
    let (prog, lib) = (root.join("opt/entry/prog"), root.join("opt/entry/f.so"));
    link_with(&prog, &lib, "f.so", &link(&format!("/opt/x:{r}/opt/entry")));
    for_another_machine(&lib, &foreign);
    assert_ne!(machine_of(&foreign), machine_of(&lib));
    let at = "/opt/entry/prog";
    let mut args = vec![
        prog.display().to_string(),
        "--add-file".into(),
        add("/opt/x/f.so"),
    ];
    let advised = format!("{0}:{0}", lib.display());
    let effect = format!("{at} cannot start");
    let warning = unfound_warning(at, "f.so", "/opt/entry/f.so", &effect, &advised);
    assert_eq!(unfound(&base, &args, at), (vec![warning], Some(127)));
    args.extend(["--add-file".into(), advised]);
    assert_eq!(unfound(&base, &args, at), (vec![], Some(7)));

    // `pack` found no other copy, and says that in another warning.
    let only = root.join("opt/only/prog");
    let only_lib = root.join("opt/only/libo.so");
    link_with(&only, &only_lib, "libo.so", &link("/opt/only"));
    for_another_machine(&only_lib, &only_lib);
    let args = [only.display().to_string()];
    assert_eq!(unfound(&base, &args, "/opt/only/prog"), (vec![], Some(127)));

    // The second program gets the copy of the first one from the cache. Its own one gives 9.
    let nine = base.join("nine.c");
    std::fs::write(&nine, "int f(void){return 9;}").unwrap();
    let (first, host) = (root.join("opt/a/prog"), root.join("opt/b/prog"));
    let own = root.join("opt/b/libf.so");
    let (a, b) = (format!("{r}/opt/a"), format!("{r}/opt/b"));
    for (search, code) in [
        (format!("/opt/x:{b}"), 7),
        (format!("/opt/x:{b}:/opt/b"), 9),
    ] {
        link_with(&first, &root.join("opt/a/libf.so"), "libf.so", &link(&a));
        link_with(&host, &own, "libf.so", &link(&search));
        let so = ["-shared", "-fPIC", "-Wl,-soname,libf.so", "-o"].map(Path::new);
        cc(&[&so[..], &[&own, &nine]].concat());
        for_another_machine(&own, &foreign);
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sysroot", &r, "-o"])
            .args([&out, &first])
            .args(["--add-binary", &format!("{}:/opt/b/prog", host.display())])
            .args(["--add-file", &add("/opt/x/libf.so")])
            .output()
            .unwrap();
        let said = text(&packed);
        assert_eq!(packed.status.code(), Some(0), "{said}");
        let warning = "in the image, /opt/b/prog loads /opt/a/libf.so for `libf.so`, not \
                       /opt/b/libf.so, which `pack` found for it, because the programs there share \
                       one loader cache";
        assert_eq!(said.contains(warning), code == 7, "{search}: {said}");
        assert!(!said.contains("does not look"), "{search}: {said}");
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let ran = in_rootfs(&out, Path::new("/opt/b/prog")).output().unwrap();
        assert_eq!(ran.status.code(), Some(code), "{search}: {}", text(&ran));
    }
}

// TASK-1173. The same for an `--include` library that the program opens by its name: past the one for
// another machine, the cache leads to the copy of the other program, which gives 7.
#[test]
fn a_sysroot_pack_warns_of_an_included_library_past_one_of_another_architecture() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let r = root.display().to_string();
    let link = |search: &str| format!("-Wl,--enable-new-dtags,-rpath,{search}");
    let other = root.join("opt/a/prog");
    let other_lib = root.join("opt/a/libf.so");
    link_with(&other, &other_lib, "libf.so", &link(&format!("{r}/opt/a")));

    let (main, nine) = (base.join("main.c"), base.join("nine.c"));
    let code = "#include <dlfcn.h>\nint main(void){void *l=dlopen(\"libf.so\",RTLD_NOW);\
                return l?((int(*)(void))dlsym(l,\"f\"))():1;}";
    std::fs::write(&main, code).unwrap();
    std::fs::write(&nine, "int f(void){return 9;}").unwrap();
    let (prog, own) = (root.join("opt/p/prog"), root.join("opt/b/libf.so"));
    for dir in ["opt/p", "opt/b"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let so = ["-shared", "-fPIC", "-Wl,-soname,libf.so", "-o"].map(Path::new);
    cc(&[&so[..], &[&own, &nine]].concat());
    let foreign = base.join("foreign.so");
    for_another_machine(&own, &foreign);
    for (search, code) in [
        (format!("/opt/x:{r}/opt/b"), 7),
        (format!("/opt/x:{r}/opt/b:/opt/b"), 9),
    ] {
        let search = link(&search);
        cc(&[
            Path::new("-o"),
            &prog,
            &main,
            Path::new(&search),
            Path::new("-ldl"),
        ]);
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sysroot", &r, "-o"])
            .args([&out, &prog])
            .args(["--include", "libf.so", "--add-file"])
            .arg(format!("{}:/opt/x/libf.so", foreign.display()))
            .arg("--add-binary")
            .arg(format!("{}:/opt/a/prog", other.display()))
            .output()
            .unwrap();
        let said = text(&packed);
        assert_eq!(packed.status.code(), Some(0), "{said}");
        let warning = "in the image, /opt/p/prog loads /opt/a/libf.so for `libf.so`, not \
                       /opt/b/libf.so, which `pack` found for it";
        assert_eq!(said.contains(warning), code == 7, "{search}: {said}");
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let ran = in_rootfs(&out, Path::new("/opt/p/prog")).output().unwrap();
        assert_eq!(ran.status.code(), Some(code), "{search}: {}", text(&ran));
    }
}

// The lines of standard error that name 3.0 of a pack of `args` against `root`, into `out`.
fn named_3_0(root: &str, out: &Path, args: &[&str]) -> Vec<String> {
    let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--packages", "none", "--sysroot", root, "-o"])
        .arg(out)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(0), "{args:?}: {}", text(&run));
    let stderr = String::from_utf8_lossy(&run.stderr);
    let named = stderr.lines().filter(|line| line.contains("3.0"));
    named.map(str::to_string).collect()
}

// `big`, a file of `big_endian`, as a program that loads through `loader`.
fn with_loader(mut big: Vec<u8>, loader: &str) -> Vec<u8> {
    let path = big.len() as u64;
    big.extend(loader.bytes().chain([0]));
    big.resize(big.len().next_multiple_of(8), 0);
    let headers = big.len() as u64;
    // The two program headers of the file, and a PT_INTERP.
    big.extend_from_within(64..64 + 2 * 56);
    big.extend([0, 0, 0, 3, 0, 0, 0, 4]);
    let size = loader.len() as u64 + 1;
    for word in [path, path, path, size, size, 1] {
        big.extend(word.to_be_bytes());
    }
    // The PT_LOAD maps the new part too.
    let (at, total) = (usize::try_from(headers).unwrap(), big.len() as u64);
    big[at + 32..at + 40].copy_from_slice(&total.to_be_bytes());
    big[at + 40..at + 48].copy_from_slice(&total.to_be_bytes());
    big[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
    big[32..40].copy_from_slice(&headers.to_be_bytes());
    big[56..58].copy_from_slice(&3u16.to_be_bytes());
    big
}

// TASK-1146. The file ships as before, with one warning, whatever brings it.
#[test]
fn a_sysroot_pack_announces_a_library_of_another_byte_order() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let resolution = mirror_libraries(Path::new(bin), &root);
    let r = root.display().to_string();
    let (prog, lib) = (root.join("opt/prog"), root.join("opt/libf.so"));
    link_with(&prog, &lib, "libf.so", "-Wl,-rpath,/opt");
    let prog = prog.to_str().unwrap();
    let big = big_endian(dso_bytes(host_machine(), [], vec![0]));
    let ships = |out: &Path, at: &str| {
        let staged = std::fs::read(out.join(at.trim_start_matches('/'))).unwrap();
        assert!(staged == big, "{at}");
    };

    let out = base.join("added");
    let plugin = root.join("srv/plugin.so");
    std::fs::create_dir_all(root.join("srv")).unwrap();
    // It needs libc, which fits the program and not the plugin. No line blames libc.
    let needs_libc = dso_bytes(host_machine(), [(1, 1)], b"\0libc.so.6\0".to_vec());
    std::fs::write(&plugin, big_endian(needs_libc)).unwrap();
    let add = format!("{}:/srv/plugin.so", plugin.display());
    let named = named_3_0(&r, &out, &["--add-binary", &add, prog]);
    let [said] = &named[..] else {
        panic!("{named:?}");
    };
    let head = format!(
        "warning: --add-binary {} is a big-endian 64-bit ",
        plugin.display()
    );
    assert!(said.starts_with(&head), "{said}");
    assert!(out.join("srv/plugin.so").exists());

    // A library that no program opens, and a program. Both need the good libc.
    let loader = resolution.interpreter.as_ref().unwrap();
    let loader = loader.image_path.to_str().unwrap();
    let no_open = [(1, 1), (0x6fff_fffb, 0x40)]; // DF_1_NOOPEN
    let no_open = dso_bytes(host_machine(), no_open, b"\0libc.so.6\0".to_vec());
    let needs_libc = dso_bytes(host_machine(), [(1, 1)], b"\0libc.so.6\0".to_vec());
    let program = with_loader(big_endian(needs_libc), loader);
    for (name, bytes, noun, effect) in [
        (
            "no-open",
            big_endian(no_open),
            "library",
            "the loader will not load it",
        ),
        (
            "program",
            program,
            "file",
            "the file cannot start in the image",
        ),
    ] {
        std::fs::write(&plugin, bytes).unwrap();
        let named = named_3_0(&r, &base.join(name), &["--add-binary", &add, prog]);
        let [said] = &named[..] else {
            panic!("{name}: {named:?}");
        };
        assert!(said.starts_with(&head), "{said}");
        let says = format!(" {noun}. {prog} is little-endian, so {effect}");
        assert!(said.contains(&says), "{said}");
        assert!(
            said.contains(&format!("3.0 will refuse the {noun}. ")),
            "{said}"
        );
    }

    let modules = resolution.image_path(&libc_dir(&resolution));
    let module = modules.join("libnss_files.so.2").display().to_string();
    let in_root = root.join(module.trim_start_matches('/'));
    let _ = std::fs::remove_file(&in_root);
    std::fs::write(&in_root, &big).unwrap();
    let out = base.join("nss");
    let named = named_3_0(&r, &out, &["--nss", "files", prog]);
    let [said] = &named[..] else {
        panic!("{named:?}");
    };
    let head = "warning: the NSS module `libnss_files.so.2` beside libc is a big-endian 64-bit ";
    assert!(said.starts_with(head), "{said}");
    let end = format!(
        " library. {prog} is little-endian, so the loader will not load it and the program cannot open it. \
         This is deprecated, and 3.0 will refuse the library. Put glibc's own module there, or leave it out \
         with `--nss`"
    );
    assert!(said.ends_with(&end), "{said}");
    ships(&out, &module);

    std::fs::write(&lib, &big).unwrap();
    let out = base.join("needed");
    let named = named_3_0(&r, &out, &["--nss", "none", prog]);
    let [said] = &named[..] else {
        panic!("{named:?}");
    };
    let effect =
        "is little-endian, so the loader will not load it and the program cannot start. This is \
                  deprecated, and 3.0 will refuse the library. ";
    assert!(said.contains(effect), "{said}");
    ships(&out, "/opt/libf.so");
}

// Only libc is wrong, and not the module that fits the program.
#[test]
fn a_libc_of_another_byte_order_blames_no_nss_module() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let resolution = mirror_libraries(Path::new(bin), &root);
    let (prog, lib) = (root.join("opt/prog"), root.join("opt/libf.so"));
    link_with(&prog, &lib, "libf.so", "-Wl,-rpath,/opt");
    let libc = resolution.image_path(&libc_dir(&resolution).join("libc.so.6"));
    let libc = root.join(libc.strip_prefix("/").unwrap());
    let libc = std::fs::canonicalize(libc).unwrap();
    let module = resolution.image_path(&libc_dir(&resolution).join("libnss_files.so.2"));
    let module = module.strip_prefix("/").unwrap();
    // The second time, libc and the module are both of another machine too.
    for (case, machine) in [("order", host_machine()), ("machine", 22)] {
        let big = big_endian(dso_bytes(machine, [], vec![0]));
        if case == "machine" {
            let _ = std::fs::remove_file(root.join(module));
            std::fs::write(root.join(module), &big).unwrap();
        }
        let _ = std::fs::remove_file(&libc);
        std::fs::write(&libc, &big).unwrap();
        let args = ["--nss", "files", prog.to_str().unwrap()];
        let out = base.join(case);
        let named = named_3_0(root.to_str().unwrap(), &out, &args);
        let is_libc = |line: &String| line.contains("`libc.so.6` resolved to ");
        assert!(!named.is_empty() && named.iter().all(is_libc), "{named:?}");
        assert!(out.join(module).exists());
    }
}

// A search path of 1 MiB can expand to gigabytes. Neither the search nor the check of the image holds
// more than a little of that.
#[test]
fn a_long_search_path_packs_in_little_memory() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let dir = (0..12).fold(root.clone(), |dir, _| dir.join("d".repeat(200)));
    // Too long for one argument of a command.
    let mut list = String::from("-rpath\n");
    list.extend((0..70).map(|i| "$ORIGIN".repeat(500) + &format!("{i}:")));
    list.extend((0..20_000).map(|i| format!("$ORIGIN/{i}:")));
    list.push_str("$ORIGIN/lib\n");
    let options = base.join("options");
    std::fs::write(&options, list).unwrap();
    let (prog, lib) = (dir.join("prog"), dir.join("lib/libf.so"));
    link_with(
        &prog,
        &lib,
        "libf.so",
        &format!("-Wl,@{}", options.display()),
    );
    let run = |args: &[&str]| {
        let run = Command::new("sh")
            .args(["-c", "ulimit -v 100000 && exec \"$0\" \"$@\""])
            .arg(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .args([&prog, Path::new("--sysroot"), &root])
            // The filter for GitHub Actions splits a line this long.
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(0), "{}", text(&run));
        String::from_utf8(run.stderr).unwrap()
    };
    let out = base.join("out").display().to_string();
    // An added file under the root makes the pack go over the search path once more.
    let added = root.join("added");
    std::fs::write(&added, "").unwrap();
    let added = added.display().to_string();
    let pack = ["pack", "-n", "--packages", "none", "-o", &out];
    run(&[&pack[..], &["--add-file", &added]].concat());
    // The whole string is one more directory, and counts too.
    let shown = run(&["graph", "--verbose"]);
    let line = format!("verbose: {} searches ", prog.display());
    let line = shown.lines().find_map(|l| l.strip_prefix(&line)).unwrap();
    let dirs = line.strip_suffix(" and more before the default dirs");
    assert_eq!(dirs.unwrap().split(", ").count(), 64);
    assert!(line.len() < 64 * 4200, "{}", line.len());
}

// The whole list leads to the library, and its two lengths are just under and just over the limit.
#[test]
fn a_search_path_over_4_mib_finds_no_library_in_a_sysroot() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    // Each round goes down `$ORIGIN` from `/x:y` and back up.
    let dir = (0..8).fold(root.clone(), |dir, _| dir.join("d".repeat(200)));
    let (origin, prog) = (dir.display().to_string(), dir.join("prog"));
    let round = format!(
        "$ORIGIN{}/../x:y",
        "/..".repeat(origin.matches('/').count())
    );
    let length = round.len() - "$ORIGIN".len() + origin.len();
    let fits = ((4 << 20) - "/x:y".len()) / length;
    std::fs::create_dir_all(root.join(format!("x:y{origin}"))).unwrap();
    for (rounds, code) in [(fits, 0), (fits + 1, 1)] {
        let options = base.join("options");
        std::fs::write(&options, format!("-rpath\n/x:y{}", round.repeat(rounds))).unwrap();
        let search = format!("-Wl,@{}", options.display());
        link_with(&prog, &root.join("x:y/libf.so"), "libf.so", &search);
        let out = base.join(format!("out{code}")).display().to_string();
        for args in [
            &["graph"][..],
            &["pack", "-n", "--packages", "none", "-o", &out],
        ] {
            let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(args)
                .args([&prog, Path::new("--sysroot"), &root])
                .output()
                .unwrap();
            assert_eq!(run.status.code(), Some(code), "{rounds}: {}", text(&run));
            let missing = text(&run).contains("unresolved dependencies: \"libf.so\"");
            assert!(
                args == ["graph"] || missing == (code == 1),
                "{}",
                text(&run)
            );
        }
    }
}

// Two readings of a search path that ld.so does not have, each the only one that finds the library.
// The pack still ships it, and the image loads it through its ld.so.cache.
#[test]
fn a_sysroot_pack_finds_a_library_through_a_long_whole_list_and_a_token_in_a_directory_name() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    // Longer than a path that the kernel opens.
    let whole = format!("/opt/w/x:y{}", "/../x:y".repeat(710));
    let arch = std::env::consts::ARCH;
    let (first, old) = ("opt/$PLATFORM/lib", format!("opt/{arch}/lib"));
    std::fs::create_dir_all(root.join(format!("opt/{arch}/bin"))).unwrap();
    // The program, its search path, the library's directory, and whether a note comes. The last
    // program has a copy where ld.so looks, and that one wins.
    for (prog, search, lib_dir, note) in [
        ("opt/w/prog", whole.as_str(), "opt/w/x:y", false),
        ("opt/$PLATFORM/bin/prog", "$ORIGIN/../lib", &old, true),
        ("opt/$PLATFORM/bin/prog", "$ORIGIN/../lib", first, false),
    ] {
        let host = root.join(prog);
        let link = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        link_with(&host, &root.join(lib_dir).join("libf.so"), "libf.so", &link);
        let out = base.join("out");
        let _ = std::fs::remove_dir_all(&out);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sysroot"])
            .args([&root, Path::new("-o"), &out, &host])
            .output()
            .unwrap();
        assert_eq!(packed.status.code(), Some(0), "{}", text(&packed));
        let expanded_once = "expanded twice: ld.so does not search this entry, because it expands \
                             an entry once";
        let stderr = text(&packed);
        assert_eq!(stderr.contains(expanded_once), note, "{stderr}");
        assert!(out.join(lib_dir).join("libf.so").is_file(), "{lib_dir}");
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let ran = in_rootfs(&out, &Path::new("/").join(prog))
            .output()
            .unwrap();
        assert_eq!(ran.status.code(), Some(7), "{prog}: {}", text(&ran));
    }
}

// The search path and the names under the root can come from a crafted file. The warning gives an
// option to paste only for a path that `shell_word` in src/pack.rs allows, and a backtick in a path
// does not look like the start of one.
#[test]
fn a_warning_of_a_library_gives_no_command_for_a_path_that_a_shell_would_run() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    for (n, (dir, first)) in [
        ("a;id", ""),
        ("$(id)", ""),
        ("`id`", ""),
        ("plain", "/x;id;"),
        ("a b", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let name = if dir == "`id`" { "f`.so" } else { "f.so" };
        let (at, lib) = (
            format!("/opt/{n}/{dir}/prog"),
            format!("/opt/{n}/{dir}/{name}"),
        );
        let (host, host_lib) = (format!("{r}{at}"), format!("{r}{lib}"));
        // This entry holds the root's prefix, so the loader does not find it in the image.
        let own = format!("{r}/opt/{n}/{dir}");
        let (search, dst) = match first {
            "" => (own.clone(), format!("{own}/{name}")),
            first => (format!("{first}:{own}"), format!("{first}/{name}")),
        };
        let link = format!("-Wl,--enable-new-dtags,-rpath,{search}");
        link_with(Path::new(&host), Path::new(&host_lib), name, &link);
        let (warnings, ran) = unfound(&base, &[host], &at);
        assert_eq!(ran, Some(127), "{warnings:?}");
        let shown = |path: &str| path.replace('`', r"\u{60}");
        let fix = if dir == "a b" {
            format!("`--add-file '{host_lib}:{dst}'`")
        } else {
            format!(
                "add {} with --add-file SRC:DST, where DST is {}. A path holds characters that \
                 cannot be pasted safely, so no command is given",
                shown(&host_lib),
                shown(&dst)
            )
        };
        let want = format!(
            "{at} needs `{}`. The image has it at {}, where the loader does not look for it, so {at} \
             cannot start. Put it where the loader looks: {fix}",
            shown(name),
            shown(&lib),
            at = shown(&at)
        );
        assert_eq!(warnings, [want]);
    }
}

// TASK-1175. `pack` writes /etc/passwd over the library at that path, so the image does not have it. A
// second program brings a library of the same name, which the loader of the first one can find.
#[test]
fn a_library_that_a_generated_file_replaced_is_not_said_to_be_in_the_image() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    let (lib, other) = (format!("{r}/etc/passwd"), format!("{r}/opt/m/libf.so"));
    let (prog, second) = (format!("{r}/opt/prog"), format!("{r}/opt/second"));
    let link = |dirs: &str| format!("-Wl,--enable-new-dtags,-rpath,{dirs}");
    link_with(
        Path::new(&second),
        Path::new(&other),
        "libf.so",
        &link("/opt/m"),
    );
    link_with(
        Path::new(&prog),
        Path::new(&lib),
        "libf.so",
        &link("/opt/l:/opt/m"),
    );
    // Only the cache leads this one to the other library.
    let cached = format!("{r}/opt/cached");
    link_with(
        Path::new(&cached),
        Path::new(&lib),
        "libf.so",
        &link("/opt/l"),
    );
    std::fs::create_dir(format!("{r}/opt/l")).unwrap();
    std::os::unix::fs::symlink("../../etc/passwd", format!("{r}/opt/l/libf.so")).unwrap();
    let replaced = format!(
        "the image does not have {lib}: the generated /etc/passwd has the same path there, /etc/passwd, \
         and replaced it. A program that needs the first one gets the other one"
    );
    let missed = format!(
        "/opt/prog needs `libf.so`. In the image, another file replaced it at /etc/passwd, so /opt/prog \
         cannot start. Put it where the loader looks: `--add-file {lib}:/opt/l/libf.so`"
    );
    let loads_other = |prog: &str| {
        format!(
        "in the image, /opt/{prog} loads /opt/m/libf.so for `libf.so`, not {lib} on this machine, which `pack` \
         found for it, because another file replaced that one in the image. To change that, put a copy \
         of that file, named `libf.so`, in another directory, and list that directory first in the RPATH \
         of {r}/opt/{prog}, or in its RUNPATH if it has one."
    )
    };
    let [by_path, by_cache] = ["prog", "cached"].map(loads_other);
    let out = base.join("out");
    let add_second = ["--add-binary".to_string(), format!("{second}:/opt/second")];
    let add_lib = ["--add-file".to_string(), format!("{lib}:/opt/l/libf.so")];
    for (name, args, want, code) in [
        ("prog", &[][..], &[&replaced, &missed][..], 127),
        ("prog", &add_lib, &[&replaced], 7),
        ("prog", &add_second, &[&replaced, &by_path], 7),
        ("cached", &add_second, &[&replaced, &by_cache], 7),
    ] {
        let _ = std::fs::remove_dir_all(&out);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--format", "json", "-n", "--packages", "none", "-o"])
            .args([&out, Path::new("--sysroot"), Path::new(&r)])
            .args(args)
            .arg(format!("{r}/opt/{name}"))
            .output()
            .unwrap();
        assert_eq!(packed.status.code(), Some(0), "{}", text(&packed));
        let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
        assert_eq!(
            report["warnings"],
            serde_json::json!(want),
            "{name} {args:?}"
        );
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let ran = in_rootfs(&out, &Path::new("/opt").join(name))
            .output()
            .unwrap();
        assert_eq!(
            ran.status.code(),
            Some(code),
            "{name} {args:?}: {}",
            text(&ran)
        );
    }
}

// As above for a musl program, whose loader has no cache.
#[test]
fn a_musl_library_that_a_generated_file_replaced_is_not_said_to_be_in_the_image() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let r = root.display().to_string();
    let link = |prog: &str, lib: &str, dirs: &str| {
        let search = format!("-Wl,--enable-new-dtags,-rpath,{dirs}");
        let (prog, lib) = (root.join(prog), root.join(lib));
        link_by(|args| musl_gcc(args), &prog, &lib, "libf.so", &[&search]);
    };
    link("opt/second", "opt/m/libf.so", "/opt/m");
    link("opt/prog", "etc/passwd", &format!("{r}/opt/l:/opt/m"));
    let loader = scratchsmith::resolver::read_elf_info(&root.join("opt/prog")).unwrap();
    mirror(Path::new(&loader.interpreter.unwrap()), &root);
    std::fs::create_dir(root.join("opt/l")).unwrap();
    std::os::unix::fs::symlink("../../etc/passwd", root.join("opt/l/libf.so")).unwrap();
    let out = base.join("out");
    let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--format", "json", "-n", "--packages", "none", "-o"])
        .args([&out, Path::new("--sysroot"), &root])
        .args(["--add-binary", &format!("{r}/opt/second:/opt/second")])
        .arg(root.join("opt/prog"))
        .output()
        .unwrap();
    assert_eq!(packed.status.code(), Some(0), "{}", text(&packed));
    let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
    let want = [
        format!(
            "the image does not have {r}/etc/passwd: the generated /etc/passwd has the same path there, \
             /etc/passwd, and replaced it. A program that needs the first one gets the other one"
        ),
        format!(
            "in the image, /opt/prog loads /opt/m/libf.so for `libf.so`, not {r}/etc/passwd on this \
             machine, which `pack` found for it, because another file replaced that one in the image. To \
             change that, put a copy of that file, named `libf.so`, in another directory, and list that \
             directory first in the RPATH of {r}/opt/prog, or in its RUNPATH if it has one."
        ),
    ];
    assert_eq!(report["warnings"], serde_json::json!(want));
    std::fs::create_dir_all(out.join("proc")).unwrap();
    let ran = in_rootfs(&out, Path::new("/opt/prog")).output().unwrap();
    assert_eq!(ran.status.code(), Some(7), "{}", text(&ran));
}

// As above, for what a library needs: one that the program loads at its start, and one that a
// program can open later (`--include`, `--add-binary`).
#[test]
fn a_sysroot_pack_warns_of_what_a_library_does_not_find_in_the_image() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    let calls_f = "int f(void);int g(void){return f();}";
    // The resolver finds `f.so` only in the directory that `$ORIGIN` names on the host.
    let deep = format!("/x{r}/opt/y/lib/f.so");
    let f = format!("{r}{deep}");
    let (y, prog) = (format!("{r}/opt/y/y.so"), format!("{r}/opt/y/prog"));
    build(Path::new(&f), "f.so", "int f(void){return 7;}", &[]);
    let link = [&*f, "-Wl,--enable-new-dtags,-rpath,/x/$ORIGIN/lib"];
    build(Path::new(&y), "y.so", calls_f, &link);
    let link = [&*y, "-Wl,--enable-new-dtags,-rpath,/opt/y"];
    let main = "int g(void);int main(void){return g();}";
    build(Path::new(&prog), "", main, &link);
    let add = format!("{f}:/x/opt/y/lib/f.so");
    let of_y = |effect: &str| unfound_warning("/opt/y/y.so", "f.so", &deep, effect, &add);

    let at = "/opt/y/prog";
    let want = (vec![of_y("/opt/y/prog cannot start")], Some(127));
    assert_eq!(unfound(&base, std::slice::from_ref(&prog), at), want);
    let advised = ["--add-file".into(), add.clone(), prog];
    assert_eq!(unfound(&base, &advised, at), (vec![], Some(7)));
    let args = ["--include".into(), "/opt/y/y.so".into(), bin.into()];
    let want = of_y("a program cannot open /opt/y/y.so");
    assert_eq!(unfound(&base, &args, bin).0, [want]);

    // An added library that keeps the prefix.
    let (z, lib) = (format!("{r}/opt/z/z.so"), "/opt/z/lib/f.so");
    let host_lib = format!("{r}{lib}");
    build(Path::new(&host_lib), "f.so", "int f(void){return 7;}", &[]);
    let link = [&*host_lib, "-Wl,--enable-new-dtags,-rpath,$ORIGIN/lib"];
    build(Path::new(&z), "z.so", calls_f, &link);
    let args = ["--add-binary".into(), format!("{z}:{z}"), bin.into()];
    // Where `/usr/bin/id` is a link, the warning names the file that it leads to.
    let real_bin = std::fs::canonicalize(bin).unwrap();
    let effect = format!("{} cannot open {z}", real_bin.display());
    let add = format!("{host_lib}:{host_lib}");
    let want = unfound_warning(&z, "f.so", lib, &effect, &add);
    assert_eq!(unfound(&base, &args, bin).0, [want]);
}

// TASK-972. Each program in the image can open an added library, and the RPATH of one can find what that
// of another does not. ld.so.cache has no `f.so`.
#[test]
fn a_sysroot_pack_warns_of_each_program_that_cannot_open_an_added_library() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    let (f, z) = (format!("{r}/own/f.so"), format!("{r}/plug/z.so"));
    build(Path::new(&f), "f.so", "int f(void){return 7;}", &[]);
    let calls_f = "int f(void);int g(void){return f();}";
    build(Path::new(&z), "z.so", calls_f, &[&f]);
    let main = "#include <dlfcn.h>\nint main(void){void*z=dlopen(\"/plug/z.so\",RTLD_NOW);\
                return z?((int(*)(void))dlsym(z,\"g\"))():3;}";
    // The image has no directory with the prefix of the root.
    let prefix = format!("{r}/own");
    for (name, dir) in [("led", "/own"), ("plain", "/none"), ("prefix", &prefix)] {
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{dir}");
        build(
            Path::new(&format!("{r}/bin/{name}")),
            "",
            main,
            &[&rpath, "-ldl"],
        );
    }
    let warning = unfound_warning(
        "/plug/z.so",
        "f.so",
        "/own/f.so",
        "/bin/prefix cannot open /plug/z.so",
        &format!("{f}:{prefix}/f.so"),
    );
    // `plain` does not find it in the root either.
    for (packed, added, status, warnings) in [
        ("led", "plain", 7, vec![]),
        ("plain", "led", 3, vec![]),
        ("led", "prefix", 7, vec![&warning]),
        ("prefix", "led", 3, vec![&warning]),
    ] {
        let args = [
            "--add-binary".into(),
            format!("{z}:/plug/z.so"),
            "--add-binary".into(),
            format!("{r}/bin/{added}:/bin/{added}"),
            format!("{r}/bin/{packed}"),
        ];
        let (said, ran) = unfound(&base, &args, &format!("/bin/{packed}"));
        assert_eq!(ran, Some(status), "{packed} {added}: {said:?}");
        assert_eq!(
            said.iter().collect::<Vec<_>>(),
            warnings,
            "{packed} {added}"
        );
    }
    // One line for all.
    let mut args = vec!["--add-binary".into(), format!("{z}:/plug/z.so")];
    for i in 1..=4 {
        let copy = format!("{r}/bin/prefix{i}");
        std::fs::copy(format!("{r}/bin/prefix"), &copy).unwrap();
        args.extend(["--add-binary".into(), format!("{copy}:/bin/prefix{i}")]);
    }
    args.push(format!("{r}/bin/prefix"));
    let programs = "/bin/prefix, /bin/prefix1, /bin/prefix2 and 2 more cannot";
    let want = warning.replace("/bin/prefix cannot", programs);
    assert_eq!(unfound(&base, &args, "/bin/prefix").0, [want]);
}

// The names and paths that the check reads as the loader does: one text that names two files, a
// library that names itself, and a `..`.
#[test]
fn a_sysroot_pack_reads_the_names_of_a_library_as_the_images_loader_does() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    let (f_c, calls_f) = (
        "int f(void){return 7;}",
        "int f(void);int g(void){return f();}",
    );
    let main = "int f(void);int main(void){return f();}";

    // The program finds `$ORIGIN/f.so` beside it, and an added library with the same name does not.
    let (prog, z) = (format!("{r}/opt/two/prog"), format!("{r}/opt/two/z.so"));
    let f = format!("{r}/opt/two/f.so");
    link_with(
        Path::new(&prog),
        Path::new(&f),
        "$ORIGIN/f.so",
        "-Wl,-rpath,/none",
    );
    build(Path::new(&z), "z.so", calls_f, &[&f]);
    let args = ["--add-binary".into(), format!("{z}:{z}"), prog];
    let effect = format!("/opt/two/prog cannot open {z}");
    let add = format!("{f}:{f}");
    let want = unfound_warning(&z, "$ORIGIN/f.so", "/opt/two/f.so", &effect, &add);
    assert_eq!(
        unfound(&base, &args, "/opt/two/prog"),
        (vec![want], Some(7))
    );

    // `a.so` needs itself by a path that gets longer each time.
    let (own, itself) = (
        format!("{r}/opt/self/a.so"),
        format!("{r}/opt/self/stub.so"),
    );
    build(Path::new(&itself), "$ORIGIN/x/../a.so", "", &[]);
    build(
        Path::new(&own),
        "a.so",
        f_c,
        &["-Wl,--no-as-needed", &itself],
    );
    let prog = format!("{r}/opt/self/prog");
    build(Path::new(&prog), "", main, &[&own, "-Wl,-rpath,/opt/self"]);
    std::fs::create_dir(format!("{r}/opt/self/x")).unwrap();
    let keep = |at: &str| vec!["--add-file".to_string(), format!("{r}/etc/keep:{at}/keep")];
    std::fs::create_dir_all(format!("{r}/etc")).unwrap();
    std::fs::write(format!("{r}/etc/keep"), "x").unwrap();
    let args = [keep("/opt/self/x"), vec![prog]].concat();
    assert_eq!(unfound(&base, &args, "/opt/self/prog"), (vec![], Some(7)));

    // The loader's `..` needs the folder that it leaves.
    let (sub, f) = (format!("{r}/opt/up/sub"), format!("{r}/opt/up/f.so"));
    let (name, prog) = (format!("{sub}/../f.so"), format!("{r}/opt/up/prog"));
    std::fs::create_dir_all(&sub).unwrap();
    link_with(Path::new(&prog), Path::new(&f), &name, "-Wl,-rpath,/none");
    // A soname with a `..` is refused.
    build(Path::new(&f), "f.so", f_c, &[]);
    let at = "/opt/up/prog";
    let add = format!("{f}:{f}");
    let want = unfound_warning(at, &name, "/opt/up/f.so", "/opt/up/prog cannot start", &add);
    let folders = "so the image also needs each folder before a `..`";
    let want = format!("{want}. The loader opens it as {name}, {folders}");
    assert_eq!(
        unfound(&base, std::slice::from_ref(&prog), at),
        (vec![want], Some(127))
    );
    let args = [keep(&sub), vec!["--add-file".into(), add, prog]].concat();
    assert_eq!(unfound(&base, &args, at), (vec![], Some(7)));
}

// The loader reads `$ORIGIN` in LD_LIBRARY_PATH from the program, also for a library in another folder.
#[test]
fn a_sysroot_pack_reads_ld_library_path_as_the_images_loader_does() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    mirror_libraries(Path::new(bin), &base.join("root"));
    let r = base.join("root").display().to_string();
    let calls_f = "int f(void);int g(void){return f();}";
    let (lib, user) = (
        format!("{r}/opt/env/lib/e.so"),
        format!("{r}/opt/env/sub/g.so"),
    );
    build(Path::new(&lib), "e.so", "int f(void){return 7;}", &[]);
    build(
        Path::new(&user),
        "g.so",
        calls_f,
        &[&lib, &format!("-Wl,-rpath,{r}/opt/env/lib")],
    );
    let (prog, at) = (format!("{r}/opt/env/prog"), "/opt/env/prog");
    let main = "int g(void);int main(void){return g();}";
    build(
        Path::new(&prog),
        "",
        main,
        &[&user, "-Wl,-rpath,/opt/env/sub"],
    );
    let env = "LD_LIBRARY_PATH=$ORIGIN/lib";
    let args = ["--env".into(), env.into(), prog.clone()];
    assert_eq!(unfound(&base, &args, at).0, Vec::<String>::new());
    let mut ran = in_rootfs(&base.join("out"), Path::new(at));
    let (key, value) = env.split_once('=').unwrap();
    assert_eq!(ran.env(key, value).status().unwrap().code(), Some(7));

    // The last LD_LIBRARY_PATH counts. An empty one is none, and not the working directory.
    let args = [
        "--add-file",
        &format!("{lib}:/e.so"),
        "--env",
        env,
        "--env",
        "LD_LIBRARY_PATH=",
        &prog,
    ];
    let (warned, ran) = unfound(&base, &args.map(String::from), at);
    assert_eq!((warned.len(), ran), (1, Some(127)), "{warned:?}");
}

// Build a program (no `soname`) or a library at `at` from `code`, linked with `args`.
fn build(at: &Path, soname: &str, code: &str, args: &[&str]) {
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    let source = at.with_extension("c");
    std::fs::write(&source, code).unwrap();
    let soname = format!("-Wl,-soname,{soname}");
    let shared = ["-shared", "-fPIC", &soname];
    let shared = if soname.ends_with(',') {
        &[][..]
    } else {
        &shared
    };
    let paths = ["-o", at.to_str().unwrap(), source.to_str().unwrap()];
    cc(&[shared, &paths, args, &["-Wl,--allow-shlib-undefined"]].concat());
}

// Pack `bin` with `extra` and `added`, as (flag, SRC, DST) and an empty DST for a bare SRC. Return
// `added` as the prefix warnings say to change it, and how many there were.
fn follow_the_advice(
    (bin, base): (&str, &Path),
    extra: &[&str],
    added: &[(&'static str, String, String)],
) -> (Vec<(&'static str, String, String)>, usize) {
    let args: Vec<_> = added
        .iter()
        .flat_map(|(flag, src, dst)| match dst.as_str() {
            "" => [(*flag).to_string(), src.clone()],
            dst => [(*flag).to_string(), format!("{src}:{dst}")],
        })
        .collect();
    let args = args.iter().map(String::as_str).chain(extra.iter().copied());
    let args: Vec<_> = args.collect();
    let root = base.join("root").display().to_string();
    let (mut told, reported) = prefix_lines((bin, base), &root, "", &args);
    told.extend(reported);
    let advised = added.iter().filter_map(|(flag, src, dst)| {
        let ours = format!("{flag} {src} lands in the image at ");
        let line = told.iter().find(|line| {
            line.contains(&ours) && (dst.is_empty() || line.contains(&format!(" {dst}, ")))
        });
        let Some(line) = line else {
            return Some((*flag, src.clone(), dst.clone()));
        };
        let place = line.split(" DST to ").nth(1)?;
        let place = place.strip_suffix(" now").unwrap_or(place);
        Some((*flag, src.clone(), place.to_string()))
    });
    (advised.collect(), told.len())
}

// Whether the loader of this host uses the `x86-64-v2` copies in a `glibc-hwcaps` directory.
fn cpu_is_x86_64_v2() -> bool {
    #[cfg(target_arch = "x86_64")]
    return is_x86_feature_detected!("sse4.2") && is_x86_feature_detected!("popcnt");
    #[cfg(not(target_arch = "x86_64"))]
    false
}

// TASK-1204. The loader of the image takes the copy for its CPU from the cache that `pack` writes, skips
// one whose file asks for another CPU than its directory says, and else takes the baseline.
#[test]
fn the_images_loader_takes_the_copy_for_its_cpu_from_the_cache_of_a_sysroot_pack() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    if !cpu_is_x86_64_v2() {
        return skip_optional("no x86-64-v2 CPU");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    let at = |path: &str| Path::new(&root).join(&path[1..]);
    let main = "#include <dlfcn.h>\nint main(int c,char**v){void*h=dlopen(v[1],RTLD_NOW);\
                return h?((int(*)(void))dlsym(h,\"value\"))():9;}";
    build(&at("/opt/prog"), "", main, &["-ldl"]);
    // A property note that needs the highest ISA level, which no CPU has.
    let note = base.join("isa.s");
    std::fs::write(
        &note,
        ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4,16,5\n.asciz \"GNU\"\n\
         .long 0xc0008002,4,0x80000000,0\n",
    )
    .unwrap();
    let isa = ["-x", "assembler", note.to_str().unwrap()];
    let mut args = Vec::new();
    for (path, soname, value, more) in [
        ("/opt/libv.so", "libv.so", 1, &[][..]),
        ("/opt/glibc-hwcaps/none/libv.so", "libv.so", 2, &[]),
        // The cache holds the name of the file, which is not the soname.
        ("/opt/glibc-hwcaps/x86-64-v2/libv-2.so", "libv.so", 3, &[]),
        ("/opt/libw.so", "libw.so", 4, &[]),
        ("/opt/glibc-hwcaps/x86-64-v2/libw.so", "libw.so", 5, &isa),
    ] {
        let code = format!("int value(void){{return {value};}}");
        build(&at(path), soname, &code, more);
        args.extend(["--include", path]);
    }
    let rootfs = base.join("rootfs");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--sysroot", &root, "-o"])
        .arg(&rootfs)
        .args(&args)
        .arg(at("/opt/prog"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    for (name, want) in [("libv.so", 3), ("libw.so", 4)] {
        let ran = in_rootfs(&rootfs, Path::new("/opt/prog"))
            .arg(name)
            .output();
        let ran = ran.unwrap();
        assert_eq!(ran.status.code(), Some(want), "{name}: {ran:?}");
    }
}

// TASK-1111. The pack of 2.11.0 failed without the copy in the system folder, and took it with one.
#[test]
fn a_sysroot_pack_takes_a_library_from_a_folder_of_ld_so_conf() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let system = libc_dir(&mirror_libraries(Path::new(bin), &root));
    let prog = root.join("opt/prog");
    link_with(
        &prog,
        &root.join("usr/local/lib/libv.so.1"),
        "libv.so.1",
        "-Wl,--as-needed",
    );
    std::fs::create_dir_all(root.join("etc/ld.so.conf.d")).unwrap();
    std::fs::write(root.join("etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    std::fs::write(root.join("etc/ld.so.conf.d/a.conf"), "/usr/local/lib\n").unwrap();
    let run = |command: &str, more: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args([command, "--format=json", "--sysroot"])
            .args([&root, &prog])
            .args(more)
            .output()
            .unwrap()
    };
    let rootfs = base.join("rootfs");
    let pack = |want: i32| {
        let _ = std::fs::remove_dir_all(&rootfs);
        let out = run(
            "pack",
            &["-n", "--packages=none", "-o", rootfs.to_str().unwrap()],
        );
        assert!(out.status.success(), "{}", text(&out));
        std::fs::create_dir_all(rootfs.join("proc")).unwrap();
        let ran = in_rootfs(&rootfs, Path::new("/opt/prog")).output().unwrap();
        assert_eq!(ran.status.code(), Some(want), "{ran:?}");
        out
    };
    let told = |out: &std::process::Output| {
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let reported = report["warnings"].as_array().unwrap().iter();
        let reported = reported.filter_map(|line| line.as_str().map(str::to_owned));
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        let said = said
            .lines()
            .filter_map(|line| line.strip_prefix("warning: "));
        let [reported, said] = [reported.collect(), said.map(str::to_owned).collect()];
        let about = |lines: Vec<String>| {
            let lines = lines.into_iter().filter(|line| line.contains("ld.so.conf"));
            lines.collect::<Vec<_>>()
        };
        [about(reported), about(said)]
    };
    assert_eq!(told(&pack(7)), [vec![], Vec::<String>::new()]);
    let decoy = system.strip_prefix("/").unwrap().join("libv.so.1");
    build(
        &root.join(decoy),
        "libv.so.1",
        "int f(void){return 3;}",
        &[],
    );
    let want = format!(
        "the loader of the root takes libv.so.1 from /usr/local/lib (named in /etc/ld.so.conf), and \
         the image gets the one in {}. 3.0 will follow the loader",
        system.display()
    );
    assert_eq!(told(&pack(3)), [vec![], vec![want.clone()]]);
    let graph = run("graph", &[]);
    assert!(graph.status.success(), "{}", text(&graph));
    assert_eq!(told(&graph), [vec![want.clone()], vec![want]]);
}

// A library that needs `needed`, for this machine, or for another one with `other`.
fn small_library(other: bool, needed: &[&str], runpath: &str) -> Vec<u8> {
    let (mut names, mut dynamic) = (vec![0], Vec::new());
    let runpath = (!runpath.is_empty()).then_some((29, runpath));
    for (tag, name) in needed.iter().map(|name| (1, *name)).chain(runpath) {
        dynamic.push((tag, names.len() as u64));
        names.extend(name.bytes().chain([0]));
    }
    let machine = host_machine();
    let machine = if !other {
        machine
    } else if machine == 62 {
        183
    } else {
        62
    };
    dso_bytes(machine, dynamic, names)
}

// A program in a root whose ld.so.conf names /usr/local/lib.
struct ConfCase {
    needed: &'static [&'static str],
    // Each library, by its path in the root.
    files: Vec<(&'static str, Vec<u8>)>,
    added: Option<&'static str>,
    ships: &'static [&'static str],
    // The names that the loader of the root takes from there, and the image does not.
    warns: &'static [&'static str],
}

const CONF_M1: &str = "usr/local/lib/libm1.so";

fn conf_cases_with_an_added_library() -> Vec<ConfCase> {
    let good = |needed: &[&str], runpath: &str| small_library(false, needed, runpath);
    let other = |needed: &[&str], runpath: &str| small_library(true, needed, runpath);
    // Only the library of the other machine leads the added one to this `libq.so`.
    let needs_q = |more: Option<&'static str>, warns| {
        let mut files = vec![
            ("usr/lib/libm1.so", other(&["libq.so"], "/opt/priv")),
            ("opt/priv/libq.so", good(&[], "")),
            (CONF_M1, good(&[], "")),
            ("opt/plug/libz.so", good(&["libq.so"], "")),
        ];
        files.extend(more.map(|at| (at, good(&[], ""))));
        ConfCase {
            needed: &["libm1.so"],
            files,
            added: Some("opt/plug/libz.so"),
            ships: &["usr/lib/libm1.so", "opt/priv/libq.so"],
            warns,
        }
    };
    let needs_w = ConfCase {
        needed: &["libm1.so"],
        files: vec![
            ("usr/lib/libm1.so", other(&[], "")),
            (CONF_M1, good(&["libw.so"], "")),
            ("usr/local/lib/libw.so", good(&[], "")),
            ("opt/other/libw.so", good(&[], "")),
            ("opt/plug/libplug.so", good(&["libw.so"], "/opt/other")),
        ],
        added: Some("opt/plug/libplug.so"),
        ships: &["usr/lib/libm1.so", "opt/other/libw.so"],
        warns: &["libm1.so"],
    };
    vec![
        needs_q(None, &["libm1.so"]),
        needs_q(Some("usr/lib/libq.so"), &["libm1.so"]),
        needs_q(Some("usr/local/lib/libq.so"), &["libm1.so", "libq.so"]),
        needs_w,
    ]
}

fn conf_cases_without_one() -> [ConfCase; 2] {
    let good = |needed: &[&str]| small_library(false, needed, "");
    let whole = ConfCase {
        needed: &["libm1.so", "libu.so"],
        files: vec![
            ("usr/lib/libm1.so", small_library(true, &["libv.so"], "")),
            ("usr/lib/libu.so", good(&["libv.so"])),
            ("usr/lib/libv.so", good(&[])),
            ("usr/local/lib/libv.so", good(&[])),
            (CONF_M1, good(&[])),
        ],
        added: None,
        ships: &["usr/lib/libm1.so", "usr/lib/libu.so", "usr/lib/libv.so"],
        warns: &["libm1.so", "libv.so"],
    };
    // Without that folder, a library is missing.
    let lacks = ConfCase {
        needed: &["libm1.so", "libu.so"],
        files: vec![
            (CONF_M1, good(&["libv.so"])),
            ("usr/local/lib/libv.so", good(&[])),
            ("usr/lib/libu.so", good(&["libv.so"])),
        ],
        added: None,
        ships: &[CONF_M1, "usr/local/lib/libv.so", "usr/lib/libu.so"],
        warns: &[],
    };
    [whole, lacks]
}

// If 2.11.0 found each library, the image stays the same, also with one of another machine. Only the
// warnings about the loader of the root are new. In the case `lacks`, 2.11.0 did not find each one.
#[test]
fn a_sysroot_pack_uses_ld_so_conf_only_if_a_library_is_missing() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    let mut cases = conf_cases_with_an_added_library();
    cases.extend(conf_cases_without_one());
    for (i, case) in cases.into_iter().enumerate() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        mirror_libraries(Path::new(bin), &root);
        let put = |at: &str, bytes: &[u8]| {
            std::fs::create_dir_all(root.join(at).parent().unwrap()).unwrap();
            std::fs::write(root.join(at), bytes).unwrap();
        };
        put("etc/ld.so.conf", b"/usr/local/lib\n");
        for (at, bytes) in &case.files {
            put(at, bytes);
        }
        put("app/p", &small_library(false, case.needed, ""));
        let (rootfs, prog) = (base.join("rootfs"), root.join("app/p"));
        let run = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(args)
                .arg("--sysroot")
                .args([&root, &prog])
                .output()
                .unwrap();
            assert!(out.status.success(), "{i} {args:?}: {}", text(&out));
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            let start = "warning: the loader of the root takes ";
            let names = said.lines().filter_map(|line| line.strip_prefix(start));
            let names = names.filter_map(|line| line.split(' ').next());
            names.map(str::to_owned).collect::<Vec<_>>()
        };
        let out = rootfs.to_str().unwrap();
        let mut pack = vec!["pack", "-n", "--packages=none", "--nss=none", "-o", out];
        let add = case
            .added
            .map(|at| format!("{}:/{at}", root.join(at).display()));
        pack.extend(add.iter().flat_map(|add| ["--add-binary", add]));
        assert_eq!(run(&pack), case.warns, "{i}");
        for (at, _) in &case.files {
            let is_there = case.ships.contains(at) || case.added == Some(at);
            assert_eq!(rootfs.join(at).exists(), is_there, "{i}: {at}");
        }
        if case.added.is_none() {
            assert_eq!(run(&["graph"]), case.warns, "{i}");
        }
    }
}

// The second search must not read the FIFO of an --include again: its writer is gone.
#[test]
fn a_second_search_for_ld_so_conf_reads_an_included_fifo_once() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    for dir in ["etc", "app", "usr/local/lib"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
    std::fs::write(root.join(CONF_M1), small_library(false, &[], "")).unwrap();
    let prog = root.join("app/p");
    std::fs::write(&prog, small_library(false, &["libm1.so"], "")).unwrap();
    let fifo = root.join("app/f.so");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let plugin = small_library(false, &[], "");
    let at = fifo.clone();
    std::thread::spawn(move || std::fs::write(at, plugin));
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--packages=none", "--nss=none", "-o"])
        .arg(base.join("rootfs"))
        .args(["--include", "/app/f.so", "--verbose", "--sysroot"])
        .args([&root, &prog])
        .stderr(std::fs::File::create(base.join("said")).unwrap())
        .spawn()
        .unwrap();
    let ended = settles(
        || pack.try_wait().unwrap().is_some(),
        std::time::Duration::from_secs(60),
    );
    let _ = pack.kill();
    pack.wait().unwrap();
    let said = std::fs::read_to_string(base.join("said")).unwrap();
    assert!(
        said.contains("so search again, and last in the folders"),
        "{said}"
    );
    assert!(ended, "the second read blocks: {said}");
}

// A library from there can need a file that the walk refuses. Then the result without it stays.
#[test]
fn a_second_search_for_ld_so_conf_that_fails_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    for dir in ["etc", "app", "usr/local/lib/dir.so"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
    let bad = small_library(false, &["/usr/local/lib/dir.so"], "");
    std::fs::write(root.join(CONF_M1), bad).unwrap();
    std::fs::write(root.join("app/p"), small_library(false, &["libm1.so"], "")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["graph", "--sysroot"])
        .args([&root, &root.join("app/p")])
        .output()
        .unwrap();
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    let why = "note: the search for a missing library in the folders of /etc/ld.so.conf failed: ";
    let line = said.lines().find(|line| line.contains(why));
    assert!(line.is_some_and(|l| l.contains("dir.so")), "{said}");
    assert!(said.contains("libm1.so (missing)"), "{said}");
}

// The FIFO that is the program of `graph` is read once too.
#[test]
fn a_second_search_for_ld_so_conf_reads_a_fifo_program_once() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    for dir in ["etc", "app", "usr/local/lib"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
    std::fs::write(root.join(CONF_M1), small_library(false, &[], "")).unwrap();
    let fifo = root.join("app/p");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let program = small_library(false, &["libm1.so"], "");
    let at = fifo.clone();
    std::thread::spawn(move || std::fs::write(at, program));
    let mut graph = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["graph", "--sysroot"])
        .args([&root, &fifo])
        .stdout(std::fs::File::create(base.join("tree")).unwrap())
        .spawn()
        .unwrap();
    let ended = settles(
        || graph.try_wait().unwrap().is_some(),
        std::time::Duration::from_secs(60),
    );
    let _ = graph.kill();
    let status = graph.wait().unwrap();
    assert!(ended, "the second read blocks");
    let tree = std::fs::read_to_string(base.join("tree")).unwrap();
    assert!(status.success() && tree.contains(CONF_M1), "{tree}");
}

// The programs of the next test, each of which exits with 7.
fn build_prefix_programs(root: &str) {
    let at = |path: &str| Path::new(&root).join(path);
    let text = |path: &str| at(path).display().to_string();
    // Only at its place with the prefix does each program of an `entry` case find `p.so`.
    let only_there = |name: &str| at(&format!("x{root}/opt/{name}/lib/p.so"));
    let entry = "-Wl,--enable-new-dtags,-rpath,/x/$ORIGIN/lib:$ORIGIN/lib";
    let old_entry = entry.replace("enable", "disable");
    let (three, four) = ("int p(void){return 3;}", "int g(void){return 4;}");
    let main = "int p(void);int g(void);int main(void){return p()+g();}";

    build(
        &at("opt/q/$ORIGIN-x/f.so"),
        "$ORIGIN-x/f.so",
        "int f(void){return 7;}",
        &[],
    );
    build(
        &at("opt/q-x/f.so"),
        "$ORIGIN-x/f.so",
        "int f(void){return 7;}",
        &[],
    );
    let f = text("opt/q/$ORIGIN-x/f.so");
    build(
        &at("opt/q/prog"),
        "",
        "int f(void);int main(void){return f();}",
        &[&f],
    );
    for name in ["m", "n"] {
        let (p, g) = (only_there(name), text(&format!("opt/{name}/lib/g.so")));
        build(&p, "p.so", three, &[]);
        build(Path::new(&g), "g.so", four, &[]);
        let by_cpu = at(&format!("opt/{name}/lib/glibc-hwcaps/x86-64-v2/g.so"));
        build(&by_cpu, "g.so", four, &[]);
        let prog = at(&format!("opt/{name}/prog"));
        let entry = entry.replace(":$ORIGIN", &format!(":$ORIGIN/../{name}"));
        build(&prog, "", main, &[p.to_str().unwrap(), &g, &entry]);
    }
    // `h.so` needs `g.so`: through its own RUNPATH, or through the RPATH of the program.
    let calls = "int g(void);int h(void){return g();}";
    for (name, g_dir, flag, own) in [
        (
            "l",
            "lib/sub",
            entry,
            "-Wl,--enable-new-dtags,-rpath,$ORIGIN/sub",
        ),
        ("r", "lib", &old_entry, "-Wl,--as-needed"),
    ] {
        let p = only_there(name);
        let [g, h] = [format!("{g_dir}/g.so"), "lib/h.so".into()]
            .map(|file| text(&format!("opt/{name}/{file}")));
        build(&p, "p.so", three, &[]);
        build(Path::new(&g), "g.so", four, &[]);
        build(Path::new(&h), "h.so", calls, &[&g, own]);
        let main = "int p(void);int h(void);int main(void){return p()+h();}";
        let prog = at(&format!("opt/{name}/prog"));
        build(&prog, "", main, &[p.to_str().unwrap(), &h, flag]);
    }
    // `libh.so` is in a default directory, and finds `g.so` through the RPATH of each program.
    let h = text("lib/libh.so");
    for name in ["c", "d"] {
        let (p, g) = (only_there(name), text(&format!("opt/{name}/lib/g.so")));
        build(&p, "p.so", three, &[]);
        build(Path::new(&g), "g.so", four, &[]);
        build(Path::new(&h), "libh.so", calls, &[&g]);
        let main = "int p(void);int h(void);int main(void){return p()+h();}";
        let prog = at(&format!("opt/{name}/prog"));
        build(&prog, "", main, &[p.to_str().unwrap(), &h, &old_entry]);
    }
}

// Programs, and the SRC and the place of each library.
type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);

// TASK-690, TASK-737. A program at its place with the root's prefix loads a library from there, by a
// needed name or by a search entry. Who follows each warning for such a library must get a program
// that starts, and a DST with the prefix gets no warning.
#[test]
fn the_prefix_warnings_keep_a_library_where_a_program_loads_it() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    build_prefix_programs(&root);
    let text = |path: &str| Path::new(&root).join(path).display().to_string();
    // The programs, and each library: its SRC and the place where the program loads it.
    let same = |path: &'static str| (path, path);
    let cases: [Case; 7] = [
        (&["q"], &[same("opt/q-x/f.so")]),
        (&["m"], &[same("opt/m/lib/g.so")]),
        // A library needed by a library.
        (
            &["l"],
            &[same("opt/l/lib/h.so"), same("opt/l/lib/sub/g.so")],
        ),
        (&["r"], &[same("opt/r/lib/h.so"), same("opt/r/lib/g.so")]),
        (&["c"], &[same("opt/c/lib/g.so")]),
        // Two programs that load the same file from two places.
        (
            &["m", "n"],
            &[same("opt/m/lib/g.so"), ("opt/m/lib/g.so", "opt/n/lib/g.so")],
        ),
        (
            &["c", "d"],
            &[same("opt/c/lib/g.so"), ("opt/c/lib/g.so", "opt/d/lib/g.so")],
        ),
    ];
    // The copy for the CPU, which the loader finds with no `g.so` beside `glibc-hwcaps`.
    let by_cpu: Case = (&["m"], &[same("opt/m/lib/glibc-hwcaps/x86-64-v2/g.so")]);
    let has_v2 = cpu_is_x86_64_v2();
    if !has_v2 {
        skip_optional("the glibc-hwcaps case: no x86-64-v2 CPU");
    }
    for (programs, libraries) in cases.into_iter().chain(has_v2.then_some(by_cpu)) {
        for (bare, flag) in [
            (true, "--add-file"),
            (true, "--add-binary"),
            (false, "--add-file"),
            (false, "--add-binary"),
        ] {
            // The pack resolves an added library alone, without the RPATH of the program.
            if programs == ["r"] && flag == "--add-binary" {
                continue;
            }
            let case = format!("{programs:?} {flag} bare: {bare}");
            let spec = |flag, src: &str, dst: &str| {
                let dst = if bare && src == dst {
                    String::new()
                } else {
                    text(dst)
                };
                (flag, text(src), dst)
            };
            let programs = programs.iter().map(|name| format!("opt/{name}/prog"));
            let mut added: Vec<_> = programs.map(|p| spec("--add-binary", &p, &p)).collect();
            let count = added.len();
            added.extend(libraries.iter().map(|(src, dst)| spec(flag, src, dst)));
            let runs = |added: &[(&str, String, String)]| {
                for (_, src, dst) in &added[..count] {
                    let place = if dst.is_empty() { src } else { dst };
                    std::fs::create_dir_all(base.join("out/proc")).unwrap();
                    let ran = in_rootfs(&base.join("out"), Path::new(place))
                        .output()
                        .unwrap();
                    assert_eq!(ran.status.code(), Some(7), "{case}: {ran:?}");
                }
            };
            let (advised, told) = follow_the_advice((bin, &base), &[], &added);
            runs(&added);
            let bares = added.iter().filter(|(.., dst)| dst.is_empty()).count();
            assert_eq!(told, bares, "{case}");
            assert_eq!(advised.len(), added.len(), "{case}: an entry to leave out");
            let (again, told) = follow_the_advice((bin, &base), &[], &advised);
            runs(&advised);
            assert_eq!((again, told), (advised, 0), "{case}");
        }
    }
    // The loader looks for such a copy only for a name with no `/`, so not for the one of `q`.
    let copy = text("opt/q-x/glibc-hwcaps/x86-64-v2/f.so");
    std::fs::create_dir_all(Path::new(&copy).parent().unwrap()).unwrap();
    std::fs::copy(text("opt/q-x/f.so"), &copy).unwrap();
    let program = ("--add-binary", text("opt/q/prog"), text("opt/q/prog"));
    let added = [program, ("--add-file", copy, String::new())];
    let (advised, _) = follow_the_advice((bin, &base), &[], &added);
    assert_eq!(advised[1].2, "/opt/q-x/glibc-hwcaps/x86-64-v2/f.so");
}

// TASK-690. The packed program sits at its place without the prefix. It loads a library from a path
// with the prefix if a search entry or a needed name holds that path, its own or one of an
// `--include` library.
#[test]
fn the_prefix_warnings_keep_a_library_where_the_packed_program_loads_it() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    let at = |path: &str| Path::new(&root).join(path);
    let text = |path: &str| at(path).display().to_string();
    let (g_code, main) = (
        "int g(void){return 7;}",
        "int g(void);int main(void){return g();}",
    );
    let entry = |dir: &str| format!("-Wl,--enable-new-dtags,-rpath,{}", text(dir));
    let [a, b, i] = ["opt/a/lib/g.so", "opt/b/g.so", "opt/i/lib/g.so"].map(text);
    build(Path::new(&a), "g.so", g_code, &[]);
    build(&at("opt/a/prog"), "", main, &[&a, &entry("opt/a/lib")]);
    build(Path::new(&b), &b, g_code, &[]);
    build(&at("opt/b/prog"), "", main, &[&b]);
    build(Path::new(&i), "g.so", g_code, &[]);
    let calls = "int g(void);int h(void){return g();}";
    build(&at("opt/i/h.so"), "h.so", calls, &[&i, &entry("opt/i/lib")]);
    let opens = "#include <dlfcn.h>
        int main(void){void*h=dlopen(\"/opt/i/h.so\",RTLD_NOW);
        return h?((int(*)(void))dlsym(h,\"h\"))():1;}";
    build(&at("opt/i/prog"), "", opens, &[]);

    let include: &[&str] = &["--include", "/opt/i/h.so"];
    for (name, lib, extra) in [("a", &a, &[][..]), ("b", &b, &[]), ("i", &i, include)] {
        let prog = text(&format!("opt/{name}/prog"));
        let place = format!("/opt/{name}/prog");
        for (flag, bare) in [
            ("--add-file", true),
            ("--add-file", false),
            ("--add-binary", true),
            ("--add-binary", false),
        ] {
            let case = format!("{name} {flag} bare: {bare}");
            let follow = |added: &[_]| {
                let got = follow_the_advice((&prog, &base), extra, added);
                std::fs::create_dir_all(base.join("out/proc")).unwrap();
                let mut program = in_rootfs(&base.join("out"), Path::new(&place));
                let ran = program.output().unwrap();
                assert_eq!(ran.status.code(), Some(7), "{case}: {ran:?}");
                got
            };
            let named = vec![(flag, lib.clone(), lib.clone())];
            let dst = if bare { String::new() } else { lib.clone() };
            let got = follow(&[(flag, lib.clone(), dst)]);
            assert_eq!(got, (named.clone(), usize::from(bare)), "{case}");
            assert_eq!(follow(&named), (named, 0), "{case}");
        }
    }

    // The loader expands `$PLATFORM` in a name, and then searches for it.
    let written = text("opt/p/lib/p$PLATFORM.so");
    build(Path::new(&written), "p$PLATFORM.so", g_code, &[]);
    let prog = text("opt/p/prog");
    build(Path::new(&prog), "", main, &[&written, &entry("opt/p/lib")]);
    let opened = text(&format!("opt/p/lib/p{}.so", std::env::consts::ARCH));
    std::fs::copy(&written, &opened).unwrap();
    let added = [&opened, &written].map(|lib| ("--add-file", lib.clone(), String::new()));
    let (advised, told) = follow_the_advice((&prog, &base), &[], &added);
    assert_eq!((advised.len(), told), (1, 2), "{advised:?}");
    assert_eq!(advised[0].2, opened);

    // The path of an `--include` can hold the prefix too, and nothing opens the library there.
    let (typed, prog) = (text("opt/i/h.so"), text("opt/i/prog"));
    let packed = (prog.as_str(), base.as_path());
    let added = ["--include", &typed, "--add-file", &typed];
    let got = prefix_lines(packed, &root, "", &added);
    let rest = format!(". {}", taken("/opt/i/h.so"));
    let told = prefix_notice("--add-file", &typed, &rest);
    assert_eq!(got, (vec![told], Vec::new()));

    // The `$ORIGIN` of the packed program has no prefix.
    let (lib, prog) = (text("opt/o/lib/g.so"), at("opt/o/prog"));
    let own = "-Wl,-rpath,$ORIGIN/lib";
    link_with(&prog, Path::new(&lib), "g.so", own);
    let packed = (prog.to_str().unwrap(), base.as_path());
    let got = prefix_lines(packed, &root, "", &["--add-file", &lib]);
    let rest = format!(". {}", taken("/opt/o/lib/g.so"));
    let told = prefix_notice("--add-file", &lib, &rest);
    assert_eq!(got, (vec![told], Vec::new()));
}

// For a program that keeps the root's prefix, the pack looks for its libraries at the other place too.
// That walk stages nothing, so `--verbose` shows only the first one.
#[test]
fn verbose_shows_one_walk_of_an_added_program_with_the_sysroot_prefix() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    let prog = format!("{root}/opt/mid");
    let lib = format!("{root}/x{root}/opt/lib/f.so");
    let entry = "-Wl,--enable-new-dtags,-rpath,/x/$ORIGIN/lib";
    link_with(Path::new(&prog), Path::new(&lib), "f.so", entry);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["--verbose", "pack", "--no-build", "--output"])
        .arg(base.join("out"))
        .args(["--sysroot", &root, "--add-binary", &prog, bin])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let ours = format!("verbose: {prog} ");
    let lines: Vec<_> = stderr
        .lines()
        .filter_map(|l| l.strip_prefix(&ours))
        .collect();
    let needs = lines.iter().filter(|l| l.starts_with("needs `")).count();
    assert_eq!((lines.len(), needs), (4, 2), "{lines:#?}");
    let walks = stderr
        .matches("verbose: the default library dirs are ")
        .count();
    assert_eq!(
        walks, 2,
        "one for the binary and one for the added program: {stderr}"
    );
}

// TASK-744. The loader reads `$ORIGIN` after the start of a RUNPATH entry as the image names the
// directory. Up to 2.6.5 the pack looked only under the host's name of it. A library found only
// there still ships, with a note, because the image can load it through its ld.so.cache.
#[test]
fn a_sysroot_program_with_origin_inside_an_entry_loads_its_library_in_the_image() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    let dir = root.join("opt/m");
    let old = format!("x{}/lib", dir.display());
    // The soname, the library's directory in the root, the program's exit code in the image, and
    // whether a note comes, and says that the image cannot find the library.
    for (soname, lib_dir, code, notes, lost) in [
        ("f.so", "x/opt/m/lib", 7, false, false),
        ("libf.so", &old, 7, true, false),
        ("g.so", &old, 127, true, true),
    ] {
        let prog = dir.join(soname).with_extension("prog");
        let search = "-Wl,--enable-new-dtags,-rpath,/x/$ORIGIN/lib";
        link_with(&prog, &root.join(lib_dir).join(soname), soname, search);
        let out = base.join(soname);
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o"])
            .args([&out, Path::new("--sysroot"), &root, &prog])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert_eq!(packed.status.code(), Some(0), "{soname}: {stderr}");
        let note = format!(
            "note: RUNPATH entry `/x/$ORIGIN/lib` of {}, with `$ORIGIN` as `{}`: ld.so does not \
             search this entry, because it expands `$ORIGIN` to `/opt/m`, the directory in the image",
            prog.display(),
            dir.display()
        );
        assert_eq!(stderr.contains(&note), notes, "{soname}: {stderr}");
        assert_eq!(stderr.contains("cannot find"), lost, "{soname}: {stderr}");
        std::fs::create_dir_all(out.join("proc")).unwrap();
        let at = Path::new("/").join(prog.strip_prefix(&root).unwrap());
        let ran = in_rootfs(&out, &at).output().expect("run unshare");
        assert_eq!(ran.status.code(), Some(code), "{soname}: {}", text(&ran));
    }
}

// The program leads an added library to a copy that needs `y.so`. That one is only under the host's name
// of the added library's `$ORIGIN`, so `$ORIGIN` does not fit the place that the library gets. The pack
// keeps what a search for the library alone finds, as before 2.7.5.
#[test]
fn a_sysroot_add_binary_whose_origin_fits_only_alone_packs_with_a_warning() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let resolution = mirror_libraries(Path::new(bin), &root);
    let system = root.join(libc_dir(&resolution).strip_prefix("/").unwrap());
    let plug = root.join("opt/plug");
    let y = root.join(format!("x{}/lib/y.so", plug.display()));
    build(&y, "y.so", "int y(void) { return 7; }", &[]);
    build(
        &system.join("libq.so.1"),
        "libq.so.1",
        "int q(void) { return 7; }",
        &[],
    );
    let private = root.join("opt/priv/libq.so.1");
    let code = "int y(void); int q(void) { return y(); }";
    build(&private, "libq.so.1", code, &[y.to_str().unwrap()]);
    let app = root.join("opt/app");
    let rpath = "-Wl,--disable-new-dtags,-rpath,/opt/priv";
    build(&app, "", "int main(void) { return 0; }", &[rpath]);
    let plugin = plug.join("plugin.so");
    let code = "int q(void); int plugin(void) { return q(); }";
    let rpath = "-Wl,--disable-new-dtags,-rpath,/x/$ORIGIN/lib";
    build(
        &plugin,
        "",
        code,
        &["-shared", "-fPIC", rpath, private.to_str().unwrap()],
    );
    let out = base.join("out");
    let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .args([&out, Path::new("--sysroot"), &root])
        .arg("--add-binary")
        .arg(format!("{}:/opt/plug/plugin.so", plugin.display()))
        .arg(&app)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&packed.stderr);
    assert_eq!(packed.status.code(), Some(0), "{stderr}");
    let why = format!(
        "needs: pack refuses what it finds (--add-binary {} finds libraries through `$ORIGIN`",
        plugin.display()
    );
    assert!(stderr.contains(&why), "{stderr}");
    assert!(!out.join("opt/priv/libq.so.1").exists());
}

const KEEPS: &str = "--sysroot prefix included.";
// `pack` cannot see each use of a file, such as `dlopen`, so its advice starts with this condition.
const UNUSED: &str = "If nothing in the image opens it at this path,";

fn prefix_notice(flag: &str, src: &str, rest: &str) -> String {
    format!(
        "warning: {flag} {src} lands in the image at its full host path, {KEEPS} This default for \
         a SRC with no DST is deprecated{rest}"
    )
}

fn moves_to(place: &str) -> String {
    format!(", and 3.0 will put the file at {place}. {UNUSED} set DST to {place} now")
}

fn taken(place: &str) -> String {
    format!(
        "The image already holds {place}, the path inside the --sysroot root. {UNUSED} set another \
         DST or leave the entry out"
    )
}

// A root at `base/root` with the libraries of `bin` and the files that the prefix tests add, and
// a host link to it at `base/alias`. Returns the root.
fn prefix_root(bin: &str, base: &Path) -> String {
    let root = base.join("root");
    mirror_libraries(Path::new(bin), &root);
    for dir in ["opt", "etc"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    std::fs::write(root.join("opt/conf"), "x").unwrap();
    std::fs::write(root.join("etc/passwd"), "x").unwrap();
    std::fs::copy(bin, root.join("opt/tool")).unwrap();
    std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
    root.display().to_string()
}

// Pack `bin` into `base/out` with the config `entries`, and return the lines about the prefix on
// standard error and in the report. An empty `sysroot` passes no `--sysroot`.
fn prefix_lines(
    (bin, base): (&str, &Path),
    sysroot: &str,
    entries: &str,
    args: &[&str],
) -> (Vec<String>, Vec<String>) {
    let config = base.join("scratchsmith.toml");
    std::fs::write(&config, entries).unwrap();
    let out_dir = base.join("out");
    let _ = std::fs::remove_dir_all(&out_dir);
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    pack.args(["pack", "--format", "json", "--no-build", "--output"])
        .arg(&out_dir)
        .arg("--config")
        .arg(&config)
        .args(args);
    if !sysroot.is_empty() {
        pack.args(["--sysroot", sysroot]);
    }
    let out = pack.arg(bin).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let reported = report["warnings"].as_array().unwrap().iter();
    let ours = |line: &&str| line.contains(" lands in the image at ");
    (
        stderr.lines().filter(ours).map(str::to_string).collect(),
        reported
            .map(|w| w.as_str().unwrap())
            .filter(ours)
            .map(str::to_string)
            .collect(),
    )
}

// Whether the image path `at` is in the tree of the last `prefix_lines` pack.
fn in_tree(base: &Path, at: &str) -> bool {
    base.join("out").join(at.trim_start_matches('/')).exists()
}

// TASK-690 (decision-141): a source under the root with no DST keeps the root's prefix in the
// image, and the notice of the 3.0 default goes to standard error. The file still lands there.
#[test]
fn a_sysroot_source_with_no_dst_is_announced_on_stderr() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    let pack = |sysroot: &str, entries: &str, args: &[&str]| {
        prefix_lines((bin, &base), sysroot, entries, args)
    };
    let none = Vec::<String>::new;
    let [conf, tool, mid, gone] =
        ["conf", "tool", "mid", "gone"].map(|name| format!("{root}/opt/{name}"));
    let conf_told = prefix_notice("--add-file", &conf, &moves_to("/opt/conf"));
    let tool_told = prefix_notice("--add-binary", &tool, &moves_to("/opt/tool"));

    let got = pack(&root, "", &["--add-file", &conf, "--add-binary", &tool]);
    assert_eq!(got, (vec![conf_told.clone(), tool_told.clone()], none()));
    assert!(in_tree(&base, &conf) && in_tree(&base, &tool));
    let keys = format!("add-file = [\"{conf}\"]\nadd-binary = [\"{tool}\"]\n");
    let got = pack(&root, &keys, &[]);
    assert_eq!(got, (vec![conf_told, tool_told], none()));
    // A host link can spell the root another way.
    let alias = base.join("alias/opt/conf").display().to_string();
    let got = pack(&root, "", &["--add-file", &alias]);
    let told = prefix_notice("--add-file", &alias, &moves_to("/opt/conf"));
    assert_eq!(got, (vec![told], none()));
    assert!(in_tree(&base, &alias));
    // The pack fills these places itself, so each as a DST would fail.
    let locale = "/usr/lib/locale/en_US.UTF-8/LC_CTYPE";
    std::fs::create_dir_all(Path::new(&format!("{root}{locale}")).parent().unwrap()).unwrap();
    std::fs::write(format!("{root}{locale}"), "x").unwrap();
    for place in ["/etc/passwd", locale] {
        let src = format!("{root}{place}");
        let got = pack(&root, "", &["--locale", "en_US.UTF-8", "--add-file", &src]);
        let told = prefix_notice("--add-file", &src, &format!(". {}", taken(place)));
        assert_eq!(got, (vec![told], none()));
    }
    // It needs the prefix for its `$ORIGIN`, so the image place would refuse the pack.
    let mid_lib = Path::new(&root).join(format!("x{root}/opt/lib/f.so"));
    let mid_path = "-Wl,--enable-new-dtags,-rpath,/x/$ORIGIN/lib";
    link_with(Path::new(&mid), &mid_lib, "f.so", mid_path);
    let got = pack(&root, "", &["--add-binary", &mid]);
    let rest = format!(
        ", and 3.0 will drop the prefix. pack accepts its `$ORIGIN` only at the path with the \
         prefix, so set DST to {mid} now"
    );
    let told = prefix_notice("--add-binary", &mid, &rest);
    assert_eq!(got, (vec![told], none()));
    // The image can also load this library through its ld.so.cache, so it does not need the prefix.
    let both = format!("{root}/opt/both");
    let both_lib = mid_lib.with_file_name("libf.so");
    link_with(Path::new(&both), &both_lib, "libf.so", mid_path);
    let got = pack(&root, "", &["--add-binary", &both]);
    let told = prefix_notice("--add-binary", &both, &moves_to("/opt/both"));
    assert_eq!(got, (vec![told], none()));

    // A source outside the root, a host link into the root whose path without the prefix is the
    // path of the link itself, the host as the root, no `--sysroot`, and a source that is not in
    // the image.
    let outside = base.join("outside").display().to_string();
    std::fs::write(&outside, "x").unwrap();
    let into = base.join("into").display().to_string();
    let target = format!("{root}{into}");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(format!("{target}/conf"), "x").unwrap();
    std::os::unix::fs::symlink(&target, &into).unwrap();
    std::os::unix::fs::symlink("nowhere", &gone).unwrap();
    let quiet: [(&str, &[&str]); 5] = [
        (&root, &["--add-file", &outside]),
        (&root, &["--add-file", &format!("{into}/conf")]),
        ("/", &["--add-file", &conf, "--add-binary", &tool]),
        ("", &["--add-file", &conf, "--add-binary", &tool]),
        (&root, &["--symlinks", "skip-unsafe", "--add-file", &gone]),
    ];
    for (sysroot, args) in quiet {
        assert_eq!(pack(sysroot, "", args), (none(), none()), "{args:?}");
    }
    // The DST that the last notice names.
    let got = pack(&root, "", &["--add-binary", &format!("{mid}:{mid}")]);
    assert_eq!(got, (none(), none()));
}

// TASK-690: a source that a host link leads into the root gets the notice too, but its path does
// not hold the root's prefix. And a DST at the CA link's place works, because the link yields.
#[test]
fn a_sysroot_source_through_a_host_link_is_announced_with_no_prefix() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    if !cc_available() {
        return skip_required("no C compiler");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    std::os::unix::fs::symlink(format!("{root}/opt"), base.join("app")).unwrap();
    // The packed program looks for this library first at the path through the host link.
    let lib = base.join("app/lib/f.so").display().to_string();
    let prog = format!("{root}/opt/prog");
    let entry = format!("-Wl,-rpath,{}:$ORIGIN/lib", base.join("app/lib").display());
    link_with(Path::new(&prog), Path::new(&lib), "f.so", &entry);
    std::os::unix::fs::symlink(format!("{root}/opt/conf"), base.join("link.conf")).unwrap();
    std::os::unix::fs::symlink(format!("{root}/etc"), base.join("etc2")).unwrap();
    let set = |place: &str| format!("{UNUSED} set DST to {place} now");
    let keep =
        format!("Another file in the image can load it from this path, so set DST to {lib} now");
    for (packed, src, advice) in [
        (bin, "app/conf", set("/opt/conf")),
        (bin, "link.conf", set("/opt/conf")),
        (bin, "etc2/passwd", taken("/etc/passwd")),
        (&prog, "app/lib/f.so", keep),
    ] {
        let src = base.join(src).display().to_string();
        let (told, reported) = prefix_lines((packed, &base), &root, "", &["--add-file", &src]);
        let lands = format!("warning: --add-file {src} lands in the image at its full host path.");
        let default = "This default for a SRC with no DST is deprecated";
        assert_eq!(told, [format!("{lands} {default}. {advice}")]);
        assert!(reported.is_empty(), "{reported:?}");
        assert!(in_tree(&base, &src), "{src}");
    }

    let place = "/etc/ssl/cert.pem";
    let pem = format!("{root}{place}");
    std::fs::create_dir_all(format!("{root}/etc/ssl/certs")).unwrap();
    std::fs::write(&pem, "x").unwrap();
    std::fs::write(format!("{root}/etc/ssl/certs/ca-certificates.crt"), "x").unwrap();
    let pack = |src: &str| {
        let args = ["--ca-certs", "--add-file", src];
        prefix_lines((bin, &base), &root, "", &args)
    };
    let told = prefix_notice("--add-file", &pem, &moves_to(place));
    assert_eq!(pack(&pem), (vec![told], Vec::new()));
    assert_eq!(pack(&format!("{pem}:{place}")), (Vec::new(), Vec::new()));
}

// TASK-690: a DST with the root's prefix gets a plain warning in the report and no 3.0 notice,
// because 3.0 does not move it.
#[test]
fn a_dst_with_the_sysroot_prefix_warns_in_the_report() {
    let Some((bin, _)) = glibc_fixture() else {
        return skip_required("no glibc /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = prefix_root(bin, &base);
    let pack = |src: &str, dst: &str| {
        let entry = format!("{src}:{dst}");
        let (told, reported) = prefix_lines((bin, &base), &root, "", &["--add-file", &entry]);
        assert!(told.is_empty(), "{told:?}");
        assert!(in_tree(&base, dst), "{dst}");
        reported
    };
    let conf = format!("{root}/opt/conf");
    let passwd = format!("{root}/etc/passwd");
    // As SRC spells it, with SRC in another spelling, with another name, through a host link to
    // the root, and at a place whose path without the prefix the pack fills itself.
    let set = |place: &str| format!("{UNUSED} set DST to {place}");
    for (src, dst, advice) in [
        (&conf, &conf, set("/opt/conf")),
        (&format!("{root}/etc/../opt/conf"), &conf, set("/opt/conf")),
        (&conf, &format!("{conf}2"), set("/opt/conf2")),
        (
            &conf,
            &base.join("alias/opt/conf").display().to_string(),
            set("/opt/conf"),
        ),
        (&passwd, &passwd, taken("/etc/passwd")),
    ] {
        let lands = format!("--add-file {src} lands in the image at {dst}, {KEEPS}");
        assert_eq!(pack(src, dst), [format!("{lands} {advice}")]);
    }
    // A host link to a directory in the root is no spelling of the root.
    let app = base.join("app");
    std::os::unix::fs::symlink(format!("{root}/opt"), &app).unwrap();
    for dst in ["/opt/conf", "/srv/conf", &format!("{}/conf", app.display())] {
        assert_eq!(pack(&conf, dst), [""; 0], "{dst}");
    }
}

// TASK-614. The same as many_added_binaries_pack_under_a_low_open_file_limit in tests/pack.rs, for
// the pack that holds the most other files.
#[test]
fn many_added_binaries_in_a_deep_sysroot_pack_under_a_low_open_file_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let root = tmp.path().join("root");
    mirror_libraries(&bin, &root);
    // The most that a pack holds beside the added files: the root, a walk at its full depth (32
    // directories) and the filters that GitHub Actions turns on.
    let deep = root.join("d/".repeat(40));
    std::fs::create_dir_all(&deep).unwrap();
    let main = deep.join("app");
    std::fs::copy(&bin, &main).unwrap();
    let added: Vec<String> = (0..60)
        .map(|i| {
            let tool = root.join(format!("tool{i}"));
            std::fs::copy(&bin, &tool).unwrap();
            format!("{}:/opt/tool{i}", tool.display())
        })
        .collect();
    // 2.6.4 held no added file open, and packs this from a limit of 50 up. At 60 no file is held,
    // at 80 and 110 some are.
    for limit in [60, 80, 110] {
        let out_dir = tmp.path().join(format!("out{limit}"));
        let out = Command::new("sh")
            .env("GITHUB_ACTIONS", "true")
            .arg("-c")
            .arg(format!("ulimit -n {limit} && exec \"$0\" \"$@\""))
            .arg(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--sysroot"])
            .args([&root, Path::new("-n"), Path::new("-o"), &out_dir, &main])
            .args(added.iter().flat_map(|spec| ["--add-binary", spec]))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "ulimit -n {limit}: {stderr}");
    }
}

// TASK-426 (TASK-278): a library added to a glibc program resolves by glibc's rules. musl's
// walk is only for a library beside a musl program, and it does not search the host's
// multiarch directory, so the added library's own dependency would go missing.
#[test]
fn a_library_added_to_a_glibc_program_resolves_by_glibc_rules() {
    let Some(bin) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let ours = resolve(bin, &Sysroot::new("/")).unwrap();
    let dir = libc_dir(&ours);
    let theirs_only = |lib: &Path| {
        let res = resolve(lib, &Sysroot::new("/")).ok()?;
        let dep = res
            .libs
            .into_iter()
            .find(|l| !l.soname.starts_with("libc.so") && !ours.libs.contains(l))?;
        Some(dep.path)
    };
    // A host library that needs one the program does not, such as libssl's libcrypto.
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains(".so."))
                && !p.is_symlink()
                && p.is_file()
        })
        .collect();
    names.sort();
    let Some((lib, dep)) = names
        .iter()
        .take(200)
        .find_map(|p| theirs_only(p).map(|dep| (p.clone(), dep)))
    else {
        return skip_optional("no host library with a dependency the program lacks");
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let opts = PackOptions {
        add_binaries: vec![AddFile {
            src: lib.clone(),
            dst: "/usr/lib/extra/libextra.so".into(),
            bare: false,
        }],
        ..Default::default()
    };
    scratchsmith::pack::stage_only(bin, &out, &opts)
        .unwrap_or_else(|e| panic!("{}: {e:#}", lib.display()));
    assert!(
        out.join(dep.strip_prefix("/").unwrap()).is_file(),
        "{} needs {}, which was not staged",
        lib.display(),
        dep.display()
    );
}

// A root in `base` with a static `app/prog` that exits with 7 and a dynamic tini, which needs
// `libown.so` from `/opt/own` by its RUNPATH, a link there to `libown.so.1`. `libs` has the root's
// loader, libc and `libown.so.1`.
struct TiniRoot {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    libs: [String; 3],
}

const TINI_WARNING: &str =
    "is not a static binary, so it starts only if the image holds its loader";

impl TiniRoot {
    // `None` after a skip.
    fn new() -> Option<Self> {
        let Some((bin, loader)) = glibc_fixture() else {
            skip_required("no glibc /usr/bin/id to pack");
            return None;
        };
        if !static_cc_available() {
            skip_required("no C compiler with a static libc");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let resolution = mirror_libraries(Path::new(bin), &base.join("root"));
        let libc = libc_dir(&resolution).join("libc.so.6");
        let own = "/opt/own/libown.so.1".to_string();
        let root = Self {
            _tmp: tmp,
            base,
            libs: [loader, libc.display().to_string(), own],
        };
        for dir in ["app", "opt/own", "usr/bin"] {
            std::fs::create_dir_all(root.at(dir)).unwrap();
        }
        let main = root.source("prog.c", "int main(void){return 7;}");
        std::os::unix::fs::symlink("libown.so.1", root.at("opt/own/libown.so")).unwrap();
        cc(&["-static", "-o", &root.at("app/prog"), &main]);
        cc(&["-o", &root.at("app/dynamic"), &main]);
        root.own_library(&[]);
        root.tini("cc", &["-Wl,--enable-new-dtags,-rpath,/opt/own"]);
        Some(root)
    }

    fn at(&self, path: &str) -> String {
        let path = path.trim_start_matches('/');
        self.base.join("root").join(path).display().to_string()
    }

    fn source(&self, name: &str, code: &str) -> String {
        let path = self.base.join(name);
        std::fs::write(&path, code).unwrap();
        path.display().to_string()
    }

    fn own_library(&self, args: &[&str]) {
        let own = self.source("own.c", "int own(void){return 0;}");
        let out = self.at("opt/own/libown.so.1");
        let library = ["-g", "-shared", "-fPIC", "-Wl,-soname,libown.so", "-o"];
        cc(&[&library[..], &[&out, &own], args].concat());
    }

    // Into a directory that Debian's loader does not search by itself, for a tini without a RUNPATH.
    fn move_own_library_to_the_cache(&self) {
        std::fs::create_dir_all(self.at("usr/lib64")).unwrap();
        self.tini("cc", &[]);
        std::fs::rename(
            self.at("opt/own/libown.so.1"),
            self.at("usr/lib64/libown.so"),
        )
        .unwrap();
    }

    // As tini does, it runs the arguments after `--`.
    fn tini(&self, compiler: &str, args: &[&str]) {
        let code = "#include <unistd.h>\nint own(void);\n\
                    int main(int c,char**v){(void)c;execv(v[2],v+2);return own()+9;}";
        let (main, own) = (self.source("tini.c", code), self.at("opt/own/libown.so"));
        let tini = self.at("usr/bin/tini");
        let args = [&["-o", &tini, &main, &own], args].concat();
        match compiler {
            "cc" => cc(&args),
            _ => musl_gcc(&args),
        }
    }

    fn pack(&self, prog: &str, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(&self.base)
            .args(["pack", "--sysroot", "root"])
            .args(args)
            .arg(self.at(prog))
            .output()
            .unwrap()
    }

    // The rootfs `name`, its report and its warning about tini.
    fn rootfs(
        &self,
        name: &str,
        prog: &str,
        args: &[&str],
    ) -> (PathBuf, serde_json::Value, String) {
        let args = [&["--format", "json", "-n", "-o", name], args].concat();
        let run = self.pack(prog, &args);
        assert_eq!(run.status.code(), Some(0), "{name}: {}", text(&run));
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        let warnings = report["warnings"].as_array().unwrap().iter();
        let about_tini = warnings.filter_map(|w| w.as_str().filter(|w| w.contains(TINI_WARNING)));
        let warning = about_tini.collect::<Vec<_>>().join("\n");
        (self.base.join(name), report, warning)
    }

    // `init` has tini and nothing else that `without` lacks, and the warning gives the reason `why`.
    fn adds_nothing(&self, name: &str, prog: &str, args: &[&str], why: &str) {
        let (without, before, _) = self.rootfs(&format!("{name}-without"), prog, args);
        let args = [&["--init"], args].concat();
        let (with, report, warning) = self.rootfs(name, prog, &args);
        let mut with = tree(&with);
        with.retain(|(path, _)| path != "tini");
        assert_eq!(with, tree(&without), "{name}");
        if why.is_empty() {
            assert_eq!(warning, "", "{name}");
        } else {
            assert_eq!(count_cleared(&report), 0, "{name}: {report:#}");
            let said = warning.split_once("`pack` did not add them: ");
            let said = said.unwrap_or_else(|| panic!("{name}: {warning}")).1;
            assert!(said.contains(why), "{name}: {said}");
        }
        let paths = |report: &serde_json::Value| {
            let entries = report["size"]["entries"].as_array().unwrap().iter();
            let paths = entries.map(|e| e["path"].as_str().unwrap().to_string());
            paths.filter(|path| path != "/tini").collect::<Vec<_>>()
        };
        assert_eq!(paths(&report), paths(&before), "{name}");
    }
}

fn count_cleared(report: &serde_json::Value) -> usize {
    let warnings = report["warnings"].as_array().unwrap().iter();
    warnings
        .filter(|w| w.as_str().unwrap().contains("cleared the"))
        .count()
}

// TASK-1157. The program has the path of tini in the image, which tini takes.
#[test]
fn a_tini_that_replaces_the_program_is_named() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    std::fs::copy(root.at("app/prog"), root.at("tini")).unwrap();
    let told = format!(
        "{} replaced the program {} in the image, because both have the path /tini there. Running that \
         path does not start the program",
        root.at("usr/bin/tini"),
        root.at("tini")
    );
    for (name, prog, args, warns) in [
        ("taken", "tini", &["--init"][..], true),
        ("without", "tini", &[], false),
        ("other", "app/prog", &["--init"], false),
    ] {
        let (_, report, _) = root.rootfs(name, prog, args);
        let mut warnings = report["warnings"].as_array().unwrap().iter();
        assert_eq!(warnings.any(|w| *w == *told), warns, "{report:#}");
        let replaced = report["warnings"].to_string().contains(" replaced ");
        assert_eq!(replaced, warns, "{report:#}");
    }

    // The files count as they are before the strip, which tini does not get.
    let fixed = root.at("usr/bin/tini-static");
    let other = root.source("other.c", "int main(void){return 8;}");
    for (name, same) in [("same", true), ("differs", false)] {
        if same {
            std::fs::copy(root.at("tini"), &fixed).unwrap();
        } else {
            cc(&["-static", "-o", &fixed, &other]);
        }
        let (staged, report, _) = root.rootfs(name, "tini", &["--init", "--strip"]);
        let in_image = std::fs::read(staged.join("tini")).unwrap();
        assert!(in_image == std::fs::read(&fixed).unwrap(), "{name}");
        let replaced = report["warnings"].to_string().contains(" replaced ");
        assert_eq!(replaced, !same, "{report:#}");
    }
}

// TASK-1175. The program has the path of a file that `pack` writes itself.
#[test]
fn a_generated_file_that_replaces_the_program_is_named() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    std::fs::create_dir_all(root.at("etc")).unwrap();
    for name in ["passwd", "group", "nsswitch.conf"] {
        let program = root.at(&format!("etc/{name}"));
        std::fs::copy(root.at("app/prog"), &program).unwrap();
        let (_, report, _) = root.rootfs(name, &format!("etc/{name}"), &[]);
        let told = format!(
            "the generated /etc/{name} replaced the program {program} in the image, because both have the \
             path /etc/{name} there. Running that path does not start the program"
        );
        let mut warnings = report["warnings"].as_array().unwrap().iter();
        assert!(warnings.any(|w| *w == *told), "{report:#}");
        std::fs::remove_file(&program).unwrap();
    }
}

// TASK-706. The loader finds `libown.so` by tini's RUNPATH, and libc in a default directory.
#[test]
fn init_adds_the_loader_and_the_libraries_of_a_dynamic_tini() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let (staged, report, warning) = root.rootfs("static", "app/prog", &["--init"]);
    assert_eq!(warning, "");
    let entries = report["size"]["entries"].as_array().unwrap();
    let paths = entries.iter().map(|e| e["path"].as_str().unwrap());
    let paths: Vec<_> = paths.skip(1).collect();
    assert_eq!(paths.len(), 3, "{paths:?}");
    for lib in &root.libs {
        assert!(paths.contains(&lib.as_str()), "{lib}: {paths:?}");
    }
    let total: u64 = entries.iter().map(|e| e["after"].as_u64().unwrap()).sum();
    assert_eq!(report["size"]["total_after"], total);
    assert!(staged.join("etc/ld.so.cache").exists());
    if chroot_available() {
        std::fs::create_dir(staged.join("proc")).unwrap();
        let mut run = in_rootfs(&staged, Path::new("/tini"));
        let run = run.args(["--", "/app/prog"]).output().unwrap();
        assert_eq!(run.status.code(), Some(7), "{}", text(&run));
    } else {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }

    for archive in ["one.tar", "two.tar"] {
        let run = root.pack(
            "app/prog",
            &["--init", "--oci-archive", archive, "--verbose"],
        );
        assert!(run.status.success(), "{}", text(&run));
        assert!(text(&run).contains("added for /tini: ["), "{}", text(&run));
    }
    let archive = |name: &str| std::fs::read(root.base.join(name)).unwrap();
    assert!(archive("one.tar") == archive("two.tar"), "not reproducible");

    // The gates see the new files.
    let loader_name = root.libs[0].rsplit('/').next().unwrap();
    for (gate, value, said) in [
        ("--deny", "libown.so", "denied library present: libown.so"),
        ("--deny", loader_name, "denied library present: ld-"),
        ("--max-size", "1200000", "over the --max-size limit"),
    ] {
        let without = format!("without{gate}-{value}");
        let run = root.pack("app/prog", &["-n", "-o", &without, gate, value]);
        assert_eq!(run.status.code(), Some(0), "{}", text(&run));
        let with = format!("with{gate}-{value}");
        let run = root.pack("app/prog", &["--init", "-n", "-o", &with, gate, value]);
        assert_eq!(run.status.code(), Some(1), "{}", text(&run));
        assert!(text(&run).contains(said), "{}", text(&run));
    }

    if !strip_available() {
        return skip_optional("no strip");
    }
    let (_, report, _) = root.rootfs("stripped", "app/prog", &["--init", "--strip"]);
    let entries = report["size"]["entries"].as_array().unwrap();
    let own = entries.iter().find(|e| e["path"] == *root.libs[2]).unwrap();
    assert!(own["after"].as_u64() < own["before"].as_u64(), "{own}");
}

// The library is in a folder for a CPU level, or in one whose name holds a line break, which the list of
// the loader's folders leaves out. The program has no loader, so only tini brings the cache.
#[test]
fn the_cache_that_comes_with_tini_gives_its_warnings() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let level = "/opt/own/glibc-hwcaps/x86-64-v3";
    let no_baseline = format!(
        "at most to the file from that directory: \"{level}/libown.so.1\" for \"libown.so\""
    );
    let left_out = "the name of the directory /opt/o\\nwn holds a line break, so /etc/ld.so.conf leaves it out";
    for (name, dir, warning) in [
        ("level", level, &*no_baseline),
        ("line", "/opt/o\nwn", left_out),
    ] {
        root.tini("cc", &[&format!("-Wl,--enable-new-dtags,-rpath,{dir}")]);
        std::fs::create_dir_all(root.at(dir)).unwrap();
        for file in ["libown.so", "libown.so.1"] {
            let mut copied = Command::new("cp");
            let copied = copied
                .arg("-P")
                .args([root.at("opt/own"), root.at(dir)].map(|dir| format!("{dir}/{file}")));
            assert!(copied.status().unwrap().success());
        }
        let (_, report, about_tini) = root.rootfs(name, "app/prog", &["--init"]);
        assert_eq!(about_tini, "", "{report:#}");
        let warnings = report["warnings"].as_array().unwrap().iter();
        let count = warnings
            .filter(|w| w.as_str().unwrap().contains(warning))
            .count();
        assert_eq!(count, 1, "{report:#}");
    }
}

// The folder of tini's loader does not make it a musl program.
#[test]
fn init_adds_a_glibc_loader_from_a_folder_named_for_musl() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let loader = "/opt/ld-musl-tools/ld.so";
    std::fs::create_dir(root.at("opt/ld-musl-tools")).unwrap();
    std::fs::copy(root.at(&root.libs[0]), root.at(loader)).unwrap();
    let link = format!("-Wl,-rpath,/opt/own,--dynamic-linker={loader}");
    root.tini("cc", &[&link]);
    let (staged, _, warning) = root.rootfs("musl-folder", "app/prog", &["--init"]);
    assert_eq!(warning, "");
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    std::fs::create_dir(staged.join("proc")).unwrap();
    let mut run = in_rootfs(&staged, Path::new("/tini"));
    let run = run.args(["--", "/app/prog"]).output().unwrap();
    assert_eq!(run.status.code(), Some(7), "{}", text(&run));
}

// TASK-1111. With a library that only ld.so.conf leads to, tini starts if the program brought it. If
// not, the image stays as 2.11.0 made it.
#[test]
fn a_tini_uses_a_library_of_ld_so_conf_that_the_program_brought() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    for dir in ["etc", "usr/local/lib"] {
        std::fs::create_dir_all(root.at(dir)).unwrap();
    }
    std::fs::write(root.at("etc/ld.so.conf"), "/usr/local/lib\n").unwrap();
    root.tini("cc", &[]);
    let code = "int own(void);int main(void){return own()+7;}";
    let (main, own) = (root.source("needs.c", code), root.at("opt/own/libown.so"));
    cc(&["-o", &root.at("app/needs"), &main, &own]);
    let to = root.at("usr/local/lib/libown.so");
    std::fs::rename(root.at("opt/own/libown.so.1"), to).unwrap();
    root.adds_nothing("has", "app/needs", &[], "");
    root.adds_nothing("lacks", "app/dynamic", &[], "\"libown.so\" not found");
    root.adds_nothing("static", "app/prog", &[], "\"libown.so\" not found");
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let image = root.base.join("has");
    std::fs::create_dir(image.join("proc")).unwrap();
    let mut run = in_rootfs(&image, Path::new("/tini"));
    let run = run.args(["--", "/app/needs"]).output().unwrap();
    assert_eq!(run.status.code(), Some(7), "{}", text(&run));
}

// TASK-706. The package of a library that came with tini is in the report.
#[test]
fn init_libraries_have_their_package_in_the_report() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    if !tool_available("dpkg-query") {
        return skip_optional("no dpkg-query");
    }
    let info = root.at("var/lib/dpkg/info");
    std::fs::create_dir_all(&info).unwrap();
    std::fs::create_dir_all(root.at("etc")).unwrap();
    std::fs::write(root.at("etc/os-release"), "ID=debian\n").unwrap();
    let status = "Package: libown\nStatus: install ok installed\nMaintainer: x\n\
                  Architecture: all\nVersion: 1.0\nDescription: x\n";
    std::fs::write(root.at("var/lib/dpkg/status"), status).unwrap();
    let list = format!("{info}/libown.list");
    std::fs::write(list, "/.\n/opt\n/opt/own\n/opt/own/libown.so.1\n").unwrap();
    let packages = ["--init", "--packages", "report"];
    let (_, report, _) = root.rootfs("owners", "app/prog", &packages);
    let packages = report["packages"].as_array().unwrap();
    let own = packages.iter().find(|p| p["name"] == "libown");
    let own = own.unwrap_or_else(|| panic!("{report:#}"));
    assert_eq!(own["files"], serde_json::json!([root.libs[2]]));
}

// TASK-706. What the image holds stays, also if tini cannot start then.
#[test]
fn init_adds_nothing_over_the_files_of_the_image() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let [loader, libc, own] = &root.libs;
    let add = |path: &str| format!("{}:{path}", root.at(path));
    let (add_loader, add_libc, add_own) = (add(loader), add(libc), add("/opt/own/libown.so"));
    let other = root.source("other", "not a library");
    let over = |path: &str| format!("{other}:{path}");
    let loader_dir = format!("/{}", loader.split('/').nth(1).unwrap());

    let all = ["--add-file", &add_loader, "--add-file", &add_libc];
    let all = [&all[..], &["--add-file", &add_own]].concat();
    root.adds_nothing("all", "app/prog", &all, "");
    let own_only = ["--add-file", &add_own];
    root.adds_nothing("dynamic", "app/dynamic", &own_only, "");
    // Nothing is missing there, so the warning does not say that something was not added.
    let more = over("/srv/libown.so");
    let more = [&own_only[..], &["--add-file", &more]].concat();
    let (_, _, warning) = root.rootfs("has-all", "app/dynamic", &[&["--init"], &more[..]].concat());
    let why =
        "`pack` had nothing to add, but the image has another file or folder named libown.so, \
               at /srv/libown.so";
    assert!(warning.ends_with(why), "{warning}");
    for (name, at, why) in [
        (
            "library",
            own.as_str(),
            "another file or folder named libown.so.1, at /opt/own/libown.so.1",
        ),
        (
            "elsewhere",
            "/srv/libown.so",
            "another file or folder named libown.so, at /srv/libown.so",
        ),
        ("loader", loader, "the path of one of its files"),
        ("blocked", &loader_dir, "is not a directory in the image"),
        ("late", "/opt/own", "/opt/own"),
    ] {
        let args = ["--add-file", &over(at)];
        root.adds_nothing(name, "app/prog", &args, why);
    }

    // `/lib64` of the user leads to a directory that the image does not have, so it gets that one.
    let link = root.base.join("link");
    std::os::unix::fs::symlink("/srv/deep/lib64", &link).unwrap();
    let link = format!("{}:{loader_dir}", link.display());
    let args = ["--symlinks", "preserve", "--add-file", &link];
    let with = [&["--init"], &args[..]].concat();
    let (staged, _, warning) = root.rootfs("dangling", "app/prog", &with);
    assert_eq!(warning, "");
    assert!(staged.join("srv/deep/lib64").is_dir());
    // The undo removes those directories too.
    let bad_cache = over("/etc/ld.so.cache");
    let taken = [&args[..], &["--add-file", &bad_cache]].concat();
    root.adds_nothing(
        "undone",
        "app/prog",
        &taken,
        "/etc/ld.so.cache is unreadable",
    );

    // The loader and libc fit in, but no `libown.so` leads to the user's copy, so they go again.
    let real = ["--add-file", &add(own)];
    root.adds_nothing(
        "unnamed",
        "app/prog",
        &real,
        "where the loader does not look for it",
    );

    // It has the user's copy of `libown.so.1`, but another file where the loader looks.
    let (copy, beside) = (
        format!("{}:/srv/a", root.at(own)),
        over("/opt/own/libown.so"),
    );
    root.adds_nothing(
        "beside",
        "app/prog",
        &["--add-file", &copy, "--add-file", &beside],
        "another file or folder named libown.so",
    );

    // The image keeps a cache of the user. A tini without a RUNPATH needs it for this directory.
    root.move_own_library_to_the_cache();
    let (staged, _, warning) = root.rootfs("no-runpath", "app/prog", &["--init"]);
    assert_eq!(warning, "");
    let made = std::fs::read(staged.join("etc/ld.so.cache")).unwrap();
    std::fs::write(root.base.join("made"), &made).unwrap();
    let mine = format!("{}:/etc/ld.so.cache", root.base.join("made").display());
    let (staged, _, warning) = root.rootfs("cache", "app/prog", &["--init", "--add-file", &mine]);
    assert_eq!(warning, "");
    assert!(std::fs::read(staged.join("etc/ld.so.cache")).unwrap() == made);
    assert!(!staged.join("etc/ld.so.conf").exists());
    assert!(staged.join("usr/lib64/libown.so").exists());

    // With one that `pack` cannot read, nobody knows. A cleared bit of a removed file is not named.
    chmod(Path::new(&root.at("usr/lib64/libown.so")), 0o4755);
    let unreadable = ["--add-file", &bad_cache];
    let why = "/etc/ld.so.cache is unreadable";
    root.adds_nothing("unreadable", "app/prog", &unreadable, why);
}

// TASK-706. Links of the user at each path that tini's files use: to a missing directory, to another
// directory of these files, up, in a chain, in a loop, to a file, and at a file. The tini starts, or the
// image is as without it and the warning is there. `--symlinks` keeps each link, or copies its target.
#[test]
fn init_fits_in_beside_the_links_of_the_user() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    beside_links(&root, &root.libs[2], 3);
    root.move_own_library_to_the_cache();
    beside_links(&root, "/usr/lib64/libown.so", 1);
}

// `own` is where the root has `libown.so`. Only the first `kinds` of links are tried: at directories, at
// files, and copied.
fn beside_links(root: &TiniRoot, own: &str, kinds: usize) {
    let [loader, libc, _] = &root.libs;
    let dir = |at: &str| Path::new(at).parent().unwrap().display().to_string();
    let (loader_dir, libc_dir, own_dir) = (dir(loader), dir(libc), dir(own));
    let climbs = format!("{own_dir}/../new");
    let one = |at: &str, to: &str| vec![(at.to_string(), to.to_string())];
    let chain = |at: &str, end: &str| {
        let steps = [
            (at, "/first"),
            ("/first", "srv/../second"),
            ("/second", end),
        ];
        steps
            .map(|(at, to)| (at.to_string(), to.to_string()))
            .to_vec()
    };
    let (mut dirs, mut files, mut copied) = (Vec::new(), Vec::new(), Vec::new());
    // A copy of a link to a directory is refused, so these lead to files.
    let host = [root.at("app/prog"), root.at(own)];
    for at in [&loader_dir, &libc_dir, &own_dir, "/opt"] {
        let missing = "/srv/deep/dir";
        for to in [
            missing,
            &own_dir,
            &climbs,
            &libc_dir,
            &loader_dir,
            "/app/prog",
        ] {
            dirs.push(one(at, to));
        }
        dirs.push(chain(at, missing));
        dirs.push(chain(at, &libc_dir));
        copied.extend(host.iter().map(|to| one(at, to)));
    }
    // No `/srv` in the image, so these paths lead to what is in `/alt` only once tini's files made `/srv`.
    // An empty target stands for a text file.
    for file in [&loader[..], libc, own] {
        let name = file.rsplit('/').next().unwrap();
        for held in [format!("/alt/{name}"), format!("/alt/{name}/note")] {
            let link = (dir(file), "/srv/../alt".to_string());
            dirs.push(vec![link, (held, String::new())]);
        }
    }
    let config = ["/etc/ld.so.cache", "/etc/ld.so.conf"];
    for at in [&loader[..], libc, own].into_iter().chain(config) {
        for to in ["/srv/missing", own, at] {
            files.push(one(at, to));
        }
        files.push(chain(at, own));
        copied.extend(host.iter().map(|to| one(at, to)));
    }
    let all = [
        ("preserve", dirs),
        ("preserve", files),
        ("copy-all", copied),
    ];
    for (kind, (mode, cases)) in all.into_iter().take(kinds).enumerate() {
        for (i, links) in cases.iter().enumerate() {
            let name = format!("{}-{kind}-{i}", own_dir.replace('/', "-"));
            let mut args = vec!["--symlinks".to_string(), mode.to_string()];
            for (j, (at, to)) in links.iter().enumerate() {
                let link = root.base.join(format!("link{name}-{j}"));
                match to.as_str() {
                    "" => std::fs::write(&link, "of the user").unwrap(),
                    _ => std::os::unix::fs::symlink(to, &link).unwrap(),
                }
                args.extend(["--add-file".into(), format!("{}:{at}", link.display())]);
            }
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            let out = format!("out{name}");
            let with = [&["--init"], &args[..]].concat();
            let (staged, _, warning) = root.rootfs(&out, "app/prog", &with);
            let has_text = links.iter().any(|(_, to)| to.is_empty());
            let kept = links.iter().filter(|(_, to)| !to.is_empty());
            for (at, to) in kept.filter(|_| mode == "preserve") {
                let link = std::fs::read_link(staged.join(&at[1..]));
                assert_eq!(link.unwrap(), Path::new(to), "{at}");
            }
            if let Some((_, why)) = warning.split_once("add them: ") {
                // Else only a loop or a file in the place of a directory keeps the files out.
                let mut expected = [
                    "too many levels of links",
                    "is not a directory in the image",
                ];
                if has_text {
                    expected = ["something else at", "another file or folder named"];
                }
                let is_expected = expected.iter().any(|text| why.contains(text));
                assert!(kind != 0 || is_expected, "{links:?}: {why}");
                root.adds_nothing(&format!("{out}-kept"), "app/prog", &args, why);
                continue;
            }
            assert_eq!(warning, "");
            assert!(!has_text, "{links:?}");
            std::fs::create_dir_all(staged.join("proc")).unwrap();
            let mut run = in_rootfs(&staged, Path::new("/tini"));
            let run = run.args(["--", "/app/prog"]).output().unwrap();
            assert_eq!(run.status.code(), Some(7), "{links:?}: {}", text(&run));
        }
    }
}

// TASK-706. The kernel and the loader open `/x/../lib64/ld.so` as it is written, so what `/x` is in the
// image counts. The same for a RUNPATH and for a needed path.
#[test]
fn init_checks_the_paths_of_tini_as_they_are_written() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let [loader, ..] = &root.libs;
    std::fs::create_dir(root.at("x")).unwrap();
    let link = root.base.join("link");
    std::os::unix::fs::symlink("/alt/deep", &link).unwrap();
    let to_alt = format!("{}:/x", link.display());
    let to_alt = ["--symlinks", "preserve", "--add-file", &to_alt];
    let a_dir = format!("{}:/x/note", root.source("note", "of the user"));
    let a_dir = ["--add-file", &a_dir];
    let other = |at: &str| format!("{}:/alt{at}", root.at("app/prog"));
    let (other_loader, other_own) = (other(loader), other("/opt/own/libown.so"));
    let beside = |other| [&to_alt[..], &["--add-file", other]].concat();
    let (other_loader, other_own) = (beside(&other_loader), beside(&other_own));

    let starts = |name: &str, prog: &str, args: &[&str]| {
        let (staged, _, warning) = root.rootfs(name, prog, &[&["--init"], args].concat());
        assert_eq!(warning, "", "{name}");
        std::fs::create_dir_all(staged.join("proc")).unwrap();
        let mut run = in_rootfs(&staged, Path::new("/tini"));
        let run = run.args(["--", &format!("/{prog}")]).output().unwrap();
        assert_eq!(run.status.code(), Some(7), "{name}: {}", text(&run));
    };
    let runpath = "-Wl,--enable-new-dtags,-rpath,/opt/own";
    let raw = format!("-Wl,--dynamic-linker=/x/..{loader}");
    root.tini("cc", &[runpath, &raw]);
    starts("loader", "app/prog", &[]);
    starts("loader-link", "app/prog", &to_alt);
    let why = format!("something else at /x/..{loader}");
    root.adds_nothing("loader-other", "app/prog", &other_loader, &why);
    // The image has the loader before: that of the program, or a copy of the user.
    let main = root.source("raw.c", "int main(void){return 7;}");
    cc(&[&raw, "-o", &root.at("app/raw"), &main]);
    starts("held", "app/raw", &[]);
    let copy = format!("{}:{loader}", root.at(loader));
    let copy = ["--add-file", &copy];
    starts("copy", "app/prog", &[&copy[..], &a_dir].concat());
    let both = [&copy[..], &other_loader].concat();
    root.adds_nothing("copy-other", "app/prog", &both, "something else at");

    root.tini("cc", &["-Wl,--enable-new-dtags,-rpath,/x/../opt/own"]);
    starts("runpath", "app/prog", &a_dir);
    let named = "another file or folder named libown.so";
    root.adds_nothing("runpath-other", "app/prog", &other_own, named);
    // The cache lists the directory too.
    starts("runpath-none", "app/prog", &[]);
    starts("runpath-link", "app/prog", &to_alt);

    root.own_library(&["-Wl,-soname,/x/../opt/own/libown.so"]);
    root.tini("cc", &[]);
    // The library that ships has a plain soname. `pack` refuses the other one.
    root.own_library(&[]);
    starts("needed", "app/prog", &a_dir);
    let why = "The loader opens it as /x/../opt/own/libown.so";
    root.adds_nothing("needed-none", "app/prog", &[], why);
    root.adds_nothing("needed-link", "app/prog", &to_alt, why);
    root.adds_nothing("needed-other", "app/prog", &other_own, named);
}

// TASK-706. A bit of a source that the staged library lacks is named, as for the libraries of the
// program.
#[test]
fn init_names_the_cleared_bits_of_a_library() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    chmod(Path::new(&root.at(&root.libs[2])), 0o4755);
    let (staged, report, _) = root.rootfs("cleared", "app/prog", &["--init"]);
    assert_eq!(mode(&staged.join("opt/own/libown.so.1")), 0o755);
    let line = "cleared the setuid bit of /opt/own/libown.so.1 (its source has mode 4755)";
    let warnings = report["warnings"].as_array().unwrap().iter();
    let named = warnings.filter(|w| w.as_str().unwrap().contains(line));
    assert_eq!(named.count(), 1, "{report:#}");
}

// TASK-706. The pack stages in the output directory then, and the tini files need `$TMPDIR`.
#[test]
fn init_names_an_unusable_tmpdir() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(&root.base)
        .env("TMPDIR", root.base.join("missing"))
        .args(["pack", "--sysroot", "root", "--init", "-n", "-o", "out"])
        .arg(root.at("app/prog"))
        .output()
        .unwrap();
    let said = text(&run);
    assert_eq!(run.status.code(), Some(0), "{said}");
    assert!(
        said.contains("`pack` did not add them: no private folder in TMPDIR ("),
        "{said}"
    );
    assert!(!root.base.join("out/opt").exists());
}

// TASK-1146. Up to 2.9.5 `pack` added such a library with no warning.
#[test]
fn init_adds_a_library_of_another_byte_order_with_a_warning() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let big = big_endian(dso_bytes(host_machine(), [], vec![0]));
    std::fs::write(root.at("opt/own/libown.so.1"), &big).unwrap();
    let out = root.base.join("out");
    let args = ["--init", &root.at("app/prog")];
    let named = named_3_0(&root.at(""), &out, &args);
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        named[0].contains("which is a big-endian 64-bit "),
        "{named:?}"
    );
    assert!(std::fs::read(out.join("opt/own/libown.so.1")).unwrap() == big);

    // A tini of another byte order. No line blames the good libc that the dynamic one needs.
    let needs_libc = dso_bytes(host_machine(), [(1, 1)], b"\0libc.so.6\0".to_vec());
    let dynamic = with_loader(big_endian(needs_libc), &root.libs[0]);
    for (name, tini) in [("tini", dynamic), ("tini-static", big)] {
        std::fs::write(root.at(&format!("usr/bin/{name}")), &tini).unwrap();
        let out = root.base.join(name);
        let named = named_3_0(&root.at(""), &out, &args);
        let [said] = &named[..] else {
            panic!("{name}: {named:?}");
        };
        let head = "warning: --init: /tini is a big-endian 64-bit ";
        assert!(said.starts_with(head), "{said}");
        let says = format!(
            " file. {} is little-endian, so the file cannot start in the image. This is deprecated, and \
             3.0 will refuse the file. Install a little-endian 64-bit ",
            args[1]
        );
        assert!(said.contains(&says), "{said}");
        assert!(std::fs::read(out.join("tini")).unwrap() == tini);
        let libc = out.join(root.libs[1].trim_start_matches('/'));
        assert_eq!(libc.exists(), name == "tini");
        // Not without 3.0 either.
        let again = format!("{name}-again");
        let run = root.pack("app/prog", &["--init", "-n", "-o", &again]);
        assert!(
            !text(&run).contains("libc.so.6` resolved to"),
            "{}",
            text(&run)
        );
    }
}

// A little-endian 32-bit ARM file with the float flags `float`: a program that loads `libown.so` through
// `loader`, a static program, or the library.
fn arm_file(float: u32, library: bool, loader: Option<&str>) -> Vec<u8> {
    let strings = b"\0libown.so\0";
    let loader = loader.map_or(Vec::new(), |path| [path.as_bytes(), b"\0"].concat());
    let (at, size) = (52 + 3 * 32, u32::try_from(loader.len()).unwrap());
    let dynamic = at + size.next_multiple_of(4);
    let text = dynamic + 4 * 8;
    let total = text + 11;
    let has = |kind: u32, yes: bool| if yes { kind } else { 0 }; // PT_NULL
    let is_dynamic = library || size > 0;
    let mut b = b"\x7fELF\x01\x01\x01".to_vec();
    b.resize(16, 0);
    for half in [if library { 3u16 } else { 2 }, 40] {
        b.extend(half.to_le_bytes());
    }
    for word in [1, 0, 52, 0, 0x0500_0000 | float] {
        b.extend(u32::to_le_bytes(word));
    }
    for half in [52u16, 32, 3, 40, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    for word in [
        [1, 0, 0, 0, total, total, 5, 0x1000],
        [has(2, is_dynamic), dynamic, dynamic, dynamic, 32, 32, 6, 4],
        [has(3, size > 0), at, at, at, size, size, 4, 1],
    ]
    .concat()
    {
        b.extend(word.to_le_bytes());
    }
    b.extend(loader);
    b.resize(dynamic as usize, 0);
    // DT_STRTAB, DT_STRSZ, then DT_SONAME or DT_NEEDED.
    for word in [5, text, 10, 11, if library { 14 } else { 1 }, 1, 0, 0] {
        b.extend(word.to_le_bytes());
    }
    b.extend(strings);
    b
}

// TASK-1182. 2.10.0 showed none of these lines. It announced for 3.0 a library that does not fit the program.
#[test]
fn init_warns_of_a_library_that_does_not_fit_a_tini_of_another_float_type() {
    const SOFT: u32 = 0x200;
    const HARD: u32 = 0x400;
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    for dir in ["app", "lib", "usr/bin"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let loader = "/lib/ld-linux.so.3";
    let prog = root.join("app/prog");
    std::fs::write(root.join("lib/ld-linux.so.3"), arm_file(0, false, None)).unwrap();
    std::fs::write(&prog, arm_file(SOFT, false, None)).unwrap();
    std::fs::write(
        root.join("usr/bin/tini"),
        arm_file(HARD, false, Some(loader)),
    )
    .unwrap();
    let lib = root.join("lib/libown.so");
    // Each field after the 16 bytes of `e_ident`, up to the strings.
    let mut big = arm_file(HARD, true, None);
    big[5] = 2;
    let (halves, words) = ([16..20, 40..52], [20..40, 52..180]);
    for field in halves.into_iter().flat_map(|at| at.step_by(2)) {
        big[field..field + 2].reverse();
    }
    for field in words.into_iter().flat_map(|at| at.step_by(4)) {
        big[field..field + 4].reverse();
    }
    for (name, bytes, theirs, ours, in_3_0) in [
        ("good", arm_file(HARD, true, None), "", "", false),
        (
            "soft",
            arm_file(SOFT, true, None),
            "soft-float",
            "hard-float",
            false,
        ),
        // These do not fit the program either.
        ("big", big, "big-endian", "little-endian", true),
        (
            "both",
            arm_file(SOFT | HARD, true, None),
            "mixed-float",
            "hard-float",
            true,
        ),
    ] {
        std::fs::write(&lib, bytes).unwrap();
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--init", "--sysroot"])
            .arg(&root)
            .arg("-o")
            .arg(base.join(name))
            .arg(&prog)
            .output()
            .unwrap();
        let said = text(&run);
        assert_eq!(run.status.code(), Some(0), "{name}: {said}");
        let stderr = String::from_utf8_lossy(&run.stderr);
        let lines: Vec<_> = stderr.lines().filter(|l| l.contains("libown.so")).collect();
        if theirs.is_empty() {
            assert_eq!(lines, [""; 0], "{name}");
            continue;
        }
        let [line] = lines[..] else {
            panic!("{name}: {said}");
        };
        let is = format!(
            "which is a {theirs} 32-bit ARM library. {}/tini is {ours}",
            root.display()
        );
        assert!(line.contains(&is), "{line}");
        let advice = format!(" Put a {ours} 32-bit ARM copy on the search path.");
        assert!(line.ends_with(&advice), "{line}");
        let notice = "This is deprecated, and 3.0 will refuse the library.";
        assert_eq!(line.contains(notice), in_3_0, "{line}");
        assert_eq!(stderr.matches("3.0").count(), usize::from(in_3_0), "{said}");
    }
}

// TASK-1094. `pack` adds the same files as up to 2.9.5.
#[test]
fn init_announces_a_tini_with_a_loader_path_that_the_kernel_cannot_use() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let loader = &root.libs[0];
    let no_nul =
        "has a loader path (PT_INTERP) with no NUL at its end, so the kernel refuses to start it";
    let slash = format!(
        "has the loader path `{loader}/`, which ends in `/`, so the kernel cannot open it and cannot start \
         the file"
    );
    for (name, raw, why, adds) in [
        ("good", [loader.as_bytes(), b"\0"].concat(), "", true),
        ("no-nul", [loader.as_bytes(), b"x"].concat(), no_nul, true),
        // Read without the last byte, so it ends in a slash too.
        ("slash-no-nul", [loader.as_bytes(), b"/x"].concat(), no_nul, false),
        ("slash-dot-no-nul", [loader.as_bytes(), b"/.x"].concat(), no_nul, false),
        (
            "not-utf8",
            b"lib\xff/ld.so\0".to_vec(),
            "has a relative loader path (PT_INTERP) with bytes that are not UTF-8. Scratchsmith does not \
             read it, and the kernel cannot start the file if the image lacks that loader",
            false,
        ),
        ("slash", [loader.as_bytes(), b"/\0"].concat(), &slash, false),
        // It names a loader itself. That is a plain warning.
        ("no-loader", b"/app/dynamic\0".to_vec(), "", true),
    ] {
        let filler = format!("/{}", "x".repeat(raw.len() - 2));
        let link = format!("-Wl,--dynamic-linker={filler}");
        root.tini("cc", &["-Wl,--enable-new-dtags,-rpath,/opt/own", &link]);
        let tini = root.at("usr/bin/tini");
        let mut bytes = std::fs::read(&tini).unwrap();
        let filler = [filler.as_bytes(), b"\0"].concat();
        let at = bytes.windows(filler.len()).position(|part| part == filler);
        bytes[at.unwrap()..][..raw.len()].copy_from_slice(&raw);
        std::fs::write(&tini, bytes).unwrap();

        let want = format!(
            "warning: --init: /tini {why}. This is deprecated, and 3.0 will refuse the file. Install \
             another tini, or drop --init"
        );
        let want = if why.is_empty() { vec![] } else { vec![want] };
        let args = ["--init", "--packages", "none"];
        for prog in ["app/prog", "app/dynamic"] {
            let out = root.base.join("named");
            let _ = std::fs::remove_dir_all(&out);
            let named = named_3_0(&root.at(""), &out, &["--init", &root.at(prog)]);
            assert_eq!(named, want, "{name} {prog}");
        }
        let (out, _, warning) = root.rootfs(name, "app/prog", &args);
        assert_eq!(out.join("opt/own/libown.so.1").exists(), adds, "{name}");
        assert_eq!(warning.is_empty(), adds, "{name}: {warning}");
        if name == "no-loader" {
            let run = root.pack("app/prog", &["--init", "-n", "-o", "again"]);
            let says = "warning: --init: /tini may not start: its loader path `/app/dynamic` leads to a \
                        file that names a loader itself, as a program does, so that is probably no \
                        loader. Install another tini, or drop --init\n";
            assert!(text(&run).contains(says), "{}", text(&run));
        }
        if name.starts_with("slash") {
            let says = "`pack` did not add them: the kernel cannot open its loader path";
            assert!(warning.ends_with(says), "{warning}");
        }
    }
}

// TASK-1175. The program brings the library of tini too, and `pack` writes /etc/passwd over it.
#[test]
fn init_says_that_another_file_replaced_a_library_of_tini() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let main = root.source("uses.c", "int own(void);int main(void){return own();}");
    let (uses, own) = (root.at("app/uses"), root.at("opt/own/libown.so"));
    let rpath = "-Wl,--enable-new-dtags,-rpath,/opt/own";
    cc(&["-o", &uses, &main, &own, rpath]);
    std::fs::create_dir_all(root.at("etc")).unwrap();
    std::fs::rename(root.at("opt/own/libown.so.1"), root.at("etc/passwd")).unwrap();
    std::fs::remove_file(&own).unwrap();
    std::os::unix::fs::symlink("../../etc/passwd", &own).unwrap();
    let (_, _, warning) = root.rootfs("lost", "app/uses", &["--init"]);
    let why =
        "/tini needs `libown.so`. In the image, another file replaced it at /etc/passwd, so /tini \
               cannot start. ";
    assert!(warning.contains(why), "{warning}");
}

// TASK-706. The warning stays, with the reason, and the pack still works.
#[test]
fn init_warns_of_a_dynamic_tini_that_it_cannot_complete() {
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let own = root.at("opt/own/libown.so.1");
    let map = |name: &str| {
        let map = root.source("map", &format!("{name} {{ global: own; }};"));
        format!("-Wl,--version-script={map}")
    };
    root.own_library(&[&map("GLIBC_2.99")]);
    root.tini("cc", &["-Wl,-rpath,/opt/own"]);
    root.own_library(&[&map("GLIBC_2.98")]);
    root.adds_nothing("version", "app/prog", &[], "GLIBC_2.99");

    // tini needs the library by a second name, which another file of the image has.
    root.own_library(&[]);
    std::os::unix::fs::symlink("libown.so.1", root.at("opt/own/libsecond.so")).unwrap();
    let stub = root.base.join("libsecond.so").display().to_string();
    let empty = root.source("empty.c", "");
    cc(&["-shared", "-Wl,-soname,libsecond.so", "-o", &stub, &empty]);
    root.tini("cc", &["-Wl,--no-as-needed,-rpath,/opt/own", &stub]);
    let (.., warning) = root.rootfs("second", "app/prog", &["--init"]);
    assert_eq!(warning, "");
    let other = root.source("other", "not a library");
    let other = ["--add-file", &format!("{other}:/srv/libsecond.so")];
    root.adds_nothing(
        "second-taken",
        "app/prog",
        &other,
        "file or folder named libsecond.so",
    );

    root.tini("cc", &["-Wl,-rpath,/opt/own"]);
    std::fs::remove_file(&own).unwrap();
    root.adds_nothing("missing", "app/prog", &[], "\"libown.so\" not found");

    root.own_library(&[]);
    root.tini("cc", &["-Wl,-rpath,/opt/own,--dynamic-linker=/none/ld.so"]);
    root.adds_nothing("no-loader", "app/prog", &[], "\"/none/ld.so\" not found");
}

// TASK-706. A musl tini goes with a static program and not with a glibc one, and a path file of the
// user can hide the library.
#[test]
fn init_adds_what_a_musl_tini_loads() {
    if !tool_available("musl-gcc") {
        return skip_required("no musl-gcc");
    }
    let Some(root) = TiniRoot::new() else {
        return;
    };
    let host = Path::new("/lib/ld-musl-x86_64.so.1");
    if !host.exists() {
        return skip_required("no musl loader for x86_64");
    }
    std::fs::create_dir_all(root.at("lib")).unwrap();
    std::fs::copy(host, root.at("lib/ld-musl-x86_64.so.1")).unwrap();
    std::fs::create_dir_all(root.at("etc")).unwrap();
    std::fs::write(root.at("etc/ld-musl-x86_64.path"), "/lib\n/opt/own\n").unwrap();
    root.tini("musl-gcc", &["-Wl,--allow-shlib-undefined"]);
    root.adds_nothing(
        "glibc",
        "app/dynamic",
        &[],
        "not built for the loader, libc and machine",
    );
    let hidden = format!("{}:/etc/ld-musl-x86_64.path", root.source("path", "/lib\n"));
    let hidden = ["--add-file", &hidden];
    root.adds_nothing(
        "hidden",
        "app/prog",
        &hidden,
        "where the loader does not look for it",
    );

    // The image has the library, but not where musl looks.
    let copy = format!("{}:/srv/a", root.at("opt/own/libown.so.1"));
    let why = "where the loader does not look for it";
    root.adds_nothing("elsewhere", "app/prog", &["--add-file", &copy], why);

    // The loader answers to musl's names for libc, and the image has it only because of tini.
    let run = root.pack(
        "app/prog",
        &["--init", "-n", "-o", "denied", "--deny", "libc.so"],
    );
    assert_eq!(run.status.code(), Some(1), "{}", text(&run));
    assert!(
        text(&run).contains("denied library present: libc.so"),
        "{}",
        text(&run)
    );

    let (staged, _, warning) = root.rootfs("static", "app/prog", &["--init"]);
    assert_eq!(warning, "");
    assert!(staged.join("lib/ld-musl-x86_64.so.1").exists());
    if !chroot_available() {
        return skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let starts = |staged: &Path| {
        std::fs::create_dir(staged.join("proc")).unwrap();
        let mut run = in_rootfs(staged, Path::new("/tini"));
        let run = run.args(["--", "/app/prog"]).output().unwrap();
        assert_eq!(run.status.code(), Some(7), "{}", text(&run));
    };
    starts(&staged);

    // musl never reads the cache of glibc.
    let junk = format!("{}:/etc/ld.so.cache", root.source("junk", "junk"));
    let args = ["--init", "--add-file", &junk];
    let (staged, _, warning) = root.rootfs("junk-cache", "app/prog", &args);
    assert_eq!(warning, "");
    starts(&staged);

    // A tini that finds the library by a search path of its own.
    std::fs::remove_file(root.at("etc/ld-musl-x86_64.path")).unwrap();
    for (name, search) in [("absolute", "/opt/own"), ("origin", "$ORIGIN/opt/own")] {
        let search = format!("-Wl,--allow-shlib-undefined,--enable-new-dtags,-rpath,{search}");
        root.tini("musl-gcc", &[&search]);
        let (staged, _, warning) = root.rootfs(name, "app/prog", &["--init"]);
        assert_eq!(warning, "", "{name}");
        assert!(staged.join("opt/own/libown.so.1").exists(), "{name}");
        starts(&staged);
    }
}
