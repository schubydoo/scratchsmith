//! End-to-end packs of real binaries. A test that calls `docker_available` needs a live Docker
//! daemon and skips without one. The others stage a rootfs or write an archive, and need none.
//! The `serial` group in `.config/nextest.toml` names this file, so keep its Docker tests here.
//! `tests/pack_sysroot.rs` holds the other `--sysroot` tests, and `tests/pack_push_mock.rs` the
//! pushes to a mock registry. The ignored distro-image tests here need skopeo and the network, and
//! `distro-image.yml` runs them by name.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use base64::Engine as _;
use scratchsmith::image::{ImageConfig, Runtime};
use scratchsmith::pack::PackOptions;
use scratchsmith::resolver::{resolve, Sysroot};
use scratchsmith::smoke::smoke_run;
use scratchsmith::stager::{AddFile, RuntimeExtras};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, PoisonError};

mod common;
use common::differential::{chroot_available, in_rootfs, run, text};
use common::{
    cc, cc_available, docker_available, fake_tools, fake_tools_dir, grype_available, own_name,
    skip_optional, skip_required, small_fixture, small_fixture_str, small_program,
    static_cc_available, strip_available, syft_available, tool_available, unique_name,
    upx_available, walk_contains, DockerCleanup, FAKE_SYFT,
};

// One Docker test of a process at a time: they share the daemon, and the smoke runs have time
// limits. `own_name` keeps their image tags apart.
static DOCKER: Mutex<()> = Mutex::new(());

fn docker_lock() -> std::sync::MutexGuard<'static, ()> {
    DOCKER.lock().unwrap_or_else(PoisonError::into_inner)
}

// The tag `pack` derives from the name of `bin`.
fn derived_tag(bin: &Path) -> String {
    let name = bin.file_name().unwrap().to_str().unwrap();
    format!("scratchsmith/{name}:packed")
}

fn find_tini_exists() -> bool {
    [
        "/usr/bin/tini",
        "/sbin/tini",
        "/usr/bin/tini-static",
        "/sbin/tini-static",
        "/bin/tini",
    ]
    .iter()
    .any(|p| Path::new(p).exists())
}

#[test]
fn sbom_is_generated_or_fails_with_a_clear_error() {
    // The -n -o path needs no Docker. Whether syft is present or not, --sbom must
    // never silently skip: it writes the SBOM, or it fails with an install hint.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let rootfs = tmp.path().join("rf");
    let sbom = tmp.path().join("sbom.json");
    let out = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            "--sbom",
            "--sbom-file",
            sbom.to_str().unwrap(),
            bin,
        ])
        .output()
        .unwrap();
    if syft_available() {
        assert!(out.status.success(), "pack --sbom should succeed with syft");
        assert!(sbom.exists(), "SBOM file should be written");
    } else {
        assert!(!out.status.success(), "missing syft must fail, not skip");
        assert!(String::from_utf8_lossy(&out.stderr).contains("syft not found"));
    }
}

#[test]
fn scan_runs_or_fails_with_a_clear_error() {
    // The -n -o path needs no Docker. Whether grype is present or not, --scan must never
    // silently skip: it scans the rootfs and reports counts, or it fails with an install hint.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let rootfs = tmp.path().join("rf");
    let out = Command::new(bin)
        .args(["pack", "-n", "-o", rootfs.to_str().unwrap(), "--scan", bin])
        .output()
        .unwrap();
    if grype_available() {
        assert!(
            out.status.success(),
            "pack --scan should succeed with grype"
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("vulnerabilities:"));
    } else {
        assert!(!out.status.success(), "missing grype must fail, not skip");
        assert!(String::from_utf8_lossy(&out.stderr).contains("grype not found"));
    }
}

// `unshare -r` maps only one user and one group, so the kernel refuses to give the archive any other
// one, and shows each other group as one number. With `--map-auto`, that number is a group too.
#[test]
fn an_archive_that_cannot_keep_the_group_of_the_old_file_loses_bits_and_warns() {
    let Some(app) = small_fixture_str() else {
        return skip_required("no small fixture");
    };
    let own = rustix::process::getegid();
    let groups = rustix::process::getgroups().unwrap();
    let Some(other) = groups.into_iter().find(|group| *group != own) else {
        return skip_required("this user is in one group only");
    };
    if !replaces_with_fewer_bits(&["-r"], app, own.as_raw(), other.as_raw()) {
        return skip_required("no unprivileged user namespace for `unshare -r`");
    }
    let all = ["--map-auto", "--map-root-user"];
    if !replaces_with_fewer_bits(&all, app, own.as_raw(), other.as_raw()) {
        skip_optional("no `unshare --map-auto`");
    }
}

// `false` if this host has no `unshare` with these flags.
fn replaces_with_fewer_bits(flags: &[&str], app: &str, own: u32, other: u32) -> bool {
    use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
    const ACL: &str = "system.posix_acl_access";
    let unshare = |program: &str| {
        let mut command = Command::new("unshare");
        command.args(flags).arg(program);
        command
    };
    if !unshare("true").output().is_ok_and(|o| o.status.success()) {
        return false;
    }
    // `may` for the entry `tag`, a user (2) or a group (8) that has no mapping, and read for all others.
    let acl = |tag: u8, may: u8| {
        let all = u32::MAX;
        let named = (tag, may, 3_999_999_999);
        let mut entries = [
            (1, 6, all),
            (4, 4, all),
            named,
            (0x10, 4, all),
            (0x20, 4, all),
        ];
        entries.sort_by_key(|entry| entry.0);
        let mut acl = vec![2, 0, 0, 0];
        for (tag, may, id) in entries {
            acl.extend([tag, 0, may, 0]);
            acl.extend(u32::to_le_bytes(id));
        }
        acl
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("app.tar");
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    for (old, new, of_dir, of_file, acl) in [
        (0o640, 0o600, own, other, None),
        (0o664, 0o644, own, other, None),
        (0o644, 0o644, own, other, None),
        (0o640, 0o600, other, other, None),
        (0o604, 0o600, own, other, None),
        (0o644, 0o644, own, own, Some(acl(2, 4))),
        (0o644, 0o600, own, own, Some(acl(2, 0))),
        (0o644, 0o600, own, own, Some(acl(8, 0))),
    ] {
        chown(tmp.path(), None, Some(of_dir)).unwrap();
        let setgid = PermissionsExt::from_mode(0o2700);
        std::fs::set_permissions(tmp.path(), setgid).unwrap();
        std::fs::write(&out, "the previous archive").unwrap();
        chown(&out, None, Some(of_file)).unwrap();
        std::fs::set_permissions(&out, PermissionsExt::from_mode(old)).unwrap();
        if let Some(acl) = &acl {
            let flags = rustix::fs::XattrFlags::empty();
            match rustix::fs::setxattr(&out, ACL, acl, flags) {
                Err(rustix::io::Errno::NOTSUP) => {
                    skip_required("the file system has no ACLs");
                    return true;
                }
                set => set.unwrap(),
            }
        }
        // The second pack replaces the archive of the first, which has nothing more to lose.
        for warns in [old != new, false] {
            let packed = run(unshare(bin).args(["pack", app, "--oci-archive"]).arg(&out));
            assert!(packed.status.success(), "{}", text(&packed));
            let said = String::from_utf8_lossy(&packed.stderr);
            let want = format!(
                "warning: could not keep the group or the ACL of the old {}, so the new \
                 archive has mode {new:o} and not {old:o}. To let others read it, use chmod. To \
                 let only a group read it, first use chgrp to give it a group that you are in\n",
                out.display()
            );
            let case = format!("{flags:?} {old:o} {of_dir} {of_file} {acl:?}: {said}");
            assert_eq!(said.contains(&want), warns, "{case}");
            assert_eq!(said.contains("could not keep"), warns, "{case}");
            let meta = std::fs::metadata(&out).unwrap();
            assert_eq!((meta.mode() & 0o7777, meta.gid()), (new, of_dir), "{case}");
            let kept = rustix::fs::getxattr(&out, ACL, &mut [0; 256][..]);
            assert_eq!(kept, Err(rustix::io::Errno::NODATA), "{case}");
        }
        std::fs::remove_file(&out).unwrap();
    }
    true
}

#[test]
fn a_replaced_archive_on_a_file_system_without_acls_keeps_its_permission_bits() {
    let Some(app) = small_fixture_str() else {
        return skip_required("no small fixture");
    };
    let tmp = tempfile::tempdir().unwrap();
    let on_ramfs = |script: &str| {
        let mut command = Command::new("unshare");
        let mount = "mount -t ramfs none \"$1\" && cd \"$1\" && ";
        command
            .args(["-rm", "sh", "-c", &format!("{mount}{script}"), "sh"])
            .arg(tmp.path())
            .args([env!("CARGO_BIN_EXE_scratchsmith"), app]);
        command
    };
    if !on_ramfs("true").output().is_ok_and(|o| o.status.success()) {
        return skip_required("no ramfs in an unprivileged user namespace");
    }
    let replace =
        "echo old > app.tar && chmod 640 app.tar && \"$2\" pack \"$3\" --oci-archive app.tar \
                   >/dev/null && stat -c %a app.tar";
    let out = run(&mut on_ramfs(replace));
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(out.stdout, b"640\n", "{}", text(&out));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!said.contains("could not keep"), "{said}");
}

#[test]
fn max_size_gate_fails_when_over_and_passes_when_under() {
    // The -n -o path needs no Docker: it stages + measures, then the size gate runs.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let packed = fixture.to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();

    // A 1-byte budget can't fit any real binary → fail loud, naming the limit.
    let over = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            tmp.path().join("over").to_str().unwrap(),
            "--max-size",
            "1",
            packed,
        ])
        .output()
        .unwrap();
    assert!(!over.status.success(), "a 1-byte --max-size must fail");
    assert!(String::from_utf8_lossy(&over.stderr).contains("max-size"));

    // A generous budget passes.
    let under = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            tmp.path().join("under").to_str().unwrap(),
            "--max-size",
            "10GB",
            packed,
        ])
        .output()
        .unwrap();
    assert!(
        under.status.success(),
        "a 10GB --max-size should pass: {}",
        String::from_utf8_lossy(&under.stderr)
    );
}

#[test]
fn runtime_extras_stage_ca_and_tz_without_docker() {
    // --ca-certs and --tz copy host files into the rootfs (no Docker needed).
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        extras: RuntimeExtras {
            ca_certs: true,
            tz: true,
            init: false,
            tmp: false,
        },
        ..Default::default()
    };
    scratchsmith::pack::stage_only(bin, &out, &opts).expect("stage with extras");
    assert!(
        out.join("etc/ssl/certs/ca-certificates.crt").exists(),
        "CA bundle not staged"
    );
    // Alpine's OpenSSL and curl read /etc/ssl/cert.pem, so it links to the bundle.
    assert_eq!(
        std::fs::read_link(out.join("etc/ssl/cert.pem")).unwrap(),
        Path::new("certs/ca-certificates.crt")
    );
    assert_eq!(
        std::fs::read(out.join("etc/ssl/cert.pem")).unwrap(),
        std::fs::read(out.join("etc/ssl/certs/ca-certificates.crt")).unwrap()
    );
    assert!(out.join("etc/localtime").exists(), "localtime not staged");
}

#[test]
fn ca_certs_keeps_an_added_file_at_cert_pem() {
    // `--add-file x:/etc/ssl/cert.pem --ca-certs` packed before the link existed: the user's
    // file still wins, and no link replaces it.
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let own = tmp.path().join("own.pem");
    std::fs::write(&own, b"my roots").unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        extras: RuntimeExtras {
            ca_certs: true,
            ..Default::default()
        },
        add_files: vec![scratchsmith::stager::AddFile {
            src: own,
            dst: "/etc/ssl/cert.pem".into(),
            bare: false,
        }],
        ..Default::default()
    };
    scratchsmith::pack::stage_only(bin, &out, &opts).expect("stage with --add-file and --ca-certs");
    let pem = out.join("etc/ssl/cert.pem");
    assert!(!std::fs::symlink_metadata(&pem).unwrap().is_symlink());
    assert_eq!(std::fs::read(&pem).unwrap(), b"my roots");
}

#[test]
fn ca_certs_packs_with_an_added_file_or_link_above_a_bundle_link() {
    // TASK-726. Both packs worked before the links existed.
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let own = tmp.path().join("own");
    std::fs::write(&own, b"mine").unwrap();
    let link = tmp.path().join("certs");
    std::os::unix::fs::symlink("/etc/ssl/certs", &link).unwrap();
    let stage = |src: &Path, dst: &str, out: &str| {
        let out = tmp.path().join(out);
        let opts = PackOptions {
            extras: RuntimeExtras {
                ca_certs: true,
                ..Default::default()
            },
            add_files: vec![scratchsmith::stager::AddFile {
                src: src.into(),
                dst: dst.into(),
                bare: false,
            }],
            symlinks: scratchsmith::stager::SymlinkMode::Preserve,
            ..Default::default()
        };
        let report = scratchsmith::pack::stage_only(bin, &out, &opts).unwrap();
        let mut warnings = report.warnings;
        warnings.retain(|w| w.contains("is not linked to the CA bundle"));
        (out, warnings)
    };
    let (out, warnings) = stage(&own, "/etc/pki", "file");
    assert_eq!(std::fs::read(out.join("etc/pki")).unwrap(), b"mine");
    assert_eq!(warnings.len(), 3, "{warnings:?}");

    // Rocky's link, the other way round. The bundle's link lands beside the bundle, not in /etc/pki.
    let (out, warnings) = stage(&link, "/etc/pki/tls/certs", "link");
    assert_eq!(warnings, Vec::<String>::new());
    assert_eq!(
        std::fs::read_link(out.join("etc/ssl/certs/ca-bundle.crt")).unwrap(),
        Path::new("ca-certificates.crt")
    );
}

#[test]
fn tmp_stages_an_empty_sticky_tmp_without_docker() {
    use std::os::unix::fs::PermissionsExt;
    // Not scratchsmith itself: a packed binary keeps its host path, so a checkout under /tmp
    // would put its own directories into the staged /tmp.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        extras: RuntimeExtras {
            tmp: true,
            ..Default::default()
        },
        ..Default::default()
    };
    scratchsmith::pack::stage_only(bin, &out, &opts).expect("stage with --tmp");
    let meta = std::fs::symlink_metadata(out.join("tmp")).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o1777);
    assert_eq!(std::fs::read_dir(out.join("tmp")).unwrap().count(), 0);

    // Without the flag there is no /tmp, as before.
    let bare = tmp.path().join("bare");
    scratchsmith::pack::stage_only(bin, &bare, &PackOptions::default()).unwrap();
    assert!(!bare.join("tmp").exists());
}

// A program that opens libraries, `priv/libutil.so.1`, which only its RPATH leads to, and what a
// test adds. glibc has a library of that name too, which defines no `ssplug`.
struct PluginTree {
    dir: tempfile::TempDir,
}

impl PluginTree {
    fn new() -> Self {
        let tree = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        tree.build(
            "priv/libutil.so.1",
            "int ssplug(void) { return 7; }",
            &["-shared", "-fPIC", "-Wl,-soname,libutil.so.1"],
        );
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}", tree.at("priv"));
        tree.build("app", "int main(void) { return 0; }", &[&rpath]);
        tree
    }

    fn at(&self, name: &str) -> String {
        let dir = self.dir.path().canonicalize().unwrap();
        dir.join(name).display().to_string()
    }

    fn build(&self, name: &str, code: &str, args: &[&str]) {
        let out = self.at(name);
        std::fs::create_dir_all(Path::new(&out).parent().unwrap()).unwrap();
        let src = format!("{out}.c");
        std::fs::write(&src, code).unwrap();
        cc(&[&["-o", &out, &src, "-Wl,--no-as-needed"], args].concat());
    }

    // An object that needs `libutil.so.1`.
    fn build_needer(&self, name: &str, code: &str, args: &[&str]) {
        let code = format!("int ssplug(void); int plugin(void) {{ return ssplug(); }} {code}");
        let util = self.at("priv/libutil.so.1");
        self.build(name, &code, &[args, &[&util]].concat());
    }

    // Code that gives a shared library the PT_INTERP of the program.
    fn names_a_loader(&self) -> String {
        let app = scratchsmith::resolver::read_elf_info(Path::new(&self.at("app"))).unwrap();
        format!(
            "const char loader[] __attribute__((section(\".interp\"))) = \"{}\";",
            app.interpreter.unwrap()
        )
    }

    // Whether the image of the program with `added` has the private copy and glibc's, and what the
    // pack writes on stderr, with the warnings of its report.
    fn pack(&self, added: &[&str]) -> (bool, bool, String) {
        self.pack_with(added, &[])
    }

    fn pack_with(&self, added: &[&str], policy: &[&str]) -> (bool, bool, String) {
        let rootfs = self.at("rootfs");
        let _ = std::fs::remove_dir_all(&rootfs);
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.args(["pack", "-n", "-o", &rootfs]).args(policy);
        for name in added {
            pack.args(["--add-binary", &self.at(name)]);
        }
        let out = pack.arg(self.at("app")).output().unwrap();
        let mut said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{said}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let warnings = stdout.split_inclusive('\n');
        said.extend(warnings.filter(|line| line.starts_with("warning: ")));
        let private = format!("{rootfs}{}", self.at("priv/libutil.so.1"));
        // Gone from the tree, so any other one is glibc's.
        let private = std::fs::remove_file(private).is_ok();
        let glibcs = walk_contains(Path::new(&rootfs), "libutil.so.1");
        (private, glibcs, said)
    }
}

// TASK-838. The loader searches the RPATH of the program that opens a library.
#[test]
fn an_added_library_gets_the_copy_that_each_program_leads_it_to() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    tree.build_needer("plugin.so", "", &["-shared", "-fPIC"]);
    let staged = |added: &[&str]| {
        let (private, glibcs, stderr) = tree.pack(added);
        assert_eq!(stderr, "");
        (private, glibcs)
    };
    assert_eq!(staged(&["plugin.so"]), (true, false));
    // A second program can open it too, and that one has no RPATH.
    tree.build("tool", "int main(void) { return 0; }", &[]);
    assert_eq!(staged(&["plugin.so", "tool"]), (true, true));
    assert_eq!(staged(&["tool", "plugin.so"]), (true, true));
    // Only the walks whose result ships print the loader.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["--verbose", "pack", "-n", "-o", &tree.at("verbose")])
        .args(["--add-binary", &tree.at("plugin.so")])
        .args(["--add-binary", &tree.at("tool"), &tree.at("app")])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches(" opens it").count(), 2, "{stderr}");
    let loaders = stderr.matches("loads through the interpreter").count();
    assert_eq!(loaders, 2, "{stderr}");
    // A program starts by itself, so the RPATH of the packed one is not for it.
    let program = "int main(void) { return plugin(); }";
    tree.build_needer("program", program, &["-pie", "-fPIE"]);
    assert_eq!(staged(&["program"]), (false, true));
    // A library with a PT_INTERP does both.
    tree.build_needer("both.so", &tree.names_a_loader(), &["-shared", "-fPIC"]);
    assert_eq!(staged(&["both.so"]), (true, true));
}

// It packed before 2.7.5, so it packs until 3.0.
#[test]
fn an_added_library_that_no_program_can_open_packs_with_a_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    tree.build_needer("plugin.so", "", &["-shared", "-fPIC"]);
    // The private copy now needs a library that is nowhere.
    let shared = ["-shared", "-fPIC", "-Wl,-soname,libssgone.so.1"];
    tree.build("gone/libssgone.so.1", "", &shared);
    let gone = tree.at("gone/libssgone.so.1");
    let shared = ["-shared", "-fPIC", "-Wl,-soname,libutil.so.1", &gone];
    tree.build(
        "priv/libutil.so.1",
        "int ssplug(void) { return 7; }",
        &shared,
    );
    let (private, glibcs, stderr) = tree.pack(&["plugin.so"]);
    assert_eq!((private, glibcs), (false, true));
    let start = format!(
        "warning: when a program in the image opens {}, the loader can fail to load a library that \
         it needs: it does not find \"libssgone.so.1\".",
        tree.at("plugin.so")
    );
    assert!(stderr.starts_with(&start), "{stderr}");
}

// As above, with a private copy that the image cannot take: one that reads as musl's libc, and one
// with a DT_SONAME that `ldconfig` would follow out of its directory.
#[test]
fn an_added_library_that_a_program_leads_to_a_refused_copy_packs_with_a_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    tree.build_needer("plugin.so", "", &shared);
    tree.build_needer("both.so", &tree.names_a_loader(), &shared);
    let util = tree.at("priv/libutil.so.1");
    let libc = "int __libc_start_main(void) { return 0; } void *stdin;";
    for (soname, code, refusal) in [
        ("libutil.so.1", libc, format!("loads musl through {util}")),
        ("../libutil.so.1", "", format!("{util} has the DT_SONAME")),
    ] {
        let code = format!("int ssplug(void) {{ return 7; }} {code}");
        let soname = format!("-Wl,-soname,{soname}");
        tree.build("priv/libutil.so.1", &code, &["-shared", "-fPIC", &soname]);
        for name in ["plugin.so", "both.so"] {
            let (private, glibcs, stderr) = tree.pack(&[name]);
            assert_eq!((private, glibcs), (false, true), "{name}");
            let start = format!(
                "warning: when a program in the image opens {}, the loader can fail to load a \
                 library that it needs: pack refuses what it finds (",
                tree.at(name)
            );
            assert!(stderr.starts_with(&start), "{stderr}");
            assert!(stderr.contains(&refusal), "{stderr}");
        }
    }
}

// `--deny` and `--require` judge what ships, so a copy that would fail them does not ship either.
#[test]
fn an_added_library_led_to_a_copy_that_a_policy_fails_packs_with_a_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    let library = |dir: &str, soname: &str, code: &str, needs: &[&str]| {
        let name = format!("{dir}/{soname}");
        let soname = format!("-Wl,-soname,{soname}");
        let own = "-Wl,--enable-new-dtags,-rpath,$ORIGIN";
        tree.build(&name, code, &[&shared[..], &[&soname, own], needs].concat());
        tree.at(&name)
    };
    let warned = |added: &str, policy: &[&str], why: &str| {
        let (private, _, stderr) = tree.pack_with(&[added], policy);
        let start = format!(
            "warning: when a program in the image opens {}, the loader can fail to load a library \
             that it needs: {why}. The image holds",
            tree.at(added)
        );
        assert!(stderr.starts_with(&start), "{stderr}");
        assert!(!private, "{added}");
    };

    // The private copy brings a library.
    tree.build_needer("plugin.so", "", &shared);
    tree.build_needer("both.so", &tree.names_a_loader(), &shared);
    let new = library("priv", "libssnew.so.1", "", &[]);
    library(
        "priv",
        "libutil.so.1",
        "int ssplug(void) { return 7; }",
        &[&new],
    );
    for added in ["plugin.so", "both.so"] {
        assert_eq!(tree.pack(&[added]).2, "", "{added}");
        let why = "pack refuses what it finds (denied library present: libssnew.so.1)";
        warned(added, &["--deny", "libssnew.so.1"], why);
    }

    // The program has loaded a copy that does not bring what the copy of the library brings.
    let old = library("own", "libssold.so.1", "", &[]);
    let own = library("own", "libssmid.so.1", "", &[&old]);
    let loaded = library("priv", "libssmid.so.1", "", &[]);
    let rpath = |dir: &str| format!("-Wl,--enable-new-dtags,-rpath,{}", tree.at(dir));
    let main = "int main(void) { return 0; }";
    tree.build("app", main, &[&rpath("priv"), &loaded]);
    tree.build(
        "mid.so",
        "",
        &[&shared[..], &[&rpath("own"), &own]].concat(),
    );
    assert_eq!(tree.pack(&["mid.so"]).2, "");
    let why = "it does not lead to the required libssold.so.1";
    let require = ["--require", "libssold.so.1"];
    warned("mid.so", &require, why);
    // Another added file brings it, before or after the library.
    let both = [&rpath("priv"), &rpath("own"), &loaded, &old];
    tree.build("tool", main, &both.map(String::as_str));
    for added in [["tool", "mid.so"], ["mid.so", "tool"]] {
        assert_eq!(tree.pack_with(&added, &require).2, "", "{added:?}");
    }
}

// The user can add the private copy too, and `pack` replaces no file. The image then holds that file.
#[test]
fn an_added_library_led_to_a_file_that_is_added_too_packs() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    tree.build_needer("plugin.so", "", &shared);
    let util = tree.at("priv/libutil.so.1");
    let pack = |flag: &str, spec: &str, first: bool| {
        let plugin = tree.at("plugin.so");
        let mut args = vec!["--add-binary", &plugin];
        args.splice(if first { 0..0 } else { 2..2 }, [flag, spec]);
        tree.pack_with(&[], &args)
    };
    let each = || {
        let flags = ["--add-binary", "--add-file"];
        flags.map(|flag| [(flag, true), (flag, false)]).concat()
    };
    for (flag, first) in each() {
        let packed = pack(flag, &util, first);
        assert_eq!(packed, (true, false, String::new()), "{flag} {first}");
    }
    // The path that the loader opens can be a link beside the file.
    let real = tree.at("priv/libutil.so.1.0");
    std::fs::rename(&util, &real).unwrap();
    std::os::unix::fs::symlink("libutil.so.1.0", &util).unwrap();
    for (flag, first) in each() {
        let packed = pack(flag, &util, first);
        assert_eq!(packed, (true, false, String::new()), "{flag} {first}");
    }
    // Another file at that path refuses the copy, and the search for the library alone counts.
    tree.build("other.so", "", &shared);
    let spec = format!("{}:{util}", tree.at("other.so"));
    for (flag, first) in each() {
        let (private, glibcs, stderr) = pack(flag, &spec, first);
        assert_eq!((private, glibcs), (true, true), "{flag} {first}");
        let why = format!(
            "pack refuses what it finds (--add-file or --add-binary puts a file at {util})"
        );
        assert!(stderr.contains(&why), "{stderr}");
    }
}

// The other library needs the added one too, so its walk leads back to the added file.
#[test]
fn an_added_library_in_a_cycle_gets_the_copy_that_the_program_leads_it_to() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    // With an RPATH of its own to the other library, or only the program's.
    for own in [true, false] {
        let tree = PluginTree::new();
        let shared = ["-shared", "-fPIC"];
        let [plugin, other] = ["plugins/plugin.so", "deps/other.so"].map(|name| tree.at(name));
        let dirs = [tree.at("plugins"), tree.at("deps")];
        let rpath = format!("-Wl,--disable-new-dtags,-rpath,{}:{}", dirs[0], dirs[1]);
        let mut args = shared.to_vec();
        if own {
            args.push(&rpath);
        } else {
            let all = format!("{rpath}:{}", tree.at("priv"));
            tree.build("app", "int main(void) { return 0; }", &[&all]);
        }
        let needs = |soname, file| [&args[..], &[soname, file]].concat();
        let names = ["-Wl,-soname,plugin.so", "-Wl,-soname,other.so"];
        tree.build(
            "plugins/plugin.so",
            "",
            &[&shared[..], &names[..1]].concat(),
        );
        tree.build("deps/other.so", "", &needs(names[1], &plugin));
        tree.build_needer("plugins/plugin.so", "", &needs(names[0], &other));

        let copied = |args: &[&str]| {
            let packed = tree.pack_with(&[], args);
            assert_eq!(packed, (true, false, String::new()), "{own} {args:?}");
            for file in [&plugin, &other] {
                let staged = std::fs::read(format!("{}{file}", tree.at("rootfs"))).unwrap();
                assert_eq!(staged, std::fs::read(file).unwrap(), "{own} {args:?}");
            }
        };
        copied(&["--add-binary", &plugin]);
        for flag in ["--add-binary", "--add-file"] {
            copied(&["--add-binary", &plugin, flag, &other]);
            copied(&[flag, &other, "--add-binary", &plugin]);
        }
    }
}

// Programs that open a plugin, each with a library that needs the plugin back. What the loader of the
// host maps must be what it maps in the image.
impl PluginTree {
    // `app` opens `plugin` and prints its value and each object of the tree that is loaded.
    fn build_opener(&self, plugin: &str, args: &[&str]) {
        let code = format!(
            "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <link.h>\n#include <stdio.h>\n\
             #include <string.h>\n\
             static int show(struct dl_phdr_info *i, size_t size, void *data) {{\n\
             if (strstr(i->dlpi_name, \"{}\")) puts(i->dlpi_name);\n\
             return 0; }}\n\
             int main(void) {{\n\
             void *plugin = dlopen(\"{}\", RTLD_NOW);\n\
             if (!plugin) {{ puts(dlerror()); return 3; }}\n\
             printf(\"%d\\n\", ((int (*)(void))dlsym(plugin, \"plugin\"))());\n\
             return dl_iterate_phdr(show, 0); }}\n",
            self.at(""),
            self.at(plugin)
        );
        self.build("app", &code, &[&["-ldl"], args].concat());
    }

    // `plugin`, and `deps/libssx.so`, which needs it back. Only the plugin has a path to the other.
    fn build_cycle(&self, plugin: &str, code: &str, plugin_args: &[&str], back_args: &[&str]) {
        let shared = ["-shared", "-fPIC", "-Wl,--allow-shlib-undefined"];
        let own = [&shared[..], plugin_args].concat();
        self.build(plugin, "", &own);
        let back = "int ssx(void) { return 6; }";
        let soname = ["-Wl,-soname,libssx.so"];
        let args = [&shared[..], &soname, back_args].concat();
        self.build("deps/libssx.so", back, &args);
        let code = format!("int ssx(void); int plugin(void) {{ return ssx(); }} {code}");
        let (deps, rpath) = (self.at("deps/libssx.so"), self.rpath("deps"));
        self.build(plugin, &code, &[&own[..], &[&deps, &rpath]].concat());
    }

    fn rpath(&self, dir: &str) -> String {
        format!("-Wl,--disable-new-dtags,-rpath,{}", self.at(dir))
    }

    // Packs with `args`, and returns what the pack writes on stderr, with the warnings of its report.
    fn opens_as_on_the_host(&self, args: &[&str]) -> String {
        let app = self.at("app");
        let host = run(&mut Command::new(&app));
        assert!(host.status.success(), "{}", text(&host));
        let (_, _, said) = self.pack_with(&[], args);
        if chroot_available() {
            let rootfs = self.at("rootfs");
            std::fs::create_dir_all(format!("{rootfs}/proc")).unwrap();
            let image = run(&mut in_rootfs(Path::new(&rootfs), Path::new(&app)));
            assert_eq!(text(&image), text(&host), "{args:?}");
        } else {
            skip_required("no unprivileged user namespace for `unshare -r chroot`");
        }
        let dlopen = |line: &&str| !line.contains("binary references dlopen");
        said.split_inclusive('\n').filter(dlopen).collect()
    }
}

// TASK-985. glibc has loaded the plugin under its DT_SONAME, so it does not search for that name.
#[test]
fn an_added_library_answers_to_its_own_soname() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    // glibc has a library with the second name, which does not ship.
    for name in ["libssp.so", "libutil.so.1"] {
        let tree = PluginTree::new();
        let plugin = format!("plugins/{name}");
        let soname = format!("-Wl,-soname,{name}");
        let back = tree.at(&plugin);
        tree.build_opener(&plugin, &[]);
        for code in [String::new(), tree.names_a_loader()] {
            tree.build_cycle(&plugin, &code, &[&soname], &[&back]);
            let said = tree.opens_as_on_the_host(&["--add-binary", &back]);
            assert_eq!(said, "", "{name}");
            // A library that starts keeps what it had before.
            if code.is_empty() {
                std::fs::remove_file(format!("{}{back}", tree.at("rootfs"))).unwrap();
                assert!(!walk_contains(Path::new(&tree.at("rootfs")), name));
            }
        }
    }
}

// TASK-985. The image has the file at that place once, whichever file brings it.
#[test]
fn an_added_library_that_the_program_links_packs() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let (name, soname) = ("plugins/libssp.so.1", "-Wl,-soname,libssp.so.1");
    let (plugin, real) = (tree.at(name), tree.at("plugins/libssp.so.1.0"));
    tree.build_cycle(name, "", &[soname], &[&plugin]);
    let rpath = tree.rpath("plugins");
    tree.build_opener(name, &[&rpath, &plugin]);
    assert_eq!(tree.opens_as_on_the_host(&["--add-binary", &plugin]), "");
    // The name can be a link to the file.
    std::fs::rename(&plugin, &real).unwrap();
    std::os::unix::fs::symlink("libssp.so.1.0", &plugin).unwrap();
    for added in [&plugin, &real] {
        assert_eq!(tree.opens_as_on_the_host(&["--add-binary", added]), "");
        let staged = format!("{}{plugin}", tree.at("rootfs"));
        assert!(std::fs::symlink_metadata(staged).unwrap().is_symlink());
    }
    // The walk of another added library takes it as the program's, and finds the private copy.
    let needs = [&plugin, "-shared", "-fPIC", "-Wl,--allow-shlib-undefined"];
    tree.build_needer("other.so", "", &needs);
    let private = tree.rpath("priv");
    tree.build(
        "app",
        "int main(void) { return 0; }",
        &[&rpath, &private, &plugin],
    );
    let args = [
        "--add-binary",
        &plugin,
        "--add-binary",
        &tree.at("other.so"),
    ];
    let (private, glibcs, said) = tree.pack_with(&[], &args);
    assert_eq!((private, glibcs, said.as_str()), (true, false, ""));
    // Another file still takes no staged one's place.
    let spec = format!("{}:{real}", tree.at("priv/libutil.so.1"));
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o", &tree.at("other"), "--add-binary", &spec])
        .arg(tree.at("app"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("already in the image"), "{stderr}");
}

// TASK-985. A library with no DT_SONAME is needed by the path that the link step got.
#[test]
fn an_added_library_that_is_needed_by_its_path_packs() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    tree.build("q/libssq.so", "int ssq(void) { return 4; }", &shared);
    let (needed, plugin) = (tree.at("q/libssq.so"), tree.at("plugin.so"));
    let code = "int ssq(void); int plugin(void) { return ssq(); }";
    tree.build("plugin.so", code, &[&shared[..], &[&needed]].concat());
    tree.build_opener("plugin.so", &[]);
    for [first, last] in [[&needed, &plugin], [&plugin, &needed]] {
        let args = ["--add-binary", first, "--add-binary", last];
        assert_eq!(tree.opens_as_on_the_host(&args), "", "{args:?}");
    }
    // `--add-file` can bring it too. Only the program leads to the other library.
    let other = tree.at("own/libssr.so");
    let soname = "-Wl,-soname,libssr.so";
    let empty = [&shared[..], &[soname]].concat();
    tree.build("own/libssr.so", "", &empty);
    tree.build(
        "plugin.so",
        code,
        &[&shared[..], &[&needed, &other]].concat(),
    );
    tree.build_opener("plugin.so", &[&tree.rpath("own")]);
    let args = ["--add-binary", &plugin, "--add-file", &needed];
    assert_eq!(tree.opens_as_on_the_host(&args), "");
}

// TASK-985. A search finds the plugin at another path than the one where the image has it.
#[test]
fn an_added_library_is_found_again_at_each_path_that_leads_back_to_it() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let rpath = tree.rpath("plugins");
    let real = tree.at("plugins/plugin.so");
    // Through a link to its directory.
    std::fs::create_dir(tree.at("plugins")).unwrap();
    std::os::unix::fs::symlink("plugins", tree.at("link")).unwrap();
    let back = ["-L", &tree.at("plugins"), "-l:plugin.so", &rpath];
    tree.build_cycle("plugins/plugin.so", "", &[], &back);
    tree.build_opener("link/plugin.so", &[]);
    let linked = tree.at("link/plugin.so");
    assert_eq!(tree.opens_as_on_the_host(&["--add-binary", &linked]), "");
    // Another file there is the user's, so the loader maps both.
    tree.build("other.so", "", &["-shared", "-fPIC"]);
    let other = format!("{}:{real}", tree.at("other.so"));
    let args = ["--add-binary", &linked, "--add-file", &other];
    let (_, _, said) = tree.pack_with(&[], &args);
    let warning = format!(
        "warning: a library that {linked} loads needs it back from {real}, where the image holds \
         another file, so the loader can load both."
    );
    assert!(said.contains(&warning), "{said}");
    // A file of the same content too.
    std::fs::copy(&real, tree.at("copy.so")).unwrap();
    let copy = format!("{}:{real}", tree.at("copy.so"));
    let (_, _, said) = tree.pack_with(&[], &["--add-binary", &linked, "--add-file", &copy]);
    assert!(said.contains(&warning), "{said}");
    // The link cannot be made.
    std::os::unix::fs::symlink("/nowhere", tree.at("dangling")).unwrap();
    let dangling = format!("{}:{real}", tree.at("dangling"));
    let no_dir = format!("{}:{}", tree.at("other.so"), tree.at("plugins"));
    for file in [&dangling, &no_dir] {
        let mode = ["--symlinks", "preserve"];
        let args = [&mode[..], &["--add-binary", &linked, "--add-file", file]].concat();
        let (_, _, said) = tree.pack_with(&[], &args);
        let warning = format!(
            "warning: {} needs `plugin.so`. Another file or link is in the way of {real}, so {} \
             cannot open {linked}. Leave that one out, or give it another DST",
            tree.at("deps/libssx.so"),
            tree.at("app")
        );
        assert!(said.contains(&warning), "{said}");
        assert!(!said.contains("does not look for it"), "{said}");
    }
    // A link that leads to itself, where the directory must be.
    std::os::unix::fs::symlink("plugins", tree.at("loop")).unwrap();
    let looped = format!("{}:{}", tree.at("loop"), tree.at("plugins"));
    let mode = ["--symlinks", "preserve", "--add-binary", &linked];
    let (_, _, said) = tree.pack_with(&[], &[&mode[..], &["--add-file", &looped]].concat());
    let blocked = format!("Another file or link is in the way of {real}, so ");
    assert!(said.contains(&blocked), "{said}");
    assert!(!said.contains("does not look for it"), "{said}");
    // The other library names the path itself, which only this warning covers.
    tree.build_cycle("plugins/plugin.so", "", &[], &[&real]);
    let blocked = format!(
        "warning: a library that {linked} loads needs it back from {real}. Another file or link is in \
         the way of that path"
    );
    for file in [&no_dir, &dangling] {
        let args = [&mode[..], &["--add-file", file]].concat();
        let (_, _, said) = tree.pack_with(&[], &args);
        assert!(said.contains(&blocked), "{said}");
    }
    tree.build_cycle("plugins/plugin.so", "", &[], &back);
    // With a DT_SONAME the loader does not look there.
    tree.build_cycle("plugins/plugin.so", "", &["-Wl,-soname,plugin.so"], &back);
    let (_, _, said) = tree.pack_with(&[], &args);
    assert!(!said.contains("needs it back"), "{said}");

    // Through a link to the file.
    tree.build_cycle("plugins/plugin.so", "", &[], &back);
    let versioned = tree.at("plugins/plugin-1.so");
    std::fs::rename(&real, &versioned).unwrap();
    std::os::unix::fs::symlink("plugin-1.so", &real).unwrap();
    tree.build_opener("plugins/plugin-1.so", &[]);
    assert_eq!(tree.opens_as_on_the_host(&["--add-binary", &versioned]), "");
}

// TASK-1015. A program can open one library after another only if glibc's `dlopen` takes both, in the
// versions that are needed.
#[test]
fn an_added_library_packs_after_another_one_only_if_a_program_can_open_both() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC", "-Wl,--allow-shlib-undefined"];
    let named = "-Wl,-soname,libssone.so";
    let library = |name: &str, code: &str, more: &[&str]| {
        tree.build(name, code, &[&shared[..], more].concat());
        tree.at(name)
    };
    let code = "int ssone(void) { return 1; }";
    let needs = "int ssone(void); int ssuser(void) { return ssone(); }";
    let first = library("one.so", code, &[named]);
    let user = library("user.so", needs, &[&first]);
    let host = "#include <dlfcn.h>\n#include <stdio.h>\n\
                int main(int c, char **v) { for (int i = 1; i < c; i++)\n\
                if (!dlopen(v[i], RTLD_NOW)) { puts(dlerror()); return 9; }\n\
                return 0; }";
    tree.build("app", host, &["-ldl"]);
    // Whether the pack works, what must be open first, and whether glibc opens the files in `order`.
    let check = |added: &[&str], after: Option<&str>, order: &[&str]| {
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        let _ = std::fs::remove_dir_all(tree.at("rootfs"));
        pack.args(["pack", "-n", "-o", &tree.at("rootfs")]);
        for name in added {
            pack.args(["--add-binary", name]);
        }
        let out = run(pack.arg(tree.at("app")));
        let said = text(&out);
        let host = run(Command::new(tree.at("app")).args(order));
        assert_eq!(host.status.success(), after.is_some(), "{}", text(&host));
        assert_eq!(out.status.code(), Some(after.is_none().into()), "{said}");
        let only = after.map(|after| format!("can open it only after {after}, which brings"));
        let only = only.unwrap_or("unresolved dependencies: ".into());
        assert!(said.contains(&only), "{said}");
    };
    check(&[&first, &user], Some(&first), &[&first, &user]);
    // A static program with a DT_SONAME, and a library that must not be opened.
    let no_open = "-Wl,-z,nodlopen";
    let program = ["-pie", "-fPIE", "-nostdlib", "-Wl,--no-dynamic-linker"];
    let start = format!("{code} void _start(void) {{}}");
    tree.build("static", &start, &[&program[..], &[named]].concat());
    let program = tree.at("static");
    check(&[&program, &user], None, &[&program, &user]);
    let closed = library("closed.so", code, &[named, no_open]);
    check(&[&closed, &user], None, &[&closed, &user]);
    // glibc does not take such a library as one that an opened library needs either.
    let shut = library("deps/libssone.so", code, &[named, no_open]);
    let by = library("by.so", needs, &[&shut, &tree.rpath("deps")]);
    check(&[&by, &user], None, &[&by, &user]);
    // Nor as the one that waits.
    let waits = library("waits.so", needs, &[&first, no_open]);
    check(&[&first, &waits], None, &[&first, &waits]);

    // Two libraries of one name.
    let versioned = |name: &str, version: &str, more: &[&str]| {
        let map = tree.at(&format!("{name}.map"));
        std::fs::write(&map, format!("{version} {{ global: ssone; }};")).unwrap();
        let map = format!("-Wl,--version-script,{map}");
        library(name, code, &[&[named, &map], more].concat())
    };
    let deep = library("deep/libssdeep.so", "", &["-Wl,-soname,libssdeep.so"]);
    for family in ["GLIBCXX", "SSLIB"] {
        let old = versioned(
            "old.so",
            &format!("{family}_1.0"),
            &[&deep, &tree.rpath("deep")],
        );
        let new = versioned("new.so", &format!("{family}_9.9"), &[]);
        let user = library("user.so", needs, &[&new]);
        check(&[&old, &new, &user], Some(&new), &[&new, &user]);
        check(&[&user, &new, &old], Some(&new), &[&new, &user]);
        check(&[&old, &user], None, &[&old, &user]);
        // `old.so` also brings `libssdeep.so`. Opened first, it takes the name of `new.so`.
        let both = library("both.so", needs, &[&new, &deep]);
        let after = format!("{new} and {old}");
        check(&[&old, &new, &both], Some(&after), &[&new, &old, &both]);
        let both = library("both.so", needs, &[&deep, &new]);
        check(&[&old, &new, &both], None, &[&old, &new, &both]);
    }
}

// The search finds the added library in `own`, and the DST names it through a link, as `/lib` can be one.
#[test]
fn an_added_library_named_through_a_directory_link_is_the_one_that_another_needs() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    let code = "int ssy(void) { return 5; }";
    let soname = [&shared[..], &["-Wl,-soname,libssy.so"]].concat();
    tree.build("own/libssy.so", code, &soname);
    std::os::unix::fs::symlink("own", tree.at("link")).unwrap();
    let (lib, rpath) = (tree.at("own/libssy.so"), tree.rpath("own"));
    let args = [&shared[..], &[&lib, &rpath]].concat();
    let code = "int ssy(void); int plugin(void) { return ssy(); }";
    tree.build("plugin.so", code, &args);
    tree.build_opener("plugin.so", &[]);
    let (needed, plugin) = (tree.at("link/libssy.so"), tree.at("plugin.so"));
    let args = ["--add-binary", &needed, "--add-binary", &plugin];
    // The image has both paths, and the program can open the other one too.
    let app = tree.at("app");
    let twice = format!(
        "warning: the image has {lib} a second time at {needed}, which leads to the same file on the \
         host. So {app} can load both copies, by opening {needed}. For one copy, set the DST to {lib}, \
         and open the library there\n"
    );
    let warned = |args: &[&str]| tree.opens_as_on_the_host(args).trim_end().to_owned();
    assert_eq!(warned(&args), twice.trim_end());
    // As the warning says.
    let one = format!("{needed}:{lib}");
    assert_eq!(warned(&["--add-binary", &one, "--add-binary", &plugin]), "");
    // The loader also knows a hard link as the same file (TASK-1030).
    let hard = tree.at("hard/libssy.so");
    std::fs::create_dir(tree.at("hard")).unwrap();
    std::fs::hard_link(&lib, &hard).unwrap();
    let args_of = |added| ["--add-binary", added, "--add-binary", &*plugin];
    let twice_hard = twice.replace(&needed, &hard);
    let twice_hard =
        twice_hard.replace("set the DST", &format!("set the SRC to {lib} and the DST"));
    assert_eq!(warned(&args_of(&hard)), twice_hard.trim_end());
    let one = format!("{lib}:{lib}");
    assert_eq!(warned(&args_of(&one)), "");
    // Two hard links that the program needs under their own names: no `SRC` and `DST` give one copy.
    tree.build("two/libone.so", "int one(void) { return 0; }", &shared);
    std::fs::hard_link(tree.at("two/libone.so"), tree.at("two/libtwo.so")).unwrap();
    let main = "void *dlopen(const char *, int); int main(void) { return !dlopen(0, 1); }";
    let (dir, two) = (format!("-L{}", tree.at("two")), tree.rpath("two"));
    let needs = ["-Wl,--no-as-needed", &dir, "-lone", "-ltwo", "-ldl", &two];
    tree.build("app", main, &needs);
    for name in ["two/libone.so", "two/libtwo.so"] {
        let (_, _, said) = tree.pack_with(&[], &["--add-binary", &tree.at(name)]);
        assert!(!said.contains("a second time at"), "{name}: {said}");
        let both = ["two/libone.so", "two/libtwo.so"]
            .map(|lib| format!("{}{}", tree.at("rootfs"), tree.at(lib)));
        assert!(both.iter().all(|lib| Path::new(lib).exists()), "{both:?}");
    }
    tree.build_opener("plugin.so", &[]);
    // A copy is another file on the host too.
    std::fs::remove_file(&hard).unwrap();
    std::fs::copy(&lib, &hard).unwrap();
    assert_eq!(warned(&args_of(&hard)), "");
    // All that needs it finds it at the added path.
    let link = tree.rpath("link");
    tree.build("plugin.so", code, &[&shared[..], &[&lib, &link]].concat());
    assert_eq!(warned(&args), "");
    // A program that opens nothing.
    let main = "int ssy(void); int main(void) { return ssy(); }";
    tree.build("app", main, &[&lib, &rpath]);
    let (_, _, said) = tree.pack_with(&[], &["--add-binary", &needed]);
    assert_eq!(said, "");
    // One that loads it at its start.
    let open = "void *dlopen(const char *, int); int ssy(void);\
                int main(void) { dlopen(0, 1); return ssy(); }";
    tree.build("app", open, &[&lib, &rpath, "-ldl"]);
    let (_, _, said) = tree.pack_with(&[], &["--add-binary", &needed]);
    assert!(said.contains(twice.trim_end()), "{said}");
}

// TASK-1015. glibc does not search for a name that a library has which the program opened before.
#[test]
fn an_added_library_that_only_another_one_leads_to_a_library_packs_with_a_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let shared = ["-shared", "-fPIC"];
    let named = |name: &str| {
        [
            "-shared",
            "-fPIC",
            "-Wl,--allow-shlib-undefined",
            &format!("-Wl,-soname,{name}"),
        ]
        .map(str::to_owned)
    };
    let private = "-Wl,--enable-new-dtags,-rpath,".to_owned() + &tree.at("deps");
    // `one` loads `deps/libssdeep.so`, `two` needs `one`, and `three` needs `two` and what `one` loads.
    let deep = tree.at("deps/libssdeep.so");
    let own = named("libssdeep.so");
    let args = own.each_ref().map(String::as_str);
    tree.build("deps/libssdeep.so", "int ssdeep(void) { return 3; }", &args);
    let [first, second, third] = ["p/one.so", "p/two.so", "p/three.so"].map(|name| tree.at(name));
    let own = named("libssone.so");
    let args = [&own.each_ref().map(String::as_str)[..], &[&deep, &private]].concat();
    tree.build("p/one.so", "int ssone(void) { return 1; }", &args);
    let code = "int ssone(void); int sstwo(void) { return ssone(); }";
    let allow = "-Wl,--allow-shlib-undefined";
    let own = named("libsstwo.so");
    let args = [&own.each_ref().map(String::as_str)[..], &[&first]].concat();
    tree.build("p/two.so", code, &args);
    let code = "int sstwo(void); int ssdeep(void); int three(void) { return sstwo() + ssdeep(); }";
    let args = [&shared[..], &[&second, &deep, allow]].concat();
    tree.build("p/three.so", code, &args);
    let app = "#include <dlfcn.h>\n#include <stdio.h>\n\
               int main(int c, char **v) { void *h = 0; for (int i = 1; i < c; i++)\n\
               if (!(h = dlopen(v[i], RTLD_NOW))) { puts(dlerror()); return 9; }\n\
               return ((int (*)(void))dlsym(h, \"three\"))(); }";
    tree.build("app", app, &["-ldl"]);
    let app = tree.at("app");
    let host = run(Command::new(&app).args([&first, &second, &third]));
    assert_eq!(host.status.code(), Some(4), "{}", text(&host));

    let runs = chroot_available();
    if !runs {
        skip_required("no unprivileged user namespace for `unshare -r chroot`");
    }
    let check = |specs: [&str; 3], opened: [&str; 3]| {
        let args = specs.map(|spec| ["--add-binary", spec]).concat();
        let (_, _, said) = tree.pack_with(&[], &args);
        let said: Vec<_> = said.lines().filter(|l| !l.contains("dlopen")).collect();
        let warning = |of: &str, name: &str, after: &str| {
            format!(
                "warning: {of} needs {name}, which no search finds. A program can open it only after \
                 {after}, which brings that"
            )
        };
        let both = format!("{first} and {second}");
        let mut want = [
            warning(&second, "`libssone.so`", &first),
            warning(&third, "`libsstwo.so`, `libssdeep.so`", &both),
        ];
        let mut said = said;
        said.sort_unstable();
        want.sort_unstable();
        assert_eq!(said, want);
        if runs {
            let rootfs = tree.at("rootfs");
            std::fs::create_dir_all(format!("{rootfs}/proc")).unwrap();
            let mut image = in_rootfs(Path::new(&rootfs), Path::new(&app));
            let image = run(image.args(opened));
            assert_eq!(image.status.code(), Some(4), "{}", text(&image));
        }
    };
    check([&first, &second, &third], [&first, &second, &third]);
    check([&third, &second, &first], [&first, &second, &third]);
    // At other places too.
    let moved = [&first, &second, &third].map(|at| format!("{at}:/moved/{}", &at[at.len() - 6..]));
    let at = moved.each_ref().map(|spec| spec.split_once(':').unwrap().1);
    check(moved.each_ref().map(String::as_str), at);
    assert!(!Path::new(&format!("{}{first}", tree.at("rootfs"))).exists());

    // Nothing brings it, or each one needs the other first.
    let fails = |added: &[&str], missing: &str| {
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.args(["pack", "-n", "-o", &tree.at("fails")]);
        for name in added {
            pack.args(["--add-binary", name]);
        }
        let out = run(pack.arg(&app));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(missing), "{stderr}");
    };
    fails(&[&second], "unresolved dependencies: \"libssone.so\"");
    let own = named("libssone.so");
    let args = [&own.each_ref().map(String::as_str)[..], &[&second]].concat();
    tree.build("p/one.so", "int ssone(void) { return 1; }", &args);
    fails(&[&first, &second], "unresolved dependencies: ");
}

// Alone it finds glibc's libm, and the program leads it to one without the symbol versions.
#[test]
fn an_added_library_led_to_a_copy_without_its_versions_packs_with_a_warning() {
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let tree = PluginTree::new();
    let code = "double cos(double); double plugin(double x) { return cos(x); }";
    let shared = ["-shared", "-fPIC", "-fno-builtin", "-lm"];
    tree.build("plugin.so", code, &shared);
    let code = format!("{code} {}", tree.names_a_loader());
    tree.build("both.so", &code, &shared);
    std::fs::write(tree.at("own.map"), "OWN_1 { global: cos; };").unwrap();
    let map = format!("-Wl,--version-script,{}", tree.at("own.map"));
    let private = "priv/libm.so.6";
    let shared = ["-shared", "-fPIC", "-fno-builtin", "-Wl,-soname,libm.so.6"];
    let shared = [&shared[..], &[&map]].concat();
    tree.build(private, "double cos(double x) { return x; }", &shared);
    for name in ["plugin.so", "both.so"] {
        let (_, _, stderr) = tree.pack(&[name]);
        let start = format!(
            "warning: when a program in the image opens {}, the loader can fail to load a library \
             that it needs: it finds a library without a symbol version that is needed.",
            tree.at(name)
        );
        assert!(stderr.starts_with(&start), "{stderr}");
        let rootfs = tree.at("rootfs");
        assert!(!Path::new(&format!("{rootfs}{}", tree.at(private))).exists());
        assert!(walk_contains(Path::new(&rootfs), "libm.so.6"));
    }

    // If glibc's lacks the version too, one warning says it.
    let code = "double cos(double x) { return x; }";
    std::fs::write(tree.at("own.map"), "GLIBC_2.99 { global: cos; };").unwrap();
    tree.build("new/libm.so.6", code, &shared);
    let new = tree.at("new/libm.so.6");
    let code = "double cos(double); double plugin(double x) { return cos(x); }";
    tree.build(
        "plugin.so",
        code,
        &["-shared", "-fPIC", "-fno-builtin", &new],
    );
    let (_, _, stderr) = tree.pack(&["plugin.so"]);
    let start = format!("warning: {} needs GLIBC_2.99", tree.at("plugin.so"));
    assert!(stderr.starts_with(&start), "{stderr}");
    assert_eq!(stderr.matches("warning: ").count(), 1, "{stderr}");
    let private = format!("{}{}", tree.at("rootfs"), tree.at(private));
    assert!(!Path::new(&private).exists());
}

#[test]
fn add_binary_stages_the_added_elf_with_its_libraries() {
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bash = Path::new("/usr/bin/bash");
    if !bash.exists() {
        skip_required("no /usr/bin/bash to add");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        add_binaries: vec![AddFile::parse("/usr/bin/bash:/bin/bash").unwrap()],
        ..Default::default()
    };
    scratchsmith::pack::stage_only(fixture, &out, &opts).expect("stage with --add-binary");
    assert!(out.join("bin/bash").is_file(), "bash not staged");
    // Every library bash needs is in the tree, at the path it was resolved to.
    let theirs = resolve(bash, &Sysroot::new("/")).unwrap();
    assert!(!theirs.libs.is_empty(), "bash resolved no libraries");
    for lib in &theirs.libs {
        let image = out.join(lib.path.strip_prefix("/").unwrap());
        assert!(image.exists(), "{} not staged", lib.path.display());
    }
    // Without the flag, bash's own libraries (libtinfo on Debian and Ubuntu) do not ship.
    let bare = tmp.path().join("bare");
    scratchsmith::pack::stage_only(fixture, &bare, &PackOptions::default()).unwrap();
    let id_libs = resolve(fixture, &Sysroot::new("/")).unwrap().libs;
    for lib in theirs.libs.iter().filter(|l| !id_libs.contains(l)) {
        assert!(!bare.join(lib.path.strip_prefix("/").unwrap()).exists());
    }
}

#[test]
fn add_binary_refuses_a_file_that_is_not_an_elf() {
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let script = tmp.path().join("run.sh");
    std::fs::write(&script, b"#!/bin/sh\necho hi\n").unwrap();
    let opts = PackOptions {
        add_binaries: vec![AddFile {
            src: script.clone(),
            dst: "/run.sh".into(),
            bare: false,
        }],
        ..Default::default()
    };
    let err =
        scratchsmith::pack::stage_only(fixture, &tmp.path().join("rootfs"), &opts).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("is not an ELF file: add it with --add-file"),
        "{err}"
    );

    // A mistyped path is not told to use --add-file.
    let opts = PackOptions {
        add_binaries: vec![AddFile {
            src: tmp.path().join("missing"),
            dst: "/missing".into(),
            bare: false,
        }],
        ..Default::default()
    };
    let err =
        scratchsmith::pack::stage_only(fixture, &tmp.path().join("rootfs2"), &opts).unwrap_err();
    let err = format!("{err:#}");
    assert!(!err.contains("--add-file"), "{err}");
}

#[test]
fn add_binary_copies_a_symlinked_program_whatever_symlinks_says() {
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let link = tmp.path().join("my-id");
    std::os::unix::fs::symlink(fixture, &link).unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        add_binaries: vec![AddFile {
            src: link,
            dst: "/bin/my-id".into(),
            bare: false,
        }],
        symlinks: scratchsmith::stager::SymlinkMode::Preserve,
        ..Default::default()
    };
    scratchsmith::pack::stage_only(fixture, &out, &opts).expect("stage with a linked --add-binary");
    let meta = std::fs::symlink_metadata(out.join("bin/my-id")).unwrap();
    assert!(meta.is_file(), "the added program is a file, not a link");
}

#[test]
fn add_file_copies_host_files_into_the_rootfs() {
    // The -n -o path needs no Docker: --add-file copies land beside the staged libs.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let packed = fixture.to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("app.conf");
    std::fs::write(&src, b"threads = 4").unwrap();
    let out = tmp.path().join("rootfs");

    let relocated = format!("{}:/etc/app/app.conf", src.display());
    // A bare SRC is its own destination, so this one mirrors its host path.
    let mirrored = src.display().to_string();
    let staged = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            out.to_str().unwrap(),
            "--add-file",
            relocated.as_str(),
            "--add-file",
            mirrored.as_str(),
            packed,
        ])
        .output()
        .unwrap();
    assert!(
        staged.status.success(),
        "--add-file pack failed: {}",
        String::from_utf8_lossy(&staged.stderr)
    );
    assert_eq!(
        std::fs::read(out.join("etc/app/app.conf")).unwrap(),
        b"threads = 4",
        "SRC:DST did not land at DST"
    );
    assert!(
        out.join(src.strip_prefix("/").unwrap()).exists(),
        "a bare SRC did not mirror its host path"
    );

    // A directory is refused by name rather than silently skipped — the image would
    // otherwise ship without what the user asked for.
    let dir_spec = format!("{}:/etc", tmp.path().display());
    let refused = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            tmp.path().join("rootfs-dir").to_str().unwrap(),
            "--add-file",
            dir_spec.as_str(),
            packed,
        ])
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "--add-file of a directory must fail"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("is a directory"), "{stderr}");
}

#[test]
fn symlinks_preserve_puts_the_named_binary_path_back() {
    // Packing a symlinked binary stages the REAL file and, by default, nothing else: the
    // path the user typed is gone from the image. --symlinks puts it back as a link.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real/id-real");
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::copy(fixture, &real).unwrap();
    let link = tmp.path().join("bin/id-link");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("../real/id-real", &link).unwrap();

    let pack = |mode: Option<&str>, out: &Path| {
        let mut args = vec!["pack", "-n", "-o", out.to_str().unwrap()];
        if let Some(m) = mode {
            args.push("--symlinks");
            args.push(m);
        }
        args.push(link.to_str().unwrap());
        let done = Command::new(bin).args(&args).output().unwrap();
        assert!(
            done.status.success(),
            "pack failed: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    };

    // Default: the real file only, exactly as every release before this one packed it.
    let flat = tmp.path().join("flat");
    pack(None, &flat);
    let named = flat.join(link.strip_prefix("/").unwrap());
    assert!(
        flat.join(real.strip_prefix("/").unwrap()).exists(),
        "the real binary must always be staged"
    );
    assert!(
        named.symlink_metadata().is_err(),
        "copy-all must not create the named path"
    );

    // preserve: the named path is back, as a link, and its target is the staged real file.
    let kept = tmp.path().join("kept");
    pack(Some("preserve"), &kept);
    let named = kept.join(link.strip_prefix("/").unwrap());
    let md = named
        .symlink_metadata()
        .expect("preserve must create the named path");
    assert!(md.file_type().is_symlink(), "the named path must be a link");
    // The value must be RELATIVE. An absolute one resolves against the host root, so
    // `named.exists()` alone would pass on the host file whether or not the staged copy is
    // there, which measures nothing. Resolve it by hand inside the staging tree instead.
    let value = std::fs::read_link(&named).unwrap();
    assert!(
        value.is_relative(),
        "the link value must be relative, got {}",
        value.display()
    );
    let staged_real = kept.join(real.strip_prefix("/").unwrap());
    assert_eq!(
        named.parent().unwrap().join(&value).canonicalize().unwrap(),
        staged_real.canonicalize().unwrap(),
        "the link must resolve to the staged binary, not to the host one"
    );
}

// TASK-947: `/etc/a` leads to `/opt/g`, and by the text of its value to `/etc/g`, which is not there.
// 2.7.7 skipped it, so a program could take a path below it, where `/opt/g` has a file. That pack must
// not fail.
#[test]
fn a_link_that_skip_unsafe_now_keeps_does_not_fail_a_pack_with_a_program_below_it() {
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name).display().to_string();
    std::fs::write(at("f"), "f").unwrap();
    std::os::unix::fs::symlink("../opt/x", at("d")).unwrap();
    std::os::unix::fs::symlink("d/../g", at("a")).unwrap();
    for (program, linked) in [("/srv/f", true), ("/etc/a/f", false)] {
        let out = tmp.path().join(format!("out-{linked}"));
        let done = Command::new(bin)
            .args(["pack", "--packages=none", "--symlinks=skip-unsafe", "-n"])
            .args(["-o", out.to_str().unwrap()])
            .args(["--add-file", &format!("{}:/opt/x/y", at("f"))])
            .args(["--add-file", &format!("{}:/opt/g/f", at("f"))])
            .args(["--add-file", &format!("{}:/etc/d", at("d"))])
            .args(["--add-file", &format!("{}:/etc/a", at("a"))])
            .args(["--add-binary", &format!("{}:{program}", fixture.display())])
            .arg(fixture)
            .output()
            .unwrap();
        assert!(done.status.success(), "{}", text(&done));
        assert_eq!(out.join("etc/a").is_symlink(), linked, "{program}");
        let warned = text(&done).contains("cannot keep /etc/a as a symlink to d/../g");
        assert_eq!(warned, !linked, "{}", text(&done));
    }
}

#[test]
fn a_dotdot_binary_path_packs_in_every_symlinks_mode() {
    // `pack ../app` from a sibling directory: the `..` must not reach the image path. It
    // failed with "File exists" in every mode but copy-all, because the link for the name
    // landed on the staged binary itself.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let real = root.join("app");
    std::fs::copy(fixture, &real).unwrap();
    std::fs::create_dir_all(root.join("build")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    let link = root.join("bin/link");
    std::os::unix::fs::symlink("../app", &link).unwrap();

    for mode in ["copy-all", "preserve", "copy-unsafe", "skip-unsafe"] {
        for (arg, tag) in [("../app", "plain"), ("../bin/link", "link")] {
            let out = root.join(format!("out-{mode}-{tag}"));
            let done = Command::new(bin)
                .current_dir(root.join("build"))
                .args([
                    "pack",
                    "-n",
                    "-o",
                    out.to_str().unwrap(),
                    "--symlinks",
                    mode,
                    arg,
                ])
                .output()
                .unwrap();
            assert!(
                done.status.success(),
                "{mode} {arg}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
            let staged_real = out.join(real.strip_prefix("/").unwrap());
            assert!(
                staged_real.is_file(),
                "{mode} {arg}: the real binary is staged"
            );
            if tag == "plain" {
                continue;
            }
            // The name the user gave comes back as a link, outside copy-all, and its
            // relative value resolves to the staged binary, not past it.
            let named = out.join(link.strip_prefix("/").unwrap());
            if mode == "copy-all" {
                assert!(named.symlink_metadata().is_err(), "{mode}: no named link");
                continue;
            }
            let value = std::fs::read_link(&named).unwrap();
            assert_eq!(value, Path::new("../app"), "{mode}");
            assert_eq!(
                named.parent().unwrap().join(&value).canonicalize().unwrap(),
                staged_real.canonicalize().unwrap(),
                "{mode}: the link must resolve to the staged binary"
            );
        }
    }
}

#[test]
fn the_report_names_the_loader_the_image_carries() {
    // The loader's path is chosen by the binary's PT_INTERP, not by scratchsmith, so a pack
    // that does not name it leaves the one host-dependent path in the image unrecorded.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            tmp.path().join("rootfs").to_str().unwrap(),
            "--format",
            "json",
            fixture.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let interp = report["interpreter"]
        .as_str()
        .expect("a dynamic binary must report its loader");
    // The reported path must be the one actually staged, not a guess.
    assert!(
        tmp.path()
            .join("rootfs")
            .join(interp.trim_start_matches('/'))
            .exists(),
        "the reported loader {interp} is not in the staged rootfs"
    );
}

// Pick a locale this host can actually stage: one already built as a directory, else one
// localedef can compile from /usr/share/i18n. Both are absent on a minimal container, and a
// host that cannot supply locale data cannot prove anything about staging it.
fn stageable_locale() -> Option<String> {
    let root = Path::new("/usr/lib/locale");
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                return Some(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    let have_localedef = ["/usr/bin/localedef", "/bin/localedef"]
        .iter()
        .any(|p| Path::new(p).exists());
    (have_localedef && Path::new("/usr/share/i18n/locales/en_US").exists())
        .then(|| "en_US.UTF-8".to_string())
}

#[test]
fn locale_stages_one_locale_and_never_the_archive() {
    // The -n -o path needs no Docker. Whichever source the host offers, the locale must land
    // under /usr/lib/locale, and the host's locale-archive must stay out of the image.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let Some(locale) = stageable_locale() else {
        skip_optional("host has no locale directory and no localedef sources");
        return;
    };
    let packed = fixture.to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");

    let staged = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            out.to_str().unwrap(),
            "--locale",
            locale.as_str(),
            packed,
        ])
        .output()
        .unwrap();
    assert!(
        staged.status.success(),
        "--locale pack failed: {}",
        String::from_utf8_lossy(&staged.stderr)
    );
    let dir = out.join("usr/lib/locale").join(&locale);
    assert!(dir.join("LC_CTYPE").exists(), "{locale} has no LC_CTYPE");
    // Count the entries rather than name the archive: "no locale-archive" holds by
    // construction today, so asserting only its absence cannot fail. One entry for one
    // requested locale catches a later change that copies the whole /usr/lib/locale root,
    // archive or not.
    let entries: Vec<_> = std::fs::read_dir(out.join("usr/lib/locale"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "one --locale must stage exactly one entry, got {entries:?}"
    );
    assert_eq!(entries[0].to_string_lossy(), locale);
    // Nothing selects the locale, so the pack says so rather than shipping a silent no-op.
    let text = String::from_utf8_lossy(&staged.stdout);
    assert!(text.contains("LANG"), "no LANG warning in: {text}");

    // A locale name is a directory name, never a path out of the staging root.
    let refused = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            tmp.path().join("rootfs-escape").to_str().unwrap(),
            "--locale",
            "../../etc",
            packed,
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success(), "--locale with a path must fail");
}

// TASK-1161. glibc needs data for `C.UTF-8` too, also in a pack without `--locale`.
#[test]
fn an_env_that_selects_c_utf8_without_its_data_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("LC_CTYPE");
    std::fs::write(&data, "x").unwrap();
    let add = format!("{}:/usr/lib/locale/C.utf8/LC_CTYPE", data.display());
    for (more, warns) in [(&[][..], true), (&["--add-file", &add], false)] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "-o"])
            .arg(tmp.path().join(format!("rootfs-{warns}")))
            .args(["--env", "LANG=C.UTF-8"])
            .args(more)
            .arg("/usr/bin/id")
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(0), "{said}");
        // The name that `--locale` finds the data of this host by.
        let short = Path::new("/usr/lib/locale/C.utf8").exists();
        let told = format!(
            "the image selects C.UTF-8, which the pack did not stage, so glibc falls back to the C \
             locale there. Add --locale {}",
            if short { "C.utf8" } else { "C.UTF-8" }
        );
        assert_eq!(said.contains(&told), warns, "{said}");
    }
}

#[test]
fn init_wraps_the_entrypoint_with_tini_and_still_runs() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    if !Path::new("/usr/bin/tini").exists() {
        skip_optional("no tini");
        return;
    }
    let _g = docker_lock();
    let (_own, bin) = own_name(Path::new(env!("CARGO_BIN_EXE_scratchsmith")));
    let opts = PackOptions {
        extras: RuntimeExtras {
            init: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let tag = scratchsmith::pack::run(&bin, &opts)
        .expect("pack --init")
        .tag
        .unwrap();

    // Entrypoint is wrapped so tini is pid 1.
    let ep = Command::new("docker")
        .args(["inspect", "--format", "{{json .Config.Entrypoint}}", &tag])
        .output()
        .unwrap();
    let ep = String::from_utf8_lossy(&ep.stdout);
    assert!(ep.contains("/tini"), "entrypoint not wrapped: {ep}");

    // And the wrapped binary still runs under tini.
    let run = Command::new("docker")
        .args(["run", "--rm", &tag, "--version"])
        .output()
        .unwrap();
    assert!(run.status.success(), "tini-wrapped run failed: {run:?}");
    assert!(String::from_utf8_lossy(&run.stdout).contains("scratchsmith"));
}

// TASK-706. The root has only a dynamic tini, so its loader and libc come with it.
#[test]
fn a_static_program_starts_under_a_dynamic_tini() {
    if !docker_available() {
        return skip_required("no Docker daemon");
    }
    if !static_cc_available() {
        return skip_required("no C compiler with a static libc");
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let (prog, tini) = (base.join("prog"), root.join("usr/bin/tini"));
    let compile = |name: &str, code: &str, args: &[&str], out: &Path| {
        let source = base.join(name);
        std::fs::write(&source, code).unwrap();
        let files = ["-o", out.to_str().unwrap(), source.to_str().unwrap()];
        cc(&[args, &files].concat());
    };
    std::fs::create_dir_all(tini.parent().unwrap()).unwrap();
    compile("prog.c", "int main(void){return 7;}", &["-static"], &prog);
    // As tini does, it runs the arguments after `--`.
    let code = "#include <unistd.h>\nint main(int c,char**v){(void)c;return execv(v[2],v+2);}";
    compile("tini.c", code, &[], &tini);
    let sysroot = scratchsmith::resolver::Sysroot::new("/");
    let needs = scratchsmith::resolver::resolve(&tini, &sysroot).unwrap();
    let loader = needs.interpreter.iter().map(|loader| &loader.image_path);
    for path in loader.chain(needs.libs.iter().map(|lib| &lib.path)) {
        let at = root.join(path.strip_prefix("/").unwrap());
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::copy(path, at).unwrap();
    }

    let _g = docker_lock();
    let (_own, prog) = own_name(&prog);
    let opts = PackOptions {
        extras: RuntimeExtras {
            init: true,
            ..Default::default()
        },
        sysroot: scratchsmith::resolver::Root::new(&root),
        ..Default::default()
    };
    let packed = scratchsmith::pack::run(&prog, &opts).expect("pack --init");
    let run = Command::new("docker")
        .args(["run", "--rm", &packed.tag.unwrap()])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(7), "{}", text(&run));
}

#[test]
fn a_tmp_image_lets_the_default_user_create_a_file_in_tmp() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    // touch is a dynamic glibc binary on every host that runs these tests, and it writes the
    // file itself: a scratch image has no shell to do it.
    let touch = Path::new("/usr/bin/touch");
    if !touch.exists() {
        skip_required("no /usr/bin/touch to pack");
        return;
    }
    let _g = docker_lock();
    let (_own, touch) = own_name(touch);
    let touch_in_tmp = |tmp: bool| {
        let opts = PackOptions {
            extras: RuntimeExtras {
                tmp,
                ..Default::default()
            },
            ..Default::default()
        };
        let tag = scratchsmith::pack::run(&touch, &opts)
            .expect("pack touch")
            .tag
            .unwrap();
        let _image = DockerCleanup::image(&tag);
        // No --tmpfs and no --user: the image's own /tmp, as the default non-root user.
        let run = Command::new("docker")
            .args(["run", "--rm", &tag, "/tmp/ok"])
            .output()
            .unwrap();
        run
    };
    let with = touch_in_tmp(true);
    assert!(with.status.success(), "touch /tmp/ok with --tmp: {with:?}");
    let without = touch_in_tmp(false);
    assert!(
        !without.status.success(),
        "a scratch image with no --tmp has no /tmp: {without:?}"
    );
}

#[test]
fn an_added_bash_runs_in_the_image_with_no_include() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !Path::new("/usr/bin/bash").exists() {
        skip_required("no /usr/bin/bash to add");
        return;
    }
    let _g = docker_lock();
    let (_own, fixture) = own_name(fixture);
    let opts = PackOptions {
        add_binaries: vec![AddFile::parse("/usr/bin/bash:/bin/bash").unwrap()],
        ..Default::default()
    };
    let tag = scratchsmith::pack::run(&fixture, &opts)
        .expect("pack id with bash added")
        .tag
        .unwrap();
    let run = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "/bin/bash",
            &tag,
            "-c",
            "echo ok",
        ])
        .output()
        .unwrap();
    assert!(run.status.success(), "bash -c in the image: {run:?}");
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "ok");
}

#[test]
fn init_without_tini_fails_clearly() {
    // Only meaningful where tini is absent; --init must fail loud, not silently skip.
    if find_tini_exists() {
        skip_optional("tini is installed");
        return;
    }
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let opts = PackOptions {
        extras: RuntimeExtras {
            init: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let err = scratchsmith::pack::stage_only(bin, &out, &opts).unwrap_err();
    assert!(
        err.to_string()
            .contains("--init: tini not found; install tini"),
        "got: {err}"
    );
}

#[test]
fn stage_only_writes_a_rootfs_without_docker() {
    // The -n -o path needs no Docker: it just stages the tree to a directory.
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let report =
        scratchsmith::pack::stage_only(bin, &out, &PackOptions::default()).expect("stage-only");

    // Binary at its entrypoint path, the loader, the cache, and the includes.
    assert!(out
        .join(
            std::path::Path::new(&report.entrypoint)
                .strip_prefix("/")
                .unwrap()
        )
        .exists());
    assert!(out.join("etc/ld.so.cache").exists(), "cache missing");
    assert!(out.join("etc/nsswitch.conf").exists(), "nsswitch missing");
    assert!(out.join("etc/passwd").exists(), "passwd missing");
    assert!(
        out.join("lib64").exists() || out.join("lib").exists(),
        "no loader dir"
    );
}

#[test]
fn packs_a_binary_that_runs_in_docker() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let (_own, bin) = own_name(Path::new(env!("CARGO_BIN_EXE_scratchsmith")));
    let tag = scratchsmith::pack::run(&bin, &PackOptions::default())
        .expect("pack should succeed")
        .tag
        .unwrap();

    let run = Command::new("docker")
        .args(["run", "--rm", &tag, "--version"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success(), "container run failed: {run:?}");
    assert!(stdout.contains("scratchsmith"), "got: {stdout}");

    // FROM scratch: no shell, so an sh entrypoint must fail.
    let shell = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "/bin/sh",
            &tag,
            "-c",
            "echo hi",
        ])
        .output()
        .unwrap();
    assert!(!shell.status.success(), "scratch image must have no shell");
}

#[test]
fn index_in_a_container_with_no_ca_store_uses_the_bundled_roots() {
    // The real thing, not a simulation: scratchsmith packs itself, and the packed image has
    // no CA trust store and no SSL_CERT_FILE, like the published FROM scratch image. `index`
    // there used to fail before it reached the registry. It must now build its clients on
    // the roots compiled into the binary, say so, and go on to the network.
    //
    // `--network none` keeps it hermetic: the registry is a closed local port, so getting
    // as far as "pulling the manifest" is the proof that the clients were built.
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let (_own, bin) = own_name(Path::new(env!("CARGO_BIN_EXE_scratchsmith")));
    let tag = scratchsmith::pack::run(&bin, &PackOptions::default())
        .expect("pack should succeed")
        .tag
        .unwrap();

    let run = Command::new("docker")
        .args(["run", "--rm", "--network", "none", "--read-only", &tag])
        .args(["index", "127.0.0.1:1/x/y:1", "127.0.0.1:1/x/y:1-amd64"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(
        run.status.code(),
        Some(1),
        "the closed port is a plain failure: {stderr}"
    );
    assert!(!stderr.contains("panicked"), "must not panic: {stderr}");
    assert!(
        stderr.contains("warning: the system CA trust store could not be used")
            && stderr.contains("Mozilla root certificates bundled with scratchsmith"),
        "the fallback must be announced: {stderr}"
    );
    assert!(
        stderr.contains("pulling the manifest for 127.0.0.1:1/x/y:1-amd64"),
        "the command must get past client construction to the registry: {stderr}"
    );
}

// A Fedora image, pinned by digest, for the rpm half of `--packages`. Docker Hub and not
// quay.io: quay.io removed the manifest behind its moving tag within two days of the tag
// moving on, and the pin to it then failed with "manifest unknown". Docker Hub is expected
// to keep an old digest of an official image.
//
// Docker pulls by the digest and ignores the tag. The tag is there for a reader, and for the
// Renovate regex manager in the shared `scratchsmith.json` preset, which moves this pin.
//
// This is Fedora 44 with rpm 6.0.2, and the script below depends on more than the pull: the
// sqlite database at usr/lib/sysimage/rpm/rpmdb.sqlite, the `pkg:rpm/fedora/` purl prefix,
// and a `ca-certificates` package in the base image. A move to a release that changes one
// of those fails in an assertion, not in the pull.
const FEDORA: &str =
    "docker.io/library/fedora:46@sha256:78bb31de333664aa76c4bf54306791cd294c0bd4fbcfc4346e2286261de544c4";

// Under `cargo llvm-cov` every process that runs the test binary writes a profile to the
// path in LLVM_PROFILE_FILE. A container inherits neither the variable nor the
// directory, so the rpm code would run here and count as never run. Hand both over, and
// run as the current user so the profiles are not left root-owned in the target dir.
fn hand_over_the_coverage_profile(docker: &mut Command) {
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        let profile = std::path::PathBuf::from(profile);
        if let Some(dir) = profile.parent().filter(|d| d.is_absolute() && d.is_dir()) {
            let id = |flag: &str| {
                let out = Command::new("id").arg(flag).output().expect("run id");
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            };
            docker
                .args(["--user", &format!("{}:{}", id("-u"), id("-g"))])
                .args(["-v", &format!("{0}:{0}", dir.display())])
                .args(["-e", &format!("LLVM_PROFILE_FILE={}", profile.display())]);
        }
    }
}

#[test]
fn packages_on_an_rpm_host_fill_the_report_the_sbom_and_the_image() {
    // The build host of this suite is Debian-based, so the rpm path runs where rpm is real:
    // the test binary is mounted into a Fedora container and packs Fedora's own /usr/bin/id.
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    // syft is one static file, so the host's copy runs in the container as it is.
    let syft = Command::new("sh")
        .args(["-c", "readlink -f \"$(command -v syft)\""])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|p| !p.is_empty());
    let Some(syft) = syft else {
        skip_required("no syft to generate the SBOM");
        return;
    };
    // Each step prints one marked line; the assertions below read them.
    let script = r#"
set -eu
cd /tmp
host_before="$(rpm -qa | sort | sha256sum)"
scratchsmith pack -n -o report --format json /usr/bin/id > report.json
echo "REPORT $(tr -d ' \n' < report.json | grep -o '"name":"glibc","version":"[^"]*","arch":"[^"]*","source":"glibc","type":"rpm"' | head -1)"
scratchsmith pack -n -o sbom --packages report,sbom --sbom --sbom-file /tmp/sbom.json /usr/bin/id > /dev/null
echo "SBOM $(grep -o 'pkg:rpm/fedora/glibc@[^"?]*' sbom.json | head -1)"
echo "SBOM_LEFT $(find sbom -name 'rpmdb*' | wc -l) $(test -e sbom/etc/os-release && echo os-release || echo none)"
scratchsmith pack -n -o image --packages image --ca-certs /usr/bin/id > /dev/null
scratchsmith pack -n -o again --packages image --ca-certs /usr/bin/id > /dev/null
echo "IMAGE_FILES $(cd image && find . -path '*rpm*' -type f | sort | tr '\n' ' ')"
echo "IMAGE_DB $(rpm --root /tmp/image -qa --qf '%{NAME}\n' | sort | tr '\n' ' ')"
echo "IMAGE_DUPLICATES $(rpm --root /tmp/image -qa --qf '%{NAME}\n' | sort | uniq -d | wc -l)"
echo "SAME_BYTES $(sha256sum image/usr/lib/sysimage/rpm/rpmdb.sqlite again/usr/lib/sysimage/rpm/rpmdb.sqlite | cut -d' ' -f1 | sort -u | wc -l)"
echo "HOST_SAME $([ "$host_before" = "$(rpm -qa | sort | sha256sum)" ] && echo yes || echo no)"
mkdir -p mine && echo mine > mine/db
scratchsmith pack -n -o owners --format json --packages report --add-file /usr/bin/id:/x/a --add-file /usr/bin/id:/x/b --add-file /tmp/mine/db:/x/mine /usr/bin/id > owners.json
echo "OWNERS $(tr -d ' \n' < owners.json | grep -o '"name":"coreutils"[^]]*]' | grep -o '"files":.*')"
echo "UNOWNED $(grep -c '/x/mine' owners.json || true)"
if scratchsmith pack -n -o clash --packages image --add-file /tmp/mine/db:/usr/lib/sysimage/rpm/rpmdb.sqlite /usr/bin/id > /dev/null 2> clash.err; then echo "CLASH packed"; else echo "CLASH refused $(grep -c -- '--add-file' clash.err)"; fi
"#;
    let mut docker = Command::new("docker");
    docker
        .args(["run", "--rm"])
        .args(["-v", &format!("{bin}:/usr/local/bin/scratchsmith:ro")])
        .args(["-v", &format!("{syft}:/usr/local/bin/syft:ro")]);
    hand_over_the_coverage_profile(&mut docker);
    let out = docker
        .args([FEDORA, "bash", "-c", script])
        .output()
        .expect("run the Fedora container");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let line = |tag: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(tag))
            .unwrap_or_else(|| panic!("no {tag} line in:\n{stdout}"))
            .trim()
            .to_string()
    };

    // The report names the rpm package, with its source package and the `rpm` type.
    assert!(line("REPORT ").contains(r#""type":"rpm""#), "{stdout}");
    // The SBOM names it with a distribution, so a scanner can match it...
    assert!(
        line("SBOM ").starts_with("pkg:rpm/fedora/glibc@"),
        "{stdout}"
    );
    // ...and `sbom` alone leaves no database and no os-release in the image.
    assert_eq!(line("SBOM_LEFT "), "0 none", "{stdout}");
    // `image` keeps one file: the database, with no lock and no sqlite working files.
    let files = line("IMAGE_FILES ");
    assert!(files.ends_with("rpmdb.sqlite"), "{files}");
    assert_eq!(
        files.split_whitespace().count(),
        1,
        "one file only: {files}"
    );
    // That database holds the owners and nothing else: far fewer packages than the host's.
    let db = line("IMAGE_DB ");
    assert!(db.contains("glibc") && db.contains("coreutils"), "{db}");
    // `--ca-certs` credits the bundle to `ca-certificates` by convention, through `rpm -q`.
    // That package is `noarch`, so this is also the proof that such a header is found.
    assert!(db.contains("ca-certificates"), "{db}");
    assert!(
        db.split_whitespace().count() < 12,
        "only the owning packages: {db}"
    );
    // The database holds each package once.
    assert_eq!(line("IMAGE_DUPLICATES "), "0", "{stdout}");
    // Two packs give the same database, byte for byte: one distinct checksum.
    assert_eq!(line("SAME_BYTES "), "1", "{stdout}");
    // The host's own database is read and never written: its package list is unchanged.
    assert_eq!(line("HOST_SAME "), "yes", "{stdout}");
    // A file the user added where the database goes is theirs. The pack must refuse, and
    // name the flag, and not replace it.
    assert_eq!(line("CLASH "), "refused 1", "{stdout}");
    // One host file at two image paths is credited at both, beside its own path, and a file
    // no package owns is credited to none (TASK-450: one rpm query per path, side by side).
    assert_eq!(
        line("OWNERS "),
        r#""files":["/usr/bin/id","/x/a","/x/b"]"#,
        "{stdout}"
    );
    assert_eq!(line("UNOWNED "), "0", "{stdout}");
}

#[test]
fn upx_packed_image_smoke_runs() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    if !upx_available() {
        skip_required("no upx");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let _g = docker_lock();
    let (_own, bin) = own_name(&bin);
    // upx compresses the binary; smoke:true runs the image once and bails if the loader could
    // not start it — so a successful return proves the compressed image still starts.
    let opts = PackOptions {
        upx: true,
        smoke: true,
        ..Default::default()
    };
    let report = scratchsmith::pack::run(&bin, &opts).expect("upx pack + smoke-run should succeed");
    assert_eq!(report.tag, Some(derived_tag(&bin)));
    assert_eq!(report.smoke_ok, Some(true));
    assert!(report.size.upx, "size report should flag upx");
}

#[test]
fn image_config_is_reflected_in_docker_inspect() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_own, bin) = own_name(bin);
    let cfg = ImageConfig {
        entrypoint: vec![],
        cmd: vec!["--version".into()],
        env: vec!["FOO=bar".into()],
        workdir: Some("/work".into()),
        user: None,
        labels: vec!["role=api".into()],
        healthcheck: vec!["/health".into(), "--now".into()],
    };
    let tag = scratchsmith::pack::run(
        &bin,
        &PackOptions {
            image: cfg,
            ..Default::default()
        },
    )
    .expect("pack")
    .tag
    .unwrap();

    let inspect = |fmt: &str| {
        let out = Command::new("docker")
            .args(["inspect", "--format", fmt, &tag])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(inspect("{{json .Config.Env}}").contains("FOO=bar"));
    assert!(inspect("{{json .Config.Cmd}}").contains("--version"));
    assert!(inspect("{{.Config.WorkingDir}}").contains("/work"));
    // Non-root by default.
    assert!(inspect("{{.Config.User}}").contains("65532"));
    // Labels + healthcheck (exec form) reach the image config.
    assert!(inspect("{{index .Config.Labels \"role\"}}").contains("api"));
    assert!(inspect("{{json .Config.Healthcheck.Test}}").contains("/health"));
}

#[test]
fn config_file_applies_and_cli_overrides_it() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let bin = env!("CARGO_BIN_EXE_scratchsmith"); // the CLI to invoke
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_own, fixture) = own_name(fixture);
    let packed = fixture.to_str().unwrap(); // the (small) binary to pack
    let tag = &derived_tag(&fixture);
    let tmp = tempfile::tempdir().unwrap();
    let toml = tmp.path().join("scratchsmith.toml");
    std::fs::write(
        &toml,
        "env = [\"CFGONLY=1\"]\nuser = \"1234:1234\"\nlabel = [\"cfgrole=cfg\"]\nhealthcheck = [\"/id\"]\n",
    )
    .unwrap();

    // Config only: values come from the file.
    let first = DockerCleanup::image(tag);
    let ok = Command::new(bin)
        .args(["pack", "--config", toml.to_str().unwrap(), packed])
        .status()
        .unwrap();
    assert!(ok.success());
    let inspect = |tag: &str| {
        let out = Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{.Config.User}} {{json .Config.Env}} {{json .Config.Labels}} {{json .Config.Healthcheck.Test}}",
                tag,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "docker inspect {tag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let out = inspect(tag);
    assert!(out.contains("1234:1234"), "config user not applied: {out}");
    assert!(out.contains("CFGONLY=1"), "config env not applied: {out}");
    assert!(out.contains("cfgrole"), "config label not applied: {out}");
    assert!(out.contains("/id"), "config healthcheck not applied: {out}");
    drop(first);

    // CLI --user and --label override the config values (a non-empty CLI list replaces).
    let cli = Command::new(bin)
        .args([
            "pack",
            "--config",
            toml.to_str().unwrap(),
            "--user",
            "9999:9999",
            "--label",
            "clirole=cli",
            packed,
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "the CLI-override pack failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let out = inspect(tag);
    assert!(
        out.contains("9999:9999"),
        "CLI should override config user: {out}"
    );
    assert!(
        out.contains("clirole") && !out.contains("cfgrole"),
        "CLI label should replace the config label: {out}"
    );
}

#[test]
fn smoke_run_passes_for_a_plain_binary() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_own, bin) = own_name(bin);
    let tag = scratchsmith::pack::run(&bin, &PackOptions::default())
        .expect("pack")
        .tag
        .unwrap();

    // `id` with no args prints `uid=…` — proves the smoke-run mechanism starts the binary, as the
    // image's non-root user.
    let outcome = smoke_run(Runtime::Docker, &tag, None, &[], 15).expect("smoke run");
    assert!(
        !outcome.loader_failed(),
        "loader failed: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;
    assert!(stdout.starts_with("uid=65532"), "got: {stdout}");
}

#[test]
fn a_smoke_run_of_a_pid_1_that_ignores_sigterm_ends_at_the_limit() {
    // TASK-211. `sleep` as PID 1 has no SIGTERM handler, so it ignores the signal the CLI
    // forwards. The smoke run must still end near its limit and leave no container.
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let sleep = Path::new("/usr/bin/sleep");
    if !sleep.exists() {
        skip_required("sleep not present");
        return;
    }
    let (_own, sleep) = own_name(sleep);
    let tag = scratchsmith::pack::run(&sleep, &PackOptions::default())
        .expect("pack sleep")
        .tag
        .unwrap();
    let start = std::time::Instant::now();
    let outcome = smoke_run(Runtime::Docker, &tag, None, &["600"], 3).expect("smoke run");
    let took = start.elapsed();
    let left = smoke_leftovers(std::process::id());
    assert!(took < std::time::Duration::from_secs(30), "took {took:?}");
    assert_eq!(outcome.code, None, "{outcome:?}");
    assert!(!outcome.loader_failed(), "{outcome:?}");
    assert!(left.is_empty(), "a container was left: {left:?}");
}

// TASK-415. The real engine tells a program's own exit 125 from a container it did not start.
#[test]
fn a_smoke_run_that_exits_125_asks_docker_whether_the_container_started() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let _g = docker_lock();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("exit125.c");
    std::fs::write(&src, "int main(void) { return 125; }\n").unwrap();
    let built = tmp.path().join("exit125");
    cc(&[src.as_os_str(), "-o".as_ref(), built.as_os_str()]);
    let (_own, bin) = own_name(&built);
    let tag = derived_tag(&bin);
    // TASK-801: a file that is no program, which the kernel refuses to execute.
    let text = tmp.path().join("text");
    std::fs::write(&text, "echo hi\n").unwrap();
    std::fs::set_permissions(&text, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let add = format!("{}:/text", text.display());
    // Docker finds no user of that name in the image, so it makes the container and stops there.
    for (extra, code, warns) in [
        (&[][..], 0, false),
        (&["--user", "nosuchuser"][..], 0, true),
        (&["--entrypoint", "/missing"][..], 1, false),
        (&["--add-file", &add, "--entrypoint", "/text"][..], 1, false),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--smoke"])
            .args(extra)
            .arg(&bin)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = out.id();
        let out = out.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{extra:?}: {stderr}");
        assert_eq!(stderr.contains("exited 125"), warns, "{extra:?}: {stderr}");
        let left = smoke_leftovers(pid);
        assert!(left.is_empty(), "{extra:?} left {left:?}");
        // The image that the user asked for stays.
        assert!(
            docker_lines(&["images", "-q", &tag]).len() == 1,
            "{extra:?}"
        );
    }
}

// TASK-1179. The real engine gives 139 for a segfault, and the pack passes with a warning.
#[test]
fn a_smoke_run_of_a_program_that_crashes_warns_and_passes() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler");
        return;
    }
    let _g = docker_lock();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("segfault.c");
    std::fs::write(&src, "int main(void) { return *(volatile int *)0; }\n").unwrap();
    let built = tmp.path().join("segfault");
    cc(&[src.as_os_str(), "-o".as_ref(), built.as_os_str()]);
    let (_own, bin) = own_name(&built);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--smoke", "--format", "json"])
        .arg(&bin)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("exited 139"), "{stderr}");
    assert!(stderr.contains("crashed (SIGSEGV)"), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["smoke_ok"], true, "{report}");
}

// TASK-415. `sleep` as PID 1 ignores the SIGTERM that the CLI forwards, so only the removal ends
// the container.
#[test]
fn a_sigterm_during_a_smoke_run_leaves_no_container_and_no_second_image_name() {
    use std::os::unix::process::ExitStatusExt;
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let sleep = Path::new("/usr/bin/sleep");
    if !sleep.exists() {
        skip_required("sleep not present");
        return;
    }
    let (_own, sleep) = own_name(sleep);
    let tag = derived_tag(&sleep);
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--smoke", "--cmd", "600"])
        .arg(&sleep)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // The pack ends at its 15 s limit by itself, so this ends too.
    let mut seen = false;
    while !seen && pack.try_wait().unwrap().is_none() {
        // The container and the name of its image.
        seen = smoke_leftovers(pack.id()).len() == 2;
    }
    let _ = Command::new("kill")
        .args(["-TERM", &pack.id().to_string()])
        .status();
    let status = pack.wait().unwrap();
    assert!(seen, "no smoke container was seen");
    assert_eq!(status.signal(), Some(15), "{status}");
    let left = smoke_leftovers(pack.id());
    assert!(left.is_empty(), "left {left:?}");
    assert_eq!(docker_lines(&["images", "-q", &tag]).len(), 1);
}

fn docker_lines(args: &[&str]) -> Vec<String> {
    let out = Command::new("docker").args(args).output().unwrap();
    assert!(out.status.success(), "docker {args:?} failed: {out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().map(String::from).collect()
}

// The smoke containers and image names of the scratchsmith process `pid`. The pid is in both names,
// so a parallel run of this test does not count.
fn smoke_leftovers(pid: u32) -> Vec<String> {
    let mut all = docker_lines(&["ps", "-a", "--format", "{{.Names}}"]);
    all.extend(docker_lines(&[
        "images",
        "--format",
        "{{.Repository}}:{{.Tag}}",
    ]));
    let container = format!("scratchsmith-smoke-{pid}-");
    let image = format!("localhost/scratchsmith-smoke:{pid}-");
    all.retain(|name| name.starts_with(&container) || name.starts_with(&image));
    all
}

// A stand-in docker that logs its calls and plays one case, so this test needs no daemon.
#[test]
fn a_smoke_run_tells_a_program_that_ran_from_one_that_did_not() {
    const DOCKER: &str = r#"echo "$*" >> "$LOG"
started=2026-12-22T09:13:10.379108087Z
never=0001-01-01T00:00:00Z
refused="/app: /l.so: version \`F_2' not found (required by /app)"
case "$1 $CASE" in
"load load-fails") echo "no space left" >&2; exit 1 ;;
load*) tar -xOf "$3" manifest.json | tr '[],' '\n\n\n' | grep : | grep packed >> "$LOG"
       tar -xOf "$3" manifest.json | grep -o 'localhost/[^"]*' >> "$LOG" ;;
"rmi load-fails") echo "failed to connect to the docker API" >&2; exit 1 ;;
"run daemon-gone" | "inspect daemon-gone") echo "failed to connect to the docker API" >&2; exit 1 ;;
"run never-started") echo "the engine stopped" >&2; exit 1 ;;
"inspect never-started") echo $never ;;
"run killed") kill -KILL $$ ;;
"inspect killed") echo $never ;;
"run no-program") echo "exec /app: exec format error" >&2; exit 255 ;;
"run other-file") echo "exec /helper: exec format error" >&2; exit 1 ;;
"run refused") echo "$refused" >&2; head -c 200000 /dev/zero | tr '\0' a >&2; exit 1 ;;
inspect*) echo $started ;;
esac"#;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools_dir(tmp.path(), &[("docker", DOCKER)]);
    let path = format!("{}:{}", tools.display(), std::env::var("PATH").unwrap());
    let log = tmp.path().join("log");
    for (case, code, says) in [
        ("ran", 0, None),
        ("other-file", 0, None),
        ("daemon-gone", 0, Some("may not have run")),
        ("never-started", 1, Some("did not start the container")),
        // A signal ended the engine's CLI, long before the time limit.
        ("killed", 1, Some("did not start the container")),
        ("no-program", 1, Some("could not start the binary")),
        ("refused", 1, Some("the loader refused a library version")),
        ("load-fails", 1, Some("no space left")),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--smoke", "--entrypoint", "/app"])
            .arg(bin)
            .env("PATH", &path)
            .env("LOG", &log)
            .env("CASE", case)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
        if let Some(says) = says {
            assert!(stderr.contains(says), "{case}: {stderr}");
        } else {
            assert!(!stderr.contains("smoke-run"), "{case}: {stderr}");
        }
        // The report claims a start only if there is proof of one.
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (ok, unproven) = (code == 0 && says.is_none(), code == 0 && says.is_some());
        assert_eq!(stdout.contains("smoke-run ok"), ok, "{case}: {stdout}");
        assert_eq!(
            stdout.contains("may not have started or probably crashed"),
            unproven,
            "{case}: {stdout}"
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_file(&log).unwrap();
        let last = calls.lines().last().unwrap();
        let name = last.strip_prefix("rmi ").unwrap();
        assert!(name.starts_with("localhost/scratchsmith-smoke:"), "{calls}");
        if case == "load-fails" {
            // The load error alone: that name never existed.
            assert!(stderr.starts_with("error: docker load failed"), "{stderr}");
            continue;
        }
        // One load gave both names. The run and the removal took the second one.
        let lines: Vec<&str> = calls.lines().collect();
        assert!(lines[0].starts_with("load "), "{calls}");
        assert!(lines[1].contains(&derived_tag(bin)), "{calls}");
        assert_eq!(lines[2], name, "{calls}");
        assert!(lines[3].starts_with("run --pull=never "), "{calls}");
        assert!(lines[3].ends_with(name), "{calls}");
    }
}

// TASK-1206. On a busy host, docker prints the kernel's refusal, but its command has not ended at the
// time limit. Here it ends when the container is removed.
#[test]
fn a_refused_program_at_the_time_limit_is_never_reported_as_started() {
    const DOCKER: &str = r#"case "$1 $CASE" in
"run other-file") echo "exec /helper: exec format error" >&2; echo $$ > "$PID"; exec sleep 60 ;;
run*) echo "exec /app: exec format error" >&2; echo $$ > "$PID"; exec sleep 60 ;;
"inspect unclear") echo "the daemon is busy" >&2; exit 1 ;;
"inspect never") echo "0001-01-01T00:00:00Z|created|0" ;;
"inspect running") echo "2026-12-22T09:13:10.379108087Z|running|255" ;;
"inspect exit-0") echo "2026-12-22T09:13:10.379108087Z|exited|0" ;;
inspect*) echo "2026-12-22T09:13:10.379108087Z|exited|255" ;;
"rm not-removed") kill "$(cat "$PID")" 2>/dev/null; echo "the daemon is busy" >&2; exit 1 ;;
rm*) kill "$(cat "$PID")"; echo "$3" ;;
esac"#;
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let tools = fake_tools_dir(tmp.path(), &[("docker", DOCKER)]);
    let path = format!("{}:{}", tools.display(), std::env::var("PATH").unwrap());
    let refused =
        "warning: the kernel refused the program, so it did not start, but the smoke-run did not \
                   end within its time limit. Its messages: exec /app";
    let passes = "warning: the kernel refused the program, so it did not start. The smoke-run passes only \
                  because this pack gave a warning before the run. That is deprecated, and 3.0 will fail \
                  the pack. Its messages: exec /app";
    let failed =
        "error: smoke-run failed: the image could not start the binary. Its messages: exec /app";
    let cases = [
        ("exited", "65532", 1, failed),
        // A warning of the run itself does not count.
        ("not-removed", "65532", 1, failed),
        ("unclear", "65532", 0, refused),
        ("never", "65532", 0, refused),
        // The pack warns of this user.
        ("warned", "root", 0, passes),
        ("exit-0", "65532", 0, ""),
        ("running", "65532", 0, ""),
        ("other-file", "65532", 0, ""),
    ];
    // Side by side, because each one waits for the limit.
    let packs = cases.map(|(case, user, code, says)| {
        let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--smoke", "--entrypoint", "/app", "--user", user])
            .arg(&bin)
            .env("PATH", &path)
            .env("PID", tmp.path().join(case))
            .env("CASE", case)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        (case, code, says, pack)
    });
    for (case, code, says, pack) in packs {
        let out = pack.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
        assert!(stderr.contains(says), "{case}: {stderr}");
        assert_eq!(
            stderr.contains("exec /"),
            !says.is_empty(),
            "{case}: {stderr}"
        );
        let removal = stderr.contains("did not remove the smoke-run's container");
        assert_eq!(removal, case == "not-removed", "{case}: {stderr}");
        let line = match (code, says) {
            (1, _) => "",
            (_, "") => "smoke-run ok: ",
            _ => "smoke-run: the program did not start, may not have started or probably crashed",
        };
        assert!(stdout.contains(line), "{case}: {stdout}");
    }
}

// A fake docker logs what it is asked to do, so this test needs no daemon.
#[test]
fn a_killed_test_leaves_no_image() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    const LOG: &str = "SCRATCHSMITH_CLEANUP_LOG";
    if std::env::var_os(LOG).is_some() {
        let _image = DockerCleanup::image("scratchsmith/killed-test:packed");
        // The whole process group, as nextest does.
        let _ = Command::new("/bin/sh")
            .args(["-c", "kill -KILL 0"])
            .status();
        unreachable!("SIGKILL did not end the test");
    }
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("log");
    let docker = r#"echo "$*" >> "$SCRATCHSMITH_CLEANUP_LOG"
[ "$1" = ps ] && printf 'other-tag 1\nscratchsmith/killed-test:packed 2\nid-of-scratchsmith/killed-test:packed 3\n'"#;
    // The cleanup outlives this test, so its PATH never leads to the real docker.
    let tools = [
        ("docker", docker),
        ("sh", r#"exec /bin/sh "$@""#),
        ("cat", "exec /bin/cat"),
        ("sleep", r#"exec /bin/sleep "$@""#),
    ];
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["a_killed_test_leaves_no_image", "--exact"])
        .env("PATH", fake_tools_dir(tmp.path(), &tools))
        .env(LOG, &log)
        .process_group(0)
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(9), "{status}");
    let want =
        "ps -a --format {{.Image}} {{.ID}}\nrm -f -v 2\nrmi -f scratchsmith/killed-test:packed\n";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let got = std::fs::read_to_string(&log).unwrap_or_default();
        if got == want {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{got}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn smoke_run_proves_nss_lookups_work_in_image() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    // getent is a dynamic glibc binary that resolves names through NSS. Packing it
    // and resolving `localhost` exercises the whole default-include chain (nsswitch
    // + libnss_files) inside the scratch image — the DNS-using-binary case.
    let getent = Path::new("/usr/bin/getent");
    if !getent.exists() {
        skip_required("getent not present");
        return;
    }
    let (_own, getent) = own_name(getent);
    let tag = scratchsmith::pack::run(&getent, &PackOptions::default())
        .expect("pack getent")
        .tag
        .unwrap();

    let outcome =
        smoke_run(Runtime::Docker, &tag, None, &["hosts", "localhost"], 15).expect("smoke run");
    assert!(
        !outcome.loader_failed(),
        "loader failed: {}",
        outcome.stderr
    );
    assert!(
        outcome.stdout.contains("127.0.0.1") || outcome.stdout.contains("::1"),
        "NSS name lookup did not resolve localhost in the image; stdout={:?} stderr={:?}",
        outcome.stdout,
        outcome.stderr
    );
}

// --- Sink dispatch. The OCI-archive and rootfs sinks need no Docker daemon. ---

#[test]
fn oci_archive_sink_writes_daemonless() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("img.oci.tar");
    let report = scratchsmith::pack::pack(
        bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::OciArchive(out.clone()),
    )
    .expect("oci-archive pack should succeed");
    assert_eq!(report.archive.as_deref(), Some(out.to_str().unwrap()));
    assert!(report.tag.is_none(), "no image is loaded for --oci-archive");
    assert!(
        std::fs::metadata(&out).is_ok_and(|m| m.len() > 0),
        "archive not written"
    );
}

// TASK-711: skopeo unpacks the archive as the user that runs it.
#[test]
fn skopeo_reads_an_oci_archive_as_a_normal_user() {
    if Command::new("skopeo").arg("--version").output().is_err() {
        return skip_required("no skopeo");
    }
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("app.tar");
    let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--oci-archive"])
        .args([archive.as_path(), Path::new(fixture)])
        .output()
        .unwrap();
    assert!(pack.status.success(), "{pack:?}");
    let copy = Command::new("skopeo")
        .arg("copy")
        .arg(format!("oci-archive:{}", archive.display()))
        .arg(format!("dir:{}", tmp.path().join("copy").display()))
        .output()
        .unwrap();
    assert!(copy.status.success(), "{copy:?}");
}

#[test]
fn smoke_with_oci_archive_is_rejected() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let opts = PackOptions {
        smoke: true,
        ..Default::default()
    };
    let err = scratchsmith::pack::pack(
        bin,
        &opts,
        scratchsmith::pack::Sink::OciArchive(tmp.path().join("x.tar")),
    )
    .unwrap_err();
    assert!(scratchsmith::error::is_usage(&err), "got: {err}");
    assert!(
        err.to_string()
            .contains("isn't supported with --oci-archive"),
        "got: {err}"
    );
}

#[test]
fn strip_leaves_a_non_elf_include_alone_and_still_strips_the_binary() {
    if !strip_available() {
        skip_required("no strip");
        return;
    }
    // The debug test binary carries symbols, so a strip that ran must shrink it.
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    let tmp = tempfile::tempdir().unwrap();
    let conf = tmp.path().canonicalize().unwrap().join("app.conf");
    let body = b"listen = 8080\n";
    std::fs::write(&conf, body).unwrap();
    let rootfs = tmp.path().join("rf");

    let out = Command::new(bin)
        .args([
            "pack",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
            "--strip",
            "--include",
            conf.to_str().unwrap(),
            bin,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "--strip with a data --include must pack: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let staged_conf = rootfs.join(conf.strip_prefix("/").unwrap());
    assert_eq!(std::fs::read(&staged_conf).unwrap(), body);
    let real_bin = Path::new(bin).canonicalize().unwrap();
    let staged_bin = rootfs.join(real_bin.strip_prefix("/").unwrap());
    let before = std::fs::metadata(&real_bin).unwrap().len();
    let after = std::fs::metadata(&staged_bin).unwrap().len();
    assert!(
        after < before,
        "the binary was not stripped: {before} -> {after}"
    );
}

#[test]
fn rootfs_sink_stages_without_an_image() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let report = scratchsmith::pack::pack(
        bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::Rootfs(out.clone()),
    )
    .expect("rootfs sink");
    assert!(report.tag.is_none() && report.archive.is_none());
    assert_eq!(report.staged_dir.as_deref(), Some(out.to_str().unwrap()));
}

#[test]
fn root_user_warns_but_still_packs() {
    // `--user 0` warns (the non-root default is recommended) but must not fail. The warning
    // is a report warning, so a gate on the JSON `warnings` array sees it (TASK-219), and the
    // text report prints it. The daemonless OCI-archive sink needs no Docker.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    for format in ["text", "json"] {
        let archive = tmp.path().join(format!("img-{format}.tar"));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--user", "0", "--format", format, "--oci-archive"])
            .arg(&archive)
            .arg(bin)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "pack should succeed: {stderr}");
        assert!(archive.exists(), "archive not written");
        if format == "json" {
            let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert!(
                report["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|w| w.as_str().unwrap().contains("runs the image as root")),
                "root warning missing from the JSON warnings: {stdout}"
            );
        } else {
            assert!(
                stdout.contains("warning: --user 0 runs the image as root"),
                "root warning missing from the text report: {stdout}{stderr}"
            );
        }
        // Said once, in the report, not again on stderr.
        assert!(!stderr.contains("runs the image as root"), "{stderr}");
    }
}

#[test]
fn an_empty_or_zero_spelled_user_warns_as_root() {
    // TASK-386 (F303): the runtime runs an empty user, and any spelling of uid 0, as root.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    for (user, shown) in [("", "--user \"\""), ("00:0", "--user 00:0")] {
        let archive = tmp.path().join("img.tar");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--user", user, "--format", "json", "--oci-archive"])
            .arg(&archive)
            .arg(bin)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "pack should succeed: {stderr}");
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let warned = report["warnings"].as_array().unwrap().iter().any(|w| {
            w.as_str()
                .unwrap()
                .starts_with(&format!("{shown} runs the image as root"))
        });
        assert!(warned, "no root warning for {user:?}: {stdout}");
        // An empty uid is deprecated, on standard error, as docs/deprecations.md lists it.
        assert_eq!(
            stderr.contains("is deprecated, and 3.0 will refuse it"),
            user.is_empty(),
            "{user:?}: {stderr}"
        );
    }
}

// TASK-403 (F303): a uid of only whitespace is deprecated like an empty one. Docker does not
// start such an image, so it gets no root warning.
#[test]
fn a_uid_of_only_whitespace_is_deprecated() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    for user in [" ", "\t:1000", "65532"] {
        let archive = tmp.path().join("img.tar");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--user", user, "--format", "json", "--oci-archive"])
            .arg(&archive)
            .arg(&bin)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "pack should succeed: {stderr}");
        assert_eq!(
            stderr.contains("a uid of only whitespace in --user (or the user key) is deprecated"),
            user != "65532",
            "{user:?}: {stderr}"
        );
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let root = report["warnings"].as_array().unwrap().iter();
        let root = root.filter(|w| w.as_str().unwrap().contains("runs the image as root"));
        assert_eq!(root.count(), 0, "{user:?}: {stdout}");
    }
}

// TASK-1162 (decision-291): 3.0 refuses it with every sink. Until then only standard error tells.
#[test]
fn a_relative_workdir_is_deprecated_and_still_packs() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let toml = tmp.path().join("scratchsmith.toml");
    let line = "warning: a relative --workdir (or the workdir key) is deprecated, and 3.0 will \
                refuse it. Many container runtimes do not start such an image. Write an absolute \
                path, such as /data\n";
    for (workdir, lines) in [
        ("data", 1),
        (".", 1),
        (" ", 1),
        (" /data", 1),
        ("", 0),
        ("/data", 0),
    ] {
        for source in ["flag", "key", "profile"] {
            let key = format!("workdir = {workdir:?}\n");
            let (config, args) = match source {
                "flag" => (String::new(), vec!["--workdir", workdir]),
                "key" => (key, vec![]),
                _ => (format!("[profile.ci]\n{key}"), vec!["--profile", "ci"]),
            };
            std::fs::write(&toml, config).unwrap();
            for sink in ["--oci-archive", "--output"] {
                let case = format!("{workdir:?} {source} {sink}");
                let dir = tempfile::tempdir_in(tmp.path()).unwrap();
                let to = dir.path().join("out");
                let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                    .args(["pack", "--format", "json", "--config"])
                    .arg(&toml)
                    .args(&args)
                    .args((sink == "--output").then_some("--no-build"))
                    .args([Path::new(sink), &to, &bin])
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{case}: {stderr}");
                assert_eq!(stderr.matches(line).count(), lines, "{case}: {stderr}");
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(!stdout.contains("relative --workdir"), "{case}: {stdout}");
                if sink == "--oci-archive" {
                    let (blobs, manifest) = common::read_oci_archive(&to);
                    let config = common::oci_blob(&blobs, &manifest["config"]["digest"]);
                    assert_eq!(config["config"]["WorkingDir"], workdir, "{case}");
                }
            }
        }
    }
}

// 3.0 refuses such a uid with every sink. A stage in the output directory itself prints the line once
// too.
#[test]
fn a_user_with_no_uid_is_deprecated_without_an_image_too() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    for (user, temp, lines) in [
        ("", ".", 1),
        (":1000", ".", 1),
        (" ", ".", 1),
        (" ", "missing", 1),
        ("0", ".", 0),
        ("65532", ".", 0),
    ] {
        let dir = tempfile::tempdir_in(tmp.path()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .env("TMPDIR", tmp.path().join(temp))
            .args(["pack", "--user", user, "--no-build", "--output"])
            .arg(dir.path())
            .arg(&bin)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{user:?}: {stderr}");
        let line = "in --user (or the user key) is deprecated, and 3.0 will refuse it";
        assert_eq!(stderr.matches(line).count(), lines, "{user:?}: {stderr}");
        assert_eq!(stderr.contains("the pack stages it in"), temp == "missing");
    }
}

// Packs `bin` with `args` in `dir`, into a relative output directory `out` that a missing TMPDIR
// makes the stage. So the paths of the staged files start as `out` does.
fn packed_in_place(dir: &Path, out: &str, args: &[&str], bin: &Path) -> std::path::PathBuf {
    let ran = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .env("TMPDIR", dir.join("missing"))
        .current_dir(dir)
        .args(["pack", "--no-build", "--packages", "none"])
        .arg(format!("--output={out}"))
        .args(args)
        .arg(bin)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{args:?}: {stderr}");
    assert!(stderr.contains("the pack stages it in"), "{stderr}");
    dir.join(out)
}

// TASK-1097: strip and upx took such a path for an option.
#[test]
fn strip_and_upx_take_an_output_directory_that_starts_with_a_dash() {
    if !strip_available() || !upx_available() {
        skip_required("no strip or upx");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let Some(bin) = small_program(&dir) else {
        skip_required("no program to pack");
        return;
    };
    let bin = bin.canonicalize().unwrap();
    let staged = |out: &str, flag: &str| {
        let root = packed_in_place(&dir, out, &[flag], &bin);
        std::fs::read(root.join(bin.strip_prefix("/").unwrap())).unwrap()
    };
    let plain = std::fs::read(&bin).unwrap();
    assert!(staged("-s1", "--strip").len() < plain.len());
    assert!(staged("-u1", "--upx").windows(4).any(|w| w == b"UPX!"));
}

// TASK-1097: localedef read `-V3/...` as its option `-V`, printed its version and exited 0, so the
// image had an empty locale directory.
#[test]
fn a_locale_is_compiled_into_an_output_directory_that_starts_with_a_dash() {
    let source = Path::new("/usr/share/i18n/locales/fr_FR").exists();
    let built = Path::new("/usr/lib/locale/fr_FR.UTF-8").exists();
    if !source || built || !Path::new("/usr/bin/localedef").exists() {
        skip_optional("host cannot compile fr_FR.UTF-8, or already has the directory");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let bin = bin.canonicalize().unwrap();
    let root = packed_in_place(tmp.path(), "-V3", &["--locale", "fr_FR.UTF-8"], &bin);
    let locales = root.join("usr/lib/locale");
    assert!(locales.join("fr_FR.UTF-8/LC_CTYPE").exists());
    // The expression for "yes". The host's `locale` could not load the files on GitHub's runner.
    let messages = std::fs::read(locales.join("fr_FR.UTF-8/LC_MESSAGES/SYS_LC_MESSAGES")).unwrap();
    assert!(messages.windows(2).any(|w| w == b"oO"), "not French");
}

#[test]
fn engine_load_sink_via_pack() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let _g = docker_lock();
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_own, bin) = own_name(bin);
    scratchsmith::pack::pack(
        &bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::EngineLoad,
    )
    .expect("engine-load sink")
    .tag
    .expect("an image tag");
}

// TASK-564: a link to busybox named `id`. busybox picks its applet from the name it runs as, so
// the default entrypoint, its real path, prints busybox's help. The pack warns, and the fix it
// names runs `id`.
#[test]
fn a_link_to_busybox_warns_and_its_fix_runs_the_applet() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let Some(busybox) = ["/usr/bin/busybox", "/bin/busybox"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        skip_optional("no busybox to link to");
        return;
    };
    let _g = docker_lock();
    let tmp = tempfile::tempdir().unwrap();
    let id = tmp.path().join("id");
    std::os::unix::fs::symlink(busybox, &id).unwrap();
    // The link must be named `id`, so the pack's own tag is the same in every run. Load the
    // image under a tag of this run instead.
    let archive = tmp.path().join("image.tar");
    let tag = format!("scratchsmith/{}:packed", unique_name("id-applet"));
    let run = |opts: &PackOptions| {
        let sink = scratchsmith::pack::Sink::OciArchive(archive.clone());
        let report = scratchsmith::pack::pack(&id, opts, sink).unwrap();
        load_as(&archive, &tag);
        let _image = DockerCleanup::image(&tag);
        let out = Command::new("docker")
            .args(["run", "--rm", &tag])
            .output()
            .unwrap();
        (
            report.warnings,
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (warnings, stdout) = run(&PackOptions::default());
    let fix = format!("--symlinks copy-unsafe --entrypoint {}", id.display());
    assert!(warnings.iter().any(|w| w.contains(&fix)), "{warnings:?}");
    assert!(!stdout.contains("uid="), "{stdout}");
    let fixed = PackOptions {
        symlinks: scratchsmith::stager::SymlinkMode::CopyUnsafe,
        image: ImageConfig {
            entrypoint: vec![id.display().to_string()],
            ..Default::default()
        },
        ..Default::default()
    };
    let (warnings, stdout) = run(&fixed);
    assert!(
        !warnings.iter().any(|w| w.contains("is a link to")),
        "{warnings:?}"
    );
    assert!(stdout.starts_with("uid="), "{stdout}");
}

// Loads the image of an OCI archive into Docker as `tag`. The `manifest.json` shape that
// `docker save` writes loads with and without the containerd image store. An OCI layout loads
// only with it.
fn load_as(archive: &Path, tag: &str) {
    let (blobs, manifest) = common::read_oci_archive(archive);
    let blob = |desc: &serde_json::Value| {
        let digest = desc["digest"].as_str().unwrap();
        format!("blobs/{}", digest.replacen(':', "/", 1))
    };
    let (config, layer) = (blob(&manifest["config"]), blob(&manifest["layers"][0]));
    let names = serde_json::json!([{ "Config": config, "RepoTags": [tag], "Layers": [layer] }]);
    let names = names.to_string();
    let loadable = archive.with_extension("docker.tar");
    let mut ar = tar::Builder::new(std::fs::File::create(&loadable).unwrap());
    for (name, data) in [
        (config.as_str(), blobs[&config].as_slice()),
        (layer.as_str(), blobs[&layer].as_slice()),
        ("manifest.json", names.as_bytes()),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        ar.append_data(&mut header, name, data).unwrap();
    }
    ar.finish().unwrap();
    let load = Command::new("docker")
        .arg("load")
        .arg("-i")
        .arg(&loadable)
        .output()
        .unwrap();
    assert!(load.status.success(), "docker load failed: {load:?}");
}

// TASK-564 without Docker or busybox: the warning's fix follows `--symlinks`, and a set
// `--entrypoint` silences it.
#[test]
fn a_link_to_a_program_of_another_name_warns_with_the_fix_for_its_symlinks_mode() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    std::os::unix::fs::symlink(bin, &app).unwrap();
    let link_warnings = |opts: &PackOptions, out: &str| -> Vec<String> {
        let sink = scratchsmith::pack::Sink::Rootfs(tmp.path().join(out));
        let report = scratchsmith::pack::pack(&app, opts, sink).unwrap();
        let warnings = report.warnings.into_iter();
        warnings.filter(|w| w.contains("is a link to")).collect()
    };
    let shown = app.display();
    // TASK-615: `--no-build` builds no image, so the warning names the staged tree and the
    // image the user builds from it, and `--entrypoint` only as the way to stop it.
    let copied = link_warnings(&PackOptions::default(), "copy-all");
    let fix = format!(
        "keep the link with `--symlinks copy-unsafe` and make {shown} the entrypoint of the \
         image you build from this tree. `--entrypoint {shown}` stops this warning."
    );
    assert!(matches!(&copied[..], [w] if w.contains(&fix)), "{copied:?}");
    let kept = PackOptions {
        symlinks: scratchsmith::stager::SymlinkMode::CopyUnsafe,
        ..Default::default()
    };
    let kept = link_warnings(&kept, "copy-unsafe");
    let fix = format!("To run it as app, make {shown} the entrypoint of the image");
    assert!(matches!(&kept[..], [w] if w.contains(&fix)), "{kept:?}");
    for w in copied.iter().chain(&kept) {
        assert!(!w.contains("the image runs"), "{w}");
        assert!(w.contains("the staged entrypoint is"), "{w}");
    }
    let set = PackOptions {
        image: ImageConfig {
            entrypoint: vec![bin.display().to_string()],
            ..Default::default()
        },
        ..Default::default()
    };
    let set = link_warnings(&set, "entrypoint-set");
    assert!(set.is_empty(), "{set:?}");
}

// TASK-750: `--symlinks copy-unsafe` puts the link where the entry goes, and that fails the pack. So
// the advice leaves the entry out.
#[test]
fn the_fix_for_a_linked_binary_leaves_out_an_added_file_at_its_path() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    std::os::unix::fs::symlink(bin, &app).unwrap();
    let shown = app.display();
    let entry = || vec![scratchsmith::stager::AddFile::parse(&shown.to_string()).unwrap()];
    let pack = |opts: &PackOptions, sink| scratchsmith::pack::pack(&app, opts, sink);
    let rootfs = |out: &str| scratchsmith::pack::Sink::Rootfs(tmp.path().join(out));
    let archive = || scratchsmith::pack::Sink::OciArchive(tmp.path().join("image.tar"));
    let file = PackOptions {
        add_files: entry(),
        ..Default::default()
    };
    let binary = PackOptions {
        add_binaries: entry(),
        ..Default::default()
    };
    for (opts, flag) in [(&file, "--add-file"), (&binary, "--add-binary")] {
        let image = format!(
            "To run it as app, leave out the {flag} entry for that path and add `--symlinks \
             copy-unsafe --entrypoint {shown}`."
        );
        let tree = format!(
            "To run it as app, leave out the {flag} entry for that path, keep the link with \
             `--symlinks copy-unsafe` and make {shown} the entrypoint"
        );
        for (sink, fix) in [(archive(), image), (rootfs(flag), tree)] {
            let said = pack(opts, sink).unwrap().warnings;
            assert!(said.iter().any(|w| w.contains(&fix)), "{said:?}");
        }
    }
    let advised = |add_files| PackOptions {
        add_files,
        symlinks: scratchsmith::stager::SymlinkMode::CopyUnsafe,
        image: ImageConfig {
            entrypoint: vec![shown.to_string()],
            ..Default::default()
        },
        ..Default::default()
    };
    let said = pack(&advised(Vec::new()), rootfs("advised")).unwrap();
    assert!(!said.warnings.iter().any(|w| w.contains("is a link to")));
    let err = pack(&advised(entry()), rootfs("kept")).unwrap_err();
    assert!(
        err.to_string().contains("is already in the image"),
        "{err:#}"
    );
}

// TASK-924: any file of the pack can be the target of a link, also one staged after it.
#[test]
fn a_kept_link_to_a_file_staged_later_gives_no_warning() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let mut add_files = Vec::new();
    for (name, value) in [("a", "/opt/file"), ("b", "/opt/bin"), ("c", "/opt/gone")] {
        let link = tmp.path().join(name);
        std::os::unix::fs::symlink(value, &link).unwrap();
        add_files.push(format!("{}:/etc/{name}", link.display()));
    }
    let file = tmp.path().join("file");
    std::fs::write(&file, "x").unwrap();
    add_files.push(format!("{}:/opt/file", file.display()));
    let parse = |spec: &str| scratchsmith::stager::AddFile::parse(spec).unwrap();
    let opts = PackOptions {
        add_files: add_files.iter().map(|spec| parse(spec)).collect(),
        add_binaries: vec![parse(&format!("{}:/opt/bin", bin.display()))],
        symlinks: scratchsmith::stager::SymlinkMode::Preserve,
        ..Default::default()
    };
    let sink = scratchsmith::pack::Sink::Rootfs(tmp.path().join("out"));
    let report = scratchsmith::pack::pack(bin, &opts, sink).unwrap();
    let said = report.warnings.into_iter();
    let said: Vec<_> = said.filter(|w| w.contains("dangle")).collect();
    let want =
        "--add-file: /etc/c is a symlink to /opt/gone, which is not in the image, so it will dangle";
    assert_eq!(said, [want]);
}

// TASK-586 (decision-104): the notice of the 3.0 default goes to standard error, once, and only
// for a pack that 3.0 changes. The report stays JSON and the pack still succeeds.
#[test]
fn the_3_0_entrypoint_default_is_announced_on_stderr() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    let real = dir.join("tool");
    std::fs::copy(bin, &real).unwrap();
    let (named, real) = (dir.join("applet"), real.display().to_string());
    std::os::unix::fs::symlink("tool", &named).unwrap();
    let notice = format!(
        "warning: the default entrypoint {real} for {0}, a link to it, is deprecated, and 3.0 \
         will make {0} the default",
        named.display()
    );
    // `--entrypoint` sets nothing with no image built, so only an image gets the advice.
    let advice = format!("{notice}. To keep {real}, set --entrypoint to it");
    // The last run is the way to keep the 2.x result that the notice names.
    for (args, told) in [
        (&["--oci-archive"][..], Some(&advice)),
        (&["--no-build", "--output"], Some(&notice)),
        (&["--entrypoint", &real, "--oci-archive"], None),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--format", "json"])
            .args(args)
            .arg(dir.join(format!("out{}", args.len())))
            .arg(&named)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        let notices: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
        assert_eq!(notices, Vec::from_iter(told), "{args:?}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["entrypoint"], real.as_str(), "{args:?}");
    }
    // A pack that the library policy refuses makes no image, so it announces nothing.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--require", "libnone.so.1", "--oci-archive"])
        .args([&dir.join("refused"), &named])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains("3.0"), "{stderr}");
}

#[test]
fn smoke_with_push_is_rejected() {
    let bin = Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let opts = PackOptions {
        smoke: true,
        ..Default::default()
    };
    let err = scratchsmith::pack::pack(
        bin,
        &opts,
        scratchsmith::pack::Sink::Push("localhost:5000/x:v1".into()),
    )
    .unwrap_err();
    assert!(scratchsmith::error::is_usage(&err), "got: {err}");
    assert!(
        err.to_string().contains("isn't supported with --push"),
        "got: {err}"
    );
}

// A PATH whose cosign logs its arguments to $ASKED, with the text of the predicate file in place of
// its path, and whose syft writes an empty SBOM.
fn signing_path(dir: &Path) -> std::ffi::OsString {
    fake_tools(
        dir,
        &[
            (
                "cosign",
                r#"[ "$1" != attest ] || set -- "$1" "$2" "$3" "$4" "$5" "$(cat "$6")" "$7"; echo "$*" >> "$ASKED""#,
            ),
            ("syft", FAKE_SYFT),
        ],
    )
}

// The digest the registry serves for `repo:tag`, read with a plain HTTP HEAD, so the test
// runs the image the push stored and not whatever the daemon holds under that tag.
fn registry_digest(port: u16, repo: &str, tag: &str) -> String {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    // A response that kept the socket open would hang the test.
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(
        s,
        "HEAD /v2/{repo}/manifests/{tag} HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Accept: application/vnd.oci.image.manifest.v1+json, \
         application/vnd.oci.image.index.v1+json\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("docker-content-digest")
                .then(|| value.trim().to_string())
        })
        .unwrap_or_else(|| panic!("the registry reported no digest: {resp}"))
}

// The throwaway registry for the push tests, pinned by digest like `FEDORA`: `registry:2` is a
// tag that moves. The digest is the multi-arch index, so the pin pulls on any host arch. Same
// pin as `action-selftest.yml`, and the same Renovate regex manager moves it.
const REGISTRY: &str =
    "docker.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373";

// Starts the throwaway registry `name` on a loopback port and waits until it serves. Returns its
// guard and the port. The container's name is unique and Docker picks the port, so the tests of
// another checkout on the same daemon have their own registry. A failed `docker run` (the
// pull needs the network) skips the test, and a registry that never serves panics. Call it with
// `docker_lock()` held, so the guard runs before the lock is released.
fn start_registry(name: &str) -> Option<(DockerCleanup, u16)> {
    let name = &unique_name(name);
    // Loopback only: a published port bypasses the host firewall, and this unauthenticated
    // registry serves the image that the test later checks.
    let publish = "127.0.0.1::5000";
    // Before `docker run`: a run that fails after it made the container leaves it.
    let cleanup = DockerCleanup::container(name);
    // A test run whose whole container is killed runs no guard, so the registry ends by itself and
    // `--rm` removes it with its volume. The limit is far above what a test needs. A test that runs
    // longer sees refused connections.
    let up = Command::new("docker")
        .args(["run", "-d", "--rm", "--name", name, "-p", publish])
        .args(["--entrypoint", "timeout", REGISTRY, "600"])
        .args(["/entrypoint.sh", "/etc/docker/registry/config.yml"])
        .output()
        .unwrap();
    if !up.status.success() {
        skip_optional("could not start registry:2");
        return None;
    }
    let published = Command::new("docker")
        .args(["port", name, "5000/tcp"])
        .output()
        .unwrap();
    let published = String::from_utf8_lossy(&published.stdout);
    let port = published
        .trim()
        .strip_prefix("127.0.0.1:")
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("{name} has no loopback port: {published:?}"));
    for _ in 0..40 {
        if registry_serves(port) {
            return Some((cleanup, port));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    panic!("registry container {name} on 127.0.0.1:{port} never answered GET /v2/");
}

// An HTTP answer to `GET /v2/`, not a bare connect: Docker's port proxy can accept a
// connection before the registry in the container serves.
fn registry_serves(port: u16) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let mut head = [0; 7];
    write!(
        s,
        "GET /v2/ HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .is_ok()
        && s.read_exact(&mut head).is_ok()
        && &head == b"HTTP/1."
}

// The real `cosign` on PATH, when it can sign with no Sigstore service (`--signing-config`).
fn offline_cosign() -> Option<String> {
    let help = Command::new("cosign")
        .args(["sign", "--help"])
        .output()
        .ok()?;
    if !String::from_utf8_lossy(&help.stdout).contains("--signing-config") {
        return None;
    }
    let found = Command::new("sh")
        .args(["-c", "command -v cosign"])
        .output()
        .ok()?;
    Some(String::from_utf8(found.stdout).ok()?.trim().to_string())
}

// The same hash as Go writes it, and as a record does.
const HASH: &str = "h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const HASH_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

// A `PATH` with `tools` and a cosign that signs and checks with a key made in `dir`, offline.
// scratchsmith signs keyless, which needs Sigstore's public services. The identity flags need a
// certificate, which a key signature does not have.
fn local_key_cosign(dir: &Path, cosign: &str, tools: &[(&str, &str)]) -> std::ffi::OsString {
    // No transparency log and no timestamp service.
    std::fs::write(
        dir.join("signing.json"),
        r#"{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}"#,
    )
    .unwrap();
    let keys = Command::new(cosign)
        .arg("generate-key-pair")
        .current_dir(dir)
        .env("COSIGN_PASSWORD", "")
        .output()
        .unwrap();
    assert!(keys.status.success(), "{keys:?}");
    let wrapper = format!(
        "cd '{dir}'\n\
         export COSIGN_PASSWORD= HTTPS_PROXY=http://127.0.0.1:1 NO_PROXY=localhost\n\
         verb=$1; shift\n\
         case $verb in\n\
         sign|attest) set -- --key cosign.key --signing-config signing.json \"$@\" ;;\n\
         verify) set -- --key cosign.pub --insecure-ignore-tlog \"$1\" ;;\n\
         verify-attestation) set -- --key cosign.pub --insecure-ignore-tlog \"$2\" \"$3\" \"$1\" ;;\n\
         esac\n\
         exec '{cosign}' $verb \"$@\"",
        dir = dir.display()
    );
    fake_tools(dir, &[&[("cosign", wrapper.as_str())], tools].concat())
}

// A record that the real cosign signs with a local key and checks again, in a real registry. The fake
// `go` gives a program and its build information, so that no module is downloaded.
#[test]
fn a_provenance_record_is_attached_with_a_local_key() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let Some(cosign) = offline_cosign() else {
        skip_required("no cosign that signs offline");
        return;
    };
    let _g = docker_lock();
    let Some((_cleanup, port)) = start_registry("ss-test-reg-record") else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let go = format!(
        r#"case "$1 $2" in
env*) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"{arch}","GOMODCACHE":"/m","GOSUMDB":"sum.golang.org","GOPATH":"/p","GOROOT":"/r"}}' ;;
'install -n') ;;
install*) cp '{bin}' "$GOBIN/b" ;;
version*) printf 'x: go1.24.7\n\tpath\ta.com/b\n\tmod\ta.com/b\tv1.0.0\t{HASH}\n' ;;
esac"#,
        arch = if cfg!(target_arch = "x86_64") {
            "amd64"
        } else {
            "arm64"
        },
        bin = bin.display(),
    );
    let tools = local_key_cosign(dir, &cosign, &[("go", &go)]);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .env("PATH", &tools)
            .env("HOME", dir)
            .output()
            .unwrap()
    };
    let reference = &*format!("localhost:{port}/scratchsmith/record:1");
    let out = run(&[
        "pack",
        "go",
        "a.com/b@v1.0.0",
        "--packages",
        "none",
        "--push",
        reference,
        "--sign",
        "--provenance",
        "--format",
        "json",
    ]);
    assert!(out.status.success(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = report["signed"].as_str().unwrap();

    let out = Command::new(&cosign)
        .args([
            "verify-attestation",
            "--key",
            "cosign.pub",
            "--insecure-ignore-tlog",
        ])
        .args(["--type", "slsaprovenance1", image])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let statement = base64::engine::general_purpose::STANDARD
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    let statement: serde_json::Value = serde_json::from_slice(&statement).unwrap();
    assert_eq!(statement["predicateType"], "https://slsa.dev/provenance/v1");
    assert_eq!(
        statement["subject"][0]["digest"]["sha256"],
        image.rsplit(':').next().unwrap()
    );
    let build = &statement["predicate"]["buildDefinition"];
    assert_eq!(build["externalParameters"]["source"], "a.com/b@v1.0.0");
    let source = &build["resolvedDependencies"][0];
    assert_eq!(source["uri"], "pkg:golang/a.com/b@v1.0.0");
    assert_eq!(source["digest"]["dirHash1"], HASH_HEX);

    let id = ["--certificate-identity", "x", "--certificate-oidc-issuer"];
    let id = [&id[..], &["https://example.com", "--format", "json"]].concat();
    let out = run(&[&["verify", image, "--provenance"][..], &id].concat());
    assert!(out.status.success(), "{out:?}");
    let verified: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let claims = verified["provenance"].as_array().unwrap();
    assert_eq!(claims.len(), 1, "{verified}");
    assert_eq!(claims[0]["source"], report["source"]["spec"]);
    assert_eq!(claims[0]["digest"], report["source"]["digest"]);
}

// TASK-703: a real signature on an image that has no tag, made and checked by its digest.
#[test]
fn an_untagged_push_is_signed_and_verified_with_a_local_key() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let Some(cosign) = offline_cosign() else {
        skip_required("no cosign that signs offline");
        return;
    };
    let _g = docker_lock();
    let Some((_cleanup, port)) = start_registry("ss-test-reg-sign") else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let tools = local_key_cosign(dir, &cosign, &[]);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .env("PATH", &tools)
            .env("HOME", dir)
            // Without a signature in the registry, the last check here fails.
            .env("COSIGN_UPLOAD", "false")
            .output()
            .unwrap()
    };
    let repo = &*format!("localhost:{port}/scratchsmith/untagged");
    let push = |extra: &[&str]| {
        let mut args = vec!["pack", "--packages", "none", "--format", "json"];
        args.extend(["--push", repo, "--push-untagged"]);
        args.extend(extra);
        args.push(bin.to_str().unwrap());
        let out = run(&args);
        assert!(out.status.success(), "{extra:?}: {out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        report["pushed"].as_str().unwrap().to_string()
    };
    let verify = |image: &str| {
        let identity = ["--certificate-identity", "x"];
        let issuer = ["--certificate-oidc-issuer", "https://example.com"];
        run(&[&["verify", image][..], &identity, &issuer].concat())
    };

    // The same image, first with no signature, so the check is seen to fail.
    let pushed = push(&[]);
    assert!(pushed.starts_with(&format!("{repo}@sha256:")), "{pushed}");
    let unsigned = verify(&pushed);
    assert_eq!(unsigned.status.code(), Some(1), "{unsigned:?}");
    let said = String::from_utf8_lossy(&unsigned.stderr);
    assert!(said.contains("no signatures found"), "{said}");
    assert_eq!(push(&["--sign"]), pushed);
    let signed = verify(&pushed);
    assert!(signed.status.success(), "{signed:?}");
}

#[test]
fn push_to_local_registry_is_pullable_and_runnable() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    // Checked before the registry starts, so that a missing binary does not start one.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let _g = docker_lock();
    // A throwaway registry:2 for a real push → pull round-trip. The push path itself
    // contacts no Docker daemon; docker is only used here to run the registry + verify.
    // Declared after the lock, so it runs before the lock is released.
    let Some((mut cleanup, port)) = start_registry("ss-test-reg") else {
        return;
    };
    // Unique, as a later registry can get the same port, and the image is reproducible: the cleanup
    // of this run must not remove what another run pulled.
    let repo = &*unique_name("scratchsmith/test");
    let reference = &*format!("localhost:{port}/{repo}:v1");

    let report = scratchsmith::pack::pack(
        bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::Push(reference.into()),
    )
    .expect("push should succeed");
    assert_eq!(report.pushed.as_deref(), Some(reference));
    assert!(report.tag.is_none() && report.archive.is_none());

    // HEAD-skip: pushing the identical image again reuses the blobs and still succeeds.
    scratchsmith::pack::pack(
        bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::Push(reference.into()),
    )
    .expect("re-push should succeed (blobs already present)");

    // The `--push` flag path through the CLI (a distinct tag on the same registry).
    let cli_ref = &*format!("localhost:{port}/{repo}:cli");
    let cli = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--push", cli_ref, bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "cli --push failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    assert!(String::from_utf8_lossy(&cli.stdout).contains("pushed"));

    // `--sign` signs the pushed digest and attaches the SBOM, with cosign and syft as
    // scripts that log their arguments.
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("asked");
    let sbom = tmp.path().join("sbom.json");
    let signed_ref = &*format!("localhost:{port}/{repo}:signed");
    let signed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "pack",
            "--push",
            signed_ref,
            "--sign",
            "--sbom",
            "--sbom-file",
        ])
        .arg(&sbom)
        .arg(bin)
        .env("PATH", signing_path(tmp.path()))
        .env("ASKED", &log)
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "cli --push --sign failed: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let digest = registry_digest(port, repo, "signed");
    let by_digest = format!("localhost:{port}/{repo}@{digest}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        format!(
            "version\nsign --yes {by_digest}\nattest --yes --type cyclonedx --predicate {{}} {by_digest}\n"
        )
    );

    // The pushed image pulls and runs, by the digest the registry stored for the tag.
    let digest = registry_digest(port, repo, "v1");
    let by_digest = format!("localhost:{port}/{repo}@{digest}");
    cleanup.add(&format!("docker rmi -f '{by_digest}'"));
    let pull = Command::new("docker")
        .args(["pull", &by_digest])
        .output()
        .unwrap();
    assert!(
        pull.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    let run = Command::new("docker")
        .args(["run", "--rm", &by_digest])
        .output()
        .unwrap();
    assert!(run.status.success(), "run failed: {run:?}");
    assert!(String::from_utf8_lossy(&run.stdout).contains("uid="));
}

#[test]
fn index_assembles_a_pushed_image_into_an_index() {
    if !docker_available() {
        skip_required("no Docker daemon");
        return;
    }
    // Checked before the registry starts, so that a missing binary does not start one.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let _g = docker_lock();
    // A throwaway registry:2 (a distinct name from the push test above) for a real
    // push -> index round-trip. The index path contacts no Docker daemon.
    let Some((_cleanup, port)) = start_registry("ss-test-reg-idx") else {
        return;
    };

    // Push a per-arch image, then assemble it into an index. One child here: the full
    // pull -> assemble -> push path is what this exercises end-to-end; multi-child assembly
    // is unit-tested in registry/tests.rs (a second real arch needs cross-arch hardware).
    let child = &*format!("localhost:{port}/scratchsmith/idx:host");
    scratchsmith::pack::pack(
        bin,
        &PackOptions::default(),
        scratchsmith::pack::Sink::Push(child.into()),
    )
    .expect("pushing the child image should succeed");

    let target = &*format!("localhost:{port}/scratchsmith/idx:multi");
    let outcome = scratchsmith::registry::push_index(target, &[child.to_string()])
        .expect("assembling and pushing the index should succeed");
    assert_eq!(outcome.entries.len(), 1);
    assert_eq!(outcome.entries[0].source, child);
    assert!(
        outcome.entries[0].platform.starts_with("linux/"),
        "unexpected platform: {}",
        outcome.entries[0].platform
    );
    assert!(
        matches!(
            outcome.digest_ref,
            scratchsmith::registry::PushedDigest::Confirmed(_)
        ),
        "the registry should report the pushed index digest"
    );

    // The target is a real, readable multi-arch index, read back by a second client.
    let buildx = Command::new("docker").args(["buildx", "version"]).output();
    if buildx.is_ok_and(|out| out.status.success()) {
        let out = Command::new("docker")
            .args(["buildx", "imagetools", "inspect", target])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "buildx could not read the index: {out:?}"
        );
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(s.contains("linux/"), "index should list a platform: {s}");
    } else {
        skip_required("no docker buildx, so the read-back half does not run");
    }

    // Drive the same thing through the CLI `index` subcommand (covers the `run_command` arm,
    // report building, and text output — the direct call above skips them).
    let cli_target = &*format!("localhost:{port}/scratchsmith/idx:cli");
    let cli = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", cli_target, child])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "cli index failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    assert!(String::from_utf8_lossy(&cli.stdout).contains("pushed index"));

    // Without `--sign`, the JSON report still carries `signed`, as null.
    let unsigned = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", "--format", "json", cli_target, child])
        .output()
        .unwrap();
    assert!(
        unsigned.status.success(),
        "cli index --format json failed: {}",
        String::from_utf8_lossy(&unsigned.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&unsigned.stdout).unwrap();
    assert_eq!(
        report.get("signed"),
        Some(&serde_json::Value::Null),
        "{report}"
    );
    // Only an unsigned run can carry a digest mismatch as a warning; registry:2 returns none.
    assert_eq!(report["warnings"], serde_json::json!([]), "{report}");

    index_signs_by_digest_and_reports_it(port, cli_target, child);

    // An index with no attestation manifest is rejected as a source — the pushed `:multi` is one,
    // so feeding it back in must fail with a clear message (covers the media-type guard).
    let err = scratchsmith::registry::push_index(
        &format!("localhost:{port}/scratchsmith/idx:nested"),
        &[target.to_string()],
    )
    .expect_err("an index with no attestation manifest must be rejected");
    assert!(
        format!("{err:#}").contains("multi-arch index"),
        "got: {err}"
    );
}

// `--sign` signs the index by digest; the JSON report names what it signed. `target` is the tag
// `cli` in the repository `scratchsmith/idx` of the registry on `port`.
fn index_signs_by_digest_and_reports_it(port: u16, target: &str, child: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("asked");
    let signed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", "--sign", "--format", "json", target, child])
        .env("PATH", signing_path(tmp.path()))
        .env("ASKED", &log)
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "cli index --sign failed: {}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
    // docs/platforms.md lists these fields, so pin the set against this real push.
    let keys = |v: &serde_json::Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&report),
        ["manifests", "pushed", "signed", "warnings"],
        "{report}"
    );
    assert_eq!(report["pushed"], target, "{report}");
    let manifest = &report["manifests"][0];
    assert_eq!(keys(manifest), ["digest", "platform", "source"], "{report}");
    assert_eq!(manifest["source"], child, "{report}");
    assert!(
        manifest["platform"].as_str().unwrap().starts_with("linux/"),
        "{report}"
    );
    assert!(
        manifest["digest"].as_str().unwrap().starts_with("sha256:"),
        "{report}"
    );
    let by_digest = format!(
        "localhost:{port}/scratchsmith/idx@{}",
        registry_digest(port, "scratchsmith/idx", "cli")
    );
    assert_eq!(report["signed"], by_digest.as_str(), "{report}");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        format!("version\nsign --yes {by_digest}\n")
    );
}

// TASK-614. Each `--add-binary` file is held open from its read to its copy, so the count of held
// files must stay under a low open-file limit. The files past it still ship as read.
#[test]
fn many_added_binaries_pack_under_a_low_open_file_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let out_dir = tmp.path().join("out");
    // A walk of the image holds one directory per level, and the filters that GitHub Actions
    // turns on hold some descriptors too, so both are the same on every host.
    let deep = tmp.path().join("a/b/c/d/e/f");
    std::fs::create_dir_all(&deep).unwrap();
    let main = deep.join("app");
    std::fs::copy(&bin, &main).unwrap();
    let mut pack = Command::new("sh");
    pack.env("GITHUB_ACTIONS", "true")
        .args(["-c", "ulimit -n 40 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "-n", "-o"])
        .args([&out_dir, &main]);
    for i in 0..60 {
        let tool = tmp.path().join(format!("tool{i}"));
        std::fs::copy(&bin, &tool).unwrap();
        let spec = format!("{}:/opt/tool{i}", tool.display());
        pack.args(["--add-binary", &spec]);
    }
    let out = pack.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let original = std::fs::read(&bin).unwrap();
    for i in 0..60 {
        let staged = std::fs::read(out_dir.join(format!("opt/tool{i}"))).unwrap();
        assert!(staged == original, "tool{i}");
    }
}

// TASK-700: an archive that `docker save` itself wrote. With the containerd image store, its index
// lists every platform of a pulled image, and the archive holds only the pulled one.
#[test]
fn a_docker_save_archive_of_a_pulled_image_unpacks() {
    if !docker_available() {
        return skip_required("no Docker daemon");
    }
    let _guard = docker_lock();
    let docker = |args: &[&str]| Command::new("docker").args(args).output().unwrap();
    if !docker(&["pull", "-q", REGISTRY]).status.success() {
        return skip_optional("could not pull registry:2");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("save.tar");
    let root = tmp.path().join("root");
    let saved = docker(&["save", REGISTRY, "-o", archive.to_str().unwrap()]);
    assert!(saved.status.success(), "{saved:?}");
    let store = docker(&["info", "-f", "{{.DriverStatus}}"]);
    if !String::from_utf8_lossy(&store.stdout).contains("io.containerd.snapshotter") {
        return skip_optional("Docker has no containerd image store, so it saves one image");
    }
    let arch = docker(&[
        "image",
        "inspect",
        "-f",
        "{{.Os}}/{{.Architecture}}",
        REGISTRY,
    ]);
    let platform = String::from_utf8(arch.stdout).unwrap();

    let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["unpack", "--platform", platform.trim()])
        .args([&archive, &root])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let release = docker(&[
        "run",
        "--rm",
        "--entrypoint",
        "cat",
        REGISTRY,
        "/etc/os-release",
    ]);
    assert!(release.status.success(), "{release:?}");
    assert_eq!(
        std::fs::read(root.join("etc/os-release"))
            .or_else(|_| std::fs::read(root.join("usr/lib/os-release")))
            .unwrap(),
        release.stdout
    );
}

// The image for the tests below, pinned by digest like `FEDORA`: the tag moves. The digest is the
// multi-arch index, so skopeo picks the host's arch unless a flag says otherwise. The same Renovate
// regex manager moves it.
const DEBIAN: &str =
    "docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c";

// Copy `DEBIAN` to an OCI archive. `args` is what the docs put around `copy` for that recipe.
fn copy_debian(args: &[&str], archive: &Path) {
    // skopeo refuses a reference with both a tag and a digest, and Renovate needs the tag.
    let (tagged, digest) = DEBIAN.split_once('@').unwrap();
    let repo = tagged.rsplit_once(':').unwrap().0;
    let copy = Command::new("skopeo")
        .args(args)
        // The image is public. A stale stored login would only make the pull fail.
        .arg("--src-no-creds")
        .arg(format!("docker://{repo}@{digest}"))
        .arg(format!("oci-archive:{}", archive.display()))
        .output()
        .unwrap();
    assert!(
        copy.status.success(),
        "{}",
        String::from_utf8_lossy(&copy.stderr)
    );
}

fn scratchsmith_ok(args: &[&std::ffi::OsStr]) {
    let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

// The recipes in docs/platforms.md ("Unpack the image once") against a real distro image.
// tests/pack_sysroot.rs has the one for the host's own architecture without the network. These
// need skopeo and the network, so they run in distro-image.yml (weekly, and on a PR that changes
// this file), or by hand with
// `cargo test --test pack -- --ignored a_root_from_a_distro_image`.

// TASK-286: a program of the root itself, for the host's own architecture. The library paths
// below are those of an x86_64 or arm64 host.
#[test]
#[ignore = "pulls a distro image with skopeo"]
fn a_root_from_a_distro_image_packs_its_own_program() {
    if !tool_available("skopeo") {
        return skip_required("no skopeo");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("debian.oci.tar");
    let root = tmp.path().join("debian");
    let out = tmp.path().join("out");
    let id = root.join("usr/bin/id");
    copy_debian(&["copy"], &archive);
    scratchsmith_ok(&["unpack".as_ref(), archive.as_ref(), root.as_ref()]);
    scratchsmith_ok(&[
        "pack".as_ref(),
        "--sysroot".as_ref(),
        root.as_ref(),
        "-n".as_ref(),
        "-o".as_ref(),
        out.as_ref(),
        id.as_ref(),
    ]);
    // The program lands at its path inside the root, and its libc comes from the root.
    assert!(out.join("usr/bin/id").is_file());
    let libc = std::fs::read(out.join("usr/lib/x86_64-linux-gnu/libc.so.6"))
        .or_else(|_| std::fs::read(out.join("usr/lib/aarch64-linux-gnu/libc.so.6")))
        .unwrap();
    let root_libc = std::fs::read(root.join("usr/lib/x86_64-linux-gnu/libc.so.6"))
        .or_else(|_| std::fs::read(root.join("usr/lib/aarch64-linux-gnu/libc.so.6")))
        .unwrap();
    assert_eq!(libc, root_libc);
}

const ARM64_LIBC: &str = "usr/lib/aarch64-linux-gnu/libc.so.6";

// TASK-287: the docs' first example, an arm64 program from outside the root.
#[test]
#[ignore = "pulls a distro image with skopeo"]
fn a_root_from_a_distro_image_packs_an_outside_arm64_binary() {
    if !tool_available("skopeo") {
        return skip_required("no skopeo");
    }
    if !tool_available("aarch64-linux-gnu-gcc") {
        return skip_required("no arm64 cross toolchain (gcc-aarch64-linux-gnu)");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("debian-arm64.oci.tar");
    let root = tmp.path().join("debian-arm64");
    let image = tmp.path().join("app-arm64.tar");
    let app = tmp.path().join("app");
    let source = tmp.path().join("app.c");
    std::fs::write(
        &source,
        "#include <stdio.h>\nint main(void) { return puts(\"hello\") < 0; }\n",
    )
    .unwrap();
    let cc = Command::new("aarch64-linux-gnu-gcc")
        .arg("-o")
        .args([&app, &source])
        .status()
        .unwrap();
    assert!(cc.success());
    copy_debian(&["--override-arch", "arm64", "copy"], &archive);
    scratchsmith_ok(&["unpack".as_ref(), archive.as_ref(), root.as_ref()]);
    scratchsmith_ok(&[
        "pack".as_ref(),
        "--sysroot".as_ref(),
        root.as_ref(),
        "--oci-archive".as_ref(),
        image.as_ref(),
        app.as_ref(),
    ]);
    let (blobs, manifest) = common::read_oci_archive(&image);
    let config = common::oci_blob(&blobs, &manifest["config"]["digest"]);
    assert_eq!(config["architecture"], "arm64", "{config}");
    let out = tmp.path().join("out");
    scratchsmith_ok(&["unpack".as_ref(), image.as_ref(), out.as_ref()]);
    let entrypoint = config["config"]["Entrypoint"][0].as_str().unwrap();
    assert!(
        std::fs::read(out.join(entrypoint.trim_start_matches('/'))).unwrap()
            == std::fs::read(&app).unwrap(),
        "the image's {entrypoint} is not the app"
    );
    // The bytes tell the root's files from the cross toolchain's.
    for file in [ARM64_LIBC, "lib/ld-linux-aarch64.so.1"] {
        assert!(
            std::fs::read(out.join(file)).unwrap() == std::fs::read(root.join(file)).unwrap(),
            "the image's {file} is not the root's"
        );
    }
}

// TASK-287: every architecture in one archive, and `unpack --platform` picks one.
#[test]
#[ignore = "pulls a distro image with skopeo"]
fn a_root_from_a_distro_image_with_every_arch_unpacks_as_arm64() {
    if !tool_available("skopeo") {
        return skip_required("no skopeo");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("debian.oci.tar");
    let root = tmp.path().join("debian-arm64");
    copy_debian(&["copy", "--multi-arch", "all"], &archive);
    scratchsmith_ok(&[
        "unpack".as_ref(),
        "--platform".as_ref(),
        "linux/arm64".as_ref(),
        archive.as_ref(),
        root.as_ref(),
    ]);
    assert!(root.join(ARM64_LIBC).is_file());
    // e_machine, the u16 at byte 18: 183 is EM_AARCH64.
    let id = std::fs::read(root.join("usr/bin/id")).unwrap();
    assert_eq!(id[18..20], [183, 0]);
}
