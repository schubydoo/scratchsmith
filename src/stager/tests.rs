use super::*;
use crate::resolver::tests::{assert_not_found, retried, swap_once, SWAP};
use crate::resolver::{ResolvedInterp, ResolvedLib};
use crate::test_support::{optional, required};
use std::fs;
use std::process::Command;

#[test]
fn a_shared_object_is_named_by_its_file_name() {
    for name in ["libnss_files.so.2", "libfoo.so"] {
        assert!(is_shared_object_name(Path::new(name)), "{name}");
    }
    for name in ["nsswitch.conf", "passwd", "/x.sources/etc/passwd"] {
        assert!(!is_shared_object_name(Path::new(name)), "{name}");
    }
}

// TASK-427: a failed create of /tmp, other than one that finds it there, names the create.
#[test]
fn stage_tmp_names_a_failed_create() {
    let tmp = tempfile::tempdir().unwrap();
    let err = stage_tmp(&tmp.path().join("absent")).unwrap_err();
    assert!(format!("{err:#}").starts_with("creating "), "{err:#}");
}

// TASK-1218. The name of the sibling is longer than each of these.
#[test]
fn a_file_or_link_at_the_longest_path_is_staged() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("rootfs");
    let src = tmp.path().join("src");
    fs::write(&src, "x").unwrap();
    for name in ["a", "abc", "app.conf"] {
        let mut dir = PathBuf::from("/");
        let left = |dir: &Path| 4095 - under(&dest, dir).as_os_str().len() - name.len() - 1;
        while left(&dir) > 400 {
            dir.push("d".repeat(200));
        }
        let rest = left(&dir) - 2;
        dir.push("d".repeat(rest / 2));
        dir.push("d".repeat(rest - rest / 2));
        let (image, staged) = (dir.join(name), under(&dest, &dir.join(name)));
        assert_eq!(staged.as_os_str().len(), 4095);
        copy_into(&src, Path::new("/"), &dest, &image).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"x");
        write_into(&dest, &image, b"y").unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"y");
        replace_with_link(&dest, &image, Path::new("z")).unwrap();
        assert_eq!(fs::read_link(&staged).unwrap(), Path::new("z"));
        let left = fs::read_dir(staged.parent().unwrap()).unwrap();
        assert_eq!(left.count(), 1, "{name}");
    }
}

// `files` under `dest` that hold the host's secret.
fn host_secret_in(dest: &Path) -> Vec<PathBuf> {
    if dest.exists() {
        walk_files(dest)
            .into_iter()
            .filter(|f| fs::read(f).is_ok_and(|b| b == b"HOST SECRET"))
            .collect()
    } else {
        vec![]
    }
}

// TASK-563. An --add-file link in a --sysroot root, kept by Preserve: its directory swapped
// for a host link after the walk does not place the host link's value in the image, through
// openat2 and its fallback walk.
#[test]
fn an_add_file_dir_swapped_for_a_host_link_places_no_host_link() {
    fn swap(named: &Path) {
        let dir = named.parent().unwrap();
        let host = dir.parent().unwrap().parent().unwrap().join("host");
        fs::rename(dir, dir.with_file_name("walked")).unwrap();
        std::os::unix::fs::symlink(host, dir).unwrap();
    }
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink("in-root", root.join("etc/app.conf")).unwrap();
        fs::create_dir_all(base.join("host")).unwrap();
        std::os::unix::fs::symlink("/HOST SECRET", base.join("host/app.conf")).unwrap();
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let files = [AddFile {
            src: root.join("etc/app.conf"),
            dst: PathBuf::from("/etc/app.conf"),
            bare: false,
        }];
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let mut hooks = AddFileHooks {
            after_walk: swap,
            after_locate: |_: &Path| {},
            after_kind: |_: &Path| {},
        };
        let result = stage_added_files_with(
            &dest,
            &files,
            SymlinkMode::Preserve,
            "--add-file",
            &root,
            &mut hooks,
        );
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        let placed = fs::read_link(dest.join("etc/app.conf")).ok();
        assert_ne!(placed, Some(PathBuf::from("/HOST SECRET")), "walk: {walk}");
        assert!(result.is_err(), "walk: {walk}: {placed:?}");
    }
}

// TASK-563. A source that is the root itself, named straight, through `..`, or through a
// link in the root to `/`, is refused as a directory. Preserve keeps the link as a link.
#[test]
fn an_add_file_source_that_is_the_root_is_refused_as_a_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    std::os::unix::fs::symlink("/", root.join("self")).unwrap();
    for src in [root.clone(), root.join("etc/.."), root.join("self")] {
        for mode in [SymlinkMode::CopyAll, SymlinkMode::Preserve] {
            let dest = tempfile::tempdir().unwrap();
            let files = [AddFile {
                src: src.clone(),
                dst: PathBuf::from("/x"),
                bare: false,
            }];
            let result = stage_added_files_in(dest.path(), &files, mode, "--add-file", &root);
            // Preserve keeps the link in the root as a link, with its own value.
            if src.ends_with("self") && mode == SymlinkMode::Preserve {
                result.unwrap();
                assert_eq!(
                    fs::read_link(dest.path().join("x")).unwrap(),
                    Path::new("/")
                );
                continue;
            }
            let msg = format!("{:#}", result.unwrap_err());
            assert!(msg.contains("is a directory"), "{src:?} {mode:?}: {msg}");
        }
    }
}

// TASK-563. A source spelled through a host link to the root is read in the root: its
// directory there that links to a host directory shows no host link.
#[test]
fn an_add_file_through_a_host_alias_of_the_root_reads_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (root, host) = (base.join("root"), base.join("host"));
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&host).unwrap();
    std::os::unix::fs::symlink("/HOST SECRET", host.join("l")).unwrap();
    std::os::unix::fs::symlink(&host, root.join("a")).unwrap();
    std::os::unix::fs::symlink(&root, base.join("alias")).unwrap();
    let dest = base.join("dest");
    fs::create_dir_all(&dest).unwrap();
    let files = [AddFile {
        src: base.join("alias/a/l"),
        dst: PathBuf::from("/x"),
        bare: false,
    }];
    let result = stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root);
    let placed = fs::read_link(dest.join("x")).ok();
    assert_eq!(placed, None, "a host link was placed");
    let msg = format!("{:#}", result.unwrap_err());
    assert!(msg.contains("a link in the root leads outside it"), "{msg}");
    // The same through a host link to the directory. The user's own link to a link that leads out of
    // the root is kept, and copied only from the root.
    std::os::unix::fs::symlink(root.join("a"), base.join("dir")).unwrap();
    std::os::unix::fs::symlink(root.join("a/l"), base.join("mine")).unwrap();
    let stage = |src: &str, dst: &str, mode| {
        let files = [AddFile {
            src: base.join(src),
            dst: PathBuf::from(dst),
            bare: false,
        }];
        stage_added_files_in(&dest, &files, mode, "--add-file", &root)
    };
    for (src, mode) in [
        ("dir/l", SymlinkMode::Preserve),
        ("mine", SymlinkMode::CopyAll),
    ] {
        let msg = format!("{:#}", stage(src, "/x", mode).unwrap_err());
        assert!(msg.contains("a link in the root leads outside it"), "{msg}");
        assert!(fs::symlink_metadata(dest.join("x")).is_err(), "{src}");
    }
    stage("mine", "/kept", SymlinkMode::Preserve).unwrap();
    assert_eq!(fs::read_link(dest.join("kept")).unwrap(), root.join("a/l"));
    // No hint for a missing source on the host, or another error in the root.
    fs::write(root.join("f"), b"").unwrap();
    let cases = [
        (base.join("missing"), "No such file or directory"),
        (root.join("f/x"), "Not a directory"),
    ];
    for (src, cause) in cases {
        let files = [AddFile {
            src,
            dst: PathBuf::from("/y"),
            bare: false,
        }];
        let err = stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root)
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(!msg.contains("leads outside it"), "{msg}");
        assert!(msg.contains(cause), "{msg}");
    }
}

// TASK-563. An --add-file source's kind is read inside the root, also when its directory is
// swapped for a host link after `locate` found it. The host has a directory there.
#[test]
fn an_add_file_dir_swapped_after_locate_is_not_judged_by_the_host() {
    fn swap(src: &Path) {
        let dir = src.parent().unwrap();
        let host = dir.parent().unwrap().parent().unwrap().join("host");
        crate::resolver::tests::swap_dir(dir, &host);
    }
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        make_file(&root.join("etc/app.conf"), b"root");
        fs::create_dir_all(base.join("host/app.conf")).unwrap();
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let files = [AddFile {
            src: root.join("etc/app.conf"),
            dst: PathBuf::from("/etc/app.conf"),
            bare: false,
        }];
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let mut hooks = AddFileHooks {
            after_walk: |_: &Path| {},
            after_locate: swap,
            after_kind: |_: &Path| {},
        };
        let result = stage_added_files_with(
            &dest,
            &files,
            SymlinkMode::CopyAll,
            "--add-file",
            &root,
            &mut hooks,
        );
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        assert_not_found(&result.unwrap_err().context(format!("walk: {walk}")));
    }
}

// TASK-563. A --sysroot locale is looked for inside the root: a link that climbs out of it
// names nothing there, so the locale comes from the host fallback, with its warning.
#[test]
fn a_sysroot_locale_through_a_climbing_link_is_not_the_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (root, host) = (base.join("root"), base.join("fakehost"));
    let name = "xx_XX.UTF-8";
    make_file(&base.join("hostloc/LC_CTYPE"), b"HOST SECRET");
    make_file(
        &host.join("usr/lib/locale").join(name).join("LC_CTYPE"),
        b"fallback",
    );
    fs::create_dir_all(root.join("usr/lib/locale")).unwrap();
    std::os::unix::fs::symlink(
        "../../../../hostloc",
        root.join("usr/lib/locale").join(name),
    )
    .unwrap();
    let dest = base.join("dest");
    let warnings = stage_locales_with_host(&dest, &[name.to_string()], &root, &host).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        fs::read(dest.join("usr/lib/locale").join(name).join("LC_CTYPE")).unwrap(),
        b"fallback"
    );
}

// TASK-563. The loader's machine is read inside the root.
#[test]
fn the_loaders_machine_is_read_in_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    // This test program, as an aarch64 ELF (or x86_64 on an aarch64 host).
    let mut bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    let other = match crate::resolver::host_machine() {
        goblin::elf::header::EM_AARCH64 => goblin::elf::header::EM_X86_64,
        _ => goblin::elf::header::EM_AARCH64,
    };
    bytes[18..20].copy_from_slice(&other.to_le_bytes());
    make_file(&base.join("host/ld.so"), &bytes);
    make_file(&root.join("in/ld.so"), &bytes);
    std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
    let with_loader = |source: PathBuf| Resolution {
        sysroot: crate::resolver::Root::new(root.clone()),
        interpreter: Some(ResolvedInterp {
            image_path: PathBuf::from("/lib/ld.so"),
            source,
        }),
        ..Default::default()
    };
    assert_eq!(
        foreign_loader(&with_loader(root.join("in/ld.so"))),
        Some(other)
    );
    assert_eq!(foreign_loader(&with_loader(root.join("d/ld.so"))), None);
}

// TASK-563. A runtime extra found in the root is copied from inside it, also when its
// directory is swapped for a host link after the walk found it.
#[test]
fn a_runtime_extra_dir_swapped_after_the_walk_copies_no_host_byte() {
    let cases: [(RuntimeExtras, &str); 3] = [
        (
            RuntimeExtras {
                ca_certs: true,
                ..Default::default()
            },
            CA_BUNDLE,
        ),
        (
            RuntimeExtras {
                tz: true,
                ..Default::default()
            },
            "/etc/localtime",
        ),
        (
            RuntimeExtras {
                init: true,
                ..Default::default()
            },
            "/usr/bin/tini-static",
        ),
    ];
    for (extras, image) in cases {
        for walk in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let root = base.join("root");
            let at = root.join(image.trim_start_matches('/'));
            make_file(&at, b"root");
            let name = at.file_name().unwrap();
            make_file(&base.join("host").join(name), b"HOST SECRET");
            let dir = at.parent().unwrap().to_path_buf();
            SWAP.with(|swap| *swap.borrow_mut() = Some((dir, base.join("host"))));
            let dest = base.join("dest");
            let from = ExtrasFrom {
                root: &root,
                machine: None,
            };
            crate::resolver::FORCE_WALK.with(|force| force.set(walk));
            let result = stage_runtime_extras_with(
                &dest,
                extras,
                from,
                &mut Starts::default(),
                &mut swap_once,
            );
            crate::resolver::FORCE_WALK.with(|force| force.set(false));
            assert!(
                SWAP.with(|swap| swap.borrow().is_none()),
                "{image}: no swap"
            );
            assert_eq!(
                host_secret_in(&dest),
                Vec::<PathBuf>::new(),
                "{image} {walk}"
            );
            assert!(result.is_err(), "{image} walk: {walk}");
        }
    }
}

// TASK-563. A tini candidate is judged static by its bytes in the root, not the host's.
#[test]
fn a_tini_candidate_is_judged_static_in_the_root() {
    use goblin::elf::section_header::SHT_PROGBITS;
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let payload = crate::resolver::tests::go_payload(64, 16);
    let static_elf = crate::resolver::tests::go_elf(&payload, 0x1000, 4, Some(SHT_PROGBITS));
    make_file(&base.join("host/tini"), &static_elf);
    make_file(&root.join("in/tini"), &static_elf);
    std::os::unix::fs::symlink("../host", root.join("d")).unwrap();
    let (_, warning) = pick_tini(&root, [root.join("in/tini")]).unwrap();
    assert_eq!(warning, None);
    let (_, warning) = pick_tini(&root, [root.join("d/tini")]).unwrap();
    assert!(warning.is_some(), "the host's tini was read as the root's");
}

// TASK-563. An --add-file source is copied from inside the root, also when its directory
// is swapped for a host link after its kind was checked.
#[test]
fn an_add_file_dir_swapped_before_the_copy_copies_no_host_byte() {
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        make_file(&root.join("etc/app.conf"), b"root");
        make_file(&base.join("host/app.conf"), b"HOST SECRET");
        SWAP.with(|swap| *swap.borrow_mut() = Some((root.join("etc"), base.join("host"))));
        let dest = base.join("dest");
        fs::create_dir_all(&dest).unwrap();
        let files = [AddFile {
            src: root.join("etc/app.conf"),
            dst: PathBuf::from("/etc/app.conf"),
            bare: false,
        }];
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let mut hooks = AddFileHooks {
            after_walk: |_: &Path| {},
            after_locate: |_: &Path| {},
            after_kind: swap_once,
        };
        let result = stage_added_files_with(
            &dest,
            &files,
            SymlinkMode::CopyAll,
            "--add-file",
            &root,
            &mut hooks,
        );
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        assert!(SWAP.with(|swap| swap.borrow().is_none()), "no swap");
        assert_eq!(host_secret_in(&dest), Vec::<PathBuf>::new(), "walk: {walk}");
        assert!(result.is_err(), "walk: {walk}");
    }
}

// TASK-563. libc is read inside the root for the NSS modules' check.
#[test]
fn the_nss_check_reads_libc_in_the_root() {
    let (_tmp, root, host) = crate::resolver::tests::climbing_root();
    let libc = crate::resolver::resolve(
        Path::new("/usr/bin/id"),
        &crate::resolver::Sysroot::new("/"),
    )
    .unwrap()
    .libs
    .into_iter()
    .find(|l| l.soname == "libc.so.6")
    .unwrap();
    fs::copy(&libc.path, host.join("libc.so.6")).unwrap();
    let res = Resolution {
        sysroot: crate::resolver::Root::new(root.clone()),
        libs: vec![ResolvedLib {
            soname: "libc.so.6".into(),
            path: root.join("d/libc.so.6"),
        }],
        ..Default::default()
    };
    let dest = root.parent().unwrap().join("dest");
    fs::create_dir_all(&dest).unwrap();
    let err = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap_err();
    assert_not_found(&err);
}

// TASK-563. Under `--sysroot`, the binary and the loader are copied from inside the root.
#[test]
fn the_binary_and_the_loader_are_copied_from_the_root() {
    let (_tmp, root, host) = crate::resolver::tests::climbing_root();
    make_file(&host.join("exe"), b"HOST SECRET");
    make_file(&host.join("ld.so"), b"HOST SECRET");
    make_file(&root.join("in/exe"), b"binary");
    make_file(&root.join("in/ld.so"), b"LOADER");
    let res = |loader: &Path| Resolution {
        sysroot: crate::resolver::Root::new(root.clone()),
        interpreter: Some(ResolvedInterp {
            image_path: PathBuf::from("/lib/ld.so"),
            source: loader.to_path_buf(),
        }),
        ..Default::default()
    };
    let dest = root.parent().unwrap().join("dest");
    let stage = |binary: &Path, loader: &Path| {
        let _ = fs::remove_dir_all(&dest);
        stage(binary, &res(loader), &dest, SymlinkMode::CopyAll)
    };
    stage(&root.join("in/exe"), &root.join("in/ld.so")).unwrap();
    for (binary, loader) in [("d/exe", "in/ld.so"), ("in/exe", "d/ld.so")] {
        let result = stage(&root.join(binary), &root.join(loader));
        assert_eq!(
            host_secret_in(&dest),
            Vec::<PathBuf>::new(),
            "{binary} {loader}"
        );
        assert!(result.is_err(), "{binary} {loader}");
    }
}

// TASK-563. The same --add-file link with no swap is placed with its value in the root.
#[test]
fn an_add_file_link_in_a_sysroot_keeps_its_value() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    std::os::unix::fs::symlink("in-root", root.join("etc/app.conf")).unwrap();
    std::os::unix::fs::symlink("top", root.join("top.conf")).unwrap();
    let dest = base.join("dest");
    fs::create_dir_all(&dest).unwrap();
    let files =
        [("etc/app.conf", "/etc/app.conf"), ("top.conf", "/top.conf")].map(|(src, dst)| AddFile {
            src: root.join(src),
            dst: PathBuf::from(dst),
            bare: false,
        });
    stage_added_files_in(&dest, &files, SymlinkMode::Preserve, "--add-file", &root).unwrap();
    assert_eq!(
        fs::read_link(dest.join("etc/app.conf")).unwrap(),
        Path::new("in-root")
    );
    assert_eq!(
        fs::read_link(dest.join("top.conf")).unwrap(),
        Path::new("top")
    );
}

// TASK-562. A --sysroot locale directory swapped for a host link after the walk is not
// copied from the host, through openat2 and its fallback walk.
#[test]
fn a_sysroot_locale_dir_swapped_for_a_host_link_reads_no_host_byte() {
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        let dir = root.join("usr/lib/locale/xx_XX.UTF-8");
        make_file(&dir.join("LC_CTYPE"), b"root");
        make_file(&base.join("host/LC_CTYPE"), b"HOST SECRET");
        fs::rename(&dir, root.join("usr/lib/locale/walked")).unwrap();
        std::os::unix::fs::symlink(base.join("host"), &dir).unwrap();
        let target = base.join("dest/usr/lib/locale/xx_XX.UTF-8");
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let result = copy_dir_into(&root, &dir, &target);
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        assert!(
            walk_files(&base.join("dest"))
                .iter()
                .all(|f| fs::read(f).unwrap() != b"HOST SECRET"),
            "walk: {walk}: the host's locale shipped"
        );
        assert!(result.is_err(), "walk: {walk}");
    }
}

// TASK-562. A locale file swapped for a link after its directory was listed fails its open
// (ELOOP), so the link is never followed, in the locale folder or one below it.
#[test]
fn a_locale_entry_swapped_for_a_link_after_the_listing_is_refused() {
    for name in ["LC_CTYPE", "LC_MESSAGES/SYS_LC_MESSAGES"] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let src = base.join("locale");
        let entry = make_file(&src.join(name), b"locale");
        let secret = base.join("secret");
        fs::write(&secret, b"HOST SECRET").unwrap();
        let mut swap = |from: &Path| {
            if from == entry {
                fs::remove_file(from).unwrap();
                std::os::unix::fs::symlink(&secret, from).unwrap();
            }
        };
        let result = copy_dir_into_with(Path::new("/"), &src, &base.join("dest"), &mut swap);
        let msg = format!("{:#}", result.expect_err(name));
        assert!(
            msg.contains(&format!("{name} is neither a file nor a directory")),
            "{msg}"
        );
        assert!(!base.join("dest").join(name).exists(), "{name}");
    }
}

// Build a fake source file with known bytes and return its canonical path.
fn make_file(path: &Path, bytes: &[u8]) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    fs::canonicalize(path).unwrap()
}

// A minimal x86-64 ELF executable: no program headers (static), or one PT_INTERP.
fn tiny_elf(interp: Option<&str>) -> Vec<u8> {
    let phnum: u16 = interp.is_some().into();
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    b.extend(2u16.to_le_bytes()); // ET_EXEC
    b.extend(62u16.to_le_bytes()); // EM_X86_64
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes()); // e_entry
    b.extend(if phnum == 0 { 0u64 } else { 64u64 }.to_le_bytes()); // e_phoff
    b.extend(0u64.to_le_bytes()); // e_shoff
    b.extend(0u32.to_le_bytes());
    for half in [64u16, 56, phnum, 64, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    if let Some(interp) = interp {
        let len = interp.len() as u64 + 1;
        b.extend(3u32.to_le_bytes()); // PT_INTERP
        b.extend(4u32.to_le_bytes());
        for word in [120u64, 120, 120, len, len, 1] {
            b.extend(word.to_le_bytes());
        }
        b.extend(interp.as_bytes());
        b.push(0);
    }
    b
}

// A minimal 64-bit shared object (`ET_DYN`) for the ELF machine `machine`.
fn tiny_so(machine: u16) -> Vec<u8> {
    let mut b = tiny_elf(None);
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b
}

#[test]
fn tiny_elf_fixtures_parse_as_static_and_dynamic() {
    let info = crate::resolver::parse_elf_info(&tiny_elf(None)).unwrap();
    assert!(info.interpreter.is_none() && info.needed.is_empty());
    let info = crate::resolver::parse_elf_info(&tiny_elf(Some("/lib64/ld.so"))).unwrap();
    assert_eq!(info.interpreter.as_deref(), Some("/lib64/ld.so"));
}

#[test]
fn pick_tini_prefers_a_static_tini_over_an_earlier_dynamic_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dynamic = make_file(&tmp.path().join("tini"), &tiny_elf(Some("/lib64/ld.so")));
    let fixed = make_file(&tmp.path().join("tini-static"), &tiny_elf(None));
    // Dynamic listed first: the ELF check, not the order, decides.
    let (path, warning) = pick_tini(Path::new("/"), [dynamic, fixed.clone()]).unwrap();
    assert_eq!(path, fixed);
    assert_eq!(warning, None);
}

#[test]
fn pick_tini_takes_a_lone_static_tini_without_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let fixed = make_file(&tmp.path().join("tini-static"), &tiny_elf(None));
    let missing = tmp.path().join("absent/tini");
    assert_eq!(
        pick_tini(Path::new("/"), [missing, fixed.clone()]).unwrap(),
        (fixed, None)
    );
}

#[test]
fn pick_tini_falls_back_to_a_dynamic_tini_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let dynamic = make_file(&tmp.path().join("tini"), &tiny_elf(Some("/lib64/ld.so")));
    // Not an ELF at all: not static either, and the first dynamic candidate still wins.
    let junk = make_file(&tmp.path().join("tini-junk"), b"#!/bin/sh\n");
    let (path, warning) = pick_tini(Path::new("/"), [dynamic.clone(), junk]).unwrap();
    assert_eq!(path, dynamic);
    let warning = warning.expect("a dynamic tini warns");
    assert!(warning.contains("not a static binary"), "{warning}");
    assert!(warning.contains("tini-static"), "{warning}");
    assert!(
        warning.contains(&dynamic.display().to_string()),
        "{warning}"
    );
}

#[test]
fn pick_tini_skips_a_directory_and_fails_when_nothing_is_found() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tini");
    fs::create_dir(&dir).unwrap();
    let err = pick_tini(Path::new("/"), [dir, tmp.path().join("absent")]).unwrap_err();
    assert!(err.to_string().contains("no tini binary found"), "{err}");
}

// Under --sysroot the CA bundle, the zone file and tini come from the root, through its
// own links, and the CA source is recorded for the package convention.
#[test]
fn runtime_extras_under_a_sysroot_come_from_the_root() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("root");
    let bundle = make_file(&root.join("etc/ca/bundle.crt"), b"root bundle");
    fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
    symlink("/etc/ca/bundle.crt", root.join(&CA_BUNDLE[1..])).unwrap();
    let zone = make_file(&root.join("usr/share/zoneinfo/UTC"), b"TZif root");
    symlink("/usr/share/zoneinfo/UTC", root.join("etc/localtime")).unwrap();
    let tini = make_file(&root.join("usr/bin/tini-static"), &tiny_elf(None));
    let dest = tmp.path().join("dest");
    let extras = RuntimeExtras {
        ca_certs: true,
        tz: true,
        init: true,
        ..Default::default()
    };
    let from = ExtrasFrom {
        root: &root,
        machine: Some(crate::resolver::host_machine()),
    };
    let result = stage_runtime_extras_in(&dest, &extras, from).unwrap();
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    assert_eq!(result.ca_source, Some(bundle));
    assert_eq!(
        fs::read(dest.join(&CA_BUNDLE[1..])).unwrap(),
        b"root bundle"
    );
    assert_eq!(
        result.copied,
        [
            (zone, PathBuf::from("/etc/localtime")),
            (tini.clone(), PathBuf::from("/tini"))
        ]
    );
    assert_eq!(fs::read(dest.join("etc/localtime")).unwrap(), b"TZif root");
    assert_eq!(
        fs::read(dest.join("tini")).unwrap(),
        fs::read(tini).unwrap()
    );
}

// A machine this host cannot run: x86_64 on aarch64, and aarch64 anywhere else.
fn foreign_machine() -> u16 {
    use goblin::elf::header::{EM_AARCH64 as ARM, EM_X86_64 as X86};
    let host = crate::resolver::host_machine();
    // The first of the two that is not the host, as one expression with no branch.
    [ARM, X86].into_iter().find(|&m| m != host).unwrap()
}

// A foreign-arch image does not take this host's tini, so a root without one is a usage
// error.
#[test]
fn a_sysroot_without_tini_refuses_a_foreign_init() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let from = ExtrasFrom {
        root: &root,
        machine: Some(foreign_machine()),
    };
    let init = RuntimeExtras {
        init: true,
        ..Default::default()
    };
    let err = stage_runtime_extras_in(&tmp.path().join("a"), &init, from).unwrap_err();
    assert!(
        err.downcast_ref::<crate::error::UsageError>().is_some(),
        "{err}"
    );
    assert!(err.to_string().contains("has no tini"), "{err}");
}

// A same-arch image can run this host's tini, so it is staged, and the note says so.
#[test]
fn a_sysroot_without_tini_stages_the_host_s_for_a_same_arch_image() {
    // CI installs tini in the coverage job only, so the test job has none.
    optional!(find_tini().ok(), "tini is not installed");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let native = ExtrasFrom {
        root: &root,
        machine: Some(crate::resolver::host_machine()),
    };
    let init = RuntimeExtras {
        init: true,
        ..Default::default()
    };
    let result = stage_runtime_extras_in(&tmp.path().join("c"), &init, native).unwrap();
    assert!(
        result.warnings[0].starts_with("--init: --sysroot"),
        "{:?}",
        result.warnings
    );
}

// TASK-1205. An amd64 kernel runs a 386 program and an amd64 tini in one image.
#[test]
fn a_tini_that_the_host_runs_beside_the_program_gives_no_warning() {
    use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_X86_64};
    for (tini, program, starts) in [
        (EM_X86_64, EM_X86_64, true),
        (EM_X86_64, EM_386, true),
        (EM_386, EM_X86_64, false),
        (EM_X86_64, EM_AARCH64, false),
        (EM_AARCH64, EM_ARM, false),
        (EM_AARCH64, EM_386, false),
    ] {
        assert_eq!(
            tini_starts_beside(tini, program),
            starts,
            "{tini} beside {program}"
        );
    }
    // As above, only the coverage job has a tini.
    let (tini, _) = optional!(find_tini().ok(), "tini is not installed");
    let theirs = crate::resolver::read_elf_info(&tini).unwrap().machine;
    for machine in [EM_386, foreign_machine()] {
        let from = ExtrasFrom {
            root: Path::new("/"),
            machine: Some(machine),
        };
        let (_, note, _) = find_tini_in(from, &mut |_: &Path| {}).unwrap();
        let warned = note.is_some_and(|note| note.contains("so /tini will not start"));
        assert_eq!(warned, !tini_starts_beside(theirs, machine), "{machine}");
    }
}

// A root without a CA bundle takes the host's, and the note says so.
#[test]
fn a_sysroot_without_a_ca_bundle_stages_the_host_s_and_says_so() {
    let bundle = Path::new(CA_BUNDLE).is_file().then_some(());
    required!(bundle, &format!("no CA bundle at {CA_BUNDLE}"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let from = ExtrasFrom {
        root: &root,
        machine: Some(foreign_machine()),
    };
    let ca = RuntimeExtras {
        ca_certs: true,
        ..Default::default()
    };
    let result = stage_runtime_extras_in(&tmp.path().join("b"), &ca, from).unwrap();
    assert_eq!(result.ca_source, Some(PathBuf::from(CA_BUNDLE)));
    assert!(
        result.warnings[0].contains("so this host's is staged"),
        "{:?}",
        result.warnings
    );
}

// `run` with an I/O error at the path `at`.
fn with_error_at<T>(at: &Path, run: impl FnOnce() -> T) -> T {
    crate::resolver::WALK_FAILS_AT.set(Some(at.to_path_buf()));
    let out = run();
    crate::resolver::WALK_FAILS_AT.set(None);
    out
}

fn hidden(at: &Path) -> String {
    format!(
        "{} cannot be read (Input/output error (os error 5))",
        at.display()
    )
}

// TASK-1156. A file that a flag asks for and that an I/O error hides is named, with what is staged.
#[test]
fn an_io_error_on_the_ca_bundle_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, host) = (base.join("root"), base.join("host"));
    let [first, second, ..] = CA_BUNDLE_SOURCES;
    let make = |dir: &Path, image: &str| make_file(&under(dir, Path::new(image)), b"x");
    let find = |root: &Path, at: &Path| {
        let from = ExtrasFrom {
            root,
            machine: None,
        };
        with_error_at(at, || find_ca_bundle(from, &host, &mut |_: &Path| {}))
    };
    let (on_host, in_root) = (make(&host, first), make(&root, first));
    let told = format!(
        "--ca-certs: {}, so this host's {} is staged",
        hidden(&in_root),
        on_host.display()
    );
    assert_eq!(
        find(&root, &in_root).unwrap(),
        (on_host.clone(), Some(told))
    );
    // Another one in the same place.
    for (root, dir, at) in [(&*root, &root, &in_root), (Path::new("/"), &host, &on_host)] {
        let other = make(dir, second);
        let told = format!(
            "--ca-certs: {}, so {} is staged",
            hidden(at),
            other.display()
        );
        assert_eq!(find(root, at).unwrap(), (other, Some(told)));
    }
}

#[test]
fn an_io_error_on_the_time_zone_file_of_a_root_is_named() {
    let on_host = fs::canonicalize("/etc/localtime").ok();
    let on_host = optional!(on_host, "no /etc/localtime");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let in_root = make_file(&root.join("etc/localtime"), b"TZif root");
    let from = ExtrasFrom {
        root: &root,
        machine: None,
    };
    let tz = RuntimeExtras {
        tz: true,
        ..Default::default()
    };
    let dest = root.join("dest");
    let result = with_error_at(&in_root, || stage_runtime_extras_in(&dest, &tz, from)).unwrap();
    let told = format!(
        "--tz: {}, so this host's {} is staged",
        hidden(&in_root),
        on_host.display()
    );
    assert_eq!(result.warnings, [told]);
}

#[test]
fn an_io_error_on_a_tini_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let gone = make_file(&root.join("usr/bin/tini-static"), &tiny_elf(None));
    let other = make_file(&root.join("sbin/tini-static"), &tiny_elf(None));
    let from = |machine| ExtrasFrom {
        root: &root,
        machine,
    };
    let find = |machine| with_error_at(&gone, || find_tini_in(from(machine), &mut |_: &Path| {}));
    let (tini, note, dynamic) = find(None).unwrap();
    let told = format!(
        "--init: {}, so {} is staged",
        hidden(&gone),
        other.display()
    );
    assert_eq!((tini, note, dynamic), (other.clone(), Some(told), None));
    // With no other one in the root, a foreign image is refused as before.
    fs::remove_file(&other).unwrap();
    let err = find(Some(foreign_machine())).unwrap_err();
    assert!(crate::error::is_usage(&err), "{err}");
    let told = format!(
        "--init: {}, and this host's tini is built for",
        hidden(&gone)
    );
    assert!(err.to_string().starts_with(&told), "{err}");

    // On the host, also if the error comes only with the read: `mem` has nothing at its start.
    let mem = PathBuf::from("/proc/self/mem");
    let fixed = make_file(&other, &tiny_elf(None));
    for (at, first) in [(&*gone, &gone), (Path::new("/none"), &mem)] {
        let pick = || pick_tini(Path::new("/"), [first.clone(), fixed.clone()]);
        let (picked, unread) = with_error_at(at, || note_unread(pick));
        assert_eq!(picked.unwrap(), (fixed.clone(), None));
        assert_eq!(unread.unwrap().to_string(), hidden(first));
    }
    // TASK-1173. The only one is staged itself, so no note says that it comes in its own place.
    let (picked, unread) = note_unread(|| pick_tini(Path::new("/"), [mem.clone()]));
    assert_eq!((picked.unwrap().0, unread), (mem.clone(), None));
    // An earlier one still gets its note.
    let pick = || pick_tini(Path::new("/"), [gone.clone(), mem.clone()]);
    let (picked, unread) = with_error_at(&gone, || note_unread(pick));
    assert_eq!(picked.unwrap().0, mem);
    assert_eq!(unread.unwrap().to_string(), hidden(&gone));
    // CI installs tini in the coverage job only, so the test job has none.
    let (on_host, _) = optional!(find_tini().ok(), "tini is not installed");
    fs::remove_file(&fixed).unwrap();
    let (tini, note, _) = find(None).unwrap();
    let told = format!(
        "--init: {}, so this host's {} is staged",
        hidden(&gone),
        on_host.display()
    );
    assert_eq!((tini, note), (on_host, Some(told)));
}

#[test]
fn an_io_error_on_an_nss_module_is_named() {
    let name = "libnss_dns.so.2";
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (in_root, _) = replaced_fixture(&base, &[], "/bin/app");
    let (_tmp, on_host, dest) = nss_fixture();
    for (res, dest) in [(in_root, base.join("dest")), (on_host, dest)] {
        let at = glibc(&res).unwrap().path.with_file_name(name);
        let stage = || stage_default_includes(&res, &dest, &NssSelection::default());
        let report = with_error_at(&at, stage).unwrap();
        let told = format!("the NSS module {name} is not staged: {}", hidden(&at));
        assert_eq!(report.warnings, [told]);
    }
}

#[test]
fn an_io_error_on_a_locale_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, host) = (base.join("root"), base.join("host"));
    // A name that localedef cannot build.
    let locale = "usr/lib/locale/xx";
    for dir in [&root, &host] {
        make_file(&dir.join(locale).join("LC_CTYPE"), b"x");
    }
    let stage = || stage_locales_with_host(&base.join("dest"), &["xx".into()], &root, &host);
    let at = root.join(locale);
    let told = format!(
        "--locale xx: {}, so it comes from this host, and the root's libc may not read it. Compile \
         it in the root to match",
        hidden(&at)
    );
    assert_eq!(with_error_at(&at, stage).unwrap(), [told]);

    let sources = Path::new("/usr/share/i18n/locales/en_US");
    let builds = Path::new("/usr/bin/localedef").exists() && sources.exists();
    optional!(builds.then_some(()), "this host cannot compile a locale");
    let name = "en_US.UTF-8";
    let at = make_file(
        &host.join("usr/lib/locale").join(name).join("LC_CTYPE"),
        b"x",
    );
    let at = at.parent().unwrap();
    let dest = base.join("built");
    let stage = || stage_locales_with_host(&dest, &[name.into()], Path::new("/"), &host);
    let told = format!(
        "--locale {name}: {}, so localedef compiles the locale",
        hidden(at)
    );
    assert_eq!(with_error_at(at, stage).unwrap(), [told]);
    assert_ne!(
        fs::read(dest.join(at.strip_prefix(&host).unwrap()).join("LC_CTYPE")).unwrap(),
        b"x"
    );
}

// TASK-687. libc and the loader swapped for ELFs of another machine after the resolver read
// them: the NSS modules are still judged against the libc that ships, and the cache is still
// built for the loader that ships.
#[test]
fn a_libc_or_loader_swapped_after_the_resolution_is_not_read_again() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    let id = Path::new("/usr/bin/id");
    let host = crate::resolver::Sysroot::new("/");
    let on_host = crate::resolver::resolve(id, &host).unwrap();
    let copy = |from: &Path, image: &Path| {
        let at = under(&root, image);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::copy(from, &at).unwrap();
        at
    };
    let app = copy(id, id);
    for lib in &on_host.libs {
        copy(&lib.path, &lib.path.with_file_name(&lib.soname));
    }
    let interp = on_host.interpreter.unwrap();
    copy(&interp.source, &interp.image_path);

    let res = crate::resolver::resolve(&app, &crate::resolver::Sysroot::new(&root)).unwrap();
    let libc = glibc(&res).unwrap().path.clone();
    let modules = NssSelection::default().modules();
    for name in &modules {
        let so = tiny_so(crate::resolver::host_machine());
        make_file(&libc.with_file_name(name), &so);
    }
    let loader = res.interpreter.as_ref().unwrap().source.clone();
    for swapped in [&libc, &loader] {
        fs::remove_file(swapped).unwrap();
        fs::write(swapped, tiny_so(foreign_machine())).unwrap();
    }

    assert_eq!(foreign_loader(&res), None);
    let dest = base.join("dest");
    let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
    assert_eq!(report.warnings, [] as [String; 0]);
    for name in &modules {
        let staged = under(&dest, &res.image_path(&libc.with_file_name(name)));
        assert!(staged.is_file(), "{name}");
    }

    // Modules swapped too fit the libc at the path, but not the one that ships: refused.
    for name in &modules {
        fs::write(libc.with_file_name(name), tiny_so(foreign_machine())).unwrap();
    }
    let dest = base.join("swapped");
    let err = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("another ELF class or machine than libc"),
        "{err}"
    );
}

// TASK-594, TASK-734. The Debian path wins, then the RHEL family's two in order, then
// openSUSE's, on the host and inside a root. With none, the error names each path.
#[test]
fn the_ca_bundle_is_found_at_the_debian_path_then_the_others_in_order() {
    // Spelled out, so a change of the order in `CA_BUNDLE_SOURCES` fails here.
    let images = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ];
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, host) = (base.join("root"), base.join("host"));
    fs::create_dir_all(&root).unwrap();
    let find = |root: &Path| {
        let from = ExtrasFrom {
            root,
            machine: None,
        };
        find_ca_bundle(from, &host, &mut |_: &Path| {})
    };

    // A folder at the first path is no bundle, on the host or in the root.
    for dir in [&host, &root] {
        fs::create_dir_all(under(dir, Path::new(images[0]))).unwrap();
    }
    let on_host = format!("{:#}", find(Path::new("/")).unwrap_err());
    let in_root = format!("{:#}", find(&root).unwrap_err());
    for image in images {
        assert!(on_host.contains(image), "{on_host}");
        assert!(in_root.contains(image), "{in_root}");
    }
    let fix = format!("--add-file BUNDLE:{}", images[0]);
    assert!(on_host.contains(&fix), "{on_host}");
    assert!(!on_host.contains("--sysroot"), "{on_host}");
    assert!(in_root.contains(&root.display().to_string()), "{in_root}");

    // From the last to the first, so each new file must win over those already there. The
    // folder at the first path stays until its file comes, and is passed over.
    let make_file = |at: &Path, bytes: &[u8]| {
        let _ = fs::remove_dir(at);
        make_file(at, bytes)
    };
    for image in images.iter().rev() {
        let bundle = make_file(&under(&host, Path::new(image)), b"host");
        assert_eq!(find(Path::new("/")).unwrap(), (bundle.clone(), None));
        let (found, warning) = find(&root).unwrap();
        assert_eq!(found, bundle);
        let warning = warning.expect("the host's bundle under --sysroot warns");
        assert!(warning.contains("has no CA bundle, so this host's is staged"));
    }
    for image in images.iter().rev() {
        let bundle = make_file(&under(&root, Path::new(image)), b"root");
        assert_eq!(find(&root).unwrap(), (bundle, None));
    }
}

// TASK-594. A root laid out as RHEL's, whose bundle is a link, stages it at the Debian path.
#[test]
fn a_rhel_sysroots_ca_bundle_is_staged_at_the_debian_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("root");
    let pem = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
    let bundle = make_file(&root.join(pem), b"rhel bundle");
    fs::create_dir_all(root.join("etc/pki/tls/certs")).unwrap();
    std::os::unix::fs::symlink(
        Path::new("/").join(pem),
        root.join("etc/pki/tls/certs/ca-bundle.crt"),
    )
    .unwrap();
    let dest = tmp.path().join("dest");
    let from = ExtrasFrom {
        root: &root,
        machine: None,
    };
    let ca = RuntimeExtras {
        ca_certs: true,
        ..Default::default()
    };
    let result = stage_runtime_extras_in(&dest, &ca, from).unwrap();
    assert_eq!(result.ca_source, Some(bundle));
    assert_eq!(result.warnings, [] as [String; 0]);
    assert_eq!(
        fs::read(dest.join(&CA_BUNDLE[1..])).unwrap(),
        b"rhel bundle"
    );
}

// A compiled locale under --sysroot is copied from there, with no warning.
#[test]
fn a_locale_under_a_sysroot_is_copied_from_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("root");
    make_file(&root.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"), b"ctype");
    let dest = tmp.path().join("dest");
    let warnings = stage_locales_in(&dest, &["xx_XX.UTF-8".to_string()], &root).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
        b"ctype"
    );
}

// A locale the root lacks comes from this host, with a warning that says so. A fake host
// root stands in for `/`, so the warning is checked on any machine.
#[test]
fn a_locale_missing_from_a_sysroot_comes_from_the_host_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    fs::create_dir_all(root.join("usr/lib/locale")).unwrap();
    let host = base.join("host");
    make_file(
        &host.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"),
        b"host ctype",
    );
    make_file(&host.join("usr/lib/locale/x\ny/LC_CTYPE"), b"host ctype");
    let dest = base.join("dest");
    let warnings =
        stage_locales_with_host(&dest, &["xx_XX.UTF-8".into(), "x\ny".into()], &root, &host)
            .unwrap();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    // The report escapes a whole line that still holds such a character, the root with it.
    assert!(warnings[1].contains(r"no /usr/lib/locale/x\ny, so"));
    assert!(!warnings[1].contains(crate::display::breaks_a_line));
    let expected = format!(
        "--locale xx_XX.UTF-8: --sysroot {} has no /usr/lib/locale/xx_XX.UTF-8, so it comes \
         from this host",
        root.display()
    );
    assert!(warnings[0].starts_with(&expected), "{warnings:?}");
    assert_eq!(
        fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
        b"host ctype"
    );
}

// With no --sysroot there is nothing to fall back from, so a host locale stages silently.
#[test]
fn a_host_locale_with_no_sysroot_stages_without_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let host = base.join("host");
    make_file(
        &host.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE"),
        b"host ctype",
    );
    let dest = base.join("dest");
    let warnings =
        stage_locales_with_host(&dest, &["xx_XX.UTF-8".to_string()], Path::new("/"), &host)
            .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        fs::read(dest.join("usr/lib/locale/xx_XX.UTF-8/LC_CTYPE")).unwrap(),
        b"host ctype"
    );
}

#[test]
fn stage_runtime_extras_without_init_has_no_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let result = stage_runtime_extras(tmp.path(), &RuntimeExtras::default()).unwrap();
    assert!(result.warnings.is_empty() && result.tini_image_path.is_none());
}

// A staged tree that holds only the bundle.
fn tree_with_ca_bundle() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    make_file(&under(tmp.path(), Path::new(CA_BUNDLE)), b"bundle");
    tmp
}

#[test]
fn each_ca_bundle_link_leads_to_the_staged_bundle_by_a_relative_value() {
    let tmp = tree_with_ca_bundle();
    assert_eq!(stage_ca_bundle_links(tmp.path()).unwrap(), [""; 0]);
    // Spelled out, so a changed path fails here. Relative, so each resolves wherever the tree
    // is mounted.
    for (link, value) in [
        ("etc/ssl/cert.pem", "certs/ca-certificates.crt"),
        ("etc/ssl/ca-bundle.pem", "certs/ca-certificates.crt"),
        (
            "etc/pki/tls/certs/ca-bundle.crt",
            "../../../ssl/certs/ca-certificates.crt",
        ),
        (
            "etc/pki/tls/cert.pem",
            "../../ssl/certs/ca-certificates.crt",
        ),
        (
            "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "../../../../ssl/certs/ca-certificates.crt",
        ),
        (
            "var/lib/ca-certificates/ca-bundle.pem",
            "../../../etc/ssl/certs/ca-certificates.crt",
        ),
    ] {
        let link = tmp.path().join(link);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new(value), "{link:?}");
        assert_eq!(fs::read(&link).unwrap(), b"bundle", "{link:?}");
    }
}

#[test]
fn a_file_at_a_ca_bundle_link_or_above_it_is_kept_with_a_warning() {
    let tmp = tree_with_ca_bundle();
    let own = ["etc/ssl/cert.pem", "etc/pki", "var/lib/ca-certificates"]
        .map(|at| make_file(&tmp.path().join(at), b"mine"));
    let warnings = stage_ca_bundle_links(tmp.path()).unwrap();
    for own in own {
        assert!(fs::symlink_metadata(&own).unwrap().is_file(), "{own:?}");
        assert_eq!(fs::read(&own).unwrap(), b"mine");
    }
    assert_eq!(
        fs::read(tmp.path().join("etc/ssl/ca-bundle.pem")).unwrap(),
        b"bundle"
    );
    let not_linked =
        |link: &str, why: &str| format!("--ca-certs: {link} is not linked to the CA bundle: {why}");
    let pki = "/etc/pki is not a directory in the image";
    assert_eq!(
        warnings,
        [
            not_linked("/etc/ssl/cert.pem", "the image already has that path"),
            not_linked("/etc/pki/tls/certs/ca-bundle.crt", pki),
            not_linked("/etc/pki/tls/cert.pem", pki),
            not_linked("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", pki),
            not_linked(
                "/var/lib/ca-certificates/ca-bundle.pem",
                "/var/lib/ca-certificates is not a directory in the image"
            ),
        ]
    );
}

// Else a staged directory link could make a link's place the bundle itself.
#[test]
fn no_ca_bundle_link_has_the_file_name_of_the_bundle() {
    let name = Path::new(CA_BUNDLE).file_name();
    assert!(CA_BUNDLE_LINKS
        .iter()
        .all(|link| Path::new(link).file_name() != name));
}

// The value of a link counts from the directory that a staged link leads to, not from the path.
#[test]
fn a_ca_bundle_link_under_a_staged_directory_link_still_leads_to_the_bundle() {
    use std::os::unix::fs::symlink;
    let read = |tree: &Path, link: &str| {
        let host = staged_path(tree, Path::new(link), false).unwrap();
        fs::read(host).unwrap()
    };
    let tmp = tree_with_ca_bundle();
    fs::create_dir_all(tmp.path().join("etc/pki/tls")).unwrap();
    symlink("/etc/ssl/certs", tmp.path().join("etc/pki/tls/certs")).unwrap();
    symlink("/data", tmp.path().join("var")).unwrap();
    assert_eq!(stage_ca_bundle_links(tmp.path()).unwrap(), [""; 0]);
    for link in CA_BUNDLE_LINKS {
        assert_eq!(read(tmp.path(), link), b"bundle", "{link}");
    }

    // Two of the paths lead to one place here, and the second is no clash. `/etc/ssl` is a link
    // of its own, so `/etc/ssl/cert.pem` goes through one too.
    let tmp = tempfile::tempdir().unwrap();
    make_file(
        &tmp.path().join("opt/deep/ssl/certs/ca-certificates.crt"),
        b"bundle",
    );
    fs::create_dir_all(tmp.path().join("etc/pki")).unwrap();
    symlink("/opt/deep/ssl", tmp.path().join("etc/ssl")).unwrap();
    symlink("../ssl", tmp.path().join("etc/pki/tls")).unwrap();
    assert_eq!(stage_ca_bundle_links(tmp.path()).unwrap(), [""; 0]);
    for link in CA_BUNDLE_LINKS {
        assert_eq!(read(tmp.path(), link), b"bundle", "{link}");
    }
}

#[test]
fn tmp_keeps_a_staged_tmp_directory_and_refuses_anything_else_there() {
    use std::os::unix::fs::PermissionsExt;
    let extras = RuntimeExtras {
        tmp: true,
        ..Default::default()
    };
    let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
    // A library staged under /tmp already made the directory: it stays, with the mode.
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("tmp/lib")).unwrap();
    stage_runtime_extras(tmp.path(), &extras).unwrap();
    assert_eq!(mode(&tmp.path().join("tmp")), TMP_MODE);
    assert!(tmp.path().join("tmp/lib").is_dir());
    // A link there is never followed: the host directory keeps its mode.
    let host = tempfile::tempdir().unwrap();
    let before = mode(host.path());
    let linked = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(host.path(), linked.path().join("tmp")).unwrap();
    let err = stage_runtime_extras(linked.path(), &extras).unwrap_err();
    assert!(err.to_string().contains("not a directory"), "{err}");
    assert_eq!(mode(host.path()), before);
    // A file there is refused too, and keeps its mode.
    let file = tempfile::tempdir().unwrap();
    fs::write(file.path().join("tmp"), b"").unwrap();
    let before = mode(&file.path().join("tmp"));
    let err = stage_runtime_extras(file.path(), &extras).unwrap_err();
    assert!(err.to_string().contains("not a directory"), "{err}");
    assert_eq!(mode(&file.path().join("tmp")), before);
}

#[test]
fn a_fifo_source_fails_without_opening_it() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("plugin.conf");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let root = tmp.path().join("root");
    fs::create_dir(&root).unwrap();
    // No writer ever opens the FIFO, so an open of it never returns.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(
            copy_into(&fifo, Path::new("/"), &root, Path::new("/etc/plugin.conf"))
                .map_err(|e| e.to_string()),
        );
    });
    let err = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the copy blocked")
        .unwrap_err();
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn loader_lands_at_its_pt_interp_path() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let loader = make_file(&src.join("real-ld.so"), b"LOADER");

    let res = Resolution {
        interpreter: Some(ResolvedInterp {
            image_path: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
            source: loader,
        }),
        ..Resolution::default()
    };
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

    let staged_loader = dest.join("lib64/ld-linux-x86-64.so.2");
    assert!(
        staged_loader.exists(),
        "loader must be at its PT_INTERP path"
    );
    assert_eq!(fs::read(&staged_loader).unwrap(), b"LOADER");
}

// The loader is staged before the libraries, so a pack where both fail names the loader.
#[test]
fn the_loader_is_staged_before_the_libraries() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let mut res = with_interp("/lib64/ld.so", &src.join("gone-ld.so"));
    res.libs = with_lib("libgone.so.1", &src.join("libgone.so.1")).libs;
    let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("gone-ld.so"), "{err}");
    assert!(!err.contains("libgone"), "{err}");
}

// A musl resolution under `src`: the loader, and the system dirs its search used.
fn musl_res(src: &Path, system_dirs: &[&str]) -> Resolution {
    let loader = make_file(&src.join("lib/ld-musl-x86_64.so.1"), b"MUSL");
    let mut res = with_interp("/lib/ld-musl-x86_64.so.1", &loader);
    res.musl = Some(crate::resolver::MuslSearch {
        path_file: PathBuf::from("/etc/ld-musl-x86_64.path"),
        system_dirs: system_dirs.iter().map(PathBuf::from).collect(),
        links: Vec::new(),
        other_path_files: Vec::new(),
        source_dirs: Vec::new(),
        late_links: Vec::new(),
        late_dirs: Vec::new(),
    });
    res
}

// D7: a musl image gets no ld.so.conf or ld.so.cache, so `ldconfig` never runs. D3: no path
// file while every library the system search found is in a default directory.
#[test]
fn a_musl_stage_builds_no_cache_and_needs_no_path_file_in_the_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let res = musl_res(&src, &["/lib", "/usr/lib"]);
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    assert_eq!(
        fs::read(dest.join("lib/ld-musl-x86_64.so.1")).unwrap(),
        b"MUSL"
    );
    for absent in [
        "etc/ld.so.conf",
        "etc/ld.so.cache",
        "etc/ld-musl-x86_64.path",
    ] {
        assert!(!dest.join(absent).exists(), "{absent} was written");
    }
}

// TASK-302: a static binary has no loader to read a cache, so the stage writes no
// ld.so.conf or ld.so.cache and never runs `ldconfig`, which on Alpine is a stub that writes
// no cache. The name-service files still come.
#[test]
fn a_static_stage_builds_no_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), &tiny_elf(None));
    stage_with_includes(
        &binary,
        &Resolution::default(),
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
    .unwrap();
    for absent in ["etc/ld.so.conf", "etc/ld.so.cache"] {
        assert!(!dest.join(absent).exists(), "{absent} was written");
    }
    assert!(dest.join("etc/nsswitch.conf").is_file());
}

// D3: a library outside the defaults puts its dir and the defaults in the file, in the order of the source.
#[test]
fn a_musl_library_outside_the_defaults_writes_the_path_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let mut res = musl_res(&src, &["/usr/lib", "/opt/sys", "/lib"]);
    let path_file = PathBuf::from("/etc/ld-musl-x86_64.path");
    let source = ["/usr/lib", "/opt/unused", "/opt/sys", "/lib"];
    res.musl.as_mut().unwrap().source_dirs = vec![(path_file, source.map(PathBuf::from).into())];
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("etc/ld-musl-x86_64.path")).unwrap(),
        "/usr/lib\n/opt/sys\n/lib\n/usr/local/lib\n"
    );
    assert!(!dest.join("etc/ld.so.cache").exists());
}

// TASK-1225. 2.11.0 wrote no path file for another order of the defaults and no link for a musl libc copy, so
// these cannot fail a pack, and a file of the user stays.
#[test]
fn what_a_musl_image_gets_since_2_12_yields_to_what_is_there() {
    let tmp = tempfile::tempdir().unwrap();
    let mut res = musl_res(&tmp.path().join("src"), &["/usr/lib"]);
    let search = res.musl.as_mut().unwrap();
    let source = vec![PathBuf::from("/usr/lib")];
    search.source_dirs = vec![(search.path_file.clone(), source)];
    let loader = res.interpreter.as_ref().unwrap().source.clone();
    search.late_links = vec![(PathBuf::from("/opt/libcopy.so"), loader)];
    let order = |dest: &Path| MuslLate::of(&res).stage(dest, &mut Made::default());
    let at = "etc/ld-musl-x86_64.path";

    let (dest, copy) = (tmp.path().join("new"), "opt/libcopy.so");
    make_file(&dest.join("lib/ld-musl-x86_64.so.1"), b"MUSL");
    assert_eq!(configure_loader(&dest, &res).unwrap(), Vec::<String>::new());
    assert!(!dest.join(at).exists());
    assert_eq!(order(&dest), Vec::<String>::new());
    let listed = fs::read_to_string(dest.join(at)).unwrap();
    assert_eq!(listed, "/usr/lib\n/lib\n/usr/local/lib\n");
    assert_eq!(fs::read(dest.join(copy)).unwrap(), b"MUSL");

    let dest = tmp.path().join("users");
    make_file(&dest.join("lib/ld-musl-x86_64.so.1"), b"MUSL");
    for file in [at, copy] {
        make_file(&dest.join(file), b"/theirs\n");
    }
    assert_eq!(order(&dest), Vec::<String>::new());
    for file in [at, copy] {
        assert_eq!(fs::read(dest.join(file)).unwrap(), b"/theirs\n");
    }

    let dest = tmp.path().join("blocked");
    make_file(&dest.join("lib/ld-musl-x86_64.so.1"), b"MUSL");
    for file in ["etc", "opt"] {
        make_file(&dest.join(file), b"a file");
    }
    let warnings = order(&dest);
    for (file, warning) in [copy, at].iter().zip(&warnings) {
        let start = format!(
            "the image has no /{file}, so a program that needs it may not start, or can load \
             another copy of a library than here: "
        );
        assert!(warning.starts_with(&start), "{warnings:?}");
    }
    assert_eq!(warnings.len(), 2, "{warnings:?}");
}

// TASK-1225. Two late links with one name that open different files: the first one stays, and hides nothing.
#[test]
fn a_late_musl_link_counts_for_the_next_one_of_that_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    for lib in ["a", "b"] {
        make_file(&dest.join("lib").join(lib), lib.as_bytes());
    }
    let link = |at: &str, to: &str| (PathBuf::from(at), PathBuf::from(to));
    let late = MuslLate {
        links: vec![
            link("/opt/x/libg.so", "/lib/a"),
            link("/opt/y/libg.so", "/lib/b"),
            link("/opt/z/libg.so", "/lib/a"),
        ],
        ..MuslLate::default()
    };
    let warnings = late.stage(&dest, &mut Made::default());
    let [warning] = &warnings[..] else {
        panic!("{warnings:?}");
    };
    let start = "the image has no /opt/y/libg.so, so a program that needs it may not start";
    assert!(warning.starts_with(start), "{warning}");
    let end = "it has another file of that name, at /opt/x/libg.so";
    assert!(warning.ends_with(end), "{warning}");
    for at in ["opt/x/libg.so", "opt/z/libg.so"] {
        assert_eq!(fs::read(dest.join(at)).unwrap(), b"a");
    }
}

// musl opens a library by the path its search found. A path away from the staged file is
// linked to it inside the image, the directory made as needed. A path whose file was never
// staged gets no link.
#[test]
fn a_musl_found_path_links_to_the_staged_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let libz = make_file(&src.join("usr/lib/libz.so.1"), b"Z");
    let own = make_file(&src.join("opt/other/libown.so.1.0"), b"OWN");
    let mut res = musl_res(&src, &["/usr/lib64"]);
    res.libs = vec![
        ResolvedLib {
            soname: "libz.so.1".into(),
            path: libz.clone(),
        },
        ResolvedLib {
            soname: "libown.so.1".into(),
            path: own.clone(),
        },
    ];
    let found_z = src.join("usr/lib64/libz.so.1");
    let found_own = src.join("app.d/libs/libown.so.1");
    let found_copy = src.join("usr/lib64/libc.so");
    res.musl.as_mut().unwrap().links = vec![
        (found_z.clone(), libz),
        (found_own.clone(), own),
        (found_copy.clone(), src.join("usr/lib/libc.so")),
    ];
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    for (found, body) in [(&found_z, &b"Z"[..]), (&found_own, &b"OWN"[..])] {
        let link = under(&dest, found);
        let value = fs::read_link(&link).expect("the found path is a link");
        assert!(value.is_relative(), "{value:?}");
        assert_eq!(fs::read(&link).unwrap(), body);
    }
    assert!(under(&dest, &found_copy).symlink_metadata().is_err());
}

// TASK-278: an added library's `$ORIGIN/../opt` path runs through its own directory,
// which is not staged yet when the links are made. Walked inside the image it is the
// staged file, so it gets no link and the staging does not fail on its own file.
#[test]
fn a_musl_found_path_through_an_unstaged_dir_to_the_staged_file_gets_no_link() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("bin/app"), b"binary");
    let lib = make_file(&src.join("opt/lib64/libx.so.1"), b"X");
    fs::create_dir_all(src.join("plugins")).unwrap();
    let mut res = musl_res(&src, &[]);
    res.libs = vec![ResolvedLib {
        soname: "libx.so.1".into(),
        path: lib.clone(),
    }];
    let found = src.join("plugins/../opt/lib64/libx.so.1");
    res.musl.as_mut().unwrap().links = vec![(found, lib.clone())];
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    let staged = under(&dest, &lib);
    assert!(staged.symlink_metadata().unwrap().is_file());
    assert_eq!(fs::read(staged).unwrap(), b"X");
}

// The same walk to a versioned file ends at the soname link staging made for it, which
// is the file the loader opens, so it is left alone too.
#[test]
fn a_musl_found_path_through_an_unstaged_dir_to_a_soname_link_gets_no_link() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("bin/app"), b"binary");
    let lib = make_file(&src.join("opt/lib64/libx.so.1.0"), b"X");
    fs::create_dir_all(src.join("plugins")).unwrap();
    let mut res = musl_res(&src, &[]);
    res.libs = vec![ResolvedLib {
        soname: "libx.so.1".into(),
        path: lib.clone(),
    }];
    let found = src.join("plugins/../opt/lib64/libx.so.1");
    res.musl.as_mut().unwrap().links = vec![(found, lib.clone())];
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    let link = under(&dest, &src.join("opt/lib64/libx.so.1"));
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert_eq!(fs::read(link).unwrap(), b"X");
}

// musl reads its path file as bytes, so a directory name that is not UTF-8 is written as
// it is, not with U+FFFD in its place.
#[test]
fn a_musl_path_file_keeps_a_non_utf8_dir() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let mut res = musl_res(&src, &[]);
    res.musl.as_mut().unwrap().system_dirs = vec![PathBuf::from(OsStr::from_bytes(b"/opt/\xff"))];
    stage(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    assert_eq!(
        fs::read(dest.join("etc/ld-musl-x86_64.path")).unwrap(),
        b"/lib\n/usr/local/lib\n/usr/lib\n/opt/\xff\n"
    );
}

// D5: musl has no NSS, so whatever `--nss` selects, a musl image gets passwd and group and
// no nsswitch.conf or module.
#[test]
fn a_musl_image_gets_passwd_and_group_and_no_nss() {
    for nss in [NssSelection::default(), NssSelection::NONE] {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let res = musl_res(&src, &[]);
        let report = stage_default_includes(&res, &dest, &nss).unwrap();
        assert_eq!(
            report.staged,
            [PathBuf::from("/etc/passwd"), PathBuf::from("/etc/group")]
        );
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(
            fs::read_to_string(dest.join("etc/passwd")).unwrap(),
            MINIMAL_PASSWD
        );
        assert_eq!(
            fs::read_to_string(dest.join("etc/group")).unwrap(),
            MINIMAL_GROUP
        );
        assert!(!dest.join("etc/nsswitch.conf").exists());
    }
}

#[test]
fn at_places_the_binary_at_a_fixed_image_path() {
    // `pack go` builds in a temporary directory, which must not reach the image.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("build/bin");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("tool"), b"binary");
    let link = src.join("tool-link");
    std::os::unix::fs::symlink("tool", &link).unwrap();
    let loader = make_file(&tmp.path().join("ld.so"), b"LOADER");
    let res = with_interp("/lib64/ld-linux-x86-64.so.2", &loader);
    let (tree, ..) = stage_files_at(
        &link,
        &res,
        &dest,
        Placement {
            symlinks: SymlinkMode::Preserve,
            at: Some(Path::new("/usr/local/bin/tool")),
            named: None,
        },
    )
    .unwrap();
    assert_eq!(tree.entrypoint, Path::new("/usr/local/bin/tool"));
    assert_eq!((tree.named, tree.named_linked), (None, false));
    assert_eq!(
        fs::read(dest.join("usr/local/bin/tool")).unwrap(),
        b"binary"
    );
    // Nothing under the build directory, not even the name the caller passed.
    assert!(!under(&dest, &binary).exists());
    assert!(!under(&dest, &link).exists());
    assert!(!dest.join(tmp.path().strip_prefix("/").unwrap()).exists());
}

// TASK-481: `at` and `named` are both paths, so a swap would still compile. With both set,
// the binary goes at `at` and no link is made at `named`.
#[test]
fn at_and_named_are_not_swapped_by_stage_with_includes() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = make_file(&tmp.path().join("build/app"), &tiny_elf(None));
    let dest = tmp.path().join("dest");
    let (at, named) = (Path::new("/usr/local/bin/app"), Path::new("/usr/bin/app"));
    let opts = StageOptions {
        place: Placement {
            symlinks: SymlinkMode::Preserve,
            at: Some(at),
            named: Some(named),
        },
        nss: &NssSelection::NONE,
    };
    let (tree, _) = stage_with_includes(&binary, &Resolution::default(), &dest, opts).unwrap();
    // The binary's image path.
    assert_eq!(tree.entrypoint, at);
    assert!(under(&dest, at).is_file());
    // The link path: none, since a binary placed with `at` has no name of its own.
    assert_eq!((tree.named, tree.named_linked), (None, false));
    assert!(fs::symlink_metadata(under(&dest, named)).is_err());
}

#[test]
fn a_loader_reached_by_two_paths_is_staged_once() {
    // Merged /usr: PT_INTERP names /lib64/..., libc's DT_NEEDED resolves the loader to its
    // real path, and the resolver lists that path in `libs` too. Both are one host file.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dest = tmp.path().join("dest");
    let binary = make_file(&src.join("app"), b"binary");
    let loader = make_file(&src.join("usr/lib/ld-linux-x86-64.so.2"), b"LOADER");

    let mut res = with_interp("/lib64/ld-linux-x86-64.so.2", &loader);
    res.libs = vec![ResolvedLib {
        soname: "ld-linux-x86-64.so.2".into(),
        path: loader.clone(),
    }];
    let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

    let real = dest.join("lib64/ld-linux-x86-64.so.2");
    assert!(real.symlink_metadata().unwrap().is_file());
    let alias = under(&dest, &loader);
    let value = fs::read_link(&alias).expect("the second path is a link");
    assert!(value.is_relative(), "{value:?}");
    assert_eq!(fs::read(&alias).unwrap(), b"LOADER");

    // The report lists the loader once, by its PT_INTERP path.
    let report = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: None,
            upx: false,
        },
    )
    .unwrap();
    assert_eq!(report.entries.len(), 2, "{report}");
    assert_eq!(
        report.total_after,
        (b"binary".len() + b"LOADER".len()) as u64
    );
}

#[test]
fn a_lib_at_the_loaders_own_pt_interp_path_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let loader = make_file(&tmp.path().join("lib64/ld.so"), b"LOADER");
    // PT_INTERP is the real path, so both names are one image path: no link is made.
    let image = PathBuf::from(&loader);
    copy_into(&loader, Path::new("/"), &dest, &image).unwrap();
    link_to_loader(&dest, &image, &image).unwrap();
    assert!(under(&dest, &image).symlink_metadata().unwrap().is_file());
}

#[test]
fn without_a_libc_the_nss_modules_are_skipped_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let report =
        stage_default_includes(&Resolution::default(), tmp.path(), &NssSelection::default())
            .unwrap();
    assert_eq!(
        report.warnings,
        vec![
            "no NSS modules staged: the binary links no libc, as a static program such as a \
             Go program built without cgo does"
                .to_string()
        ]
    );
    assert!(report.staged.iter().all(|p| !p.starts_with("/lib")));
}

#[test]
fn the_staged_path_of_the_root_is_the_staging_root() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        staged_path(tmp.path(), Path::new("/"), false).unwrap(),
        tmp.path()
    );
}

fn with_interp(pt_interp: &str, source: &Path) -> Resolution {
    Resolution {
        interpreter: Some(ResolvedInterp {
            image_path: PathBuf::from(pt_interp),
            source: source.to_path_buf(),
        }),
        ..Resolution::default()
    }
}

#[test]
fn interp_target_reads_pt_interp_inside_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    for (pt, want) in [
        ("/lib64/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"),
        ("/usr/lib/../lib64/ld.so", "/usr/lib64/ld.so"),
        ("/../../../../tmp/x", "/tmp/x"),
        ("/a/../../b/x", "/b/x"),
        ("lib/ld.so", "/lib/ld.so"),
    ] {
        assert_eq!(
            interp_target(tmp.path(), Path::new(pt)).unwrap(),
            Path::new(want)
        );
        // With no staged link on the way, the walk is the lexical one.
        assert_eq!(
            lexical_image_path(Path::new("/"), Path::new(pt)),
            Path::new(want)
        );
    }
    // No file name left: refused, never mapped onto the staging root itself.
    for pt in ["", "/", "/..", "/lib64/.."] {
        assert!(interp_target(tmp.path(), Path::new(pt)).is_err(), "{pt:?}");
    }
}

#[test]
fn a_pt_interp_that_climbs_above_the_root_stages_inside_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("stage/root");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

    // Joined raw under dest, each of these is tmp/escaped/ld.so.
    for (pt, label) in [
        ("/../../escaped/ld.so", "/../../escaped/ld.so"),
        ("/lib/../../../escaped/ld.so", "/lib/../../../escaped/ld.so"),
        ("../../escaped/ld.so", "/../../escaped/ld.so"),
    ] {
        let res = with_interp(pt, &loader);
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let staged = dest.join("escaped/ld.so");
        assert_eq!(fs::read(&staged).unwrap(), b"LOADER");
        // strip_and_measure_with must measure the loader where staging put it, yet report it
        // under the same label as before.
        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: None,
                upx: false,
            },
        )
        .unwrap();
        let entry = report.entries.iter().find(|e| e.path == label);
        let entry = entry.unwrap_or_else(|| panic!("{pt}: {:?}", report.entries));
        assert_eq!(entry.after, fs::metadata(&staged).unwrap().len(), "{pt}");
    }
    assert!(!tmp.path().join("escaped").exists(), "wrote above the root");
    assert!(!tmp.path().join("stage/escaped").exists());
}

#[test]
fn a_tree_without_the_resolved_loader_fails_the_size_report() {
    // The loader would drop out of strip and of the report in silence.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
    let res = with_interp("/lib64/ld.so", &loader);
    let mut tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    tree.loader = None;
    let err = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: None,
            upx: false,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("disagree about the loader"),
        "{err}"
    );
}

#[test]
fn the_size_report_names_the_loader_by_its_raw_pt_interp() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

    for (pt, staged) in [
        ("/usr/lib/../lib64/ld.so", "usr/lib64/ld.so"),
        ("/lib64/./ld.so", "lib64/ld.so"),
    ] {
        let res = with_interp(pt, &loader);
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let report = strip_and_measure_with(
            &dest,
            &tree,
            &res,
            SizeOptions {
                extra: &[],
                strip: None,
                upx: false,
            },
        )
        .unwrap();
        // Entries run binary, loader, libs. The label is the unnormalised string.
        let entry = &report.entries[1];
        assert_eq!(entry.path, pt);
        let len = fs::metadata(dest.join(staged)).unwrap().len();
        assert_eq!(entry.after, len, "{pt}");
    }
}

#[test]
fn an_in_tree_dotdot_pt_interp_stages_where_the_raw_path_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");

    let pt = "/usr/lib/../lib64/ld-linux-x86-64.so.2";
    stage_files(
        &binary,
        &with_interp(pt, &loader),
        &dest,
        SymlinkMode::CopyAll,
    )
    .unwrap();
    let staged = dest.join("usr/lib64/ld-linux-x86-64.so.2");
    assert_eq!(fs::read(&staged).unwrap(), b"LOADER");
    // The image keeps the raw string, and the kernel walks /usr/lib to get there.
    assert!(dest.join("usr/lib").is_dir());
    assert_eq!(fs::read(under(&dest, Path::new(pt))).unwrap(), b"LOADER");
}

#[test]
fn a_staged_link_left_by_dotdot_is_followed_inside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
    // A tree that already holds a merged-usr style link.
    fs::create_dir_all(dest.join("usr/lib")).unwrap();
    std::os::unix::fs::symlink("usr/lib", dest.join("lib")).unwrap();

    let res = with_interp("/lib/../lib64/ld.so", &loader);
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    // `/lib/..` is `/usr` through the link, in the image as on the host.
    assert_eq!(fs::read(dest.join("usr/lib64/ld.so")).unwrap(), b"LOADER");
    assert!(!dest.join("lib64").exists());
}

#[test]
fn a_staged_absolute_link_is_read_inside_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let loader = make_file(&tmp.path().join("src/real-ld.so"), b"LOADER");
    fs::create_dir_all(outside.join("usr/lib")).unwrap();
    fs::create_dir_all(dest.join("usr/lib")).unwrap();
    // The merged-usr form an image really carries. On the host it names the host's /usr/lib.
    std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
    // A link whose value is a host path: in the image it is just a path under the root.
    std::os::unix::fs::symlink(&outside, dest.join("out")).unwrap();

    for (pt, staged) in [
        ("/lib/../x/ld.so", "usr/x/ld.so"),
        ("/lib/ld.so", "usr/lib/ld.so"),
        ("/out/usr/lib/ld.so", "outside-in-image/usr/lib/ld.so"),
    ] {
        let staged = match staged.strip_prefix("outside-in-image/") {
            Some(rest) => under(&dest, &outside).join(rest),
            None => dest.join(staged),
        };
        let res = with_interp(pt, &loader);
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"LOADER", "{pt}");
    }
    assert!(
        !outside.join("usr/lib/ld.so").exists(),
        "wrote through the link"
    );
}

#[test]
fn a_staged_link_loop_or_a_file_on_the_way_fails_with_its_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    std::os::unix::fs::symlink("b", dest.join("a")).unwrap();
    std::os::unix::fs::symlink("a", dest.join("b")).unwrap();
    fs::write(dest.join("file"), b"x").unwrap();

    let err = interp_target(&dest, Path::new("/a/ld.so")).unwrap_err();
    assert!(
        format!("{err:#}").contains("too many levels of links"),
        "{err:#}"
    );
    let err = interp_target(&dest, Path::new("/file/ld.so")).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("/file is not a directory in the image"),
        "{err}"
    );
    assert!(err.contains("PT_INTERP /file/ld.so"), "{err}");
}

#[test]
fn image_dir_without_create_makes_nothing_and_fails_on_dotdot_out_of_a_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path();
    assert_eq!(
        image_dir(dest, Path::new("/gap/x"), false).unwrap(),
        Path::new("/gap/x")
    );
    assert!(!dest.join("gap").exists(), "created a directory");
    let err = image_dir(dest, Path::new("/gap/../x"), false).unwrap_err();
    assert!(err.to_string().contains("/gap is not a directory"), "{err}");
}

#[test]
fn versioned_soname_gets_real_file_plus_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("usr/lib/x86_64-linux-gnu");
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("bin/app"), b"binary");
    // Real file is libfoo.so.1.2.3; the loader looks up soname libfoo.so.1.
    let real = make_file(&src.join("libfoo.so.1.2.3"), b"FOO");

    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1".into(),
            path: real.clone(),
        }],
        ..Resolution::default()
    };
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

    let staged_dir = under(&dest, real.parent().unwrap());
    let real_file = staged_dir.join("libfoo.so.1.2.3");
    let soname_link = staged_dir.join("libfoo.so.1");
    assert!(real_file.exists(), "real versioned file must be staged");
    assert_eq!(
        fs::read_link(&soname_link).unwrap(),
        PathBuf::from("libfoo.so.1.2.3"),
        "soname symlink must point at the real file's basename"
    );
}

#[test]
fn a_library_or_loader_that_changed_after_resolution_refuses_the_pack() {
    // TASK-370 (F74, F110). The resolver read each file as a shared object; a file swapped
    // in at that path before the stager copies it must not ship.
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let secret = tmp.path().join("libsecret.so.1");
    fs::write(&secret, b"a registry credential").unwrap();
    let mut res = with_lib("libsecret.so.1", &secret);
    res.elf_types
        .insert(secret.clone(), goblin::elf::header::ET_DYN);
    let err = stage_files(&bin, &res, &tmp.path().join("lib"), SymlinkMode::CopyAll).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("changed while scratchsmith packed it") && msg.contains("not an ELF"));
    let staged = under(&tmp.path().join("lib"), &secret);
    assert!(!staged.exists(), "the refused copy stays in the tree");

    let mut res = with_interp("/lib/ld.so", &secret);
    res.elf_types
        .insert(secret.clone(), goblin::elf::header::ET_DYN);
    let err = stage_files(&bin, &res, &tmp.path().join("ld"), SymlinkMode::CopyAll).unwrap_err();
    assert!(format!("{err:#}").contains("changed while scratchsmith packed it"));
    let staged = under(&tmp.path().join("ld"), Path::new("/lib/ld.so"));
    assert!(!staged.exists(), "the refused copy stays in the tree");

    // An ELF of another type than the resolver read is refused too.
    let exe = std::env::current_exe().unwrap();
    let exe_type = crate::resolver::read_elf_info(&exe).unwrap().e_type;
    let mut res = with_lib("libexe.so", &exe);
    res.elf_types.insert(exe.clone(), exe_type ^ 1);
    let err = stage_files(&bin, &res, &tmp.path().join("type"), SymlinkMode::CopyAll).unwrap_err();
    assert!(format!("{err:#}").contains("changed while scratchsmith packed it"));
    assert!(
        !under(&tmp.path().join("type"), &exe).exists(),
        "the refused copy stays in the tree"
    );

    // A file the resolver did not need as an ELF (an --include'd data file) still stages,
    // and so does one that is still what the resolver read.
    let res = with_lib("libsecret.so.1", &secret);
    stage_files(&bin, &res, &tmp.path().join("data"), SymlinkMode::CopyAll).unwrap();
    let mut res = with_lib("libexe.so", &exe);
    res.elf_types.insert(exe.clone(), exe_type);
    stage_files(&bin, &res, &tmp.path().join("same"), SymlinkMode::CopyAll).unwrap();
}

#[test]
fn a_staged_copy_that_is_gone_is_not_named_as_cleared() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let (src, dest) = (tmp.path().join("src"), tmp.path().join("dest"));
    fs::write(&src, b"x").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o4755)).unwrap();
    let image = Path::new("/lib/x");
    let copy = || copy_into(&src, Path::new("/"), &dest, image).unwrap();
    copy();
    copy();
    let named = take_cleared(&dest);
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].starts_with("cleared the setuid bit of /lib/x "));

    copy();
    write_into(&dest, image, b"other").unwrap();
    assert_eq!(take_cleared(&dest), [""; 0], "replaced by a file");
    copy();
    link_to_loader(&dest, image, Path::new("/lib/ld.so")).unwrap();
    assert_eq!(take_cleared(&dest), [""; 0], "replaced by a link");
    refuse_staged_copy(&copy(), anyhow::anyhow!("refused")).unwrap_err();
    assert_eq!(take_cleared(&dest), [""; 0], "removed");
}

#[test]
fn a_pinned_library_or_loader_stages_what_the_resolver_read() {
    // TASK-405. The resolver held each file it read open, so a file swapped in at the path
    // afterwards, even an ELF of the same type, never ships: the copy reads the open file.
    use crate::resolver::LinkInfoSource;
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let exe = std::env::current_exe().unwrap();
    let lib = tmp.path().join("libreal.so.1");
    fs::copy(&exe, &lib).unwrap();
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o750)).unwrap();
    let original = fs::read(&lib).unwrap();
    let pinned = |path: &Path| {
        let (info, pin) = crate::resolver::GoblinSource.read_pinned(path).unwrap();
        assert!(pin.is_some(), "a regular file is held open");
        (info.unwrap().e_type, pin)
    };

    let (e_type, pin) = pinned(&lib);
    let mut res = with_lib("libreal.so.1", &lib);
    res.elf_types.insert(lib.clone(), e_type);
    res.pins.insert(lib.clone(), pin);
    // The same type, and a held copy is never type-checked: only the pin stops the swap.
    let mut swapped = original.clone();
    *swapped.last_mut().unwrap() ^= 0xff;
    fs::remove_file(&lib).unwrap();
    fs::write(&lib, &swapped).unwrap();
    let out = tmp.path().join("lib");
    stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
    let staged = under(&out, &lib);
    assert_eq!(fs::read(&staged).unwrap(), original);
    let mode = fs::metadata(&staged).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o750, "the copy keeps the mode of the file read");

    let ld = tmp.path().join("ld.so");
    fs::copy(&exe, &ld).unwrap();
    let (e_type, pin) = pinned(&ld);
    let mut res = with_interp("/lib/ld.so", &ld);
    res.elf_types.insert(ld.clone(), e_type);
    res.pins.insert(ld.clone(), pin);
    fs::remove_file(&ld).unwrap();
    std::os::unix::fs::symlink(&bin, &ld).unwrap();
    let out = tmp.path().join("ld");
    stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
    assert_eq!(fs::read(out.join("lib/ld.so")).unwrap(), original);
}

#[test]
fn a_file_past_the_pin_cap_that_changed_is_removed_and_refused() {
    // TASK-410. Past MAX_PINS the resolver keeps the SHA-256 of what it read, and the copy
    // must match it: a same-type ELF and a non-ELF swapped in at the path are both refused.
    use crate::resolver::{sha256, Pin};
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let exe = std::env::current_exe().unwrap();
    let original = fs::read(&exe).unwrap();
    let e_type = crate::resolver::read_elf_info(&exe).unwrap().e_type;
    let mut same_type = original.clone();
    *same_type.last_mut().unwrap() ^= 0xff;
    let refuse = |name: &str, typed: bool, swap: Option<&[u8]>| {
        let lib = tmp.path().join(name);
        fs::write(&lib, &original).unwrap();
        let mut res = with_lib(name, &lib);
        if typed {
            res.elf_types.insert(lib.clone(), e_type);
        }
        res.pins
            .insert(lib.clone(), Some(Pin::Digest(sha256(&original))));
        if let Some(bytes) = swap {
            fs::remove_file(&lib).unwrap();
            fs::write(&lib, bytes).unwrap();
        }
        let out = tmp.path().join(format!("out-{name}"));
        let result = stage_files(&bin, &res, &out, SymlinkMode::CopyAll);
        (result, under(&out, &lib))
    };

    let (result, staged) = refuse("libsame.so.1", true, Some(&same_type));
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("changed while scratchsmith packed it"),
        "{msg}"
    );
    assert!(!staged.exists(), "the refused copy stays in the tree");
    // An --include'd data file has no ELF type, so only the digest stops a host secret.
    let (result, staged) = refuse("plugin.conf", false, Some(b"a registry credential"));
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("changed while scratchsmith packed it"),
        "{msg}"
    );
    assert!(!staged.exists(), "the refused copy stays in the tree");
    let (result, staged) = refuse("libkept.so.1", true, None);
    result.unwrap();
    assert_eq!(fs::read(staged).unwrap(), original);

    // The loader takes the same check.
    let ld = tmp.path().join("ld.so");
    fs::write(&ld, &original).unwrap();
    let mut res = with_interp("/lib/ld.so", &ld);
    res.elf_types.insert(ld.clone(), e_type);
    res.pins
        .insert(ld.clone(), Some(Pin::Digest(sha256(&original))));
    fs::remove_file(&ld).unwrap();
    fs::write(&ld, &same_type).unwrap();
    let out = tmp.path().join("ld");
    let msg = format!(
        "{:#}",
        stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err()
    );
    assert!(
        msg.contains("changed while scratchsmith packed it"),
        "{msg}"
    );
    assert!(!out.join("lib/ld.so").exists());
}

#[test]
fn a_held_or_digested_copy_skips_the_type_check() {
    // TASK-451. A wrong `elf_types` entry would refuse a copy by path. A copy from a held
    // file, or one that matched its digest, is the bytes read, so it stages as read.
    use crate::resolver::{sha256, LinkInfoSource, Pin};
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let original = tiny_so(62);
    let mut swapped = original.clone();
    *swapped.last_mut().unwrap() ^= 0xff;
    for (held, loader) in [(true, false), (true, true), (false, false), (false, true)] {
        let path = tmp.path().join(format!("lib-{held}-{loader}.so.1"));
        fs::write(&path, &original).unwrap();
        let e_type = crate::resolver::read_elf_info(&path).unwrap().e_type;
        let pin = if held {
            let (_, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
            assert!(
                matches!(pin, Some(Pin::Open(_))),
                "a regular file is held open"
            );
            // Swapped after the read, so only the held file has the bytes read.
            fs::remove_file(&path).unwrap();
            fs::write(&path, &swapped).unwrap();
            pin
        } else {
            Some(Pin::Digest(sha256(&original)))
        };
        let mut res = if loader {
            with_interp("/lib/ld.so", &path)
        } else {
            with_lib("lib.so.1", &path)
        };
        res.elf_types.insert(path.clone(), e_type ^ 1);
        res.pins.insert(path.clone(), pin);
        let out = tmp.path().join(format!("out-{held}-{loader}"));
        stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap();
        let staged = if loader {
            out.join("lib/ld.so")
        } else {
            under(&out, &path)
        };
        assert_eq!(fs::read(staged).unwrap(), original, "{held} {loader}");
    }
}

#[test]
fn a_held_file_truncated_in_place_after_its_read_is_refused() {
    // TASK-574. A write in place reaches the held inode, so the copy would ship it. Its
    // length differs from the read's, and the copy is refused before it reaches the name.
    use crate::resolver::{LinkInfoSource, Pin};
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let original = tiny_so(62);
    for loader in [false, true] {
        let path = tmp.path().join(format!("lib{loader}.so.1"));
        fs::write(&path, &original).unwrap();
        let (info, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
        let Some(Pin::Open(held)) = &pin else {
            panic!("a regular file is held open")
        };
        assert_eq!(held.read().len, original.len() as u64, "the length read");
        let mut res = if loader {
            with_interp("/lib/ld.so", &path)
        } else {
            with_lib("lib.so.1", &path)
        };
        res.elf_types.insert(path.clone(), info.unwrap().e_type);
        res.pins.insert(path.clone(), pin);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(16)
            .unwrap();
        let out = tmp.path().join(format!("out-{loader}"));
        let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("changed in place since scratchsmith read it")
                && msg.contains("bytes read")
                && msg.contains(&path.display().to_string()),
            "loader: {loader}: {msg}"
        );
        let staged = if loader {
            out.join("lib/ld.so")
        } else {
            under(&out, &path)
        };
        assert!(!staged.exists(), "loader: {loader}: the refused copy stays");
        let left: Vec<_> = fs::read_dir(staged.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".scratchsmith-"))
            .collect();
        assert!(left.is_empty(), "loader: {loader}: {left:?} stays");
    }
}

#[test]
fn a_held_file_rewritten_in_place_to_the_same_length_is_refused() {
    // TASK-574. A rewrite in place that keeps the length still moves the mtime. Set apart
    // here, so the test does not hang on the mtime's granularity.
    use crate::resolver::LinkInfoSource;
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let path = tmp.path().join("lib.so.1");
    let original = tiny_so(62);
    fs::write(&path, &original).unwrap();
    let (info, pin) = crate::resolver::GoblinSource.read_pinned(&path).unwrap();
    let mut res = with_lib("lib.so.1", &path);
    res.elf_types.insert(path.clone(), info.unwrap().e_type);
    res.pins.insert(path.clone(), pin);
    let mut rewritten = original.clone();
    *rewritten.last_mut().unwrap() ^= 0xff;
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    std::io::Write::write_all(&mut &file, &rewritten).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30))
        .unwrap();
    drop(file);
    let out = tmp.path().join("out");
    let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("changed in place since scratchsmith read it")
            && msg.contains("modification time")
            // The text of a plain touch too, whose bytes are the ones read.
            && msg.contains("the copy may differ")
            && msg.contains("Pack again"),
        "{msg}"
    );
    assert!(!under(&out, &path).exists(), "the refused copy stays");
}

#[test]
fn a_digested_copy_swapped_for_a_secret_is_still_refused() {
    // TASK-451. With the type check skipped for a digested copy, the digest alone refuses a
    // non-ELF swapped in after the read, and removes the copy.
    use crate::resolver::{sha256, Pin};
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    fs::write(&bin, b"binary").unwrap();
    let original = tiny_so(62);
    let e_type = goblin::elf::header::ET_DYN;
    for loader in [false, true] {
        let path = tmp.path().join(format!("lib{loader}.so.1"));
        let mut res = if loader {
            with_interp("/lib/ld.so", &path)
        } else {
            with_lib("lib.so.1", &path)
        };
        res.elf_types.insert(path.clone(), e_type);
        res.pins
            .insert(path.clone(), Some(Pin::Digest(sha256(&original))));
        fs::write(&path, b"a registry credential").unwrap();
        let out = tmp.path().join(format!("out-{loader}"));
        let err = stage_files(&bin, &res, &out, SymlinkMode::CopyAll).unwrap_err();
        let msg = format!("{err:#}");
        // The digest's refusal, not the type check's ("the copy is not an ELF").
        assert!(
            msg.contains("the copy is not the file that was read"),
            "loader: {loader}: {msg}"
        );
        let staged = if loader {
            out.join("lib/ld.so")
        } else {
            under(&out, &path)
        };
        assert!(!staged.exists(), "loader: {loader}: the refused copy stays");
    }
}

// TASK-562. Under --sysroot, a file past MAX_PINS is opened again for its copy, inside the
// root: its directory swapped for a link to a host one holding the same bytes is not read,
// through openat2 and its fallback walk.
#[test]
fn a_sysroot_file_past_the_pin_cap_is_opened_again_inside_the_root() {
    use crate::resolver::{sha256, Pin};
    let original = tiny_so(62);
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let root = base.join("root");
        let bin = make_file(&root.join("bin/app"), b"binary");
        let lib = make_file(&root.join("lib/libx.so.1"), &original);
        make_file(&base.join("host/libx.so.1"), &original);
        let mut res = with_lib("libx.so.1", &lib);
        res.sysroot = crate::resolver::Root::new(root.clone());
        res.pins
            .insert(lib.clone(), Some(Pin::Digest(sha256(&original))));
        crate::resolver::tests::swap_dir(&root.join("lib"), &base.join("host"));
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let result = stage_files(&bin, &res, &base.join("out"), SymlinkMode::CopyAll);
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        let msg = format!("{:#}", result.expect_err("a host file is not copied"));
        assert!(msg.contains("cannot read"), "walk: {walk}: {msg}");
    }
}

#[test]
fn a_staged_nss_module_that_changed_is_removed_and_refused() {
    // TASK-370. The module passed its first check, and its copy is now another file.
    let tmp = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let libc = crate::resolver::read_elf_info(&exe).unwrap();
    let real = tmp.path().join("libnss_files.so.2");
    let staged = tmp.path().join("staged");
    fs::write(&staged, b"a registry credential").unwrap();
    let err = check_staged_nss("libnss_files.so.2", &real, &staged, &libc).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("changed while scratchsmith packed it"),
        "{msg}"
    );
    assert!(msg.contains(&real.display().to_string()), "{msg}");
    assert!(!staged.exists(), "the refused copy stays in the tree");
}

// One library, needed by an object in its own directory, where a relative `soname` starts.
fn with_lib(soname: &str, path: &Path) -> Resolution {
    Resolution {
        libs: vec![ResolvedLib {
            soname: soname.into(),
            path: path.to_path_buf(),
        }],
        edges: vec![edge(&path.with_file_name("needer"), soname, path)],
        ..Resolution::default()
    }
}

fn edge(from: &Path, soname: &str, to: &Path) -> crate::resolver::DepEdge {
    crate::resolver::DepEdge {
        from: from.to_path_buf(),
        soname: soname.into(),
        to: Some(to.to_path_buf()),
        ..Default::default()
    }
}

// Everything under `base` but `dest`, with a link's value.
fn outside_of(dest: &Path, base: &Path) -> Vec<(PathBuf, Option<PathBuf>)> {
    let mut found: Vec<_> = crate::walk(base)
        .into_iter()
        .filter_entry(|e| e.path() != dest)
        .map(|e| e.unwrap().into_path())
        .map(|path| (path.clone(), fs::read_link(&path).ok()))
        .collect();
    found.sort();
    found
}

// TASK-681. A DT_NEEDED name is a raw string out of the file. Whatever it holds, staging puts
// no file, folder or link outside the output folder, also when planted links are on the way, and
// each link it makes is relative and ends inside. The names are pseudo-random with a fixed seed,
// so a failure repeats. No host has the names at its root, so a stager that takes an image path for a
// host path cannot write over a file of the host.
#[test]
fn staging_arbitrary_needed_names_never_leaves_the_output_folder() {
    const PARTS: [&str; 14] = [
        "..",
        "..",
        "..",
        ".",
        "",
        "ssfz-usr",
        "ssfz-bin",
        "ssfz-lib",
        "ssfz-up",
        "ssfz-abs",
        "ssfz-new",
        "ssfz-libx.so.1",
        "ssfz-libx.so.1.0",
        "ssfz-a\n\u{1b}[2J",
    ];
    const MAX_PARTS: usize = 8;
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let binary = make_file(&root.join("ssfz-usr/ssfz-bin/ssfz-app"), b"binary");
    let real = make_file(&root.join("ssfz-usr/ssfz-lib/ssfz-libx.so.1.0"), b"LIB");
    // Deeper than a name can climb, so an escape still lands in `base`, where it shows.
    let deep = base.join("d/".repeat(3 * MAX_PARTS));
    let (dest, host) = (deep.join("dest"), deep.join("host"));
    fs::create_dir_all(&host).unwrap();
    let before = outside_of(&dest, &base);
    let planted = ["ssfz-up", "ssfz-abs"].map(|link| dest.join("ssfz-usr/ssfz-bin").join(link));

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % n as u64).unwrap()
    };
    let mut linked = 0;
    for case in 0..500 {
        // Planted links: one that climbs, and one with a host path. A pack starts with an empty
        // folder, but staging must hold without that.
        fs::create_dir_all(dest.join("ssfz-usr/ssfz-bin")).unwrap();
        std::os::unix::fs::symlink("../../..", &planted[0]).unwrap();
        std::os::unix::fs::symlink(&host, &planted[1]).unwrap();

        let names: Vec<String> = (0..3)
            .map(|_| {
                let parts: Vec<&str> = (0..=below(MAX_PARTS))
                    .map(|_| PARTS[below(PARTS.len())])
                    .collect();
                parts.join("/")
            })
            .collect();
        let edges = names.iter().map(|name| crate::resolver::DepEdge {
            beside_file: below(2) == 0,
            ..edge([&binary, &real][below(2)], name, &real)
        });
        let res = Resolution {
            sysroot: crate::resolver::Root::new(root.clone()),
            edges: edges.collect(),
            ..with_lib(&names[0], &real)
        };
        // A refused name is fine. Only where the files went counts.
        let staged = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll);
        assert_eq!(
            outside_of(&dest, &base),
            before,
            "case {case}: {names:?} left the output folder"
        );
        let links: Vec<PathBuf> = crate::walk(&dest)
            .into_iter()
            .map(|e| e.unwrap().into_path())
            .filter(|path| path.is_symlink() && !planted.contains(path))
            .collect();
        for link in &links {
            let value = fs::read_link(link).unwrap();
            let inside = fs::canonicalize(link).is_ok_and(|real| real.starts_with(&dest));
            assert!(
                value.is_relative() && inside,
                "case {case}: {names:?} staged {} -> {}",
                link.display(),
                value.display()
            );
        }
        linked += usize::from(staged.is_ok() && !links.is_empty());
        fs::remove_dir_all(&dest).unwrap();
    }
    // The names do reach the walk: many cases stage a link of their own.
    assert!(linked > 100, "only {linked} cases made a link");
}

// The soname link at `image_link` carries a relative value that, read inside the image,
// names the staged copy of `real`, so the loader opens the library and not the link.
fn assert_links_to_real(dest: &Path, image_link: &Path, real: &Path) {
    let value = fs::read_link(under(dest, image_link)).unwrap();
    assert!(value.is_relative(), "{}: {value:?}", image_link.display());
    let dir = image_link.parent().unwrap();
    let named = lexical_image_path(dir, &value);
    let real_image = image_dir(dest, real.parent().unwrap(), false)
        .unwrap()
        .join(real.file_name().unwrap());
    assert_eq!(named, real_image, "{}", image_link.display());
    assert_eq!(
        fs::read(under(dest, image_link)).unwrap(),
        fs::read(real).unwrap()
    );
}

// TASK-672. A relative path starts at the directory of the object that names it, not at the
// library's, and each name of one file gets its link.
#[test]
fn a_relative_path_links_from_the_needing_objects_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    let binary = make_file(&app.join("bin/run"), b"binary");
    let real = make_file(&app.join("real/libfoo.so.1.2"), b"FOO");
    for (i, (soname, link)) in [
        ("plugins/libfoo.so.1", "bin/plugins/libfoo.so.1"),
        ("./libfoo.so.1", "bin/libfoo.so.1"),
        ("../lib/libfoo.so.1", "lib/libfoo.so.1"),
        ("gone/../libfoo.so.1", "bin/libfoo.so.1"),
    ]
    .into_iter()
    .enumerate()
    {
        let dest = tmp.path().join(format!("dest{i}"));
        // `libs` keeps the first name only.
        let mut res = with_lib("libfoo.so.1", &real);
        res.edges.push(edge(&binary, soname, &real));
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_links_to_real(&dest, &app.join(link), &real);
        assert_links_to_real(&dest, &app.join("real/libfoo.so.1"), &real);
        // The path as the program opens it, each directory on the way included.
        let raw = under(&dest, &app.join("bin").join(soname));
        assert_eq!(fs::read(raw).unwrap(), b"FOO", "{soname}");
    }
}

#[test]
fn a_soname_that_climbs_above_the_root_links_inside_it() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
    // Joined raw under dest, both of these link at tmp/escaped/libfoo.so.1.
    let up = real.parent().unwrap().components().count();
    let relative = format!("{}escaped/libfoo.so.1", "../".repeat(up));
    fs::create_dir_all(tmp.path().join("escaped")).unwrap();

    for (i, soname) in [relative.as_str(), "/../escaped/libfoo.so.1"]
        .into_iter()
        .enumerate()
    {
        let dest = tmp.path().join(format!("dest{i}"));
        // The image directory the soname names once `..` stops at the root.
        fs::create_dir_all(dest.join("escaped")).unwrap();
        stage_files(
            &binary,
            &with_lib(soname, &real),
            &dest,
            SymlinkMode::CopyAll,
        )
        .unwrap();
        assert_links_to_real(&dest, Path::new("/escaped/libfoo.so.1"), &real);
    }
    let above = tmp.path().join("escaped/libfoo.so.1");
    assert!(above.symlink_metadata().is_err(), "linked above the root");
}

// `libs` keeps one name per file, and here it is a path. A bare name of the same file gets its
// link too, but only when the loader looks for it: an object already loaded answers the rest.
#[test]
fn a_bare_name_of_a_file_named_by_path_links_when_the_loader_looks_for_it() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    let binary = make_file(&app.join("run"), b"binary");
    let real = make_file(&app.join("real/libfoo.so.1.2"), b"FOO");
    let mut res = with_lib("./a/libfoo.so", &real);
    res.edges = vec![edge(&binary, "./a/libfoo.so", &real)];
    for (name, beside_file) in [("libfoo.so", true), ("libfoo.so.1", false)] {
        res.edges.push(crate::resolver::DepEdge {
            beside_file,
            ..edge(&binary, name, &real)
        });
    }
    let dest = tmp.path().join("dest");
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    for link in ["a/libfoo.so", "real/libfoo.so"] {
        assert_links_to_real(&dest, &app.join(link), &real);
    }
    let answered = under(&dest, &app.join("real/libfoo.so.1"));
    assert!(answered.symlink_metadata().is_err(), "linked for no reason");
}

#[test]
fn a_found_path_with_no_file_name_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = Path::new("/app/lib/libfoo.so.1");
    make_file(&under(tmp.path(), real), b"FOO");
    for at in ["/app/lib/..", "/app/gone/..", "/"] {
        let err = link_found_path(tmp.path(), Path::new(at), real).unwrap_err();
        assert!(err.to_string().contains("no file name"), "{at}: {err}");
    }
    assert!(!tmp.path().join("app/gone").exists());
}

#[test]
fn opens_file_reads_each_link_inside_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = &tmp.path().join("dest");
    make_file(&dest.join("lib/libfoo.so.1"), b"FOO");
    let host = make_file(&tmp.path().join("host.so"), b"HOST");
    fs::create_dir_all(dest.join("app/dir.so")).unwrap();
    for (value, at) in [
        ("../lib/libfoo.so.1", "app/relative.so"),
        ("/lib/libfoo.so.1", "app/absolute.so"),
        ("/app/absolute.so", "chain.so"),
        ("gone.so", "app/dangling.so"),
        ("loop.so", "app/loop.so"),
        (host.to_str().unwrap(), "app/host.so"),
    ] {
        std::os::unix::fs::symlink(value, dest.join(at)).unwrap();
    }
    for at in [
        "/lib/libfoo.so.1",
        "/app/relative.so",
        "/app/absolute.so",
        "/chain.so",
    ] {
        assert!(opens_file(dest, Path::new(at)), "{at}");
    }
    for at in [
        "/app/dangling.so",
        "/app/loop.so",
        "/app/host.so",
        "/app/dir.so",
        "/app/gone/x.so",
        "/",
    ] {
        assert!(!opens_file(dest, Path::new(at)), "{at}");
    }
}

// The link at `./libn.so` can be in another directory than the file. v2.6.4 linked the name
// beside the file, where the cache finds it, and an image can depend on that.
#[test]
fn a_dot_path_links_beside_the_file_too() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = make_file(&tmp.path().join("app/run"), b"binary");
    let real = make_file(&tmp.path().join("app/real/libn.so.1"), b"N");
    let mut res = with_lib("./libn.so", &real);
    res.edges = vec![edge(&binary, "./libn.so", &real)];
    let dest = tmp.path().join("dest");
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    for link in ["app/libn.so", "app/real/libn.so"] {
        assert_links_to_real(&dest, &tmp.path().join(link), &real);
    }
}

#[test]
fn a_relative_path_that_climbs_above_a_sysroot_links_inside_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap().join("root");
    let binary = make_file(&root.join("app/run"), b"binary");
    let real = make_file(&root.join("lib/libfoo.so.1.2"), b"FOO");
    let up = "../".repeat(root.components().count() + 5);
    let mut res = with_lib("libfoo.so.1", &real);
    res.sysroot = crate::resolver::Root::new(root.clone());
    let climbs = format!("{up}escaped/libfoo.so.1");
    res.edges.push(edge(&binary, &climbs, &real));
    let dest = tmp.path().join("dest");
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    assert_eq!(
        fs::read_link(dest.join("escaped/libfoo.so.1")).unwrap(),
        Path::new("../lib/libfoo.so.1.2")
    );
    let above = tmp.path().join("escaped");
    assert!(above.symlink_metadata().is_err(), "linked above the root");
}

#[test]
fn an_in_tree_dotdot_soname_links_where_the_raw_path_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("app/bin/run"), b"binary");
    let real = make_file(&tmp.path().join("app/lib/libfoo.so.1.2.3"), b"FOO");

    for soname in ["../lib/libfoo.so.1", "./libfoo.so.1"] {
        let res = with_lib(soname, &real);
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let link = under(&dest, &real.parent().unwrap().join("libfoo.so.1"));
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("libfoo.so.1.2.3"));
        // The raw join, which stays inside the root, reaches that same link.
        let raw = under(&dest, &real.parent().unwrap().join(soname));
        assert_eq!(fs::read_link(&raw).unwrap(), Path::new("libfoo.so.1.2.3"));
        fs::remove_file(&link).unwrap();
    }
}

#[test]
fn a_staged_link_left_by_a_soname_dotdot_is_followed_inside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
    // A tree that already holds a merged-usr style link.
    fs::create_dir_all(dest.join("usr/lib")).unwrap();
    fs::create_dir_all(dest.join("usr/x")).unwrap();
    std::os::unix::fs::symlink("usr/lib", dest.join("lib")).unwrap();

    let res = with_lib("/lib/../x/libfoo.so.1", &real);
    stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    // `/lib/..` is `/usr` through the link, in the image as on the host.
    assert_links_to_real(&dest, Path::new("/usr/x/libfoo.so.1"), &real);
    assert!(!dest.join("x").exists());
}

#[test]
fn a_staged_absolute_link_on_a_soname_path_is_read_inside_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
    fs::create_dir_all(outside.join("x")).unwrap();
    fs::create_dir_all(dest.join("usr/lib")).unwrap();
    fs::create_dir_all(dest.join("usr/x")).unwrap();
    // The merged-usr form an image really carries. On the host it names the host's /usr/lib.
    std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
    // A link whose value is a host path, on an ordinary component of the soname.
    std::os::unix::fs::symlink(&outside, dest.join("out")).unwrap();
    fs::create_dir_all(under(&dest, &outside).join("x")).unwrap();

    for (soname, link) in [
        ("/lib/../x/libfoo.so.1", PathBuf::from("/usr/x/libfoo.so.1")),
        ("/out/x/libfoo.so.1", outside.join("x/libfoo.so.1")),
    ] {
        let res = with_lib(soname, &real);
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        assert_links_to_real(&dest, &link, &real);
    }
    let through = outside.join("x/libfoo.so.1");
    assert!(
        through.symlink_metadata().is_err(),
        "linked through the link"
    );
}

#[test]
fn a_slash_soname_through_a_host_link_names_the_real_file() {
    // A slash DT_NEEDED that a host link resolves into another directory. The basename
    // value made `lib/libfoo.so -> libfoo.so` point at itself, and the versioned one
    // dangle beside it.
    for (needed, real_name) in [
        ("libfoo.so", "libfoo.so"),
        ("libfoo.so.1", "libfoo.so.1.2.3"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let binary = make_file(&tmp.path().join("src/app"), b"binary");
        // A bare-soname library keeps `src/lib` in the image.
        let bar = make_file(&tmp.path().join("src/lib/libbar.so.1.0"), b"BAR");
        let real = make_file(&tmp.path().join("src/real").join(real_name), b"FOO");
        let lib_dir = bar.parent().unwrap();
        let host_link = lib_dir.join(needed);
        std::os::unix::fs::symlink(Path::new("../real").join(real_name), &host_link).unwrap();
        let soname = host_link.to_str().unwrap();

        let res = Resolution {
            libs: vec![
                ResolvedLib {
                    soname: "libbar.so.1".into(),
                    path: bar.clone(),
                },
                ResolvedLib {
                    soname: soname.into(),
                    // As the resolver records it: the real file, links followed.
                    path: fs::canonicalize(&host_link).unwrap(),
                },
            ],
            edges: vec![edge(&binary, soname, &real)],
            ..Resolution::default()
        };
        stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

        assert_links_to_real(&dest, &host_link, &real);
        assert_eq!(
            fs::read_link(under(&dest, &host_link)).unwrap(),
            Path::new("../real").join(real_name),
            "{needed}"
        );
        // The bare soname link is still the real file's basename, beside it.
        assert_eq!(
            fs::read_link(under(&dest, &lib_dir.join("libbar.so.1"))).unwrap(),
            Path::new("libbar.so.1.0")
        );
    }
}

#[test]
fn is_elf_reads_the_magic_and_fails_on_a_missing_file() {
    let tmp = tempfile::tempdir().unwrap();
    let elf = make_file(&tmp.path().join("lib.so"), b"\x7fELF and the rest");
    let data = make_file(&tmp.path().join("app.conf"), b"listen = 8080\n");
    let short = make_file(&tmp.path().join("tiny"), b"\x7fE");
    assert!(is_elf(&elf).unwrap());
    assert!(!is_elf(&data).unwrap());
    assert!(
        !is_elf(&short).unwrap(),
        "a file shorter than the magic is data"
    );
    let err = is_elf(&tmp.path().join("gone")).unwrap_err();
    assert!(format!("{err:#}").contains("gone"), "{err:#}");
}

#[test]
fn strip_skips_a_data_include_and_measures_it_unchanged() {
    // With no ELF in the tree, strip never runs, so this needs no binutils. Before the
    // fix every target went to strip, which fails on a data file.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let conf = make_file(&tmp.path().join("src/etc/app.conf"), b"listen = 8080\n");
    let res = with_lib("app.conf", &conf);
    let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some("strip"),
            upx: false,
        },
    )
    .unwrap();
    assert!(report.stripped);
    assert_eq!(fs::read(under(&dest, &conf)).unwrap(), b"listen = 8080\n");
    let entry = report
        .entries
        .iter()
        .find(|e| e.path == conf.display().to_string())
        .expect("the data file is still measured");
    assert_eq!((entry.before, entry.after), (14, 14));
}

// A fake strip at `dir/strip`: it logs each call's file arguments as one line to
// `dir/calls`, runs `body`, then shrinks each file to the byte `s`.
fn fake_strip(dir: &Path, body: &str) -> (String, PathBuf) {
    let log = dir.join("calls");
    let program = dir.join("strip");
    let script = format!(
        "#!/bin/sh\n[ \"$1 $2\" = '--strip-unneeded --' ] || exit 9\nshift 2\n\
         echo \"$*\" >> '{}'\n{body}\nfor f; do printf s > \"$f\"; done\n",
        log.display()
    );
    crate::test_support::write_program(&program, script);
    (program.display().to_string(), log)
}

fn calls(log: &Path) -> Vec<String> {
    fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

// A binary, three ELF libraries (the middle one named `libbad`) and a data include, staged.
fn strip_fixture(tmp: &Path) -> (PathBuf, StagedTree, Resolution, Vec<PathBuf>) {
    let dest = tmp.join("dest");
    let binary = make_file(&tmp.join("src/app"), b"\x7fELF app");
    let mut res = Resolution::default();
    for (name, bytes) in [
        ("liba.so.1", &b"\x7fELF a"[..]),
        ("libbad.so.1", b"\x7fELF bad"),
        ("libc.so.1", b"\x7fELF c"),
        ("app.conf", b"listen = 8080\n"),
    ] {
        res.libs.push(ResolvedLib {
            soname: name.into(),
            path: make_file(&tmp.join("src/lib").join(name), bytes),
        });
    }
    let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    let mut elves = vec![under(&dest, &binary)];
    elves.extend(res.libs[..3].iter().map(|l| under(&dest, &l.path)));
    (dest, tree, res, elves)
}

fn joined(paths: &[PathBuf]) -> String {
    let shown: Vec<_> = paths.iter().map(|p| p.display().to_string()).collect();
    shown.join(" ")
}

#[test]
fn strip_runs_once_for_every_elf_target() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, elves) = strip_fixture(tmp.path());
    let (program, log) = fake_strip(tmp.path(), "");

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap();

    // One call, every ELF file in target order, and never the data include.
    assert_eq!(calls(&log), [joined(&elves)]);
    let conf = &res.libs[3].path;
    assert_eq!(fs::read(under(&dest, conf)).unwrap(), b"listen = 8080\n");
    // `before` is measured before the strip, `after` after it, in the same order.
    let rows: Vec<_> = report
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.before, e.after))
        .collect();
    let label = |p: &Path| p.display().to_string();
    let libs: Vec<_> = res.libs.iter().map(|l| label(&l.path)).collect();
    assert_eq!(
        rows,
        [
            (tree.entrypoint.to_str().unwrap(), 8, 1),
            (libs[0].as_str(), 6, 1),
            (libs[1].as_str(), 8, 1),
            (libs[2].as_str(), 6, 1),
            (libs[3].as_str(), 14, 14),
        ]
    );
    assert_eq!((report.total_before, report.total_after), (42, 18));
}

#[test]
fn a_failed_batch_strip_names_the_first_bad_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, elves) = strip_fixture(tmp.path());
    let body = "case \"$*\" in *libbad*) echo \"cannot read $*\" >&2; exit 1;; esac";
    let (program, log) = fake_strip(tmp.path(), body);

    let err = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap_err();

    // The batch, then one call per file in order, stopping at the file that fails.
    assert_eq!(
        calls(&log),
        [
            joined(&elves),
            joined(&elves[..1]),
            joined(&elves[1..2]),
            joined(&elves[2..3]),
        ]
    );
    let bad = elves[2].display();
    assert_eq!(
        format!("{err:#}"),
        format!("{program} failed on {bad}: cannot read {bad}")
    );
}

#[test]
fn a_batch_that_fails_only_as_a_batch_still_packs() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, elves) = strip_fixture(tmp.path());
    let (program, log) = fake_strip(tmp.path(), "[ $# -gt 1 ] && exit 1");

    let report = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap();

    let mut want = vec![joined(&elves)];
    want.extend(elves.iter().map(|e| joined(std::slice::from_ref(e))));
    assert_eq!(calls(&log), want);
    assert_eq!(report.total_after, 4 + 14);
}

#[test]
fn a_batch_strip_killed_by_a_signal_fails_with_no_rerun() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, elves) = strip_fixture(tmp.path());
    // As a killed GNU strip does, leave a temp file beside the first target.
    let body = "[ $# -gt 1 ] && { echo dying >&2; : > \"${1%/*}/stFAKEtmp\"; kill -9 $$; }";
    let (program, log) = fake_strip(tmp.path(), body);

    let err = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap_err();

    assert!(elves[0].with_file_name("stFAKEtmp").exists());
    assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
    assert_eq!(
        format!("{err:#}"),
        format!(
            "{program} was killed by signal 9 on {} and 3 more: dying",
            elves[0].display()
        )
    );
}

#[test]
fn a_batch_strip_that_exits_137_and_leaves_a_file_fails_with_no_rerun() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, elves) = strip_fixture(tmp.path());
    // A wrapper that maps strip's SIGKILL to 128+9 after strip left its temp file, whose
    // name carries a control byte that must reach the error escaped.
    let body =
        "[ $# -gt 1 ] && { echo dying >&2; : > \"${1%/*}/$(printf 'st\\033[2Jtmp')\"; exit 137; }";
    let (program, log) = fake_strip(tmp.path(), body);

    let err = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap_err();

    assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
    assert_eq!(
        format!("{err:#}"),
        format!(
            "{program} failed (exit status: 137) on {} and 3 more and left {}/st\\u{{1b}}[2Jtmp behind: dying",
            elves[0].display(),
            elves[0].parent().unwrap().display()
        )
    );
}

#[test]
fn a_file_a_failed_strip_leaves_in_the_second_folder_is_seen_too() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, _, _, elves) = strip_fixture(tmp.path());
    let body = "[ $# -gt 1 ] && { : > \"${2%/*}/stFAKEtmp\"; exit 137; }";
    let (program, log) = fake_strip(tmp.path(), body);
    assert_ne!(elves[0].parent(), elves[1].parent());
    let targets: Vec<&Path> = elves.iter().map(PathBuf::as_path).collect();

    let err = strip_all(&program, &targets, usize::MAX).unwrap_err();

    assert_eq!(calls(&log), [joined(&elves)], "no per-file rerun");
    let left = elves[1].with_file_name("stFAKEtmp");
    let said = format!("and left {} behind", left.display());
    assert!(err.to_string().contains(&said), "{err}");
}

#[test]
fn a_strip_target_in_a_missing_folder_fails_before_strip_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (program, log) = fake_strip(tmp.path(), "");
    let gone = tmp.path().join("gone");

    let err = strip_all(&program, &[&gone.join("app")], 1).unwrap_err();

    assert_eq!(err.to_string(), format!("listing {}", gone.display()));
    assert_eq!(calls(&log), [] as [String; 0]);
}

#[test]
fn a_missing_strip_is_reported_once_with_the_install_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let (dest, tree, res, _) = strip_fixture(tmp.path());
    let program = tmp.path().join("no-such-strip").display().to_string();

    let err = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: Some(&program),
            upx: false,
        },
    )
    .unwrap_err();

    let err = format!("{err:#}");
    let hint = format!("running {program} (install binutils?)");
    assert!(err.starts_with(&hint), "{err}");
    assert_eq!(err.matches(&hint).count(), 1, "{err}");
}

// TASK-692. The environment cannot grow here without a race, so an argument list over the
// kernel's highest limit (6 MiB) gives the same E2BIG.
#[test]
fn a_strip_too_large_to_start_blames_the_environment_and_gives_no_install_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let (program, log) = fake_strip(tmp.path(), "");
    // One long argument, well under the limit for one, many times.
    let target = tmp.path().join("x".repeat(4000));
    let paths = vec![target.as_path(); 2000];

    let err = strip_all(&program, &paths, usize::MAX).unwrap_err();

    let err = format!("{err:#}");
    let rest = err
        .strip_prefix(&format!("running {program} ("))
        .expect(&err);
    let (why, cause) = rest.split_once("): ").expect(&err);
    assert!(why.contains("the environment is too large"), "{why}");
    assert!(!why.contains("install"), "{why}");
    assert!(cause.contains("os error 7"), "{cause}");
    assert_eq!(calls(&log), [] as [String; 0]);
}

#[test]
fn a_long_target_list_is_split_by_argument_size() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, _, _, elves) = strip_fixture(tmp.path());
    let (program, log) = fake_strip(tmp.path(), "");
    let paths: Vec<&Path> = elves.iter().map(PathBuf::as_path).collect();
    let cost = |p: &PathBuf| p.as_os_str().len() + 1 + std::mem::size_of::<usize>();

    // Room for two of these paths a call, never three. A path over the budget goes alone.
    let budget = 2 * elves.iter().map(cost).max().unwrap();
    assert!(elves.iter().map(cost).min().unwrap() * 3 > budget);
    strip_all(&program, &paths, budget).unwrap();
    strip_all(&program, &paths[..1], 1).unwrap();

    assert_eq!(
        calls(&log),
        [
            joined(&elves[..2]),
            joined(&elves[2..]),
            joined(&elves[..1])
        ]
    );
}

#[test]
fn an_absolute_staged_link_keeps_every_write_inside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let binary = make_file(&tmp.path().join("src/app"), b"binary");
    let real = make_file(&tmp.path().join("src/lib/libfoo.so.1.2.3"), b"FOO");
    // A directory the library's image path passes through is a link to a HOST path. A pack
    // starts with an empty folder, but staging must hold without that.
    let src_dir = real.parent().unwrap().parent().unwrap();
    let link = under(&dest, src_dir);
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let res = with_lib("libfoo.so.1", &real);
    let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
    let report = strip_and_measure_with(
        &dest,
        &tree,
        &res,
        SizeOptions {
            extra: &[],
            strip: None,
            upx: false,
        },
    )
    .unwrap();

    // In the image, the link names `outside` under the root, so the library lands there.
    let staged = under(&dest, &outside).join("lib/libfoo.so.1.2.3");
    assert_eq!(fs::read(&staged).unwrap(), b"FOO");
    assert_eq!(
        fs::read_link(staged.with_file_name("libfoo.so.1")).unwrap(),
        Path::new("libfoo.so.1.2.3")
    );
    // Measured where it landed, labelled by the library's own path.
    let entry = report
        .entries
        .iter()
        .find(|e| e.after == 3)
        .expect("the library entry");
    assert_eq!(
        entry.path,
        real.display().to_string(),
        "{:?}",
        report.entries
    );
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "wrote through the link"
    );
}

#[test]
fn generated_files_never_go_through_a_staged_link() {
    let (tmp, res, dest) = nss_fixture();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(outside.join("etc")).unwrap();
    fs::write(outside.join("passwd"), b"HOST").unwrap();
    fs::create_dir_all(&dest).unwrap();
    // `/etc` is an absolute link to a host directory, and `/etc/passwd` is a link
    // to a host file once `/etc` is read in the image.
    std::os::unix::fs::symlink(outside.join("etc"), dest.join("etc")).unwrap();
    let etc = under(&dest, &outside.join("etc"));
    fs::create_dir_all(&etc).unwrap();
    std::os::unix::fs::symlink(outside.join("passwd"), etc.join("passwd")).unwrap();

    stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
    generate_ld_cache(&dest, &res).unwrap();

    assert!(etc.join("nsswitch.conf").is_file());
    assert!(etc.join("ld.so.conf").is_file());
    // The link at the final name was replaced, not written through.
    assert!(etc.join("passwd").symlink_metadata().unwrap().is_file());
    assert_eq!(fs::read(outside.join("passwd")).unwrap(), b"HOST");
    assert_eq!(
        fs::read_dir(outside.join("etc")).unwrap().count(),
        0,
        "wrote through the link"
    );
}

#[test]
fn binary_is_staged_as_the_entrypoint() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("opt/tool/run"), b"binary");

    let res = Resolution::default();
    let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();

    assert_eq!(tree.entrypoint, binary);
    assert!(under(&dest, &binary).exists(), "binary must be staged");
}

#[test]
fn unresolved_dependencies_refuse_to_stage() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("app"), b"binary");

    let res = Resolution {
        missing: vec!["libmissing.so".into()],
        ..Resolution::default()
    };
    let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
    assert!(err.to_string().contains("libmissing.so"));
}

#[test]
fn default_includes_stage_nsswitch_nss_and_passwd() {
    let tmp = tempfile::tempdir().unwrap();
    let libdir = tmp.path().join("usr/lib/x86_64-linux-gnu");
    let dest = tmp.path().join("dest");
    // libc and its version-matched NSS modules share a directory.
    let libc = make_file(&libdir.join("libc.so.6"), &tiny_so(62));
    for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
        make_file(&libdir.join(m), &tiny_so(62));
    }

    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libc.so.6".into(),
            path: libc,
        }],
        ..Resolution::default()
    };
    let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();

    // Minimal nsswitch avoids systemd NSS modules: files + dns only.
    let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
    assert!(nsswitch.contains("files dns"), "want files+dns: {nsswitch}");
    assert!(
        !nsswitch.contains("mymachines"),
        "must avoid systemd NSS: {nsswitch}"
    );
    // NSS modules mirror their real (temp) source dir, so compute from that.
    let dir = res.libs[0].path.parent().unwrap();
    assert!(under(&dest, &dir.join("libnss_dns.so.2")).exists());
    assert!(under(&dest, &dir.join("libresolv.so.2")).exists());
    // passwd: files needs a passwd database, or startup getpwuid() gets null.
    let passwd = std::fs::read_to_string(dest.join("etc/passwd")).unwrap();
    assert!(passwd.contains("root:x:0:0"), "{passwd}");
    assert!(dest.join("etc/group").exists());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

// F1: an NSS module's name is fixed, but the file at it can be a link to any host file.
// Each module that is not a shared object of libc's class and machine refuses the pack,
// and nothing of it reaches the image.
#[test]
fn an_nss_module_that_glibc_cannot_load_refuses_the_pack() {
    type Plant = fn(&Path, &Path);
    let secret = b"{\"auths\":{\"registry\":{\"auth\":\"SECRET\"}}}";
    let cases: [(&str, Plant, &str); 7] = [
        (
            "a link to a host secret",
            |module, outside| {
                std::os::unix::fs::symlink(outside.join("config.json"), module).unwrap();
            },
            "that file is not an ELF",
        ),
        (
            "a FIFO",
            |module, _| {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    module,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                    0,
                )
                .unwrap();
            },
            "that is not a regular file",
        ),
        (
            "a directory",
            |module, _| fs::create_dir(module).unwrap(),
            "that is not a regular file",
        ),
        (
            "an executable",
            |module, _| fs::write(module, tiny_elf(None)).unwrap(),
            "that file is an executable (ET_EXEC), not a shared object",
        ),
        (
            "a shared object for another machine",
            |module, _| fs::write(module, tiny_so(183)).unwrap(),
            "built for another ELF class or machine than libc",
        ),
        (
            "a truncated ELF",
            |module, _| fs::write(module, b"\x7fELF\x02\x01").unwrap(),
            "that file cannot be parsed as an ELF",
        ),
        (
            "an ELF of two layouts",
            |module, _| {
                let mut bytes = tiny_elf(Some("/lib/ld.so"));
                bytes[4] = 1; // ELFCLASS32
                fs::write(module, bytes).unwrap();
            },
            "the loader can read that file in another way",
        ),
    ];
    for (what, plant, want) in cases {
        let (tmp, res, dest) = nss_fixture();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("config.json"), secret).unwrap();
        let module = res.libs[0].path.parent().unwrap().join("libnss_dns.so.2");
        fs::remove_file(&module).unwrap();
        plant(&module, &outside);

        let err = stage_default_includes(&res, &dest, &NssSelection::default())
            .expect_err(what)
            .to_string();
        assert!(err.contains("`libnss_dns.so.2`"), "{what}: {err}");
        assert!(err.contains(want), "{what}: {err}");
        assert!(!under(&dest, &module).exists(), "{what}: staged");
        let staged = walk_files(&dest);
        assert!(
            staged.iter().all(|f| fs::read(f).unwrap() != secret),
            "{what}: the secret shipped"
        );
    }
}

// Every regular file under `root`, links not followed.
fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let kind = entry.file_type().unwrap();
            match (kind.is_dir(), kind.is_file()) {
                (true, _) => todo.push(entry.path()),
                (_, true) => files.push(entry.path()),
                _ => {}
            }
        }
    }
    files
}

// F4: a link named for a library's DT_SONAME with `..` in it would leave the library's
// directory. The soname is refused before any link is made and before ldconfig runs.
#[test]
fn a_soname_with_a_dotdot_part_is_refused_before_ldconfig_runs() {
    use crate::ldcache::tests::tiny_dso_bytes;
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let lib = "/usr/lib/libfoo.so.1.0";
    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1".into(),
            path: PathBuf::from(lib),
        }],
        ..Default::default()
    };
    for soname in [&b"../../../ESCAPED.so"[..], b"..", b"sub/../../\x1b[2Jx.so"] {
        let _ = fs::remove_dir_all(&dest);
        make_file(
            &under(&dest, Path::new(lib)),
            &tiny_dso_bytes(62, Some(soname)),
        );
        let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
        assert!(
            err.contains("/usr/lib/libfoo.so.1.0 has the soname"),
            "{err}"
        );
        assert!(!err.contains('\x1b'), "{err}");
        assert!(fs::symlink_metadata(dest.join("ESCAPED.so")).is_err());
    }
    // A soname with no NUL before the end of the file, which ldconfig reads to the end.
    let _ = fs::remove_dir_all(&dest);
    let whole = tiny_dso_bytes(62, Some(b"../../ESCAPED.so"));
    make_file(&under(&dest, Path::new(lib)), &whole[..whole.len() - 1]);
    let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
    assert!(err.contains("has the soname ../../ESCAPED.so,"), "{err}");
    // A long soname shows only its first SONAME_SHOWN_MAX bytes, then what was cut.
    let _ = fs::remove_dir_all(&dest);
    let long = [&b"../"[..], &b"a".repeat(100_000)].concat();
    let whole = tiny_dso_bytes(62, Some(&long));
    make_file(&under(&dest, Path::new(lib)), &whole[..whole.len() - 1]);
    let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
    let shown = format!(
        "has the soname ../{}…(+{} bytes), and",
        "a".repeat(SONAME_SHOWN_MAX - 3),
        long.len() - SONAME_SHOWN_MAX
    );
    assert!(err.contains(&shown), "{err}");
    assert!(err.len() < 1024, "{err}");
    // A plain soname, and one that holds `/` but no `..`, still build the cache.
    for soname in [&b"libfoo.so.1"[..], b"/opt/lib/libfoo.so.1"] {
        let _ = fs::remove_dir_all(&dest);
        make_file(
            &under(&dest, Path::new(lib)),
            &tiny_dso_bytes(62, Some(soname)),
        );
        refuse_climbing_sonames(&dest).unwrap();
    }
}

// A library whose DT_SONAME reads as `soname` by the rule of glibc 2.31 and later, and as a plain
// name by the older one: its only PT_LOAD holds no bytes, and its offset moves the string table.
fn two_soname_dso(soname: &[u8]) -> Vec<u8> {
    let mut bytes =
        crate::ldcache::tests::tiny_dso_bytes(crate::resolver::host_machine(), Some(soname));
    let moved = bytes.len() - (soname.len() + 2);
    let at = bytes.len() - (soname.len() + 1);
    bytes.extend(b"libplain.so.1\0");
    let plain = bytes.len() - b"libplain.so.1\0".len();
    assert_eq!(bytes[moved], 0, "the string table starts there");
    let p_offset = (plain - at) as u64;
    bytes[64 + 8..64 + 16].copy_from_slice(&p_offset.to_le_bytes());
    bytes[64 + 32..64 + 40].copy_from_slice(&0u64.to_le_bytes()); // p_filesz
    bytes
}

// The numbers of these names are 0 or 2^31, so the loader looks for each one after each other one. No
// order, and no small number of copies, lets it find them all. The warning is no error.
#[test]
fn a_library_that_the_loader_misses_in_the_cache_gets_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let machine = crate::resolver::host_machine();
    let warnings = |dest: &Path, names: &[String]| {
        for name in names {
            let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(name.as_bytes()));
            make_file(&dest.join("usr/lib").join(name), &bytes);
        }
        let res = Resolution {
            libs: vec![ResolvedLib {
                soname: names[0].clone(),
                path: Path::new("/usr/lib").join(&names[0]),
            }],
            ..Default::default()
        };
        generate_ld_cache(dest, &res).unwrap()
    };
    let names: Vec<String> = (0..64)
        .map(|i| {
            let runs = (0..6).map(|bit| ["0", "2147483648"][i >> bit & 1]);
            format!("lib{}.so", Vec::from_iter(runs).join("_"))
        })
        .collect();
    let dest = tmp.path().join("missed");
    let shown = warnings(&dest, &names);
    let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
    let missed = crate::ldcache::missed(&cache, machine, |_, _| false);
    assert!(missed.len() > 10);
    assert_eq!(shown.len(), 1, "{shown:?}");
    let first = String::from_utf8(missed.first_key_value().unwrap().0.clone()).unwrap();
    assert!(
        shown[0].contains(&format!("ld.so.cache: \"{first}\", ")),
        "{shown:?}"
    );
    let more = format!(" and {} more. ", missed.len() - 10);
    assert!(shown[0].contains(&more), "{shown:?}");
    // Two numbers that are equal modulo 2^32. The loader takes one library for both names.
    let pair = ["libk1.so", "libk4294967297.so"].map(String::from);
    let shown = warnings(&tmp.path().join("pair"), &pair);
    assert_eq!(shown.len(), 1, "{shown:?}");
    let (one, long) = (
        r#""/usr/lib/libk4294967297.so" for "libk1.so""#,
        r#""/usr/lib/libk1.so" for "libk4294967297.so""#,
    );
    assert!(
        shown[0].contains(one) != shown[0].contains(long),
        "{shown:?}"
    );
    // Two names that are equal but for a zero. The same file under both is no wrong library.
    let zeros = ["libk01.so", "libk1.so"].map(String::from);
    let shown = warnings(&tmp.path().join("zeros"), &zeros);
    assert_eq!(shown.len(), 1, "{shown:?}");
    let (one, zero) = (
        r#""/usr/lib/libk01.so" for "libk1.so""#,
        r#""/usr/lib/libk1.so" for "libk01.so""#,
    );
    assert!(
        shown[0].contains(one) != shown[0].contains(zero),
        "{shown:?}"
    );
    assert!(shown[0].contains("only in zeros") && !shown[0].contains("2147483647"));
    let dest = tmp.path().join("linked");
    let [file, link] = zeros.map(|name| dest.join("usr/lib").join(name));
    make_file(&file, &crate::ldcache::tests::tiny_dso_bytes(machine, None));
    std::os::unix::fs::symlink("libk01.so", link).unwrap();
    let libs = vec![ResolvedLib {
        soname: "libk01.so".into(),
        path: "/usr/lib/libk01.so".into(),
    }];
    let res = Resolution {
        libs,
        ..Default::default()
    };
    assert_eq!(generate_ld_cache(&dest, &res).unwrap(), [] as [String; 0]);
    let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
    assert_eq!(crate::ldcache::parse(&cache).unwrap().len(), 2);
    // Few such names, and none, give no warning.
    let few = [
        "libq0.so",
        "libq1500000000.so",
        "libq3000000000.so",
        "liba.so",
        "libb.so",
    ];
    assert_eq!(
        warnings(&tmp.path().join("few"), &few.map(String::from)),
        [] as [String; 0]
    );
    let plain = ["liba.so.1", "libb.so.20"].map(String::from);
    assert_eq!(
        warnings(&tmp.path().join("plain"), &plain),
        [] as [String; 0]
    );
}

// `ldconfig -X` makes no link, so the cache step does: a library whose file name is not its soname.
#[test]
fn the_cache_step_makes_the_soname_link() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let lib = "/usr/lib/libfoo.so.1.0";
    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1.0".into(),
            path: PathBuf::from(lib),
        }],
        ..Default::default()
    };
    let machine = crate::resolver::host_machine();
    let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"libfoo.so.1"));
    make_file(&under(&dest, Path::new(lib)), &bytes);
    generate_ld_cache(&dest, &res).unwrap();
    let link = fs::read_link(dest.join("usr/lib/libfoo.so.1")).unwrap();
    assert_eq!(link, Path::new("libfoo.so.1.0"));
}

// The soname of such a library is refused, and ldconfig makes no link even for a name that the
// check does not see: nothing beside the staging root is made, replaced or removed.
#[test]
fn ldconfig_changes_nothing_outside_the_staging_root() {
    let machine = crate::resolver::host_machine();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let kept = make_file(&tmp.path().join("kept"), b"KEPT");
    for name in ["kept", "made"] {
        let _ = fs::remove_dir_all(&dest);
        let soname = format!("../../../{name}");
        let lib = under(&dest, Path::new("/usr/lib/libfoo.so.1.0"));
        make_file(&lib, &two_soname_dso(soname.as_bytes()));
        make_file(&dest.join("etc/ld.so.conf"), b"/usr/lib\n");
        let err = refuse_climbing_sonames(&dest).unwrap_err().to_string();
        assert!(err.contains(&format!("has the soname {soname},")), "{err}");

        crate::ldcache::link_sonames(&dest, &["/usr/lib".into()], machine).unwrap();
        run_ldconfig(&dest, &[], LDCONFIG_LIMIT).unwrap();
        assert!(dest.join("etc/ld.so.cache").exists());
        assert!(!kept.is_symlink(), "{name}");
        assert_eq!(fs::read(&kept).unwrap(), b"KEPT", "{name}");
        let beside = fs::read_dir(tmp.path()).unwrap().count();
        assert_eq!(beside, 2, "{name}: only dest and kept");
    }
}

// TASK-856: each line of ld.so.conf is one directory that was staged into. A name with a line
// break is left out with a warning, so ldconfig never sees the `include` lines in it, which here
// lead to a pipe that nothing writes to. Other names stay, even those that ldconfig cuts.
#[test]
fn a_directory_name_with_a_line_break_adds_no_line_to_ld_so_conf() {
    line_break_adds_no_line(crate::resolver::Root::default());
}

// With `--sysroot`, the cache leaves the directory out too, and lists one that ldconfig cuts.
#[test]
fn a_directory_name_with_a_line_break_is_in_no_cache_of_a_sysroot_pack() {
    let cache = line_break_adds_no_line(crate::resolver::Root::new("/srv"));
    let listed = crate::ldcache::parse(&cache).unwrap();
    let paths: Vec<_> = listed
        .iter()
        .map(|e| String::from_utf8_lossy(&e.path))
        .collect();
    let dirs = ["/opt/a b", "/opt/a=b", "/opt/c#/lib"];
    assert_eq!(paths, dirs.map(|dir| format!("{dir}/libfoo.so.1")));
}

// The cache of a pack with `sysroot`, which holds none of the libraries.
fn line_break_adds_no_line(sysroot: crate::resolver::Root) -> Vec<u8> {
    let machine = crate::resolver::host_machine();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let broken = "/opt/x\ninclude /etc/ld.so.conf\ninclude /pipe\n/lib";
    let lib = |dir: &str| ResolvedLib {
        soname: "libfoo.so.1".into(),
        path: Path::new(dir).join("libfoo.so.1"),
    };
    let res = Resolution {
        libs: ["/opt/c#/lib", "/opt/a=b", "/opt/a b", broken]
            .map(lib)
            .into(),
        sysroot,
        ..Default::default()
    };
    for lib in &res.libs {
        let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"libfoo.so.1"));
        make_file(&under(&dest, &lib.path), &bytes);
    }
    let made = Command::new("mkfifo").arg(dest.join("pipe")).status();
    assert!(made.unwrap().success());
    let warnings = generate_ld_cache(&dest, &res).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("etc/ld.so.conf")).unwrap(),
        "/opt/a b\n/opt/a=b\n/opt/c#/lib\n"
    );
    let [warning] = &warnings[..] else {
        panic!("{warnings:?}");
    };
    assert!(
        warning.contains("so /etc/ld.so.conf leaves it out"),
        "{warning}"
    );
    assert!(!warning.contains('\n'), "{warning}");
    fs::read(dest.join("etc/ld.so.cache")).unwrap()
}

// TASK-1112. A file that is no library keeps the soname of the one beside it, so the loader finds none
// there.
#[test]
fn the_cache_of_a_sysroot_pack_lists_no_file_that_is_no_library() {
    let machine = crate::resolver::host_machine();
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"libfoo.so.1"));
    make_file(&dest.join("usr/lib/libfoo.so.1.0"), &bytes);
    make_file(&dest.join("usr/lib/libfoo.so.1"), b"no library");
    let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"libbar.so.1"));
    make_file(&dest.join("usr/lib/libbar.so.1"), &bytes);
    // ldconfig lists this pair as `plugin.so`, a name that it does not read.
    let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"plugin.so"));
    make_file(&dest.join("usr/lib/libreal.so"), &bytes);
    make_file(&dest.join("usr/lib/plugin.so"), &bytes);
    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1.0".into(),
            path: "/usr/lib/libfoo.so.1.0".into(),
        }],
        sysroot: crate::resolver::Root::new("/srv"),
        ..Default::default()
    };
    generate_ld_cache(&dest, &res).unwrap();
    let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
    let listed = crate::ldcache::parse(&cache).unwrap();
    let names: Vec<_> = listed.iter().map(|e| &e.soname[..]).collect();
    assert_eq!(names, [&b"plugin.so"[..], b"libbar.so.1"]);
}

// TASK-1198. The directory that holds `glibc-hwcaps` is in no path of a library if the copy is a link
// there, and its name must pass the same check.
#[test]
fn a_hwcaps_holder_with_a_line_break_adds_no_line_to_ld_so_conf() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let host = crate::resolver::host_machine();
    let holder = "/x\ninclude /evil";
    let (copy, own) = (
        format!("{holder}/glibc-hwcaps/x/libf.so"),
        format!("{holder}/libh.so"),
    );
    for machine in [host, foreign_machine()] {
        let bytes =
            |name: &str| crate::ldcache::tests::tiny_dso_bytes(machine, Some(name.as_bytes()));
        let source = make_file(&base.join(format!("{machine}.so")), &bytes("ld.so"));
        // Also with a library in that directory, which gives no second warning.
        for libs in [
            &["/aa/libf.so", "/b/libf.so"][..],
            &["/aa/libf.so", "/b/libf.so", &own],
        ] {
            let dest = base.join("dest");
            let _ = fs::remove_dir_all(&dest);
            let lib = |path: &&str| {
                let name = path.rsplit('/').next().unwrap();
                make_file(&under(&dest, Path::new(path)), &bytes(name));
                ResolvedLib {
                    soname: (*path).into(),
                    path: path.into(),
                }
            };
            let res = Resolution {
                libs: libs.iter().map(lib).collect(),
                edges: vec![edge(Path::new("/app"), &copy, Path::new(libs[0]))],
                ..with_interp("/lib/ld.so", &source)
            };
            let warnings = generate_ld_cache(&dest, &res).unwrap();
            let conf = fs::read_to_string(dest.join("etc/ld.so.conf")).unwrap();
            assert_eq!(conf, "/b\n/lib\n/aa\n", "{machine}");
            // The cache for another architecture takes a directory of any name.
            let left_out = warnings.iter().filter(|w| w.contains("leaves it out"));
            assert_eq!(
                left_out.count(),
                usize::from(machine == host),
                "{warnings:?}"
            );
        }
    }
}

// Two copies of a soname. The needed name comes from the cache, so the directory of the resolved copy
// goes first there, for the host's loader and for one of another architecture. A copy that a search
// entry finds in the image asks for nothing, unless the entry leads there over a link that the image
// lacks. The list keeps the bytes of a name that is not UTF-8.
#[test]
fn the_cache_leads_to_the_copy_that_the_resolver_picked() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let odd = Path::new(std::ffi::OsStr::from_bytes(b"/opt/\xff"));
    let (own, system) = (odd.join("libz.so.1"), Path::new("/usr/lib/libz.so.1"));
    let host = crate::resolver::host_machine();
    for (at, machine) in [host, foreign_machine()].into_iter().enumerate() {
        let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"libz.so.1"));
        let source = make_file(&base.join(format!("{at}/ld.so")), &bytes);
        let first = |edges: Vec<crate::resolver::DepEdge>| {
            let dest = base.join("dest");
            let _ = fs::remove_dir_all(&dest);
            let libs = [own.as_path(), system].map(|path| {
                make_file(&under(&dest, path), &bytes);
                ResolvedLib {
                    soname: "libz.so.1".into(),
                    path: path.to_path_buf(),
                }
            });
            let res = Resolution {
                libs: libs.into(),
                edges,
                ..with_interp("/lib/ld.so", &source)
            };
            generate_ld_cache(&dest, &res).unwrap();
            let conf = fs::read(dest.join("etc/ld.so.conf")).unwrap();
            let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
            let entries = crate::ldcache::parse(&cache).unwrap();
            let entry = entries.into_iter().find(|e| e.soname == b"libz.so.1");
            (
                conf,
                PathBuf::from(std::ffi::OsStr::from_bytes(&entry.unwrap().path)),
            )
        };
        let needs = |to: &Path, searched: Option<&Path>, declared| crate::resolver::DepEdge {
            beside_file: true,
            declared,
            searched: searched.map(Path::to_path_buf),
            ..edge(Path::new("/app"), "libz.so.1", to)
        };
        let sorted = (b"/lib\n/opt/\xff\n/usr/lib\n".to_vec(), own.clone());
        let moved = (
            b"/lib\n/usr/lib\n/opt/\xff\n".to_vec(),
            system.to_path_buf(),
        );
        assert_eq!(first(vec![needs(&own, None, true)]), sorted, "{machine}");
        assert_eq!(first(vec![needs(system, None, true)]), moved, "{machine}");
        let by_entry = needs(&own, Some(&own), true);
        assert_eq!(first(vec![by_entry, needs(system, None, true)]), moved);
        let over_link = needs(&own, Some(Path::new("/opt/link/libz.so.1")), true);
        assert_eq!(first(vec![over_link, needs(system, None, true)]), sorted);
        // What an ELF needs goes before an `--include`.
        let include = needs(system, None, false);
        assert_eq!(first(vec![include, needs(&own, None, true)]), sorted);
    }
}

// TASK-1198. A `glibc-hwcaps` copy goes after a baseline of its soname in another directory, for the
// host's ldconfig and for the writer for another architecture. That writer marks no level, so only the
// host's list gets `/a`.
#[test]
fn a_hwcaps_copy_does_not_hide_its_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let host = crate::resolver::host_machine();
    for machine in [host, foreign_machine()] {
        let source = base.join(format!("{machine}.so"));
        let source = make_file(
            &source,
            &crate::ldcache::tests::tiny_dso_bytes(machine, None),
        );
        // The list of directories, the paths of `libf.so` in the cache, and the warnings.
        let staged = |libs: &[&str], opened: &[(&str, &str)]| {
            let dest = base.join("dest");
            let _ = fs::remove_dir_all(&dest);
            let lib = |path: &&str| {
                let path = PathBuf::from(path);
                let name = path.file_name().unwrap().as_bytes();
                let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(name));
                make_file(&under(&dest, &path), &bytes);
                ResolvedLib {
                    soname: path.display().to_string(),
                    path,
                }
            };
            let need = |(name, path): &(&str, &str)| DepEdge {
                beside_file: true,
                declared: true,
                ..edge(Path::new("/app"), name, Path::new(path))
            };
            let res = Resolution {
                libs: libs.iter().map(lib).collect(),
                edges: opened.iter().map(need).collect(),
                ..with_interp("/lib/ld.so", &source)
            };
            let warnings = generate_ld_cache(&dest, &res).unwrap();
            let conf = fs::read_to_string(dest.join("etc/ld.so.conf")).unwrap();
            let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
            // An entry with a level comes first, and only a CPU that has the level takes it.
            let entries = crate::ldcache::parse(&cache).unwrap().into_iter().zip(0..);
            let plain = entries.filter(|(e, at)| {
                e.soname == b"libf.so" && cache[48 + at * 24 + 16..48 + at * 24 + 24] == [0; 8]
            });
            let first = plain
                .map(|(e, _)| String::from_utf8(e.path).unwrap())
                .next();
            (conf.replace('\n', " "), first.unwrap_or_default(), warnings)
        };
        let (copy, alone) = ("/a/glibc-hwcaps/x/libf.so", "/a/glibc-hwcaps/x/libg.so");
        let baseline = "/b/libf.so";
        let (marked, unmarked) = (
            "/b /lib /a /a/glibc-hwcaps/x ",
            "/b /lib /a/glibc-hwcaps/x ",
        );
        let both = if machine == host { marked } else { unmarked };
        let quiet = |conf: &str| (conf.to_owned(), baseline.to_owned(), Vec::new());
        assert_eq!(staged(&[copy, baseline], &[]), quiet(both), "{machine}");
        // The directory that holds `glibc-hwcaps` is listed already.
        let listed = staged(&[copy, baseline, "/a/libh.so"], &[]);
        assert_eq!(listed, quiet("/a /b /lib /a/glibc-hwcaps/x "), "{machine}");
        // A program needs the baseline, so each CPU gets that one, as before.
        let needed = staged(&[copy, baseline], &[("libf.so", baseline)]);
        assert_eq!(needed, quiet(unmarked), "{machine}");
        // Or that of another library in the same level directory.
        let sibling = "/b/libg.so";
        let libs = [copy, alone, baseline, sibling];
        assert_eq!(staged(&libs, &[]), quiet(both), "{machine}");
        let needed = staged(&libs, &[("libg.so", sibling)]);
        assert_eq!(needed, quiet(unmarked), "{machine}");
        // A baseline that sorts before the copy is first already.
        let (conf, first, warnings) = staged(&[copy, "/0/libf.so"], &[]);
        assert_eq!(
            (&conf[..], &first[..], warnings.len()),
            ("/0 /a/glibc-hwcaps/x /lib ", "/0/libf.so", 0),
            "{machine}"
        );
        // `/aa` holds a copy that a link in `/e` leads to, and the baseline of the copy in `/c`.
        let libs = [
            "/aa/libf.so",
            "/aa/libg.so",
            baseline,
            "/c/glibc-hwcaps/x/libg.so",
        ];
        let linked = staged(&libs, &[("/e/glibc-hwcaps/x/libf.so", libs[0])]);
        let holder = if machine == host { "/e " } else { "" };
        let want = format!("/b /aa /c/glibc-hwcaps/x /lib {holder}");
        assert_eq!(linked, quiet(&want), "{machine}");
        // A copy with no baseline does not get its holder listed, and a warning names only that copy.
        let (conf, first, warnings) = staged(&[copy, alone, baseline], &[]);
        assert_eq!((&conf[..], &first[..]), (unmarked, baseline), "{machine}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!(r#": "{alone}" for "libg.so". "#)),
            "{warnings:?}"
        );
        // With no baseline at all, nothing moves.
        let (conf, first, warnings) = staged(&[copy], &[]);
        assert_eq!(
            (&conf[..], &first[..]),
            ("/a/glibc-hwcaps/x /lib ", copy),
            "{machine}"
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(&format!(r#": "{copy}" for "libf.so". "#)),
            "{warnings:?}"
        );
    }
}

// TASK-1198. Each name for which the finished cache leads a CPU without a level to a level copy or to
// no library, for both writers, and no other name.
#[test]
#[allow(clippy::too_many_lines)] // one table
fn a_cache_name_that_leads_to_a_level_copy_gets_a_warning() {
    // Each library with its soname, the links to them, a name that a program needs with its library,
    // and the warning.
    type Case<'a> = (
        &'a [(&'a str, Option<&'a str>)],
        &'a [(&'a str, &'a str)],
        &'a [(&'a str, &'a str)],
        &'a str,
    );
    let f = ("/a/glibc-hwcaps/x/libf.so", Some("libf.so"));
    let g = ("/a/glibc-hwcaps/x/libg.so", Some("libg.so"));
    let f_alone = r#""/a/glibc-hwcaps/x/libf.so" for "libf.so""#;
    let both = format!(r#"{f_alone}, "/a/glibc-hwcaps/x/libg.so" for "libg.so""#);
    let link = r#""/b/glibc-hwcaps/x/libv.so" for "libv.so""#;
    let cases: [Case; 8] = [
        (&[f], &[], &[], f_alone),
        // The holder is listed, so ldconfig marks the copy, and a CPU without the level finds none.
        (&[f, ("/a/libh.so", None)], &[], &[], f_alone),
        // The baseline is beside the file of the copy, and holds the soname of both.
        (
            &[
                ("/aa/libv.so", Some("libv.so")),
                ("/aa/libv-v4.so", Some("libv.so")),
            ],
            &[("/e/glibc-hwcaps/x/libv.so", "/aa/libv-v4.so")],
            &[],
            "",
        ),
        // Only the copy has the name of its link.
        (
            &[
                ("/n/glibc-hwcaps/x/libq.so.1", Some("libq.so.1")),
                ("/o/libq.so.1", Some("libq.so.1")),
            ],
            &[("/n/glibc-hwcaps/x/libq.so", "/n/glibc-hwcaps/x/libq.so.1")],
            &[],
            r#""/n/glibc-hwcaps/x/libq.so.1" for "libq.so""#,
        ),
        (
            &[
                ("/n/glibc-hwcaps/x/libr.so.1.2", None),
                ("/o/libr.so.1.2", None),
            ],
            &[("/n/glibc-hwcaps/x/libr.so", "/n/glibc-hwcaps/x/libr.so.1.2")],
            &[],
            r#""/n/glibc-hwcaps/x/libr.so.1.2" for "libr.so""#,
        ),
        // A program needs another copy of the directory, so it goes first.
        (
            &[
                f,
                g,
                ("/b/libf.so", Some("libf.so")),
                ("/b/libg.so", Some("libg.so")),
            ],
            &[],
            &[("libg.so", "/a/glibc-hwcaps/x/libg.so")],
            &both,
        ),
        // Each copy is beside the baseline of the other one, so no order serves both.
        (
            &[
                ("/aa/libf.so", Some("libf.so")),
                ("/aa/libg.so", Some("libg.so")),
                ("/bb/libf.so", Some("libf.so")),
                ("/bb/libg.so", Some("libg.so")),
            ],
            &[
                ("/e/glibc-hwcaps/x/libf.so", "/aa/libf.so"),
                ("/e/glibc-hwcaps/x/libg.so", "/bb/libg.so"),
            ],
            &[],
            r#""/e/glibc-hwcaps/x/libg.so" for "libg.so""#,
        ),
        // Only a link to the baseline has the name, and ldconfig marks it.
        (
            &[("/b/libv.so", Some("libv.so.1"))],
            &[("/b/glibc-hwcaps/x/libv.so", "/b/libv.so")],
            &[],
            link,
        ),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    for machine in [crate::resolver::host_machine(), foreign_machine()] {
        let bytes = |soname: Option<&str>| {
            crate::ldcache::tests::tiny_dso_bytes(machine, soname.map(str::as_bytes))
        };
        let source = make_file(&base.join(format!("{machine}.so")), &bytes(None));
        for (libs, links, needs, want) in cases {
            let dest = base.join("dest");
            let _ = fs::remove_dir_all(&dest);
            let mut res = with_interp("/lib/ld.so", &source);
            for (path, soname) in libs {
                make_file(&under(&dest, Path::new(path)), &bytes(*soname));
                let object = crate::resolver::Object {
                    info: crate::resolver::parse_elf_info(&bytes(*soname)).unwrap(),
                    versions: crate::resolver::SymbolVersions::default(),
                    other_loads: crate::resolver::OtherLoads::default(),
                };
                res.objects.insert(path.into(), object);
                res.libs.push(ResolvedLib {
                    soname: (*path).into(),
                    path: path.into(),
                });
            }
            for (at, to) in links {
                link_found_path(&dest, Path::new(at), Path::new(to)).unwrap();
            }
            res.edges = [links, needs]
                .concat()
                .into_iter()
                .map(|(name, to)| DepEdge {
                    beside_file: true,
                    declared: true,
                    ..edge(Path::new("/app"), name, Path::new(to))
                })
                .collect();
            let warnings = generate_ld_cache(&dest, &res).unwrap().join("\n");
            let shown = warnings.split("directory: ").nth(1).unwrap_or_default();
            let shown = shown.split(". A program").next().unwrap();
            // The cache written here has no marks, so there the link leads to the baseline.
            let unmarked = want == link && machine != crate::resolver::host_machine();
            let want = if unmarked { "" } else { want };
            assert_eq!(shown, want, "{machine} {libs:?}: {warnings}");
        }
    }
}

// Two types of the host with one soname in one directory. ldconfig alone records the type of the
// entry that the file system lists first. Ten sonames, with their files made in both orders, would
// not all come out right by chance.
#[test]
fn the_cache_names_the_type_that_the_soname_link_leads_to() {
    let machine = crate::resolver::host_machine();
    // The 32-bit machine and the type of a 64-bit library.
    let (small, wide_type) = match machine {
        62 => (3, 0x0303),
        183 => (40, 0x0a03),
        _ => {
            crate::test_support::skip_optional("the types of this host's ldconfig are not known");
            return;
        }
    };
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let mut res = Resolution::default();
    for i in 0..10 {
        for (kind, newer_is_64) in [("a", true), ("b", false)] {
            let soname = format!("lib{kind}{i}.so.1");
            let wide = crate::ldcache::tests::tiny_dso_bytes(machine, Some(soname.as_bytes()));
            let narrow = crate::test_support::dso32_bytes(small, &soname);
            fs::create_dir_all(dest.join("opt/lib")).unwrap();
            let link = dest.join("opt/lib").join(&soname);
            std::os::unix::fs::symlink(format!("{soname}.5"), link).unwrap();
            let mut files = [("5", newer_is_64), ("2", !newer_is_64)];
            files.rotate_left(i % 2);
            for (version, is_64) in files {
                let path = PathBuf::from(format!("/opt/lib/{soname}.{version}"));
                make_file(&under(&dest, &path), if is_64 { &wide } else { &narrow });
                res.libs.push(ResolvedLib {
                    soname: path.display().to_string(),
                    path,
                });
            }
        }
    }
    // A program needs a copy in a directory that sorts later, so its entry goes first.
    let system = Path::new("/usr/lib/liba0.so.1");
    let bytes = crate::ldcache::tests::tiny_dso_bytes(machine, Some(b"liba0.so.1"));
    make_file(&under(&dest, system), &bytes);
    res.libs.push(ResolvedLib {
        soname: "liba0.so.1".into(),
        path: system.into(),
    });
    res.edges.push(DepEdge {
        beside_file: true,
        declared: true,
        ..edge(Path::new("/app"), "liba0.so.1", system)
    });
    generate_ld_cache(&dest, &res).unwrap();
    let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
    let entries = crate::ldcache::parse(&cache).unwrap();
    assert_eq!(entries.len(), 21);
    let first = entries.iter().find(|e| e.soname == b"liba0.so.1").unwrap();
    assert_eq!(first.path, system.as_os_str().as_bytes());
    for e in &entries {
        let want = if e.soname.starts_with(b"liba") {
            wide_type
        } else {
            0x0003
        };
        assert_eq!(e.flags, want, "{e:?}");
    }
}

// For a foreign image, the cache is written with no list between, so it keeps such a directory, and
// there is nothing to warn about.
#[test]
fn a_foreign_cache_keeps_a_directory_name_with_a_line_break() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let bytes = crate::ldcache::tests::tiny_dso_bytes(foreign_machine(), Some(b"libfoo.so.1"));
    let lib = "/opt/x\ny/libfoo.so.1";
    make_file(&under(&dest, Path::new(lib)), &bytes);
    let res = Resolution {
        interpreter: Some(ResolvedInterp {
            image_path: PathBuf::from("/lib/ld.so"),
            source: make_file(&tmp.path().join("ld.so"), &bytes),
        }),
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1".into(),
            path: PathBuf::from(lib),
        }],
        ..Default::default()
    };
    assert_eq!(generate_ld_cache(&dest, &res).unwrap(), [] as [String; 0]);
    assert_eq!(fs::read(dest.join("etc/ld.so.conf")).unwrap(), b"/lib\n");
    let cache = fs::read(dest.join("etc/ld.so.cache")).unwrap();
    let entries = crate::ldcache::parse(&cache).unwrap();
    assert!(entries.iter().any(|e| e.path == lib.as_bytes()));
}

// A link of the user can make one directory of two that tini's files use.
#[test]
fn two_files_of_tini_at_one_path_are_an_error() {
    for is_link in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (from, dest) = (tmp.path().join("from"), tmp.path().join("dest"));
        for dir in ["from/a", "from/b", "dest/b"] {
            fs::create_dir_all(tmp.path().join(dir)).unwrap();
        }
        fs::write(from.join("a/x"), "one").unwrap();
        if is_link {
            fs::write(from.join("b/y"), "two").unwrap();
            std::os::unix::fs::symlink("y", from.join("b/x")).unwrap();
        } else {
            fs::write(from.join("b/x"), "two").unwrap();
        }
        std::os::unix::fs::symlink("b", dest.join("a")).unwrap();
        let before = entries_of(&dest);
        let mut made = Made::default();
        let err = stage_absent(&from, &dest, None, &[], &mut made)
            .unwrap_err()
            .to_string();
        assert!(err.contains("something else at /b/x"), "{err}");
        made.undo().unwrap();
        assert_eq!(entries_of(&dest), before);
    }
}

fn entries_of(dest: &Path) -> BTreeSet<PathBuf> {
    let entries = crate::walk(dest).into_iter();
    entries.map(|entry| entry.unwrap().into_path()).collect()
}

// TASK-1070. Another process can write to `--output` before the undo.
#[test]
fn the_undo_of_tinis_files_keeps_what_another_process_added() {
    let tmp = tempfile::tempdir().unwrap();
    let (from, dest) = (tmp.path().join("from"), tmp.path().join("dest"));
    for dir in ["from/a/b", "from/c", "from/d", "from/e/f", "dest/c"] {
        fs::create_dir_all(tmp.path().join(dir)).unwrap();
    }
    for file in ["a/b/lib", "c/lib", "d/lib", "d/gone", "e/f/lib"] {
        fs::write(from.join(file), "ours").unwrap();
    }
    std::os::unix::fs::symlink("lib", from.join("c/link")).unwrap();
    let mut made = Made::default();
    stage_absent(&from, &dest, None, &[], &mut made).unwrap();
    for file in ["a/theirs", "c/theirs"] {
        fs::write(dest.join(file), "theirs").unwrap();
    }
    // One that takes the place of a staged file, as an editor saves it, and one that is gone.
    fs::write(dest.join("new"), "theirs").unwrap();
    fs::rename(dest.join("new"), dest.join("d/lib")).unwrap();
    fs::remove_file(dest.join("d/gone")).unwrap();
    made.undo().unwrap();
    let left = ["", "a", "a/theirs", "c", "c/theirs", "d", "d/lib"];
    let left = left.map(|at| {
        if at.is_empty() {
            dest.clone()
        } else {
            dest.join(at)
        }
    });
    assert_eq!(entries_of(&dest), BTreeSet::from(left));
    assert_eq!(fs::read(dest.join("d/lib")).unwrap(), b"theirs");
}

// The same for the search path file of musl.
#[test]
fn a_directory_name_with_a_line_break_adds_no_line_to_the_musl_path_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let res = musl_res(tmp.path(), &["/opt/sys", "/opt/x\n/evil"]);
    let warnings = configure_loader(&dest, &res).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("etc/ld-musl-x86_64.path")).unwrap(),
        "/lib\n/usr/local/lib\n/usr/lib\n/opt/sys\n"
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    // As with a static program, when only tini brings that file.
    let dest = tmp.path().join("tini");
    let of_tini = MuslLate::default()
        .with_tini(&res)
        .stage(&dest, &mut Made::default());
    assert_eq!(of_tini, warnings);
}

// TASK-1225. The loader reads one path file for the program and for tini, so it lists the directories of
// both. Without what tini loads, the program's own list is back.
#[test]
fn the_musl_path_file_lists_the_directories_of_the_program_and_of_tini() {
    let tmp = tempfile::tempdir().unwrap();
    let search = |used: &[&str]| {
        let mut res = musl_res(tmp.path(), used);
        let search = res.musl.as_mut().unwrap();
        let source = ["/opt/b", "/usr/lib", "/opt/a", "/lib"];
        let source = source.map(PathBuf::from).into();
        search.source_dirs = vec![(search.path_file.clone(), source)];
        res
    };
    let tini = search(&["/opt/b"]);
    for (used, own) in [
        ("/usr/lib", "/usr/lib\n/lib\n/usr/local/lib\n"),
        ("/opt/a", "/usr/lib\n/opt/a\n/lib\n/usr/local/lib\n"),
        ("/lib", ""),
    ] {
        let dest = tmp.path().join(used.replace('/', "-"));
        let res = search(&[used]);
        configure_loader(&dest, &res).unwrap();
        let program = MuslLate::of(&res);
        let none = Vec::<String>::new();
        let listed =
            || fs::read_to_string(dest.join("etc/ld-musl-x86_64.path")).unwrap_or_default();
        // `configure_loader` writes only the one with `/opt/a`.
        let before = listed();
        let mut made = Made::default();
        assert_eq!(program.with_tini(&tini).stage(&dest, &mut made), none);
        let both = match used {
            "/opt/a" => "/opt/b\n/usr/lib\n/opt/a\n/lib\n/usr/local/lib\n",
            _ => "/opt/b\n/usr/lib\n/lib\n/usr/local/lib\n",
        };
        assert_eq!(listed(), both, "{used}");
        made.undo().unwrap();
        assert_eq!(listed(), before, "{used}");
        assert_eq!(program.stage(&dest, &mut Made::default()), none);
        assert_eq!(listed(), own, "{used}");

        // Something else took the place of the file.
        if !before.is_empty() {
            let file = dest.join("etc/ld-musl-x86_64.path");
            fs::remove_file(&file).unwrap();
            fs::create_dir(&file).unwrap();
            let warnings = program.with_tini(&tini).stage(&dest, &mut Made::default());
            let [warning] = &warnings[..] else {
                panic!("{warnings:?}");
            };
            let start = "/etc/ld-musl-x86_64.path in the image does not list the directories of tini, so tini \
                         may not start";
            assert!(warning.starts_with(start), "{warning}");
        }
    }
}

// TASK-856: an ldconfig that does not end is stopped, and the pack does not try it again.
#[test]
fn ldconfig_is_stopped_at_its_time_limit() {
    let tmp = tempfile::tempdir().unwrap();
    make_file(&tmp.path().join("etc/ld.so.conf"), b"include /pipe\n");
    let made = Command::new("mkfifo").arg(tmp.path().join("pipe")).status();
    assert!(made.unwrap().success());
    let err = run_ldconfig(tmp.path(), &[], Duration::from_secs(1)).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("ldconfig did not finish within 1 second"),
        "{err}"
    );
    let failed: &crate::error::ToolFailed = err.downcast_ref().unwrap();
    assert!(failed.retry.is_none());
}

// TASK-605: a file with more DT_SONAME entries than the soname check holds is refused, by
// its path in the image, with what to do.
#[test]
fn a_library_with_too_many_sonames_is_refused_before_ldconfig_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let lib = "/usr/lib/libfoo.so.1.0";
    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libfoo.so.1".into(),
            path: PathBuf::from(lib),
        }],
        ..Default::default()
    };
    let sonames = std::iter::repeat_n((14, 0), (1 << 16) + 1); // DT_SONAME
    let bytes = crate::test_support::dso_bytes(62, sonames, b"libfoo.so.1\0".to_vec());
    make_file(&under(&dest, Path::new(lib)), &bytes);
    let err = format!("{:#}", generate_ld_cache(&dest, &res).unwrap_err());
    assert_eq!(
        err,
        "/usr/lib/libfoo.so.1.0 has more than 65536 DT_SONAME entries to check, where a \
         library has one DT_SONAME entry. Refusing it as a crafted file. Leave the file out \
         of the image."
    );
}

#[test]
fn a_walk_error_of_the_soname_check_is_escaped() {
    crate::tests::escapes_a_walk_error(refuse_climbing_sonames);
}

// A file this user may not read is skipped, as in 2.6.1: ldconfig, run as the same user,
// cannot read it either. Its soname would fail the check if the file were read.
#[test]
fn a_staged_file_this_user_may_not_read_is_skipped_as_ldconfig_skips_it() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("lib/libx.so");
    let bytes = crate::ldcache::tests::tiny_dso_bytes(62, Some(b"../../ESCAPED.so"));
    make_file(&file, &bytes);
    assert!(
        refuse_climbing_sonames(tmp.path()).is_err(),
        "readable, it is refused"
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = fs::File::open(&file).is_err().then_some(());
    let result = refuse_climbing_sonames(tmp.path());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    required!(unreadable, "cannot make it unreadable (running as root?)");
    result.unwrap();
}

// TASK-1104: address 0 of a process is never mapped, so a read of this regular file gives EIO. The
// check took that for a file that is no ELF.
#[test]
fn a_read_error_fails_the_soname_check() {
    let mem = Path::new("/proc/self/mem");
    let err = format!("{:#}", refuse_climbing_sonames(mem).unwrap_err());
    assert!(err.starts_with("reading /proc/self/mem: "), "{err}");
    assert!(err.contains("os error 5"), "{err}");
}

#[test]
fn the_soname_check_skips_a_short_file_and_one_that_is_no_elf() {
    let tmp = tempfile::tempdir().unwrap();
    make_file(&tmp.path().join("etc/empty"), b"");
    make_file(&tmp.path().join("etc/short"), b"\x7fE");
    make_file(&tmp.path().join("etc/text"), b"hosts: files dns\n");
    refuse_climbing_sonames(tmp.path()).unwrap();
}

// F65: a soname link that cannot be made names the soname and the path on the way, and both
// come from the soname, so its control characters are escaped.
#[test]
fn a_failed_soname_link_escapes_its_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let binary = make_file(&tmp.path().join("app"), b"binary");
    let real = make_file(&tmp.path().join("libx.so.1.0"), b"X");
    // A file sits where the soname needs a directory.
    let gap = "gap\x1b[2J";
    make_file(&under(&dest, &tmp.path().join(gap)), b"");
    let res = with_lib(&format!("{gap}/libx.so.1"), &real);
    let err = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("soname gap"), "{err}");
    assert!(!err.contains('\x1b'), "{err}");
}

// Only glibc's own `libc.so.6` names the NSS directory. A library whose name merely starts
// `libc.so` is any file a search path reached, and the modules beside it are not staged.
#[test]
fn a_library_named_like_libc_gives_no_nss_directory() {
    let (_tmp, mut res, dest) = nss_fixture();
    res.libs[0].soname = "libc.so.evil".into();
    let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
    let dir = res.libs[0].path.parent().unwrap();
    assert!(!under(&dest, &dir.join("libnss_dns.so.2")).exists());
    assert!(
        report.warnings.iter().any(|w| w.contains("links no libc")),
        "{:?}",
        report.warnings
    );
}

// TASK-1103. Before glibc 2.34, each module is a link to a file named for the version.
#[test]
fn a_module_that_links_to_a_library_of_the_binary_stays_a_link() {
    for needed in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap().join("lib");
        let dest = tmp.path().join("dest");
        let mut resolv = tiny_so(62);
        resolv.extend(b"resolv");
        let resolv = make_file(&dir.join("libresolv-2.27.so"), &resolv);
        std::os::unix::fs::symlink("libresolv-2.27.so", dir.join("libresolv.so.2")).unwrap();
        for name in ["libnss_files", "libnss_dns"] {
            make_file(&dir.join(format!("{name}-2.27.so")), &tiny_so(62));
            let link = dir.join(format!("{name}.so.2"));
            std::os::unix::fs::symlink(format!("{name}-2.27.so"), link).unwrap();
        }
        let lib = |soname: &str, path: &Path| ResolvedLib {
            soname: soname.into(),
            path: path.into(),
        };
        let libc = make_file(&dir.join("libc.so.6"), &tiny_so(62));
        let mut needs = vec![lib("libc.so.6", &libc)];
        needs.extend(needed.then(|| lib("libresolv.so.2", &resolv)));
        let res = Resolution {
            libs: needs,
            ..Resolution::default()
        };
        let binary = make_file(&tmp.path().join("app"), &tiny_so(62));
        let tree = stage_files(&binary, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // `--deny` and `--require` read the names from here.
        assert!(report.staged.contains(&dir.join("libresolv.so.2")));

        let module = under(&dest, &dir.join("libresolv.so.2"));
        assert_eq!(module.is_symlink(), needed);
        assert_eq!(fs::read(&module).unwrap(), fs::read(&resolv).unwrap());
        let extra = &report.staged;
        let sizes = SizeOptions {
            extra,
            strip: None,
            upx: false,
        };
        let sizes = strip_and_measure_with(&dest, &tree, &res, sizes).unwrap();
        let counted = sizes
            .entries
            .iter()
            .filter(|e| e.path.contains("libresolv"));
        let counted: Vec<_> = counted.map(|e| Path::new(&e.path)).collect();
        let file = if needed {
            &resolv
        } else {
            &dir.join("libresolv.so.2")
        };
        assert_eq!(counted, [file.as_path()]);
        // With the binary, libc and the other two modules.
        assert_eq!(sizes.entries.len(), 5);
    }
}

// A library from outside the root can replace the one that the module links to. The module is then a copy
// of its own library.
#[test]
fn a_module_does_not_link_to_a_library_that_replaced_its_own() {
    for root_is_last in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (root, dest, outside) = (base.join("root"), base.join("dest"), base.join("lib"));
        let dir = under(&root, &outside);
        let own = make_file(&dir.join("libresolv-2.27.so"), &tiny_so(62));
        std::os::unix::fs::symlink("libresolv-2.27.so", dir.join("libresolv.so.2")).unwrap();
        let mut other = tiny_so(62);
        other.extend(b"other");
        let other = make_file(&outside.join("libresolv-2.27.so"), &other);
        let lib = |soname: &str, path: PathBuf| ResolvedLib {
            soname: soname.into(),
            path,
        };
        let mut libs = vec![
            lib("libresolv.so.2", other),
            lib("libresolv.so.2", own.clone()),
        ];
        if !root_is_last {
            libs.reverse();
        }
        libs.push(lib(
            "libc.so.6",
            make_file(&dir.join("libc.so.6"), &tiny_so(62)),
        ));
        let res = Resolution {
            sysroot: crate::resolver::Root::new(root),
            libs,
            ..Resolution::default()
        };
        let mut starts = Starts::default();
        stage_libs(&res, &dest, None, &mut starts).unwrap();
        assert_eq!(starts.warnings().count(), 1);
        stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        let module = under(&dest, &outside.join("libresolv.so.2"));
        assert_eq!(module.is_symlink(), root_is_last);
        assert_eq!(fs::read(&module).unwrap(), fs::read(&own).unwrap());
    }
}

// Libraries of a root and from outside it, each with its image path, and that of the program. The NSS
// modules are in the folder `/lib` of the root.
fn replaced_fixture(base: &Path, libs: &[(bool, &str)], program: &str) -> (Resolution, PathBuf) {
    let root = base.join("root");
    let mut found = Vec::new();
    for (at, (in_root, image)) in libs.iter().enumerate() {
        let image = under(base, Path::new(image));
        let path = if *in_root {
            under(&root, &image)
        } else {
            image
        };
        let mut bytes = tiny_so(62);
        bytes.extend(std::iter::repeat_n(b'x', at + 1));
        found.push(ResolvedLib {
            soname: path.file_name().unwrap().to_str().unwrap().into(),
            path: make_file(&path, &bytes),
        });
    }
    let of_root = under(&root, &base.join("lib/libc.so.6"));
    for name in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
        make_file(&of_root.with_file_name(name), &tiny_so(62));
    }
    found.push(ResolvedLib {
        soname: "libc.so.6".into(),
        path: make_file(&of_root, &tiny_so(62)),
    });
    let res = Resolution {
        sysroot: crate::resolver::Root::new(root),
        libs: found,
        ..Resolution::default()
    };
    let program = under(base, Path::new(program));
    if !program.exists() {
        make_file(&program, &tiny_so(62));
    }
    (res, program)
}

// TASK-1164. The report lists and counts a path once, whichever file replaced another one there.
#[test]
fn a_replaced_file_is_listed_and_counted_once() {
    for (libs, twice) in [
        (
            &[(false, "/lib/liba.so"), (true, "/lib/liba.so")][..],
            "lib/liba.so",
        ),
        // Replaced by the NSS module.
        (&[(false, "/lib/libresolv.so.2")], "lib/libresolv.so.2"),
        // A library at the place of the program.
        (&[(true, "/bin/app")], "bin/app"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (res, program) = replaced_fixture(&base, libs, "/bin/app");
        let dest = base.join("dest");
        let tree = stage_files(&program, &res, &dest, SymlinkMode::CopyAll).unwrap();
        let includes = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
        let sizes = SizeOptions {
            extra: &includes.staged,
            strip: None,
            upx: false,
        };
        let sizes = strip_and_measure_with(&dest, &tree, &res, sizes).unwrap();
        let mut paths: Vec<_> = sizes.entries.iter().map(|e| e.path.clone()).collect();
        let twice = base.join(twice).display().to_string();
        assert_eq!(
            paths.iter().filter(|p| **p == twice).count(),
            1,
            "{paths:?}"
        );
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), sizes.entries.len());
        let on_disk = |p: &String| fs::metadata(under(&dest, Path::new(p))).unwrap().len();
        assert_eq!(sizes.total_after, paths.iter().map(on_disk).sum::<u64>());
        assert_eq!(sizes.total_before, sizes.total_after);
    }
}

const COPY_ALL: Placement = Placement {
    symlinks: SymlinkMode::CopyAll,
    at: None,
    named: None,
};

// Stage the default includes, and return their warnings and those of `starts`.
fn include_warnings(res: &Resolution, dest: &Path, starts: Starts) -> Vec<String> {
    let (nss, mut hooks) = (NssSelection::default(), NssHooks::none());
    let report = stage_default_includes_with(res, dest, nss, starts, &mut hooks).unwrap();
    let from_starts = report.starts.warnings();
    report.warnings.iter().cloned().chain(from_starts).collect()
}

fn replaced_library(first: &Path, last: &Path, image: &Path) -> String {
    format!(
        "the image does not have {}: {} has the same path there, {}, and replaced it. A program that \
         needs the first one gets the other one",
        first.display(),
        last.display(),
        image.display()
    )
}

// `image` was a link to the library `first`.
fn replaced_link(first: &Path, last: &Path, image: &Path) -> String {
    format!(
        "in the image, {} is {}, which replaced a link there to {}. A program that needs the library of \
         that link gets the other one",
        image.display(),
        last.display(),
        first.display()
    )
}

// What loses a path of the image in the tests below.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Loser {
    Program,
    Library,
    Link,
}

// In the root, a program, a library or the library of a soname link with `bytes`, which has the path
// `image` in the image. Returns the file and the warning if `last` replaces it.
fn loser_at(
    res: &mut Resolution,
    loser: Loser,
    image: &Path,
    bytes: &[u8],
    last: &Path,
) -> (PathBuf, PathBuf, String) {
    let at = under(res.root(), image);
    let app = under(res.root(), Path::new("/bin/app"));
    let mut lib = |soname: &OsStr, path: &Path| {
        res.libs.push(ResolvedLib {
            soname: soname.to_str().unwrap().into(),
            path: path.to_path_buf(),
        });
    };
    let (file, told) = match loser {
        Loser::Program => {
            let told = replaced_start(last, "program", &at, image);
            (at, told)
        }
        Loser::Library => {
            lib(OsStr::new("libx.so.1"), &at);
            let told = replaced_library(&at, last, image);
            (at, told)
        }
        Loser::Link => {
            let real = at.with_file_name("libreal.so.1.0");
            lib(image.file_name().unwrap(), &real);
            let told = replaced_link(&real, last, image);
            (real, told)
        }
    };
    let file = make_file(&file, bytes);
    let program = if loser == Loser::Program {
        file.clone()
    } else {
        make_file(&app, b"app")
    };
    (program, file, told)
}

// TASK-1175. Each file that `pack` writes itself can have the path of the program, of a library or of the
// link to one.
#[test]
fn a_generated_file_that_replaces_another_is_named() {
    for image in [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/ld.so.conf",
        "/etc/ld.so.cache",
        "/etc/ld-musl-x86_64.path",
    ] {
        for loser in [Loser::Program, Loser::Library, Loser::Link] {
            let mut bytes = b"other".to_vec();
            for same in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let root = fs::canonicalize(tmp.path()).unwrap().join("root");
                let mut res = if image.contains("musl") {
                    musl_res(&root, &["/opt/lib"])
                } else {
                    Resolution::default()
                };
                let libc = make_file(&root.join("lib/libc.so.6"), &tiny_so(62));
                res.sysroot = crate::resolver::Root::new(root);
                let last = PathBuf::from(format!("the generated {image}"));
                let image = Path::new(image);
                let (program, _, told) = loser_at(&mut res, loser, image, &bytes, &last);
                res.libs.push(ResolvedLib {
                    soname: "libc.so.6".into(),
                    path: libc,
                });
                let dest = tmp.path().join("dest");
                let nss = &NssSelection::default();
                let opts = StageOptions {
                    place: COPY_ALL,
                    nss,
                };
                let (_, report) = stage_with_includes(&program, &res, &dest, opts).unwrap();
                let staged = fs::read(under(&dest, image)).unwrap();
                assert_eq!(staged == bytes, same, "{image:?} over the {loser:?}");
                let expected = if same { vec![] } else { vec![told] };
                let warnings: Vec<_> = report.starts.warnings().collect();
                assert_eq!(warnings, expected, "{image:?} over the {loser:?}");
                bytes = staged;
            }
        }
    }
}

// TASK-1175. The place of the soname link to a library from outside the root is that of a library in it.
#[test]
fn a_library_that_replaces_the_soname_link_of_another_is_named() {
    for same in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let libs = [(false, "/lib/liba.so.1.0"), (true, "/lib/liba.so.1")];
        let (mut res, program) = replaced_fixture(&base, &libs, "/bin/app");
        res.libs[0].soname = "liba.so.1".into();
        let [first, last] = [0, 1].map(|at| &res.libs[at].path);
        if same {
            fs::copy(first, last).unwrap();
        }
        let dest = base.join("dest");
        let (_, starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
        let image = base.join("lib/liba.so.1");
        assert!(!under(&dest, &image).is_symlink());
        let expected = if same {
            vec![]
        } else {
            vec![replaced_link(first, last, &image)]
        };
        assert_eq!(starts.warnings().collect::<Vec<_>>(), expected);
    }
}

// TASK-1175. The link counts as its own library, also if another file replaced that one before. The paths
// of the extras are an exception, see `Starts::watch`.
#[test]
fn a_replaced_soname_link_is_compared_with_its_own_library() {
    for has_own in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let (file, link) = ("/lib/liba.so.1.0", "/lib/liba.so.1");
        let libs = [(false, file), (true, file), (true, link)];
        let (mut res, program) = replaced_fixture(&base, &libs, "/bin/app");
        res.libs[0].soname = "liba.so.1".into();
        let [own, over_own, over_link] = [0, 1, 2].map(|at| &res.libs[at].path);
        fs::copy(if has_own { own } else { over_own }, over_link).unwrap();
        let dest = base.join("dest");
        let (_, starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
        let image = base.join("lib/liba.so.1");
        let is_own = fs::read(under(&dest, &image)).unwrap() == fs::read(own).unwrap();
        assert_eq!(is_own, has_own);
        let mut expected = vec![replaced_library(own, over_own, own)];
        if !has_own {
            expected.push(replaced_link(own, over_link, &image));
        }
        assert_eq!(starts.warnings().collect::<Vec<_>>(), expected);
    }
}

// TASK-1175. The loader can open a library by a path with a `..`, and the link there is at the plain one.
#[test]
fn a_replaced_link_at_a_path_with_a_dotdot_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (res, program) = replaced_fixture(&base, &[(true, "/lib/liba.so")], "/bin/app");
    let (dest, library) = (base.join("dest"), &res.libs[0].path);
    let (_, mut starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
    link_library(&res, &dest, Path::new("/etc/../tini"), library, &mut starts).unwrap();
    let (tini, image) = (make_file(&base.join("tini"), b"tini"), Path::new(TINI));
    let copy = || copy_into(&tini, Path::new("/"), &dest, image);
    starts.replace(&dest, &tini, image, copy).unwrap();
    let told = replaced_link(library, &tini, image);
    assert_eq!(starts.warnings().collect::<Vec<_>>(), [told]);
}

// TASK-1175. A static program has no ld.so files, so nothing replaces a library there. Its mode can hide
// its content from this user.
#[test]
fn a_file_that_pack_did_not_write_replaces_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (res, program) = replaced_fixture(&base, &[(true, "/lib/liba.so")], "/bin/app");
    let (dest, image) = (base.join("dest"), base.join("lib/liba.so"));
    let (_, mut starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
    fs::set_permissions(under(&dest, &image), fs::Permissions::from_mode(0o000)).unwrap();
    starts.generate(&dest, &[&image], || Ok(())).unwrap();
    assert_eq!(starts.warnings().count(), 0);
}

// TASK-1175. The files of --init, --tz and --ca-certs replace a library or a link to one.
#[test]
fn an_extra_that_replaces_a_library_is_named() {
    let extras = RuntimeExtras {
        ca_certs: true,
        tz: true,
        init: true,
        tmp: false,
    };
    for (image, source) in [
        (TINI, "/usr/bin/tini-static"),
        (LOCALTIME, LOCALTIME),
        (CA_BUNDLE, CA_BUNDLE),
    ] {
        for (loser, same) in [
            (Loser::Library, false),
            (Loser::Library, true),
            (Loser::Link, false),
            (Loser::Link, true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap().join("root");
            // Another tree for the extras, as one root cannot have both files at the path.
            let from = tmp.path().join("extras");
            for (at, bytes) in [
                ("/usr/bin/tini-static", tiny_elf(None)),
                (LOCALTIME, b"TZif2".to_vec()),
                (CA_BUNDLE, b"PEM".to_vec()),
            ] {
                make_file(&under(&from, Path::new(at)), &bytes);
            }
            let from = fs::canonicalize(&from).unwrap();
            let last = under(&from, Path::new(source));
            let bytes = if same {
                fs::read(&last).unwrap()
            } else {
                b"lib".to_vec()
            };
            let mut res = Resolution {
                sysroot: crate::resolver::Root::new(root),
                ..Resolution::default()
            };
            let image = Path::new(image);
            let (program, file, told) = loser_at(&mut res, loser, image, &bytes, &last);
            let dest = tmp.path().join("dest");
            let (_, mut starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
            // As a strip does, which the comparison must not see.
            fs::write(under(&dest, &res.image_path(&file)), b"stripped").unwrap();
            let from = ExtrasFrom {
                root: &from,
                machine: None,
            };
            let result = stage_runtime_extras_over(&dest, extras, from, &mut starts).unwrap();
            let expected = if same { vec![] } else { vec![told] };
            assert_eq!(result.warnings, expected, "{image:?} over the {loser:?}");
        }
    }
}

// TASK-1157. An NSS module of the root replaces a library from outside it.
#[test]
fn an_nss_module_that_replaces_another_library_is_named() {
    let name = "libresolv.so.2";
    for same in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let libs = [(false, "/lib/libresolv.so.2")];
        let (res, program) = replaced_fixture(&base, &libs, "/bin/app");
        let (library, dest) = (&res.libs[0].path, base.join("dest"));
        let module = under(res.root(), library);
        if same {
            fs::copy(library, &module).unwrap();
        }
        let (_, starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
        let staged = under(&dest, library);
        assert_eq!(fs::read(&staged).unwrap(), fs::read(library).unwrap());
        let warnings = include_warnings(&res, &dest, starts);
        assert_eq!(fs::read(&staged).unwrap(), fs::read(&module).unwrap());
        let told = replaced_library(&base.join("lib").join(name), &module, library);
        let expected = if same { vec![] } else { vec![told] };
        assert_eq!(warnings, expected);
    }
}

// The same if only a link to the library has the path of the module.
#[test]
fn an_nss_module_that_replaces_a_link_to_a_library_is_named() {
    let name = "libresolv.so.2";
    for same in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let libs = [(false, "/lib/libresolv-9.so")];
        let (mut res, program) = replaced_fixture(&base, &libs, "/bin/app");
        res.libs[0].soname = name.into();
        let (library, dest) = (&res.libs[0].path, base.join("dest"));
        let image = library.with_file_name(name);
        let module = under(res.root(), &image);
        if same {
            fs::copy(library, &module).unwrap();
        }
        let (_, starts) = stage_files_at(&program, &res, &dest, COPY_ALL).unwrap();
        assert!(under(&dest, &image).is_symlink());
        let warnings = include_warnings(&res, &dest, starts);
        assert!(!under(&dest, &image).is_symlink());
        let told = replaced_link(library, &module, &image);
        let expected = if same { vec![] } else { vec![told] };
        assert_eq!(warnings, expected);
    }
}

// What `Starts` warns of: `last` replaced `first`, at one image path.
fn replaced_start(last: &Path, what: &str, first: &Path, image: &Path) -> String {
    let then = if what == "loader" {
        "A program with that path as its loader does not get that loader"
    } else {
        "Running that path does not start the program"
    };
    format!(
        "{} replaced the {what} {} in the image, because both have the path {} there. {then}",
        last.display(),
        first.display(),
        image.display()
    )
}

// TASK-1157. A library, the loader or an NSS module of the root replaces a program from outside it at one
// image path, and a library from outside the root replaces the loader of the root.
#[test]
fn a_file_that_replaces_the_program_or_the_loader_is_named() {
    let app = "/lib/app";
    let loader = "/lib/ld.so";
    let module = "/lib/libresolv.so.2";
    for same in [false, true] {
        // The image path, what is there first, and what replaces it.
        for (at, first, last) in [
            (app, "program", "library"),
            (app, "program", "loader"),
            (module, "program", "module"),
            (loader, "loader", "library"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let image = under(&base, Path::new(at));
            // The library is in the root if it replaces the program, and outside if it replaces the loader.
            let libs = [(first == "program", at)];
            let libs = if last == "library" { &libs[..] } else { &[] };
            let program = if first == "program" { at } else { app };
            let outside = make_file(&under(&base, Path::new(program)), b"program");
            let (mut res, _) = replaced_fixture(&base, libs, program);
            let in_root = under(res.root(), &image);
            if last == "loader" || first == "loader" {
                res.interpreter = with_interp(image.to_str().unwrap(), &in_root).interpreter;
                make_file(&in_root, b"loader");
            }
            // The module is a link, and the warning names the file.
            let in_root = if last == "module" {
                let real = in_root.with_file_name("libresolv-2.27.so");
                fs::rename(&in_root, &real).unwrap();
                std::os::unix::fs::symlink("libresolv-2.27.so", &in_root).unwrap();
                real
            } else {
                in_root
            };
            let (replaced, by) = if first == "program" {
                (&outside, &in_root)
            } else {
                (&in_root, &image)
            };
            if same {
                fs::copy(by, replaced).unwrap();
            }
            let dest = base.join("dest");
            let (_, starts) = stage_files_at(&outside, &res, &dest, COPY_ALL).unwrap();
            let warnings = include_warnings(&res, &dest, starts);
            let staged = fs::read(under(&dest, &image)).unwrap();
            assert_eq!(staged, fs::read(by).unwrap(), "{last} over the {first}");
            let told = replaced_start(by, first, replaced, &image);
            let expected = if same { vec![] } else { vec![told] };
            assert_eq!(warnings, expected, "{last} over the {first}");
        }
    }
}

// The same for the link by the name that the user gave: the program itself is still there.
#[test]
fn a_file_that_replaces_the_link_to_the_program_is_named() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (res, program) = replaced_fixture(&base, &[(true, "/bin/name")], "/bin/app");
    let link = base.join("bin/name");
    std::os::unix::fs::symlink("app", &link).unwrap();
    for mode in [SymlinkMode::Preserve, SymlinkMode::CopyAll] {
        let dest = base.join(format!("{mode:?}"));
        let place = Placement {
            symlinks: mode,
            at: None,
            named: Some(&link),
        };
        let (_, starts) = stage_files_at(&program, &res, &dest, place).unwrap();
        let warnings: Vec<_> = starts.warnings().collect();
        let library = &res.libs[0].path;
        let read = |at: &Path| fs::read(under(&dest, at)).unwrap();
        assert_eq!(read(&link), fs::read(library).unwrap());
        assert_eq!(read(&program), fs::read(&program).unwrap());
        // With `copy-all`, there is no link to replace.
        let told = replaced_start(library, "link to the program", &program, &link);
        let expected = if mode == SymlinkMode::CopyAll {
            vec![]
        } else {
            vec![told]
        };
        assert_eq!(warnings, expected);
    }
}

// A later copy can put the program or the loader back, or be another file again.
#[test]
fn only_the_last_file_at_the_path_counts() {
    let app = "/bin/app";
    for (libs, back) in [
        (&[(true, app), (false, app)][..], true),
        (&[(false, app), (true, app)], false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        // The library outside the root is the program itself.
        let (res, program) = replaced_fixture(&base, libs, app);
        let dest = base.join("dest");
        let place = Placement {
            symlinks: SymlinkMode::CopyAll,
            at: None,
            named: None,
        };
        let (_, starts) = stage_files_at(&program, &res, &dest, place).unwrap();
        let in_root = under(res.root(), &program);
        let last = if back { &program } else { &in_root };
        let staged = fs::read(under(&dest, &program)).unwrap();
        assert_eq!(staged, fs::read(last).unwrap());
        // The program is a library too, which the root's one replaces or is replaced by.
        let expected = if back {
            vec![replaced_library(&in_root, &program, &program)]
        } else {
            vec![
                replaced_start(&in_root, "program", &program, &program),
                replaced_library(&program, &in_root, &program),
            ]
        };
        assert_eq!(starts.warnings().collect::<Vec<_>>(), expected);
    }
}

// Another file with the content of the program puts it back too.
#[test]
fn a_copy_of_the_program_puts_it_back() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let (mut res, program) = replaced_fixture(&base, &[(true, "/bin/app")], "/bin/app");
    fs::copy(&program, &res.libs[0].path).unwrap();
    // The loader takes the path first, and then the library.
    let loader = make_file(&under(res.root(), Path::new("/lib/ld.so")), b"loader");
    res.interpreter = with_interp(program.to_str().unwrap(), &loader).interpreter;
    let dest = base.join("dest");
    let place = Placement {
        symlinks: SymlinkMode::CopyAll,
        at: None,
        named: None,
    };
    let (_, starts) = stage_files_at(&program, &res, &dest, place).unwrap();
    let staged = fs::read(under(&dest, &program)).unwrap();
    assert_eq!(staged, fs::read(&program).unwrap());
    let told = replaced_start(&res.libs[0].path, "loader", &loader, &program);
    assert_eq!(starts.warnings().collect::<Vec<_>>(), [told]);
}

// The link counts as the program that it led to, also if a library replaced that program before.
#[test]
fn a_replaced_link_is_compared_with_the_program_itself() {
    for has_program in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let libs = [(true, "/bin/app"), (true, "/bin/name")];
        let (res, program) = replaced_fixture(&base, &libs, "/bin/app");
        let link = base.join("bin/name");
        std::os::unix::fs::symlink("app", &link).unwrap();
        let [over_program, over_link] = [0, 1].map(|at| &res.libs[at].path);
        let same = if has_program { &program } else { over_program };
        fs::copy(same, over_link).unwrap();
        let dest = base.join("dest");
        let place = Placement {
            symlinks: SymlinkMode::Preserve,
            at: None,
            named: Some(&link),
        };
        let (_, starts) = stage_files_at(&program, &res, &dest, place).unwrap();
        let staged = under(&dest, &link);
        assert!(!staged.is_symlink());
        assert_eq!(fs::read(&staged).unwrap(), fs::read(same).unwrap());
        let mut expected = vec![replaced_start(over_program, "program", &program, &program)];
        if !has_program {
            let told = replaced_start(over_link, "link to the program", &program, &link);
            expected.insert(0, told);
        }
        assert_eq!(starts.warnings().collect::<Vec<_>>(), expected);
    }
}

// The files of --init, --tz and --ca-certs have fixed places, which can be that of the program.
#[test]
fn an_extra_that_replaces_the_program_is_named() {
    let extras = RuntimeExtras {
        ca_certs: true,
        tz: true,
        init: true,
        tmp: false,
    };
    for (image, source) in [
        ("/tini", "/usr/bin/tini-static"),
        ("/etc/localtime", "/etc/localtime"),
        (CA_BUNDLE, CA_BUNDLE),
    ] {
        for same in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap().join("root");
            for (at, bytes) in [
                ("/usr/bin/tini-static", tiny_elf(None)),
                ("/etc/localtime", b"TZif2".to_vec()),
                (CA_BUNDLE, b"PEM".to_vec()),
            ] {
                make_file(&under(&root, Path::new(at)), &bytes);
            }
            let source = under(&root, Path::new(source));
            // From outside the root, at a place in the image that is given.
            let program = make_file(&tmp.path().join("app"), b"program");
            if same {
                fs::copy(&source, &program).unwrap();
            }
            let image = Path::new(image);
            let place = Placement {
                symlinks: SymlinkMode::CopyAll,
                at: Some(image),
                named: None,
            };
            let dest = tmp.path().join("dest");
            let res = Resolution::default();
            let (_, mut starts) = stage_files_at(&program, &res, &dest, place).unwrap();
            let from = ExtrasFrom {
                root: &root,
                machine: None,
            };
            let result = stage_runtime_extras_over(&dest, extras, from, &mut starts).unwrap();
            let staged = fs::read(under(&dest, image)).unwrap();
            assert_eq!(staged, fs::read(&source).unwrap());
            let told = replaced_start(&source, "program", &program, image);
            let expected = if same { vec![] } else { vec![told] };
            assert_eq!(result.warnings, expected);
        }
    }
}

// TASK-405. An NSS module that is also a library of the binary (libresolv here) is
// staged to the same image path as the library, so it copies from the same pin: a
// same-type file swapped in at the path afterwards does not replace the pinned copy.
#[test]
fn an_nss_module_the_resolver_pinned_stages_what_it_read() {
    use crate::resolver::LinkInfoSource;
    let (_tmp, mut res, dest) = nss_fixture();
    let dir = res.libs[0].path.parent().unwrap().to_path_buf();
    let resolv = std::fs::canonicalize(dir.join("libresolv.so.2")).unwrap();
    let original = fs::read(&resolv).unwrap();
    let (info, pin) = crate::resolver::GoblinSource.read_pinned(&resolv).unwrap();
    assert!(pin.is_some(), "a regular file is held open");
    res.elf_types.insert(resolv.clone(), info.unwrap().e_type);
    res.pins.insert(resolv.clone(), pin);
    let mut swapped = original.clone();
    swapped.push(0);
    fs::remove_file(&resolv).unwrap();
    fs::write(&resolv, &swapped).unwrap();
    stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
    assert_eq!(
        fs::read(under(&dest, &dir.join("libresolv.so.2"))).unwrap(),
        original
    );
}

// TASK-574. The same held module truncated in place after its check: the write reaches the
// pin, so its copy is refused by the stamp of the resolver's read.
#[test]
fn an_nss_module_the_resolver_pinned_truncated_after_its_check_is_refused() {
    use crate::resolver::LinkInfoSource;
    fn truncate(real: &Path) {
        if real.file_name() == Some("libresolv.so.2".as_ref()) {
            let file = fs::OpenOptions::new().write(true).open(real).unwrap();
            file.set_len(16).unwrap();
        }
    }
    let (_tmp, mut res, dest) = nss_fixture();
    let dir = res.libs[0].path.parent().unwrap().to_path_buf();
    let resolv = std::fs::canonicalize(dir.join("libresolv.so.2")).unwrap();
    let (info, pin) = crate::resolver::GoblinSource.read_pinned(&resolv).unwrap();
    assert!(pin.is_some(), "a regular file is held open");
    res.elf_types.insert(resolv.clone(), info.unwrap().e_type);
    res.pins.insert(resolv.clone(), pin);
    let mut hooks = NssHooks {
        after_walk: |_: &Path| {},
        after_check: truncate,
    };
    let result = stage_default_includes_with(
        &res,
        &dest,
        NssSelection::default(),
        Starts::default(),
        &mut hooks,
    );
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("changed in place since scratchsmith read it")
            && msg.contains("bytes read")
            && msg.contains(&resolv.display().to_string()),
        "{msg}"
    );
    let staged = under(&dest, &dir.join("libresolv.so.2"));
    assert!(!staged.exists(), "the refused copy stays");
    let left: Vec<_> = fs::read_dir(staged.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".scratchsmith-"))
        .collect();
    assert!(left.is_empty(), "{left:?} stays");
}

// TASK-410, TASK-562. An NSS module the binary does not link copies from the file its check
// read, never from its path again: a same-type file swapped in between does not ship.
#[test]
fn an_unlinked_nss_module_swapped_after_its_check_stages_what_it_checked() {
    fn swap(real: &Path) {
        let mut bytes = fs::read(real).unwrap();
        bytes.push(0);
        fs::remove_file(real).unwrap();
        fs::write(real, bytes).unwrap();
    }
    let (_tmp, res, dest) = nss_fixture();
    let mut hooks = NssHooks {
        after_walk: |_: &Path| {},
        after_check: swap,
    };
    let result = stage_default_includes_with(
        &res,
        &dest,
        NssSelection::default(),
        Starts::default(),
        &mut hooks,
    );
    result.unwrap();
    let dir = res.libs[0].path.parent().unwrap();
    assert_eq!(
        fs::read(under(&dest, &dir.join("libnss_files.so.2"))).unwrap(),
        tiny_so(62)
    );
    // The swap ran, so the check above is not vacuous.
    let mut swapped = tiny_so(62);
    swapped.push(0);
    assert_eq!(fs::read(dir.join("libnss_files.so.2")).unwrap(), swapped);
}

// A module changed in place after its check reaches the copy through the same open file,
// so the copy is still compared with the bytes checked, and refused (TASK-410).
#[test]
fn an_unlinked_nss_module_written_in_place_after_its_check_is_refused() {
    fn write_in_place(real: &Path) {
        let mut bytes = fs::read(real).unwrap();
        bytes.push(0);
        fs::write(real, bytes).unwrap();
    }
    let (_tmp, res, dest) = nss_fixture();
    let mut hooks = NssHooks {
        after_walk: |_: &Path| {},
        after_check: write_in_place,
    };
    let result = stage_default_includes_with(
        &res,
        &dest,
        NssSelection::default(),
        Starts::default(),
        &mut hooks,
    );
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("changed while scratchsmith packed it"),
        "{msg}"
    );
    let dir = res.libs[0].path.parent().unwrap();
    assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
}

// TASK-562. Under --sysroot, the modules' directory swapped for a link to a host directory
// after the walk in the root: the open stays in the root, through openat2 and its fallback
// walk, so no host module is read or shipped.
#[test]
fn an_nss_dir_swapped_for_a_host_link_after_the_walk_reads_no_host_byte() {
    // `<base>/root/usr/lib/x86_64-linux-gnu` becomes a link to `<base>/host`, once.
    fn swap(real: &Path) {
        let dir = real.parent().unwrap();
        if dir.symlink_metadata().unwrap().is_symlink() {
            return;
        }
        let base = dir.ancestors().nth(4).unwrap();
        crate::resolver::tests::swap_dir(dir, &base.join("host"));
    }
    for walk in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let libdir = base.join("root/usr/lib/x86_64-linux-gnu");
        let mut secret = tiny_so(62);
        secret.extend(b"HOST SECRET");
        for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
            make_file(&libdir.join(m), &tiny_so(62));
            make_file(&base.join("host").join(m), &secret);
        }
        let res = Resolution {
            sysroot: crate::resolver::Root::new(base.join("root")),
            libs: vec![ResolvedLib {
                soname: "libc.so.6".into(),
                path: make_file(&libdir.join("libc.so.6"), &tiny_so(62)),
            }],
            ..Default::default()
        };
        let dest = base.join("dest");
        crate::resolver::FORCE_WALK.with(|force| force.set(walk));
        let mut hooks = NssHooks {
            after_walk: swap,
            after_check: |_: &Path| {},
        };
        let result = stage_default_includes_with(
            &res,
            &dest,
            NssSelection::default(),
            Starts::default(),
            &mut hooks,
        );
        crate::resolver::FORCE_WALK.with(|force| force.set(false));
        assert!(
            walk_files(&dest)
                .iter()
                .all(|f| fs::read(f).unwrap() != secret),
            "walk: {walk}: a host module shipped: {result:?}"
        );
        // The walk found the module, so its absence at the open is the root changing.
        let msg = format!("{:#}", result.expect_err("the root changed mid-pack"));
        let module = base.join("root/usr/lib/x86_64-linux-gnu/libnss_files.so.2");
        let want = format!(
            "{} changed while scratchsmith packed it: it was there when its links were \
             walked, and not when it was opened",
            module.display()
        );
        assert!(msg.starts_with(&want), "walk: {walk}: {msg}");
    }
}

// A sysroot that holds only the loader, and a binary outside it whose `$ORIGIN/lib` holds only
// libc.so.6: libc is a host path outside the root, and its missing modules warn, as before.
#[test]
fn missing_nss_modules_beside_a_libc_outside_the_sysroot_warn() {
    let tmp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let root = base.join("root");
    let loader = make_file(&root.join("lib64/ld-linux-x86-64.so.2"), &tiny_so(62));
    let libc = make_file(&base.join("app/lib/libc.so.6"), &tiny_so(62));
    let res = Resolution {
        sysroot: crate::resolver::Root::new(root),
        interpreter: Some(crate::resolver::ResolvedInterp {
            image_path: PathBuf::from("/lib64/ld-linux-x86-64.so.2"),
            source: loader,
        }),
        libs: vec![ResolvedLib {
            soname: "libc.so.6".into(),
            path: libc,
        }],
        ..Default::default()
    };
    let report = stage_default_includes(&res, &base.join("dest"), &NssSelection::default())
        .expect("a missing module only warns");
    for name in ["libnss_files.so.2", "libnss_dns.so.2"] {
        let want = format!("NSS module not found: {name}");
        assert!(report.warnings.contains(&want), "{:?}", report.warnings);
    }
}

// A module that is a link to glibc's own module elsewhere still stages, from its real path.
#[test]
fn an_nss_module_link_to_a_shared_object_stages() {
    let (tmp, res, dest) = nss_fixture();
    let real = make_file(&tmp.path().join("opt/glibc/libnss_dns.so.2"), &tiny_so(62));
    let module = res.libs[0].path.parent().unwrap().join("libnss_dns.so.2");
    fs::remove_file(&module).unwrap();
    std::os::unix::fs::symlink(&real, &module).unwrap();
    let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(fs::read(under(&dest, &module)).unwrap(), tiny_so(62));
}

#[test]
fn missing_nss_modules_warn_but_do_not_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    // libc with no NSS modules beside it.
    let libc = make_file(&tmp.path().join("usr/lib/libc.so.6"), &tiny_so(62));

    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libc.so.6".into(),
            path: libc,
        }],
        ..Resolution::default()
    };
    let report = stage_default_includes(&res, &dest, &NssSelection::default()).unwrap();

    // nsswitch/passwd are always written; absent NSS modules become warnings.
    assert!(dest.join("etc/nsswitch.conf").exists());
    assert!(dest.join("etc/passwd").exists());
    assert!(report.warnings.iter().any(|w| w.contains("libnss_files")));
}

// Build a resolution whose libc sits beside the three NSS modules, staged under a
// fresh temp dir. Returns (tempdir, resolution, dest) for a `--nss` staging test.
fn nss_fixture() -> (tempfile::TempDir, Resolution, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let libdir = tmp.path().join("usr/lib/x86_64-linux-gnu");
    let dest = tmp.path().join("dest");
    let libc = make_file(&libdir.join("libc.so.6"), &tiny_so(62));
    for m in ["libnss_files.so.2", "libnss_dns.so.2", "libresolv.so.2"] {
        make_file(&libdir.join(m), &tiny_so(62));
    }
    let res = Resolution {
        libs: vec![ResolvedLib {
            soname: "libc.so.6".into(),
            path: libc,
        }],
        ..Resolution::default()
    };
    (tmp, res, dest)
}

#[test]
fn nss_files_only_drops_dns_module_and_resolv() {
    let (_tmp, res, dest) = nss_fixture();
    let sel = NssSelection {
        files: true,
        dns: false,
    };
    stage_default_includes(&res, &dest, &sel).unwrap();

    let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
    assert!(nsswitch.contains("hosts:          files\n"), "{nsswitch}");
    assert!(!nsswitch.contains("dns"), "dns must be gone: {nsswitch}");
    let dir = res.libs[0].path.parent().unwrap();
    assert!(under(&dest, &dir.join("libnss_files.so.2")).exists());
    assert!(!under(&dest, &dir.join("libnss_dns.so.2")).exists());
    assert!(!under(&dest, &dir.join("libresolv.so.2")).exists());
}

#[test]
fn nss_none_writes_no_nsswitch_and_no_modules() {
    let (_tmp, res, dest) = nss_fixture();
    stage_default_includes(&res, &dest, &NssSelection::NONE).unwrap();

    assert!(!dest.join("etc/nsswitch.conf").exists());
    let dir = res.libs[0].path.parent().unwrap();
    assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
    // Without libnss_files, glibc cannot read passwd/group, so they are not shipped.
    assert!(!dest.join("etc/passwd").exists());
    assert!(!dest.join("etc/group").exists());
}

#[test]
fn nss_dns_only_omits_file_databases() {
    let (_tmp, res, dest) = nss_fixture();
    let sel = NssSelection {
        files: false,
        dns: true,
    };
    stage_default_includes(&res, &dest, &sel).unwrap();

    let nsswitch = std::fs::read_to_string(dest.join("etc/nsswitch.conf")).unwrap();
    assert!(nsswitch.contains("hosts:          dns\n"), "{nsswitch}");
    assert!(!nsswitch.contains("passwd:"), "file dbs gone: {nsswitch}");
    let dir = res.libs[0].path.parent().unwrap();
    assert!(under(&dest, &dir.join("libnss_dns.so.2")).exists());
    assert!(under(&dest, &dir.join("libresolv.so.2")).exists());
    assert!(!under(&dest, &dir.join("libnss_files.so.2")).exists());
    // dns-only drops the file databases, so the unreadable passwd/group are not shipped.
    assert!(!dest.join("etc/passwd").exists());
}

#[test]
fn nss_from_modules_maps_values_and_rejects_none_mix() {
    assert_eq!(
        NssSelection::from_modules(&[]).unwrap(),
        NssSelection::default()
    );
    assert_eq!(
        NssSelection::from_modules(&[NssModule::None]).unwrap(),
        NssSelection::NONE
    );
    assert_eq!(
        NssSelection::from_modules(&[NssModule::Files]).unwrap(),
        NssSelection {
            files: true,
            dns: false
        }
    );
    let err = NssSelection::from_modules(&[NssModule::None, NssModule::Files]).unwrap_err();
    assert!(err.to_string().contains("cannot be combined"), "{err}");
}

#[test]
fn size_report_escapes_a_line_breaking_path() {
    // The file name is the DT_NEEDED soname, a raw string out of the packed binary.
    for stripped in [true, false] {
        let report = SizeReport {
            entries: vec![SizeEntry {
                path: "/lib/x.so\nerror: forged\x1b[2J".into(),
                before: 100,
                after: 40,
            }],
            total_before: 100,
            total_after: 40,
            stripped,
            upx: false,
        };
        let text = report.to_string();
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(text.contains("x.so\\nerror: forged"), "{text}");
    }
}

#[test]
fn size_report_renders_entries_stripped_and_plain() {
    let stripped = SizeReport {
        entries: vec![SizeEntry {
            path: "/lib/x.so".into(),
            before: 100,
            after: 40,
        }],
        total_before: 100,
        total_after: 40,
        stripped: true,
        upx: false,
    };
    let text = stripped.to_string();
    assert!(text.contains("100"), "before size missing: {text}");
    assert!(text.contains("/lib/x.so"), "path missing: {text}");
    assert!(text.contains("saved"), "savings summary missing: {text}");

    let plain = SizeReport {
        entries: vec![SizeEntry {
            path: "/lib/x.so".into(),
            before: 40,
            after: 40,
        }],
        total_before: 40,
        total_after: 40,
        stripped: false,
        upx: false,
    };
    assert!(plain.to_string().contains("/lib/x.so"));

    // UPX (even without strip) shows the before -> after delta and a savings total.
    let compressed = SizeReport {
        entries: vec![SizeEntry {
            path: "/app".into(),
            before: 200,
            after: 80,
        }],
        total_before: 200,
        total_after: 80,
        stripped: false,
        upx: true,
    };
    let text = compressed.to_string();
    assert!(text.contains("200"), "before size missing: {text}");
    assert!(
        text.contains("saved"),
        "upx savings summary missing: {text}"
    );
}

#[test]
fn add_file_spec_parses_both_forms() {
    let relocated = AddFile::parse("./app.conf:/etc/app.conf").unwrap();
    assert_eq!(relocated.src, PathBuf::from("./app.conf"));
    assert_eq!(relocated.dst, PathBuf::from("/etc/app.conf"));
    assert!(!relocated.bare);

    // Bare SRC mirrors the host path, so /etc/motd lands at /etc/motd.
    let mirrored = AddFile::parse("/etc/motd").unwrap();
    assert_eq!(mirrored.src, PathBuf::from("/etc/motd"));
    assert_eq!(mirrored.dst, PathBuf::from("/etc/motd"));
    assert!(mirrored.bare);
    assert!(!AddFile::parse("/etc/motd:/etc/motd").unwrap().bare);

    // The split is on the LAST colon, so a colon in the source survives.
    let odd = AddFile::parse("./od:d.conf:/etc/app.conf").unwrap();
    assert_eq!(odd.src, PathBuf::from("./od:d.conf"));
    assert_eq!(odd.dst, PathBuf::from("/etc/app.conf"));
}

#[test]
fn add_file_spec_rejects_bad_destinations() {
    // A relative image path would land somewhere the caller never named.
    let err = AddFile::parse("./app.conf:etc/app.conf")
        .unwrap_err()
        .to_string();
    assert!(err.contains("must be absolute"), "{err}");

    // A bare relative SRC is the same mistake: it is its own destination.
    assert!(AddFile::parse("./app.conf").is_err());

    // A colon inside a BARE src splits the spec in a way the user never meant, so the
    // error names both halves rather than only complaining about the image path.
    let err = AddFile::parse("/etc/my:file").unwrap_err().to_string();
    assert!(err.contains("read '/etc/my' as the source"), "{err}");
    assert!(err.contains("'file' as the image path"), "{err}");

    // `..` would escape the staging root once joined under it.
    let err = AddFile::parse("./app.conf:/etc/../../outside")
        .unwrap_err()
        .to_string();
    assert!(err.contains(".."), "{err}");

    assert!(AddFile::parse(":/etc/app.conf").is_err());
    assert!(AddFile::parse("./app.conf:").is_err());
}

#[test]
fn add_file_copies_sources_and_creates_parents() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let src = make_file(&tmp.path().join("src/app.conf"), b"tuning");

    let files = vec![AddFile {
        src: src.clone(),
        dst: PathBuf::from("/etc/app/deep/app.conf"),
        bare: false,
    }];
    stage_added_files(&dest, &files, SymlinkMode::CopyAll).unwrap();

    let landed = dest.join("etc/app/deep/app.conf");
    assert_eq!(fs::read(&landed).unwrap(), b"tuning");
}

// A symlinked source plus a staged target, so every mode has both a safe and an unsafe
// case to answer. `safe.conf` is in the image; `gone.conf` never is.
fn symlink_fixture() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    make_file(&dest.join("etc/safe.conf"), b"already staged");
    make_file(&tmp.path().join("src/real.conf"), b"content");
    std::os::unix::fs::symlink("/etc/safe.conf", tmp.path().join("src/to-safe")).unwrap();
    std::os::unix::fs::symlink("/etc/gone.conf", tmp.path().join("src/to-gone")).unwrap();
    (tmp, dest)
}

// The warnings are those of a pack that adds only this link.
fn add_link(dest: &Path, src: PathBuf, at: &str, mode: SymlinkMode) -> Result<Vec<String>> {
    let files = [AddFile {
        src,
        dst: PathBuf::from(at),
        bare: false,
    }];
    let mut warnings = stage_added_files(dest, &files, mode)?;
    warnings.extend(dangling_links(dest, &files));
    Ok(warnings)
}

#[test]
fn copy_all_keeps_flattening_a_symlinked_source() {
    // The default must behave exactly as every release before this one did. The link has
    // to name a HOST path here, because copy-all follows it on the host.
    let (tmp, dest) = symlink_fixture();
    std::os::unix::fs::symlink(
        tmp.path().join("src/real.conf"),
        tmp.path().join("src/to-real"),
    )
    .unwrap();
    let warnings = add_link(
        &dest,
        tmp.path().join("src/to-real"),
        "/etc/app.conf",
        SymlinkMode::CopyAll,
    )
    .unwrap();
    assert_eq!(warnings, [] as [String; 0]);
    let landed = dest.join("etc/app.conf");
    assert!(!landed.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&landed).unwrap(), b"content");
}

#[test]
fn copy_all_still_fails_loudly_on_a_link_the_host_cannot_follow() {
    // /etc/safe.conf exists in the IMAGE, not on the host, so following it is impossible.
    // That is an error rather than a silent empty file.
    let (tmp, dest) = symlink_fixture();
    let err = add_link(
        &dest,
        tmp.path().join("src/to-safe"),
        "/etc/app.conf",
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("cannot read"), "{err}");
}

// TASK-587: the tree names the path the user gave, as the image sees it, and says whether
// it is a link there. `pack` warns from it.
#[test]
fn the_tree_names_a_linked_binary_path_and_whether_the_link_is_in_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("root");
    let real = make_file(&root.join("usr/bin/busybox"), b"binary");
    let link = root.join("usr/bin/id");
    std::os::unix::fs::symlink("busybox", &link).unwrap();
    let res = Resolution::default();
    for (mode, linked) in [
        (SymlinkMode::CopyAll, false),
        (SymlinkMode::CopyUnsafe, true),
    ] {
        let dest = tmp.path().join(format!("{mode:?}"));
        let tree = stage_files(&link, &res, &dest, mode).unwrap();
        assert_eq!(tree.named.as_deref(), Some(link.as_path()), "{mode:?}");
        assert_eq!(tree.named_linked, linked, "{mode:?}");
        assert_eq!(under(&dest, &link).is_symlink(), linked, "{mode:?}");
    }
    // The real path itself names nothing else.
    let tree = stage_files(
        &real,
        &res,
        &tmp.path().join("real"),
        SymlinkMode::CopyUnsafe,
    );
    assert_eq!(tree.unwrap().named, None);
    // Under `--sysroot` the name is the image's, without the root.
    let res = Resolution {
        sysroot: crate::resolver::Root::new(root.clone()),
        ..Default::default()
    };
    let dest = tmp.path().join("sysroot");
    let place = Placement {
        symlinks: SymlinkMode::CopyAll,
        at: None,
        named: Some(&link),
    };
    let tree = stage_files_at(&real, &res, &dest, place);
    assert_eq!(
        tree.unwrap().0.named.as_deref(),
        Some(Path::new("/usr/bin/id"))
    );
}

#[test]
fn the_named_binary_path_drops_dotdot_and_keeps_a_plain_name_as_given() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    make_file(&root.join("real/app"), b"binary");
    fs::create_dir_all(root.join("build")).unwrap();
    // A directory link, as /bin is on a merged-/usr host.
    std::os::unix::fs::symlink("real", root.join("alias")).unwrap();

    // No `..`: the name stays as given, link directory included.
    let plain = root.join("alias/app");
    assert_eq!(named_binary_path(&plain).unwrap(), plain);
    // A `..` is walked the way the kernel walks it, through the real directories.
    assert_eq!(
        named_binary_path(&root.join("build/../alias/app")).unwrap(),
        root.join("real/app")
    );
    assert_eq!(
        named_binary_path(&root.join("alias/../build/../real/app")).unwrap(),
        root.join("real/app")
    );
}

#[test]
fn preserve_keeps_the_link_even_when_it_dangles() {
    let (tmp, dest) = symlink_fixture();
    // Safe: the target is in the image, so the link resolves and nothing is said.
    let warnings = add_link(
        &dest,
        tmp.path().join("src/to-safe"),
        "/etc/safe-link",
        SymlinkMode::Preserve,
    )
    .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let link = dest.join("etc/safe-link");
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("/etc/safe.conf"));

    // Unsafe: the link is still created, because that is what preserve means, but the
    // dangle is named rather than left for the user to discover at runtime.
    let warnings = add_link(
        &dest,
        tmp.path().join("src/to-gone"),
        "/etc/gone-link",
        SymlinkMode::Preserve,
    )
    .unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("will dangle"), "{warnings:?}");
    assert!(dest
        .join("etc/gone-link")
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());
}

// TASK-924. Each link is judged in the finished tree, as the image reads it.
#[test]
fn only_a_link_that_leads_nowhere_in_the_finished_tree_is_said_to_dangle() {
    let absent = "which is not in the image, so it will dangle";
    let chain = "which leads to nothing in the image, so it will dangle";
    // Each link's place and value, a file staged after them, and the links that dangle.
    for (links, file, dangling) in [
        (&[("/etc/a", "b")][..], "/etc/b", &[][..]),
        (&[("/etc/a", "/opt")], "/opt/b", &[]),
        // `..` starts at the place that the link before it leads to.
        (
            &[("/etc/d", "/opt/x/y"), ("/etc/a", "d/../f")],
            "/opt/x/f",
            &[("/etc/d", absent), ("/etc/a", absent)],
        ),
        (
            &[("/etc/d", "/opt/x"), ("/etc/a", "d/../f")],
            "/opt/x/y",
            &[("/etc/a", absent)],
        ),
        (
            &[("/etc/d", "/opt/x"), ("/etc/a", "d/../x/y")],
            "/opt/x/y",
            &[],
        ),
        (
            &[("/etc/d", "/opt/x"), ("/etc/a", "d/../b")],
            "/etc/b",
            &[("/etc/d", absent), ("/etc/a", absent)],
        ),
        (
            &[("/etc/a", "b"), ("/etc/b", "gone")],
            "/etc/c",
            &[("/etc/a", chain), ("/etc/b", absent)],
        ),
        (
            &[("/etc/a", "b"), ("/etc/b", "a")],
            "/etc/c",
            &[("/etc/a", chain), ("/etc/b", chain)],
        ),
        // TASK-947: only a directory can have a slash or `/.` after its name.
        (
            &[("/etc/a", "b/"), ("/etc/c", "b/."), ("/etc/d", "a")],
            "/etc/b",
            &[("/etc/a", chain), ("/etc/c", chain), ("/etc/d", chain)],
        ),
        (&[("/etc/a", "../opt/"), ("/etc/b", "a/.")], "/opt/b", &[]),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let entry = |src: PathBuf, dst: &str| AddFile {
            src,
            dst: dst.into(),
            bare: false,
        };
        let mut files = Vec::new();
        for (i, (at, value)) in links.iter().enumerate() {
            let src = tmp.path().join(i.to_string());
            std::os::unix::fs::symlink(value, &src).unwrap();
            files.push(entry(src, at));
        }
        files.push(entry(make_file(&tmp.path().join("file"), b"x"), file));
        let said = stage_added_files(&dest, &files, SymlinkMode::Preserve).unwrap();
        assert!(said.is_empty(), "{said:?}");
        let want: Vec<String> = dangling
            .iter()
            .map(|(at, why)| {
                let (_, value) = links.iter().find(|(link, _)| link == at).unwrap();
                format!("--add-file: {at} is a symlink to {value}, {why}")
            })
            .collect();
        assert_eq!(dangling_links(&dest, &files), want, "{links:?}");
    }
}

// TASK-947. What is at `/etc/a` with `copy-unsafe` and with `skip-unsafe`, and what is said of it. Each
// entry is a link with its value, or a file. `HOST` is what the link leads to on the host, if it leads to
// a file there.
#[test]
fn a_dotdot_behind_a_link_is_judged_by_where_it_leads_in_the_image() {
    const FILE: &str = "";
    const HOST: &str = "host file";
    const LINK: (&str, &str) = ("link", "");
    const SKIPPED: (&str, &str) = ("none", "skipped /etc/a: it is a symlink to ");
    const DANGLES: (&str, &str) = ("link", "so it will dangle");
    let x = ("/opt/x/y", FILE);
    let d = ("/etc/d", "../opt/x");
    let a = ("/etc/a", "d/../f");
    let in_etc = ("/etc/f", FILE);
    let in_opt = ("/opt/f", FILE);
    let g = ("/opt/g/f", FILE);
    for (entries, on_host, copy, skip) in [
        // The text leads to /etc/f, and the image to /opt/f.
        (&[x, d, in_etc, a][..], true, DANGLES, DANGLES),
        // A later file makes the kept link right.
        (&[x, d, in_etc, a, in_opt], true, LINK, LINK),
        (&[x, in_opt, d, a], true, LINK, LINK),
        // 2.7.7 failed with `copy-unsafe`.
        (&[x, in_opt, d, a], false, LINK, LINK),
        // A target that comes later is still none.
        (&[x, d, a, in_opt], true, (HOST, ""), SKIPPED),
        // The directory of the link can be a link, or be missing.
        (
            &[
                x,
                in_opt,
                ("/n", "opt/x"),
                ("/etc", "n"),
                ("/etc/a", "../f"),
            ],
            false,
            LINK,
            LINK,
        ),
        (
            &[x, in_opt, ("/n", "opt/x"), ("/etc/a", "../n/../f")],
            false,
            LINK,
            LINK,
        ),
        (&[in_etc, ("/etc/a", "f/")], false, DANGLES, DANGLES),
        // What a later entry put at the path stays. 2.7.7 failed with `copy-unsafe`.
        (
            &[x, g, d, ("/etc/a", "d/../g"), ("/etc/a/f", FILE)],
            false,
            ("", ""),
            (
                "dir",
                "to d/../g: the image has something else at that path",
            ),
        ),
    ] {
        for (mode, (want, said)) in [
            (SymlinkMode::CopyUnsafe, copy),
            (SymlinkMode::SkipUnsafe, skip),
        ] {
            if want.is_empty() {
                continue;
            }
            let tmp = tempfile::tempdir().unwrap();
            let (dest, src) = (tmp.path().join("dest"), tmp.path().join("src"));
            fs::create_dir_all(src.join("etc")).unwrap();
            fs::create_dir_all(src.join("opt/x")).unwrap();
            if on_host {
                let host = make_file(&src.join("opt/f"), HOST.as_bytes());
                fs::set_permissions(host, fs::Permissions::from_mode(0o4755)).unwrap();
            }
            let plain = make_file(&tmp.path().join("plain"), b"plain");
            let entry = |(at, value): &(&str, &str)| {
                let mut from = plain.clone();
                if *value != FILE {
                    from = src.join("etc").join(Path::new(at).file_name().unwrap());
                    std::os::unix::fs::symlink(value, &from).unwrap();
                }
                AddFile {
                    src: from,
                    dst: at.into(),
                    bare: false,
                }
            };
            let files: Vec<_> = entries.iter().map(entry).collect();
            let mut warnings = stage_added_files(&dest, &files, mode).unwrap();
            warnings.extend(dangling_links(&dest, &files));
            let at = staged_path(&dest, Path::new("/etc/a"), false).unwrap();
            let got = match at.symlink_metadata() {
                Err(_) => "none".to_string(),
                Ok(meta) if meta.is_symlink() => "link".to_string(),
                Ok(meta) if meta.is_dir() => "dir".to_string(),
                Ok(_) => fs::read_to_string(&at).unwrap(),
            };
            assert_eq!(got, want, "{mode:?} {entries:?}: {warnings:?}");
            let is_said = match said {
                "" => warnings.is_empty(),
                _ => warnings.len() == 1 && warnings[0].contains(said),
            };
            assert!(is_said, "{mode:?} {entries:?}: {warnings:?}");
            if (want, said) == LINK {
                let file = opened_file(&dest, Path::new("/etc/a")).unwrap();
                assert_eq!(fs::read(file).unwrap(), b"plain", "{mode:?} {entries:?}");
            }
            // Only a copy lost its setuid bit.
            assert_eq!(take_cleared(&dest).len(), usize::from(want == HOST));
        }
    }
}

// Each link in a tree of its own, in which it leads to a file that can be copied. All but `/data`.
fn add_entries(tmp: &Path, entries: &[(&str, &str)]) -> Vec<AddFile> {
    let plain = make_file(&tmp.join("plain"), b"plain");
    let add = |(n, (at, value)): (usize, &(&str, &str))| {
        let mut src = plain.clone();
        if !value.is_empty() {
            assert!(!value.starts_with('/'), "{value} leads out of the tree");
            let dir = tmp.join(format!("{n}/a/b"));
            fs::create_dir_all(dir.join(value).parent().unwrap()).unwrap();
            src = dir.join("link");
            std::os::unix::fs::symlink(value, &src).unwrap();
            if *at != "/data" {
                make_file(&lexical_image_path(&dir, Path::new(value)), b"host");
            }
        }
        AddFile {
            src,
            dst: at.into(),
            bare: false,
        }
    };
    entries.iter().enumerate().map(add).collect()
}

// TASK-947: a link can go through another one that the text of its value misjudges.
#[test]
fn a_link_behind_a_corrected_link_is_judged_with_it() {
    let entries = [
        ("/opt/x/y", ""),
        ("/opt/f", ""),
        ("/opt/g/h", ""),
        ("/etc/d", "../opt/x"),
        ("/etc/a", "d/../f"),
        ("/etc/b", "a"),
        ("/etc/g", "d/../g"),
        ("/etc/gh", "g/h"),
        // Its directory is missing until the end.
        ("/new/n", "../etc/g"),
        ("/new/nh", "../new/n/h"),
        // Its target comes later, so it is still none.
        ("/etc/late", "g/late"),
        ("/opt/g/late", ""),
        // `/etc/z` leads to a directory that only the link before it makes. `/own/a` has only itself in
        // its directory.
        ("/opt/new/a", "../../etc/d/../g/h"),
        ("/etc/z", "../opt/new"),
        ("/own/a", "../own"),
        // `skip-unsafe` finds a directory at `/data`, and `copy-unsafe` the link.
        ("/data", "etc/d/../g"),
        ("/data/x", ""),
        ("/k/y", ""),
        ("/etc/e", "../k"),
        ("/etc/q", "e/../data/x"),
    ];
    let good = [
        "/etc/a",
        "/etc/b",
        "/etc/g",
        "/etc/gh",
        "/new/n",
        "/new/nh",
        "/opt/new/a",
        "/etc/z",
        "/etc/q",
    ];
    let behind_g = ["/etc/gh", "/new/n", "/new/nh"];
    for mode in [SymlinkMode::CopyUnsafe, SymlinkMode::SkipUnsafe] {
        for g_is_taken in [false, true] {
            let skips = mode == SymlinkMode::SkipUnsafe;
            if g_is_taken && !skips {
                continue;
            }
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("dest");
            let mut entries = entries.to_vec();
            if skips {
                // A link can take the path too.
                entries.extend([("/l", "etc/d/../g"), ("/l", "k"), ("/etc/l", "e/../l/y")]);
            }
            let files = add_entries(tmp.path(), &entries);
            let host = Path::new("/");
            let (mut said, misjudged) =
                stage_added_files_in(&dest, &files, mode, "--add-file", host).unwrap();
            let taken = |at: &Path| g_is_taken && at == Path::new("/etc/g");
            said.extend(correct_links(&dest, mode, "--add-file", &misjudged, taken));
            for at in good {
                let kept = !g_is_taken || at != "/etc/g" && !behind_g.contains(&at);
                assert_eq!(
                    under(&dest, Path::new(at)).is_symlink(),
                    kept,
                    "{mode:?} {at}"
                );
                if kept {
                    assert!(leads_somewhere(&dest, Path::new(at), &Links::new()), "{at}");
                }
            }
            let skipped = |at: &str| {
                let value = entries.iter().find(|(entry, _)| *entry == at).unwrap().1;
                format!(
                    "--add-file: skipped {at}: it is a symlink to {value}, which is not in the image"
                )
            };
            let mut want: Vec<_> = if skips {
                vec![skipped("/etc/late"), skipped("/own/a")]
            } else {
                Vec::new()
            };
            if g_is_taken {
                want.push(
                    "--add-file: cannot keep /etc/g as a symlink to d/../g: the package records need \
                     that path"
                        .into(),
                );
                want.extend(behind_g.map(skipped));
            }
            if skips {
                assert!(under(&dest, Path::new("/etc/l")).is_symlink());
                want.extend(["/data", "/l"].map(|at| {
                    format!(
                        "--add-file: cannot keep {at} as a symlink to etc/d/../g: the image has \
                         something else at that path"
                    )
                }));
            }
            assert_eq!(said, want, "{mode:?}");
            let late = fs::read(dest.join("etc/late")).ok();
            assert_eq!(late, (!skips).then(|| b"host".to_vec()));
        }
    }
}

// TASK-947: the kernel follows 40 links in one lookup, those of all directories on the way included.
#[test]
fn a_link_that_the_kernel_finds_too_long_is_not_made() {
    let chain: Vec<_> = (2..=25)
        .map(|n| (format!("/n{n}"), format!("n{}", n - 1)))
        .collect();
    let mut entries = vec![("/opt/x/y", ""), ("/opt/f", ""), ("/n1", "opt/x")];
    entries.extend(
        chain
            .iter()
            .map(|(at, value)| (at.as_str(), value.as_str())),
    );
    let too_long = "../n14/../m";
    // With `/opt/m` and the links to it, 40 and 41 links.
    entries.extend([
        ("/opt/m", "../n25/../f"),
        ("/etc/most", "../n13/../m"),
        ("/etc/more", too_long),
    ]);
    for mode in [SymlinkMode::CopyUnsafe, SymlinkMode::SkipUnsafe] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = fs::canonicalize(tmp.path()).unwrap().join("dest");
        stage_added_files_as(
            &dest,
            &add_entries(tmp.path(), &entries),
            mode,
            "--add-file",
        )
        .unwrap();
        assert!(dest.join("etc/most").is_symlink(), "{mode:?}");
        let most = retried(|| fs::read(dest.join("etc/most")), Result::is_ok);
        assert_eq!(most.unwrap(), b"plain");
        let more = fs::read(dest.join("etc/more")).ok();
        let copy = (mode == SymlinkMode::CopyUnsafe).then(|| b"host".to_vec());
        assert_eq!(more, copy, "{mode:?}");
        assert!(!dest.join("etc/more").is_symlink());
        std::os::unix::fs::symlink(too_long, dest.join("etc/kernel")).unwrap();
        let err = fs::read(dest.join("etc/kernel")).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error())
        );
    }
}

// TASK-1076. The first entry of a path takes it, so a later link that leads to nothing does not.
#[test]
fn a_second_link_at_the_path_of_a_skipped_one_does_not_replace_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let entries = [
        ("/opt/x/y", ""),
        ("/opt/f", ""),
        ("/etc/d", "../opt/x"),
        ("/etc/a", "d/../f"),
        ("/etc/a", "d/../gone"),
        ("/etc/b", "a"),
    ];
    let files = add_entries(tmp.path(), &entries);
    let said = stage_added_files(&dest, &files, SymlinkMode::SkipUnsafe).unwrap();
    let skipped =
        "--add-file: skipped /etc/a: it is a symlink to d/../gone, which is not in the image";
    assert_eq!(said, [skipped]);
    for at in ["etc/a", "etc/b"] {
        assert!(dest.join(at).is_symlink(), "{at}");
        assert_eq!(fs::read(dest.join(at)).unwrap(), b"plain", "{at}");
    }
}

// TASK-1076. With the skipped link of `/opt/m`, `/etc/c` would have 41 links on its way.
#[test]
fn a_file_at_the_path_of_a_skipped_link_wins_over_it() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let chain = (2..=25).map(|n| (format!("/n{n}"), format!("n{}", n - 1)));
    let chain: Vec<_> = chain.collect();
    let mut entries = vec![("/opt/x/y", ""), ("/opt/f", ""), ("/n1", "opt/x")];
    entries.extend(chain.iter().map(|(at, value)| (&**at, &**value)));
    entries.extend([
        ("/opt/m", "../n25/../f"),
        ("/opt/m", ""),
        ("/etc/c", "../n14/../m"),
    ]);
    let files = add_entries(tmp.path(), &entries);
    let said = stage_added_files(&dest, &files, SymlinkMode::SkipUnsafe).unwrap();
    let kept =
        "--add-file: cannot keep /opt/m as a symlink to ../n25/../f: the image has something \
                else at that path";
    assert_eq!(said, [kept]);
    assert!(dest.join("etc/c").is_symlink());
    assert_eq!(fs::read(dest.join("etc/c")).unwrap(), b"plain");
}

// TASK-1076. `/s1` has one link in one lookup, or two if it goes through `/d`. Each link after it adds
// one, or two through `/d`.
#[test]
fn a_kept_link_dangles_if_the_kernel_finds_too_many_links_on_its_way() {
    for (through_dir, first, links, dangles) in [
        (false, "f", 40, false),
        (false, "f", 41, true),
        (true, "d/f", 20, false),
        // 41 links, and the last one is no directory.
        (true, "f", 21, true),
        (true, "d/f", 21, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = fs::canonicalize(tmp.path()).unwrap().join("dest");
        let dir = if through_dir { "d/" } else { "" };
        let link = |n: usize| {
            let value = format!("{dir}s{}", n - 1);
            (format!("/s{n}"), if n == 1 { first.into() } else { value })
        };
        let chain: Vec<_> = (1..=links).map(link).collect();
        let mut entries = vec![("/f", ""), ("/d", ".")];
        entries.extend(chain.iter().map(|(at, value)| (&**at, &**value)));
        let add = |(n, (at, value)): (usize, &(&str, &str))| {
            let mut src = make_file(&tmp.path().join("plain"), b"plain");
            if !value.is_empty() {
                src = tmp.path().join(n.to_string());
                std::os::unix::fs::symlink(value, &src).unwrap();
            }
            AddFile {
                src,
                dst: at.into(),
                bare: false,
            }
        };
        let files: Vec<_> = entries.iter().enumerate().map(add).collect();
        stage_added_files(&dest, &files, SymlinkMode::Preserve).unwrap();
        let case = format!("{first} and {links} links");
        let top = dest.join(format!("s{links}"));
        assert_eq!(fs::read(top).is_err(), dangles, "the kernel: {case}");
        let said = dangling_links(&dest, &files[files.len() - 1..]);
        assert_eq!(said.len(), usize::from(dangles), "{case}: {said:?}");
        if dangles {
            assert!(
                said[0].contains("leads to nothing in the image"),
                "{said:?}"
            );
        }
    }
}

#[test]
fn a_failed_tool_s_messages_cannot_forge_a_line() {
    // TASK-378 (F82). `sh -c` runs the "path" as a script that fails the way a tool would.
    let script = Path::new("printf 'bad\\n::error::forged\\033[2J\\n' >&2; exit 1");
    let err = format!(
        "{:#}",
        run_in_place("sh", "-c", script, "hint").unwrap_err()
    );
    assert!(
        err.ends_with(":\n  | bad\n  | ::error::forged\\u{1b}[2J"),
        "{err:?}"
    );
    assert!(!err.contains('\x1b'), "{err:?}");
}

#[test]
fn untrusted_paths_in_stager_messages_cannot_break_a_line() {
    // TASK-334, TASK-338, TASK-340 (F21, F45, F47). A link value and a source path are
    // names from the user's tree or a --sysroot root. Each warning and error quotes them
    // escaped, so a newline or a terminal escape cannot forge a line.
    let (tmp, dest) = symlink_fixture();
    let src = tmp.path().join("src/forged-link");
    std::os::unix::fs::symlink("/gone\nerror: forged\x1b[2J", &src).unwrap();
    for mode in [SymlinkMode::Preserve, SymlinkMode::SkipUnsafe] {
        let warnings = add_link(&dest, src.clone(), "/etc/forged", mode).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("/gone\\nerror: forged\\u{1b}[2J"),
            "{warnings:?}"
        );
        assert!(!warnings[0].chars().any(char::is_control), "{warnings:?}");
        let _ = fs::remove_file(dest.join("etc/forged"));
    }
    // A source that is not a regular file, and one that cannot be read.
    let odd = tmp.path().join("odd\ndir");
    fs::create_dir_all(&odd).unwrap();
    for src in [odd.clone(), odd.join("gone\x1b")] {
        let err = format!(
            "{:#}",
            copy_into(&src, Path::new("/"), &dest, Path::new("/x")).unwrap_err()
        );
        assert!(err.contains("odd\\ndir"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err}");
    }
}

#[test]
fn a_failed_locale_file_copy_escapes_both_paths() {
    // TASK-341 (S-F90). The copy of one locale file fails, and the error names the file in
    // the root and its staged copy. Both names come from the --sysroot tree. A directory
    // already at the staged name makes the copy fail, for root as for anyone, where
    // `stage_locales_with_host` cannot be made to fail there: it refuses a staged locale.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("root\nx/C.utf8");
    make_file(&src.join("LC_\x1b[2JCTYPE"), b"ctype");
    let target = tmp.path().join("dest\ny/C.utf8");
    fs::create_dir_all(target.join("LC_\x1b[2JCTYPE")).unwrap();
    let err = format!(
        "{:#}",
        copy_dir_into(Path::new("/"), &src, &target).unwrap_err()
    );
    assert!(err.starts_with("copying "), "{err}");
    assert!(err.contains("root\\nx/C.utf8/LC_\\u{1b}[2JCTYPE"), "{err}");
    assert!(err.contains("dest\\ny/C.utf8/LC_\\u{1b}[2JCTYPE"), "{err}");
    assert!(!err.chars().any(char::is_control), "{err}");
}

#[test]
fn locale_tini_image_dir_and_loader_messages_cannot_break_a_line() {
    // TASK-335, TASK-337, TASK-341, TASK-369, TASK-373 (F22, F24, F48, F73, F77).
    let clean = |s: &str| {
        assert!(s.contains("\\n"), "{s}");
        assert!(!s.chars().any(char::is_control), "{s}");
    };
    let tmp = tempfile::tempdir().unwrap();
    // F24: a dynamic tini found under a --sysroot root, named by that root.
    let tini = make_file(
        &tmp.path().join("bin\ntini"),
        &tiny_elf(Some("/lib64/ld.so")),
    );
    clean(
        &pick_tini(Path::new("/"), [tini])
            .unwrap()
            .1
            .expect("a dynamic tini warns"),
    );
    // F22 and F48: a locale directory in the root holds an entry that is not a file.
    let root = tmp.path().join("root\nx");
    let locale = root.join("usr/lib/locale/C.utf8");
    fs::create_dir_all(&locale).unwrap();
    std::os::unix::fs::symlink("gone", locale.join("odd\nentry")).unwrap();
    let dest = tmp.path().join("dest");
    let err =
        stage_locales_with_host(&dest, &["C.utf8".into()], &root, Path::new("/")).unwrap_err();
    clean(&format!("{err:#}"));
    assert!(format!("{err:#}").contains("odd\\nentry"), "{err:#}");
    // F73: the image root cannot be made, because a file sits on its path.
    let file = make_file(&tmp.path().join("file\nx"), b"");
    clean(&format!(
        "{:#}",
        image_dir(&file.join("dest"), Path::new("/lib"), true).unwrap_err()
    ));
    // F77: a directory sits where the loader's alias goes.
    let dest = tmp.path().join("loader-dest");
    fs::create_dir_all(dest.join("lib/ld\nalias.so")).unwrap();
    clean(&format!(
        "{:#}",
        link_to_loader(
            &dest,
            Path::new("/lib/ld\nalias.so"),
            Path::new("/lib/ld.so")
        )
        .unwrap_err()
    ));
}

#[test]
fn copy_unsafe_links_when_it_can_and_copies_when_it_cannot() {
    let (tmp, dest) = symlink_fixture();
    add_link(
        &dest,
        tmp.path().join("src/to-safe"),
        "/etc/safe-link",
        SymlinkMode::CopyUnsafe,
    )
    .unwrap();
    assert!(dest
        .join("etc/safe-link")
        .symlink_metadata()
        .unwrap()
        .file_type()
        .is_symlink());

    // The target is not in the image, so this one falls back to a copy of the content.
    let real = tmp.path().join("src/real.conf");
    std::os::unix::fs::symlink(&real, tmp.path().join("src/to-real")).unwrap();
    add_link(
        &dest,
        tmp.path().join("src/to-real"),
        "/etc/copied.conf",
        SymlinkMode::CopyUnsafe,
    )
    .unwrap();
    let landed = dest.join("etc/copied.conf");
    assert!(!landed.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&landed).unwrap(), b"content");
}

#[test]
fn skip_unsafe_stages_nothing_for_a_link_it_cannot_honor() {
    let (tmp, dest) = symlink_fixture();
    let warnings = add_link(
        &dest,
        tmp.path().join("src/to-gone"),
        "/etc/gone-link",
        SymlinkMode::SkipUnsafe,
    )
    .unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("skipped"), "{warnings:?}");
    assert!(
        dest.join("etc/gone-link").symlink_metadata().is_err(),
        "skip-unsafe must leave nothing behind, not an empty file"
    );
}

#[test]
fn a_relative_link_resolves_against_its_own_directory() {
    // The value is kept verbatim, so it must be judged the way the image will read it:
    // relative to the link's own directory, not to the process working directory.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    // The target sits beside the link INSIDE the image, which is what makes it safe.
    make_file(&dest.join("opt/app/real.conf"), b"content");
    make_file(&tmp.path().join("host/real.conf"), b"content");
    std::os::unix::fs::symlink("real.conf", tmp.path().join("host/link.conf")).unwrap();

    let warnings = add_link(
        &dest,
        tmp.path().join("host/link.conf"),
        "/opt/app/link.conf",
        SymlinkMode::SkipUnsafe,
    )
    .unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let link = dest.join("opt/app/link.conf");
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("real.conf"));
}

#[test]
fn a_link_value_is_resolved_lexically_and_cannot_leave_the_root() {
    // `..` must be answered by path arithmetic, never by walking the host filesystem.
    assert_eq!(
        lexical_image_path(Path::new("/etc"), Path::new("../usr/lib/x.so")),
        Path::new("/usr/lib/x.so")
    );
    // More `..` than there are components stops at the root rather than climbing out.
    assert_eq!(
        lexical_image_path(Path::new("/etc"), Path::new("../../../../usr/lib/x.so")),
        Path::new("/usr/lib/x.so")
    );
    // An absolute value ignores the base, and `.` is a no-op.
    assert_eq!(
        lexical_image_path(Path::new("/etc"), Path::new("/opt/./app")),
        Path::new("/opt/app")
    );
    // A leading `.` is the one `Path::components` keeps.
    assert_eq!(
        lexical_image_path(Path::new("/etc"), Path::new("./x.conf")),
        Path::new("/etc/x.conf")
    );
}

#[test]
fn a_traversing_link_value_is_judged_inside_the_image_only() {
    // /etc/passwd exists on the host but NOT in this image, so the answer must be "no".
    // Before the lexical fix, the `..` chain escaped the staging root and the host said
    // yes.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    make_file(&dest.join("etc/keep"), b"x");
    std::os::unix::fs::symlink("../../../../etc/passwd", tmp.path().join("escape")).unwrap();
    let warnings = add_link(
        &dest,
        tmp.path().join("escape"),
        "/etc/escape",
        SymlinkMode::Preserve,
    )
    .unwrap();
    assert_eq!(warnings.len(), 1, "an escaping value must read as unsafe");
    assert!(warnings[0].contains("will dangle"), "{warnings:?}");
}

#[test]
fn a_relative_link_value_points_inside_the_staged_tree() {
    assert_eq!(
        relative_link_value(Path::new("/usr/bin"), Path::new("/usr/bin/python3.13")),
        Path::new("python3.13")
    );
    // Different trees still resolve without ever naming the root.
    assert_eq!(
        relative_link_value(Path::new("/usr/bin"), Path::new("/opt/app/bin/real")),
        Path::new("../../opt/app/bin/real")
    );
}

#[test]
fn a_preserved_link_still_cannot_replace_a_staged_file() {
    // The collision rule outranks every mode: a link must not quietly take the place of
    // something already in the image.
    let (tmp, dest) = symlink_fixture();
    let err = add_link(
        &dest,
        tmp.path().join("src/to-safe"),
        "/etc/safe.conf",
        SymlinkMode::Preserve,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("already in the image"), "{err}");
}

#[test]
fn a_copy_replaces_a_staged_file_and_never_writes_into_it() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let src = make_file(&tmp.path().join("src/ca.pem"), b"new");
    // A file already in the tree: read-only, with a second name on the same inode.
    // The second name fails this test for root too, who can write into a read-only file.
    let staged = make_file(&dest.join("etc/ca.pem"), b"old");
    let other_name = tmp.path().join("other-name");
    fs::hard_link(&staged, &other_name).unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o444)).unwrap();

    copy_into(&src, Path::new("/"), &dest, Path::new("/etc/ca.pem")).unwrap();

    assert_eq!(fs::read(&staged).unwrap(), b"new");
    assert_eq!(fs::read(&other_name).unwrap(), b"old");
}

#[test]
fn add_file_refuses_to_replace_something_already_staged() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    let a = make_file(&tmp.path().join("src/a.conf"), b"first");
    let b = make_file(&tmp.path().join("src/b.conf"), b"second");

    // Two entries for one image path: without the check the first would vanish silently.
    let err = stage_added_files(
        &dest,
        &[
            AddFile {
                src: a,
                dst: PathBuf::from("/etc/app.conf"),
                bare: false,
            },
            AddFile {
                src: b.clone(),
                dst: PathBuf::from("/etc/app.conf"),
                bare: false,
            },
        ],
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("already in the image"), "{err}");
    // The first write stands; the pack aborts rather than truncating it.
    assert_eq!(fs::read(dest.join("etc/app.conf")).unwrap(), b"first");

    // A soname symlink is the dangerous case: fs::copy follows it and overwrites the real
    // library. symlink_metadata sees the link, so this is refused too.
    let libdir = dest.join("lib");
    fs::create_dir_all(&libdir).unwrap();
    fs::write(libdir.join("libc.so.6.real"), b"REAL").unwrap();
    std::os::unix::fs::symlink("libc.so.6.real", libdir.join("libc.so.6")).unwrap();
    let err = stage_added_files(
        &dest,
        &[AddFile {
            src: b,
            dst: PathBuf::from("/lib/libc.so.6"),
            bare: false,
        }],
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("already in the image"), "{err}");
    assert_eq!(fs::read(libdir.join("libc.so.6.real")).unwrap(), b"REAL");
}

#[test]
fn add_file_fails_loud_on_a_directory_or_a_missing_source() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");

    let dir = tmp.path().join("src/etc");
    fs::create_dir_all(&dir).unwrap();
    let err = stage_added_files(
        &dest,
        &[AddFile {
            src: dir,
            dst: PathBuf::from("/etc"),
            bare: false,
        }],
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("is a directory"), "{err}");

    let err = stage_added_files(
        &dest,
        &[AddFile {
            src: PathBuf::from("/dev/null"),
            dst: PathBuf::from("/etc/null"),
            bare: false,
        }],
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("is not a regular file"), "{err}");

    // An explicitly named file that is not there is an error, never a warning: the
    // image would otherwise ship silently without it.
    let err = stage_added_files(
        &dest,
        &[AddFile {
            src: tmp.path().join("nope.conf"),
            dst: PathBuf::from("/etc/nope.conf"),
            bare: false,
        }],
        SymlinkMode::CopyAll,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("cannot read"), "{err}");
}

#[test]
fn locale_name_must_not_be_a_path() {
    // The name is joined under the staging root, so a traversal must never reach disk.
    for bad in [
        "",
        "..",
        "../../etc",
        "en_US.UTF-8/../../root",
        "/etc/passwd",
    ] {
        assert!(
            validate_locale_name(bad, None).is_err(),
            "{bad:?} must be refused"
        );
    }
    assert_eq!(
        validate_locale_name("en_US.UTF-8", None).unwrap(),
        "en_US.UTF-8"
    );
}

#[test]
fn locale_name_splits_into_localedef_arguments() {
    assert_eq!(
        localedef_input("en_US.UTF-8").unwrap(),
        ("en_US".to_string(), "UTF-8".to_string())
    );
    // The modifier belongs to the source locale (-i), not the character map (-f).
    assert_eq!(
        localedef_input("de_DE.UTF-8@euro").unwrap(),
        ("de_DE@euro".to_string(), "UTF-8".to_string())
    );
    // Without a character map there is nothing to pass to -f, so say which one is missing.
    let err = localedef_input("de_DE").unwrap_err().to_string();
    assert!(err.contains("as in de_DE.UTF-8"), "{err}");
    // The suggestion has to be a name that works: the character map goes BEFORE the
    // modifier, so `de_DE@euro.UTF-8` would send the user straight back here.
    let err = localedef_input("de_DE@euro").unwrap_err().to_string();
    assert!(err.contains("as in de_DE.UTF-8@euro"), "{err}");
    assert!(localedef_input("de_DE.UTF-8@euro").is_ok());
}

#[test]
fn locale_staging_copies_a_host_directory_whole() {
    // A locale directory carries LC_MESSAGES as a subdirectory, so the copy recurses.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("xx_XX.UTF-8");
    make_file(&src.join("LC_CTYPE"), b"ctype");
    make_file(&src.join("LC_MESSAGES/SYS_LC_MESSAGES"), b"messages");
    let dest = tmp.path().join("dest");

    copy_dir_into(
        Path::new("/"),
        &src,
        &dest.join("usr/lib/locale/xx_XX.UTF-8"),
    )
    .unwrap();

    let staged = dest.join("usr/lib/locale/xx_XX.UTF-8");
    assert_eq!(fs::read(staged.join("LC_CTYPE")).unwrap(), b"ctype");
    assert_eq!(
        fs::read(staged.join("LC_MESSAGES/SYS_LC_MESSAGES")).unwrap(),
        b"messages"
    );
}

#[test]
fn locale_reports_a_missing_localedef_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let err = compile_locale_with(
        "scratchsmith-no-such-localedef",
        "en_US.UTF-8",
        &tmp.path().join("usr/lib/locale/en_US.UTF-8"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("could not run localedef"), "{err}");
}

#[test]
fn locale_surfaces_what_localedef_printed() {
    // A locale with no source definition: localedef exits non-zero and says why, and that
    // reason belongs in the pack error rather than a bare exit code.
    if !Path::new("/usr/bin/localedef").exists() {
        crate::test_support::skip_required("no localedef on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let err = compile_locale(
        "zz_ZZ.UTF-8",
        &tmp.path().join("usr/lib/locale/zz_ZZ.UTF-8"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("localedef -i zz_ZZ -f UTF-8 failed"), "{err}");
}

#[test]
fn locale_compiles_one_locale_when_the_host_has_no_directory_for_it() {
    // The compile path is what a host with only a locale-archive takes.
    if !Path::new("/usr/bin/localedef").exists()
        || !Path::new("/usr/share/i18n/locales/en_US").exists()
    {
        crate::test_support::skip_optional("no localedef or no glibc locale sources");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("usr/lib/locale/en_US.UTF-8");
    compile_locale("en_US.UTF-8", &target).unwrap();
    assert!(target.join("LC_CTYPE").exists(), "no LC_CTYPE compiled");
}

#[test]
fn locale_copy_refuses_anything_that_is_not_a_file_or_a_directory() {
    // A symlink is the case that matters: following one would copy a file from outside
    // the locale directory, so name it instead.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("xx_XX.UTF-8");
    make_file(&src.join("LC_CTYPE"), b"ctype");
    std::os::unix::fs::symlink("/etc/passwd", src.join("LC_TIME")).unwrap();
    let err = copy_dir_into(Path::new("/"), &src, &tmp.path().join("dest"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("neither a file nor a directory"), "{err}");
}

#[test]
fn locale_falls_back_to_compiling_when_the_host_has_no_directory() {
    if !Path::new("/usr/bin/localedef").exists()
        || !Path::new("/usr/share/i18n/locales/en_US").exists()
        || Path::new("/usr/lib/locale/en_US.UTF-8").is_dir()
    {
        crate::test_support::skip_optional("host cannot compile, or already has the directory");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    stage_locales(&dest, &["en_US.UTF-8".to_string()]).unwrap();
    assert!(dest.join("usr/lib/locale/en_US.UTF-8/LC_CTYPE").exists());
}

#[test]
fn locale_refuses_to_replace_a_staged_locale() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("dest");
    make_file(&dest.join("usr/lib/locale/en_US.UTF-8/LC_CTYPE"), b"ctype");
    let err = stage_locales(&dest, &["en_US.UTF-8".to_string()]).unwrap_err();
    assert!(err.to_string().contains("already in the image"), "{err}");
    assert!(!crate::error::is_usage(&err), "{err}");
}

#[test]
fn a_locale_name_cannot_forge_a_line() {
    // TASK-683. Only `/`, `.` and `..` are refused, so any other name reaches these messages.
    let name = "zz\nerror: forged";
    let full = format!("{name}.UTF\n8");
    let tmp = tempfile::tempdir().unwrap();
    let clean = |what: &str, err: anyhow::Error| {
        let err = format!("{err:#}");
        assert!(err.contains("zz\\nerror: forged"), "{what}: {err:?}");
        assert!(!err.contains('\n'), "{what}: {err:?}");
    };
    clean(
        "a path",
        validate_locale_name(&format!("{name}/"), None).unwrap_err(),
    );
    clean("no character map", localedef_input(name).unwrap_err());
    clean(
        "no localedef",
        compile_locale_with("scratchsmith-no-such-localedef", &full, tmp.path()).unwrap_err(),
    );
    // `false` prints nothing, so the whole error is scratchsmith's own text.
    clean(
        "localedef failed",
        compile_locale_with("false", &full, &tmp.path().join("out")).unwrap_err(),
    );
    // Already staged, then a copy that fails, from the root and from the host.
    let dest = tmp.path().join("staged");
    fs::create_dir_all(dest.join("usr/lib/locale").join(name)).unwrap();
    clean(
        "already staged",
        stage_locales(&dest, &[name.to_string()]).unwrap_err(),
    );
    let root = tmp.path().join("root");
    let locale = root.join("usr/lib/locale").join(name);
    fs::create_dir_all(&locale).unwrap();
    std::os::unix::fs::symlink("gone", locale.join("LC_CTYPE")).unwrap();
    for (what, from, host) in [
        ("from the root", root.as_path(), Path::new("/")),
        ("from the host", Path::new("/"), root.as_path()),
    ] {
        let dest = tmp.path().join(what);
        let err = stage_locales_with_host(&dest, &[name.into()], from, host).unwrap_err();
        assert!(err.to_string().starts_with("--locale: staging"), "{err}");
        clean(what, err);
    }
}
