use super::*;
use crate::report::{FileCapabilities, PrivilegedPath, UnpackReport};
use crate::unpack::fixtures::{
    archive_of_layers, assert_escaped, file, pax, pax_bytes, raw_layer, raw_name, tar_entries,
    tar_of, tar_of_raw_names, tar_raw, tar_shapes, tar_with_modes, EVIL, TAR,
};
use crate::unpack::run;
use std::io::Cursor;

// TASK-427: a marker that names no single file (`.wh.`, `.wh..`, `.wh...`) deletes nothing here
// either. Pass 1 refuses the layer, and has its own test.
#[test]
fn a_marker_naming_no_file_is_no_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("d/a")).unwrap();
    std::fs::write(dest.join("d/keep"), b"x").unwrap();
    std::fs::write(dest.join("d/a/b"), b"x").unwrap();
    let canon = std::fs::canonicalize(&dest).unwrap();
    for stripped in ["", ".", "..", "a/b"] {
        apply_whiteout(
            Dest {
                canon: &canon,
                given: &dest,
            },
            Path::new("d"),
            OsStr::new(stripped),
            None,
            &mut Applied::default(),
        )
        .unwrap_or_else(|e| panic!("{stripped:?}: {e:#}"));
        assert!(dest.join("d/keep").exists(), "{stripped:?}");
        assert!(dest.join("d/a/b").exists(), "{stripped:?}");
    }
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn apply_layer_strips_setuid_and_setgid() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let layer = tar_with_modes(&[
        ("bin/suid", tar::EntryType::Regular, 0o4755),
        ("bin/sgid", tar::EntryType::Regular, 0o2755),
        ("shared/", tar::EntryType::Directory, 0o6755),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert_eq!(mode_of(&dest.join("bin/suid")), 0o755);
    assert_eq!(mode_of(&dest.join("bin/sgid")), 0o755);
    assert_eq!(mode_of(&dest.join("shared")), 0o755);
}

#[test]
fn the_report_names_each_cleared_bit_as_the_final_image_has_it() {
    use std::collections::BTreeMap;
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_with_modes(&[
            ("./usr/bin/su", tar::EntryType::Regular, 0o4755),
            ("usr/bin/wall", tar::EntryType::Regular, 0o2755),
            ("usr/bin/ls", tar::EntryType::Regular, 0o755),
            ("var/mail/", tar::EntryType::Directory, 0o2775),
            ("opt/a/sgid", tar::EntryType::Regular, 0o2755),
            // Sorts between `/opt/a/…` entries as a string, but after them by component.
            ("opt/a-b/sgid", tar::EntryType::Regular, 0o2755),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    let names = |s: &BTreeMap<PathBuf, SetId>| {
        s.keys()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&applied.setid),
        [
            "/opt/a/sgid",
            "/opt/a-b/sgid",
            "/usr/bin/su",
            "/usr/bin/wall",
            "/var/mail"
        ]
    );

    // A later layer rewrites `su` without the bit, deletes `wall`, and clears `/opt/a`.
    apply_layer(
        Cursor::new(&tar_with_modes(&[
            ("usr/bin/su", tar::EntryType::Regular, 0o755),
            ("usr/bin/.wh.wall", tar::EntryType::Regular, 0o644),
            ("opt/a/.wh..wh..opq", tar::EntryType::Regular, 0o644),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert_eq!(names(&applied.setid), ["/opt/a-b/sgid", "/var/mail"]);
}

#[test]
fn an_opaque_whiteout_drops_the_records_below_a_recorded_directory() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_with_modes(&[
            ("var/mail/", Directory, 0o2775),
            ("var/mail/spool", Regular, 0o2755),
            ("lib64/", Directory, 0o555),
            ("lib64/sub/", Directory, 0o555),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    apply_layer(
        Cursor::new(&tar_with_modes(&[
            ("var/mail/.wh..wh..opq", Regular, 0o644),
            ("lib64/.wh..wh..opq", Regular, 0o644),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    let names: Vec<_> = applied
        .setid
        .keys()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(names, ["/var/mail"]);
    let held: Vec<_> = applied
        .dir_modes
        .keys()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(held, ["/lib64"]);
    restore_dir_modes(&std::fs::canonicalize(&dest).unwrap(), &applied.dir_modes).unwrap();
    assert_eq!(mode_of(&dest.join("lib64")), 0o555);
    open_up(&[dest.join("lib64")]);
}

#[test]
fn a_whiteout_that_deletes_nothing_keeps_the_setid_record() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_with_modes(&[
            ("etc/su", tar::EntryType::Regular, 0o4755),
            ("bin/ping", tar::EntryType::Regular, 0o4755),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    // An opaque marker on a missing directory has nothing to clear: the extractor deletes
    // nothing, so the record keeps both paths.
    apply_layer(
        Cursor::new(&tar_with_modes(&[(
            "gone/.wh..wh..opq",
            tar::EntryType::Regular,
            0o644,
        )])),
        &dest,
        &mut applied,
    )
    .unwrap();
    let names: Vec<_> = applied
        .setid
        .keys()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(names, ["/bin/ping", "/etc/su"]);
}

#[test]
fn apply_layer_keeps_sticky_and_plain_modes() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let layer = tar_with_modes(&[
        ("tmp/", tar::EntryType::Directory, 0o1777),
        ("etc/conf", tar::EntryType::Regular, 0o644),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert_eq!(mode_of(&dest.join("tmp")), 0o1777);
    assert_eq!(mode_of(&dest.join("etc/conf")), 0o644);
}

// TASK-753: a directory gets the modification time of its entry, a closed one too, and 1 for a 0,
// as from tar. A later entry that is written into the directory moves that time again. A time out of
// the file system's range does not fail the layer.
#[test]
fn an_empty_directory_gets_the_modification_time_of_its_entry() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = |name: &str, mode, mtime| {
        let mut h = tar::Header::new_gnu();
        h.set_path(name).unwrap();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(mode);
        h.set_size(0);
        h.set_mtime(mtime);
        (h, Vec::new())
    };
    let layer = tar_raw(vec![
        dir("old/", 0o755, 1000),
        dir("closed/", 0, 1000),
        dir("zero/", 0o755, 0),
        dir("huge/", 0o755, i64::MAX.cast_unsigned()),
        dir("negative/", 0o755, u64::MAX),
    ]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    let mtime = |name| tmp.path().join(name).metadata().unwrap().mtime();
    assert_eq!(mtime("old"), 1000);
    assert_eq!(mtime("closed"), 1000);
    assert_eq!(mtime("zero"), 1);
    assert!(tmp.path().join("huge").is_dir());
    assert!(tmp.path().join("negative").is_dir());
}

// What a test runs at each step: `put_dir` has one before it opens the directory and one before it sets
// the mode, a hard link one after it is made, and a lower file one after it is set aside.
type AtStep = Box<dyn Fn(usize)>;
thread_local!(static STEP: RefCell<Option<(usize, AtStep)>> = const { RefCell::new(None) });

pub(super) fn step() {
    STEP.with_borrow_mut(|hook| {
        if let Some((step, run)) = hook {
            run(*step);
            *step += 1;
        }
    });
}

// TASK-809: a link put in place of a directory while `unpack` makes it never leads the mode change to
// the link's target, a folder or a file. Before the open it fails the layer. After it, the mode goes
// to the directory that was opened.
#[test]
fn a_link_swapped_in_for_a_directory_does_not_move_its_mode_change() {
    let layer = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o777)]);
    for (target, swap_at) in [("folder", 0), ("file", 0), ("folder", 1), ("file", 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join(target);
        if target.ends_with("file") {
            std::fs::write(&target, b"x").unwrap();
        } else {
            std::fs::create_dir(&target).unwrap();
        }
        let closed = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&target, closed).unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let (dir, moved, to) = (dest.join("d"), dest.join("moved"), target.clone());
        let swap = move |step| {
            if step == swap_at {
                std::fs::rename(&dir, &moved).unwrap();
                std::os::unix::fs::symlink(&to, &dir).unwrap();
            }
        };
        STEP.set(Some((0, Box::new(swap))));
        let result = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default());
        STEP.set(None);

        assert!(dest.join("d").is_symlink(), "the swap did not run");
        assert_eq!(mode_of(&target), 0o700, "{} {swap_at}", target.display());
        if swap_at == 0 {
            assert!(format!("{:#}", result.unwrap_err()).starts_with(r#"opening "/d": "#));
        } else {
            result.unwrap();
            assert_eq!(mode_of(&dest.join("moved")), 0o777);
        }
    }
}

// TASK-996: a directory from elsewhere that takes the place of the new one keeps its mode, and the
// layer fails. After the open, the mode goes to the directory that was opened.
#[test]
fn a_directory_swapped_in_for_a_new_one_keeps_its_mode() {
    // The last one cannot be listed, except by root.
    for (swap_at, mode) in [(0, 0o700), (1, 0o700), (0, 0o300)] {
        swap_in_a_directory(swap_at, mode, |_| {});
    }
}

// Unpack a layer with one directory, and at the step `swap_at` put another one of the mode `mode` in its
// place. `prepare` gets the target before that.
fn swap_in_a_directory(swap_at: usize, mode: u32, prepare: impl Fn(&Path)) {
    use std::os::unix::fs::PermissionsExt;
    let layer = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o777)]);
    let tmp = tempfile::tempdir().unwrap();
    let (other, dest) = (tmp.path().join("other"), tmp.path().join("out"));
    std::fs::create_dir_all(other.join("sub")).unwrap();
    std::fs::set_permissions(&other, PermissionsExt::from_mode(mode)).unwrap();
    std::fs::create_dir(&dest).unwrap();
    prepare(&dest);
    let (dir, moved) = (dest.join("d"), dest.join("moved"));
    STEP.set(Some((
        0,
        Box::new(move |step| {
            if step == swap_at {
                std::fs::rename(&dir, &moved).unwrap();
                std::fs::rename(&other, &dir).unwrap();
            }
        }),
    )));
    let result = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default());
    STEP.set(None);

    assert!(dest.join("d/sub").is_dir(), "the swap did not run");
    assert_eq!(mode_of(&dest.join("d")), mode, "{swap_at}");
    // So that the temporary directory can be removed.
    for dir in ["d", "moved"] {
        let open = PermissionsExt::from_mode(mode_of(&dest.join(dir)) | 0o700);
        std::fs::set_permissions(dest.join(dir), open).unwrap();
    }
    if swap_at == 0 {
        let want = if mode == 0o300 && !rustix::process::geteuid().is_root() {
            r#"reading "/d""#
        } else {
            r#"another directory took the place of "/d" while unpacking, so unpack stopped"#
        };
        assert_eq!(result.unwrap_err().to_string(), want);
    } else {
        result.unwrap();
        assert_eq!(mode_of(&dest.join("moved")), 0o777);
    }
}

// Give `dir` a default ACL with these permissions for the owner, and r-x for its group and others.
// `false` if the file system has none.
fn set_default_acl(dir: &Path, owner: u8) -> bool {
    let mut acl = vec![2, 0, 0, 0];
    for (tag, may) in [(1, owner), (4, 5), (0x20, 5)] {
        acl.extend([tag, 0, may, 0, 0xff, 0xff, 0xff, 0xff]);
    }
    let flags = rustix::fs::XattrFlags::empty();
    match rustix::fs::setxattr(dir, "system.posix_acl_default", &acl, flags) {
        Err(rustix::io::Errno::NOTSUP) => false,
        set => {
            set.unwrap();
            true
        }
    }
}

// TASK-996: under such a umask, a new directory cannot be listed until it has its mode. A default ACL
// comes before the umask.
#[test]
fn a_directory_that_the_umask_closes_to_its_owner_gets_its_mode() {
    const CHILD: &str = "SCRATCHSMITH_TEST_CLOSED_UMASK";
    if std::env::var_os(CHILD).is_none() {
        let test =
            "unpack::layer::tests::a_directory_that_the_umask_closes_to_its_owner_gets_its_mode";
        crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
        return;
    }
    let closed = rustix::fs::Mode::from_raw_mode(0o477);
    let tmp = tempfile::tempdir().unwrap();
    let usual = rustix::process::umask(closed);
    let layer = tar_with_modes(&[("a/", tar::EntryType::Directory, 0o755)]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert_eq!(mode_of(&tmp.path().join("a")), 0o755);

    rustix::process::umask(usual);
    if !set_default_acl(tmp.path(), 7) {
        return crate::test_support::skip_optional("the file system has no ACLs");
    }
    swap_in_a_directory(0, 0o300, |dest| {
        assert!(set_default_acl(dest, 7));
        rustix::process::umask(closed);
    });
    // A coverage build writes its data file at the exit.
    rustix::process::umask(usual);
}

// Another user can put a directory, or a file in one, where unpack made one. Neither goes with the rest.
#[test]
fn a_marker_directory_that_holds_something_is_not_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("t");
    let parts = |first, last| MarkerParts {
        first: Some(first),
        last,
    };
    let clean_up = |made, next| {
        let mut held = None;
        let root = held_root(&mut held, &dest, Path::new("k")).unwrap();
        let mut unsure = Unsure { made, aside: None };
        unsure
            .clean_up(root, Path::new("k/a/b/c"), Path::new(next))
            .unwrap();
        unsure.made.first
    };
    for (file, b_stays) in [("k/a/b/c/f", true), ("k/a/f", false)] {
        std::fs::create_dir_all(dest.join("k/a/b/c")).unwrap();
        std::fs::write(dest.join(file), b"theirs").unwrap();
        assert_eq!(clean_up(parts(3, 7), ""), None);
        assert_eq!(std::fs::read(dest.join(file)).unwrap(), b"theirs");
        assert_eq!(dest.join("k/a/b").exists(), b_stays);
        std::fs::remove_file(dest.join(file)).unwrap();
    }
    std::fs::create_dir_all(dest.join("k/a/b/c")).unwrap();
    // The next path shares `k/a`, and the last part was never made.
    std::fs::remove_dir(dest.join("k/a/b/c")).unwrap();
    assert_eq!(clean_up(parts(3, 7), "k/a/x"), Some(3));
    assert!(dest.join("k/a").exists() && !dest.join("k/a/b").exists());
    assert_eq!(clean_up(parts(3, 3), ""), None);
    assert!(dest.join("k").exists() && !dest.join("k/a").exists());
}

// If the cleanup fails too, unpack shows the first error, and then where the lower file is.
#[test]
fn a_failed_cleanup_does_not_hide_why_a_marker_directory_failed() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    std::fs::write(dest.join("f"), b"lower").unwrap();
    // While `f` is aside, another process makes a directory there. In it, a file is in the way of `f/g`.
    let there = dest.join("f");
    let swap = move |_| {
        std::fs::create_dir(&there).unwrap();
        std::fs::write(there.join("g"), b"theirs").unwrap();
    };
    STEP.set(Some((0, Box::new(swap))));
    let layer = tar_entries(&[("f/g/.wh.x", tar::EntryType::Regular, 0o644, "")]);
    let result = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default());
    STEP.set(None);
    assert!(dest.join("f/g").is_file(), "the swap did not run");
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.starts_with(r#"making "f/g": "#), "{err}");
    let kept = err.split_once(r#". The cleanup failed too: keeping "/f", which is now "#);
    let kept = kept.unwrap_or_else(|| panic!("{err}")).1;
    let kept = dest.join(kept.split_once(": ").unwrap().0);
    assert_eq!(std::fs::read(kept).unwrap(), b"lower");
}

// If a directory in its place cannot go, the lower file cannot come back. The error then says where it is,
// also if the next path would keep that directory.
#[test]
fn a_lower_file_is_named_if_the_directory_in_its_place_cannot_be_removed() {
    use std::os::unix::fs::PermissionsExt;
    let set_mode = |dir: &Path, mode| {
        std::fs::set_permissions(dir, PermissionsExt::from_mode(mode)).unwrap();
    };
    for (closed, next) in [(false, ""), (true, ""), (true, "f/h")] {
        if closed && rustix::process::geteuid().is_root() {
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(dest.join("f"), b"lower").unwrap();
        let mut held = None;
        let root = held_root(&mut held, &dest, Path::new("f")).unwrap();
        let aside = set_aside(
            crate::unpack::walk::open_root(&dest).unwrap(),
            OsStr::new("f"),
            &dest,
        );
        let aside = aside.unwrap().unwrap();
        let kept = aside.kept.clone();
        // unpack made `f/g`, or a file of another process has the place of `f` by now.
        if closed {
            std::fs::create_dir_all(dest.join("f/g")).unwrap();
            set_mode(&dest.join("f"), 0o500);
            set_mode(&dest, 0o500);
        } else {
            std::fs::write(dest.join("f"), b"theirs").unwrap();
        }
        let mut unsure = Unsure {
            made: MarkerParts {
                first: Some(1),
                last: if closed { 3 } else { 1 },
            },
            aside: Some((aside, PathBuf::from("/f"), 1)),
        };
        let result = unsure.clean_up(root, Path::new("f/g"), Path::new(next));
        set_mode(&dest, 0o700);
        let err = format!("{:#}", result.unwrap_err());
        let named = format!(r#", and keeping "/f", which is now {}: "#, kept.display());
        let (first, _) = err.split_once(&named).unwrap_or_else(|| panic!("{err}"));
        let first_is = if closed {
            r#"removing "f/g": "#
        } else {
            "opening "
        };
        assert!(first.starts_with(first_is), "{err}");
        assert_eq!(std::fs::read(dest.join(kept)).unwrap(), b"lower");
        if closed {
            set_mode(&dest.join("f"), 0o700);
        } else {
            assert_eq!(std::fs::read(dest.join("f")).unwrap(), b"theirs");
        }
    }
}

// TASK-1099. Docker and podman give 0755 to each directory that a layer needs but does not list, also to one
// that only a whiteout makes. The target, and a directory that is there already, keep their mode.
#[test]
fn a_directory_that_the_layer_does_not_list_gets_mode_0755_under_any_umask() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    const CHILD: &str = "SCRATCHSMITH_TEST_UNLISTED_DIRS";
    if std::env::var_os(CHILD).is_none() {
        let test = "unpack::layer::tests::\
                    a_directory_that_the_layer_does_not_list_gets_mode_0755_under_any_umask";
        crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
        return;
    }
    let first = tar_entries(&[
        ("a/b/c", Regular, 0o644, ""),
        ("s/u/l", Symlink, 0o777, "x"),
        ("h/i/l", Link, 0o644, "a/b/c"),
        // Through a link of the layer, which takes the walk.
        ("way", Symlink, 0o777, "real"),
        ("real/", Directory, 0o711, ""),
        ("way/v/w/f", Regular, 0o644, ""),
        ("listed/", Directory, 0o700, ""),
    ]);
    let second = tar_entries(&[
        ("w/x/.wh.y", Regular, 0o644, ""),
        ("o/p/.wh..wh..opq", Regular, 0o644, ""),
        ("listed/f", Regular, 0o644, ""),
        ("there/n/f", Regular, 0o644, ""),
    ]);
    let layers = [(TAR, &first[..]), (TAR, &second)];
    let made = [
        "a", "a/b", "s", "s/u", "h", "h/i", "real/v", "real/v/w", "w", "w/x", "o", "o/p", "there/n",
    ];
    for umask in [0, 0o022, 0o077] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = archive_of_layers(tmp.path(), &layers);
        let out = tmp.path().join("out");
        let usual = rustix::process::umask(rustix::fs::Mode::from_raw_mode(umask));
        std::fs::create_dir_all(out.join("there")).unwrap();
        let done = run(&archive, &out);
        rustix::process::umask(usual);
        done.unwrap();
        for path in made {
            assert_eq!(mode_of(&out.join(path)), 0o755, "{path} under {umask:o}");
        }
        let kept = [("", 0o777 & !umask), ("there", 0o777 & !umask)];
        for (path, mode) in kept.into_iter().chain([("listed", 0o700), ("real", 0o711)]) {
            assert_eq!(mode_of(&out.join(path)), mode, "{path} under {umask:o}");
        }
    }
}

// TASK-996: a default ACL that closes new directories to their owner stops no unpack, and one that does
// not close them opens no other directory.
#[test]
fn a_directory_that_a_default_acl_closes_to_its_owner_gets_its_mode() {
    let dir = tar::EntryType::Directory;
    for owner in [0, 4, 6, 3] {
        let tmp = tempfile::tempdir().unwrap();
        if !set_default_acl(tmp.path(), owner) {
            return crate::test_support::skip_optional("the file system has no ACLs");
        }
        // `p` has no entry of its own.
        let layer = [
            ("a/", dir, 0o755),
            ("a/b/", dir, 0o711),
            ("c/", dir, 0o500),
            ("p/d/", dir, 0o750),
        ];
        let mut applied = Applied::default();
        let layer_tar = tar_with_modes(&layer);
        apply_layer(Cursor::new(&layer_tar), tmp.path(), &mut applied)
            .unwrap_or_else(|err| panic!("{owner}: {err:#}"));
        let dest = std::fs::canonicalize(tmp.path()).unwrap();
        restore_dir_modes(&dest, &applied.dir_modes).unwrap();
        for (name, _, mode) in layer {
            assert_eq!(mode_of(&dest.join(name)), mode, "{owner} {name}");
        }
        if owner == 3 {
            // So that the temporary directory can be removed.
            let open = std::os::unix::fs::PermissionsExt::from_mode(0o700);
            std::fs::set_permissions(dest.join("p"), open).unwrap();
        }
    }
    swap_in_a_directory(0, 0o300, |dest| assert!(set_default_acl(dest, 7)));
}

// TASK-996: another file that takes the name of a new hard link keeps its mode.
#[test]
fn a_file_swapped_in_for_a_hard_link_keeps_its_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let (other, dest) = (tmp.path().join("other"), tmp.path().join("out"));
    std::fs::write(&other, b"x").unwrap();
    let closed = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    std::fs::set_permissions(&other, closed).unwrap();
    std::fs::create_dir(&dest).unwrap();
    let layer = tar_entries(&[
        ("f", tar::EntryType::Regular, 0o600, "f"),
        ("l", tar::EntryType::Link, 0o644, "f"),
    ]);
    let link = dest.join("l");
    STEP.set(Some((
        0,
        Box::new(move |_| std::fs::rename(&other, &link).unwrap()),
    )));
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    STEP.set(None);
    assert_eq!(std::fs::read(dest.join("l")).unwrap(), b"x");
    assert_eq!(mode_of(&dest.join("l")), 0o600);
    assert_eq!(mode_of(&dest.join("f")), 0o644);
}

// TASK-996: a directory that takes the place of one whose mode waits for the last layer gains no bits.
#[test]
fn a_held_mode_opens_no_directory_that_took_the_place_of_its_own() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = std::fs::canonicalize(tmp.path()).unwrap();
    let layer = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o577)]);
    let mut applied = Applied::default();
    apply_layer(Cursor::new(&layer), &dest, &mut applied).unwrap();
    restore_dir_modes(&dest, &applied.dir_modes).unwrap();
    assert_eq!(mode_of(&dest.join("d")), 0o577);
    std::fs::remove_dir(dest.join("d")).unwrap();
    std::fs::create_dir(dest.join("d")).unwrap();
    let closed = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(dest.join("d"), closed).unwrap();
    restore_dir_modes(&dest, &applied.dir_modes).unwrap();
    assert_eq!(mode_of(&dest.join("d")), 0o500);
}

// A time field that is no number leaves the directory's time alone, as tar does. A time that cannot
// be set fails with the image path.
#[test]
fn a_directory_time_that_is_no_number_is_left_out_and_a_failed_one_names_the_path() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("d")).unwrap();
    let before = tmp.path().join("d").metadata().unwrap().mtime();
    let parent = OwnedFd::from(std::fs::File::open(tmp.path()).unwrap());
    let set = |name: &str, header: &tar::Header| {
        let at = Place {
            parent: &parent,
            name: OsStr::new(name),
            image: Path::new(name),
        };
        set_dir_mtime(at, header)
    };
    let mut header = tar::Header::new_gnu();
    header.as_gnu_mut().unwrap().mtime = *b"no number  \0";
    set("d", &header).unwrap();
    assert_eq!(tmp.path().join("d").metadata().unwrap().mtime(), before);
    header.set_mtime(1000);
    let err = set("gone", &header).unwrap_err();
    assert_eq!(err.to_string(), r#"setting the time of "gone""#);
}

#[test]
fn apply_layer_extracts_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let layer = tar_of(&[("bin/app", b"hi"), ("etc/conf", b"x")]);
    let n = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert!(dest.join("bin/app").exists());
    assert_eq!(std::fs::read(dest.join("bin/app")).unwrap(), b"hi");
    assert!(dest.join("etc/conf").exists());
    assert_eq!(n, 2);
}

#[test]
fn a_whiteout_whose_name_is_not_utf8_deletes_its_file() {
    // TASK-311, TASK-343 (F2, F50). The marker was skipped and extracted as a file, so the
    // tree kept the file the image deletes.
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let name = OsStr::from_bytes(b"f\xff");
    std::fs::write(tmp.path().join(name), b"lower").unwrap();
    let layer = tar_raw(vec![raw_name(b".wh.f\xff", b"")]);
    let files = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert_eq!(files, 0);
    assert!(!tmp.path().join(name).exists());
    assert!(!tmp.path().join(OsStr::from_bytes(b".wh.f\xff")).exists());
}

#[test]
fn an_entry_whose_host_path_passes_path_max_unpacks() {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    // TASK-251. tar wrote each entry by its full host path, so one longer than PATH_MAX
    // (4096 bytes) failed with "File name too long". 90 levels of 50 bytes is 4590.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let level = format!("{}/", "d".repeat(49));
    let deep = level.repeat(90);
    assert!(dest.join(&deep).as_os_str().len() > 4096);
    let layer = tar_entries(&[
        (
            &*format!("{deep}sub"),
            Some(tar::EntryType::Directory),
            0o755,
            "",
        ),
        (&format!("{deep}sub/f"), None, 0o640, "hi"),
        (
            &format!("{deep}sub/l"),
            Some(tar::EntryType::Symlink),
            0o777,
            "f",
        ),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();

    // Read back the same way, one directory at a time, since the full path is too long
    // for the test to name.
    let open = |at: &OwnedFd, name: &str| {
        rustix::fs::openat(at, name, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap()
    };
    let mut dir = open(
        &rustix::fs::openat(rustix::fs::CWD, &dest, OFlags::PATH, Mode::empty()).unwrap(),
        ".",
    );
    for part in format!("{deep}sub").split('/') {
        dir = open(&dir, part);
    }
    let file = rustix::fs::statat(&dir, "f", AtFlags::SYMLINK_NOFOLLOW).unwrap();
    assert_eq!(FileType::from_raw_mode(file.st_mode), FileType::RegularFile);
    assert_eq!(file.st_mode & 0o7777, 0o640);
    assert_eq!(file.st_size, 2);
    let link = rustix::fs::readlinkat(&dir, "l", Vec::new()).unwrap();
    assert_eq!(link.as_bytes(), b"f");
}

#[test]
fn apply_layer_honors_whiteouts() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("etc")).unwrap();
    std::fs::write(dest.join("etc/keep"), b"k").unwrap();
    std::fs::write(dest.join("etc/gone"), b"g").unwrap();
    let layer = tar_of(&[("etc/.wh.gone", b"")]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert!(dest.join("etc/keep").exists(), "unrelated file kept");
    assert!(!dest.join("etc/gone").exists(), "whiteout should delete");
    assert!(!dest.join("etc/.wh.gone").exists(), "marker not written");
}

#[test]
fn a_later_layer_rewrites_a_hard_link() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    apply_layer(
        Cursor::new(&tar_entries(&[
            ("a", None, 0o644, "x"),
            ("b", Some(tar::EntryType::Link), 0o644, "a"),
        ])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    apply_layer(
        Cursor::new(&tar_entries(&[
            ("a", None, 0o644, "x"),
            ("b", Some(tar::EntryType::Link), 0o644, "a"),
        ])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(dest.join("a").is_file() && dest.join("b").is_file());
}

#[test]
fn a_later_layer_turns_a_directory_into_a_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let first = tar_of(&[("usr/bin/x", b"x"), ("bin/old", b"o")]);
    apply_layer(Cursor::new(&first), &dest, &mut Applied::default()).unwrap();
    let second = tar_entries(&[("bin", tar::EntryType::Symlink, 0o777, "usr/bin")]);
    apply_layer(Cursor::new(&second), &dest, &mut Applied::default()).unwrap();
    let meta = std::fs::symlink_metadata(dest.join("bin")).unwrap();
    assert!(meta.file_type().is_symlink());
    assert!(!dest.join("bin/old").exists());
    assert!(dest.join("bin/x").exists());
}

#[test]
fn a_directory_entry_replaces_a_symlink_to_a_directory() {
    // The merged-/usr case: `bin -> usr/bin` meets a real `bin/` entry.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("usr/bin")).unwrap();
    std::fs::write(dest.join("usr/bin/x"), b"x").unwrap();
    std::os::unix::fs::symlink("usr/bin", dest.join("bin")).unwrap();
    let layer = tar_with_modes(&[("bin/", tar::EntryType::Directory, 0o755)]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert!(std::fs::symlink_metadata(dest.join("bin"))
        .unwrap()
        .is_dir());
    assert!(!dest.join("bin/x").exists());
    assert!(dest.join("usr/bin/x").exists());
}

#[test]
fn a_later_layer_turns_a_directory_into_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("d/f", b"f")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("d", b"now a file")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(std::fs::symlink_metadata(dest.join("d")).unwrap().is_file());
}

#[test]
fn a_later_layer_turns_a_file_into_a_directory() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("p", b"p")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    let second = tar_with_modes(&[("p/", Directory, 0o755), ("p/q", Regular, 0o644)]);
    apply_layer(Cursor::new(&second), &dest, &mut Applied::default()).unwrap();
    assert!(dest.join("p/q").is_file());
}

#[test]
fn a_directory_over_a_directory_keeps_its_contents() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("d/keep", b"k")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    let second = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o750)]);
    apply_layer(Cursor::new(&second), &dest, &mut Applied::default()).unwrap();
    assert!(dest.join("d/keep").exists());
    assert_eq!(mode_of(&dest.join("d")), 0o750);
}

#[test]
fn a_replaced_symlink_is_removed_and_not_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let victim = tmp.path().join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("keep"), b"k").unwrap();
    std::os::unix::fs::symlink("../victim", dest.join("out")).unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("out", b"file")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(std::fs::symlink_metadata(dest.join("out"))
        .unwrap()
        .is_file());
    assert!(victim.join("keep").exists());
}

#[test]
fn a_replaced_setuid_directory_drops_the_records_below_it() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    let first = tar_with_modes(&[("d/su", Regular, 0o4755), ("d/ro/", Directory, 0o500)]);
    apply_layer(Cursor::new(&first), &dest, &mut applied).unwrap();
    assert!(!applied.dir_modes.is_empty());
    apply_layer(Cursor::new(&tar_of(&[("d", b"file")])), &dest, &mut applied).unwrap();
    assert!(applied.setid.is_empty(), "{:?}", applied.setid);
    assert!(applied.dir_modes.is_empty(), "{:?}", applied.dir_modes);
}

#[test]
fn a_file_under_an_absolute_symlink_lands_inside_the_image() {
    // Debian's `var/run -> /run`, made by the same layer: the runtime follows it with the
    // image as `/`.
    use tar::EntryType::{Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let layer = tar_entries(&[
        ("var/run", Symlink, 0o777, "/run"),
        ("var/run/app.pid", Regular, 0o644, "1"),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert_eq!(std::fs::read(dest.join("run/app.pid")).unwrap(), b"1");
    let link = std::fs::symlink_metadata(dest.join("var/run")).unwrap();
    assert!(link.file_type().is_symlink());
}

#[test]
fn an_absolute_symlink_to_a_host_path_stays_inside_the_target() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let outside = tmp.path().join("victim");
    std::fs::create_dir_all(&outside).unwrap();
    let layer = tar_entries(&[
        (
            "etc",
            tar::EntryType::Symlink,
            0o777,
            outside.to_str().unwrap(),
        ),
        ("etc/planted", tar::EntryType::Regular, 0o644, "p"),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap();
    assert!(!outside.join("planted").exists());
    let inside = dest
        .join(outside.strip_prefix("/").unwrap())
        .join("planted");
    assert!(inside.is_file(), "{}", inside.display());
}

#[test]
fn a_replacement_under_a_host_symlink_removes_nothing_outside_the_target() {
    // TASK-196 AC 3: the old entry is removed through the parent opened inside the image,
    // never by its host path, which would follow `etc` out of the target.
    use tar::EntryType::{Link, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let outside = tmp.path().join("victim");
    let inside = dest.join(outside.strip_prefix("/").unwrap());
    // The same three paths outside the target and where the image's `etc` leads.
    for root in [&outside, &inside] {
        std::fs::create_dir_all(root.join("linked-dir")).unwrap();
        std::fs::create_dir_all(root.join("filed-dir")).unwrap();
        std::fs::write(root.join("linked-dir/keep"), b"k").unwrap();
        std::fs::write(root.join("filed-dir/keep"), b"k").unwrap();
        std::fs::write(root.join("hard"), b"old").unwrap();
    }
    std::fs::write(dest.join("src"), b"new").unwrap();
    let mut applied = Applied::default();
    // The layer makes `etc` a link out of the target and then writes beneath it.
    let layer = tar_entries(&[
        ("etc", Symlink, 0o777, outside.to_str().unwrap()),
        ("etc/hard", Link, 0o777, "src"),
        ("etc/linked-dir", Symlink, 0o777, "/usr"),
        ("etc/filed-dir", tar::EntryType::Regular, 0o644, "f"),
    ]);
    apply_layer(Cursor::new(&layer), &dest, &mut applied).unwrap();

    assert_eq!(std::fs::read(outside.join("hard")).unwrap(), b"old");
    assert!(outside.join("linked-dir/keep").is_file());
    assert!(outside.join("filed-dir/keep").is_file());
    assert_eq!(std::fs::read(inside.join("hard")).unwrap(), b"new");
    let linked = std::fs::symlink_metadata(inside.join("linked-dir")).unwrap();
    assert!(linked.file_type().is_symlink());
    let filed = std::fs::symlink_metadata(inside.join("filed-dir")).unwrap();
    assert!(filed.is_file());
}

#[test]
fn a_hard_link_reaches_its_target_through_an_image_symlink() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let first = tar_entries(&[("var/run", tar::EntryType::Symlink, 0o777, "/run")]);
    apply_layer(Cursor::new(&first), &dest, &mut Applied::default()).unwrap();
    apply_layer(
        Cursor::new(&tar_of(&[("run/a", b"a")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    let link = tar_entries(&[("b", tar::EntryType::Link, 0o777, "var/run/a")]);
    apply_layer(Cursor::new(&link), &dest, &mut Applied::default()).unwrap();
    let (a, b) = (
        std::fs::metadata(dest.join("run/a")).unwrap(),
        std::fs::metadata(dest.join("b")).unwrap(),
    );
    assert_eq!(a.ino(), b.ino());
}

#[test]
fn a_hard_link_through_a_symlink_above_the_root_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("a")).unwrap();
    std::fs::write(dest.join("secret"), b"s").unwrap();
    std::os::unix::fs::symlink("../..", dest.join("a/up")).unwrap();
    let link = tar_entries(&[("b", tar::EntryType::Link, 0o777, "a/up/secret")]);
    let err = apply_layer(Cursor::new(&link), &dest, &mut Applied::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("symlink that leaves the target"),
        "{err:#}"
    );
    assert!(!dest.join("b").exists());
}

#[test]
fn whiteout_refuses_to_delete_through_a_symlink_out_of_dest() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    // A "victim" tree outside dest, with a file the whiteout must not reach.
    let outside = tmp.path().join("victim");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret"), b"s").unwrap();
    // A lower layer left `etc` as a symlink pointing outside dest.
    std::os::unix::fs::symlink(&outside, dest.join("etc")).unwrap();

    // A later layer whites out `etc/secret`, then clears `etc` opaquely. A layer refuses
    // both (TASK-315); the walk, which guards a link swapped in later, stays inside too.
    let canon = std::fs::canonicalize(&dest).unwrap();
    for (layer, stripped) in [
        ("etc/.wh.secret", "secret"),
        ("etc/.wh..wh..opq", ".wh..opq"),
    ] {
        apply_layer(
            Cursor::new(&tar_of(&[(layer, b"")])),
            &dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        apply_whiteout(
            Dest {
                canon: &canon,
                given: &dest,
            },
            Path::new("etc"),
            OsStr::new(stripped),
            None,
            &mut Applied::default(),
        )
        .unwrap();
    }

    assert!(
        outside.join("secret").exists(),
        "deletion escaped dest through the symlink"
    );
}

#[test]
fn a_whiteout_removes_a_tree_without_following_its_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("d/e")).unwrap();
    std::fs::write(dest.join("d/e/f"), b"f").unwrap();
    let outside = tmp.path().join("victim");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret"), b"s").unwrap();
    std::os::unix::fs::symlink(&outside, dest.join("d/e/link")).unwrap();

    apply_layer(
        Cursor::new(&tar_of(&[(".wh.d", b"")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(!dest.join("d").exists());
    assert!(outside.join("secret").exists());
}

#[test]
fn a_whiteout_follows_an_image_symlink_with_dest_as_root() {
    // A usrmerge image: `lib` points at `usr/lib`, written absolute or relative. `..`
    // past the top stays at the top, as it does inside the image.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("usr/lib")).unwrap();
    std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
    std::os::unix::fs::symlink("../../../usr/lib", dest.join("lib32")).unwrap();
    for (marker, file) in [
        ("lib/.wh.liba.so", "liba.so"),
        ("lib32/.wh.libb.so", "libb.so"),
    ] {
        std::fs::write(dest.join("usr/lib").join(file), b"x").unwrap();
        // A layer refuses this marker (TASK-315); the walk still reads a link as the image
        // does, for a link swapped in after the check.
        apply_layer(
            Cursor::new(&tar_of(&[(marker, b"")])),
            &dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        let (dir, name) = marker.split_once("/.wh.").unwrap();
        let canon = std::fs::canonicalize(&dest).unwrap();
        apply_whiteout(
            Dest {
                canon: &canon,
                given: &dest,
            },
            Path::new(dir),
            OsStr::new(name),
            None,
            &mut Applied::default(),
        )
        .unwrap();
        assert!(!dest.join("usr/lib").join(file).exists(), "{marker}");
    }
}

#[test]
fn a_whiteout_through_a_link_clears_the_record_where_it_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_with_modes(&[(
            "usr/lib/su",
            tar::EntryType::Regular,
            0o4755,
        )])),
        &dest,
        &mut applied,
    )
    .unwrap();
    std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
    let canon = std::fs::canonicalize(&dest).unwrap();
    apply_whiteout(
        Dest {
            canon: &canon,
            given: &dest,
        },
        Path::new("lib"),
        OsStr::new("su"),
        None,
        &mut applied,
    )
    .unwrap();
    assert!(!dest.join("usr/lib/su").exists());
    assert!(applied.setid.is_empty(), "{:?}", applied.setid);
}

#[test]
fn a_whiteout_needs_only_search_permission_on_the_way_down() {
    // An earlier layer can leave a directory without owner-read; deleting a name inside
    // it needs only search (x), as it did before the walk used handles.
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(dest.join("a/b")).unwrap();
    std::fs::write(dest.join("a/b/f"), b"f").unwrap();
    std::fs::set_permissions(dest.join("a"), std::fs::Permissions::from_mode(0o311)).unwrap();
    let got = apply_layer(
        Cursor::new(&tar_of(&[("a/b/.wh.f", b"")])),
        &dest,
        &mut Applied::default(),
    );
    std::fs::set_permissions(dest.join("a"), std::fs::Permissions::from_mode(0o755)).unwrap();
    got.unwrap();
    assert!(!dest.join("a/b/f").exists());
}

#[test]
fn a_symlink_loop_in_a_whiteout_path_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::os::unix::fs::symlink("loop", dest.join("loop")).unwrap();
    // A layer refuses a marker beneath a lower layer's link (TASK-315); the walk itself,
    // which guards a link swapped in later, deletes nothing.
    apply_layer(
        Cursor::new(&tar_of(&[("loop/.wh.x", b"")])),
        &dest,
        &mut Applied::default(),
    )
    .unwrap_err();
    let canon = std::fs::canonicalize(&dest).unwrap();
    apply_whiteout(
        Dest {
            canon: &canon,
            given: &dest,
        },
        Path::new("loop"),
        OsStr::new("x"),
        None,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(dest.join("loop").symlink_metadata().is_ok());
}

// Give the owner rwx again on each directory, so the temporary directory can be removed.
fn open_up(dirs: &[PathBuf]) {
    use std::os::unix::fs::PermissionsExt;
    for dir in dirs {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn run_extracts_into_a_directory_without_owner_write() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_with_modes(&[
        ("root/", Directory, 0o550),
        ("root/f", Regular, 0o644),
        // Nested, so the child must get its mode before its parent loses write.
        ("a/", Directory, 0o500),
        ("a/b/", Directory, 0o500),
        ("a/b/f", Regular, 0o644),
    ]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
    let dest = tmp.path().join("out");
    let result = run(&archive, &dest);
    let modes = [
        mode_of(&dest.join("root")),
        mode_of(&dest.join("a")),
        mode_of(&dest.join("a/b")),
    ];
    let files = [dest.join("root/f").exists(), dest.join("a/b/f").exists()];
    open_up(&[dest.join("root"), dest.join("a"), dest.join("a/b")]);
    result.unwrap();
    assert_eq!(files, [true, true]);
    assert_eq!(modes, [0o550, 0o500, 0o500]);
}

#[test]
fn a_later_layer_writes_into_an_earlier_read_only_directory() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_with_modes(&[("d/", Directory, 0o555), ("d/a", Regular, 0o644)]);
    let second = tar_with_modes(&[("d/b", Regular, 0o644), ("d/.wh.a", Regular, 0o644)]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
    let dest = tmp.path().join("out");
    let result = run(&archive, &dest);
    let mode = mode_of(&dest.join("d"));
    let (b, a) = (dest.join("d/b").exists(), dest.join("d/a").exists());
    open_up(&[dest.join("d")]);
    result.unwrap();
    assert!(b && !a, "d/b: {b}, d/a: {a}");
    assert_eq!(mode, 0o555);
}

#[test]
fn a_setgid_directory_without_owner_write_loses_only_the_setgid_bit() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_with_modes(&[("s/", Directory, 0o2550), ("s/f", Regular, 0o644)]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
    let dest = tmp.path().join("out");
    let result = run(&archive, &dest);
    let mode = mode_of(&dest.join("s"));
    open_up(&[dest.join("s")]);
    assert_eq!(result.unwrap().stripped_setid, ["/s"]);
    assert_eq!(mode, 0o550);
}

#[test]
fn a_hard_link_entry_sets_the_mode_of_the_file_it_shares() {
    // TASK-375 (F79). Docker chmods a hard link's file to the link entry's mode, so a
    // setuid link to a plain file makes both names setuid, and a plain link to a setuid
    // file makes neither. The report follows each file, by every name it has.
    use tar::EntryType::{Link, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let layer = tar_entries(&[
        ("plain", Regular, 0o644, ""),
        ("raised", Link, 0o4755, "plain"),
        ("suid", Regular, 0o4755, ""),
        ("lowered", Link, 0o644, "suid"),
    ]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
    let dest = tmp.path().join("out");
    let report = run(&archive, &dest).unwrap();
    assert_eq!(report.stripped_setid, ["/plain", "/raised"]);
    assert_eq!(mode_of(&dest.join("plain")), 0o755);
    assert_eq!(mode_of(&dest.join("suid")), 0o644);
}

fn privileged(path: &str, mode: u32, uid: u32, gid: u32) -> PrivilegedPath {
    PrivilegedPath {
        path: path.into(),
        mode,
        uid: Some(uid),
        gid: Some(gid),
    }
}

// A header-only or empty entry of a raw layer, with the owner that `tar_entries` cannot set.
fn owned(name: &str, mode: u32, uid: u64, gid: u64) -> (tar::Header, Vec<u8>) {
    let (mut h, body) = file(name, b"");
    h.set_mode(mode);
    h.set_uid(uid);
    h.set_gid(gid);
    (h, body)
}

fn report_of(layers: Vec<Vec<(tar::Header, Vec<u8>)>>) -> UnpackReport {
    let tmp = tempfile::tempdir().unwrap();
    let layers: Vec<_> = layers.into_iter().map(tar_raw).collect();
    let layers: Vec<_> = layers.iter().map(|l| (TAR, l.as_slice())).collect();
    let archive = archive_of_layers(tmp.path(), &layers);
    run(&archive, &tmp.path().join("out")).unwrap()
}

#[test]
fn the_report_gives_the_mode_and_owner_that_the_final_image_has() {
    // TASK-392. The last layer that writes a path has the last word on its mode and owner.
    let mut dir = owned("var/mail", 0o2775, 0, 8);
    dir.0.set_entry_type(tar::EntryType::Directory);
    let report = report_of(vec![
        vec![
            owned("a", 0o755, 0, 0),
            owned("b", 0o2755, 0, 0),
            owned("c", 0o4755, 1000, 1000),
            owned("d", 0o4755, 0, 0),
            dir,
        ],
        vec![
            owned("a", 0o4755, 7, 8),
            owned("b", 0o4755, 0, 0),
            owned("c", 0o4755, 0, 1000),
            owned("d", 0o755, 0, 0),
        ],
    ]);
    assert_eq!(
        report.privileged_paths,
        [
            privileged("/a", 0o4755, 7, 8),
            privileged("/b", 0o4755, 0, 0),
            privileged("/c", 0o4755, 0, 1000),
            privileged("/var/mail", 0o2775, 0, 8),
        ]
    );
    assert_eq!(report.stripped_setid, ["/a", "/b", "/c", "/var/mail"]);
}

#[test]
fn a_hard_link_entry_gives_its_owner_to_every_name_of_the_file() {
    // TASK-392. Docker chowns through the link too, so the last entry's owner counts.
    let mut link = owned("link", 0o6755, 0, 5);
    link.0.set_entry_type(tar::EntryType::Link);
    link.0.set_link_name("tool").unwrap();
    let report = report_of(vec![vec![owned("tool", 0o4755, 1000, 1000), link]]);
    assert_eq!(
        report.privileged_paths,
        [
            privileged("/link", 0o6755, 0, 5),
            privileged("/tool", 0o6755, 0, 5),
        ]
    );
}

#[test]
fn the_reported_owner_is_the_one_a_runtime_reads() {
    // TASK-392. tar takes the first of a repeated record, Go the last, so the first alone would
    // let an image hide that it gives the file to root. An ID past 32 bits can be root too.
    // Docker 29 gives these owners, and refuses `bad`.
    let mut blank = owned("blank", 0o4755, 1000, 1000);
    blank.0.as_old_mut().uid = *b"        ";
    let mut bad = owned("bad", 0o4755, 1000, 1000);
    bad.0.as_old_mut().uid = *b"12x\0\0\0\0\0";
    let mut zero = owned("zero256", 0o4755, 1000, 1000);
    zero.0.as_old_mut().uid = *b"\x80\0\0\0\0\0\0\0";
    let mut negative = owned("neg256", 0o4755, 1000, 1000);
    negative.0.as_old_mut().uid = [0xff; 8];
    let report = report_of(vec![vec![
        blank,
        bad,
        zero,
        negative,
        pax(&[("uid", "1000"), ("uid", "0"), ("gid", "4000000000")]),
        owned("twice", 0o4755, 1000, 1000),
        pax(&[("uid", "-1")]),
        owned("under", 0o4755, 1000, 1000),
        pax(&[("uid", "4294967296")]),
        owned("wide", 0o4755, 1000, 1000),
        pax(&[("uid", "")]),
        owned("void", 0o4755, 1000, 1000),
        // TASK-846: past an empty line in a value, where tar reads no record.
        pax(&[("comment", "a\n\nb"), ("uid", "3000000")]),
        owned("hidden", 0o4755, 0, 1000),
        // tar puts this ID over the header's.
        pax(&[("comment", "a"), ("uname", "\n8 uid=0\n")]),
        owned("shown", 0o4755, 1000, 1000),
    ]]);
    let unread = |path| PrivilegedPath {
        uid: None,
        ..privileged(path, 0o4755, 0, 1000)
    };
    assert_eq!(
        report.privileged_paths,
        [
            unread("/bad"),
            privileged("/blank", 0o4755, 0, 1000),
            privileged("/hidden", 0o4755, 3_000_000, 1000),
            unread("/neg256"),
            unread("/shown"),
            privileged("/twice", 0o4755, 0, 4_000_000_000),
            unread("/under"),
            unread("/void"),
            privileged("/wide", 0o4755, 0, 1000),
            privileged("/zero256", 0o4755, 0, 1000),
        ]
    );
    assert_eq!(
        report.privileged_paths[0].warning(),
        "cleared the setuid/setgid bit on \"/bad\" (mode 4755, owner unknown:1000)"
    );
}

#[test]
fn a_symlink_is_not_a_privileged_path() {
    // TASK-392. A link has no mode of its own, so Docker sets none, through a hard link too.
    let link = |name, kind, target| {
        let mut e = owned(name, 0o4777, 0, 0);
        e.0.set_entry_type(kind);
        e.0.set_link_name(target).unwrap();
        e
    };
    let report = report_of(vec![vec![
        owned("tool", 0o755, 0, 0),
        link("sym", tar::EntryType::Symlink, "tool"),
        link("hard", tar::EntryType::Link, "sym"),
    ]]);
    assert_eq!(report.privileged_paths, []);
    assert_eq!(report.stripped_setid, ["/hard", "/sym"]);
}

#[test]
fn a_deleted_hard_link_leaves_its_owner_on_the_file() {
    // TASK-392. The link of the second layer gives the file to root before the third deletes it.
    let mut link = owned("link", 0o4755, 0, 0);
    link.0.set_entry_type(tar::EntryType::Link);
    link.0.set_link_name("tool").unwrap();
    let report = report_of(vec![
        vec![owned("tool", 0o4755, 1000, 1000)],
        vec![link],
        vec![owned(".wh.link", 0o644, 0, 0)],
    ]);
    assert_eq!(report.privileged_paths, [privileged("/tool", 0o4755, 0, 0)]);
}

// TASK-1062. Runtimes that apply a layer over a mounted overlay, such as rootless Docker 29, copy the file for
// the two names of a later link, and storage without overlay changes it for all. Overlay storage
// loads none of these with a second layer.
#[test]
#[allow(clippy::too_many_lines)] // One table of cases.
fn a_later_link_that_changes_a_file_leaves_its_other_names_their_earlier_rights() {
    let file = |mode, uid| owned("a", mode, uid, 0);
    let suid = || vec![file(0o4755, 0), link_to("b", "a", 0o4755, 0)];
    let plain = || vec![file(0o755, 0), link_to("b", "a", 0o755, 0)];
    let warning = |names: &str| {
        format!(
            "container runtimes can disagree about the mode or owner of {names}, as a later layer changes \
             them through another name of the file, so the report lists each setuid or setgid bit that one \
             of them can give"
        )
    };
    let root = |path, mode| privileged(path, mode, 0, 0);
    let any = |path| PrivilegedPath {
        uid: None,
        ..root(path, 0o4755)
    };
    let c = |mode, uid| link_to("c", "a", mode, uid);
    let cases = [
        // The mode loses the bit, gets it, or gets another one.
        (
            vec![suid(), vec![c(0o755, 0)]],
            vec![root("/b", 0o4755)],
            Some("\"/b\""),
        ),
        (
            vec![plain(), vec![c(0o4755, 0)]],
            vec![root("/a", 0o4755), root("/b", 0o4755), root("/c", 0o4755)],
            Some("\"/b\""),
        ),
        (
            vec![suid(), vec![c(0o2750, 0)]],
            vec![root("/a", 0o2750), root("/b", 0o6755), root("/c", 0o2750)],
            Some("\"/b\""),
        ),
        // Another owner, and then the first one again, which some runtimes give every name.
        (
            vec![suid(), vec![c(0o4755, 5)]],
            vec![
                privileged("/a", 0o4755, 5, 0),
                any("/b"),
                privileged("/c", 0o4755, 5, 0),
            ],
            Some("\"/b\""),
        ),
        (
            vec![
                suid(),
                vec![c(0o4755, 5)],
                vec![link_to("d", "c", 0o4755, 0)],
            ],
            vec![
                any("/a"),
                root("/b", 0o4755),
                root("/c", 0o4755),
                root("/d", 0o4755),
            ],
            Some("\"/a\""),
        ),
        // An owner goes with the bits, so without them the other owner does not count.
        (
            vec![
                vec![file(0o4755, 1000), link_to("b", "a", 0o4755, 1000)],
                vec![c(0o755, 0)],
            ],
            vec![privileged("/b", 0o4755, 1000, 0)],
            Some("\"/b\""),
        ),
        (
            vec![
                vec![file(0o755, 5), link_to("b", "a", 0o755, 5)],
                vec![c(0o4755, 0)],
            ],
            vec![root("/a", 0o4755), root("/b", 0o4755), root("/c", 0o4755)],
            Some("\"/b\""),
        ),
        // Several names, and two links of the later layer, which share its copy.
        (
            vec![
                [suid(), vec![link_to("e", "b", 0o4755, 0)]].concat(),
                vec![c(0o4755, 0), link_to("d", "c", 0o755, 0)],
            ],
            vec![root("/b", 0o4755), root("/e", 0o4755)],
            Some("\"/b\" and 1 more"),
        ),
        // The layer lists every name again, or deletes or replaces the others.
        (
            vec![suid(), vec![c(0o755, 0), link_to("b", "a", 0o755, 0)]],
            vec![],
            None,
        ),
        (
            vec![suid(), vec![c(0o755, 0), owned(".wh.b", 0, 0, 0)]],
            vec![],
            None,
        ),
        (
            vec![suid(), vec![c(0o755, 0), owned("b", 0o755, 0, 0)]],
            vec![],
            None,
        ),
        // Nothing changes, or only the mode and owner of a file without the bits.
        (
            vec![suid(), vec![c(0o4755, 0)]],
            vec![root("/a", 0o4755), root("/b", 0o4755), root("/c", 0o4755)],
            None,
        ),
        (vec![plain(), vec![c(0o700, 5)]], vec![], None),
        // A file with one name so far, and links of one layer.
        (vec![vec![file(0o4755, 0)], vec![c(0o755, 0)]], vec![], None),
        (vec![[suid(), vec![c(0o755, 0)]].concat()], vec![], None),
    ];
    for (at, (layers, paths, unsure)) in cases.into_iter().enumerate() {
        let loads = layers.len() == 1;
        let report = report_of(layers);
        assert_eq!(report.privileged_paths, paths, "case {at}");
        // The names agree with the older list.
        let names: Vec<_> = paths.iter().map(|p| p.path.display().to_string()).collect();
        assert_eq!(report.stripped_setid, names, "case {at}");
        let (links, others): (Vec<_>, Vec<_>) = report
            .warnings
            .into_iter()
            .partition(|text| text.starts_with(LOWER_TARGET));
        assert_eq!(links.len(), usize::from(!loads), "case {at}");
        assert_eq!(others, Vec::from_iter(unsure.map(warning)), "case {at}");
    }
}

#[test]
fn a_name_replaced_after_a_hard_link_keeps_its_own_mode() {
    // TASK-375. A later layer that writes over the target makes it another file: the link
    // keeps the setuid file, and the new target is plain.
    use tar::EntryType::{Link, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_entries(&[("a", Regular, 0o644, ""), ("b", Link, 0o4755, "a")]);
    let second = tar_entries(&[("a", Regular, 0o644, "")]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
    let report = run(&archive, &tmp.path().join("out")).unwrap();
    assert_eq!(report.stripped_setid, ["/b"]);
}

#[test]
fn a_linked_name_reached_only_through_a_later_symlink_is_not_reported() {
    // TASK-375. `d/a` is a setuid link to `e/a`; a whiteout deletes `d`, and a later
    // symlink `d -> e` makes `/d/a` a path to that file but not a name of it.
    use tar::EntryType::{Link, Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_entries(&[("e/a", Regular, 0o644, ""), ("d/a", Link, 0o4755, "e/a")]);
    let second = tar_entries(&[(".wh.d", Regular, 0o644, "")]);
    let third = tar_entries(&[("d", Symlink, 0o777, "e")]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second), (TAR, &third)]);
    let report = run(&archive, &tmp.path().join("out")).unwrap();
    assert_eq!(report.stripped_setid, ["/e/a"]);
}

// TASK-1004: the names of a hard link are looked up after the last layer, when a file, or a link to
// one, can be where their directory was. `d` had a held-back mode too.
#[test]
fn a_file_replaces_the_directory_of_a_hard_link() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let first = tar_entries(&[
        ("d/", Directory, 0o500, ""),
        ("d/e/", Directory, 0o500, ""),
        ("d/e/f", Regular, 0o644, ""),
        ("d/e/g", Link, 0o4755, "d/e/f"),
        ("h", Link, 0o4755, "d/e/f"),
    ]);
    let new = |name, kind, target| tar_entries(&[(name, kind, 0o644, target)]);
    for (second, file) in [
        (new("d", Regular, "new"), "d"),
        (new("d/e", Regular, "new"), "d/e"),
        (new("d/e", Symlink, "../h"), "h"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
        let dest = tmp.path().join("out");
        let result = run(&archive, &dest);
        let _ = std::fs::set_permissions(
            dest.join("d"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        );
        assert_eq!(result.unwrap().stripped_setid, ["/h"], "{file}");
        assert!(dest.join(file).is_file(), "{file}");
        assert!(!dest.join("d/e/g").exists(), "{file}");
    }
}

#[test]
fn a_failed_unpack_leaves_directories_that_the_owner_can_remove() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_with_modes(&[("d/", Directory, 0o500), ("d/f", Regular, 0o644)]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &first), ("application/x-unknown", b"")]);
    let dest = tmp.path().join("out");
    let err = run(&archive, &dest).unwrap_err();
    let mode = mode_of(&dest.join("d"));
    open_up(&[dest.join("d")]);
    assert!(
        format!("{err:#}").contains("unsupported layer media type"),
        "{err:#}"
    );
    assert_eq!(mode & 0o700, 0o700, "{mode:o}");
}

#[test]
fn a_held_mode_is_dropped_when_its_directory_is_whited_out_or_rewritten() {
    use tar::EntryType::{Directory, Regular};
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_with_modes(&[
        ("gone/", Directory, 0o500),
        ("gone/f", Regular, 0o644),
        ("opened/", Directory, 0o500),
    ]);
    // A whiteout removes `gone`, and a later entry for `opened` gives it owner rwx.
    let second = tar_with_modes(&[(".wh.gone", Regular, 0o644), ("opened/", Directory, 0o750)]);
    let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
    let dest = tmp.path().join("out");
    run(&archive, &dest).unwrap();
    assert!(!dest.join("gone").exists());
    assert_eq!(mode_of(&dest.join("opened")), 0o750);
}

#[test]
fn apply_layer_errors_escape_entry_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("f\x1b[2J"), b"x").unwrap();

    // Our refusal of a `..` entry (raw header: tar's builder rejects `..` itself).
    let escaping = tar_of_raw_names(&[(&format!("../{EVIL}"), b"")]);
    // An entry beneath a regular file, and a whiteout's failed stat of a name past NAME_MAX.
    let blocked = tar_of(&[("f\x1b[2J/g\nforged", b"y")]);
    let long = format!(".wh.\x1b[2Jg\nforged{}", "n".repeat(300));
    let whiteout = tar_of(&[(&long, b"")]);

    for layer in [escaping, blocked, whiteout] {
        assert_escaped(
            &apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err(),
        );
    }
}

#[test]
fn safe_join_refuses_escapes() {
    let dest = Path::new("/tmp/dest");
    assert!(safe_join(dest, Path::new("a/b")).is_some());
    assert!(safe_join(dest, Path::new("../x")).is_none());
    assert!(safe_join(dest, Path::new("/etc/passwd")).is_none());
}

// TASK-352 (F56): files, directories and links count across layers, the parent
// directories an entry's path makes too.
#[test]
fn the_entries_an_image_makes_stop_at_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let near = |left: u64| Applied {
        made: MAX_IMAGE_ENTRIES - left,
        ..Applied::default()
    };
    // Three entries with room for two: refused before the layer changes anything.
    let three = tar_of(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
    let err = apply_layer(Cursor::new(&three), &dest, &mut near(2)).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("more than {MAX_IMAGE_ENTRIES} files")),
        "{err:#}"
    );
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
    let mut applied = near(3);
    apply_layer(Cursor::new(&three), &dest, &mut applied).unwrap();
    assert_eq!(applied.made, MAX_IMAGE_ENTRIES);

    // One entry whose path makes three directories counts four.
    let nested = tar_of(&[("p/q/r/f", b"x")]);
    let err = apply_layer(Cursor::new(&nested), &dest, &mut near(3)).unwrap_err();
    assert!(format!("{err:#}").contains("files, directories"), "{err:#}");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir(&fresh).unwrap();
    apply_layer(Cursor::new(&nested), &fresh, &mut near(4)).unwrap();
}

// TASK-844: 20,000 paths can name 20,000,000 directories, so those that a layer is sure to make
// count before it changes anything. A layer that fits is never refused for them.
#[test]
fn the_directories_a_layer_is_sure_to_make_count_before_it_changes_anything() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    for (layer, sure, made) in [
        // Each directory counts once, with an entry of its own or without.
        (
            &[
                ("a/b/c", Regular, ""),
                ("a/b/d", Regular, ""),
                ("a/x/", Directory, ""),
            ][..],
            5,
            5,
        ),
        // `low` is in the layer below. A file there or at the root is left to the extraction.
        (
            &[
                ("low/f", Regular, ""),
                ("low/new/f", Regular, ""),
                ("g", Regular, ""),
            ],
            2,
            4,
        ),
        // What lies beneath the link does not count, and the rest does.
        (
            &[
                ("l", Symlink, "low"),
                ("l/x/f", Regular, ""),
                ("p/q/r/s", Regular, ""),
            ],
            4,
            7,
        ),
        // `l/z` makes `z` a link to `t`, so `z/q` is `t/q`, and the paths do not count.
        (
            &[
                ("t/q/f", Regular, ""),
                ("l", Symlink, "."),
                ("l/z", Symlink, "t"),
                ("z/q/g", Regular, ""),
            ],
            0,
            6,
        ),
        // `l/a` is a file beneath the link, and what follows it still lies beneath the link.
        (
            &[
                ("l", Symlink, "."),
                ("l/a", Regular, ""),
                ("l/p/q/r/s/t", Regular, ""),
                ("p/q/r/s/u", Regular, ""),
            ],
            5,
            8,
        ),
        // A hard link to the link `s` makes `z` a link too.
        (
            &[
                ("s", Symlink, "t"),
                ("l", Symlink, "."),
                ("l/z", Link, "s"),
                ("z/q/r/g", Regular, ""),
                ("t/q/r/h", Regular, ""),
            ],
            0,
            8,
        ),
        // `l/z` is a file first, and the later entry makes it a link.
        (
            &[
                ("s", Symlink, "t"),
                ("l", Symlink, "."),
                ("l/z", Regular, ""),
                ("l/z", Symlink, "t"),
                ("z/q/r/g", Regular, ""),
                ("t/q/r/h", Regular, ""),
            ],
            0,
            9,
        ),
    ] {
        let tar = tar_shapes(layer);
        let first = layer[0].0;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("low")).unwrap();
        let scan = scan_layer(Cursor::new(&tar)).unwrap();
        let counted = read_paths_two_ways(tmp.path(), &scan, &[])
            .unwrap()
            .sure_to_make;
        assert_eq!(counted, sure, "{first}");
        let near = |left| Applied {
            made: MAX_IMAGE_ENTRIES - left,
            ..Applied::default()
        };
        if sure > layer.len() as u64 {
            apply_layer(Cursor::new(&tar), tmp.path(), &mut near(sure - 1)).unwrap_err();
            assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1, "{first}");
        }
        let mut applied = near(made);
        apply_layer(Cursor::new(&tar), tmp.path(), &mut applied).unwrap();
        assert_eq!(applied.made, MAX_IMAGE_ENTRIES, "{first}");
    }
}

// A directory that whiteouts and entries share counts once against the limit for the whole image, over
// two layers, and one with an entry of its own counts as that entry.
#[test]
fn the_directories_that_whiteouts_and_entries_share_count_as_made() {
    let deep = "a/".repeat(10);
    let file = |path: String| (path, None);
    let dir = |path: String| (path, Some(tar::EntryType::Directory));
    let marker = |p: &str, m: &str| file(format!("{p}/{deep}{m}/.wh.q"));
    // Each with what it makes, and how many of these are for whiteouts alone.
    for (paths, made, alone) in [
        (vec![file(format!("p/{deep}f"))], 12, 0),
        (vec![file(format!("p/{deep}f")), marker("p", "m")], 12, 1),
        (
            vec![
                marker("p", "m"),
                marker("p", "n"),
                file(format!("p/{deep}f")),
            ],
            12,
            2,
        ),
        (
            vec![
                marker("p", "m"),
                dir("p/a/".into()),
                file(format!("p/{deep}f")),
            ],
            12,
            1,
        ),
        (
            vec![dir("p/".into()), marker("p", "m"), dir(format!("p/{deep}"))],
            11,
            1,
        ),
        (
            vec![
                marker("low", "m"),
                dir("low/".into()),
                file(format!("low/{deep}f")),
            ],
            12,
            1,
        ),
        (
            vec![
                file(format!("d/{deep}f")),
                marker("d", "m"),
                file("d/.wh..wh..opq".into()),
            ],
            11,
            1,
        ),
    ] {
        let entries: Vec<_> = paths
            .iter()
            .map(|(p, kind)| (p.as_str(), *kind, 0o755, ""))
            .collect();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("low"), b"low").unwrap();
        std::fs::create_dir(tmp.path().join("d")).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_entries(&entries)),
            tmp.path(),
            &mut applied,
        )
        .unwrap();
        assert_eq!(
            (applied.made, applied.marker_dirs),
            (made, alone),
            "{paths:?}"
        );
        // Over a second layer with the same shape, room for one less is refused before it changes anything.
        let next: Vec<_> = paths
            .iter()
            .map(|(p, kind)| (format!("x/{p}"), *kind))
            .collect();
        let next: Vec<_> = next
            .iter()
            .map(|(p, kind)| (p.as_str(), *kind, 0o755, ""))
            .collect();
        let next = tar_entries(&next);
        let scan = scan_layer(Cursor::new(&next)).unwrap();
        let sure = read_paths_two_ways(tmp.path(), &scan, &scan.markers)
            .unwrap()
            .sure_to_make;
        applied.made = MAX_IMAGE_ENTRIES + 1 - sure;
        apply_layer(Cursor::new(&next), tmp.path(), &mut applied).unwrap_err();
        assert!(!tmp.path().join("x").exists());
        applied.made -= 1;
        apply_layer(Cursor::new(&next), tmp.path(), &mut applied).unwrap();
        assert_eq!(applied.made, MAX_IMAGE_ENTRIES, "{paths:?}");
    }
}

// TASK-516: the check for room before a layer changes anything only reads the count.
#[test]
fn a_layer_refused_for_room_leaves_the_count_as_it_was() {
    let tmp = tempfile::tempdir().unwrap();
    let two = tar_of(&[("a", b"1"), ("b", b"2")]);
    let mut applied = Applied {
        made: MAX_IMAGE_ENTRIES - 1,
        ..Applied::default()
    };
    let err = apply_layer(Cursor::new(&two), tmp.path(), &mut applied).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "the image's layers make more than 4000000 files, directories and links in all; refusing"
    );
    assert_eq!(applied.made, MAX_IMAGE_ENTRIES - 1);
}

// TASK-351 (F55): the setuid/setgid and directory-mode records hold at most
// MAX_RECORD_BYTES of paths.
#[test]
fn the_records_kept_across_layers_stop_at_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let near = |left: u64| Applied {
        recorded: MAX_RECORD_BYTES - left,
        ..Applied::default()
    };
    let setid = tar_with_modes(&[("bin", tar::EntryType::Regular, 0o4755)]);
    let err = apply_layer(Cursor::new(&setid), &dest, &mut near(3)).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!("take more than {MAX_RECORD_BYTES} bytes")),
        "{err:#}"
    );
    apply_layer(Cursor::new(&setid), &dest, &mut near(4)).unwrap();
    let held = tar_with_modes(&[("dir", tar::EntryType::Directory, 0o555)]);
    let err = apply_layer(Cursor::new(&held), &dest, &mut near(3)).unwrap_err();
    assert!(
        format!("{err:#}").contains("restricted directory"),
        "{err:#}"
    );
    apply_layer(Cursor::new(&held), &dest, &mut near(4)).unwrap();
    let kept = tar_with_modes(&[(".wh..wh.plnk/a", tar::EntryType::Regular, 0o644)]);
    apply_layer(Cursor::new(&kept), &dest, &mut near(14)).unwrap_err();
    apply_layer(Cursor::new(&kept), &dest, &mut near(15)).unwrap();
    // The name `q/g`, its directory `q`, and what the record takes beside them.
    let header = || {
        let mut header = raw_name(b"q/g", &pax(&[("comment", "a")]).1);
        header.0.set_entry_type(tar::EntryType::XGlobalHeader);
        Cursor::new(tar_raw(vec![header]))
    };
    let err = apply_layer(header(), &dest, &mut near(HEADER_COST + 3)).unwrap_err();
    assert!(
        format!("{err:#}").contains("PAX global header names"),
        "{err:#}"
    );
    let mut last = near(HEADER_COST + 4);
    apply_layer(header(), &dest, &mut last).unwrap();
    apply_layer(header(), &dest, &mut last).unwrap();
}

// The tree is read before the image's modes can close a directory of it.
#[test]
fn a_closed_directory_does_not_hide_a_header_warning() {
    let mut header = raw_name(b"q/a/g", &pax(&[("comment", "a")]).1);
    header.0.set_entry_type(tar::EntryType::XGlobalHeader);
    let mut closed = owned("q", 0, 0, 0);
    closed.0.set_entry_type(tar::EntryType::Directory);
    let report = report_of(vec![vec![header], vec![closed]]);
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    assert!(report.warnings[0].contains("the directory \"q/a\" for"));
}

// TASK-514: a whiteout's errors name the directory as the user gave it, not its canonical path.
#[test]
fn a_whiteout_error_names_the_target_as_given() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("out/d")).unwrap();
    let given = tmp.path().join("link");
    std::os::unix::fs::symlink("out", &given).unwrap();
    // A name past NAME_MAX, so the stat fails, as root too.
    let name = "n".repeat(300);
    let layer = tar_of(&[(&format!("d/.wh.{name}"), b"")]);
    let err = apply_layer(Cursor::new(&layer), &given, &mut Applied::default()).unwrap_err();
    let shown = given.join("d").join(&name);
    assert_eq!(err.to_string(), format!("stat \"{}\"", shown.display()));
}

// TASK-489: an entry for the root itself is counted and left alone.
#[test]
fn a_root_entry_counts_and_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let layer = tar_with_modes(&[
        ("./", tar::EntryType::Directory, 0o700),
        ("f", tar::EntryType::Regular, 0o644),
    ]);
    let n = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert_eq!(n, 2);
    let mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o755);
    assert!(tmp.path().join("f").exists());
}

// TASK-489: an entry can take the inode number of a linked file that is gone, so writing one
// drops that number's record. An existing directory keeps its inode, which stands in for that.
#[test]
fn an_entry_drops_the_link_record_of_its_inode_number() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("d");
    std::fs::create_dir(&dir).unwrap();
    let id = DirId::of(&rustix::fs::stat(&dir).unwrap());
    let mut applied = Applied::default();
    let linked = Linked {
        setid: None,
        capability: None,
        layer: 1,
    };
    applied.linked.insert(id, linked);
    applied.aufs_files.insert(id);
    let layer = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o755)]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();
    assert!(applied.linked.is_empty() && applied.aufs_files.is_empty());
}

// An entry of `owned` that holds `body`.
fn kept(name: &str, body: &[u8], mode: u32, uid: u64) -> (tar::Header, Vec<u8>) {
    let (mut h, _) = owned(name, mode, uid, 0);
    h.set_size(body.len() as u64);
    (h, body.to_vec())
}

// A hard link to `target` whose entry gives `mode` and `uid`.
fn link_to(name: &str, target: &str, mode: u32, uid: u64) -> (tar::Header, Vec<u8>) {
    let mut e = owned(name, mode, uid, 0);
    e.0.set_entry_type(tar::EntryType::Link);
    e.0.set_link_name(target).unwrap();
    e
}

fn dir(name: &str) -> (tar::Header, Vec<u8>) {
    let mut e = owned(name, 0o700, 0, 0);
    e.0.set_entry_type(tar::EntryType::Directory);
    e
}

// TASK-862: some runtimes make a file of its own from the one kept in the AUFS link directory.
#[test]
fn a_hard_link_that_differs_from_its_aufs_file_refuses_the_layer() {
    const FILE: &str = ".wh..wh.plnk/1.2";
    let first = || kept(FILE, b"first", 0o4755, 0);
    let mut rooted = raw_name(b"/.wh..wh.plnk/1.2", b"second");
    rooted.0.set_mode(0o755);
    for (case, layer) in [
        ("mode", vec![first(), link_to("tool", FILE, 0o755, 0)]),
        ("owner", vec![first(), link_to("tool", FILE, 0o4755, 7)]),
        (
            "text of the link",
            vec![
                first(),
                link_to("tool", "x/.././.wh..wh.plnk//1.2", 0o755, 0),
            ],
        ),
        (
            "a second link",
            vec![
                first(),
                link_to("a", FILE, 0o4755, 0),
                link_to(".wh..wh.plnk/b", FILE, 0o755, 0),
            ],
        ),
        (
            "the last part alone",
            vec![
                first(),
                kept(".wh..wh.plnk/d/1.2", b"second", 0o4755, 0),
                link_to("tool", FILE, 0o4755, 0),
            ],
        ),
        (
            "written again through a link",
            vec![
                first(),
                symlink("z", ".wh..wh.plnk"),
                kept("z/1.2", b"second", 0o4755, 0),
                link_to("tool", FILE, 0o4755, 0),
            ],
        ),
        (
            "a second file of that name before it",
            vec![
                kept(".wh..wh.plnk/d/1.2", b"longer than first", 0o4755, 0),
                first(),
                link_to("tool", FILE, 0o4755, 0),
            ],
        ),
        (
            "written again by a rooted name",
            vec![first(), rooted, link_to("tool", FILE, 0o755, 0)],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_raw(layer);
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("mode and owner of the AUFS file"),
            "{case}: {err:#}"
        );
    }
}

// Each name that such a runtime makes is a file of its own, but here all are one file, and a link to
// any of them sets the mode of all.
#[test]
fn a_hard_link_to_another_name_of_an_aufs_file_is_refused() {
    const FILE: &str = ".wh..wh.plnk/1.2";
    let lower = || {
        vec![
            kept(FILE, b"x", 0o755, 0),
            link_to("a", FILE, 0o755, 0),
            link_to("b", FILE, 0o755, 0),
        ]
    };
    let mut through = owned("z", 0o777, 0, 0);
    through.0.set_entry_type(tar::EntryType::Symlink);
    through.0.set_link_name(".wh..wh.plnk").unwrap();
    let mut one_layer = lower();
    one_layer.push(link_to("c", "a", 0o4755, 0));
    for (case, layers) in [
        ("in one layer", vec![one_layer]),
        (
            "in a later layer",
            vec![lower(), vec![link_to("c", "a", 0o4755, 0)]],
        ),
        (
            "through a link",
            vec![vec![
                kept(FILE, b"x", 0o755, 0),
                through,
                link_to("c", "z/1.2", 0o755, 0),
            ]],
        ),
        (
            "by a rooted name",
            vec![vec![
                kept(FILE, b"x", 0o755, 0),
                link_to("c", "/.wh..wh.plnk/1.2", 0o755, 0),
            ]],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        let mut last = Ok(0);
        for layer in layers {
            last = apply_layer(Cursor::new(&tar_raw(layer)), tmp.path(), &mut applied);
        }
        let err = format!("{:#}", last.unwrap_err());
        assert!(
            err.contains("another name of an AUFS file"),
            "{case}: {err}"
        );
    }
    // A file that replaced one of the names is not that file.
    let report = report_of(vec![
        lower(),
        vec![owned("a", 0o4755, 0, 0), link_to("c", "a", 0o4755, 0)],
    ]);
    assert_eq!(report.stripped_setid, ["/a", "/c"]);
}

#[test]
fn a_layer_with_honest_aufs_entries_unpacks() {
    let empty = || {
        vec![
            dir(".wh..wh.aufs/"),
            dir(".wh..wh.orph/"),
            dir(".wh..wh.plnk/"),
            owned("after", 0o644, 0, 0),
        ]
    };
    assert_eq!(report_of(vec![empty()]).files, 1);
    let mut linked = empty();
    linked.push(kept(".wh..wh.plnk/1.2", b"x", 0o4755, 0));
    linked.push(link_to("bin/a", ".wh..wh.plnk/1.2", 0o4755, 0));
    linked.push(link_to("bin/b", ".wh..wh.plnk/1.2", 0o4755, 0));
    // The last part of a name is that of the kept file, but neither link leads there.
    linked.push(kept("c/1.2", b"y", 0o644, 0));
    linked.push(link_to("c/link", "c/1.2", 0o644, 0));
    let report = report_of(vec![linked]);
    assert_eq!(
        report.stripped_setid,
        ["/.wh..wh.plnk/1.2", "/bin/a", "/bin/b"]
    );
    // Docker keeps no file for a rooted name, so there is none that the link differs from.
    let rooted = raw_name(b"/.wh..wh.plnk/1.2", b"x");
    let link = link_to("tool", ".wh..wh.plnk/1.2", 0o4755, 0);
    assert_eq!(report_of(vec![vec![rooted, link]]).files, 2);
}

fn symlink(name: &str, target: &str) -> (tar::Header, Vec<u8>) {
    let mut e = owned(name, 0o777, 0, 0);
    e.0.set_entry_type(tar::EntryType::Symlink);
    e.0.set_link_name(target).unwrap();
    e
}

fn root_dir(name: &str) -> (tar::Header, Vec<u8>) {
    let mut e = dir(name);
    e.0.set_mode(0o755);
    e
}

// TASK-893: a runtime that leaves out the link puts nothing where it leads.
#[test]
fn a_path_that_leaves_an_aufs_directory_through_a_link_refuses_the_layer() {
    let base = || {
        vec![
            root_dir("x/"),
            owned("x/t", 0o644, 0, 0),
            symlink(".wh..wh.plnk/sub", "/x"),
            symlink(".wh..wh.orph/sub", "../x"),
            symlink(".wh..wh.zz/sub", "/"),
        ]
    };
    let mut rooted = raw_name(b"/.wh..wh.plnk/sub/new", b"");
    rooted.0.set_mode(0o644);
    for (case, last) in [
        ("plnk", vec![owned(".wh..wh.plnk/sub/new", 0o644, 0, 0)]),
        ("orph", vec![owned(".wh..wh.orph/sub/new", 0o644, 0, 0)]),
        ("the root", vec![owned(".wh..wh.zz/sub/new", 0o644, 0, 0)]),
        ("a directory", vec![root_dir(".wh..wh.plnk/sub/new/")]),
        ("rooted", vec![rooted]),
        (
            "a hard link's name",
            vec![link_to(".wh..wh.plnk/sub/new", "x/t", 0o644, 0)],
        ),
        (
            "a hard link's target",
            vec![link_to("new", ".wh..wh.orph/sub/t", 0o644, 0)],
        ),
        // These come back to an AUFS directory, but would make directories outside on the way.
        (
            "past a new directory",
            vec![
                symlink(".wh..wh.plnk/way", "../new/../.wh..wh.orph"),
                owned(".wh..wh.plnk/way/f", 0o644, 0, 0),
            ],
        ),
        (
            "past new directories from the root",
            vec![
                symlink(".wh..wh.plnk/way", "/x/new/deeper/../../../.wh..wh.plnk"),
                owned(".wh..wh.plnk/way/f", 0o644, 0, 0),
            ],
        ),
        (
            "past a new directory in one that exists",
            vec![
                symlink(".wh..wh.plnk/way", "../x/new/../../.wh..wh.plnk/d"),
                owned(".wh..wh.plnk/way/f", 0o644, 0, 0),
            ],
        ),
        (
            "through a link outside",
            vec![
                symlink("z", ".wh..wh.plnk/sub"),
                owned("z/new", 0o644, 0, 0),
            ],
        ),
    ] {
        // The link in the same layer, and for a hard link's target also in a lower one.
        let mut layers = vec![vec![[base(), last.clone()].concat()]];
        if case == "a hard link's target" {
            layers.push(vec![base(), last]);
        }
        for layers in layers {
            let tmp = tempfile::tempdir().unwrap();
            let mut applied = Applied::default();
            let mut result = Ok(0);
            for layer in layers {
                result = apply_layer(Cursor::new(&tar_raw(layer)), tmp.path(), &mut applied);
            }
            let err = format!("{:#}", result.unwrap_err());
            assert!(
                err.contains("leaves an AUFS directory through the link"),
                "{case}: {err}"
            );
            for path in ["new", "x/new"] {
                assert!(!tmp.path().join(path).exists(), "{case}: {path}");
            }
        }
    }
}

// TASK-893: only the path of an entry is refused. After the last layer, unpack looks up the names of
// each hard link again, and one can lead outside by then, through a link of a later layer.
#[test]
fn a_later_link_out_of_an_aufs_directory_does_not_refuse_the_names_of_a_hard_link() {
    const FILE: &str = ".wh..wh.plnk/d/1.2";
    let report = report_of(vec![
        vec![
            root_dir("x/"),
            kept(FILE, b"x", 0o4755, 0),
            link_to("tool", FILE, 0o4755, 0),
        ],
        vec![symlink(".wh..wh.plnk/d", "../x")],
    ]);
    assert_eq!(report.files, 4);
    assert_eq!(report.stripped_setid, ["/tool"]);
}

fn with_origin(origin: &str, entry: (tar::Header, Vec<u8>)) -> Vec<(tar::Header, Vec<u8>)> {
    vec![
        pax(&[("SCHILY.xattr.user.fuseoverlayfs.origin", origin)]),
        entry,
    ]
}

fn one_file(name: &str) -> (tar::Header, Vec<u8>) {
    owned(name, 0o644, 0, 0)
}

fn warns_of_origin(image: &str, origin: &str) -> String {
    format!(
        "some container runtimes can show other files than the unpacked tree holds: the attribute \
         user.fuseoverlayfs.origin of \"{image}\" names \"{origin}\""
    )
}

// TASK-997, as measured with fuse-overlayfs 1.1.2 to 1.18: its origin acts only if it names another
// file that the image still has.
#[test]
fn an_origin_that_names_another_path_of_the_image_gets_one_warning() {
    let (with, one) = (with_origin, one_file);
    let low = || {
        vec![
            one("x"),
            one("y"),
            dir("a/"),
            one("a/f"),
            dir("b/"),
            one("b/f"),
        ]
    };
    let warnings = |upper: Vec<_>| {
        let mut warnings = report_of(vec![low(), upper]).warnings;
        // An entry in a closed directory that the layer does not list gets this warning too.
        warnings.retain(|warning| !warning.contains(" reset the mode "));
        warnings
    };
    let warns = warns_of_origin;
    for (origin, entry, image) in [
        ("y", one("x"), "/x"),
        ("./y\0", one("x"), "/x"),
        ("b/f", one("a/f"), "/a/f"),
        ("b", dir("a/"), "/a"),
        ("y", dir("a/"), "/a"),
        (".", dir("a/"), "/a"),
        ("../y", one("x"), "/x"),
        ("/y", one("x"), "/x"),
    ] {
        // `/y` can be a path of the image or of the host, so it is read as one of the image.
        let shown = origin.trim_end_matches('\0');
        assert_eq!(
            warnings(with(origin, entry)),
            [warns(image, shown)],
            "{origin:?}"
        );
    }
    // Its own path, one that the image lacks, none, and a symlink, which can have no such attribute.
    for (origin, entry) in [
        ("x", one("x")),
        ("./a/", dir("a/")),
        ("gone", one("x")),
        ("x/gone", one("x")),
        ("", one("x")),
        ("y", symlink("x", "y")),
    ] {
        assert_eq!(warnings(with(origin, entry)), [""; 0], "{origin:?}");
    }
    assert_eq!(warnings(with(&"y/".repeat(3000), one("x"))), [""; 0]);
    // A renamed file leaves a whiteout.
    let mut renamed = with("x", one("new"));
    renamed.push(one(".wh.x"));
    assert_eq!(warnings(renamed), [""; 0]);
    // One line for the image, and none once a later layer replaced or removed the entry.
    let both = [with("y", one("x")), with("b", dir("a/"))].concat();
    assert_eq!(warnings(both.clone()), [warns("/a", "b")]);
    let after = |later| report_of(vec![low(), both.clone(), later]).warnings;
    assert_eq!(after(vec![one("x"), one(".wh.a")]), [""; 0]);
    assert_eq!(after(vec![one("x"), dir("a/")]), [""; 0]);
    // An entry with its own path as origin leads on to the one below it.
    let own = |name, entry, other| after([with(name, entry), vec![other]].concat());
    assert_eq!(own("a", dir("a/"), one("x")), [warns("/a", "b")]);
    assert_eq!(own("x", one("x"), dir("a/")), [warns("/x", "y")]);
}

// Each case as measured with fuse-overlayfs 1.4.0 to 1.18: an origin belongs to the file, so to each
// hard link of it.
#[test]
fn an_origin_counts_for_every_hard_link_of_its_file() {
    let (with, one, warns) = (with_origin, one_file, warns_of_origin);
    let link = |name: &str, to: &str| link_to(name, to, 0o644, 0);
    let warnings = |upper: Vec<Vec<_>>| {
        let low = vec![one("x"), one("y"), one("l"), link("m", "l")];
        report_of([vec![low], upper].concat()).warnings
    };
    let by_link = [vec![one("x")], with("y", link("n", "x"))].concat();
    let by_file = [with("y", one("x")), vec![link("n", "x")]].concat();
    assert_eq!(warnings(vec![by_link.clone()]), [warns("/n", "y")]);
    // The name whose entry had the origin is replaced or removed. The file has another one.
    let replaced = [by_link.clone(), vec![symlink("n", "y")]].concat();
    // Besides, that layer holds `n` twice, which gets a warning of its own.
    assert_eq!(warnings(vec![replaced])[..1], [warns("/x", "y")]);
    let gone = vec![one(".wh.n")];
    assert_eq!(warnings(vec![by_link, gone]), [warns("/x", "y")]);
    assert_eq!(
        warnings(vec![by_file.clone(), vec![one("x")]]),
        [warns("/n", "y")]
    );
    let both_gone = vec![one(".wh.n"), one("x")];
    assert_eq!(warnings(vec![by_file, both_gone]), [""; 0]);
    // It names the file itself, by whichever name.
    let own = |of_file, of_link| [with(of_file, one("a")), with(of_link, link("c", "a"))].concat();
    assert_eq!(warnings(vec![own("a", "a")]), [""; 0]);
    assert_eq!(warnings(vec![own("c", "c")]), [""; 0]);
    let quiet_link = [with("a", one("a")), vec![link("c", "a")]].concat();
    assert_eq!(warnings(vec![quiet_link]), [""; 0]);
    // A symlink has no such attribute, by a hard link neither.
    let to_link = [vec![symlink("s", "x")], with("y", link("t", "s"))].concat();
    assert_eq!(warnings(vec![to_link]), [""; 0]);
    // The path that it names is gone, but the file there has another name, or none.
    let gone = |origin, whiteouts: &[&str]| {
        let whiteouts = whiteouts.iter().map(|name| one(name)).collect();
        warnings(vec![with(origin, one("x")), whiteouts])
    };
    assert_eq!(gone("l", &[".wh.l"]), [warns("/x", "l")]);
    assert_eq!(gone("l", &[".wh.l", ".wh.m"]), [""; 0]);
    assert_eq!(gone("y", &[".wh.y"]), [""; 0]);
    // The file is the one that has the origin.
    let pair = [with("d", one("d")), with("d", link("c", "d"))].concat();
    assert_eq!(warnings(vec![pair, vec![one(".wh.d")]]), [""; 0]);
}

// TASK-1186. The five shapes of docs/inspect.md, then layers without the warning. An origin gets one that
// starts the same way.
#[test]
fn the_report_tells_of_a_whiteout_that_runtimes_read_in_different_ways() {
    let one = one_file;
    let low = || vec![dir("d/"), one("d/f"), one("low")];
    let opaque = || one("d/.wh..wh..opq");
    let deleted = || vec![one(".wh.d"), one("d/n/.wh.q")];
    let mut wrong = Vec::new();
    for (upper, ambiguous) in [
        (vec![vec![one("d/i/f"), opaque()]], true),
        (
            vec![vec![symlink("z", "d"), one("z/f"), one("d/.wh.f")]],
            true,
        ),
        (vec![vec![one("d/n/.wh.q"), opaque()]], true),
        (vec![vec![one("low/.wh..wh..opq")]], true),
        (vec![deleted()], true),
        // A later layer does not take it back.
        (vec![deleted(), vec![one("x")]], true),
        (vec![deleted(), vec![one(".wh.d")]], true),
        (vec![vec![one("x")]], false),
        (vec![vec![opaque(), one("d/i/f"), one(".wh.low")]], false),
        (vec![with_origin("low", one("d/f"))], false),
        // A path that repeats.
        (vec![vec![one("x"), one("x")]], false),
    ] {
        let report = report_of([vec![low()], upper].concat());
        let about = "can show other files than the unpacked tree holds: the ";
        let whiteout = |text: &str| text.starts_with("whiteout ") || text.starts_with("opaque ");
        let warned = report
            .warnings
            .iter()
            .any(|w| w.split_once(about).is_some_and(|(_, text)| whiteout(text)));
        if (warned, report.whiteouts_ambiguous) != (ambiguous, ambiguous) {
            wrong.push((ambiguous, report));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Origins past the limit of the record get one line that names none, unless one in it acts.
#[test]
fn more_origins_than_the_record_holds_get_one_line() {
    let long = format!("gone/{}", "o/".repeat(1900));
    let mut layer: Vec<_> = (0..1200)
        .flat_map(|i| with_origin(&long, one_file(&format!("f{i}"))))
        .collect();
    layer.extend(with_origin(
        &format!("{}y", "./".repeat(1950)),
        one_file("x"),
    ));
    let warnings = |layer| report_of(vec![vec![one_file("y"), one_file("z")], layer]).warnings;
    assert_eq!(
        warnings(layer.clone()),
        [
            "some container runtimes can show other files than the unpacked tree holds: the image has \
             more user.fuseoverlayfs.origin attributes than unpack can check"
        ]
    );
    let first = with_origin("z", one_file("w"));
    assert_eq!(
        warnings([first, layer].concat()),
        [warns_of_origin("/w", "z")]
    );
}

// Past its limit the record takes no more, and nothing fails.
#[test]
fn the_record_of_origins_has_a_limit() {
    let mut applied = Applied::default();
    let long = PathBuf::from("o".repeat(4000));
    for i in 0..2000 {
        applied.mark_origin(Path::new(&format!("/{i}")), Some(long.clone()));
    }
    assert!(applied.origin_bytes <= MAX_ORIGIN_BYTES);
    assert!((1000..1100).contains(&applied.origins.len()));
}

const LEFT_OUT: &str =
    "some container runtimes leave out whatever lies under these directories of the old AUFS storage: ";

// The shapes that AUFS wrote, a hard-linked symlink and a deleted directory that was still open too.
#[test]
fn files_left_in_aufs_directories_get_one_warning() {
    let layer = || {
        vec![
            owned(".wh..wh.aufs", 0o444, 0, 0),
            dir(".wh..wh.orph/"),
            dir(".wh..wh.plnk/"),
            owned("a", 0o644, 0, 0),
        ]
    };
    assert_eq!(report_of(vec![layer(), layer()]).warnings, [""; 0]);
    let mut left = layer();
    left.extend([
        kept(".wh..wh.plnk/1.2", b"x", 0o755, 0),
        link_to("b", ".wh..wh.plnk/1.2", 0o755, 0),
        symlink(".wh..wh.plnk/3.4", "b"),
        link_to("c", ".wh..wh.plnk/3.4", 0o777, 0),
        root_dir(".wh..wh.orph/5.6/"),
        owned(".wh..wh.orph/5.6/f", 0o644, 0, 0),
        symlink(".wh..wh.orph/5.6/l", "/etc"),
        // Links that stay inside, or lead from one of these directories into another.
        symlink(".wh..wh.orph/in", "5.6"),
        owned(".wh..wh.orph/in/g", 0o644, 0, 0),
        symlink(".wh..wh.plnk/over", "../.wh..wh.orph/new"),
        owned(".wh..wh.plnk/over/h", 0o644, 0, 0),
    ]);
    let both = format!("{LEFT_OUT}\".wh..wh.orph\", \".wh..wh.plnk\"");
    assert_eq!(report_of(vec![layer(), left.clone()]).warnings, [both]);
    // A later layer took one of the two away.
    let gone = vec![owned(".wh..wh..wh.orph", 0o644, 0, 0)];
    let one = format!("{LEFT_OUT}\".wh..wh.plnk\"");
    assert_eq!(report_of(vec![left.clone(), gone]).warnings, [one]);
    let gone = vec![
        owned(".wh..wh..wh.orph", 0o644, 0, 0),
        owned(".wh..wh..wh.plnk", 0o644, 0, 0),
    ];
    assert_eq!(report_of(vec![left, gone]).warnings, [""; 0]);
}

#[test]
fn the_warning_about_aufs_directories_is_bounded_and_escaped() {
    let mut layer: Vec<_> = (0..500)
        .map(|n| owned(&format!(".wh..wh.{n:03}/f"), 0o644, 0, 0))
        .collect();
    layer.extend((0..500).map(|n| owned(&format!(".wh..wh.\n/{n}"), 0o644, 0, 0)));
    let first = r#"".wh..wh.\n", ".wh..wh.000", ".wh..wh.001" and 498 more"#;
    assert_eq!(
        report_of(vec![layer]).warnings,
        [format!("{LEFT_OUT}{first}")]
    );
}

#[test]
fn a_file_in_the_target_is_no_aufs_directory() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".wh..wh.aufs"), b"").unwrap();
    assert_eq!(aufs_warning(tmp.path()), None);
}

#[test]
fn a_target_that_cannot_be_listed_still_gets_the_aufs_warning() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        aufs_warning(&tmp.path().join("absent")),
        Some(format!("{LEFT_OUT}\".wh..wh.*\""))
    );
}

// A device or FIFO entry, with the bytes of its number fields.
fn node(
    name: &str,
    kind: tar::EntryType,
    major: [u8; 8],
    minor: [u8; 8],
) -> (tar::Header, Vec<u8>) {
    let mut e = owned(name, 0o666, 0, 0);
    e.0.set_entry_type(kind);
    let ustar = e.0.as_ustar_mut().unwrap();
    ustar.dev_major = major;
    ustar.dev_minor = minor;
    e
}

const ZERO: [u8; 8] = *b"0000000\0";

// TASK-863: overlay storage reads such a device as a whiteout. Go reads a blank or base-256 field
// too, and the kernel keeps 12 bits of the major number and 20 of the minor.
#[test]
fn a_character_device_with_the_number_zero_refuses_the_layer() {
    use tar::EntryType::Char;
    for (major, minor) in [
        (ZERO, ZERO),
        ([0; 8], *b"       \0"),
        (*b"\x80\0\0\0\0\0\0\0", ZERO),
        (*b"0010000\0", ZERO),
        (ZERO, *b"4000000\0"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a"), b"lower").unwrap();
        let layer = tar_raw(vec![
            owned("first", 0o644, 0, 0),
            node("a", Char, major, minor),
        ]);
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("refusing entry \"a\" in a layer: a character device"),
            "{major:?} {minor:?}: {err:#}"
        );
        assert_eq!(std::fs::read(tmp.path().join("a")).unwrap(), b"lower");
        assert!(!tmp.path().join("first").exists());
    }
}

#[test]
fn each_device_and_fifo_of_the_final_image_gets_a_warning() {
    use tar::EntryType::{Block, Char, Fifo};
    let null = |name| node(name, Char, *b"0000001\0", *b"0000003\0");
    let report = report_of(vec![
        vec![
            null("dev/null"),
            node("dev/console", Char, *b"0000005\0", *b"0000001\0"),
            node("dev/sda", Block, *b"0000010\0", ZERO),
            node("dev/zero-block", Block, ZERO, ZERO),
            node("dev/odd", Char, *b"x\0\0\0\0\0\0\0", ZERO),
            node("run/pipe", Fifo, ZERO, ZERO),
            link_to("run/link", "run/pipe", 0o666, 0),
            null("replaced"),
            null("deleted"),
            null("gone/null"),
            null("cleared/null"),
        ],
        // The same device again is one warning, and what a later layer takes away is none.
        vec![
            null("dev/null"),
            owned("replaced", 0o644, 0, 0),
            owned(".wh.deleted", 0o644, 0, 0),
            owned("gone", 0o644, 0, 0),
            owned("cleared/.wh..wh..opq", 0o644, 0, 0),
        ],
    ]);
    let wrote =
        |path, what| format!("wrote an empty file at \"{path}\", which is a {what} in the image");
    assert_eq!(
        report.warnings,
        [
            wrote("/dev/console", "character device 5:1"),
            wrote("/dev/null", "character device 1:3"),
            wrote("/dev/odd", "character device"),
            wrote("/dev/sda", "block device 8:0"),
            wrote("/dev/zero-block", "block device 0:0"),
            wrote("/run/link", "FIFO"),
            wrote("/run/pipe", "FIFO"),
        ]
    );
}

const CAPABILITY: &str = "SCHILY.xattr.security.capability";

// A version 2 value with the low half of the permitted set, in effect.
fn permits(permitted: u32) -> Vec<u8> {
    let words = [0x0200_0001, permitted, 0, 0, 0];
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

// An entry with a capability attribute of `value`.
fn capable(value: &[u8], entry: (tar::Header, Vec<u8>)) -> Vec<(tar::Header, Vec<u8>)> {
    vec![pax_bytes(&[(CAPABILITY, value)]), entry]
}

fn link_as(target: &str, name: &str, kind: tar::EntryType) -> (tar::Header, Vec<u8>) {
    let mut link = file(name, b"");
    link.0.set_entry_type(kind);
    link.0.set_link_name(target).unwrap();
    link
}

const LOWER_TARGET: &str =
    "overlay storage, as Docker and podman normally use it, cannot load a layer of \
                            the image: its hard link ";

// The path and the permitted set of each file with capabilities that `layers` leave.
fn capabilities_of(layers: Vec<Vec<(tar::Header, Vec<u8>)>>) -> Vec<(String, u64)> {
    let mut report = report_of(layers);
    report
        .warnings
        .retain(|text| !text.starts_with(LOWER_TARGET));
    assert_eq!(report.warnings, [""; 0]);
    assert!(report.file_capabilities_complete);
    let files = report.file_capabilities.into_iter();
    files
        .map(|file| (file.path.display().to_string(), file.permitted))
        .collect()
}

#[test]
fn the_report_gives_the_file_capabilities_of_the_final_image() {
    let with = |bits, name| capable(&permits(bits), file(name, b"x"));
    let has = |path: &str, bits| (path.to_owned(), bits);
    let report = report_of(vec![with(1 << 13, "ping")]);
    assert_eq!(
        report.file_capabilities,
        [FileCapabilities {
            path: "/ping".into(),
            permitted: 1 << 13,
            inheritable: 0,
            effective: true,
            root_id: None,
        }]
    );
    assert_eq!(report.privileged_paths, []);
    assert_eq!(capabilities_of(vec![vec![file("plain", b"x")]]), []);

    let first = || [with(1, "a"), with(2, "d/b"), with(4, "d/e/c")].concat();
    assert_eq!(
        capabilities_of(vec![first()]),
        [has("/a", 1), has("/d/b", 2), has("/d/e/c", 4)]
    );
    for (second, left) in [
        // Replaced, with other capabilities, with none, and by a directory or link.
        (
            with(8, "a"),
            vec![has("/a", 8), has("/d/b", 2), has("/d/e/c", 4)],
        ),
        (
            vec![file("a", b"y")],
            vec![has("/d/b", 2), has("/d/e/c", 4)],
        ),
        (vec![dir("a")], vec![has("/d/b", 2), has("/d/e/c", 4)]),
        (
            vec![link_as("a", "d", tar::EntryType::Symlink)],
            vec![has("/a", 1)],
        ),
        // A directory entry keeps what is in the directory.
        (
            vec![dir("d")],
            vec![has("/a", 1), has("/d/b", 2), has("/d/e/c", 4)],
        ),
        (
            vec![file(".wh.a", b"")],
            vec![has("/d/b", 2), has("/d/e/c", 4)],
        ),
        (vec![file(".wh.d", b"")], vec![has("/a", 1)]),
        (vec![file("d/.wh..wh..opq", b"")], vec![has("/a", 1)]),
    ] {
        let name = second[0].0.path().unwrap().into_owned();
        assert_eq!(capabilities_of(vec![first(), second]), left, "{name:?}");
    }
}

#[test]
fn only_a_regular_file_has_file_capabilities() {
    let one = permits(1);
    let mut fifo = file("fifo", b"");
    fifo.0.set_entry_type(tar::EntryType::Fifo);
    let symlink = link_as("dir", "sym", tar::EntryType::Symlink);
    let hard = |target, name| capable(&one, link_as(target, name, tar::EntryType::Link));
    let entries = [dir("dir"), fifo, symlink].map(|entry| capable(&one, entry));
    let layer = [entries.concat(), hard("sym", "hard"), hard("fifo", "pipe")].concat();
    assert_eq!(report_of(vec![layer]).file_capabilities, []);
}

// As measured with Docker 29: it sets the owner through each link, for which the kernel drops the
// capabilities of the file, and then sets those of the link's entry.
#[test]
fn a_hard_link_entry_gives_its_capabilities_to_every_name_of_the_file() {
    let link = |target, name| link_as(target, name, tar::EntryType::Link);
    let first = capable(&permits(1), file("a", b"x"));
    let has = |path: &str, bits| (path.to_owned(), bits);
    let both = |bits| vec![has("/a", bits), has("/b", bits)];
    let set = capable(&permits(2), link("a", "b"));
    for (then, left) in [
        (vec![link("a", "b")], vec![]),
        (set.clone(), both(2)),
        ([set.clone(), vec![link("b", "c")]].concat(), vec![]),
    ] {
        assert_eq!(capabilities_of(vec![[first.clone(), then].concat()]), left);
    }
    // A name that goes leaves the file as it is, and one that is replaced is another file.
    for (last, left) in [
        (file(".wh.b", b""), has("/a", 2)),
        (file("a", b"y"), has("/b", 2)),
    ] {
        let layers = vec![first.clone(), set.clone(), vec![last]];
        assert_eq!(capabilities_of(layers), [left]);
    }
}

#[test]
fn file_capabilities_come_from_the_record_that_a_runtime_reads() {
    let mut global = pax_bytes(&[(CAPABILITY, &permits(1))]);
    global.0.set_entry_type(tar::EntryType::XGlobalHeader);
    let layer = vec![
        // Go applies no record of a global header.
        global,
        file("global", b""),
        pax_bytes(&[("LIBARCHIVE.xattr.security.capability", &permits(1))]),
        file("other", b""),
        pax_bytes(&[(CAPABILITY, &permits(1)), (CAPABILITY, &permits(2))]),
        file("twice", b""),
        // CAP_DAC_OVERRIDE and CAP_FOWNER are a newline.
        pax_bytes(&[(CAPABILITY, &permits(0x0a))]),
        file("newline", b""),
    ];
    assert_eq!(
        capabilities_of(vec![layer]),
        [("/newline".to_owned(), 0x0a), ("/twice".to_owned(), 2)]
    );
}

#[test]
fn a_capability_value_that_does_not_decode_warns() {
    let bad = |name: &str| capable(&permits(1)[..19], file(name, b"x"));
    let mut layer = [bad(EVIL), bad("gone"), bad("later")].concat();
    layer.extend(capable(&permits(1), file("good", b"x")));
    let last = vec![file(".wh.gone", b""), file("later", b"x")];
    let warning = |more| {
        format!(
            "unpack cannot decode the file capabilities (security.capability) of \
             \"/evil\\nerror: forged\\u{{1b}}[2J\"{more}, so the report lacks them"
        )
    };
    let report = report_of(vec![layer.clone()]);
    assert_eq!(report.warnings, [warning(" and 2 more")]);
    assert!(!report.file_capabilities_complete);
    let report = report_of(vec![layer, last]);
    assert_eq!(report.warnings, [warning("")]);
    assert_eq!(report.file_capabilities.len(), 1);
    assert!(!report.file_capabilities_complete);
    // Only the final image counts.
    for last in ["bad", ".wh.bad"] {
        let layers = vec![bad("bad"), vec![file(last, b"")]];
        assert_eq!(capabilities_of(layers), [], "{last}");
    }
}

// Past its limit the record takes no more, and nothing fails.
#[test]
fn the_record_of_file_capabilities_has_a_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = [
        capable(&permits(3), file("f", b"x")),
        vec![link_as("f", "g", tar::EntryType::Link)],
        capable(&permits(3), file("h", b"x")),
    ]
    .concat();
    let cost = 2 + CAPABILITY_COST + 2 * CAPABILITY_NAME_COST;
    for (left, held) in [(cost - 1, 0), (cost, 1), (2 * cost, 2)] {
        let mut applied = Applied {
            capability_bytes: MAX_RECORD_BYTES - left,
            ..Applied::default()
        };
        apply_layer(
            Cursor::new(tar_raw(layer.clone())),
            tmp.path(),
            &mut applied,
        )
        .unwrap();
        assert_eq!(applied.capabilities.len(), held, "{left}");
        let warned: Vec<_> = applied.capability_warnings().collect();
        let lost =
            "the image has more file capabilities than unpack can record, so the report lacks some";
        assert_eq!(warned, vec![lost; usize::from(held < 2)], "{left}");
        // This record leaves the ones that exit 1 as they were.
        assert_eq!(applied.recorded, 4);
        assert_eq!(applied.capabilities_complete(), held == 2, "{left}");
        // Files that go make room again, but what was left out stays unknown.
        let gone = [".wh.f", ".wh.g", "h"].map(|name| file(name, b""));
        apply_layer(Cursor::new(tar_raw(gone.into())), tmp.path(), &mut applied).unwrap();
        settle_links(tmp.path(), &mut applied).unwrap();
        assert!(applied.capabilities.is_empty(), "{left}");
        assert_eq!(applied.capability_bytes, MAX_RECORD_BYTES - left);
        assert_eq!(applied.capabilities_complete(), held == 2, "{left}");
    }
}

// The capabilities of each file that `layers` leave, when runtimes can disagree about `file`.
fn unsure_capabilities(layers: Vec<Vec<(tar::Header, Vec<u8>)>>, file: &str) -> Vec<String> {
    let report = report_of(layers);
    let warning = format!(
        "container runtimes can disagree about the file capabilities of \"{file}\" or of another name \
         of that file, so the report can be wrong about them"
    );
    assert!(report.warnings.contains(&warning), "{:?}", report.warnings);
    assert!(!report.file_capabilities_complete);
    let files = report.file_capabilities.into_iter();
    files.map(|file| file.path.display().to_string()).collect()
}

// Docker's code for storage without overlay gives the link the attributes of the kept file, and
// containerd those of the link's entry.
#[test]
fn a_link_with_other_capabilities_than_its_aufs_file_leaves_the_list_unsure() {
    const FILE: &str = ".wh..wh.plnk/1.2";
    let kept = || kept(FILE, b"x", 0o755, 0);
    let link = |name| link_to(name, FILE, 0o755, 0);
    let has = |entry| capable(&permits(1 << 21), entry);
    let only_kept = [has(kept()), vec![link("tool")]].concat();
    assert_eq!(
        unsure_capabilities(vec![only_kept.clone()], "/tool"),
        [""; 0]
    );
    let only_link = [vec![kept()], has(link("tool"))].concat();
    assert_eq!(
        unsure_capabilities(vec![only_link], "/tool"),
        ["/.wh..wh.plnk/1.2", "/tool"]
    );
    // The first of two is named, also if it goes.
    let both = [only_kept, vec![link("two")]].concat();
    let gone = vec![file(".wh.tool", b"")];
    assert_eq!(unsure_capabilities(vec![both, gone], "/tool"), [""; 0]);
    // An honest layer.
    let report = report_of(vec![[has(kept()), has(link("tool"))].concat()]);
    assert_eq!(report.file_capabilities.len(), 2);
    assert!(report.file_capabilities_complete);
}

#[test]
fn a_link_that_changes_the_capabilities_of_a_lower_name_leaves_the_list_unsure() {
    let link = |target, name| link_as(target, name, tar::EntryType::Link);
    let has = |entry| capable(&permits(1), entry);
    let two = || [has(file("a", b"x")), has(link("a", "c"))].concat();
    assert_eq!(
        unsure_capabilities(vec![two(), vec![link("a", "b")]], "/b"),
        [""; 0]
    );
    let plain = vec![file("a", b"x"), link("a", "c")];
    assert_eq!(
        unsure_capabilities(vec![plain, has(link("a", "b"))], "/b"),
        ["/a", "/b", "/c"]
    );
    // After a link that changes nothing.
    let last = [has(link("a", "b")), vec![link("a", "d")]].concat();
    assert_eq!(unsure_capabilities(vec![two(), last], "/d"), [""; 0]);
    // `capabilities_of` wants a complete list: nothing changes, no other name, and all in one layer.
    for (layers, files) in [
        (vec![two(), has(link("a", "b"))], 3),
        (vec![has(file("a", b"x")), vec![link("a", "b")]], 0),
        (vec![[two(), vec![link("a", "b")]].concat()], 0),
    ] {
        assert_eq!(capabilities_of(layers).len(), files);
    }
}

// An empty entry with the raw bytes `mode` as its mode field.
fn blank_mode(
    name: &str,
    kind: tar::EntryType,
    target: &str,
    mode: [u8; 8],
) -> (tar::Header, Vec<u8>) {
    let (mut entry, body) = file(name, b"");
    entry.set_entry_type(kind);
    entry.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
    entry.as_old_mut().mode = mode;
    (entry, body)
}

// Applies `entries` after a whiteout of the lower file `keep`, with the lower file `low` and the
// lower link `sym` to it. Gives the error, if any, and whether `keep` is still there.
fn over_lower_files(entries: Vec<(tar::Header, Vec<u8>)>) -> (Option<String>, bool) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("keep"), b"x").unwrap();
    std::fs::write(tmp.path().join("low"), b"x").unwrap();
    std::os::unix::fs::symlink("low", tmp.path().join("sym")).unwrap();
    let mut layer = vec![file(".wh.keep", b"")];
    layer.extend(entries);
    let layer = raw_layer(layer);
    let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
    let err = done.err().map(|err| format!("{err:#}"));
    (err, tmp.path().join("keep").exists())
}

// TASK-1095. Docker and podman read a blank mode as 0 and set it on the file. A user who is not root
// cannot open such a file, and later layers still link, replace and delete it.
#[test]
fn a_hard_link_with_a_blank_mode_gives_its_file_mode_0() {
    use tar::EntryType::{Link, Regular};
    for mode in [[0; 8], [b' '; 8], *b"\x000000000"] {
        let tmp = tempfile::tempdir().unwrap();
        let link = |name, target| blank_mode(name, Link, target, mode);
        let first = tar_entries(&[("keep", Regular, 0o644, ""), ("low", Regular, 0o4755, "")]);
        let second = tar_raw(vec![
            file(".wh.keep", b""),
            file("f", b"F"),
            link("h", "f"),
            link("l", "low"),
            file("g", b"G"),
            link("i", "g"),
            file("gone", b""),
            link("j", "gone"),
        ]);
        let third = tar_entries(&[
            ("again", Link, 0o4711, "h"),
            ("i", Regular, 0o600, "new"),
            (".wh.gone", Regular, 0o644, ""),
        ]);
        let layers = [(TAR, &first[..]), (TAR, &second), (TAR, &third)];
        let report = run(
            &archive_of_layers(tmp.path(), &layers),
            &tmp.path().join("out"),
        )
        .unwrap();
        let out = tmp.path().join("out");
        for (name, wanted) in [
            ("f", 0o711),
            ("h", 0o711),
            ("again", 0o711),
            ("low", 0),
            ("l", 0),
            ("g", 0),
            ("i", 0o600),
            ("j", 0),
        ] {
            assert_eq!(mode_of(&out.join(name)), wanted, "{name}");
        }
        assert!(!out.join("keep").exists() && !out.join("gone").exists());
        // The link took the setuid bit of `low`, and the last link gave its file one.
        assert_eq!(report.stripped_setid, ["/again", "/f", "/h"]);
        let privileged: Vec<_> = report.privileged_paths.iter().map(|p| &p.path).collect();
        assert_eq!(privileged, ["/again", "/f", "/h"]);
    }
}

// TASK-1098. No tested Docker or podman loads such a layer.
#[test]
fn an_entry_of_a_type_that_runtimes_refuse_gets_a_warning_and_its_records() {
    let typed = |kind: u8, name: &str, mode| {
        let mut entry = owned(name, mode, 7, 8);
        entry.0.set_entry_type(tar::EntryType::new(kind));
        entry
    };
    let warning = |name: &str, kind: &str| {
        format!(
            "Docker and podman refuse a layer of the image: its entry \"{name}\" has the tar type \
             \"{kind}\", which they do not unpack. This is deprecated, and 3.0 will refuse the layer. \
             Build the image again without that entry"
        )
    };
    for (kind, text) in [(b'7', "7"), (b'V', "V"), (b'"', "\\\""), (0xff, "\\xff")] {
        let report = report_of(vec![vec![typed(kind, "a", 0o644)]]);
        assert_eq!(report.warnings, [warning("a", text)]);
        assert_eq!((report.files, report.privileged_paths.len()), (1, 0));
        // The first of several is named, also if a later layer takes it away.
        let layers = vec![
            [
                vec![typed(kind, "s", 0o4755)],
                capable(&permits(1), typed(kind, "c", 0o755)),
            ]
            .concat(),
            vec![typed(b'7', "d", 0o755), file(".wh.s", b"")],
        ];
        let report = report_of(layers.clone());
        assert_eq!(report.warnings, [warning("s", text)]);
        assert!(report.file_capabilities_complete);
        let files: Vec<_> = report
            .file_capabilities
            .iter()
            .map(|f| (&f.path, f.permitted))
            .collect();
        assert_eq!(files, [(&PathBuf::from("/c"), 1)], "{text}");
        let report = report_of(layers[..1].to_vec());
        assert_eq!(
            report.privileged_paths,
            [privileged("/s", 0o4755, 7, 8)],
            "{text}"
        );
        // Runtimes read a whiteout by its name, whatever its type.
        let report = report_of(vec![
            vec![file("a", b"")],
            vec![typed(kind, ".wh.a", 0o644)],
        ]);
        assert_eq!(report.warnings, [""; 0], "{text}");
    }
    // The old type of a plain file, and each other type that runtimes unpack.
    let kinds = [
        tar::EntryType::Regular,
        tar::EntryType::Directory,
        tar::EntryType::Symlink,
    ];
    let mut layer: Vec<_> = kinds
        .map(|kind| link_as("t", &format!("{kind:?}"), kind))
        .into();
    layer.push(typed(0, "old", 0o644));
    layer.push(link_as("old", "hard", tar::EntryType::Link));
    assert_eq!(report_of(vec![layer]).warnings, [""; 0]);
}

// TASK-1187. Podman 5.8.7 and 6.2 refuse such a layer. Docker 29 and containerd leave the entry out.
#[test]
fn an_entry_for_the_root_that_is_no_directory_gets_a_warning() {
    let entry = |name: &str, kind: tar::EntryType| {
        let mut entry = raw_name(name.as_bytes(), b"");
        entry.0.set_entry_type(kind);
        entry.0.set_mode(0o4755);
        if matches!(kind, tar::EntryType::Symlink | tar::EntryType::Link) {
            entry.0.set_link_name("a").unwrap();
        }
        // Not 0:0, which is refused.
        entry.0.set_device_major(1).unwrap();
        entry.0.set_device_minor(3).unwrap();
        entry
    };
    let warning = |name: &str| {
        format!(
            "some container runtimes, such as podman 5.8.7 and 6.2, refuse a layer of the image: its entry \
             \"{name}\" stands for the root of the image, but is not a directory. unpack leaves it out"
        )
    };
    let a = || file("a", b"");
    for kind in [
        tar::EntryType::Regular,
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Char,
        tar::EntryType::Block,
        tar::EntryType::Fifo,
    ] {
        for name in [".", "./.", "/."] {
            let report = report_of(vec![vec![a(), entry(name, kind)]]);
            assert_eq!(report.warnings, [warning(name)], "{kind:?}");
            assert_eq!((report.files, report.stripped_setid.len()), (2, 0));
        }
        // One line for the image, with the first one.
        let layers = vec![
            vec![a()],
            vec![entry("./.", kind), a()],
            vec![entry(".", kind)],
        ];
        assert_eq!(report_of(layers).warnings, [warning("./.")], "{kind:?}");
    }
    for name in [".", "./", "./.", "/", "/."] {
        let root = entry(name, tar::EntryType::Directory);
        assert_eq!(report_of(vec![vec![root, a()]]).warnings, [""; 0], "{name}");
    }
    // A type that 3.0 refuses keeps its one line.
    for kind in *b"7V" {
        let report = report_of(vec![vec![entry(".", tar::EntryType::new(kind)), a()]]);
        let [line] = &report.warnings[..] else {
            panic!("{:?}", report.warnings)
        };
        assert!(line.contains("its entry \".\" has the tar type"), "{line}");
    }
}

// TASK-1194. Which users each kind of mode keeps out is as measured with podman 6.2.1, on overlay and vfs storage.
#[test]
fn a_root_mode_that_keeps_out_a_user_gets_a_warning() {
    let warning = |mode: &str, name: &str| {
        format!(
            "some container runtimes, such as podman 5.8.9 and 6.2, give the root directory of a container \
             the mode {mode} of the layer entry \"{name}\", so a user who is not root can get \"Permission \
             denied\" for every file"
        )
    };
    let a = || file("a", b"");
    let root = |mode| directory("./", mode);
    let warnings = |layers| report_of(layers).warnings;
    // The user can be in the group of the root directory or not, and each needs its own search bit.
    for (mode, shown) in [
        (0o700, "0700"),
        (0o000, "0000"),
        (0o750, "0750"),
        (0o754, "0754"),
        (0o710, "0710"),
        (0o701, "0701"),
        (0o705, "0705"),
        (0o745, "0745"),
        (0o1700, "1700"),
    ] {
        assert_eq!(
            warnings(vec![vec![root(mode), a()]]),
            [warning(shown, "./")]
        );
    }
    for mode in [0o755, 0o711, 0o751, 0o555, 0o011, 0o1777, 0o2755] {
        assert_eq!(warnings(vec![vec![root(mode), a()]]), [""; 0], "{mode:o}");
    }
    // Podman ignores the owner of the entry.
    let (mut owned, _) = root(0o700);
    owned.set_uid(1000);
    owned.set_gid(1000);
    let owned = vec![vec![(owned, Vec::new()), a()]];
    assert_eq!(warnings(owned), [warning("0700", "./")]);
    for name in ["", ".", "./.", "/"] {
        let layer = vec![a(), directory(name, 0o700)];
        assert_eq!(warnings(vec![layer]), [warning("0700", name)], "{name}");
    }
    // The last entry wins, in a later layer or in the same one. A layer without one changes nothing.
    let closed = || vec![root(0o700), a()];
    let open = || vec![root(0o755), a()];
    assert_eq!(warnings(vec![open(), closed()]), [warning("0700", "./")]);
    assert_eq!(warnings(vec![closed(), vec![a()]]), [warning("0700", "./")]);
    assert_eq!(
        warnings(vec![closed(), vec![root(0o750)]]),
        [warning("0750", "./")]
    );
    assert_eq!(warnings(vec![closed(), open()]), [""; 0]);
    let both = |first, last| vec![vec![directory("/", first), root(last)]];
    assert_eq!(warnings(both(0o755, 0o700)), [warning("0700", "./")]);
    assert_eq!(warnings(both(0o700, 0o755)), [""; 0]);
    // An entry that is no directory gives no mode, and neither does another directory.
    let mut link = raw_name(b".", b"");
    link.0.set_entry_type(tar::EntryType::Symlink);
    link.0.set_link_name("a").unwrap();
    link.0.set_mode(0o700);
    let report = warnings(vec![open(), vec![link, a()]]);
    assert_eq!(report.len(), 1);
    assert!(report[0].contains("is not a directory"), "{report:?}");
    assert_eq!(warnings(vec![vec![directory("p/", 0o700), a()]]), [""; 0]);
}

// TASK-1098. Overlay storage of Docker and podman unpacks each layer on its own, so it finds no target that
// only a lower layer holds. Rootless Docker 29 and storage without overlay load these with the files that
// unpack shows.
#[test]
fn a_hard_link_to_a_lower_file_or_through_a_lower_link_gets_a_warning() {
    let hard = |name, target| link_as(target, name, tar::EntryType::Link);
    let real = || file("real/f", b"new");
    let lower = || {
        vec![
            file("real/f", b"old"),
            file("real/g", b"old"),
            symlink("link", "real"),
            symlink("sym", "real/f"),
        ]
    };
    let plain = "has a file of a lower layer as its target";
    let through = "reaches its target through a symlink of a lower layer";
    for (layer, want) in [
        (vec![hard("x", "real/f")], Some(("x", "real/f", plain))),
        (vec![hard("x", "sym")], Some(("x", "sym", plain))),
        (vec![hard("x", "link/f")], Some(("x", "link/f", through))),
        (
            vec![dir("real"), real(), hard("x", "link/f")],
            Some(("x", "link/f", through)),
        ),
        (
            vec![dir("real"), real(), hard("x", "real/g")],
            Some(("x", "real/g", plain)),
        ),
        // The layer writes the target only after the link.
        (
            vec![hard("x", "real/f"), real()],
            Some(("x", "real/f", plain)),
        ),
        // The first of several is named.
        (
            vec![hard("x", "real/f"), hard("y", "link/f")],
            Some(("x", "real/f", plain)),
        ),
        // Through a link of the layer to one of a lower layer.
        (
            vec![real(), symlink("own", "link"), hard("x", "own/f")],
            Some(("x", "own/f", through)),
        ),
        // The layer holds all that these need.
        (vec![real(), hard("x", "real/f")], None),
        (vec![real(), hard("x", "/real/./f"), hard("y", "x")], None),
        (
            vec![real(), symlink("own", "real"), hard("x", "own/f")],
            None,
        ),
        (
            vec![
                dir("n"),
                symlink("own", "n"),
                file("own/f", b""),
                hard("x", "n/f"),
            ],
            None,
        ),
        (
            vec![
                dir("n"),
                symlink("own", "n"),
                file("own/f", b""),
                hard("x", "own/f"),
            ],
            None,
        ),
        (
            vec![dir("link"), file("link/f", b""), hard("x", "link/f")],
            None,
        ),
        (vec![symlink("l", "gone"), hard("x", "l")], None),
    ] {
        let want: Vec<_> = want
            .iter()
            .map(|(link, target, why)| format!("{LOWER_TARGET}\"{link}\" to \"{target}\" {why}"))
            .collect();
        let shape: Vec<_> = layer
            .iter()
            .map(|(header, _)| header.path().unwrap())
            .collect();
        assert_eq!(
            report_of(vec![lower(), layer.clone()]).warnings,
            want,
            "{shape:?}"
        );
    }
    // In one layer, and in the first of two.
    let own = || [lower(), vec![hard("x", "link/f"), hard("y", "sym")]].concat();
    assert_eq!(report_of(vec![own()]).warnings, [""; 0]);
    assert_eq!(
        report_of(vec![own(), vec![file("z", b"")]]).warnings,
        [""; 0]
    );
}

// Overlay storage finds the target of a link that the layer itself holds, whatever way its links lead
// there. Some runtimes refuse the rows that store a path twice, for that reason alone.
#[test]
fn a_hard_link_to_a_file_of_its_own_layer_gets_no_warning() {
    let hard = |name, target| link_as(target, name, tar::EntryType::Link);
    let fifo = |name| link_as("x", name, tar::EntryType::Fifo);
    let base = || {
        vec![
            dir("n"),
            symlink("own", "n"),
            file("real/f", b"x"),
            hard("own/h", "real/f"),
        ]
    };
    for more in [
        vec![hard("y", "n/h")],
        vec![hard("y", "own/h")],
        vec![hard("own/i", "n/h"), hard("n/j", "own/i"), hard("y", "n/j")],
        // Through a second link, an absolute one, one with `..`, and another name of a link.
        vec![
            symlink("two", "own"),
            hard("two/i", "own/h"),
            hard("y", "n/i"),
        ],
        vec![
            symlink("abs", "/n"),
            hard("abs/i", "own/h"),
            hard("y", "/n/i"),
        ],
        vec![
            symlink("real/up", "../n"),
            hard("real/up/i", "n/h"),
            hard("y", "n/i"),
        ],
        vec![hard("own2", "own"), hard("own2/i", "n/h"), hard("y", "n/i")],
        // A directory, link or FIFO that lands elsewhere, and a file that the layer has twice.
        vec![file("own/d/f", b""), hard("y", "n/d/f")],
        vec![symlink("own/s", "h"), hard("y", "n/s"), hard("z", "y")],
        vec![fifo("own/p"), hard("own/q", "n/p"), hard("y", "n/q")],
        vec![file("own/h", b"new"), hard("y", "n/h")],
        vec![
            file("real/f", b"new"),
            hard("y", "real/f"),
            hard("z", "own/h"),
        ],
        // The other names are gone.
        vec![file("real", b""), hard("y", "n/h")],
        vec![
            file(".wh..wh.plnk/1.2", b""),
            hard("own/i", ".wh..wh.plnk/1.2"),
            hard("y", ".wh..wh.plnk/1.2"),
        ],
    ] {
        let layer = [base(), more].concat();
        let shape: Vec<_> = layer
            .iter()
            .map(|(header, _)| header.path().unwrap())
            .collect();
        let lower = vec![
            file("real/f", b"old"),
            file("n/h", b"old"),
            file("n/i", b"old"),
        ];
        for layers in [vec![layer.clone()], vec![lower, layer.clone()]] {
            let mut warnings = report_of(layers).warnings;
            warnings.retain(|text| text.starts_with(LOWER_TARGET));
            assert_eq!(warnings, [""; 0], "{shape:?}");
        }
    }
}

// TASK-1117. Docker and podman give mode 0 to each of these.
#[test]
fn a_file_or_device_with_a_blank_mode_gets_mode_0() {
    use tar::EntryType::{Block, Char, Fifo, Regular, Symlink};
    for mode in [[0; 8], [b' '; 8]] {
        let blank = |name, kind| {
            let (mut entry, body) = node(name, kind, *b"0000001\0", *b"0000003\0");
            entry.as_old_mut().mode = mode;
            (entry, body)
        };
        let tmp = tempfile::tempdir().unwrap();
        let (mut full, _) = blank("full", Regular);
        full.set_size(1);
        let layer = raw_layer(vec![
            (full, b"x".to_vec()),
            blank("empty", Regular),
            blank("fifo", Fifo),
            blank("char", Char),
            blank("block", Block),
            blank_mode("link", Symlink, "listed", mode),
            owned("listed", 0o640, 0, 0),
        ]);
        apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
        for name in ["full", "empty", "fifo", "char", "block"] {
            assert_eq!(mode_of(&tmp.path().join(name)), 0, "{name} {mode:?}");
        }
        // Nothing reaches the target of a symlink.
        assert_eq!(mode_of(&tmp.path().join("listed")), 0o640);
        assert_eq!(std::fs::metadata(tmp.path().join("full")).unwrap().len(), 1);
    }
}

#[test]
fn a_symlink_with_no_target_is_refused_before_a_deletion() {
    use tar::EntryType::Symlink;
    let (err, kept) = over_lower_files(vec![blank_mode("s", Symlink, "", *b"0000777\0")]);
    assert!(kept, "deleted before the refusal");
    let err = err.unwrap();
    assert_eq!(
        err,
        "refusing entry \"s\" in a layer: a symlink with no target"
    );
    // It names the image root, which unpack leaves alone.
    let (err, _) = over_lower_files(vec![blank_mode(".", Symlink, "", *b"0000777\0")]);
    assert_eq!(err, None);
}

fn directory(name: &str, mode: u32) -> (tar::Header, Vec<u8>) {
    let mut entry = raw_name(name.as_bytes(), b"");
    entry.0.set_entry_type(tar::EntryType::Directory);
    entry.0.set_mode(mode);
    entry
}

// TASK-1141, as measured with overlay storage of Docker 24 and 28 and of podman 5.4. Docker 29 with the
// containerd image store, and storage without overlay, keep the mode as unpack does.
#[test]
fn a_directory_mode_that_overlay_storage_resets_gets_a_warning() {
    let reset = |dir: &str, mode: &str, more: &str| {
        format!(
            "some container runtimes reset the mode of the directory \"{dir}\" from {mode} to 0755, \
             because a later layer uses it and has no entry for it{more}"
        )
    };
    let one = |name: &str| file(name, b"");
    let low = || vec![one("keep"), directory("p/", 0o700), one("p/old")];
    let warnings = |upper: Vec<Vec<_>>| report_of([vec![low()], upper].concat()).warnings;
    let warns = || [reset("/p", "0700", "")];
    for upper in [
        vec![one("p/new")],
        vec![one("p/.wh.old")],
        vec![one("p/.wh..wh..opq")],
        vec![directory("p/x/", 0o755)],
        // Other paths come before and after it.
        vec![one("a"), one("p-"), one("p/x/y/z"), one("p0/x")],
        vec![one(".wh.keep"), one("p/.wh.old"), one("p0/.wh.x")],
    ] {
        let names: Vec<_> = upper.iter().map(|(h, _)| h.path().unwrap()).collect();
        assert_eq!(warnings(vec![upper.clone()]), warns(), "{names:?}");
        // A later layer that does not use it changes nothing. One that lists, deletes or replaces it does.
        assert_eq!(warnings(vec![upper.clone(), vec![one("keep")]]), warns());
        for last in [directory("p/", 0o711), one(".wh.p"), one("p")] {
            assert_eq!(warnings(vec![upper.clone(), vec![last]]), [""; 0]);
        }
    }
    for upper in [
        // With an entry for it, before or after what it holds.
        vec![directory("p/", 0o700), one("p/new")],
        vec![one("p/new"), directory("p/", 0o700)],
        vec![directory("p/", 0o700), one("p/.wh.old")],
        // Not in it.
        vec![one("keep"), one("p-/x"), one("p0/x"), one("q/p/x")],
        vec![one(".wh.keep")],
    ] {
        assert_eq!(warnings(vec![upper]), [""; 0]);
    }
    // Once deleted, the directory that a later file makes is a new one.
    let again = vec![vec![one(".wh.p")], vec![one("p/new")]];
    assert_eq!(warnings(again), [""; 0]);
    // The mode 0755 is what overlay storage gives.
    let plain = vec![vec![directory("p/", 0o755)], vec![one("p/new")]];
    assert_eq!(report_of(plain).warnings, [""; 0]);
    // One line for the image, also with the bits that unpack clears.
    for (n, more) in [
        (2, ". The same goes for 1 more directory"),
        (3, ". The same goes for 2 more directories"),
    ] {
        let names = ["a", "b", "c"].into_iter().take(n);
        let dirs = names.clone().map(|name| directory(name, 0o2775)).collect();
        let files = names.map(|name| one(&format!("{name}/f"))).collect();
        let report = report_of(vec![dirs, files]);
        assert_eq!(report.warnings, [reset("/a", "2775", more)]);
    }
    let evil = report_of(vec![
        vec![directory(EVIL, 0o700)],
        vec![raw_name(format!("{EVIL}/f").as_bytes(), b"")],
    ]);
    assert_escaped(&anyhow::anyhow!(evil.warnings.concat()));
}

// Past the limit, unpack says that it cannot check, and what a whiteout deletes makes room again.
#[test]
fn the_record_of_directory_modes_is_bounded() {
    let mut applied = Applied::default();
    let long = "x".repeat(4096);
    let most = MAX_ODD_MODE_BYTES / (4096 + 6 + ODD_MODE_COST);
    let path = |at: usize| PathBuf::from(format!("/{at:04}/{long}"));
    for at in 0..most {
        applied.mark_mode(&path(at), 0o700);
        applied.mark_mode(&path(at), 0o711);
    }
    assert_eq!(applied.mode_warning(), None);
    applied.mark_mode(&path(most), 0o700);
    assert_eq!(applied.odd_modes.len(), most);
    let warning = applied.mode_warning().unwrap();
    assert!(warning.contains("than unpack can check"), "{warning}");
    // It cannot know how many more there are.
    for (at, more) in [
        ". The same can go for directories that unpack did not check",
        ". The same goes for at least 1 more directory",
        ". The same goes for at least 2 more directories",
    ]
    .into_iter()
    .enumerate()
    {
        applied.odd_modes.get_mut(&path(at)).unwrap().reset = true;
        let warning = applied.mode_warning().unwrap();
        assert!(warning.ends_with(more), "{warning}");
    }
    applied.mark_mode(&path(0), 0o755);
    forget_under(&mut applied, Path::new("/"), true);
    assert_eq!((applied.odd_modes.len(), applied.odd_mode_bytes), (0, 0));
}

// TASK-1141, as measured with Docker 28 and podman 5.4, with overlay and with vfs storage. Docker 29 with the
// containerd image store takes each of these, but not a plain whiteout twice above the lowest layer.
#[test]
fn a_layer_that_holds_a_path_twice_gets_a_warning() {
    let refused = |path: &str| {
        format!(
            "some container runtimes cannot use a layer of the image: it holds \"{path}\" more than once"
        )
    };
    let raw = |name: &str| raw_name(name.as_bytes(), b"");
    let link = |name: &str| link_as("a", name, tar::EntryType::Link);
    for (layer, path) in [
        (vec![raw("a"), raw("a")], "a"),
        (vec![raw("a"), raw("./a")], "a"),
        (vec![raw("/a"), raw("/a")], "a"),
        (
            vec![directory("p/", 0o755), raw("p/x"), directory("p", 0o755)],
            "p",
        ),
        (vec![raw("p"), directory("p/", 0o755)], "p"),
        (vec![raw("a"), link("b"), link("b")], "b"),
        (
            vec![directory("./", 0o755), raw("a"), directory("./", 0o755)],
            "./",
        ),
        (vec![raw(".wh.a"), raw("./.wh.a")], ".wh.a"),
        // Both are one whiteout to overlay storage, which cannot make it twice. Other storage loads this one.
        (vec![raw(".wh.a"), raw("/.wh.a")], ".wh.a"),
        (
            vec![raw("p/.wh..wh..opq"), raw("p/.wh..wh..opq")],
            "p/.wh..wh..opq",
        ),
        // The opaque ones differ, but not the plain ones after them.
        (
            vec![
                raw("p/.wh..wh..opq"),
                raw("/p/.wh..wh..opq"),
                raw(".wh.a"),
                raw(".wh.a"),
            ],
            ".wh.a",
        ),
        // The whiteout has the other form than the entries.
        (vec![raw("a"), raw("a"), raw("/.wh.b")], "a"),
        // The first in the tar that repeats one.
        (vec![raw("b"), raw("c"), raw("c"), raw("b"), raw("b")], "c"),
        (
            vec![raw(".wh.b"), raw(".wh.c"), raw(".wh.c"), raw(".wh.b")],
            ".wh.c",
        ),
    ] {
        let report = report_of(vec![layer.clone()]);
        assert_eq!(report.warnings, [refused(path)]);
        // One line for the image, also if a later layer deletes the path.
        let later = vec![raw("z"), raw("z"), raw(".wh.a"), raw(".wh.p")];
        assert_eq!(report_of(vec![layer, later]).warnings, [refused(path)]);
    }
    for layers in [
        vec![vec![raw("a")], vec![raw("a")]],
        vec![vec![
            raw("a"),
            raw("a-"),
            raw("b/a"),
            raw(".wh.c"),
            raw("b/.wh.c"),
        ]],
        // Two paths to those runtimes, and an opaque whiteout is no file that overlay storage makes.
        vec![vec![raw("a"), raw("/a")]],
        vec![vec![raw("p/.wh..wh..opq"), raw("/p/.wh..wh..opq")]],
    ] {
        assert_eq!(report_of(layers).warnings, [""; 0]);
    }
    let evil = report_of(vec![vec![raw(EVIL), raw(EVIL)]]);
    assert_escaped(&anyhow::anyhow!(evil.warnings.concat()));
}

// An entry of a layer for the tests below: a directory ends in `/`, and a link has a target, with a `=`
// before that of a hard link.
type Shape = (&'static str, &'static str);

fn shapes(entries: &[Shape]) -> Vec<u8> {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let entries: Vec<_> = entries
        .iter()
        .map(|&(name, target)| match target {
            "" if name.ends_with('/') => (name, Directory, 0o755, ""),
            "" => (name, Regular, 0o644, ""),
            _ => match target.strip_prefix('=') {
                Some(target) => (name, Link, 0o644, target),
                None => (name, Symlink, 0o777, target),
            },
        })
        .collect();
    tar_entries(&entries)
}

// The result of `layer` over a layer with `lower`, and the tree.
fn over(lower: &[Shape], layer: &[u8]) -> (Result<Vec<String>>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let mut applied = Applied::default();
    apply_layer(Cursor::new(&shapes(lower)), tmp.path(), &mut applied).unwrap();
    let outcome = apply_layer(Cursor::new(layer), tmp.path(), &mut applied);
    let warnings = outcome.map(|_| applied.warnings(tmp.path()).unwrap().collect());
    (warnings, tmp)
}

const LOWER: [Shape; 5] = [
    ("a/", ""),
    ("a/i/", ""),
    ("a/i/x", ""),
    ("a/x", ""),
    ("k/y", ""),
];

// Each of the layers over `lower` that is not refused for `entry`, which makes `made`, whose lower files
// `lost` tells of.
fn not_refused<'a>(
    lower: &[Shape],
    cases: &[(&'a [Shape], [&str; 2])],
    lost: &str,
) -> Vec<(&'a [Shape], Result<Vec<String>>)> {
    let refused = |layer, [entry, made]: [&str; 2]| {
        let want = format!(
            "refusing entry \"{entry}\" in a layer: it makes the directory \"{made}\", whose lower files \
             {lost}, and runtimes disagree on whether they stay"
        );
        let outcome = over(lower, &shapes(layer)).0;
        let right = matches!(&outcome, Err(err) if format!("{err:#}") == want);
        (!right).then_some((layer, outcome))
    };
    cases
        .iter()
        .filter_map(|&(layer, names)| refused(layer, names))
        .collect()
}

// TASK-1185: overlay storage brings the lower files back here, seen with Docker 29 and podman 5 and 6.
#[test]
fn a_directory_that_a_link_leads_to_a_deleted_path_refuses_the_layer() {
    let plain = ("a/.wh.i", "");
    let opaque = ("a/i/.wh..wh..opq", "");
    let (to_a, also) = (("z", "a"), ("y", "a"));
    let (remade, file) = (("z/i/", ""), ("z/i", ""));
    let cases: [(&[Shape], [&str; 2]); 16] = [
        (&[to_a, plain, remade], ["z/i/", "/a/i"]),
        (&[plain, to_a, remade], ["z/i/", "/a/i"]),
        (&[("z", "/a"), plain, remade], ["z/i/", "/a/i"]),
        (&[also, ("z", "y"), plain, remade], ["z/i/", "/a/i"]),
        (&[also, ("z", "=y"), plain, remade], ["z/i/", "/a/i"]),
        (
            &[("a/", ""), ("a/z", "."), plain, ("a/z/z/i/", "")],
            ["a/z/z/i/", "/a/i"],
        ),
        // A file or link there first.
        (&[to_a, also, plain, file, ("y/i/", "")], ["y/i/", "/a/i"]),
        (
            &[to_a, also, plain, ("z/i", "/k"), ("y/i/", "")],
            ["y/i/", "/a/i"],
        ),
        // An opaque whiteout goes with its directory.
        (&[to_a, also, opaque, file, ("y/i/", "")], ["y/i/", "/a/i"]),
        (&[to_a, opaque, file, ("a/i/", "")], ["a/i/", "/a/i"]),
        // So does one of a file in it, unless it comes after the directory is back.
        (
            &[to_a, also, ("a/i/.wh.x", ""), file, ("y/i/", "")],
            ["y/i/", "/a/i"],
        ),
        // Those that only got a warning (TASK-1188).
        (&[to_a, ("z/q", ""), plain, remade], ["z/i/", "/a/i"]),
        (&[to_a, also, file, opaque, ("y/i/", "")], ["y/i/", "/a/i"]),
        (&[to_a, file, plain, remade], ["z/i/", "/a/i"]),
        (&[to_a, plain, opaque, remade], ["z/i/", "/a/i"]),
        (&[to_a, plain, ("a/i/.wh.q", ""), remade], ["z/i/", "/a/i"]),
    ];
    let lost = "a whiteout of the same layer deletes";
    let wrong = not_refused(&LOWER, &cases, lost);
    assert!(wrong.is_empty(), "{wrong:#?}");
    // One of two files is back.
    let two: &[Shape] = &[
        to_a,
        also,
        ("a/i/.wh.x", ""),
        file,
        ("y/i/", ""),
        ("a/i/.wh.y", ""),
    ];
    let lower = [&LOWER[..], &[("a/i/y", "")]].concat();
    let wrong = not_refused(&lower, &[(two, ["y/i/", "/a/i"])], lost);
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A link of a lower layer is refused before the layer changes anything.
    let lower = [&LOWER[..], &[to_a]].concat();
    let (outcome, tmp) = over(&lower, &shapes(&[plain, remade]));
    let err = format!("{:#}", outcome.unwrap_err());
    assert!(err.contains("symlink from a lower layer"), "{err}");
    assert!(tmp.path().join("a/i/x").exists());
}

// TASK-1188: the same with an entry in place of the whiteout.
#[test]
fn a_replaced_lower_directory_that_is_a_directory_again_refuses_the_layer() {
    let (to_a, also, here) = (("z", "a"), ("y", "a"), ("y", "."));
    let (file, dir, remade) = (("a/i", ""), ("a/i/", ""), ("z/i/", ""));
    let by_name: [(&[Shape], [&str; 2]); 8] = [
        (&[to_a, file, remade], ["z/i/", "/a/i"]),
        (&[file, dir], ["a/i/", "/a/i"]),
        (&[("a/i", "/k"), dir], ["a/i/", "/a/i"]),
        (&[("k/n", ""), ("a/i", "=k/n"), dir], ["a/i/", "/a/i"]),
        (&[dir, ("a/i/n", ""), file, dir], ["a/i/", "/a/i"]),
        // The layer writes the one lower file again.
        (&[("a/i/x", ""), file, dir], ["a/i/", "/a/i"]),
        (&[to_a, file, remade, ("a/i/x", "")], ["z/i/", "/a/i"]),
        // One that is a file again at the end, and one that is not.
        (
            &[("j", ""), ("j/", ""), ("j", ""), file, dir],
            ["a/i/", "/a/i"],
        ),
    ];
    let lost = |by: &str| format!("the entry \"{by}\" of the same layer replaces");
    let mut wrong = not_refused(&LOWER, &by_name, &lost("a/i"));
    let through_link: [(&[Shape], [&str; 2]); 3] = [
        (&[to_a, ("z/i", ""), dir], ["a/i/", "/a/i"]),
        (&[to_a, also, ("z/i", ""), ("y/i/", "")], ["y/i/", "/a/i"]),
        (&[to_a, ("z/i", ""), remade], ["z/i/", "/a/i"]),
    ];
    wrong.extend(not_refused(&LOWER, &through_link, &lost("z/i")));
    // The directory above.
    let above: [(&[Shape], [&str; 2]); 2] = [
        (&[here, ("a", ""), ("y/a/", "")], ["y/a/", "/a"]),
        (&[("a", ""), ("a/", "")], ["a/", "/a"]),
    ];
    wrong.extend(not_refused(&LOWER, &above, &lost("a")));
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A lower file whose place the directory of a whiteout takes counts as one in the directory, also if an
    // entry needs that directory too, and a directory that the file system cannot hold does not.
    let long = "n".repeat(256);
    let beneath = |at: &str| -> &'static str { format!("{at}/{long}/.wh.q").leak() };
    let lower: [Shape; 2] = [("a/i/f", ""), ("k/y", "")];
    let again = ["a/i/", "/a/i"];
    let layers: [(&[Shape], [&str; 2]); 4] = [
        (&[to_a, ("a/i/f/.wh.q", ""), ("z/i", ""), dir], again),
        (
            &[
                to_a,
                ("a/i/f/", ""),
                ("a/i/f/m/.wh.q", ""),
                ("z/i", ""),
                dir,
            ],
            again,
        ),
        (&[to_a, (beneath("a/i/f"), ""), ("z/i", ""), dir], again),
        (&[to_a, (beneath("a/i/d"), ""), ("z/i", ""), dir], again),
    ];
    let wrong = not_refused(&lower, &layers, &lost("z/i"));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// Decision-298 and decision-299 refuse none of these. Those with a warning keep it (decision-297).
#[test]
fn a_layer_that_brings_back_no_lower_file_unpacks() {
    let plain = ("a/.wh.i", "");
    let opaque = ("a/i/.wh..wh..opq", "");
    let (to_a, also, remade) = (("z", "a"), ("y", "a"), ("z/i/", ""));
    let (file, dir) = (("a/i", ""), ("a/i/", ""));
    // How many warnings tell of other files, and how many of a path that repeats.
    let (none, other, twice, both) = ([0, 0], [1, 0], [0, 1], [1, 1]);
    let cases: [(&[Shape], &[&str], [usize; 2]); 24] = [
        (&[to_a, plain, ("z/k/", "")], &["a/k"], none),
        (&[to_a, plain, ("z/i", "")], &["a/i"], none),
        (&[to_a, plain, ("z/i", "/k")], &["a/i"], none),
        (&[to_a, plain, ("z/i/n", "")], &["a/i/n"], none),
        (&[to_a, plain, ("z/i/n", ""), remade], &["a/i/n"], none),
        (&[to_a, also, plain, remade, ("y/i", "")], &["a/i"], none),
        (
            &[("z", "."), ("y", "a"), plain, ("y/i/", ""), ("z/a", "")],
            &["a"],
            none,
        ),
        // No directory after the file, one beside it, or a file again at the end.
        (&[to_a, ("z/i", "")], &["a/i"], none),
        (&[to_a, file, ("z/k/", "")], &["a/i", "a/k"], none),
        (&[to_a, also, file, remade, ("y/i", "")], &["a/i"], none),
        (&[file, dir, file], &["a/i"], twice),
        // The directory of an opaque whiteout stays.
        (&[to_a, dir, opaque, remade], &["a/i"], none),
        (&[to_a, opaque, remade], &["a/i"], none),
        // The directory above is cleared too, and stays.
        (
            &[
                to_a,
                also,
                dir,
                opaque,
                ("a/.wh..wh..opq", ""),
                ("z/i", ""),
                ("y/i/", ""),
            ],
            &["a/i"],
            none,
        ),
        // Two whiteouts for one path, which overlay storage cannot make.
        (&[to_a, opaque, plain, remade], &["a/i"], none),
        (&[to_a, ("a/i/.wh.q", ""), plain, remade], &["a/i"], none),
        // The whiteout comes after the directory.
        (&[to_a, remade, plain], &["a/i"], other),
        (&[to_a, remade, opaque], &["a/i"], other),
        (&[to_a, plain, remade, opaque], &["a/i"], other),
        (&[to_a, opaque, remade, plain], &["a/i"], other),
        (
            &[to_a, plain, remade, ("a/.wh..wh..opq", "")],
            &["a/i"],
            other,
        ),
        (&[to_a, ("z/i", ""), remade, plain], &["a/i"], both),
        (
            &[to_a, also, ("z/i", ""), ("y/i/", ""), opaque],
            &["a/i"],
            other,
        ),
        (
            &[to_a, also, ("z/i", ""), ("y/i/", ""), ("a/i/.wh.x", "")],
            &["a/i"],
            other,
        ),
    ];
    let mut wrong = Vec::new();
    for (layer, there, warned) in cases {
        let (outcome, tmp) = over(&LOWER, &shapes(layer));
        let warnings = outcome.as_deref().unwrap_or_default();
        let with = |text: &str| warnings.iter().filter(|w| w.contains(text)).count();
        let right = outcome.is_ok()
            && warnings.len() == warned[0] + warned[1]
            && with("can show other files than the unpacked tree holds") == warned[0]
            && with("more than once") == warned[1]
            && there
                .iter()
                .all(|path| tmp.path().join(path).symlink_metadata().is_ok())
            && !tmp.path().join("a/i/x").exists();
        if !right {
            wrong.push((layer, outcome));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    for (lower, layer) in ELSEWHERE {
        let outcome = over(lower, &shapes(layer)).0;
        assert!(outcome.is_ok(), "{layer:?}: {outcome:?}");
    }
}

// Each a lower layer and one over it, in which the directory of a whiteout takes the place of a lower file
// elsewhere. The directory that is replaced and made again holds only what the layer made.
const ELSEWHERE: [(&[Shape], &[Shape]); 3] = [
    (
        &[("q/f", ""), ("a/i/", "")],
        &[
            ("z", "a"),
            ("a/i/d/.wh.q", ""),
            ("q/f/.wh.n", ""),
            ("z/i", ""),
            ("a/i/", ""),
        ],
    ),
    (
        &[("a/", ""), ("a/c/", ""), ("b", "")],
        &[
            ("z", "a"),
            ("y", "a"),
            ("b/.wh.q", ""),
            ("a/c/m/.wh.q", ""),
            ("z/c", ""),
            ("y/c/", ""),
        ],
    ),
    (
        &[("a/i/x", ""), ("a/x", ""), ("k/y", "")],
        &[
            ("z", "a"),
            ("y", "a"),
            ("k/y/.wh.q", ""),
            ("a/n/m/.wh.q", ""),
            ("z/n", ""),
            ("y/n/", ""),
        ],
    ),
];

#[test]
fn a_directory_with_only_files_of_its_own_layer_can_be_replaced_and_made_again() {
    let (to_a, file, dir, remade) = (("z", "a"), ("a/i", ""), ("a/i/", ""), ("z/i/", ""));
    let plain = ("a/.wh.i", "");
    // No file of a lower layer lies there: it is absent, an empty directory, a file or a link.
    let layers = [
        shapes(&[to_a, plain, remade]),
        shapes(&[to_a, file, remade]),
        // The layer's own files do not count, whatever makes their directories.
        shapes(&[to_a, dir, ("a/i/n", ""), ("a/i/d/e/f", ""), file, remade]),
        shapes(&[to_a, ("z/i/d/e/f", ""), ("z/i/d/g", ""), file, remade]),
        shapes(&[to_a, ("a/i/d/.wh.q", ""), ("z/i", ""), remade]),
    ];
    let unpacks = |at: &[Shape]| {
        let lower = [&[("a/", ""), ("k/y", "")][..], at].concat();
        layers.each_ref().map(|layer| {
            let (outcome, tmp) = over(&lower, layer);
            let kept = tmp.path().join("a/i").is_dir() && tmp.path().join("k/y").exists();
            kept && outcome.is_ok()
        })
    };
    let lower: [&[Shape]; 4] = [&[], &[("a/i/", "")], &[("a/i", "")], &[("a/i", "/k")]];
    let [absent, empty, file, link] = lower.map(unpacks);
    assert_eq!([absent, empty], [[true; 5]; 2]);
    // The last two lie beneath that file or link, which refuses them.
    assert_eq!([&file[..3], &link[..3]], [[true; 3]; 2]);
}

// A count that stayed behind would pass to a new directory with the same inode number.
#[test]
fn a_lower_file_that_is_put_back_counts_as_before() {
    let long = "n".repeat(256);
    let marker = |at: &str| -> &'static str { format!("{at}/.wh.q").leak() };
    let refused = marker(&format!("a/d/f/{long}"));
    let counts = |layer: &[Shape]| {
        let (_, tmp) = over(&[("a/d/f", "")], &shapes(&[]));
        let scan = scan_layer(Cursor::new(&shapes(layer))).unwrap();
        let canon = tmp.path().canonicalize().unwrap();
        let dest = Dest {
            canon: &canon,
            given: tmp.path(),
        };
        let plan = read_paths_two_ways(&canon, &scan, &scan.markers).unwrap();
        let (added, mut applied) = (Added::default(), Applied::default());
        make_marker_dirs(dest, &plan.marker_dirs, &added, &mut applied).unwrap();
        let file = tmp.path().join("a/d/f").is_file();
        (added.counts(), file, applied.marker_dir_refused.is_some())
    };
    assert_eq!(counts(&[(refused, "")]), (vec![], true, true));
    // The next marker needs the same directory.
    let next = [(refused, ""), (marker("a/d/f/o"), "")];
    assert_eq!(counts(&next), (vec![1], false, true));
    // One beside the file, and one over a file whose place an entry takes.
    let beside = marker(&format!("a/d/m/{long}"));
    assert_eq!(counts(&[(beside, "")]), (vec![], true, true));
    let entry = [("a/d/f/", ""), (refused, "")];
    assert_eq!(counts(&entry), (vec![], false, true));
    // Those that the file system takes: in place of the file, and a new name.
    assert_eq!(counts(&[("a/d/f/.wh.q", "")]), (vec![], false, false));
    assert_eq!(counts(&[("a/d/m/.wh.q", "")]), (vec![1], true, false));

    let layer = [
        ("z", "a"),
        (refused, ""),
        ("z/d", ""),
        ("a/n/", ""),
        ("a/n/k", ""),
        ("a/n", ""),
        ("a/n/", ""),
    ];
    let (outcome, tmp) = over(&[("a/d/f", "")], &shapes(&layer));
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(tmp.path().join("a/n").is_dir());
}

#[test]
fn only_directories_that_are_back_count_toward_a_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let mut applied = Applied::default();
    apply_layer(Cursor::new(&shapes(&LOWER)), tmp.path(), &mut applied).unwrap();
    applied.recorded = MAX_RECORD_BYTES;
    let layer = shapes(&[("a/i", ""), ("q", ""), ("q", "")]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();

    let canon = tmp.path().canonicalize().unwrap();
    let dest = Dest {
        canon: &canon,
        given: tmp.path(),
    };
    let added = Added::default();
    let mut dropped = Dropped::new(&added);
    dropped.deleted.insert(PathBuf::from("/a"), 0);
    let (path, image) = (Path::new("z/"), Path::new("/a"));
    dropped.back_bytes = MAX_RECORD_BYTES - 2;
    dropped.made_dir(dest, path, image, 1).unwrap();
    dropped.made_dir(dest, path, image, 1).unwrap();
    dropped.back.clear();
    let err = dropped.made_dir(dest, path, image, 1).unwrap_err();
    assert!(err.to_string().contains("refusing entry \"z/\""), "{err}");
}

#[test]
fn whiteouts_that_overlay_storage_cannot_make_together_clash() {
    let clash = |markers: &[&str]| {
        let markers: Vec<PathBuf> = markers.iter().map(PathBuf::from).collect();
        whiteouts_clash(&markers_by_path(&markers))
    };
    assert!(clash(&["a/.wh.i", "b/.wh.i", "a/.wh.i"]));
    assert!(clash(&["a/.wh.i", "a/i/.wh..wh..opq"]));
    assert!(clash(&["a/i/j/.wh.x", "a/.wh.i"]));
    assert!(!clash(&["a/.wh.i", "a/.wh.j", "a/i-b/.wh.x", "b/i/.wh.x"]));
    assert!(!clash(&["a/.wh..wh..opq", "a/.wh.i"]));
    assert!(!clash(&["a/.wh..wh.i", "a/.wh.i"]));
    assert!(!clash(&["a/i/.wh..wh..opq", "a/i/.wh..wh..opq"]));
}
