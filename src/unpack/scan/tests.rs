use super::*;
use crate::unpack::fixtures::{
    ended, raw_entry, tar_mixed, tar_of, tar_of_links, tar_of_raw_names,
};
use crate::unpack::layer::{apply_layer, Applied};
use std::io::Cursor;

// TASK-427 (criterion 1): a layer entry path of exactly MAX_IMAGE_PATH bytes passes the
// scan, and one byte more is refused.
#[test]
fn a_layer_entry_path_of_exactly_the_limit_passes_the_scan() {
    let at = "a".repeat(MAX_IMAGE_PATH);
    scan_layer(Cursor::new(&tar_of(&[(at.as_str(), b"x")]))).unwrap();
    let past = "a".repeat(MAX_IMAGE_PATH + 1);
    let Err(err) = scan_layer(Cursor::new(&tar_of(&[(past.as_str(), b"x")]))) else {
        panic!("a path past the limit passed the scan");
    };
    assert!(
        format!("{err:#}").contains(&format!("its path runs past {MAX_IMAGE_PATH} bytes")),
        "{err:#}"
    );
}

// TASK-427: a directory entry is a directory to the scan by its type, with or without a
// `/` at the end of its name.
#[test]
fn the_scan_reads_a_directory_by_its_type() {
    let mut layer = raw_entry(tar::EntryType::Directory, "d", 0, &[]);
    layer.extend_from_slice(&raw_entry(tar::EntryType::Directory, "e/", 0, &[]));
    layer.extend_from_slice(&raw_entry(tar::EntryType::Regular, "f", 0, &[]));
    let scan = scan_layer(Cursor::new(&ended(layer))).unwrap();
    let dir = |p: &str| scan.entries[Path::new(p)].dir;
    assert!(dir("d") && dir("e") && !dir("f"));
}

// TASK-429 (F51): a later directory entry for the same path does not hide the symlink or
// file that the layer added there first, so the marker beneath it is still refused.
#[test]
fn a_whiteout_beneath_a_path_the_layer_once_adds_as_a_non_directory_is_refused() {
    use tar::EntryType::{Directory, Regular, Symlink};
    for first in [Symlink, Regular] {
        let mut ar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(first);
        h.set_size(0);
        h.set_mode(0o777);
        if first == Symlink {
            ar.append_link(&mut h, "q", "elsewhere").unwrap();
        } else {
            ar.append_data(&mut h, "q", &b""[..]).unwrap();
        }
        for (name, kind) in [("q/.wh.x", Regular), ("q/", Directory)] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_size(0);
            h.set_mode(0o755);
            ar.append_data(&mut h, name, &b""[..]).unwrap();
        }
        let layer = ar.into_inner().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("q")).unwrap();
        std::fs::write(tmp.path().join("q/x"), b"x").unwrap();
        std::fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
        std::fs::write(tmp.path().join("elsewhere/x"), b"keep").unwrap();
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("which the same layer adds"),
            "{first:?}: {err:#}"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("elsewhere/x")).unwrap(),
            b"keep"
        );
        assert_eq!(std::fs::read(tmp.path().join("q/x")).unwrap(), b"x");
    }
}

#[test]
fn whiteouts_that_runtimes_read_another_way_refuse_the_layer() {
    use tar::EntryType::{Regular, Symlink};
    for (layer, want) in [
        // TASK-321 (F12): an opaque marker at the root.
        (
            tar_of(&[(".wh..wh..opq", b"")]),
            "opaque whiteout at the image root",
        ),
        (
            tar_of(&[("./.wh..wh..opq", b"")]),
            "opaque whiteout at the image root",
        ),
        // TASK-330 (F17): a marker and an entry for the same path, or beneath it.
        (tar_of(&[("d/.wh.x", b""), ("d/x/y", b"y")]), "both deletes"),
        (tar_of(&[("d/.wh.x", b""), ("d/x", b"x")]), "both deletes"),
        // TASK-347 (F51): a marker beneath a link that the same layer adds.
        (
            tar_mixed(&[("a", Symlink, "b"), ("a/.wh.x", Regular, "")]),
            "which the same layer adds",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("d/x")).unwrap();
        std::fs::create_dir_all(tmp.path().join("b")).unwrap();
        std::fs::write(tmp.path().join("b/x"), b"keep").unwrap();
        std::fs::write(tmp.path().join("keep"), b"keep").unwrap();
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
        // Refused before anything changed.
        assert!(tmp.path().join("keep").is_file());
        assert!(tmp.path().join("b/x").is_file());
        assert!(tmp.path().join("d/x").is_dir());
        assert!(!tmp.path().join("a").exists());
    }
}

#[test]
fn an_entry_or_whiteout_beneath_a_lower_layers_symlink_refuses_the_layer() {
    // TASK-315 (F6). unpack followed `var/run -> /run`; a runtime that extracts each layer
    // on its own makes `var/run` a directory over the link instead.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path();
    let first = tar_of_links(&[("var/run", tar::EntryType::Symlink, "/run")]);
    apply_layer(Cursor::new(&first), dest, &mut Applied::default()).unwrap();
    std::fs::create_dir_all(dest.join("run")).unwrap();
    std::fs::write(dest.join("run/old.pid"), b"0").unwrap();
    for layer in [
        tar_of(&[("var/run/app.pid", b"1")]),
        tar_of(&[("var/run/.wh.old.pid", b"")]),
    ] {
        let err = apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("a symlink from a lower layer"),
            "{err:#}"
        );
        assert!(!dest.join("run/app.pid").exists());
        assert!(dest.join("run/old.pid").is_file());
    }
    // The layer makes `var/run` itself only after the entry beneath it, so the lower link
    // is still there when that entry is written (review of PR 722).
    for kind in [
        tar::EntryType::Directory,
        tar::EntryType::Regular,
        tar::EntryType::Symlink,
    ] {
        let mut ar = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
            .unwrap();
        let mut own = tar::Header::new_gnu();
        own.set_entry_type(kind);
        own.set_size(0);
        own.set_mode(0o755);
        if kind == tar::EntryType::Symlink {
            own.set_link_name("elsewhere").unwrap();
        }
        ar.append_data(&mut own, "var/run", &b""[..]).unwrap();
        let err = apply_layer(
            Cursor::new(&ar.into_inner().unwrap()),
            dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("a symlink from a lower layer"),
            "{kind:?}: {err:#}"
        );
        assert!(!dest.join("run/app.pid").exists(), "{kind:?}");
        assert!(dest
            .join("var/run")
            .symlink_metadata()
            .unwrap()
            .is_symlink());
    }
    // A directory that the layer makes over a lower directory merges with it, so the lower
    // link beneath that directory is still there (second review of PR 722).
    let mut ar = tar::Builder::new(Vec::new());
    let mut var = tar::Header::new_gnu();
    var.set_entry_type(tar::EntryType::Directory);
    var.set_size(0);
    var.set_mode(0o755);
    ar.append_data(&mut var, "var/", &b""[..]).unwrap();
    let mut file = tar::Header::new_gnu();
    file.set_size(1);
    file.set_mode(0o644);
    ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
        .unwrap();
    let err = apply_layer(
        Cursor::new(&ar.into_inner().unwrap()),
        dest,
        &mut Applied::default(),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("a symlink from a lower layer"),
        "{err:#}"
    );
    assert!(!dest.join("run/app.pid").exists());
    assert!(dest
        .join("var/run")
        .symlink_metadata()
        .unwrap()
        .is_symlink());
    // A layer that replaces the link with a directory owns what lies beneath it.
    let mut ar = tar::Builder::new(Vec::new());
    let mut dir = tar::Header::new_gnu();
    dir.set_entry_type(tar::EntryType::Directory);
    dir.set_size(0);
    dir.set_mode(0o755);
    ar.append_data(&mut dir, "var/run/", &b""[..]).unwrap();
    let mut file = tar::Header::new_gnu();
    file.set_size(1);
    file.set_mode(0o644);
    ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
        .unwrap();
    apply_layer(
        Cursor::new(&ar.into_inner().unwrap()),
        dest,
        &mut Applied::default(),
    )
    .unwrap();
    assert!(dest.join("var/run").symlink_metadata().unwrap().is_dir());
    assert!(dest.join("var/run/app.pid").is_file());
    assert!(!dest.join("run/app.pid").exists());
}

#[test]
fn an_absolute_whiteout_deletes_as_its_relative_form_does() {
    // TASK-238. An absolute file path was extracted, but the same absolute marker path was
    // ignored, so `/etc/.wh.secret` left `etc/secret` in the image.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[
            ("/etc/secret", b"s"),
            ("/etc/keep", b"k"),
            ("./x/y", b"y"),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert!(dest.join("etc/secret").is_file());
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[
            ("/etc/.wh.secret", b""),
            ("./x/.wh..wh..opq", b""),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert!(
        !dest.join("etc/secret").exists(),
        "the absolute marker deletes"
    );
    assert!(dest.join("etc/keep").is_file(), "only the named file goes");
    assert_eq!(std::fs::read_dir(dest.join("x")).unwrap().count(), 0);
}

#[test]
fn a_whiteout_with_a_dotdot_part_deletes_what_its_clean_path_names() {
    // TASK-250. `etc/../etc/.wh.keep` was skipped, so `etc/keep` stayed in the image.
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[
            ("etc/keep", b"k"),
            ("etc/gone", b"g"),
            ("etc/other", b"o"),
            ("top", b"t"),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[
            ("etc/../etc/.wh.keep", b""),
            ("/a/b/../../.wh.top", b""),
            // Rooted, so the `..` stops at `/`, as Go's `filepath.Clean` stops it.
            ("/../etc/.wh.gone", b""),
        ])),
        &dest,
        &mut applied,
    )
    .unwrap();
    assert!(
        !dest.join("etc/keep").exists(),
        "the cleaned marker deletes"
    );
    assert!(
        !dest.join("etc/gone").exists(),
        "a rooted `..` stops at the root"
    );
    assert!(
        !dest.join("top").exists(),
        "a marker cleaned to the root deletes"
    );
    assert!(dest.join("etc/other").is_file(), "only the named file goes");
}

#[test]
fn a_whiteout_that_climbs_above_the_root_refuses_the_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[("etc/keep", b"k"), ("etc/gone", b"g")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    for marker in ["../.wh.x", "etc/../../.wh.keep", "./../etc/.wh.keep"] {
        // The earlier marker in the same layer is not applied either.
        let err = apply_layer(
            Cursor::new(&tar_of_raw_names(&[("etc/.wh.gone", b""), (marker, b"")])),
            &dest,
            &mut applied,
        )
        .expect_err(marker);
        assert!(
            format!("{err:#}").contains("leaves the image root"),
            "{marker}: {err:#}"
        );
        assert!(dest.join("etc/gone").is_file(), "{marker}");
        assert!(dest.join("etc/keep").is_file(), "{marker}");
    }
}

#[test]
fn an_entry_with_a_dotdot_part_refuses_the_layer_before_its_whiteouts_run() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[("etc/keep", b"k"), ("etc/gone", b"g")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    for entry in ["../x", "etc/../../x", "etc/../y"] {
        // The whiteout and the plain file stored before the entry are not applied either.
        let err = apply_layer(
            Cursor::new(&tar_of_raw_names(&[
                ("etc/.wh.gone", b""),
                ("new", b"n"),
                (entry, b"e"),
            ])),
            &dest,
            &mut applied,
        )
        .expect_err(entry);
        assert!(
            format!("{err:#}").contains("escapes the target"),
            "{entry}: {err:#}"
        );
        assert!(dest.join("etc/gone").is_file(), "{entry}");
        assert!(dest.join("etc/keep").is_file(), "{entry}");
        assert!(!dest.join("new").exists(), "{entry}");
    }
}

#[test]
fn a_hard_link_above_the_root_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(tmp.path().join("secret"), b"s").unwrap();
    // A raw header: tar's builder refuses a `..` link name itself.
    let mut h = tar::Header::new_gnu();
    h.set_path("b").unwrap();
    h.set_entry_type(tar::EntryType::Link);
    let target = b"../secret";
    h.as_gnu_mut().unwrap().linkname[..target.len()].copy_from_slice(target);
    h.set_size(0);
    h.set_mode(0o644);
    h.set_cksum();
    let mut ar = tar::Builder::new(Vec::new());
    ar.append(&h, &b""[..]).unwrap();
    let layer = ar.into_inner().unwrap();
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
    assert!(format!("{err:#}").contains("outside the target"), "{err:#}");
    assert!(!dest.join("b").exists());
}

#[test]
fn a_hard_link_above_the_root_refuses_the_layer_before_its_whiteouts_run() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut applied = Applied::default();
    apply_layer(
        Cursor::new(&tar_of_raw_names(&[("etc/gone", b"g")])),
        &dest,
        &mut applied,
    )
    .unwrap();
    for (target, why) in [
        (&b"../secret"[..], "outside the target"),
        (b"etc/../..", "outside the target"),
        (b"/", "the target itself"),
    ] {
        let mut ar = tar::Builder::new(Vec::new());
        let mut wh = tar::Header::new_gnu();
        wh.set_size(0);
        wh.set_mode(0o644);
        ar.append_data(&mut wh, "etc/.wh.gone", &b""[..]).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_path("b").unwrap();
        h.set_entry_type(tar::EntryType::Link);
        h.as_gnu_mut().unwrap().linkname[..target.len()].copy_from_slice(target);
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        ar.append(&h, &b""[..]).unwrap();
        let err =
            apply_layer(Cursor::new(&ar.into_inner().unwrap()), &dest, &mut applied).unwrap_err();
        assert!(format!("{err:#}").contains(why), "{err:#}");
        assert!(dest.join("etc/gone").is_file(), "{err:#}");
    }
}

#[test]
fn a_truncated_layer_fails_before_changing_anything() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("keep"), b"k").unwrap();
    let tar = tar_of(&[(".wh.keep", b""), ("big", &[7; 2000])]);
    // Each cut ends inside `big`: in its header, its data, and its padding.
    for cut in [512 + 300, 1024 + 1000, 1024 + 2000 + 10] {
        let err =
            apply_layer(Cursor::new(&tar[..cut]), &dest, &mut Default::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("reading layer"),
            "{cut}: {err:#}"
        );
        assert!(dest.join("keep").exists(), "{cut}: the whiteout ran");
        assert!(
            !dest.join("big").exists(),
            "{cut}: a short file was written"
        );
    }
    // Cut right after the last entry's padding: no end marker, which Go's reader accepts.
    let n = apply_layer(
        Cursor::new(&tar[..1024 + 2048]),
        &dest,
        &mut Default::default(),
    )
    .unwrap();
    assert_eq!(n, 1);
}

#[test]
fn a_layer_with_data_after_its_end_marker_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let tar = tar_of(&[("a", b"x")]);

    // Zeros past the end are only padding to a record size.
    let mut padded = tar.clone();
    padded.resize(tar.len() + 10240, 0);
    assert_eq!(
        apply_layer(Cursor::new(&padded), &dest, &mut Default::default()).unwrap(),
        1
    );

    // An entry hidden after the end marker, as a reader that skips zeros would find it.
    let mut hidden = tar.clone();
    hidden.extend(tar_of(&[("hidden", b"y")]));
    let mut garbage = tar;
    garbage.push(1);
    for layer in [hidden, garbage] {
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
        assert!(err.to_string().contains("after the end"), "{err:#}");
    }
    assert!(!dest.join("hidden").exists());
}
