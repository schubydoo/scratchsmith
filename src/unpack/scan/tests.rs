use super::*;
use crate::unpack::fixtures::{
    ended, pax, raw_entry, raw_name, tar_entries, tar_of, tar_of_raw_names, tar_raw,
};
use crate::unpack::layer::{apply_layer, Applied};
use crate::unpack::limits::META_MAX;
use crate::unpack::sorted::READ;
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
    let dir = |p: &str| {
        let mut held = scan.entries.all();
        held.enter(p.as_bytes());
        held.here().unwrap().dir
    };
    assert!(dir("d") && dir("e") && !dir("f"));
}

// TASK-429 (F51): a later directory entry for the same path does not hide the symlink or
// file that the layer added there first, so the marker beneath it is still refused.
#[test]
fn a_whiteout_beneath_a_path_the_layer_once_adds_as_a_non_directory_is_refused() {
    use tar::EntryType::{Directory, Regular, Symlink};
    for first in [Symlink, Regular] {
        let target = if first == Symlink { "elsewhere" } else { "" };
        let layer = tar_entries(&[
            ("q", first, 0o777, target),
            ("q/.wh.x", Regular, 0o755, ""),
            ("q/", Directory, 0o755, ""),
        ]);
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

// The same with the directory entry first.
#[test]
fn a_whiteout_beneath_a_directory_that_the_layer_turns_into_a_link_is_refused() {
    use tar::EntryType::{Directory, Regular, Symlink};
    let layer = tar_entries(&[
        ("q/", Directory, 0o755, ""),
        ("q/.wh.x", Regular, 0o755, ""),
        ("q", Symlink, 0o777, "elsewhere"),
    ]);
    let tmp = tempfile::tempdir().unwrap();
    let err = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("beneath \"q\", which the same layer adds"),
        "{err}"
    );
}

// The checks go through the whiteouts by path, and the error still names the first in the tar.
#[test]
fn the_first_refused_whiteout_of_the_tar_is_the_one_in_the_error() {
    let layer = tar_of(&[
        ("ok/.wh.x", b""),
        ("m/.wh.x", b""),
        ("z/.wh.x", b""),
        ("a/.wh.x", b""),
        ("a/x", b""),
        ("m/x", b""),
        ("z/x", b""),
    ]);
    let tmp = tempfile::tempdir().unwrap();
    let err = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
    assert!(err.to_string().contains("both deletes \"m/x\""), "{err}");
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
            tar_entries(&[("a", Symlink, 0o777, "b"), ("a/.wh.x", Regular, 0o644, "")]),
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

// A layer that holds `u`, `v/w` and then a PAX global header named `name`, whose records are `body`.
fn global_header_layer(name: &[u8], body: &[u8]) -> Vec<u8> {
    let (mut global, body) = raw_name(name, body);
    global.set_entry_type(tar::EntryType::XGlobalHeader);
    tar_raw(vec![
        raw_name(b"u", b"u"),
        raw_name(b"v/w", b"w"),
        (global, body),
    ])
}

// Apply `layer` over a tree that holds `low` and `d/f`.
fn over_a_lower_tree(layer: &[u8]) -> (tempfile::TempDir, Result<usize>) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("low"), b"low").unwrap();
    std::fs::create_dir(tmp.path().join("d")).unwrap();
    std::fs::write(tmp.path().join("d/f"), b"f").unwrap();
    let applied = apply_layer(Cursor::new(layer), tmp.path(), &mut Applied::default());
    (tmp, applied)
}

// TASK-862: some runtimes act on the name of a PAX global header, as its header or its own `path`
// record gives it.
#[test]
fn a_pax_global_header_whose_name_a_runtime_acts_on_refuses_the_layer() {
    const DIR: &str = "some container runtimes make the directory";
    const DOTS: &str = "has a `..` part";
    const MARKER: &str = "is a whiteout marker";
    const ROOT: &str = "is the image root";
    const USED: &str = "has a file or directory of that name";
    for (name, want) in [
        ("low/x", DIR),
        ("u/x", DIR),
        ("../x", DOTS),
        ("..", DOTS),
        ("d/.wh.f", MARKER),
        ("d/.wh..wh..opq", MARKER),
        (".wh.low", MARKER),
        (".wh..wh..opq", MARKER),
        ("/.wh.low/", MARKER),
        (".", ROOT),
        ("/", ROOT),
        // In the layer, as a directory that it implies, and in the layers below.
        ("u", USED),
        ("v", USED),
        ("low", USED),
        ("./low", USED),
        ("/d/", USED),
        ("d/f", USED),
    ] {
        // `pax` makes the record. A later `path` wins, and an empty one counts as none.
        let record = pax(&[("path", "first"), ("path", name)]).1;
        for (header, body) in [
            (name, pax(&[("comment", "a")]).1),
            (name, pax(&[("path", "")]).1),
            ("pax_global_header", record),
        ] {
            let layer = global_header_layer(header.as_bytes(), &body);
            let (tmp, applied) = over_a_lower_tree(&layer);
            let err = format!("{:#}", applied.unwrap_err());
            assert!(
                err.contains("refusing PAX global header") && err.contains(want),
                "{name} as {header}: {err}"
            );
            assert!(
                !tmp.path().join("u").exists(),
                "{name}: refused before a write"
            );
            assert!(tmp.path().join("low").is_file() && tmp.path().join("d/f").is_file());
        }
    }
}

#[test]
fn a_pax_global_header_that_a_runtime_cannot_read_refuses_the_layer() {
    let mut long = b"1048600 comment=".to_vec();
    long.resize(1_048_599, b'a');
    long.push(b'\n');
    for (body, want) in [
        (&b"99 comment=a\n"[..], "a malformed record"),
        (b"12 path=a\0b\n", "a malformed record"),
        (&long, "longer than 1048576 bytes"),
    ] {
        let layer = global_header_layer(b"pax_global_header", body);
        let (tmp, applied) = over_a_lower_tree(&layer);
        let err = format!("{:#}", applied.unwrap_err());
        assert!(err.contains(want), "{want}: {err}");
        assert!(!tmp.path().join("u").exists());
    }
}

// `git archive` starts its tar with this header, and `docker import` keeps it in the layer.
// Python's `tarfile` writes the second name, and GNU tar one in `$TMPDIR`.
#[test]
fn a_pax_global_header_with_an_unused_name_unpacks() {
    let body = pax(&[("comment", "0123456789abcdef0123456789abcdef01234567")]).1;
    for name in ["pax_global_header", "././@PaxHeader", "/d/GlobalHead.1"] {
        let (tmp, applied) = over_a_lower_tree(&global_header_layer(name.as_bytes(), &body));
        assert_eq!(applied.unwrap(), 2, "{name}");
        let mut names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["d", "low", "u", "v"], "{name}");
    }
}

// Apply `layer` as `over_a_lower_tree` does, and return the warnings of the layer too.
fn warnings_over_a_lower_tree(
    layer: Vec<(tar::Header, Vec<u8>)>,
) -> (tempfile::TempDir, Vec<String>) {
    let (tmp, applied) = over_a_lower_tree(&tar_raw(vec![]));
    assert_eq!(applied.unwrap(), 0);
    let mut applied = Applied::default();
    apply_layer(Cursor::new(&tar_raw(layer)), tmp.path(), &mut applied).unwrap();
    let warnings = applied.warnings(tmp.path()).unwrap().collect();
    (tmp, warnings)
}

// GNU tar names its header in `/tmp`, and `docker import` keeps it in an image with no `/tmp`. All
// that a runtime changes for it is that directory.
#[test]
fn a_pax_global_header_in_an_absent_directory_gets_a_warning() {
    for (name, dir) in [
        ("tmp/GlobalHead.1", "tmp"),
        ("/tmp/GlobalHead.1", "tmp"),
        ("d/tmp/GlobalHead.1", "d/tmp"),
        ("tmp/a/b/GlobalHead.1", "tmp"),
        ("d/tmp/a/GlobalHead.1", "d/tmp"),
    ] {
        let (tmp, warnings) =
            warnings_over_a_lower_tree(vec![raw_name(b"u", b"u"), global_header(name)]);
        let shown = name.trim_start_matches('/');
        assert_eq!(
            warnings,
            [format!(
                "some container runtimes make the directory \"{dir}\" for PAX global header \
                 \"{shown}\" in a layer; unpack does not"
            )]
        );
        assert!(tmp.path().join("u").is_file());
        assert!(!tmp.path().join(dir).exists(), "{name}");
    }
    // A directory that is there needs none.
    for layer in [
        vec![global_header("d/GlobalHead.1")],
        vec![global_header("tmp/GlobalHead.1"), directory("tmp")],
        vec![global_header("tmp/GlobalHead.1"), raw_name(b"tmp/a", b"")],
        vec![global_header("GlobalHead.1")],
    ] {
        let (_tmp, warnings) = warnings_over_a_lower_tree(layer);
        assert_eq!(warnings, Vec::<String>::new());
    }
}

// The warning is about the final tree, so it goes once that holds the directory, or once the directory
// is replaced, or a directory above it is deleted.
#[test]
fn a_directory_that_a_later_write_makes_or_removes_gets_no_warning() {
    use tar::EntryType::Symlink;
    let global = || vec![global_header("tmp/a/GlobalHead.1")];
    let deep = format!("{}/", "d".repeat(200)).repeat(25);
    let long = "x".repeat(300);
    let in_record = |name: &str| {
        let mut e = raw_name(b"g", &pax(&[("path", name)]).1);
        e.0.set_entry_type(tar::EntryType::XGlobalHeader);
        vec![e]
    };
    let mut deep_dir = directory("d");
    deep_dir.0.set_size(0);
    let deep_layer = {
        let (mut x, body) = pax(&[("path", &*deep)]);
        x.set_mode(0o644);
        vec![(x, body), deep_dir]
    };
    let through_a_link = vec![
        global_header("tmp/GlobalHead.1"),
        linked("z", Symlink, "."),
        raw_name(b"z/tmp/f", b""),
    ];
    for (case, layers, want) in [
        ("another", vec![global(), vec![directory("b")]], Some("tmp")),
        ("made", vec![global(), vec![directory("tmp/a")]], None),
        (
            "made in part",
            vec![global(), vec![directory("tmp")]],
            Some("tmp/a"),
        ),
        ("made through a link", vec![through_a_link], None),
        (
            "made past PATH_MAX",
            vec![in_record(&format!("{deep}g")), deep_layer],
            None,
        ),
        // Not known to be absent.
        (
            "a name that cannot be opened",
            vec![in_record(&format!("tmp/{long}/g")), vec![directory("tmp")]],
            None,
        ),
        ("a file", vec![global(), vec![raw_name(b"tmp", b"")]], None),
        (
            "a link",
            vec![global(), vec![linked("tmp", Symlink, "d")]],
            None,
        ),
        (
            "deleted above",
            vec![
                vec![directory("p"), global_header("p/q/GlobalHead.1")],
                vec![raw_name(b".wh.p", b"")],
            ],
            None,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        for layer in layers {
            apply_layer(Cursor::new(&tar_raw(layer)), tmp.path(), &mut applied).unwrap();
        }
        let warnings: Vec<_> = applied.warnings(tmp.path()).unwrap().collect();
        assert_eq!(
            warnings.len(),
            usize::from(want.is_some()),
            "{case}: {warnings:?}"
        );
        if let Some(dir) = want {
            assert!(
                warnings[0].contains(&format!("the directory \"{dir}\" for")),
                "{case}: {warnings:?}"
            );
        }
    }
}

// A failed lookup in the layers below does not mean that nothing is there. The host path of a lower
// file can pass PATH_MAX, since the entry was written by its directory.
#[test]
fn a_pax_global_header_whose_name_cannot_be_looked_up_refuses_the_layer() {
    let deep = format!("{}/", "d".repeat(200)).repeat(25);
    let in_record = |name: &str| {
        let mut e = raw_name(b"g", &pax(&[("path", name)]).1);
        e.0.set_entry_type(tar::EntryType::XGlobalHeader);
        tar_raw(vec![raw_name(b"u", b""), e])
    };
    for name in [
        format!("{deep}f"),
        // Only the last part does not fit.
        "x".repeat(300),
        format!("{deep}absent/g"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        let lower = tar_entries(&[(&*format!("{deep}f"), None, 0o644, "f")]);
        apply_layer(Cursor::new(&lower), tmp.path(), &mut applied).unwrap();
        let layer = in_record(&name);
        let err = apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("cannot look up") && err.contains("name too long"),
            "{err}"
        );
        assert!(!tmp.path().join("u").exists());
    }
}

fn global_header(name: &str) -> (tar::Header, Vec<u8>) {
    let mut e = raw_name(name.as_bytes(), &pax(&[("comment", "a")]).1);
    e.0.set_entry_type(tar::EntryType::XGlobalHeader);
    e
}

fn linked(name: &str, kind: tar::EntryType, target: &str) -> (tar::Header, Vec<u8>) {
    let mut e = raw_name(name.as_bytes(), b"");
    e.0.set_entry_type(kind);
    e.0.set_link_name(target).unwrap();
    e
}

fn directory(name: &str) -> (tar::Header, Vec<u8>) {
    let mut e = raw_name(name.as_bytes(), b"");
    e.0.set_entry_type(tar::EntryType::Directory);
    e
}

// A runtime makes the directories above the name, so none may be something else, or be deleted.
#[test]
fn a_pax_global_header_beneath_a_link_a_file_or_a_deleted_directory_refuses_the_layer() {
    use tar::EntryType::Symlink;
    let global = || global_header("tmp/GlobalHead.1");
    // The place of the directory in the tar does not matter.
    for layer in [
        vec![global(), directory("tmp/")],
        vec![directory("tmp/"), global()],
    ] {
        let (tmp, applied) = over_a_lower_tree(&tar_raw(layer));
        assert_eq!(applied.unwrap(), 1);
        let mut inside = std::fs::read_dir(tmp.path().join("tmp")).unwrap();
        assert!(inside.next().is_none());
    }
    // An entry beneath the directory makes it too, whichever comes first.
    for layer in [
        vec![global(), raw_name(b"tmp/a", b"")],
        vec![raw_name(b"tmp/a", b""), global()],
    ] {
        let (_tmp, applied) = over_a_lower_tree(&tar_raw(layer));
        assert_eq!(applied.unwrap(), 1);
    }
    let below = || global_header("d/e/GlobalHead.1");
    for (case, layer) in [
        ("a file", vec![raw_name(b"tmp", b""), global()]),
        (
            "a link, then a directory",
            vec![linked("tmp", Symlink, "d"), global(), directory("tmp")],
        ),
        ("a lower link", vec![global_header("d/l/GlobalHead.1")]),
        (
            "a lower link, with an entry beneath it",
            vec![global_header("d/l/GlobalHead.1"), raw_name(b"d/l/a", b"")],
        ),
        (
            "a directory over a lower link",
            vec![global_header("d/l/GlobalHead.1"), directory("d/l")],
        ),
        ("deleted", vec![raw_name(b"d/.wh.e", b""), below()]),
        (
            "deleted, but absent",
            vec![raw_name(b".wh.tmp", b""), global()],
        ),
        (
            "deleted beneath an absent directory",
            vec![
                raw_name(b"tmp/.wh.a", b""),
                global_header("tmp/a/GlobalHead.1"),
            ],
        ),
        (
            "another header names it",
            vec![global_header("tmp"), global()],
        ),
        ("deleted above", vec![raw_name(b".wh.d", b""), below()]),
        ("cleared", vec![raw_name(b"d/.wh..wh..opq", b""), below()]),
        (
            "cleared, with an entry beneath it",
            vec![
                raw_name(b"d/.wh..wh..opq", b""),
                raw_name(b"d/e/a", b""),
                below(),
            ],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("d/e")).unwrap();
        std::os::unix::fs::symlink("e", tmp.path().join("d/l")).unwrap();
        let layer = tar_raw(layer);
        let applied = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
        let err = format!("{:#}", applied.unwrap_err());
        assert!(
            err.contains("some container runtimes make the directory \""),
            "{case}: {err}"
        );
        assert!(tmp.path().join("d/e").is_dir(), "{case}");
    }
}

// A runtime acts on a header before every entry when it has written nothing of the layer yet.
#[test]
fn a_leading_pax_global_header_is_not_checked_against_what_its_layer_adds() {
    use tar::EntryType::Symlink;
    const DIR: &str = "some container runtimes make the directory";
    const USED: &str = "has a file or directory of that name";
    let tmp_header = || global_header("tmp/GlobalHead.1");
    for (case, layer) in [
        (
            "git archive of a tree that has a file of that name",
            vec![
                global_header("pax_global_header"),
                raw_name(b"a.txt", b"a"),
                raw_name(b"pax_global_header", b"mine"),
            ],
        ),
        (
            "GNU tar of a tree where /tmp is a link",
            vec![tmp_header(), linked("tmp", Symlink, "d")],
        ),
        ("a file above", vec![tmp_header(), raw_name(b"tmp", b"")]),
        (
            "a link over the lower directory above",
            vec![global_header("d/G"), linked("d", Symlink, "low")],
        ),
        (
            "an entry that lands there through a link",
            vec![
                global_header("foo"),
                linked("z", Symlink, "."),
                raw_name(b"z/foo", b"F"),
            ],
        ),
        (
            "two headers",
            vec![global_header("g"), global_header("h"), raw_name(b"h", b"")],
        ),
    ] {
        let entries = layer.len();
        let (tmp, warnings) = warnings_over_a_lower_tree(layer);
        assert_eq!(warnings, Vec::<String>::new(), "{case}");
        assert!(tmp.path().join("low").is_file() && entries > 1, "{case}");
    }
    let (_tmp, warnings) =
        warnings_over_a_lower_tree(vec![global_header("tmp/a/G"), directory("tmp")]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("the directory \"tmp/a\" for"));

    let foo = || vec![global_header("foo"), raw_name(b"foo", b"")];
    let after = |first| [vec![first], foo()].concat();
    for (case, layer, want) in [
        ("in use below", vec![global_header("d/f")], USED),
        (
            "a lower file above, which the layer replaces with a link",
            vec![global_header("low/G"), linked("low", Symlink, "d")],
            DIR,
        ),
        (
            "a directory that a whiteout covers",
            vec![global_header("tmp/G"), raw_name(b".wh.tmp", b"")],
            DIR,
        ),
        (
            "a file that an opaque whiteout covers",
            vec![
                global_header("d/x/G"),
                raw_name(b"d/.wh..wh..opq", b""),
                raw_name(b"d/x", b""),
            ],
            DIR,
        ),
        (
            "another header names the directory, which the layer adds too",
            vec![
                global_header("p"),
                global_header("p/G"),
                raw_name(b"p/x", b""),
            ],
            DIR,
        ),
        (
            "a later header has the name too",
            [foo(), vec![global_header("foo")]].concat(),
            USED,
        ),
        ("after a file", after(raw_name(b"u", b"")), USED),
        ("after the root", after(directory("./")), USED),
        ("after a whiteout", after(raw_name(b".wh.q", b"")), USED),
    ] {
        let (tmp, applied) = over_a_lower_tree(&tar_raw(layer));
        let err = format!("{:#}", applied.unwrap_err());
        assert!(err.contains(want), "{case}: {err}");
        assert!(tmp.path().join("low").is_file(), "{case}");
        assert!(!tmp.path().join("foo").exists(), "{case}");
    }
}

// The layer's own links lead an entry to another place than its path says.
#[test]
fn a_pax_global_header_named_as_the_place_where_an_entry_lands_refuses_the_layer() {
    use tar::EntryType::{Link, Symlink};
    let here = || linked("z", Symlink, ".");
    for (case, layer) in [
        (
            "the place",
            vec![here(), raw_name(b"z/foo", b"F"), global_header("foo")],
        ),
        (
            "beneath it, and the header before it",
            vec![here(), global_header("foo"), raw_name(b"z/foo/a", b"F")],
        ),
        (
            "through a hard link to a link",
            vec![
                here(),
                linked("y", Link, "z"),
                raw_name(b"y/foo", b"F"),
                global_header("foo"),
            ],
        ),
        (
            "a link in place of the directory above it",
            vec![here(), linked("z/d", Symlink, "v"), global_header("d/G")],
        ),
    ] {
        let (_tmp, applied) = over_a_lower_tree(&tar_raw(layer));
        let err = format!("{:#}", applied.unwrap_err());
        assert!(err.contains("delete by that name"), "{case}: {err}");
    }
    // A directory there merges, and another name does not count.
    let layer = vec![
        here(),
        directory("z/d"),
        raw_name(b"z/fo", b"F"),
        raw_name(b"z/d/H", b"F"),
        global_header("d/G"),
        global_header("foo"),
    ];
    let (_tmp, applied) = over_a_lower_tree(&tar_raw(layer));
    assert_eq!(applied.unwrap(), 4);
}

// A target where a lower layer made `var/run -> /run`, which holds `old.pid`.
//
// TASK-315 (F6). unpack followed `var/run -> /run`; a runtime that extracts each layer
// on its own makes `var/run` a directory over the link instead.
fn lower_var_run_link() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let first = tar_entries(&[("var/run", tar::EntryType::Symlink, 0o777, "/run")]);
    apply_layer(Cursor::new(&first), tmp.path(), &mut Applied::default()).unwrap();
    std::fs::create_dir_all(tmp.path().join("run")).unwrap();
    std::fs::write(tmp.path().join("run/old.pid"), b"0").unwrap();
    tmp
}

// `layer` is refused over `lower_var_run_link`, and leaves the link and `/run` as they were.
#[track_caller]
fn assert_refused_beneath_the_link(layer: &[u8]) {
    let tmp = lower_var_run_link();
    let dest = tmp.path();
    let err = apply_layer(Cursor::new(layer), dest, &mut Applied::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("a symlink from a lower layer"),
        "{err:#}"
    );
    // The scan's words. The walk would refuse most of these later, in other words.
    assert!(format!("{err:#}").contains("it lies beneath"), "{err:#}");
    assert!(!dest.join("run/app.pid").exists());
    assert!(dest.join("run/old.pid").is_file());
    assert!(dest
        .join("var/run")
        .symlink_metadata()
        .unwrap()
        .is_symlink());
}

#[test]
fn an_entry_beneath_a_lower_layers_symlink_refuses_the_layer() {
    assert_refused_beneath_the_link(&tar_of(&[("var/run/app.pid", b"1")]));
}

#[test]
fn a_whiteout_beneath_a_lower_layers_symlink_refuses_the_layer() {
    assert_refused_beneath_the_link(&tar_of(&[("var/run/.wh.old.pid", b"")]));
}

// The layer makes `var/run` itself only after the entry beneath it, so the lower link
// is still there when that entry is written (review of PR 722).
fn var_run_after_its_entry(kind: tar::EntryType, target: &str) -> Vec<u8> {
    tar_entries(&[
        ("var/run/app.pid", None, 0o644, "1"),
        ("var/run", Some(kind), 0o755, target),
    ])
}

#[test]
fn an_entry_before_the_directory_that_replaces_a_lower_symlink_refuses_the_layer() {
    let layer = var_run_after_its_entry(tar::EntryType::Directory, "");
    assert_refused_beneath_the_link(&layer);
}

#[test]
fn an_entry_before_the_file_that_replaces_a_lower_symlink_refuses_the_layer() {
    let layer = var_run_after_its_entry(tar::EntryType::Regular, "");
    assert_refused_beneath_the_link(&layer);
}

#[test]
fn an_entry_before_the_symlink_that_replaces_a_lower_symlink_refuses_the_layer() {
    let layer = var_run_after_its_entry(tar::EntryType::Symlink, "elsewhere");
    assert_refused_beneath_the_link(&layer);
}

// A directory that the layer makes over a lower directory merges with it, so the lower
// link beneath that directory is still there (second review of PR 722).
#[test]
fn a_directory_over_a_lower_directory_keeps_the_symlink_beneath_it() {
    assert_refused_beneath_the_link(&tar_entries(&[
        ("var/", Some(tar::EntryType::Directory), 0o755, ""),
        ("var/run/app.pid", None, 0o644, "1"),
    ]));
}

// A layer that replaces the link with a directory owns what lies beneath it.
#[test]
fn a_layer_that_replaces_a_lower_symlink_with_a_directory_owns_what_lies_beneath() {
    let tmp = lower_var_run_link();
    let dest = tmp.path();
    let layer = tar_entries(&[
        ("var/run/", Some(tar::EntryType::Directory), 0o755, ""),
        ("var/run/app.pid", None, 0o644, "1"),
    ]);
    apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap();
    assert!(dest.join("var/run").symlink_metadata().unwrap().is_dir());
    assert!(dest.join("var/run/app.pid").is_file());
    assert!(!dest.join("run/app.pid").exists());
}

// Every path beneath `dir`, sorted, a directory with a `/` at its end and a link with its target.
fn tree_of(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let (path, kind) = entry.map(|e| (e.path(), e.file_type().unwrap())).unwrap();
            let rel = path.strip_prefix(dir).unwrap().display().to_string();
            if kind.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                found.push(format!("{rel} -> {}", target.display()));
            } else if kind.is_dir() {
                found.push(format!("{rel}/"));
                open.push(path);
            } else {
                found.push(rel);
            }
        }
    }
    found.sort();
    found
}

// TASK-1014: podman writes such a marker for a directory that a build made in place of a link.
#[test]
fn a_marker_beneath_a_link_that_the_layer_replaced_before_it_deletes_nothing() {
    use tar::EntryType::Directory;
    let dir = |path| (path, Some(Directory), 0o755, "");
    let file = |path| (path, None, 0o644, "");
    for (lower_link, layer, want) in [
        (
            ("var/run", "/run"),
            vec![
                dir("var/run/"),
                file("var/run/.wh..wh..opq"),
                file("var/run/f"),
            ],
            &["var/", "var/run/", "var/run/f"][..],
        ),
        (
            ("var/run", "../run"),
            vec![
                dir("var/"),
                dir("var/run/"),
                file("var/run/f"),
                file("var/run/.wh.old.pid"),
                file("var/run/.wh.d"),
            ],
            &["var/", "var/run/", "var/run/f"],
        ),
        // The replaced link is higher up, and the marker names what it led to.
        (
            ("var", "/"),
            vec![
                dir("var/"),
                dir("var/run/"),
                dir("var/run/d/"),
                file("var/run/d/.wh..wh..opq"),
                file("var/run/.wh.old.pid"),
            ],
            &["var/", "var/run/", "var/run/d/"],
        ),
        (
            ("var/run", "/none"),
            vec![dir("var/run/"), file("var/run/.wh..wh..opq")],
            &["var/", "var/run/"],
        ),
        // Another marker clears the directory of the link.
        (
            ("var/run", "/run"),
            vec![
                file("var/.wh..wh..opq"),
                dir("var/run/"),
                file("var/run/.wh.old.pid"),
            ],
            &["var/", "var/run/"],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        let first = tar_entries(&[
            ("run/old.pid", None, 0o644, ""),
            ("run/d/x", None, 0o644, ""),
            (
                lower_link.0,
                Some(tar::EntryType::Symlink),
                0o777,
                lower_link.1,
            ),
        ]);
        apply_layer(Cursor::new(&first), dest, &mut Applied::default()).unwrap();
        let layer = tar_entries(&layer);
        apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap();
        let kept = ["run/", "run/d/", "run/d/x", "run/old.pid"];
        assert_eq!(tree_of(dest), [&kept[..], want].concat(), "{lower_link:?}");
    }
}

// Runtimes delete or make other files for these. With an entry for each directory, before what lies
// in it, they agree.
#[test]
fn a_marker_in_a_replaced_directory_that_lacks_an_entry_refuses_the_layer() {
    use tar::EntryType::{Directory, Symlink};
    let dir = |path| (path, Some(Directory), 0o755, "");
    let file = |path| (path, None, 0o644, "");
    let opaque = file("var/run/.wh..wh..opq");
    let mut unpacked = Vec::new();
    for (case, layer) in [
        (
            "its own directory",
            vec![dir("var/run/"), file("var/run/c/.wh..wh..opq")],
        ),
        (
            "its own directory, which comes later",
            vec![dir("var/run/"), file("var/run/c/.wh.f"), dir("var/run/c/")],
        ),
        (
            "a directory of an earlier entry",
            vec![dir("var/run/"), file("var/run/i/f"), opaque],
        ),
        (
            "a directory further down",
            vec![
                dir("var/run/"),
                dir("var/run/a/"),
                dir("var/run/a/i/b/"),
                file("var/run/a/i/b/f"),
                opaque,
            ],
        ),
        (
            "a directory whose entry comes after what lies in it",
            vec![
                dir("var/run/"),
                file("var/run/i/f"),
                dir("var/run/i/"),
                opaque,
            ],
        ),
        (
            "an entry that a link of the layer leads there",
            vec![
                dir("var/run/"),
                ("z", Some(Symlink), 0o777, "var/run"),
                file("z/f"),
                opaque,
            ],
        ),
    ] {
        let tmp = lower_var_run_link();
        let dest = tmp.path();
        let before = tree_of(dest);
        let layer = tar_entries(&layer);
        match apply_layer(Cursor::new(&layer), dest, &mut Applied::default()) {
            Ok(_) => unpacked.push(case),
            Err(err) => {
                let err = format!("{err:#}");
                let why = err.contains("entry for each directory there");
                assert!(why, "{case}: {err}");
                assert_eq!(tree_of(dest), before, "{case}");
            }
        }
    }
    assert!(unpacked.is_empty(), "{unpacked:?}");
    // Neither an implied directory elsewhere nor a deep whole tree matters.
    let tmp = lower_var_run_link();
    let layer = tar_entries(&[
        file("q/i/f"),
        dir("var/run/"),
        dir("var/run/a/"),
        dir("var/run/a/b/"),
        file("var/run/a/b/f"),
        file("var/run/a-b"),
        file("var/run/a/.wh..wh..opq"),
        opaque,
    ]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert!(tmp.path().join("var/run/a/b/f").is_file());
    assert!(tmp.path().join("run/old.pid").is_file());
}

// 2.7.5 unpacked such a layer over a lower file, unless the marker is in the very directory that
// replaces the file and no earlier marker cleared that file.
#[test]
fn a_marker_in_a_replaced_file_that_lacks_an_entry_deletes_nothing() {
    use tar::EntryType::{Directory, Symlink};
    let dir = |path| (path, Some(Directory), 0o755, "");
    let file = |path| (path, None, 0o644, "");
    let link = |path, to| (path, Some(Symlink), 0o777, to);
    let cleared = |rest: &[_]| {
        let first = [dir("var/"), file("var/.wh..wh..opq"), dir("var/run/")];
        [&first[..], rest].concat()
    };
    let mut refused = Vec::new();
    for (layer, want) in [
        (
            vec![dir("var/run/"), file("var/run/c/.wh..wh..opq")],
            &["var/", "var/run/", "var/run/c/"][..],
        ),
        (
            vec![dir("var/run/"), file("var/run/c/.wh.f"), dir("var/run/c/")],
            &["var/", "var/run/", "var/run/c/"],
        ),
        (
            vec![
                dir("var/run/"),
                dir("var/run/c/"),
                file("var/run/c/.wh..wh..opq"),
                file("var/run/c/i/f"),
            ],
            &[
                "var/",
                "var/run/",
                "var/run/c/",
                "var/run/c/i/",
                "var/run/c/i/f",
            ],
        ),
        (
            vec![
                dir("var/run/"),
                dir("var/run/c/"),
                file("var/run/c/.wh.x"),
                link("z", "d"),
                file("z/g"),
            ],
            &["d/g", "var/", "var/run/", "var/run/c/", "z -> d"],
        ),
        (
            cleared(&[file("var/run/.wh..wh..opq"), file("var/run/i/f")]),
            &["var/", "var/run/", "var/run/i/", "var/run/i/f"],
        ),
        (
            cleared(&[file("var/run/.wh.q"), file("var/run/i/f")]),
            &["var/", "var/run/", "var/run/i/", "var/run/i/f"],
        ),
        (
            cleared(&[file("var/run/.wh..wh..opq"), link("z", "/d"), file("z/g")]),
            &["d/g", "var/", "var/run/", "z -> /d"],
        ),
        (
            cleared(&[file("var/run/.wh.q"), link("z", "/d"), file("z/g")]),
            &["d/g", "var/", "var/run/", "z -> /d"],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        let first = tar_entries(&[dir("d/"), file("d/f"), file("var/run")]);
        apply_layer(Cursor::new(&first), dest, &mut Applied::default()).unwrap();
        let layer = tar_entries(&layer);
        match apply_layer(Cursor::new(&layer), dest, &mut Applied::default()) {
            Ok(_) => assert_eq!(tree_of(dest), [&["d/", "d/f"][..], want].concat()),
            Err(err) => refused.push(format!("{err:#}")),
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

// A runtime that applies a layer file by file deletes through the link that is still there.
#[test]
fn a_marker_before_the_directory_that_replaces_a_lower_symlink_refuses_the_layer() {
    use tar::EntryType::Directory;
    for marker in ["var/run/.wh..wh..opq", "var/run/.wh.old.pid"] {
        assert_refused_beneath_the_link(&tar_entries(&[
            ("var/", Some(Directory), 0o755, ""),
            (marker, None, 0o644, ""),
            ("var/run/", Some(Directory), 0o755, ""),
        ]));
    }
    // One marker after the directory does not let the one before it pass.
    assert_refused_beneath_the_link(&tar_entries(&[
        ("var/run/.wh.old.pid", None, 0o644, ""),
        ("var/run/", Some(Directory), 0o755, ""),
        ("var/run/.wh..wh..opq", None, 0o644, ""),
    ]));
}

// A directory above the link merges, so the marker still goes through the link.
#[test]
fn a_marker_beneath_a_lower_symlink_in_a_merged_directory_refuses_the_layer() {
    assert_refused_beneath_the_link(&tar_entries(&[
        ("var/", Some(tar::EntryType::Directory), 0o755, ""),
        ("var/run/.wh..wh..opq", None, 0o644, ""),
    ]));
}

// A lower file has nothing beneath it, so a marker there deletes nothing.
#[test]
fn a_marker_beneath_a_file_that_the_layer_replaced_deletes_nothing() {
    let layer = tar_entries(&[
        ("low/", Some(tar::EntryType::Directory), 0o755, ""),
        ("low/.wh..wh..opq", None, 0o644, ""),
        ("low/.wh.g", None, 0o644, ""),
        ("low/f", None, 0o644, ""),
    ]);
    let (tmp, applied) = over_a_lower_tree(&layer);
    assert_eq!(applied.unwrap(), 2);
    assert_eq!(tree_of(tmp.path()), ["d/", "d/f", "low/", "low/f"]);
}

// Runtimes make the directory of a marker, and a marker deletes nothing beneath a lower file
// (TASK-1016). Each tree is the one that podman shows with overlay storage, if that can load the layer.
// It cannot load `n/.wh.q` with `.wh.n`, `d/n/.wh.q` before `.wh.d`, nor the four rows where an entry
// beneath `z` comes before a marker. A warning says where its vfs storage can show another tree. A row
// with a plain marker beneath the file `low` has none, although vfs refuses it, unless a marker before
// it deletes `low`.
#[test]
fn a_marker_gets_its_directory_and_a_warning_where_runtimes_differ() {
    use tar::EntryType::{Directory, Symlink};
    let dir = |path| (path, Some(Directory), 0o755, "");
    let file = |path| (path, None, 0o644, "");
    let link = |path, to| (path, Some(Symlink), 0o777, to);
    let opaque = file("d/.wh..wh..opq");
    let all = ["d/", "d/f", "low"];
    let mut wrong = Vec::new();
    for (layer, want, warns) in [
        (vec![file("n/m/.wh.q")], &["d/", "d/f", "low", "n/", "n/m/"][..], ""),
        (vec![file("n/.wh..wh..opq")], &["d/", "d/f", "low", "n/"], ""),
        // Another marker deletes it, wherever it stands in the tar.
        (vec![file("n/.wh.q"), file(".wh.n")], &all, ""),
        (
            vec![file(".wh.d"), file("d/n/.wh.q")],
            &["low"],
            "the whiteout \"d/n/.wh.q\" comes after \".wh.d\", which deletes its directory",
        ),
        (vec![file("d/n/.wh.q"), file(".wh.d")], &["low"], ""),
        // An opaque one keeps it.
        (vec![opaque, file("d/e/.wh.q"), file("d/e/k/.wh.q")], &["d/", "d/e/", "d/e/k/", "low"], ""),
        (
            vec![file("d/n/.wh.q"), opaque],
            &["d/", "d/n/", "low"],
            "the whiteout \"d/.wh..wh..opq\" comes after \"d/n/.wh.q\", whose directory has no entry",
        ),
        (vec![opaque, file("d/n/.wh.q")], &["d/", "d/n/", "low"], ""),
        // Over a lower file.
        (vec![file("low/.wh.q")], &["d/", "d/f", "low/"], ""),
        (vec![file("low/a/.wh.q"), file("low/.wh.q")], &["d/", "d/f", "low/", "low/a/"], ""),
        (vec![file("low/a/.wh.q"), dir("low/")], &["d/", "d/f", "low/", "low/a/"], ""),
        (vec![dir("low/"), file("low/a/.wh..wh..opq")], &["d/", "d/f", "low/", "low/a/"], ""),
        (vec![file("low/.wh.q"), dir("low/")], &["d/", "d/f", "low/"], ""),
        (
            vec![file(".wh.low"), file("low/.wh.q")],
            &["d/", "d/f"],
            "the whiteout \"low/.wh.q\" comes after \".wh.low\", which deletes its directory",
        ),
        (
            vec![file("low/.wh..wh..opq")],
            &["d/", "d/f", "low/"],
            "the opaque whiteout \"low/.wh..wh..opq\" lies beneath a file of a lower layer",
        ),
        // A directory of the layer without an entry before the opaque marker.
        (
            vec![dir("d/"), file("d/i/g"), opaque],
            &["d/", "d/i/", "d/i/g", "low"],
            "the whiteout \"d/.wh..wh..opq\" comes after \"d/i/g\", whose directory has no entry before it",
        ),
        (
            vec![file("d/i/g"), opaque, dir("d/i/")],
            &["d/", "d/i/", "d/i/g", "low"],
            "comes after \"d/i/g\", whose directory",
        ),
        (
            vec![file("d/a/.wh..wh..opq"), dir("d/i/k/"), file("d/i/k/g"), opaque],
            &["d/", "d/a/", "d/i/", "d/i/k/", "d/i/k/g", "low"],
            "comes after \"d/i/k\", whose directory",
        ),
        (vec![file("d/g"), opaque], &["d/", "d/g", "low"], ""),
        (vec![dir("d/i/"), file("d/i/g"), opaque], &["d/", "d/i/", "d/i/g", "low"], ""),
        (vec![opaque, file("d/i/g")], &["d/", "d/i/", "d/i/g", "low"], ""),
        (vec![file("d/i/g"), file("d/.wh.f")], &["d/", "d/i/", "d/i/g", "low"], ""),
        (vec![file("e/i/g"), opaque], &["d/", "e/", "e/i/", "e/i/g", "low"], ""),
        // Written through a link of the layer.
        (
            vec![link("z", "d"), file("z/g"), opaque],
            &["d/", "d/g", "low", "z -> d"],
            "the whiteout \"d/.wh..wh..opq\" comes after \"z/g\", which lies beneath a file or link",
        ),
        (
            vec![link("z", "d"), file("z/f"), file("d/.wh.f")],
            &["d/", "d/f", "low", "z -> d"],
            "the whiteout \"d/.wh.f\" comes after \"z/f\", which lies",
        ),
        // Also if the directory there has a later entry.
        (
            vec![link("z", "d"), file("z/i/g"), opaque, dir("z/i/")],
            &["d/", "d/i/", "d/i/g", "low", "z -> d"],
            "the whiteout \"d/.wh..wh..opq\" comes after \"z/i/g\", which lies",
        ),
        (
            vec![link("z", "d"), file("z/i/f"), file("d/i/.wh.f"), dir("z/i/")],
            &["d/", "d/f", "d/i/", "d/i/f", "low", "z -> d"],
            "the whiteout \"d/i/.wh.f\" comes after \"z/i/f\", which lies",
        ),
        (vec![file("d/.wh.f"), link("z", "d"), file("z/f")], &["d/", "d/f", "low", "z -> d"], ""),
    ] {
        let (tmp, _) = over_a_lower_tree(&tar_raw(vec![]));
        let mut applied = Applied::default();
        let done = apply_layer(Cursor::new(&tar_entries(&layer)), tmp.path(), &mut applied);
        let warnings: Vec<_> = applied.warnings(tmp.path()).unwrap().collect();
        let warned = match (&warnings[..], warns) {
            ([], "") => true,
            ([text], why) if !why.is_empty() => {
                let start = "some container runtimes can show other files than the unpacked tree holds: ";
                text.starts_with(start) && text.contains(why)
            }
            _ => false,
        };
        let tree = tree_of(tmp.path());
        if done.is_err() || tree != want || !warned {
            wrong.push(format!("{layer:?}: {done:?} {tree:?} {warnings:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// The layers below lack that directory, or have a file at it or above it (TASK-1081). podman with overlay
// storage shows these trees where it can load the layer, mostly in one of the two orders. Its vfs storage
// keeps the directory if the marker that deletes it comes first.
#[test]
fn a_marker_deletes_a_directory_that_only_other_markers_make() {
    let mut wrong = Vec::new();
    for (markers, want) in [
        (
            &["n/.wh.m", "n/m/k/.wh.q"][..],
            &["d/", "d/f", "low", "n/"][..],
        ),
        (&["low/.wh.m", "low/m/k/.wh.q"], &["d/", "d/f", "low/"]),
        (
            &["low/m/.wh.k", "low/m/k/i/.wh.q"],
            &["d/", "d/f", "low/", "low/m/"],
        ),
        (&["d/.wh.f", "d/f/k/.wh.q"], &["d/", "low"]),
        (&["d/.wh.m", "d/m/k/.wh.q"], &["d/", "d/f", "low"]),
        (
            &["n/.wh.m", "n/m/k/.wh..wh..opq"],
            &["d/", "d/f", "low", "n/"],
        ),
        // One deleted directory in another, and others beside them, whose names sort on both sides.
        (
            &[
                "n/.wh.m",
                "n/m/.wh.k",
                "n/m/k/.wh.q",
                "n/m/z/.wh.q",
                "n/a/.wh.q",
                "n/m-/.wh.q",
                "n/z/.wh.q",
            ],
            &["d/", "d/f", "low", "n/", "n/a/", "n/m-/", "n/z/"],
        ),
        (
            &["n/m/.wh.k", "n/m/k/.wh.q", "n/m/z/.wh.q"],
            &["d/", "d/f", "low", "n/", "n/m/", "n/m/z/"],
        ),
        // The name of an opaque marker is no directory that it deletes.
        (
            &["n/.wh..wh..opq", "n/.wh..opq/.wh.q"],
            &["d/", "d/f", "low", "n/", "n/.wh..opq/"],
        ),
        // The path of another marker is no such directory either. No runtime was checked with this layer or
        // those after it.
        (&["n/.wh.-x", "n/.wh..wh.-x"], &["d/", "d/f", "low", "n/"]),
        (
            &["n/.wh.-x", "n/.wh.-x", "n/.wh..wh.-x"],
            &["d/", "d/f", "low", "n/"],
        ),
        (
            &["n/.wh..wh..opq", "n/.wh..wh..wh..opq"],
            &["d/", "d/f", "low", "n/"],
        ),
        (&["low/.wh.-x", "low/.wh..wh.-x"], &["d/", "d/f", "low/"]),
        (
            &["n/a/.wh.-x", "n/a/.wh..wh.-x", "n/.wh.z"],
            &["d/", "d/f", "low", "n/", "n/a/"],
        ),
        // A directory can have the name of a marker, with another marker of that path beside it.
        (
            &["n/.wh.x", "n/.wh.x", "n/.wh.x/k/.wh.q", "n/.wh..wh.x"],
            &["d/", "d/f", "low", "n/"],
        ),
    ] {
        let mut markers: Vec<String> = markers.iter().map(ToString::to_string).collect();
        for _ in 0..2 {
            let (tmp, _) = over_a_lower_tree(&tar_raw(vec![]));
            let mut applied = Applied::default();
            let layer = layer_of(&markers);
            let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut applied);
            let tree = tree_of(tmp.path());
            if done.is_err() || tree != want {
                wrong.push(format!("{markers:?}: {done:?} {tree:?}"));
            }
            markers.reverse();
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// TASK-1083. Storage without overlay keeps an empty directory of a marker that comes after the one that deletes
// it, with or without a lower layer that has it. The rows from the fifth on follow from the code of the
// runtimes, and none was run.
#[test]
fn a_marker_after_the_one_that_deletes_its_directory_gets_a_warning() {
    let comes_after = |marker: &str, by: &str| {
        format!(
            "some container runtimes can show other files than the unpacked tree holds: the whiteout \
             \"{marker}\" comes after \"{by}\", which deletes its directory"
        )
    };
    let after = |marker, by| Some(comes_after(marker, by));
    let mut wrong = Vec::new();
    for (markers, warns) in [
        (
            &["a/.wh.b", "a/b/c/.wh.x"][..],
            after("a/b/c/.wh.x", "a/.wh.b"),
        ),
        (&["a/b/c/.wh.x", "a/.wh.b"], None),
        (&[".wh.d", "d/n/.wh.q"], after("d/n/.wh.q", ".wh.d")),
        (&["d/n/.wh.q", ".wh.d"], None),
        (&["a/.wh.b", "a/b/.wh.x"], after("a/b/.wh.x", "a/.wh.b")),
        (
            &["a/.wh.b", "a/b/c/.wh..wh..opq"],
            after("a/b/c/.wh..wh..opq", "a/.wh.b"),
        ),
        // A third marker deletes the directory again.
        (&["a/.wh.b", "a/b/c/.wh.x", "a/.wh.b"], None),
        (&["a/.wh.b", "a/b/c/.wh.x", ".wh.a"], None),
        (
            &["a/.wh..wh..opq", "a/.wh.b", "a/b/c/.wh.x"],
            after("a/b/c/.wh.x", "a/.wh.b"),
        ),
        // It leaves the directory above, which the first one deletes.
        (
            &["a/.wh.b", "a/b/c/.wh.x", "a/b/.wh.c"],
            after("a/b/.wh.c", "a/.wh.b"),
        ),
        // Between two that delete it, one of them above the other.
        (
            &[".wh.a", "a/b/c/.wh.x", "a/.wh.b"],
            after("a/.wh.b", ".wh.a"),
        ),
        // Beside a deleted directory, also one whose name starts the same way.
        (&["a/.wh.b", "a/b-/.wh.x", "a/z/.wh.x", "a/.wh.y"], None),
        (
            &["a/.wh.b", "a/b/c/.wh.x", "a/k/.wh.x", "a/m/.wh.x"],
            after("a/b/c/.wh.x", "a/.wh.b"),
        ),
    ] {
        let markers: Vec<String> = markers.iter().map(ToString::to_string).collect();
        for lower in [&["keep"][..], &["keep", "a/b/c/x", "a/keep", "d/n/q"]] {
            let tmp = tempfile::tempdir().unwrap();
            let mut applied = Applied::default();
            let lower: Vec<String> = lower.iter().map(ToString::to_string).collect();
            for layer in [layer_of(&lower), layer_of(&markers)] {
                apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();
            }
            // One layer holds a marker twice, which gets a warning of its own.
            let warnings: Vec<_> = applied
                .warnings(tmp.path())
                .unwrap()
                .filter(|warning| !warning.ends_with(" more than once"))
                .collect();
            if !warnings.iter().eq(&warns) {
                wrong.push(format!("{markers:?} over {lower:?}: {warnings:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_opaque_marker_keeps_the_lower_directory_of_another_marker() {
    let file = |path| (path, None, 0o644, "");
    let (opaque, deep) = (file("d/.wh..wh..opq"), file("d/e/k/.wh.q"));
    let differs = "the whiteout \"d/.wh..wh..opq\" comes after \"d/e/k/.wh.q\"";
    for (layer, want, warns) in [
        (vec![opaque, deep], &["d/", "d/e/", "d/e/k/"][..], None),
        (vec![deep, opaque], &["d/", "d/e/", "d/e/k/"], Some(differs)),
        (vec![opaque, deep, file("d/.wh.e")], &["d/"], None),
        (vec![deep], &["d/", "d/e/", "d/e/k/", "d/e/k/f"], None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        for layer in [&vec![file("d/e/k/f")], &layer] {
            apply_layer(Cursor::new(&tar_entries(layer)), tmp.path(), &mut applied).unwrap();
        }
        assert_eq!(tree_of(tmp.path()), want, "{layer:?}");
        let warnings: Vec<_> = applied.warnings(tmp.path()).unwrap().collect();
        assert_eq!(warnings.len(), warns.iter().len(), "{warnings:?}");
        assert!(
            warns.is_none_or(|warns| warnings[0].contains(warns)),
            "{warnings:?}"
        );
    }
}

// The file that such a directory replaces leaves no record, and each directory counts once.
#[test]
fn the_directory_of_a_marker_counts_and_drops_the_record_of_a_file() {
    let layer = |paths: &[&str]| tar_of(&paths.iter().map(|p| (*p, &b""[..])).collect::<Vec<_>>());
    let paths = ["n/a/.wh.q", "n/a/.wh.r", "n/b/.wh.q", "n/b/f", "s/.wh.q"];
    let tmp = tempfile::tempdir().unwrap();
    let mut applied = Applied::default();
    let suid = tar_entries(&[("s", None, 0o4755, "")]);
    apply_layer(Cursor::new(&suid), tmp.path(), &mut applied).unwrap();
    assert_eq!(applied.setid.len(), 1);
    let layer = layer(&paths);
    let scan = scan_layer(Cursor::new(&layer)).unwrap();
    let plan = read_paths_two_ways(tmp.path(), &scan, &scan.markers).unwrap();
    // `n`, `n/b` and `n/b/f` for the file, and `n/a` and `s` for the markers.
    assert_eq!((plan.sure_to_make, plan.marker_dirs_new), (3, 2));
    assert_eq!(plan.marker_dirs.len(), 2);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();
    assert!(applied.setid.is_empty());
    assert_eq!(tree_of(tmp.path()), ["n/", "n/a/", "n/b/", "n/b/f", "s/"]);

    // One that another marker deletes counts too, but is not made.
    let layer = layer_of(&["n/.wh.m", "n/m/k/.wh.q"].map(String::from));
    let scan = scan_layer(Cursor::new(&layer)).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let plan = read_paths_two_ways(tmp.path(), &scan, &scan.markers).unwrap();
    assert_eq!((plan.marker_dirs_new, plan.marker_dirs.len()), (3, 1));
}

// 101 whiteouts, each beneath 1,000 directories of its own. 2.7.6 unpacked such an image.
#[test]
fn whiteouts_in_too_many_absent_directories_make_none() {
    let layer = |n: usize| -> Vec<u8> {
        let paths: Vec<_> = (0..n)
            .map(|i| format!("p{i}/{}.wh.q", "d/".repeat(999)))
            .collect();
        layer_of(&paths)
    };
    for (n, made) in [(1, true), (101, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        apply_layer(Cursor::new(&layer(n)), tmp.path(), &mut applied).unwrap();
        assert_eq!(tmp.path().join("p0/d/d").is_dir(), made, "{n}");
        let warnings: Vec<_> = applied.warnings(tmp.path()).unwrap().collect();
        assert_eq!(warnings.is_empty(), made, "{warnings:?}");
        assert!(
            made || warnings[0].starts_with("unpack left out directories "),
            "{warnings:?}"
        );
    }
}

// A directory that the file system cannot hold is left out, and all else stays as it was, a lower file
// with its record too. 2.7.6 unpacked such an image.
#[test]
fn a_marker_directory_that_the_file_system_refuses_is_left_out() {
    let long = "x".repeat(300);
    let lower = [
        ("d", Some(tar::EntryType::Directory), 0o755, ""),
        ("d/f", None, 0o644, ""),
        ("low", None, 0o4755, ""),
    ];
    let all = &["d/", "d/f", "low"][..];
    for (markers, want) in [
        (vec![format!("n/{long}/.wh.q")], all),
        (vec![format!("n/a/{long}/b/.wh.q")], all),
        (vec![format!("low/{long}/.wh.q")], all),
        (vec![format!("low/a/{long}/.wh..wh..opq")], all),
        (
            vec!["d/.wh..wh..opq".into(), format!("d/n/{long}/.wh.q")],
            &["d/", "low"],
        ),
        // What the layer needs otherwise is made.
        (
            vec![format!("n/{long}/.wh.q"), "n/a/.wh.q".into()],
            &["d/", "d/f", "low", "n/", "n/a/"],
        ),
        (
            vec!["n/a/.wh.q".into(), format!("n/a/{long}/.wh.q")],
            &["d/", "d/f", "low", "n/", "n/a/"],
        ),
        (
            vec![format!("low/{long}/.wh.q"), "low/y/.wh.q".into()],
            &["d/", "d/f", "low/", "low/y/"],
        ),
        (
            vec![format!("n/a/{long}/.wh.q"), "n/f".into()],
            &["d/", "d/f", "low", "n/", "n/f"],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut applied = Applied::default();
        apply_layer(Cursor::new(&tar_entries(&lower)), tmp.path(), &mut applied).unwrap();
        apply_layer(Cursor::new(&layer_of(&markers)), tmp.path(), &mut applied)
            .unwrap_or_else(|e| panic!("{want:?}: {e:#}"));
        assert_eq!(tree_of(tmp.path()), want);
        let low = want.contains(&"low");
        assert_eq!(
            applied.setid.contains_key(Path::new("/low")),
            low,
            "{want:?}"
        );
        let warnings: Vec<_> = applied.warnings(tmp.path()).unwrap().collect();
        let left_out = "unpack left out directories of whiteouts that the file system cannot hold";
        assert!(
            warnings.iter().any(|w| w.starts_with(left_out)),
            "{warnings:?}"
        );
    }
}

// Refused directories that share their parents make those once, not each again, and the lower file stays.
// One that is not refused keeps what it needs of them, wherever it stands.
#[test]
fn refused_marker_directories_make_the_parents_that_they_share_once() {
    use crate::unpack::walk::MARKER_DIRS_MADE;
    let deep = "p/".repeat(40);
    let refused = |top: &str| -> Vec<String> {
        let long = |i| format!("{top}/{deep}{i:02}{}/.wh.q", "x".repeat(300));
        (0..50).map(long).collect()
    };
    let with = |top, more: &[&str]| {
        let mut all = refused(top);
        all.extend(more.iter().map(|path| format!("{path}/.wh.q")));
        all
    };
    let all = &["d/", "d/f", "low"][..];
    for (markers, made, want) in [
        (refused("n"), 41, all),
        (refused("low"), 41, all),
        (refused("d"), 40, all),
        ([refused("low"), refused("n")].concat(), 82, all),
        (with("n", &["n/a"]), 42, &["d/", "d/f", "low", "n/", "n/a/"]),
        (with("n", &["n/z"]), 42, &["d/", "d/f", "low", "n/", "n/z/"]),
        (with("n", &["n/p"]), 41, &["d/", "d/f", "low", "n/", "n/p/"]),
        (
            with("low", &["low/z"]),
            42,
            &["d/", "d/f", "low/", "low/z/"],
        ),
        (
            with("low", &["low/a", "n"]),
            43,
            &["d/", "d/f", "low/", "low/a/", "n/"],
        ),
    ] {
        let (tmp, _) = over_a_lower_tree(&tar_raw(vec![]));
        let before = MARKER_DIRS_MADE.with(std::cell::Cell::get);
        apply_layer(
            Cursor::new(&layer_of(&markers)),
            tmp.path(),
            &mut Applied::default(),
        )
        .unwrap();
        let count = MARKER_DIRS_MADE.with(std::cell::Cell::get) - before;
        assert_eq!(tree_of(tmp.path()), want);
        assert_eq!(count, made, "{want:?}");
    }
}

// A missing permission says nothing about the directory itself, so it stays an error.
#[test]
fn a_marker_directory_without_permission_fails() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::getuid().is_root() {
        return crate::test_support::skip_required("root writes into a read-only directory");
    }
    for marker in ["d/n/.wh.q", "d/f/n/.wh.q"] {
        let (tmp, _) = over_a_lower_tree(&tar_raw(vec![]));
        let mode = |mode| {
            std::fs::set_permissions(tmp.path().join("d"), std::fs::Permissions::from_mode(mode))
        };
        mode(0o555).unwrap();
        let done = apply_layer(
            Cursor::new(&layer_of(&[marker.to_owned()])),
            tmp.path(),
            &mut Applied::default(),
        );
        mode(0o755).unwrap();
        let err = format!("{:#}", done.unwrap_err());
        assert!(err.contains("Permission denied"), "{marker}: {err}");
        assert_eq!(tree_of(tmp.path()), ["d/", "d/f", "low"], "{marker}");
    }
}

// TASK-817: one runtime refuses a marker that names no file, and another deletes `d` for the first
// two.
#[test]
fn a_marker_naming_no_file_refuses_the_layer_before_it_changes_anything() {
    for marker in [
        "d/.wh.",
        "d/.wh..",
        "d/.wh...",
        ".wh.",
        "/.wh..",
        "./.wh...",
        "d/x/../.wh.",
        ".wh..wh.plnk/.wh.",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("d")).unwrap();
        std::fs::write(tmp.path().join("d/keep"), b"x").unwrap();
        let layer = tar_of_raw_names(&[("new", b""), ("d/.wh.keep", b""), (marker, b"")]);
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("it names no file"),
            "{marker}: {err:#}"
        );
        assert!(tmp.path().join("d/keep").exists(), "{marker}");
        assert!(!tmp.path().join("new").exists(), "{marker}");
    }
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
    let layer = tar_raw(vec![(h, Vec::new())]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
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
        let mut h = tar::Header::new_gnu();
        h.set_path("b").unwrap();
        h.set_entry_type(tar::EntryType::Link);
        h.as_gnu_mut().unwrap().linkname[..target.len()].copy_from_slice(target);
        h.set_size(0);
        h.set_mode(0o644);
        let layer = tar_raw(vec![raw_name(b"etc/.wh.gone", b""), (h, Vec::new())]);
        let err = apply_layer(Cursor::new(&layer), &dest, &mut applied).unwrap_err();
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
            apply_layer(Cursor::new(&tar[..cut]), &dest, &mut Applied::default()).unwrap_err();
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
        &mut Applied::default(),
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
        apply_layer(Cursor::new(&padded), &dest, &mut Applied::default()).unwrap(),
        1
    );

    // An entry hidden after the end marker, as a reader that skips zeros would find it.
    let mut hidden = tar.clone();
    hidden.extend(tar_of(&[("hidden", b"y")]));
    let mut garbage = tar;
    garbage.push(1);
    for layer in [hidden, garbage] {
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
        assert!(err.to_string().contains("after the end"), "{err:#}");
    }
    assert!(!dest.join("hidden").exists());
}

// TASK-807 (UNPACK-4): the checks look up each directory above an entry, so a path may name no
// more of them than an entry may make, for a file, a directory and a whiteout.
#[test]
fn a_path_that_names_more_parents_than_an_entry_may_make_refuses_the_layer() {
    use tar::EntryType::{Directory, Regular};
    for (name, kind) in [("f", Regular), ("d/", Directory), (".wh.f", Regular)] {
        let layer = |parents| {
            let deep = format!("{}{name}", "a/".repeat(parents));
            tar_entries(&[(&*deep, kind, 0o755, "")])
        };
        scan_layer(Cursor::new(&layer(MAX_DIRS_PER_ENTRY))).unwrap();
        let Err(err) = scan_layer(Cursor::new(&layer(MAX_DIRS_PER_ENTRY + 1))) else {
            panic!("{name}: a path past the limit passed the scan");
        };
        assert!(
            format!("{err:#}").contains("names more than 1024 parent directories"),
            "{err:#}"
        );
    }
}

// TASK-807 (UNPACK-5): tar reads a long name, a long link or a PAX header whole into memory, so
// the limit for one in the archive holds in a layer too.
#[test]
fn a_tar_meta_entry_over_the_limit_refuses_the_layer() {
    use tar::EntryType::{GNULongLink, GNULongName, Regular, XHeader};
    let after = raw_entry(Regular, "f", 0, &[]);
    for (kind, what) in [
        (GNULongName, "GNU long name"),
        (GNULongLink, "GNU long link"),
        (XHeader, "PAX header"),
    ] {
        // No body follows, so the refusal comes before tar reads one.
        let layer = raw_entry(kind, "x", META_MAX + 1, &[]);
        let Err(err) = scan_layer(Cursor::new(&layer)) else {
            panic!("{what}: an entry past the limit passed the scan");
        };
        let err = format!("{err:#}");
        assert!(
            err.contains(&format!("refusing a {what} of 1048577 bytes in a layer")),
            "{err}"
        );
    }
    let key = "8388608 comment=".len();
    let size = usize::try_from(META_MAX).unwrap();
    let value = "a".repeat(size - key - 1);
    let mut layer = raw_entry(
        XHeader,
        "x",
        META_MAX,
        format!("{size} comment={value}\n").as_bytes(),
    );
    layer.extend(after);
    scan_layer(Cursor::new(&ended(layer))).unwrap();
}

// One entry over and over, so a test needs no memory for a large layer.
struct Repeated {
    entry: Vec<u8>,
    left: usize,
    at: usize,
}

impl Read for Repeated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let n = (&self.entry[self.at..]).read(buf)?;
        self.at += n;
        if self.at == self.entry.len() {
            (self.at, self.left) = (0, self.left - 1);
        }
        Ok(n)
    }
}

// TASK-807: the scan holds every path of a layer, so 16,000 of 64 KiB took 1 GiB of memory.
#[test]
fn the_paths_of_a_layer_are_bounded_in_all() {
    use tar::EntryType::{GNULongName, Regular};
    let name = "a".repeat(MAX_IMAGE_PATH);
    let mut entry = raw_entry(GNULongName, "x", MAX_IMAGE_PATH as u64, name.as_bytes());
    entry.extend(raw_entry(Regular, "x", 0, &[]));
    let most = usize::try_from(MAX_LAYER_PATHS).unwrap() / MAX_IMAGE_PATH;
    let layer = |left| Repeated {
        entry: entry.clone(),
        left,
        at: 0,
    };
    assert_eq!(scan_layer(layer(most)).unwrap().entries.len(), 1);
    let Err(err) = scan_layer(layer(most + 1)) else {
        panic!("a layer past the limit passed the scan");
    };
    assert!(
        format!("{err:#}").contains("paths take more than 256 MiB in all"),
        "{err:#}"
    );
}

// TASK-930: a layer of 16 GiB has room for 33 million short names, which took gigabytes in the scan.
#[test]
fn the_records_of_a_layer_are_bounded_in_all() {
    use tar::EntryType::{Regular, XGlobalHeader};
    let block = |name: &str| raw_entry(Regular, name, 0, &[]);
    let (header, body) = pax(&[("path", "h")]);
    let global = raw_entry(XGlobalHeader, "g", header.size().unwrap(), &body);
    // The blocks of each are at least its records: a global header with a `path` has two names.
    for (what, one, records) in [
        ("entry", block("a"), 1),
        ("whiteout", block(".wh.a"), 1),
        ("global header", global, 2),
        (
            "bare global header",
            raw_entry(XGlobalHeader, "g", 0, &[]),
            1,
        ),
    ] {
        assert!(one.len() >= 512 * records, "{what}");
        // Repeats count too.
        let layer = ended(one.repeat(3));
        let all = 3 * records as u64;
        assert!(
            scan_within(Cursor::new(&layer), Charged::up_to(all)).is_ok(),
            "{what}"
        );
        let Err(err) = scan_within(Cursor::new(&layer), Charged::up_to(all - 1)) else {
            panic!("{what}: a layer past the limit passed the scan");
        };
        let want = format!(
            "refusing a layer with more than {} entries, whiteouts and names of PAX global headers",
            all - 1
        );
        assert_eq!(err.to_string(), want, "{what}");
    }
}

// TASK-930: 2.10.0 took a layer of up to 2050 MiB, and a record takes at least 512 bytes of it (the test
// above), so no such layer may reach the limit.
#[test]
fn a_layer_that_an_older_version_took_has_room_for_its_records() {
    assert_eq!(MAX_LAYER_RECORDS, (2050 << 20) / 512);
}

// The check of the paths reads what lies below each one, and shares what it read with the next.
#[test]
fn a_lower_link_is_found_beneath_each_of_several_paths() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("a/b")).unwrap();
    std::os::unix::fs::symlink("b", tmp.path().join("a/z")).unwrap();
    for (names, refused) in [
        (&["a/b/c/f", "a/b/f", "a/x/f", "q/f"][..], false),
        (&["a/b/c/f", "a/z/f"], true),
        (&["a/b/f", "a/x/c/f", "a/z/c/f", "q/f"], true),
        (&["a/b/.wh.f", "a/z/.wh.f"], true),
        (&["a/b/.wh.f", "q/.wh.f"], false),
    ] {
        let layer: Vec<_> = names.iter().map(|n| (*n, &b""[..])).collect();
        let scan = scan_layer(Cursor::new(&tar_of(&layer))).unwrap();
        let read = read_paths_two_ways(tmp.path(), &scan, &scan.markers);
        assert_eq!(read.is_err(), refused, "{names:?}: {read:?}");
        if let Err(err) = read {
            assert!(err.to_string().contains("beneath \"a/z\""), "{err}");
        }
    }
}

// A layer of files, whiteouts, and PAX global headers for the names that end in `h`.
fn layer_of(paths: &[String]) -> Vec<u8> {
    use tar::EntryType::{GNULongName, Regular, XGlobalHeader};
    let mut layer = Vec::new();
    for path in paths {
        if path.ends_with('h') {
            let (header, body) = pax(&[("path", path)]);
            layer.extend(raw_entry(XGlobalHeader, "g", header.size().unwrap(), &body));
        } else {
            layer.extend(raw_entry(
                GNULongName,
                "x",
                path.len() as u64,
                path.as_bytes(),
            ));
            layer.extend(raw_entry(Regular, "x", 0, &[]));
        }
    }
    ended(layer)
}

// TASK-844: 20,000 paths of 1,000 directories took over half a minute, since a look at each part of
// a path on its own reads the path about 500 times. The checks may read it a few times, plus once
// for each step of a search. This counts bytes and not time, so a busy machine cannot fail it.
#[test]
fn the_checks_read_a_deep_path_only_a_few_times() {
    let deep = "a/".repeat(500);
    let one_top =
        |last: &str| -> Vec<String> { (0..100).map(|i| format!("{deep}{i}/{last}")).collect() };
    let own_tops =
        |last: &str| -> Vec<String> { (0..100).map(|i| format!("p{i}/{deep}{last}")).collect() };
    let lower = tempfile::tempdir().unwrap();
    // Every top is in the layer below, but not the last directory.
    for top in (0..100).map(|i| format!("p{i}/")).chain([String::new()]) {
        std::fs::create_dir_all(lower.path().join(format!("{top}{deep}"))).unwrap();
    }
    let empty = tempfile::tempdir().unwrap();
    for names in [
        &["f"][..],
        &["x/f", "x/.wh.g"],
        &["x/h"],
        &["f", "x/.wh.g", "x/h"],
    ] {
        for shape in [&one_top as &dyn Fn(&str) -> Vec<String>, &own_tops] {
            let paths: Vec<String> = names.iter().flat_map(|name| shape(name)).collect();
            let layer = layer_of(&paths);
            for dest in [empty.path(), lower.path()] {
                READ.set(0);
                let scan = scan_layer(Cursor::new(&layer)).unwrap();
                read_paths_two_ways(dest, &scan, &scan.markers).unwrap();
                let times = READ.get() / paths.iter().map(String::len).sum::<usize>();
                assert!((1..50).contains(&times), "{}: {times} times", paths[0]);
            }
        }
    }
}

// TASK-845: a layer of 4,000,000 short names took over half a GiB.
#[test]
fn a_short_name_takes_little_memory_in_the_scan() {
    assert!(size_of::<LayerEntry>() <= 16);
    let names: Vec<String> = (0..4096).map(|i| format!("{i}.")).collect();
    let scan = scan_layer(Cursor::new(&layer_of(&names))).unwrap();
    let Entries { bytes, list, .. } = &scan.entries;
    assert_eq!(list.len(), names.len());
    assert_eq!(bytes.len(), names.iter().map(String::len).sum::<usize>());
}
