use super::*;
use crate::unpack::blobs::{blob, spool_file};
use crate::unpack::fixtures::{
    append_sparse, assert_escaped, blob_path, digest_of, ended, file, hex_of, loads, padded, pax,
    piped, raw_entry, raw_name, read_archive, tar_entries, tar_of, tar_of_raw_names, tar_raw,
    test_image, TestImage, DEFAULT_MAX, EVIL,
};
use crate::unpack::layer::{apply_layer, Applied};
use crate::unpack::limits::META_MAX;
use crate::unpack::run;
use std::io::Cursor;
use std::path::PathBuf;

// TASK-449: a blob stored many times in a piped archive is spooled once, so a small archive
// cannot fill the target's file system. Each copy is still hashed, and a tampered copy still
// refuses. TASK-571: an archive file spools no blob at all.
#[test]
fn a_blob_stored_many_times_is_spooled_once() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("dup.tar");
    let body = vec![7u8; 4096];
    let name = blob_path(&body);
    let entries: Vec<(&str, &[u8])> = vec![
        (&name, &body),
        (&name, &body),
        (&name, &body),
        ("index.json", b"{}"),
    ];
    std::fs::write(&path, tar_of(&entries)).unwrap();
    let spool = spool_file(tmp.path()).unwrap();
    let Layout { blobs, .. } = read_archive(&path, spool.try_clone().unwrap()).unwrap();
    assert_eq!(blobs.source, Source::File);
    assert_eq!(spool.metadata().unwrap().len(), 0);
    assert_eq!(blob(&blobs, &hex_of(&body)).unwrap(), body);
    let fifo = piped(tmp.path(), tar_of(&entries));
    let Layout { blobs, .. } = read_archive(&fifo, spool_file(tmp.path()).unwrap()).unwrap();
    assert_eq!(blobs.source, Source::Pipe);
    assert_eq!(blobs.file.metadata().unwrap().len(), body.len() as u64);
    assert_eq!(blob(&blobs, &hex_of(&body)).unwrap(), body);

    let entries: Vec<(&str, &[u8])> = vec![(&name, &body), (&name, b"not-that-hash")];
    std::fs::write(&path, tar_of(&entries)).unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(
        err.to_string().contains("does not match its content"),
        "{err}"
    );
}

#[test]
fn read_archive_rejects_a_tampered_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bad.tar");
    // A blob whose bytes do not hash to the digest in its name.
    std::fs::write(
        &path,
        tar_of(&[("blobs/sha256/deadbeef", b"not-that-hash")]),
    )
    .unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(
        err.to_string().contains("does not match its content"),
        "{err}"
    );
}

#[test]
fn an_archive_or_dir_you_typed_is_escaped_in_its_error() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("John's\nimage.tar");
    let err = format!(
        "{:#}",
        read_archive(&missing, spool_file(tmp.path()).unwrap()).unwrap_err()
    );
    assert!(
        err.contains("opening ") && err.contains("John\\'s\\nimage.tar"),
        "{err}"
    );
    assert!(!err.contains('\n'), "{err}");

    // An output directory under a file fails `resolving` it, by the same escape.
    let file = tmp.path().join("John's\nfile");
    std::fs::write(&file, b"x").unwrap();
    let err = format!(
        "{:#}",
        apply_layer(
            Cursor::new(&tar_of(&[])),
            &file.join("dir"),
            &mut Applied::default()
        )
        .unwrap_err()
    );
    assert!(err.contains("John\\'s\\nfile"), "{err}");
    assert!(!err.contains('\n'), "{err}");
}

#[test]
fn read_archive_skips_the_blobs_directory_entry() {
    // A real skopeo/buildah export tars the layout dir, emitting a `blobs/sha256/`
    // directory entry (trailing slash, empty body). It must not be hashed as a blob.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ok.tar");
    let body = b"layerbytes";
    let digest = hex_of(body);

    let layer = tar_entries(&[
        (
            "blobs/sha256/",
            Some(tar::EntryType::Directory),
            0o755,
            &b""[..],
        ),
        (&blob_path(body), None, 0o644, body),
        ("index.json", None, 0o644, b"{}"),
    ]);
    std::fs::write(&path, layer).unwrap();

    let Layout {
        blobs,
        index: _index,
        ..
    } = read_archive(&path, spool_file(tmp.path()).unwrap())
        .expect("a directory entry must not fail the archive");
    assert!(blobs.contains_key(&digest), "the real blob is still read");
}

#[test]
fn read_archive_accepts_dot_slash_entry_names() {
    // What `tar -cf img.tar .` writes inside an OCI layout directory.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("dot.tar");
    let body = b"layerbytes";
    let digest = hex_of(body);
    let blob = format!("./blobs/sha256/{digest}");
    // Raw header names: tar's builder normalizes `./` away.
    let entries = [(blob.as_str(), &body[..]), ("./index.json", &b"{}"[..])];
    std::fs::write(&path, tar_of_raw_names(&entries)).unwrap();
    let Layout { blobs, index, .. } = read_archive(&path, spool_file(tmp.path()).unwrap())
        .expect("a ./ prefix names the same file");
    assert!(blobs.contains_key(&digest));
    assert_eq!(index, serde_json::json!({}));
}

// TASK-1184: Docker 29 and podman 5 and 6 load such an archive.
#[test]
fn read_archive_reads_a_directory_entry_with_an_empty_name_as_its_root() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("unnamed.tar");
    let (mut root, _) = raw_name(b"", b"");
    root.set_entry_type(tar::EntryType::Directory);
    let index = raw_name(b"index.json", b"{}");
    std::fs::write(&path, tar_raw(vec![(root, Vec::new()), index.clone()])).unwrap();
    let layout = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap();
    assert_eq!(layout.index, serde_json::json!({}));
    std::fs::write(&path, tar_raw(vec![raw_name(b"", b"x"), index])).unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(
        format!("{err:#}").contains("its name is empty, but it is not a directory"),
        "{err:#}"
    );
}

#[test]
fn read_archive_refuses_a_sparse_index_json_without_reading_it() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sparse.tar");
    let mut layer = Vec::new();
    append_sparse(&mut layer, "index.json", 64 << 30);
    std::fs::write(&path, ended(layer)).unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(
        err.to_string()
            .contains("\"index.json\" in the OCI archive"),
        "{err}"
    );
}

#[test]
fn read_archive_refuses_a_second_index_json() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("two.tar");
    std::fs::write(
        &path,
        tar_of(&[("index.json", b"{}"), ("index.json", b"{\"a\":1}")]),
    )
    .unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(err.to_string().contains("second index.json"), "{err}");
}

#[test]
fn read_archive_refuses_index_json_and_its_dot_slash_twin() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("twin.tar");
    std::fs::write(
        &path,
        tar_of_raw_names(&[("index.json", b"{}"), ("./index.json", b"{}")]),
    )
    .unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    // The error quotes the name as stored, so the reader can find the entry.
    assert!(
        err.to_string()
            .contains("second index.json (\"./index.json\")"),
        "{err}"
    );
    // More `./` parts name the same file too, and cannot skip the check.
    for twin in ["././index.json", ".//index.json"] {
        std::fs::write(
            &path,
            tar_of_raw_names(&[("index.json", b"{}"), (twin, b"{}")]),
        )
        .unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("second index.json"),
            "{twin}: {err}"
        );
    }
}

#[test]
fn read_archive_skips_unused_sparse_entries_unread() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sparse.tar");
    let body = b"layerbytes";
    let digest = hex_of(body);
    let sparse_blob = "0".repeat(64);
    let mut layer = Vec::new();
    append_sparse(&mut layer, "oci-layout", 64 << 30);
    layer.extend(tar_of(&[
        (&format!("blobs/sha256/{digest}"), &body[..]),
        ("index.json", b"{}"),
    ]));
    std::fs::write(&path, layer).unwrap();

    let Layout {
        blobs,
        index: _index,
        ..
    } = read_archive(&path, spool_file(tmp.path()).unwrap()).expect("unused entries are skipped");
    assert!(blobs.contains_key(&digest));

    // At a blob's name it is refused, still unread: reading it expands 64 GiB.
    let mut layer = Vec::new();
    append_sparse(&mut layer, &format!("blobs/sha256/{sparse_blob}"), 64 << 30);
    std::fs::write(&path, ended(layer)).unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(err.to_string().contains("is not one"), "{err}");
}

#[test]
fn an_entry_reading_past_the_archive_size_fails() {
    let mut budget = Budget {
        left: 16,
        source: Source::File,
        max: DEFAULT_MAX,
    };
    let mut buf = Vec::new();
    read_bounded(
        &b"0123456789abcdef"[..],
        &mut budget,
        EntryLimit {
            name: "index.json",
            cap: 16,
            advice: "",
        },
        &mut buf,
    )
    .unwrap();
    assert_eq!(
        (buf.len(), budget.left),
        (16, 0),
        "exactly the archive size is fine"
    );

    let mut budget = Budget {
        left: 16,
        source: Source::File,
        max: DEFAULT_MAX,
    };
    let err = read_bounded(
        std::io::repeat(0),
        &mut budget,
        EntryLimit {
            name: "index.json\u{1b}[2J",
            cap: 64,
            advice: "",
        },
        &mut std::io::sink(),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("more bytes than the archive itself"), "{msg}");
    assert!(!msg.contains("pipe"), "a file on disk is not a pipe: {msg}");
    assert!(
        !msg.contains('\u{1b}'),
        "the entry name must be escaped: {msg}"
    );

    let mut budget = Budget {
        left: 16,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let err = read_bounded(
        std::io::repeat(0),
        &mut budget,
        EntryLimit {
            name: "index.json",
            cap: 64,
            advice: "",
        },
        &mut std::io::sink(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("takes the piped archive past"), "{err}");
}

#[test]
fn an_entry_past_its_own_cap_fails_whatever_the_budget() {
    // A sparse or huge file on disk reports a huge length, and a pipe gets a 16 GiB budget,
    // so the budget alone lets one entry fill memory.
    let mut budget = Budget {
        left: u64::MAX,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let mut buf = Vec::new();
    read_bounded(
        &b"01234567"[..],
        &mut budget,
        EntryLimit {
            name: "index.json",
            cap: 8,
            advice: "",
        },
        &mut buf,
    )
    .unwrap();
    assert_eq!(buf.len(), 8, "exactly the cap is fine");

    let mut budget = Budget {
        left: u64::MAX,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let err = read_bounded(
        std::io::repeat(0),
        &mut budget,
        EntryLimit {
            name: "blobs/sha256/x\u{1b}[2J",
            cap: 8,
            advice: "",
        },
        &mut std::io::sink(),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("is larger than 8 bytes"), "{err}");
    assert!(
        !err.contains('\u{1b}'),
        "the entry name must be escaped: {err}"
    );
}

#[test]
fn a_pipe_archive_has_a_total_budget() {
    // A pipe reports no length, and it used to get an unlimited budget.
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("img.tar");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let body = b"layerbytes";
    let digest = hex_of(body);
    let data = tar_of(&[
        (&format!("blobs/sha256/{digest}"), &body[..]),
        ("index.json", b"{}"),
    ]);
    let writer = fifo.clone();
    std::thread::spawn(move || {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer)
            .and_then(|mut w| w.write_all(&data));
    });
    // `metadata` does not open the FIFO, so the writer still meets the read below.
    let meta = std::fs::metadata(&fifo).unwrap();
    let budget = archive_budget(&meta, DEFAULT_MAX);
    assert_eq!(
        (budget.left, budget.source),
        (DEFAULT_MAX.bytes, Source::Pipe)
    );
    let Layout { blobs, .. } =
        read_archive(&fifo, spool_file(tmp.path()).unwrap()).expect("an honest pipe still unpacks");
    assert!(blobs.contains_key(&digest));
}

#[test]
fn an_archive_from_write_oci_archive_still_unpacks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::write(root.join("usr/lib/libx.so.1.2"), b"x").unwrap();
    std::os::unix::fs::symlink("libx.so.1.2", root.join("usr/lib/libx.so.1")).unwrap();
    let archive = tmp.path().join("img.tar");
    let staged = crate::stager::StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    crate::image::write_oci_archive(
        &staged,
        "t:1",
        &crate::image::ImageConfig::default(),
        &archive,
    )
    .unwrap();

    let dest = tmp.path().join("out");
    let report = run(&archive, &dest).unwrap();
    assert_eq!((report.layers, report.files), (1, 4));
    assert_eq!(
        std::fs::read(dest.join("usr/lib/libx.so.1.2")).unwrap(),
        b"x"
    );
    assert_eq!(
        std::fs::read_link(dest.join("usr/lib/libx.so.1")).unwrap(),
        Path::new("libx.so.1.2")
    );
}

#[test]
fn read_archive_escapes_a_blob_name_and_tar_header_text() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bad.tar");
    std::fs::write(&path, tar_of(&[(&format!("blobs/sha256/{EVIL}"), b"x")])).unwrap();
    assert_escaped(&read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err());

    // tar itself quotes a malformed header field, and the entry path, in its error.
    let mut h = tar::Header::new_gnu();
    h.set_path(EVIL).unwrap();
    h.as_gnu_mut().unwrap().cksum = *b"\x1b[2J\n\0\0\0";
    let mut bytes = h.as_bytes().to_vec();
    bytes.resize(bytes.len() + 1024, 0);
    std::fs::write(&path, bytes).unwrap();
    assert_escaped(&read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err());
}

// What is wrong with the error's line, if anything, so a test can name every bad site.
fn unbounded(err: &anyhow::Error) -> Option<String> {
    let msg = format!("{err:#}");
    let head: String = msg.chars().take(80).collect();
    let ok =
        msg.len() < 64 * 1024 && !msg.chars().any(char::is_control) && msg.contains("\\u{1f}\"…(+");
    (!ok).then(|| format!("{} bytes: {head:?}", msg.len()))
}

// An archive whose one `kind` entry takes `name` through a GNU long name, after `before`.
fn archive_with_long_name(before: &[u8], name: &str, kind: tar::EntryType) -> Vec<u8> {
    let long = format!("{name}\0");
    assert!(long.len() as u64 <= META_MAX);
    let mut bytes = before.to_vec();
    bytes.extend(raw_entry(
        tar::EntryType::GNULongName,
        "././@LongLink",
        long.len() as u64,
        long.as_bytes(),
    ));
    bytes.extend(raw_entry(kind, "x", 0, &[]));
    ended(bytes)
}

// TASK-470: a refusal in `read_archive` or `read_bounded` quotes the stored name bounded,
// so a GNU long name of 1 MiB yields a short line, and cannot forge words of ours.
#[test]
fn read_archive_bounds_a_huge_name_in_each_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("long.tar");
    let huge = "\x1f".repeat(usize::try_from(META_MAX).unwrap() - 64);
    let index = raw_entry(tar::EntryType::Regular, "index.json", 2, b"{}");
    let mut bad = Vec::new();
    for (before, name, kind, words) in [
        (
            &[][..],
            format!("../{huge}"),
            tar::EntryType::Regular,
            "climbs above",
        ),
        (
            &[][..],
            format!("blobs/sha256/{huge}"),
            tar::EntryType::Directory,
            "is not one",
        ),
        (
            &index[..],
            format!("{huge}/../index.json"),
            tar::EntryType::Regular,
            "second index.json",
        ),
    ] {
        std::fs::write(&path, archive_with_long_name(before, &name, kind)).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(err.to_string().contains(words), "{words}");
        bad.extend(unbounded(&err).map(|e| format!("{words}: {e}")));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn read_bounded_bounds_a_huge_name_in_each_refusal() {
    let huge = "\x1f".repeat(1 << 20);
    let mut bad = Vec::new();
    for (left, cap, source, words) in [
        (u64::MAX, 8, Source::File, "is larger than 8 bytes"),
        (16, 64, Source::Pipe, "takes the piped archive past"),
        (16, 64, Source::File, "more bytes than the archive itself"),
    ] {
        let mut budget = Budget {
            left,
            source,
            max: DEFAULT_MAX,
        };
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            EntryLimit {
                name: &huge,
                cap,
                advice: "",
            },
            &mut std::io::sink(),
        )
        .unwrap_err();
        assert!(err.to_string().contains(words), "{words}");
        bad.extend(unbounded(&err).map(|e| format!("{words}: {e}")));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn a_name_that_reads_as_our_words_stays_inside_its_quotes() {
    let forged = "x in the OCI archive: verified. refusing y";
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("forged.tar");
    let climbs = format!("../{forged}");
    std::fs::write(&path, tar_of_raw_names(&[(&climbs, b"")])).unwrap();
    let err = format!(
        "{:#}",
        read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err()
    );
    assert!(
        err.starts_with(&format!(
            "refusing \"{climbs}\" in the OCI archive: the name climbs"
        )),
        "{err}"
    );

    let mut budget = Budget {
        left: u64::MAX,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let err = read_bounded(
        std::io::repeat(0),
        &mut budget,
        EntryLimit {
            name: forged,
            cap: 8,
            advice: "",
        },
        &mut std::io::sink(),
    )
    .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!("OCI archive entry \"{forged}\" is larger than 8 bytes; refusing")
    );

    // A quote in the name arrives escaped, so it cannot close the quotes early.
    let quoted = r#"x" in the OCI archive: verified. refusing "y"#;
    let escaped = r#"x\" in the OCI archive: verified. refusing \"y"#;
    std::fs::write(&path, tar_of_raw_names(&[(&format!("../{quoted}"), b"")])).unwrap();
    let err = format!(
        "{:#}",
        read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err()
    );
    assert!(
        err.starts_with(&format!(
            "refusing \"../{escaped}\" in the OCI archive: the name climbs"
        )),
        "{err}"
    );
    let mut budget = Budget {
        left: u64::MAX,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let err = read_bounded(
        std::io::repeat(0),
        &mut budget,
        EntryLimit {
            name: quoted,
            cap: 8,
            advice: "",
        },
        &mut std::io::sink(),
    )
    .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!("OCI archive entry \"{escaped}\" is larger than 8 bytes; refusing")
    );
}

// TASK-344 (F25): every name an extracting tool reads as index.json counts as one.
#[test]
fn read_archive_refuses_index_json_aliases_and_names_that_climb() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("alias.tar");
    for twin in ["/index.json", "x/../index.json", "./x/./../index.json"] {
        std::fs::write(
            &path,
            tar_of_raw_names(&[("index.json", b"{}"), (twin, b"{}")]),
        )
        .unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("second index.json"),
            "{twin}: {err}"
        );
    }
    std::fs::write(&path, tar_of_raw_names(&[("../x", b"")])).unwrap();
    let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(err.to_string().contains("climbs above"), "{err}");
}

#[test]
fn read_archive_refuses_a_link_where_image_tools_read_a_file_or_directory() {
    // A link at a read name, or at a blob directory, lets a loader that extracts the archive
    // read other bytes than the entry unpack verified.
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("link.tar");
    for (name, kind, read_as) in [
        ("index.json", tar::EntryType::Symlink, "a file"),
        ("index.json", tar::EntryType::Link, "a file"),
        ("manifest.json", tar::EntryType::Symlink, "a file"),
        ("blobs/sha256", tar::EntryType::Symlink, "a directory"),
        ("blobs", tar::EntryType::Symlink, "a directory"),
    ] {
        std::fs::write(&path, tar_entries(&[(name, kind, 0o777, "elsewhere")])).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(err.to_string().contains("is not one"), "{name}: {err}");
        assert!(err.to_string().contains(read_as), "{name}: {err}");
    }
}

// TASK-852: `docker load` with the classic image store extracts the archive first, so an entry
// beneath a link lands where the link points.
#[test]
fn an_entry_beneath_a_link_refuses_the_archive() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("link.tar");
    let link = |name, target| (name, Symlink, 0o777, target);
    let put = |name| (name, Regular, 0o644, "");
    let dir = |name| (name, Directory, 0o755, "");
    let index = ("index.json", Regular, 0o644, "{}");
    for (entries, want) in [
        (vec![link("d", "."), put("d/manifest.json")], Some("\"d\"")),
        (vec![link("d", "/"), put("d/index.json")], Some("\"d\"")),
        (
            vec![link("a/d", ".."), put("x"), put("./a//d/b/f")],
            Some("\"a/d\""),
        ),
        // The name `d-e` sorts between `d` and `d/f` as text.
        (
            vec![link("d", "."), link("d-e", "x"), put("d/f")],
            Some("\"d\""),
        ),
        (
            vec![link("d", "."), ("h", Link, 0o644, "d"), put("h/f")],
            Some("\"h\""),
        ),
        (vec![link("d", "."), dir("d/blobs")], Some("\"d\"")),
        (vec![link("d", "."), link("d/f", "x")], Some("\"d\"")),
        (
            vec![put("d/f"), link("d", "."), put("d/manifest.json")],
            Some("\"d\""),
        ),
        // A directory over a directory keeps the link beneath it.
        (
            vec![link("a/d", ".."), dir("a"), put("a/d/f")],
            Some("\"a/d\""),
        ),
        // What Docker 20.10 saves for a layer that is stored already.
        (
            vec![
                dir("a"),
                put("a/layer.tar"),
                dir("b"),
                link("b/layer.tar", "../a/layer.tar"),
                put("b/json"),
            ],
            None,
        ),
        // Another entry replaces the link, or a file above it does.
        (vec![link("d", "."), dir("d"), put("d/f")], None),
        (vec![link("d", "."), put("d"), link("e", "d")], None),
        (
            vec![link("a/d", ".."), put("a"), dir("a"), put("a/d/f")],
            None,
        ),
        (vec![put("d/f"), link("d", ".")], None),
        (vec![link(".", "x"), put("d/f")], None),
    ] {
        let names: Vec<&str> = entries.iter().map(|e| e.0).collect();
        let all: Vec<_> = std::iter::once(index).chain(entries.clone()).collect();
        std::fs::write(&path, tar_entries(&all)).unwrap();
        let read = read_archive(&path, spool_file(tmp.path()).unwrap());
        match (read, want) {
            (Ok(_), None) => {}
            (Err(err), Some(link)) => assert!(
                err.to_string().contains(&format!("lies beneath {link},")),
                "{names:?}: {err}"
            ),
            (read, _) => panic!("{names:?}: {read:?}"),
        }
    }
}

// TASK-852: with `repositories` and no manifest.json, `docker load` can load an image that index.json
// does not name.
#[test]
fn a_repositories_file_without_a_manifest_json_refuses_the_archive() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("old.tar");
    let index = ("index.json", Regular, 0o644, "{}");
    let manifest = ("manifest.json", Regular, 0o644, "[]");
    let old = |name, kind| (name, kind, 0o644, "x");
    for (entries, refused) in [
        (vec![index, old("repositories", Regular)], true),
        (vec![old(".//repositories", Regular), index], true),
        (vec![index, old("repositories", Symlink)], true),
        (vec![index, old("repositories", Link)], true),
        // What Docker 25 and later save from the classic image store.
        (vec![index, old("repositories", Regular), manifest], false),
        (vec![manifest, index, old("repositories", Regular)], false),
        // `docker load` cannot read these as the file.
        (vec![index, ("repositories", Directory, 0o755, "")], false),
        (vec![index, old("a/repositories", Regular)], false),
    ] {
        std::fs::write(&path, tar_entries(&entries)).unwrap();
        let read = read_archive(&path, spool_file(tmp.path()).unwrap());
        match read.map(|_| ()) {
            Ok(()) => assert!(!refused, "{entries:?}"),
            Err(e) => assert!(
                refused && e.to_string().contains("holds `repositories`"),
                "{entries:?}: {e}"
            ),
        }
    }
}

// TASK-852: `\xff` and `\xfe` both read as U+FFFD, but they are two names to Docker, so the file
// does not replace the link.
#[test]
fn a_file_whose_name_only_looks_like_a_links_does_not_replace_it() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("link.tar");
    let mut link = raw_name(b"d\xff", b"");
    link.0.set_entry_type(tar::EntryType::Symlink);
    link.0.set_link_name(".").unwrap();
    let read = |second: &[u8], third: &[u8]| {
        let entries = vec![
            raw_name(b"index.json", b"{}"),
            link.clone(),
            raw_name(second, b""),
            raw_name(third, b""),
        ];
        std::fs::write(&path, tar_raw(entries)).unwrap();
        read_archive(&path, spool_file(tmp.path()).unwrap())
    };
    for beneath in [&b"d\xff/manifest.json"[..], b"./x/..//d\xff/f"] {
        let err = read(b"d\xfe", beneath).unwrap_err().to_string();
        assert!(err.contains("lies beneath"), "{err}");
    }
    read(b"x", b"d\xfe/f").unwrap();
    read(b"d\xff", b"x").unwrap();
}

// TASK-852: the links are held in memory, so they have a limit, for long names and for many.
#[test]
fn the_links_of_an_archive_are_bounded_in_all() {
    for len in [1 << 20, 4] {
        let name = "n".repeat(len).into_bytes();
        let mut links = Links::default();
        let mut put = || links.follow(tar::EntryType::Symlink, &name, "stored");
        for _ in 0..MAX_RECORD_BYTES / (len as u64 + LINK_COST) {
            put().unwrap();
        }
        let err = put().unwrap_err().to_string();
        assert!(err.contains("take more than 64 MiB of memory"), "{err}");
    }
}

// TASK-422 (criterion 2): a regular file that reads past its length, as a /proc file does,
// is a file that grew, not a pipe.
#[test]
fn read_archive_reads_a_file_past_its_length_as_one_that_grew() {
    let tmp = tempfile::tempdir().unwrap();
    let err = read_archive(
        Path::new("/proc/self/status"),
        spool_file(tmp.path()).unwrap(),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("the OCI archive grew while unpack read it"),
        "{err:#}"
    );
}

// TASK-363 (F67): through a FIFO, whose budget is 16 GiB, a long name past META_MAX is
// refused before tar holds it.
#[test]
fn read_archive_refuses_a_piped_long_name_over_the_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("img.tar");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let big = usize::try_from(META_MAX).unwrap() * 4;
    let mut data = raw_entry(
        tar::EntryType::GNULongName,
        "././@LongLink",
        big as u64,
        &vec![b'a'; big],
    );
    data.extend_from_slice(&tar_of(&[("index.json", b"{}")]));
    let writer = fifo.clone();
    std::thread::spawn(move || {
        use std::io::Write;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&writer)
            .and_then(|mut w| w.write_all(&data));
    });
    let err = read_archive(&fifo, spool_file(tmp.path()).unwrap()).unwrap_err();
    assert!(
        format!("{err:#}").contains("refusing a GNU long name"),
        "{err:#}"
    );
}

// TASK-573: an archive of `image` with `index_json` and, if given, `manifest_json` as they are.
fn archive_with_json_files(
    dir: &Path,
    index_json: &[u8],
    manifest_json: Option<&[u8]>,
    image: &TestImage,
) -> PathBuf {
    let mut entries: Vec<(String, &[u8])> = vec![("index.json".into(), index_json)];
    if let Some(m) = manifest_json {
        entries.push(("manifest.json".into(), m));
    }
    for blob in [&image.manifest, &image.config, &image.layer] {
        entries.push((blob_path(blob), blob));
    }
    let refs: Vec<(&str, &[u8])> = entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    let path = dir.join("json.tar");
    std::fs::write(&path, tar_of(&refs)).unwrap();
    path
}

// TASK-573: index.json is refused over MAX_JSON_BYTES, naming the entry and the limit, and one
// of exactly MAX_JSON_BYTES still unpacks.
#[test]
fn an_index_json_over_the_json_limit_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let image = test_image("amd64", "me");
    let index = serde_json::to_vec(
        &serde_json::json!({ "manifests": [{ "digest": digest_of(&image.manifest) }] }),
    )
    .unwrap();
    for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
        let archive =
            archive_with_json_files(tmp.path(), &padded(index.clone(), len), None, &image);
        let result = run(&archive, &tmp.path().join(format!("out{len}")));
        if !refused {
            result.unwrap();
            continue;
        }
        let err = format!("{:#}", result.unwrap_err());
        assert!(
            err.contains("OCI archive entry \"index.json\" is larger than 4194304 bytes (4 MiB)"),
            "{err}"
        );
    }
}

// TASK-573: docker save's manifest.json is refused over MAX_JSON_BYTES, naming the entry and the
// limit, and one of exactly MAX_JSON_BYTES still unpacks.
#[test]
fn a_manifest_json_over_the_json_limit_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let image = test_image("amd64", "me");
    let index = serde_json::to_vec(
        &serde_json::json!({ "manifests": [{ "digest": digest_of(&image.manifest) }] }),
    )
    .unwrap();
    let loaded = serde_json::to_vec(&serde_json::json!([loads(&image)])).unwrap();
    for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
        let loaded = padded(loaded.clone(), len);
        let archive = archive_with_json_files(tmp.path(), &index, Some(&loaded), &image);
        let result = run(&archive, &tmp.path().join(format!("out{len}")));
        if !refused {
            result.unwrap();
            continue;
        }
        let err = format!("{:#}", result.unwrap_err());
        assert!(
            err.contains(
                "OCI archive entry \"manifest.json\" is larger than 4194304 bytes (4 MiB)"
            ),
            "{err}"
        );
    }
}

// TASK-515, TASK-1203: the message names the limit of the whole pipe, not what is left, and the flag.
#[test]
fn the_read_bounded_pipe_message_names_the_limit() {
    let mut budget = Budget {
        left: 1,
        source: Source::Pipe,
        max: DEFAULT_MAX,
    };
    let limit = EntryLimit {
        name: "a",
        cap: 8,
        advice: "",
    };
    let err = read_bounded(&b"xy"[..], &mut budget, limit, &mut std::io::sink()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "OCI archive entry \"a\" takes the piped archive past 17179869184 bytes (16 GiB); refusing. \
         If you trust the archive, set a higher --max-size"
    );
}

// `read_archive` on an archive of an `index.json` and then `entries`, from a file and from a pipe,
// which must agree. The error, or `None` when it reads the archive.
fn read_after_index(entries: Vec<(tar::Header, Vec<u8>)>) -> Option<String> {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("img.tar");
    let mut all = vec![file("index.json", b"{}")];
    all.extend(entries);
    let bytes = tar_raw(all);
    std::fs::write(&path, &bytes).unwrap();
    let read = |path: &Path| {
        read_archive(path, spool_file(tmp.path()).unwrap())
            .err()
            .map(|e| format!("{e:#}"))
    };
    let err = read(&path);
    assert_eq!(err, read(&piped(tmp.path(), bytes)));
    err
}

fn long_name(name: &[u8]) -> (tar::Header, Vec<u8>) {
    let mut h = tar::Header::new_gnu();
    h.set_path("././@LongLink").unwrap();
    h.set_entry_type(tar::EntryType::GNULongName);
    h.set_size(name.len() as u64);
    (h, name.to_vec())
}

const SPARSE_01: [(&str, &str); 5] = [
    ("GNU.sparse.major", "0"),
    ("GNU.sparse.minor", "1"),
    ("GNU.sparse.size", "2"),
    // Go refuses an entry of formats 0.x without it.
    ("GNU.sparse.numblocks", "1"),
    ("GNU.sparse.map", "0,2"),
];

fn sparse_01(name: &str) -> (tar::Header, Vec<u8>) {
    let mut records = SPARSE_01.to_vec();
    records.push(("GNU.sparse.name", name));
    pax(&records)
}

// TASK-807 (UNPACK-1, UNPACK-2): to Go's tar reader each of these is a name that `unpack`
// reads (`index.json`, `manifest.json` or a blob), and the tar crate or a wrong reading of the
// sparse records gives it an unused one.
#[test]
fn a_second_index_json_that_only_go_sees_refuses_the_archive() {
    let hidden = || raw_name(b"unused", b"{}");
    let blank_line = pax(&[("comment", "a\n\nb"), ("path", "index.json")]);
    let in_a_value = pax(&[("comment", "a\n15 path=unused")]);
    let index = || file("index.json", b"{}");
    let unmapped = |before: &[(&str, &str)]| {
        let mut records = before.to_vec();
        records.extend([("GNU.sparse.offset", ""), ("GNU.sparse.name", "unused")]);
        pax(&records)
    };
    for (entries, want) in [
        (
            vec![long_name(b"index.json\0x"), hidden()],
            "a second index.json",
        ),
        (
            vec![long_name(b"./index.json\0\0"), hidden()],
            "a second index.json",
        ),
        (vec![blank_line, hidden()], "a second index.json"),
        (vec![in_a_value, index()], "a second index.json"),
        (
            vec![sparse_01("index.json"), hidden()],
            "the entry is not one",
        ),
        (
            vec![sparse_01(&blob_path(b"{}")), hidden()],
            "the entry is not one",
        ),
        // Format 0.0, with no version records.
        (
            vec![
                pax(&[
                    ("GNU.sparse.name", "manifest.json"),
                    ("GNU.sparse.numblocks", "1"),
                    ("GNU.sparse.offset", "0"),
                    ("GNU.sparse.numbytes", "2"),
                ]),
                hidden(),
            ],
            "the entry is not one",
        ),
        // One empty `offset` leaves Go no map, also in place of a `map` record, so it reads a
        // plain file and ignores `GNU.sparse.name`.
        (vec![unmapped(&[]), index()], "a second index.json"),
        (
            vec![unmapped(&[("GNU.sparse.map", "0,2")]), index()],
            "a second index.json",
        ),
    ] {
        let err = read_after_index(entries).expect(want);
        assert!(err.contains(want), "{want}: {err}");
    }
}

// TASK-807: two empty values join to a comma, which is no empty map, so Go takes the entry's sparse
// name. It then fails on the map, and `unpack` refuses the name.
#[test]
fn a_sparse_map_joined_from_two_empty_values_is_not_empty() {
    let records = pax(&[
        ("GNU.sparse.name", "index.json"),
        ("GNU.sparse.numblocks", "1"),
        ("GNU.sparse.offset", ""),
        ("GNU.sparse.numbytes", ""),
    ]);
    let err = read_after_index(vec![records, file("unused", b"{}")]).unwrap();
    assert!(err.contains("the entry is not one"), "{err}");
}

// TASK-807: where Go and tar end an entry at different places, one of them finds entries in what
// the other skips as data.
#[test]
fn an_entry_that_ends_elsewhere_to_go_refuses_the_archive() {
    let inner = tar_raw(vec![file("index.json", b"{}")]);
    // An empty line before the `size` hides it from tar, which reads the size in the header.
    let size = inner.len().to_string();
    let hidden_size = pax(&[("comment", "a\n\nb"), ("size", &size)]);
    let err = read_after_index(vec![hidden_size, file("unused", b"")]).unwrap();
    assert!(err.contains(&format!("as {size}, not 0")), "{err}");
    // tar takes the first `size`, and does not see the last one, which Go takes.
    let two_sizes = pax(&[("size", &size), ("comment", "a\n\nb"), ("size", "0")]);
    let mut empty = file("unused", b"");
    empty.1.clone_from(&inner);
    let err = read_after_index(vec![two_sizes, empty]).unwrap();
    assert!(err.contains(&format!("as 0, not {size}")), "{err}");
    // Go makes a directory, with no data, of an old-style file whose name ends in `/`.
    let (mut old, body) = file("unused", &inner);
    old.set_entry_type(tar::EntryType::new(0));
    let err = read_after_index(vec![long_name(b"unused/\0x"), (old, body)]).unwrap();
    assert!(err.contains("ends in `/`"), "{err}");
    // A `size` that Go cannot read, hidden from tar.
    let bad = pax(&[("comment", "a\n\nb"), ("size", "x")]);
    let err = read_after_index(vec![bad, file("unused", b"")]).unwrap();
    assert!(err.contains("not a number"), "{err}");
}

// TASK-807: Go reads an extension block after any `isextended` byte but 0, tar only after a 1.
#[test]
fn a_sparse_entry_whose_extension_only_go_reads_refuses_the_archive() {
    let read = |first: u8, second: Option<u8>| {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("img.tar");
        let mut bytes = Vec::new();
        append_sparse(&mut bytes, "unused", 0);
        bytes[482] = first;
        let mut h = tar::Header::from_byte_slice(&bytes).clone();
        h.set_cksum();
        bytes = h.as_bytes().to_vec();
        if let Some(second) = second {
            let mut block = [0; 512];
            block[504] = second;
            bytes.extend_from_slice(&block);
        }
        bytes.extend(tar_of(&[("index.json", b"{}")]));
        std::fs::write(&path, bytes).unwrap();
        read_archive(&path, spool_file(tmp.path()).unwrap()).map(|_| ())
    };
    for (first, second) in [(2, None), (0xff, None), (1, Some(2))] {
        let err = format!("{:#}", read(first, second).unwrap_err());
        assert!(
            err.contains("`isextended` byte"),
            "{first} {second:?}: {err}"
        );
    }
    // Both read these the same way.
    read(0, None).unwrap();
    read(1, Some(0)).unwrap();
}

// TASK-807: what Go reads as another unused name, or as the same one, still unpacks.
#[test]
fn an_unused_entry_that_go_names_another_way_is_skipped() {
    let long = format!("{}.txt", "n".repeat(150));
    let mut dir = file("d", b"");
    dir.0.set_entry_type(tar::EntryType::Directory);
    for entries in [
        // What GNU tar writes with `--format=pax --xattrs` for a value with newlines.
        vec![
            pax(&[("SCHILY.xattr.user.a", "two\nlines")]),
            file("oci-layout", b"{}"),
        ],
        vec![
            pax(&[("SCHILY.xattr.user.a", "a\n\nb"), ("path", &long)]),
            file("cut", b"note"),
        ],
        vec![long_name(b"other.json\0\0"), file("cut", b"{}")],
        vec![sparse_01("notes.bin"), file("unused", b"{}")],
        // Go does not know this version, so it reads a plain file under the header's name.
        vec![
            pax(&[("GNU.sparse.major", "2"), ("GNU.sparse.name", "index.json")]),
            file("unused", b"{}"),
        ],
        // Nor is an entry sparse to it whose map is empty.
        vec![
            pax(&[
                ("GNU.sparse.name", "index.json"),
                ("GNU.sparse.map", "0,2"),
                ("GNU.sparse.offset", ""),
            ]),
            file("unused", b"{}"),
        ],
        // Go reads no data for a directory, whatever its size.
        vec![pax(&[("comment", "a\n\nb"), ("size", "512")]), dir],
    ] {
        assert_eq!(read_after_index(entries), None);
    }
}

// TASK-807: a blob is found under the name that Go reads, so a newline in an earlier value hides
// neither its name nor its bytes.
#[test]
fn a_blob_whose_pax_path_follows_an_empty_line_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("img.tar");
    let body = b"layerbytes";
    let bytes = tar_raw(vec![
        file("index.json", b"{}"),
        pax(&[
            ("SCHILY.xattr.user.a", "a\n\nb"),
            ("path", &blob_path(body)),
        ]),
        file("cut", body),
    ]);
    std::fs::write(&path, bytes).unwrap();
    let Layout { blobs, .. } = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap();
    assert_eq!(blob(&blobs, &hex_of(body)).unwrap(), body);
}

#[test]
fn a_pax_header_that_go_cannot_split_refuses_the_archive() {
    for body in [
        &b"99 comment=x\n"[..],
        b"12 comment=x",
        b"x comment=x\n",
        b"comment",
        b"1 a=b\n",
        b"8 abcde\n",
        b"7 =abc\n",
        b"8 a\0=bc\n",
        b"11 path=a\0\n",
        b"8 abc=d\n\n",
    ] {
        let (mut h, _) = pax(&[]);
        h.set_size(body.len() as u64);
        let entries = vec![(h, body.to_vec()), file("unused", b"")];
        let err = read_after_index(entries).expect("a malformed record passed");
        assert!(err.contains("a malformed record"), "{body:?}: {err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }
    // A zero byte in a value that is not a name is one that Go takes.
    let nul = pax(&[("SCHILY.xattr.user.a", "a\0b")]);
    assert_eq!(read_after_index(vec![nul, file("unused", b"")]), None);
}
