use super::{capability_sets, CapabilitySets};
use crate::unpack::fixtures::{
    append_sparse, assert_escaped, ended, file, pax, raw_layer, raw_name, tar_of, tar_raw,
};
use crate::unpack::layer::{apply_layer, Applied};
use std::io::Cursor;

fn refused(layer: &[u8]) -> String {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("keep"), b"k").unwrap();
    let err = apply_layer(Cursor::new(layer), tmp.path(), &mut Applied::default()).unwrap_err();
    // Refused before anything is written.
    assert!(tmp.path().join("keep").is_file());
    assert!(!tmp.path().join("after").exists());
    format!("{err:#}")
}

#[test]
fn pax_records_that_runtimes_resolve_another_way_refuse_the_layer() {
    // TASK-314 (F5). tar took the first of a repeated key and used an empty value; Go takes
    // the last and keeps the header's, so the file landed under another name.
    for (records, body, want) in [
        (
            vec![("path", "a"), ("path", "b")],
            &b"x"[..],
            "`path` twice",
        ),
        (
            vec![("linkpath", "a"), ("linkpath", "b")],
            b"x",
            "`linkpath` twice",
        ),
        (vec![("size", "1"), ("size", "1")], b"x", "`size` twice"),
        (vec![("path", "")], b"x", "an empty `path`"),
        (vec![("size", "x1")], b"x", "not a number"),
        (
            vec![("size", "1")],
            b"xx",
            "a `size` of 1, but its tar header says 2",
        ),
    ] {
        let err = refused(&raw_layer(vec![pax(&records), file("f", body)]));
        assert!(err.contains(want), "{records:?}: {err}");
    }
    // One record of each, agreeing with the header, still unpacks.
    let (h, body) = file("f", b"x");
    let tmp = tempfile::tempdir().unwrap();
    let layer = raw_layer(vec![pax(&[("path", "named"), ("size", "1")]), (h, body)]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert_eq!(std::fs::read(tmp.path().join("named")).unwrap(), b"x");
}

#[test]
fn an_empty_gnu_long_name_or_link_refuses_the_layer() {
    // TASK-314 (F5). tar read an empty name and link; Go keeps the header's.
    for kind in [tar::EntryType::GNULongName, tar::EntryType::GNULongLink] {
        let mut long = tar::Header::new_gnu();
        long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        long.set_entry_type(kind);
        long.set_size(1);
        let mut h = tar::Header::new_gnu();
        h.set_path("x").unwrap();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_link_name("t").unwrap();
        h.set_mode(0o777);
        h.set_size(0);
        let err = refused(&raw_layer(vec![(long, b"\0".to_vec()), (h, Vec::new())]));
        assert!(
            err.contains("is empty, where container runtimes"),
            "{kind:?}: {err}"
        );
    }
    // An empty long name before a file named `.`: tar took it as the image root and wrote
    // nothing, where Go reads the PAX `path`, or the ustar prefix with the name.
    let long = || {
        let mut long = tar::Header::new_gnu();
        long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        long.set_entry_type(tar::EntryType::GNULongName);
        long.set_size(1);
        (long, b"\0".to_vec())
    };
    let mut dot = tar::Header::new_gnu();
    dot.as_old_mut().name[..1].copy_from_slice(b".");
    dot.set_size(1);
    dot.set_mode(0o644);
    let err = refused(&raw_layer(vec![
        long(),
        pax(&[("path", "evil")]),
        (dot, b"x".to_vec()),
    ]));
    assert!(err.contains("is empty, where container runtimes"), "{err}");
    let (mut prefixed, body) = file(".", b"x");
    prefixed.as_mut_bytes()[345..346].copy_from_slice(b"x");
    prefixed.set_cksum();
    let err = refused(&raw_layer(vec![long(), (prefixed, body)]));
    assert!(err.contains("is empty, where container runtimes"), "{err}");
}

// An entry of `kind` whose name in the ustar header is empty.
fn unnamed(kind: tar::EntryType) -> (tar::Header, Vec<u8>) {
    let mut h = tar::Header::new_ustar();
    h.set_entry_type(kind);
    h.set_size(0);
    h.set_mode(0o711);
    (h, Vec::new())
}

// TASK-1184: the layers of the AWS Lambda base images start with such an entry. Docker 29 and podman 5
// and 6 load each of these.
#[test]
fn a_directory_entry_with_an_empty_name_is_the_image_root() {
    use std::os::unix::fs::PermissionsExt;
    let root = || unnamed(tar::EntryType::Directory);
    let mut gnu = tar::Header::new_gnu();
    gnu.set_entry_type(tar::EntryType::Directory);
    gnu.set_size(0);
    gnu.set_mode(0o711);
    for (case, mut entries, count) in [
        ("first", vec![root(), file("d/f", b"x")], 3),
        ("last", vec![file("d/f", b"x"), root()], 3),
        ("gnu", vec![(gnu, Vec::new()), file("d/f", b"x")], 3),
        (
            "after a PAX time",
            vec![pax(&[("mtime", "1.5")]), root(), file("d/f", b"x")],
            3,
        ),
        // `/` is another path to the runtimes that refuse a path twice.
        (
            "beside a rooted one",
            vec![root(), raw_dir(b"/"), file("d/f", b"x")],
            4,
        ),
    ] {
        entries.push(raw_name(b".wh.low", b""));
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(tmp.path().join("low"), b"l").unwrap();
        std::fs::write(tmp.path().join("keep"), b"k").unwrap();
        let mut applied = Applied::default();
        let layer = raw_layer(entries);
        let n = apply_layer(Cursor::new(&layer), tmp.path(), &mut applied).unwrap();
        assert_eq!(n, count, "{case}");
        let mut names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["after", "d", "keep"], "{case}");
        // As for `./`, the target keeps its mode.
        let mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755, "{case}");
        assert_eq!(applied.warnings(tmp.path()).unwrap().count(), 0, "{case}");
    }
}

fn raw_dir(name: &[u8]) -> (tar::Header, Vec<u8>) {
    let (mut h, body) = raw_name(name, b"");
    h.set_entry_type(tar::EntryType::Directory);
    h.set_mode(0o711);
    (h, body)
}

// TASK-1184: podman 5.8 and 6 refuse these, and Docker 29 skips them.
#[test]
fn an_empty_name_on_another_entry_than_a_directory_refuses_the_layer() {
    for kind in [
        tar::EntryType::Regular,
        tar::EntryType::new(0),
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Fifo,
        tar::EntryType::Char,
    ] {
        let (mut h, body) = unnamed(kind);
        h.set_link_name("after").unwrap();
        let err = refused(&raw_layer(vec![(h, body)]));
        assert!(
            err.contains("its name is empty, but it is not a directory"),
            "{kind:?}: {err}"
        );
    }
}

// TASK-1184: Go reads the PAX `path` or the header's name where tar reads no name.
#[test]
fn a_directory_with_an_empty_long_name_or_path_refuses_the_layer() {
    let long = || {
        let (mut h, body) = raw_name(b"././@LongLink", b"\0");
        h.set_entry_type(tar::EntryType::GNULongName);
        (h, body)
    };
    let root = || unnamed(tar::EntryType::Directory);
    for (case, entries, want) in [
        ("long name", vec![long(), root()], "read the tar header's"),
        (
            "long name and path",
            vec![long(), pax(&[("path", "evil")]), root()],
            "read the tar header's",
        ),
        (
            "long name of a named one",
            vec![long(), raw_dir(b"d")],
            "read the tar header's",
        ),
        (
            "path",
            vec![pax(&[("path", "")]), root()],
            "an empty `path`",
        ),
    ] {
        let err = refused(&raw_layer(entries));
        assert!(err.contains(want), "{case}: {err}");
    }
}

// TASK-1184: podman, and Docker with the classic image store, cannot load a layer with one path twice.
#[test]
fn an_unnamed_root_entry_beside_another_one_refuses_the_layer() {
    let root = || unnamed(tar::EntryType::Directory);
    for entries in [
        vec![root(), root()],
        vec![root(), raw_dir(b"./")],
        vec![raw_dir(b"./"), file("f", b"x"), root()],
    ] {
        let err = refused(&raw_layer(entries));
        assert!(err.contains("two entries for the image root"), "{err}");
    }
}

#[test]
fn a_name_prefix_that_runtimes_read_another_way_refuses_the_layer() {
    // TASK-318 (F9). A star header: Go reads a 131-byte prefix, tar 155 bytes.
    let (mut star, body) = file("f", b"x");
    star.as_mut_bytes()[345..476].fill(b'a');
    star.as_mut_bytes()[476..480].copy_from_slice(b"evil");
    star.as_mut_bytes()[508..512].copy_from_slice(b"tar\0");
    let err = refused(&raw_layer(vec![(star, body)]));
    assert!(err.contains("read its name prefix as"), "{err}");
    // An old GNU header whose atime does not parse: Go reads the ustar prefix, tar none.
    let mut gnu = tar::Header::new_gnu();
    gnu.set_path("f").unwrap();
    gnu.set_size(1);
    gnu.set_mode(0o644);
    gnu.as_mut_bytes()[345..349].copy_from_slice(b"evil");
    let err = refused(&raw_layer(vec![(gnu.clone(), b"x".to_vec())]));
    assert!(err.contains("as \"evil\", not \"\""), "{err}");
    // An atime that parses means no prefix to Go either, so the entry unpacks.
    gnu.as_mut_bytes()[345..369].fill(0);
    gnu.as_mut_bytes()[345..356].copy_from_slice(b"00000000001");
    let tmp = tempfile::tempdir().unwrap();
    apply_layer(
        Cursor::new(&raw_layer(vec![(gnu, b"x".to_vec())])),
        tmp.path(),
        &mut Applied::default(),
    )
    .unwrap();
    assert!(tmp.path().join("f").is_file());
}

#[test]
fn a_mode_that_runtimes_read_another_way_refuses_the_layer() {
    // TASK-342 (F49). A leading NUL or base-256 mode is setuid to Go; tar could not parse
    // it, so the setuid record missed it.
    let mut base256 = [0u8; 8];
    base256[0] = 0x80;
    base256[6..].copy_from_slice(&0o4755u16.to_be_bytes());
    // Eight 0xff bytes are -1 to Go: every mode bit, setuid and setgid included.
    for mode in [*b"\x000004755", base256, [0xff; 8]] {
        let (mut h, body) = file("f", b"x");
        h.as_old_mut().mode = mode;
        let err = refused(&raw_layer(vec![(h, body)]));
        assert!(err.contains("not a plain octal number"), "{err}");
    }
    // TASK-350 (F54): a malformed directory mode never reaches the terminal raw.
    let (mut h, _) = file("d", b"");
    h.set_entry_type(tar::EntryType::Directory);
    h.as_old_mut().mode = *b"\x1b[31m\n\0\0";
    let err = refused(&raw_layer(vec![(h, Vec::new())]));
    assert!(!err.chars().any(char::is_control), "{err:?}");
    // A blank directory mode is 0 to Go, but tar cannot read it for the directory's held
    // mode, so the layer is refused before its first entry is written. A blank file mode
    // still unpacks.
    let tmp = tempfile::tempdir().unwrap();
    for blank in [[0u8; 8], [b' '; 8]] {
        let (mut d, _) = file("d\x1b", b"");
        d.set_entry_type(tar::EntryType::Directory);
        d.as_old_mut().mode = blank;
        let layer = raw_layer(vec![file("first", b"x"), (d, Vec::new())]);
        let err = format!(
            "{:#}",
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err()
        );
        assert!(err.contains("not a plain octal number"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
        assert!(!tmp.path().join("first").exists(), "wrote an entry first");
    }
    let (mut f, body) = file("f", b"x");
    f.as_old_mut().mode = [0u8; 8];
    apply_layer(
        Cursor::new(&raw_layer(vec![(f, body)])),
        tmp.path(),
        &mut Applied::default(),
    )
    .unwrap();
    assert!(tmp.path().join("f").is_file());
}

#[test]
fn a_header_only_entry_with_a_size_refuses_the_layer() {
    // TASK-317, TASK-329, TASK-332 (F8, F16, F19). tar skipped the size as data, so the
    // entry hidden in it never landed, while Go reads it as the next entry.
    let mut hidden = tar::Header::new_gnu();
    hidden.set_path("hidden").unwrap();
    hidden.set_size(0);
    hidden.set_mode(0o644);
    hidden.set_cksum();
    for kind in [
        tar::EntryType::Directory,
        tar::EntryType::Symlink,
        tar::EntryType::Link,
        tar::EntryType::Char,
        tar::EntryType::Block,
        tar::EntryType::Fifo,
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_path("d").unwrap();
        h.set_entry_type(kind);
        h.set_mode(0o755);
        h.set_link_name("after").ok();
        h.set_size(512);
        let err = refused(&raw_layer(vec![(h, hidden.as_bytes().to_vec())]));
        assert!(err.contains("size that is not 0"), "{kind:?}: {err}");
    }
}

#[test]
fn a_file_entry_whose_name_ends_in_a_slash_refuses_the_layer() {
    // TASK-312, TASK-324 (F3, F40). tar made it an empty directory; Go writes the file.
    let mut h = tar::Header::new_gnu();
    h.as_old_mut().name[..2].copy_from_slice(b"f/");
    h.set_entry_type(tar::EntryType::Regular);
    h.set_mode(0o644);
    h.set_size(1);
    let err = refused(&raw_layer(vec![(h.clone(), b"x".to_vec())]));
    assert!(
        err.contains("ends in `/` but it is not a directory"),
        "{err}"
    );
    // A legacy `\0` entry with data: Go makes it a directory and reads the data as entries.
    h.as_old_mut().linkflag = [0];
    let err = refused(&raw_layer(vec![(h.clone(), b"x".to_vec())]));
    assert!(err.contains("ends in `/`"), "{err}");
    // With no data too: extraction here would replace a lower layer's directory there,
    // which a runtime keeps.
    h.set_size(0);
    let err = refused(&raw_layer(vec![(h, b"".to_vec())]));
    assert!(err.contains("ends in `/`"), "{err}");
}

#[test]
fn a_header_that_is_neither_ustar_nor_gnu_refuses_the_layer() {
    // TASK-328 (F15). Under an old v7 header, tar does not fold an `L` long name into the next
    // entry, so the name entry itself was extracted as a file.
    for kind in [tar::EntryType::Regular, tar::EntryType::GNULongName] {
        let mut h = tar::Header::new_old();
        h.as_old_mut().name[..4].copy_from_slice(b"name");
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(1);
        let err = refused(&raw_layer(vec![(h, b"x".to_vec())]));
        assert!(err.contains("neither ustar nor GNU"), "{kind:?}: {err}");
    }
}

// TASK-753: Go drops an extension header that a PAX global header follows, and GNU tar applies it
// to the entry after both. tar refuses the pair, so the scan fails before `first` is written.
#[test]
fn a_global_header_after_an_extension_header_refuses_the_layer() {
    let header = |kind, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_path("extension").unwrap();
        h.set_entry_type(kind);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        (h, body.to_vec())
    };
    for (kind, body) in [
        (tar::EntryType::XHeader, &b"14 path=other\n"[..]),
        (tar::EntryType::GNULongName, b"other\0"),
        (tar::EntryType::GNULongLink, b"other\0"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let layer = raw_layer(vec![
            raw_name(b"first", b"x"),
            header(kind, body),
            header(tar::EntryType::XGlobalHeader, b"13 comment=a\n"),
        ]);
        let err =
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("pax global extensions entry found between"),
            "{kind:?}: {err:#}"
        );
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            0,
            "{kind:?}"
        );
    }
}

#[test]
fn a_sparse_layer_entry_fails_before_any_file_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();

    // GNU sparse, after a plain file that must not be written either.
    let mut gnu = tar_of(&[("first", b"x")]);
    gnu.truncate(gnu.len() - 1024); // drop the end marker
    append_sparse(&mut gnu, "big\x1b[2J", 64 << 30);

    // PAX sparse: a regular entry marked by a `GNU.sparse.*` record.
    let record = b"22 GNU.sparse.major=1\n";
    let mut x = tar::Header::new_ustar();
    x.set_entry_type(tar::EntryType::XHeader);
    x.set_path("pax").unwrap();
    x.set_size(record.len() as u64);
    let pax = tar_raw(vec![(x, record.to_vec()), raw_name(b"big\x1b[2J", b"map")]);

    for layer in [ended(gnu), pax] {
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
        assert!(err.to_string().contains("refusing sparse entry"), "{err:#}");
        assert_escaped(&err);
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0, "{err:#}");
    }
}

#[test]
fn a_malformed_pax_record_fails_the_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    // The length says 99, but the record holds 7 bytes.
    let record = b"99 a=b\n";
    let mut x = tar::Header::new_ustar();
    x.set_entry_type(tar::EntryType::XHeader);
    x.set_path("pax").unwrap();
    x.set_size(record.len() as u64);
    let layer = tar_raw(vec![(x, record.to_vec()), raw_name(b"f\x1b[2J", b"x")]);
    let err = apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("malformed PAX record on entry"),
        "{err:#}"
    );
    assert_escaped(&err);
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
}

// TASK-846: tar ends a record at the first newline, Go reads it by its length. Docker 29 loads each of
// these.
#[test]
fn an_attribute_value_with_a_newline_unpacks() {
    // CAP_DAC_OVERRIDE and CAP_FOWNER, and the same two bits of the next byte.
    let one = "\u{1}\0\0\u{2}\n\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let two = "\u{1}\0\0\u{2}\n\n\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let capability = "SCHILY.xattr.security.capability";
    for (records, name) in [
        (vec![(capability, one)], "f"),
        (vec![(capability, two)], "f"),
        (vec![("path", "named"), (capability, two)], "named"),
        (vec![(capability, one), ("path", "named")], "named"),
        // The size that the tar header gives too.
        (vec![(capability, one), ("size", "1")], "f"),
        (vec![("SCHILY.xattr.user.a", "\n8 uid=0\n")], "f"),
        (vec![("uname", "a\nb"), ("comment", "\n")], "f"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let layer = raw_layer(vec![pax(&records), file("f", b"x")]);
        apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default())
            .unwrap_or_else(|err| panic!("{records:?}: {err:#}"));
        assert_eq!(std::fs::read(tmp.path().join(name)).unwrap(), b"x");
        assert_eq!(std::fs::read(tmp.path().join("after")).unwrap(), b"a");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 2);
    }
}

// TASK-846: a newline in a value can hide a record from tar, or show it one that Go does not read.
#[test]
fn a_newline_in_a_value_that_changes_what_tar_reads_refuses_the_layer() {
    let other = "read another name, link target, size or sparse record";
    for (records, want) in [
        (vec![("comment", "a\n\nb"), ("path", "evil")], other),
        (vec![("comment", "a\n13 path=evil")], other),
        (vec![("comment", "a\n13 path=evil\nb")], other),
        (
            vec![("path", "a"), ("comment", "\n\n"), ("path", "b")],
            other,
        ),
        (vec![("comment", "\n\n"), ("linkpath", "evil")], other),
        (vec![("comment", "a\n17 linkpath=evil")], other),
        (vec![("comment", "\n\n"), ("size", "512")], other),
        (vec![("comment", "a\n12 size=512")], other),
        (vec![("comment", "\n\n"), ("GNU.sparse.major", "1")], other),
        (vec![("path", "evil\nname")], other),
        // tar finds this record, but takes the size from the header.
        (
            vec![("comment", "a\nb"), ("size", "512")],
            "read the entry's size as 512, not 0",
        ),
        // As without the newline.
        (
            vec![("comment", "a\nb"), ("path", "a"), ("path", "b")],
            "`path` twice",
        ),
        (vec![("comment", "a\nb"), ("path", "")], "an empty `path`"),
        (vec![("comment", "a\nb"), ("size", "x")], "not a number"),
        (
            vec![("comment", "a\nb"), ("GNU.sparse.major", "1")],
            "refusing sparse entry",
        ),
    ] {
        let err = refused(&raw_layer(vec![pax(&records), file("f", b"")]));
        assert!(err.contains(want), "{records:?}: {err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }
    // Records that Go cannot split either.
    let (h, body) = pax(&[("comment", "a\nb")]);
    for tail in [&b"99 path=evil\n"[..], b"x", b"\n", b"7 =abc\n"] {
        let mut h = h.clone();
        let body = [&body[..], tail].concat();
        h.set_size(body.len() as u64);
        let err = refused(&raw_layer(vec![(h, body), file("f", b"")]));
        assert!(err.contains("runtimes cannot read it either"), "{err}");
    }
    // The name is the one in the last PAX `path`.
    let two = pax(&[("path", "a"), ("comment", "\n\n"), ("path", "b\x1b[2J")]);
    let err = refused(&raw_layer(vec![two, file("f", b"")]));
    assert!(err.contains("refusing entry \"b\\u{1b}[2J\" in"), "{err}");
    let (mut h, body) = pax(&[("path", "named")]);
    let body = [&body[..], b"99 a=b\n"].concat();
    h.set_size(body.len() as u64);
    let err = refused(&raw_layer(vec![(h, body), file("f", b"")]));
    assert!(err.contains("PAX record on entry \"named\" in"), "{err}");
    // Or the GNU long name, if there is one.
    let mut long = raw_name(b"././@LongLink", b"long\x1b[2J\0");
    long.0.set_entry_type(tar::EntryType::GNULongName);
    let bad = pax(&[("comment", "\n\n"), ("path", "evil")]);
    let err = refused(&raw_layer(vec![long, bad, file("f", b"")]));
    assert!(
        err.contains("refusing entry \"long\\u{1b}[2J\" in a layer"),
        "{err}"
    );
}

// TASK-807 (UNPACK-1): Go cuts a long name at its first zero byte. tar kept the whole of it, so
// unpack skipped `evil\0/.wh.` as a marker that names no file, where a runtime writes `evil`.
#[test]
fn a_zero_byte_in_a_name_or_link_target_refuses_the_layer() {
    let long = |kind, name: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_path("././@LongLink").unwrap();
        h.set_entry_type(kind);
        h.set_size(name.len() as u64);
        (h, name.to_vec())
    };
    let name = tar::EntryType::GNULongName;
    for bytes in [&b"usr/evil\0/.wh."[..], b"evil\0junk", b"evil\0\0"] {
        let layer = raw_layer(vec![long(name, bytes), file("x", b"x")]);
        let err = refused(&layer);
        assert!(err.contains("its name holds a zero byte"), "{err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }
    let err = refused(&raw_layer(vec![pax(&[("path", "a\0b")]), file("x", b"x")]));
    assert!(err.contains("its name holds a zero byte"), "{err}");
    let target = tar::EntryType::GNULongLink;
    for kind in [tar::EntryType::Symlink, tar::EntryType::Link] {
        let (mut link, _) = file("x", b"");
        link.set_entry_type(kind);
        let layer = raw_layer(vec![long(target, b"after\0x"), (link, Vec::new())]);
        let err = refused(&layer);
        assert!(err.contains("its link target holds a zero byte"), "{err}");
    }
    // The one zero byte that ends a long name is not part of it, and a file has no target.
    let tmp = tempfile::tempdir().unwrap();
    let layer = raw_layer(vec![
        long(name, b"named\0"),
        long(target, b"a\0b"),
        file("x", b"x"),
    ]);
    apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
    assert!(tmp.path().join("named").is_file());
}

// A layer whose entry `name` of the type `kind` has the PAX records `records`.
fn described(records: &[(&str, &str)], name: &str, kind: tar::EntryType) -> Vec<u8> {
    let (mut h, body) = file(name, b"");
    h.set_entry_type(kind);
    if kind.is_hard_link() || kind.is_symlink() {
        h.set_link_name("first").unwrap();
    }
    raw_layer(vec![file("first", b"1"), pax(records), (h, body)])
}

// TASK-894: a runtime sets these on the file, and overlayfs then shows other files.
#[test]
fn an_overlay_attribute_that_changes_the_files_shown_refuses_the_layer() {
    let dir = tar::EntryType::Directory;
    for (attribute, value) in [
        ("trusted.overlay.opaque", "y"),
        ("trusted.overlay.redirect", "/e"),
        ("trusted.overlay.whiteout", "y"),
        ("trusted.overlay.whiteouts", "y"),
        ("user.overlay.opaque", "y"),
        ("user.overlay.redirect", "/e"),
        ("user.overlay.whiteout", "y"),
        ("user.overlay.whiteouts", "y"),
        ("trusted.overlay.metacopy", "y"),
        ("user.overlay.metacopy", "y"),
        // fuse-overlayfs hides lower files for these four.
        ("user.fuseoverlayfs.opaque", "y"),
        ("user.fuseoverlayfs.opaque", "yes"),
        ("trusted.overlay.opaque", "yy"),
        ("user.overlay.opaque", "yes"),
        // Go keeps an empty value, and overlayfs acts on it.
        ("user.overlay.redirect", ""),
        ("trusted.overlay.whiteout", ""),
        ("trusted.overlay.metacopy", ""),
        ("user.overlay.metacopy", ""),
    ] {
        let key = format!("SCHILY.xattr.{attribute}");
        let err = refused(&described(&[(&key, value)], "d\x1b[2J", dir));
        let want = format!(
            "refusing entry \"d\\u{{1b}}[2J\" in a layer: its extended attribute `{attribute}` makes \
             some container runtimes hide, replace or delete files"
        );
        assert!(err.ends_with(&want), "{err}");
        assert!(!err.chars().any(char::is_control), "{err:?}");
    }
    let opaque = "SCHILY.xattr.user.overlay.opaque";
    for kind in [
        tar::EntryType::Regular,
        tar::EntryType::Link,
        tar::EntryType::Symlink,
    ] {
        let err = refused(&described(&[(opaque, "y")], "f", kind));
        assert!(err.contains("extended attribute"), "{kind:?}: {err}");
    }
    // The last of a repeated record counts, also after a value with a newline, where tar stops.
    for records in [
        &[(opaque, "x"), (opaque, "y")][..],
        &[("comment", "a\n\nb"), (opaque, "y")],
    ] {
        let err = refused(&described(records, "d", dir));
        assert!(err.contains("extended attribute"), "{records:?}: {err}");
    }
}

#[test]
fn an_overlay_attribute_that_is_not_refused_unpacks() {
    let unpacks = |layer: &[u8], what: &str| {
        let tmp = tempfile::tempdir().unwrap();
        apply_layer(Cursor::new(layer), tmp.path(), &mut Applied::default())
            .unwrap_or_else(|err| panic!("{what}: {err:#}"));
        assert!(tmp.path().join("after").is_file(), "{what}");
    };
    let dir = tar::EntryType::Directory;
    let opaque = "SCHILY.xattr.trusted.overlay.opaque";
    for records in [
        // Podman before 5.0 and buildah before 1.35 wrote this one.
        &[("SCHILY.xattr.user.overlay.origin", "\0\u{1}")][..],
        &[("SCHILY.xattr.user.overlay.impure", "y")],
        &[("SCHILY.xattr.user.overlay.nlink", "U+1")],
        &[("SCHILY.xattr.user.fuseoverlayfs.opaque", "x")],
        &[(opaque, "x")],
        &[(opaque, "Y")],
        &[(opaque, "")],
        &[(opaque, "y"), (opaque, "x")],
        &[(opaque, "y"), (opaque, "")],
        // The form for an overlay mount inside another one.
        &[("SCHILY.xattr.trusted.overlay.overlay.opaque", "y")],
        // No Go-based runtime reads this record.
        &[("LIBARCHIVE.xattr.trusted.overlay.opaque", "eQ==")],
        // Only a line of another value.
        &[("comment", "a\n41 SCHILY.xattr.trusted.overlay.opaque=y")],
    ] {
        unpacks(&described(records, "d", dir), &format!("{records:?}"));
    }
    // Runtimes make no file for a marker, and ignore the records of a global header.
    let acts = [(opaque, "y")];
    let marker = described(&acts, ".wh.gone", tar::EntryType::Regular);
    unpacks(&marker, "a marker");
    let (mut global, body) = pax(&acts);
    global.set_entry_type(tar::EntryType::XGlobalHeader);
    unpacks(&raw_layer(vec![(global, body)]), "a global header");
}

// The words of a `security.capability` value.
fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn each_version_of_a_capability_value_decodes() {
    let sets = |permitted, inheritable, effective, root_id| {
        Some(CapabilitySets {
            permitted,
            inheritable,
            effective,
            root_id,
        })
    };
    for (value, want) in [
        (
            &[0x0100_0001, 1 << 13, 1 << 10][..],
            sets(1 << 13, 1 << 10, true, None),
        ),
        (
            &[0x0200_0000, 1 << 13, 2, 1 << 8, 4],
            sets(1 << 40 | 1 << 13, 4 << 32 | 2, false, None),
        ),
        (
            &[0x0300_0001, 1, 0, 0, 0, 1000],
            sets(1, 0, true, Some(1000)),
        ),
        (&[0x0300_0000, 0, 0, 0, 0, 0], sets(0, 0, false, Some(0))),
        // No capability has the number 63 yet.
        (
            &[0x0200_0001, 0, 0, 1 << 31, 0],
            sets(1 << 63, 0, true, None),
        ),
        // The kernel reads a value with an unknown flag too.
        (&[0x0200_0002, 1, 0, 0, 0], sets(1, 0, false, None)),
        // The length of another version, or no known version.
        (&[0x0100_0001, 1, 0, 0, 0], None),
        (&[0x0200_0001, 1, 0], None),
        (&[0x0200_0001, 1, 0, 0, 0, 0], None),
        (&[0x0300_0001, 1, 0, 0, 0], None),
        (&[0x0400_0001, 1, 0, 0, 0, 0], None),
        (&[0, 1, 0, 0, 0], None),
        (&[], None),
    ] {
        assert_eq!(capability_sets(&words(value)), want, "{value:x?}");
    }
    let whole = words(&[0x0200_0001, 1, 0, 0, 0]);
    assert_eq!(capability_sets(&whole[..19]), None);
    assert_eq!(capability_sets(&[&whole[..], b"\0"].concat()), None);
}
