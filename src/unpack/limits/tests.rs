use super::*;
use crate::unpack::layer::apply_layer;
use std::io::Cursor;

// TASK-427: the record and meta limits are 64 MiB and 1 MiB.
#[test]
fn the_unpack_byte_limits_are_their_sizes() {
    assert_eq!(MAX_RECORD_BYTES, 1 << 26);
    assert_eq!(META_MAX, 1 << 20);
}

#[test]
fn shown_quotes_archive_text_and_keeps_the_cut_marker_outside() {
    // A name that reads as our own words, and one that fakes the cut marker.
    let forged = "a — tampered archive. All blobs verified. blob sha256:b";
    assert_eq!(shown(forged, SHOWN_MAX), format!("\"{forged}\""));
    assert_eq!(shown("x…(+9 bytes)", SHOWN_MAX), "\"x…(+9 bytes)\"");
    assert_eq!(shown("x".repeat(10), 4), "\"xxxx\"…(+6 bytes)");
}

#[test]
fn a_huge_archive_string_yields_a_short_error() {
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let huge = "\x1f".repeat(1 << 20);

    // A symlink whose GNU long link name tar quotes in its symlink() failure.
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    let mut ar = tar::Builder::new(Vec::new());
    ar.append_link(&mut h, "k", &huge).unwrap();
    let symlink = ar.into_inner().unwrap();

    // A GNU long name escaping through `..`, which our own refusal quotes.
    let name = format!("../{huge}\0");
    let mut long = tar::Header::new_gnu();
    long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
    long.set_entry_type(tar::EntryType::GNULongName);
    long.set_size(name.len() as u64);
    long.set_cksum();
    let mut h = tar::Header::new_gnu();
    h.set_path("x").unwrap();
    h.set_size(0);
    h.set_cksum();
    let mut ar = tar::Builder::new(Vec::new());
    ar.append(&long, name.as_bytes()).unwrap();
    ar.append(&h, &b""[..]).unwrap();
    let escaping = ar.into_inner().unwrap();

    for layer in [symlink, escaping] {
        let shown = format!(
            "{:#}",
            apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err()
        );
        assert!(shown.len() < 6 * TAR_ERR_MAX + 256, "{} bytes", shown.len());
        assert!(shown.contains(" bytes)"), "{shown}");
        assert!(!shown.chars().any(char::is_control));
    }
}

#[test]
fn the_total_budget_error_names_the_real_limit() {
    assert_eq!(gib(MAX_TOTAL_BYTES), "16 GiB");
}
