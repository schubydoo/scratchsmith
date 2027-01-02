use super::*;
use crate::unpack::fixtures::{tar_entries, tar_raw};
use crate::unpack::layer::{apply_layer, Applied};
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
    // With its ends, under META_MAX.
    let huge = "\x1f".repeat((1 << 20) - 64);

    // A symlink whose GNU long link name tar quotes in its symlink() failure.
    let symlink = tar_entries(&[("k", tar::EntryType::Symlink, 0, &huge)]);

    // A GNU long name escaping through `..`, which our own refusal quotes.
    let name = format!("../{huge}\0");
    let mut long = tar::Header::new_gnu();
    long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
    long.set_entry_type(tar::EntryType::GNULongName);
    long.set_size(name.len() as u64);
    let mut h = tar::Header::new_gnu();
    h.set_path("x").unwrap();
    h.set_size(0);
    let escaping = tar_raw(vec![(long, name.into_bytes()), (h, Vec::new())]);

    for layer in [symlink, escaping] {
        let shown = format!(
            "{:#}",
            apply_layer(Cursor::new(&layer), &dest, &mut Applied::default()).unwrap_err()
        );
        assert!(shown.len() < 6 * TAR_ERR_MAX + 256, "{} bytes", shown.len());
        assert!(shown.contains(" bytes)"), "{shown}");
        assert!(!shown.chars().any(char::is_control));
    }
}

#[test]
fn an_error_shows_a_limit_in_the_largest_unit_that_divides_it() {
    for (bytes, shown) in [
        (MAX_TOTAL_BYTES, "17179869184 bytes (16 GiB)"),
        (MAX_ENTRY_BYTES, "17196646400 bytes (16400 MiB)"),
        (MAX_JSON_BYTES, "4194304 bytes (4 MiB)"),
        (1536, "1536 bytes"),
        (3 << 10, "3072 bytes (3 KiB)"),
        (0, "0 bytes"),
        (u64::MAX, "18446744073709551615 bytes"),
    ] {
        assert_eq!(limit_shown(bytes), shown);
    }
}

// TASK-1203: the limit of an entry follows `--max-size`, also where adding to it would overflow.
#[test]
fn the_limit_of_an_entry_follows_the_max_size() {
    let entry = |bytes| MaxSize { bytes, flag: true }.entry();
    assert_eq!(entry(MAX_TOTAL_BYTES), MAX_ENTRY_BYTES);
    assert_eq!(entry(40 << 30), (40 << 30) + (16 << 20));
    assert_eq!(entry(u64::MAX), u64::MAX);
}

// TASK-930: an archive may hold a layer as large as the whole image, and what gzip can add to it.
#[test]
fn an_archive_entry_has_room_for_a_layer_of_the_whole_total() {
    let stored_blocks = MAX_TOTAL_BYTES.div_ceil(65_535) * 5;
    assert!(MAX_ENTRY_BYTES > MAX_TOTAL_BYTES + stored_blocks);
    assert_eq!(MAX_ENTRY_BYTES >> 20, 16_400);
}
