use super::*;

#[test]
fn parse_size_handles_bytes_decimal_and_binary_units() {
    assert_eq!(parse_size("1024").unwrap(), 1024);
    assert_eq!(parse_size("10MB").unwrap(), 10_000_000);
    assert_eq!(parse_size("10MiB").unwrap(), 10_485_760);
    assert_eq!(parse_size("2.5MB").unwrap(), 2_500_000);
    assert_eq!(parse_size("512KiB").unwrap(), 524_288);
    assert_eq!(parse_size(" 1G ").unwrap(), 1_000_000_000);
    assert_eq!(parse_size("100b").unwrap(), 100);
}

#[test]
fn parse_size_rejects_junk() {
    assert!(parse_size("abc").is_err());
    assert!(parse_size("10furlongs").is_err());
    assert!(parse_size("-5MB").is_err());
}

#[test]
fn a_refused_size_cannot_forge_a_line() {
    // TASK-683. No number, then an unknown unit: each message quotes the value.
    for (bad, want) in [
        ("a/\nerror: forged", "invalid size 'a/\\nerror: forged': "),
        (
            "1x\nerror: forged",
            "invalid size unit 'x\\nerror: forged' in '1x\\nerror: forged' ",
        ),
    ] {
        let err = parse_size(bad).unwrap_err().to_string();
        assert!(err.starts_with(want), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }
    // An honest value reads as typed, a quote and a backslash included.
    let err = parse_size("5'\\é").unwrap_err().to_string();
    assert!(
        err.starts_with("invalid size unit ''\\é' in '5'\\é' "),
        "{err}"
    );
}

#[test]
fn human_size_picks_a_readable_unit() {
    assert_eq!(human_size(8_400_000), "8.4 MB");
    assert_eq!(human_size(1_500_000_000), "1.5 GB");
    assert_eq!(human_size(2_048), "2.0 KB");
    assert_eq!(human_size(512), "512 B");
}
