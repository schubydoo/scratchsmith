#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the reader of `rpm -q` and `rpm -qf` rows behind `--packages` on an rpm host. With
// `--sysroot` the rows come from the database of a root that someone else may have made. Only a
// line of six fields is a row, and the names from it are whole: the first field, and the last
// one or the start of it.
fuzz_target!(|data: &[u8]| {
    // The same conversion as the real reader, which never rejects a byte.
    let text = String::from_utf8_lossy(data);
    let mut each = Vec::new();
    for line in text.lines() {
        let row = scratchsmith::rpm::row_names(line);
        let fields: Vec<&str> = line.split('\t').collect();
        match row.as_slice() {
            [] => assert!(
                fields.len() != 6 || fields[1].parse::<u32>().is_err(),
                "a row was dropped: {line:?}"
            ),
            [(name, source)] => {
                assert_eq!(fields.len(), 6, "a message line read as a row: {line:?}");
                assert_eq!(name, fields[0], "{line:?}");
                assert!(
                    fields[5].starts_with(source.as_str())
                        && source.is_empty() == fields[5].is_empty(),
                    "source {source:?} of {line:?}"
                );
            }
            _ => panic!("one line gave {} rows: {line:?}", row.len()),
        }
        each.extend(row);
    }
    assert_eq!(scratchsmith::rpm::row_names(&text), each);
});
