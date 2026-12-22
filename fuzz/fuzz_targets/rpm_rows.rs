#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the reader of `rpm -q` and `rpm -qf` rows behind `--packages` on an rpm host. With
// `--sysroot` the rows come from the database of a root that someone else may have made. A line is
// a row if, and only if, it has six fields and a number as the epoch. Each value must equal its
// field, and the source name must be the last field without the version, release and suffix, or the
// whole field when it has another form.
fuzz_target!(|data: &[u8]| {
    // The same conversion as the real reader, which never rejects a byte.
    let text = String::from_utf8_lossy(data);
    let mut rows = scratchsmith::rpm::row_fields(&text).into_iter();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, epoch, version, release, arch, source_rpm] = fields[..] else {
            continue;
        };
        let Ok(epoch) = epoch.parse::<u32>() else {
            continue;
        };
        let row = rows.next().expect("a row for each line that is one");
        let epoch = epoch.to_string();
        assert_eq!(row[..5], [name, &epoch, version, release, arch], "{line:?}");
        assert!(is_source_name(&row[5], source_rpm), "{row:?} of {line:?}");
    }
    assert_eq!(rows.next(), None, "a line that is no row gave one");
});

// Whether `source` is what `name-version-release.src.rpm` names, or the whole value when it does
// not have that shape.
fn is_source_name(source: &str, source_rpm: &str) -> bool {
    let stem = source_rpm
        .strip_suffix(".src.rpm")
        .or_else(|| source_rpm.strip_suffix(".nosrc.rpm"))
        .unwrap_or(source_rpm);
    let dashes = stem.matches('-').count();
    // With two dashes and one of them first, the name is empty.
    if dashes < 2 || (dashes == 2 && stem.starts_with('-')) {
        return source == source_rpm;
    }
    stem.strip_prefix(source)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rest| rest.matches('-').count() == 1)
}
