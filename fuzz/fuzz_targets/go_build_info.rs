#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the reader of `go version -m` output behind `pack go`. The text describes the program
// that `go install` just built, and the module path, the version and the hash from it go into the
// report and the image labels. So each value must equal the field of the line it comes from, and a
// later `path` or `mod` line replaces an earlier one.
fuzz_target!(|data: &[u8]| {
    // The same conversion as the real reader, which never rejects a byte.
    let text = String::from_utf8_lossy(data);
    let Ok(info) = scratchsmith::fetch::parse_build_info(&text) else {
        return;
    };
    let mut lines = text.lines();
    let go = lines.next().and_then(|line| line.rsplit_once(": "));
    assert_eq!(go.map(|(_, go)| go.trim()), Some(info.go.as_str()));
    assert!(info.go.starts_with("go"), "{:?}", info.go);

    let rows: Vec<Vec<&str>> = lines
        .map(|line| line.trim_start_matches('\t').split('\t').collect())
        .collect();
    let path = rows.iter().rfind(|row| row.len() == 2 && row[0] == "path");
    assert_eq!(path.map(|row| row[1]), Some(info.path.as_str()));
    let module = rows.iter().rfind(|row| row.len() >= 3 && row[0] == "mod");
    let module = module.expect("a main module comes from a `mod` line");
    assert_eq!(module[1..3], [info.module.as_str(), info.version.as_str()]);
    let sum = module.get(3).copied().filter(|sum| !sum.is_empty());
    assert_eq!(info.sum.as_deref(), sum);
    let deps = rows.iter().filter(|row| row.len() >= 2 && row[0] == "dep");
    assert!(
        deps.map(|row| row[1])
            .eq(info.deps.iter().map(String::as_str)),
        "dependencies {:?}",
        info.deps
    );
});
