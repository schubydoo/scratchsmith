#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the reader of `go version -m` output behind `pack go`. The text describes the program
// that `go install` just built, and the module path, the version and the hash from it go into the
// report and the image labels. So each one must be a whole field of the text.
fuzz_target!(|data: &[u8]| {
    // The same conversion as the real reader, which never rejects a byte.
    let text = String::from_utf8_lossy(data);
    let Ok(info) = scratchsmith::fetch::parse_build_info(&text) else {
        return;
    };
    // The Go version is the end of the first line, where a tab separates nothing.
    let go = &info.go;
    assert!(go.starts_with("go") && !go.contains('\n'), "{go:?}");
    let one_field = |field: &str| !field.contains(['\t', '\n']);
    assert!(one_field(&info.path), "package path {:?}", info.path);
    let mut module = format!("mod\t{}\t{}", info.module, info.version);
    if let Some(sum) = &info.sum {
        assert!(!sum.is_empty(), "an empty hash");
        module = format!("{module}\t{sum}");
    }
    assert!(text.contains(&format!("path\t{}", info.path)));
    assert!(text.contains(&module), "main module {module:?}");
    assert_eq!(
        module.matches('\t').count(),
        2 + usize::from(info.sum.is_some()),
        "main module {module:?}"
    );
    assert!(!module.contains('\n'), "main module {module:?}");
    for dep in &info.deps {
        assert!(
            one_field(dep) && text.contains(&format!("dep\t{dep}")),
            "dependency {dep:?}"
        );
    }
});
