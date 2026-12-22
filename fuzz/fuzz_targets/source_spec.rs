#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the parse of the source spec behind `pack go`. The spec comes from the command line or
// `[fetch] source` in a config file, which may come from a checked-out repository. An accepted
// spec becomes the program's path in the image and the version that `go install` builds, and
// every refusal is printed, so both have to hold for any text at all.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    match scratchsmith::fetch::parse_source_spec(&text) {
        Ok(spec) => {
            // The program lands directly in /usr/local/bin, as one plain file name.
            let path = spec.image_path();
            assert_eq!(
                path.parent(),
                Some(std::path::Path::new(scratchsmith::fetch::IMAGE_BIN_DIR)),
                "image path {}",
                path.display()
            );
            assert!(
                !spec.name.is_empty()
                    && !spec.name.starts_with(['.', '-'])
                    && spec
                        .name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-._~+".contains(c)),
                "program name {:?}",
                spec.name
            );
            // Only an exact version builds, so the same spec builds the same code.
            assert!(
                scratchsmith::fetch::is_exact_version(&spec.version),
                "version {:?}",
                spec.version
            );
            assert_eq!(format!("{}@{}", spec.package, spec.version), text);
        }
        Err(message) => {
            // The message quotes the spec, so it must not break a line or carry an escape.
            assert!(
                !message
                    .chars()
                    .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}'),
                "message {message:?}"
            );
        }
    }
});
