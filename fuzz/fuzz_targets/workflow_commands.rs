#![no_main]
//! Fuzz the GitHub Actions workflow-command filter (TASK-404): scratchsmith's output and its
//! children's carry names from the packed binary, so any bytes can reach it. The output may
//! hold no command the runner reads but `::add-mask::`, must not depend on how the input was
//! split, and must leave JSON that parses to the same value.

use libfuzzer_sys::fuzz_target;
use scratchsmith::actions::{neutralise, Neutraliser};

fuzz_target!(|data: &[u8]| {
    let out = neutralise(data);
    let text = String::from_utf8_lossy(&out);
    for line in text.split(['\r', '\n']) {
        // An `::add-mask::` line passes whole (TASK-432): a mask hides its value, in the log and
        // in a job output, and sets nothing.
        if line.trim_start().starts_with("::add-mask::") {
            continue;
        }
        assert!(!line.contains("##["), "a legacy command is left: {line:?}");
        assert!(
            !line.trim_start().starts_with("::"),
            "a command is left: {line:?}"
        );
    }
    if let Some((&size, rest)) = data.split_first() {
        let mut n = Neutraliser::default();
        let mut split = Vec::new();
        for chunk in rest.chunks(usize::from(size).max(1)) {
            n.feed(chunk, &mut split);
        }
        n.finish(&mut split);
        assert_eq!(
            split,
            neutralise(rest),
            "the output depends on the chunk size"
        );
    }
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let back: serde_json::Value = serde_json::from_slice(&out).expect("JSON stays JSON");
        assert_eq!(back, value);
    }
});
