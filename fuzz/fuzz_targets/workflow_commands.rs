#![no_main]
//! Fuzz the GitHub Actions workflow-command filters (TASK-404, TASK-432): scratchsmith's output
//! and its hooks' carry names from the packed binary, so any bytes can reach them. The first
//! byte picks the filter (its low bit: scratchsmith's own output, or a hook's) and the chunk
//! size (the rest). scratchsmith's own output may hold no command the runner reads; a hook's may
//! hold `::add-mask::` alone. Neither may depend on how the input was split, and both must leave
//! JSON (the whole input) that parses to the same value.

use libfuzzer_sys::fuzz_target;
use scratchsmith::actions::{neutralise, neutralise_hook, Neutraliser};

fuzz_target!(|data: &[u8]| {
    let Some((&head, rest)) = data.split_first() else {
        return;
    };
    let hook = head & 1 == 1;
    let (whole, mut n) = if hook {
        (neutralise_hook(rest), Neutraliser::for_hooks())
    } else {
        (neutralise(rest), Neutraliser::default())
    };
    let text = String::from_utf8_lossy(&whole);
    for line in text.split(['\r', '\n']) {
        // A hook's `::add-mask::` line passes whole (TASK-432): a mask hides its value, in the
        // log and in a job output, and sets nothing. scratchsmith's own output keeps none.
        if hook && line.trim_start().starts_with("::add-mask::") {
            continue;
        }
        assert!(!line.contains("##["), "a legacy command is left: {line:?}");
        assert!(
            !line.trim_start().starts_with("::"),
            "a command is left (hook filter: {hook}): {line:?}"
        );
    }
    let mut split = Vec::new();
    for chunk in rest.chunks(usize::from(head >> 1).max(1)) {
        n.feed(chunk, &mut split);
    }
    n.finish(&mut split);
    assert_eq!(split, whole, "the output depends on the chunk size");
    // The whole input here, so a JSON seed stays JSON.
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        for out in [neutralise(data), neutralise_hook(data)] {
            let back: serde_json::Value = serde_json::from_slice(&out).expect("JSON stays JSON");
            assert_eq!(back, value);
        }
    }
});
