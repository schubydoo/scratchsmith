#![no_main]
//! Fuzz the GitHub Actions workflow-command filters (TASK-404, TASK-432): scratchsmith's output
//! and its hooks' carry names from the packed binary, so any bytes can reach them. The first
//! byte picks the filter (its low bit: scratchsmith's own output, or a hook's) and the chunk
//! size (the rest). scratchsmith's own output may hold no command the runner reads; a hook's may
//! hold `::add-mask::` alone. Neither may depend on how the input was split, and both must leave
//! JSON (the whole input) that parses to the same value.
//!
//! The same input also goes through `Checked`, the check of the raw bytes that an archive on a
//! stream in GitHub Actions gets (TASK-654): it is the only code between image bytes and a
//! possible runner log. Another path to the stream, such as `/dev/fd/3` after `3>&1`, skips it
//! until 3.0 (TASK-662). What it sends is a prefix of the input and holds no command, it refuses
//! exactly what the filter would change, and it sends the whole input when it refuses nothing.
//!
//! The input is also a child tool's output that an error quotes (`quote_output`). No line of it
//! may pass for a line of scratchsmith's own. The same holds for output that is quoted as it comes
//! (`LiveQuote`), however it was split, and the filter never has to end one of its lines.

use libfuzzer_sys::fuzz_target;
// The filter ends a line held `LONGEST_LINE` long, which can change its verdict.
use scratchsmith::actions::{neutralise, neutralise_hook, Checked, Neutraliser, LONGEST_LINE};
use scratchsmith::display::breaks_a_line;
use scratchsmith::proc::{quote_output, LiveQuote, LIVE_LINE_MAX};
use std::io::Write;

fn no_command(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for line in text.split(['\r', '\n']) {
        assert!(!line.contains("##["), "a legacy command was sent: {line:?}");
        assert!(
            !line.trim_start().starts_with("::"),
            "a command was sent: {line:?}"
        );
    }
}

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
    let chunk = usize::from(head >> 1).max(1);
    let mut split = Vec::new();
    for part in rest.chunks(chunk) {
        n.feed(part, &mut split);
    }
    n.finish(&mut split);
    assert_eq!(split, whole, "the output depends on the chunk size");

    let mut checked = Checked::new(Vec::new());
    let sent_all = rest
        .chunks(chunk)
        .all(|part| checked.write_all(part).is_ok())
        && checked.finish().is_ok();
    let sent = checked.sink();
    assert!(
        rest.starts_with(sent),
        "the check sent bytes that are not the input"
    );
    no_command(sent);
    let long = rest
        .split(|&b| b == b'\r' || b == b'\n')
        .any(|line| line.len() > LONGEST_LINE);
    if !long {
        assert_eq!(
            sent_all,
            neutralise(rest) == rest,
            "the check and the filter disagree"
        );
    }
    if sent_all {
        assert_eq!(
            sent, rest,
            "the check refused nothing but did not send it all"
        );
    }

    let quoted = quote_output(rest, chunk);
    let mut lines = quoted.split('\n');
    // This text stays on the error's own line.
    let first = lines.next().unwrap_or_default();
    assert!(first.is_empty() || first.starts_with(' '), "{first:?}");
    assert!(!quoted.replace('\n', "").contains(breaks_a_line));
    for line in lines.clone() {
        assert!(line.starts_with("  | "), "not behind the bar: {line:?}");
    }
    // One more line can say how many were left out.
    assert!(lines.count() <= chunk + 1, "too many lines: {quoted:?}");

    let live = |text: &[u8], size: usize| {
        let mut quote = LiveQuote::default();
        let mut out: String = text.chunks(size).map(|part| quote.feed(part)).collect();
        out.push_str(&quote.finish());
        out
    };
    let quoted = live(rest, chunk);
    for size in [1, rest.len().max(1)] {
        assert_eq!(
            quoted,
            live(rest, size),
            "the quote depends on the chunk size"
        );
    }
    assert!(!quoted.replace(['\n', '\t'], "").contains(breaks_a_line));
    assert!(quoted.is_empty() || quoted.ends_with('\n'), "{quoted:?}");
    for line in quoted.lines() {
        assert!(line.starts_with("  | "), "not behind the bar: {line:?}");
    }
    // An input is too short to fill a line, so a short one with no line end is repeated. That is
    // slow, so only for one value of the first byte.
    if head == 0 && (1..=8).contains(&rest.len()) && !rest.contains(&b'\n') {
        let long = rest.repeat(LIVE_LINE_MAX / rest.len() + 2);
        let filtered = neutralise(live(&long, 8192).as_bytes());
        for line in filtered.split(|&b| b == b'\n') {
            assert!(line.is_empty() || line.starts_with(b"  | "));
            assert!(line.len() <= LONGEST_LINE, "the filter would end a line");
        }
    }

    // The whole input here, so a JSON seed stays JSON.
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        for out in [neutralise(data), neutralise_hook(data)] {
            let back: serde_json::Value = serde_json::from_slice(&out).expect("JSON stays JSON");
            assert_eq!(back, value);
        }
    }
});
