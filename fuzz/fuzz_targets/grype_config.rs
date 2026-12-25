#![no_main]
//! Fuzz the reader of `fail-on-severity` in a project's grype file
//! (`supplychain::project_threshold`). The first byte picks YAML, JSON or TOML, and the rest is the
//! file.
//!
//! The rest is also a comment and a string in a file that sets the key. It must not hide the gate.

use libfuzzer_sys::fuzz_target;
use scratchsmith::supplychain::{project_threshold, Severity};

const KEY: &str = "fail-on-severity";

fuzz_target!(|data: &[u8]| {
    let Some((pick, text)) = data.split_first() else {
        return;
    };
    let kind = ["yaml", "json", "toml"][usize::from(pick % 3)];
    let text = String::from_utf8_lossy(text);
    let found = project_threshold(kind, &text);
    // grype reads a long s as an s.
    let folded = text.replace('\u{17f}', "s").to_lowercase();
    if kind == "yaml" && !folded.contains(KEY) {
        assert_eq!(found, Ok(None), "{text:?}");
    }

    let high = Ok(Some(Severity::High));
    // Without the characters that end a line in YAML.
    let breaks = ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'];
    let line = text.replace(breaks, " ");
    let string = serde_json::Value::from(&*text).to_string();
    // The one character that a TOML string must escape and a JSON string need not.
    let toml_string = string.replace('\x7f', "\\u007f");
    for (kind, file) in [
        ("yaml", format!("# {line}\n{KEY}: high\n#{line}")),
        ("json", format!("{{\"x\":{string},\"{KEY}\":\"high\"}}")),
        ("toml", format!("x = {toml_string}\n{KEY} = \"high\"\n")),
    ] {
        assert_eq!(project_threshold(kind, &file), high, "{kind}: {file:?}");
    }
    // A comment that names the key again makes the line one that is refused.
    let beside = project_threshold("yaml", &format!("{KEY}: high # {line}"));
    assert!(beside == high || beside.is_err(), "{line:?}");
});
