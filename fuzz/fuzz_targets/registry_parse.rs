#![no_main]
//! Fuzz the registry response parsers: `registry::parse_child_manifest`,
//! `registry::parse_child_config`, `registry::manifest_kind` and `registry::select_token`. A
//! registry and a token host can serve arbitrary bytes, so these JSON parses sit on the
//! untrusted-input boundary. An error of `select_token` must quote no token.
//!
//! The input is also the output of `cosign verify`, which lists attestations from the registry
//! (`supplychain::require_signature`). Only an image signature may pass.

use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::registry::select_token;
use scratchsmith::supplychain::require_signature;

const TOKEN: &str = "S3cr3tS3cr3t";
const SIGNATURES: [&str; 2] = [
    "https://sigstore.dev/cosign/sign/v1",
    "cosign container image signature",
];

// `Value` refuses some JSON in a field that scratchsmith skips, such as `1e999`. That is not judged.
fn lists_a_signature(json: &[u8]) -> bool {
    let Ok(list) = serde_json::from_slice::<serde_json::Value>(json) else {
        return true;
    };
    let mut entries = list.as_array().into_iter().flatten();
    entries.any(|e| {
        // serde reads a struct from a list too.
        let critical = e.get("critical").or(e.get(0));
        let kind = critical.and_then(|c| c.get("type").or(c.get(0))?.as_str());
        kind.is_some_and(|kind| SIGNATURES.contains(&kind))
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = scratchsmith::registry::parse_child_manifest(data, "fuzz");
    let _ = scratchsmith::registry::parse_child_config(data, "fuzz");
    let _ = scratchsmith::registry::manifest_kind(data);

    let text = String::from_utf8_lossy(data);
    for body in [
        data.to_vec(),
        text.to_string().into_bytes(),
        format!(r#"{{"token":["{TOKEN}"]}}"#).into_bytes(),
        format!(r#"{{"token":{text},"access_token":"{TOKEN}"}}"#).into_bytes(),
        format!(r#"{{"access_token":{{"{TOKEN}":{text}}}}}"#).into_bytes(),
        format!(r#""{text}{TOKEN}""#).into_bytes(),
    ] {
        if let Err(e) = select_token(&body, "fuzz") {
            let e = format!("{e:#}");
            assert!(!e.contains(TOKEN), "{e}");
            assert!(!e.contains(breaks_a_line), "{e:?}");
        }
    }

    match require_signature(data) {
        Ok(()) => assert!(lists_a_signature(data)),
        Err(e) => {
            let e = e.to_string();
            assert!(!e.contains(breaks_a_line), "{e:?}");
            // It quotes at most 200 characters, each as an escape such as `\u{10ffff}`.
            assert!(e.len() < 2500, "{}", e.len());
        }
    }
});
