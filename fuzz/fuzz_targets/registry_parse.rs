#![no_main]
//! Fuzz the registry response parsers: `registry::parse_child_manifest`,
//! `registry::parse_child_config`, `registry::manifest_kind` and `registry::select_token`. A
//! registry and a token host can serve arbitrary bytes, so these JSON parses sit on the
//! untrusted-input boundary. The first three must give what a parse of the whole JSON gives
//! (`registry_oracle`). An error of `select_token` must quote no token.
//!
//! The input is also an image manifest, an image config and a `docker save` manifest.json for
//! `unpack::checked_json`, which must read and refuse what a parse that keeps the whole JSON does
//! (`image_json_oracle`).
//!
//! The input is also the output of `cosign verify`, which lists attestations from the registry
//! (`supplychain::require_signature`). Only an image signature may pass.
//!
//! It is also the image index and the manifest that `--sysroot-image` pulls (`registry::image_for`,
//! `registry::image_blobs`). The digest of a blob goes into a URL and into the path of a file.

use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::registry::{image_blobs, image_for, select_token, Blob};
use scratchsmith::supplychain::require_signature;

#[path = "../../tests/common/registry_oracle.rs"]
mod registry_oracle;

#[path = "../../tests/common/image_json_oracle.rs"]
mod image_json_oracle;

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

fn check_blob(blob: &Blob) {
    let digest = blob.digest();
    let hex = digest.strip_prefix("sha256:").expect("a sha256 digest");
    let lower = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    assert!(hex.len() == 64 && hex.bytes().all(lower), "{digest}");
}

fn check_pull(data: &[u8]) {
    for platform in ["linux/amd64", "linux/arm64"] {
        let platform = platform.parse().expect("a platform");
        match image_for(data, &platform) {
            Ok(blob) => {
                check_blob(&blob);
                assert!(blob.size <= 4 << 20, "{}", blob.size);
            }
            Err(e) => assert!(!format!("{e:#}").contains(breaks_a_line), "{e:?}"),
        }
    }
    match image_blobs(data) {
        Ok((layers, config)) => {
            layers.iter().chain([&config]).for_each(check_blob);
            assert!(layers.len() <= 500, "{}", layers.len());
            let total: u64 = layers.iter().map(|layer| layer.size).sum();
            assert!(total <= 16 << 30, "{total}");
            assert!(config.size <= 4 << 20, "{}", config.size);
        }
        Err(e) => assert!(!format!("{e:#}").contains(breaks_a_line), "{e:?}"),
    }
}

// Without this, a `checked_json` that refuses each text, and an oracle that does too, would pass.
fn before_the_first_run() {
    let descriptor = r#"{"digest":"a","size":7,"platform":{"os":"b"},"annotations":{"io.containerd.image.name":1,"io.containerd.image.name":2}}"#;
    for (json, taken) in [
        (
            format!(r#"{{"layers":[{descriptor}],"config":{descriptor}}}"#),
            [true; 3],
        ),
        (
            r#"{"os":"a","rootfs":{"diff_ids":["b",[1]]}}"#.into(),
            [true; 3],
        ),
        (
            r#"[{"Config":"a","Layers":["b"],"x":{"y":1,"y":2}}]"#.into(),
            [true; 3],
        ),
        (
            r#"{"rootfs":{"diff_ids":[],"Diff_IDs":[]}}"#.into(),
            [true, false, true],
        ),
        (
            r#"{"manifests":[{"platform":{"oſ":1}}]}"#.into(),
            [false, true, true],
        ),
        (r#"[{"Layers":[],"Layers":[]}]"#.into(), [true, true, false]),
        // Two refusals, of which the one of the outer object counts.
        (
            r#"{"config":{"digest":1,"digest":2},"config":3}"#.into(),
            [false, false, true],
        ),
        (r#"{"OS":1e999}"#.into(), [false; 3]),
    ] {
        assert_eq!(image_json_oracle::compare(json.as_bytes()), taken, "{json}");
    }
}

fuzz_target!(init: before_the_first_run(), |data: &[u8]| {
    registry_oracle::compare(data);
    image_json_oracle::compare(data);
    check_pull(data);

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
