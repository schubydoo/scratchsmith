#![no_main]
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use scratchsmith::fetch::github::{parse_attestations, provenance_bundle};
use serde_json::{json, Map, Value};

const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

// Fuzz what `pack github --asset-attestation` reads before cosign does: the API's list, whose addresses
// scratchsmith then asks, and a stored bundle. The first byte picks the list, a bundle as it is stored,
// its JSON, or the statement in it, because a fuzzer seldom finds good snappy or base64.
fuzz_target!(|data: &[u8]| {
    let Some((form, data)) = data.split_first() else {
        return;
    };
    match form % 4 {
        0 => check_list(data),
        1 => check_bundle(data),
        2 => check_bundle(&packed(data)),
        _ => {
            let payload = base64::engine::general_purpose::STANDARD.encode(data);
            let bundle = json!({
                "verificationMaterial": { "tlogEntries": [{}] },
                "dsseEnvelope": {
                    "payload": payload,
                    "payloadType": "application/vnd.in-toto+json",
                },
            });
            check_bundle(&packed(bundle.to_string().as_bytes()));
        }
    }
});

fn packed(data: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new()
        .compress_vec(data)
        .expect("small data")
}

fn check_list(json: &[u8]) {
    match parse_attestations(json) {
        Ok(addresses) => {
            assert!(addresses.len() <= 30);
            for url in addresses {
                assert_eq!(url.scheme(), "https");
                assert_eq!((url.port(), url.password()), (None, None), "{url}");
                assert_eq!(url.username(), "");
                let host = url.host_str().expect("a host");
                assert!(host.ends_with(".blob.core.windows.net"), "{host:?}");
            }
        }
        Err(error) => assert_one_line(&error),
    }
}

fn check_bundle(packed: &[u8]) {
    match provenance_bundle(packed) {
        // What cosign reads holds a build provenance, no signature of the file, and a log entry.
        Ok(json) => {
            let bundle: Map<String, Value> = serde_json::from_slice(&json).expect("a JSON object");
            assert!(!bundle.contains_key("messageSignature"));
            let entries = &bundle["verificationMaterial"]["tlogEntries"];
            assert!(entries.get(0).is_some(), "{entries}");
            let payload = bundle["dsseEnvelope"]["payload"].as_str().expect("text");
            let statement = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .expect("base64");
            let statement: Value = serde_json::from_slice(&statement).expect("JSON");
            assert_eq!(statement["predicateType"], PROVENANCE);
        }
        Err(error) => assert_one_line(&error),
    }
}

fn assert_one_line(error: &impl std::fmt::Display) {
    let message = format!("{error:#}");
    assert!(
        !message.chars().any(scratchsmith::display::breaks_a_line),
        "message {message:?}"
    );
}
