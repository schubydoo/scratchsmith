#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

// Fuzz the check of the signature bundle that `pack github --asset-bundle` downloads. An accepted
// bundle goes to cosign, which must then read a signature of the file in it: no attestation, and no
// key of cosign's older form, which Go reads in any case.
fuzz_target!(|data: &[u8]| {
    match scratchsmith::fetch::github::require_file_signature(data) {
        Ok(()) => {
            let bundle: Map<String, Value> = serde_json::from_slice(data).expect("a JSON object");
            assert!(bundle["messageSignature"].is_object());
            for key in bundle.keys() {
                let key = key.to_lowercase().replace('_', "");
                assert!(
                    !["dsseenvelope", "base64signature", "cert", "rekorbundle"]
                        .contains(&key.as_str()),
                    "{key:?}"
                );
            }
        }
        Err(error) => {
            let message = format!("{error:#}");
            assert!(
                !message.chars().any(scratchsmith::display::breaks_a_line),
                "message {message:?}"
            );
        }
    }
});
