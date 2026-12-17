#![no_main]
//! Differential check of `registry::bearer_in` and `registry::extract_challenge_param` against
//! the parser oci-client uses (http-auth). Where oci-client finds a Bearer challenge with a realm in
//! a `WWW-Authenticate` line, scratchsmith must find a Bearer challenge with the same realm. A line
//! where it found none sent a password login through oci-client, which asks that realm for a token
//! with no https check. An oci-client or http-auth bump that changes the grammar fails here.

use http_auth::parser::ChallengeParser;
use libfuzzer_sys::fuzz_target;
use scratchsmith::registry::{bearer_in, extract_challenge_param};

// oci-client 0.18's `BearerChallenge::try_from(&HeaderValue)`: the first challenge that parses as
// Bearer with a realm, which takes the last `realm` key. A parse error ends the walk.
fn oci_client_realm(line: &str) -> Option<String> {
    ChallengeParser::new(line)
        .filter_map(Result::ok)
        .filter(|c| c.scheme.eq_ignore_ascii_case("Bearer"))
        .find_map(|c| {
            let realm = c
                .params
                .iter()
                .rev()
                .find(|(k, _)| k.eq_ignore_ascii_case("realm"));
            realm.map(|(_, v)| v.to_unescaped())
        })
}

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    // Only what `HeaderValue::to_str` passes reaches either parser.
    if !line
        .bytes()
        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
    {
        return;
    }
    let Some(want) = oci_client_realm(line) else {
        return;
    };
    let challenge = bearer_in(line)
        .unwrap_or_else(|| panic!("oci-client finds realm {want:?} in {line:?}, bearer_in none"));
    assert_eq!(
        extract_challenge_param(challenge, "realm").as_deref(),
        Some(want.as_str()),
        "{line:?} gave the challenge {challenge:?}"
    );
});
