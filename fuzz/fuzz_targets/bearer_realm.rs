#![no_main]
//! Differential check of `registry::bearer_in` and `registry::extract_challenge_param` against
//! the parser oci-client uses (http-auth). Where oci-client finds a Bearer challenge with a realm
//! in a `WWW-Authenticate` line, scratchsmith must find a Bearer challenge with the same realm and
//! service. Where it finds none, a password login goes to the registry as Basic auth, with no token
//! exchange. Through 2.7.0, oci-client then sent it to that realm with no https check. An oci-client
//! or http-auth bump that changes the grammar fails here.

use http_auth::parser::ChallengeParser;
use libfuzzer_sys::fuzz_target;
use scratchsmith::registry::{bearer_in, extract_challenge_param};

// oci-client 0.20.0's `BearerChallenge::try_from(&HeaderValue)`: the first challenge that parses as
// Bearer with a realm, and its realm and service, each from the last such key. A parse error ends
// the walk.
fn oci_client_challenge(line: &str) -> Option<(String, Option<String>)> {
    ChallengeParser::new(line)
        .filter_map(Result::ok)
        .filter(|c| c.scheme.eq_ignore_ascii_case("Bearer"))
        .find_map(|c| {
            let last = |key: &str| {
                let found = c
                    .params
                    .iter()
                    .rev()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key));
                found.map(|(_, v)| v.to_unescaped())
            };
            Some((last("realm")?, last("service")))
        })
}

fuzz_target!(|data: &[u8]| {
    assert!(data.len() < 4, "CI trial: a planted crash");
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
    let Some((want, service)) = oci_client_challenge(line) else {
        return;
    };
    let challenge = bearer_in(line)
        .unwrap_or_else(|| panic!("oci-client finds realm {want:?} in {line:?}, bearer_in none"));
    assert_eq!(
        extract_challenge_param(challenge, "realm").as_deref(),
        Some(want.as_str()),
        "{line:?} gave the challenge {challenge:?}"
    );
    assert_eq!(
        extract_challenge_param(challenge, "service"),
        service,
        "{line:?} gave the challenge {challenge:?}"
    );
});
