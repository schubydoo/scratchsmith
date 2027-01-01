#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::fetch::github::{parse_release_spec, release_url, NamedIn, Options, Request};

const HASH: &str = "e0afffbf36548194aed8a1bdaf474314857a808b1b1cfa38743e2f4ed6a35b0b";

// Fuzz the checks of what the user names for `pack github`, on the command line or in the
// `[fetch]` table of a config file: the source spec, the release file, the program in it, the hash,
// the pattern for its signer with the bundle (none: GitHub's attestation), what the installed cosign
// prints as its version, and the repository that signed it. NULs split the input into these eight. An accepted
// spec becomes the address that the GitHub token is sent to, the image labels and lines of the
// report, so its parts must stay where they belong.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let spec = parts.next().unwrap_or_default();
    check_spec(spec);

    let asset = parts.next().unwrap_or("tool");
    let member = parts.next().filter(|member| !member.is_empty());
    // An empty hash is a good one: 64 hex digits are hard to find, and end every other check.
    let sha256 = parts.next().filter(|hash| !hash.is_empty()).unwrap_or(HASH);
    let pattern = parts.next().filter(|pattern| !pattern.is_empty());
    let bundle = parts.next().unwrap_or("tool.sigstore.json");
    let version = parts.next().unwrap_or_default();
    let repository = parts.next().filter(|_| pattern.is_some());
    let options = Options {
        asset: Some(asset.to_string()),
        member: member.map(Into::into),
        sha256: Some(sha256.to_string()),
        certificate_identity_regexp: pattern.map(Into::into),
        certificate_oidc_issuer: pattern.map(|_| "https://issuer.example".into()),
        certificate_github_workflow_repository: repository.map(Into::into),
        bundle: pattern
            .filter(|_| !bundle.is_empty())
            .map(|_| bundle.to_string()),
        attestation: pattern.is_some() && bundle.is_empty(),
        ..Options::default()
    };
    // The longer messages, which name the keys of `[fetch]` too.
    match Request::new(spec, options, NamedIn::Config) {
        Ok(request) => {
            // Only a pattern can need a newer cosign, and one version is good for each.
            if let Err(message) = request.check_cosign_version(version.as_bytes()) {
                assert!(pattern.is_some());
                assert_one_line(&message);
            }
            let good = br#"{"goVersion":"go1.26.0"}"#;
            assert_eq!(request.check_cosign_version(good), Ok(()));
            assert!(parse_release_spec(spec).is_ok(), "{spec:?}");
            let hex = sha256.strip_prefix("sha256:").unwrap_or(sha256);
            assert!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            if let Some(pattern) = pattern {
                assert!(pattern.starts_with('^'), "{pattern:?}");
                if !bundle.is_empty() {
                    assert_plain_name(bundle);
                }
            }
            if let Some(repository) = repository {
                assert_ne!(bundle, "");
                assert!(parse_release_spec(&format!("{repository}@v1")).is_ok());
            }
            let archive = [".tar.gz", ".tgz"].iter().any(|end| asset.ends_with(end));
            match member {
                Some(member) => {
                    assert!(archive, "{member:?} in {asset:?}");
                    let path: Vec<&str> = member
                        .split('/')
                        .filter(|part| !matches!(*part, "" | "."))
                        .collect();
                    assert!(
                        !member.starts_with('/') && !path.contains(&".."),
                        "{member:?}"
                    );
                    assert_plain_name(path.last().expect("a name"));
                }
                // With no member given, the archive names the program (see `github_archive`).
                None if archive => {}
                None => assert_plain_name(asset),
            }
        }
        Err(message) => assert_one_line(&message),
    }
});

fn check_spec(text: &str) {
    match parse_release_spec(text) {
        Ok(spec) => {
            assert_eq!(format!("{}/{}@{}", spec.owner, spec.repo, spec.tag), text);
            assert!(text.chars().all(|c| c.is_ascii_graphic()), "{text:?}");
            assert_ne!(spec.tag, "latest");
            let api = "https://api.github.com".parse().expect("an address");
            let url = release_url(&api, &spec);
            assert_eq!(url.host_str(), Some("api.github.com"));
            assert_eq!((url.query(), url.fragment()), (None, None), "{url}");
            // The tag is one path segment, whatever it holds, and it reads back as it was given.
            let parts: Vec<&str> = url.path_segments().expect("a path").collect();
            let [repos, owner, repo, releases, tags, tag] = parts[..] else {
                panic!("{url}");
            };
            assert_eq!([repos, releases, tags], ["repos", "releases", "tags"]);
            assert_eq!([owner, repo], [&*spec.owner, &*spec.repo]);
            assert_eq!(unescaped(tag), spec.tag);
        }
        Err(message) => assert_one_line(&message),
    }
}

// The program lands at `/usr/local/bin/<name>`.
fn assert_plain_name(name: &str) {
    assert!(
        !name.is_empty()
            && !name.starts_with(['.', '-'])
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~+".contains(c)),
        "{name:?}"
    );
}

// The message quotes the user's text, so it must not break a line or carry an escape.
fn assert_one_line(message: &str) {
    assert!(
        !message.chars().any(scratchsmith::display::breaks_a_line),
        "message {message:?}"
    );
}

fn unescaped(segment: &str) -> String {
    let mut parts = segment.split('%');
    let mut text = parts.next().expect("a first part").to_string();
    for part in parts {
        let byte = u8::from_str_radix(&part[..2], 16).expect("two hex digits");
        text.push(char::from(byte));
        text.push_str(&part[2..]);
    }
    text
}
