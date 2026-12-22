#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::fetch::github::{parse_release_spec, release_url};

// Fuzz the parse of the source spec behind `pack github`. The spec comes from the command line or
// `[fetch] source` in a config file. An accepted spec becomes the address that the GitHub token is
// sent to, the image labels and lines of the report, so its parts must stay where they belong.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    match parse_release_spec(&text) {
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
        Err(message) => {
            // The message quotes the spec, so it must not break a line or carry an escape.
            assert!(
                !message.chars().any(scratchsmith::display::breaks_a_line),
                "message {message:?}"
            );
        }
    }
});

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
