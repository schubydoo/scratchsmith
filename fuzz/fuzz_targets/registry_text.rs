#![no_main]
//! Fuzz `registry::shown`, which `src/registry.rs` and `src/registry/session.rs` put the text of a
//! registry or token host through before an error or a warning shows it. The result must hold no
//! character that breaks a line and stay within its length limit.
//!
//! NULs split the input into the text before a URL, the URL and the text after it. The target
//! plants a secret in the query, the fragment or the user info of the URL, or in the query of the
//! same address without a scheme or percent-encoded, and the result must not hold it.

use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::registry::shown;

const SECRET: &str = "S3cr3tS3cr3t";
// 1 KiB, in which each byte can become an escape such as `\u{7f}`, and the count of what was cut.
const LONGEST: usize = 1024 * 6 + 40;

fn check(text: &str) -> String {
    let out = shown(text);
    assert!(!out.contains(breaks_a_line), "{out:?}");
    assert!(out.len() <= LONGEST, "{}", out.len());
    out
}

fn check_hidden(url: &str, before: &str, after: &str) {
    for text in [
        format!("{before} {url} {after}"),
        format!("{before} ({url}) {after}"),
        format!("{before}\"{url}\"{after}"),
        format!("{before} {}", url.replace('/', "\\/")),
    ] {
        let out = check(&text);
        assert!(!out.contains(SECRET), "{text:?} -> {out:?}");
    }
}

// Each byte that is not a letter or digit as `%XX`.
fn percent_encoded(url: &str) -> String {
    url.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    check(&text);
    let mut parts = text.splitn(3, '\0');
    let (Some(before), Some(url), Some(after)) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };
    let Ok(url) = url::Url::parse(url) else {
        return;
    };
    if !url.has_host()
        || [before, url.as_str(), after]
            .iter()
            .any(|t| t.contains(SECRET))
    {
        return;
    }
    let mut signed = url.clone();
    signed.set_query(Some(&format!(
        "{}{SECRET}",
        url.query().unwrap_or_default()
    )));
    check_hidden(signed.as_str(), before, after);
    // Without its user info, which stays in an address that has no `://`.
    if signed.set_username("").is_ok() && signed.set_password(None).is_ok() {
        signed.set_fragment(None);
        // Without `://`, only a `=` tells a query from normal text.
        signed.set_query(Some(&format!(
            "{}&k={SECRET}",
            url.query().unwrap_or_default()
        )));
        let bare = &signed[url::Position::BeforeHost..];
        check_hidden(bare, before, after);
        check_hidden(&percent_encoded(signed.as_str()), before, after);
    }
    let mut marked = url.clone();
    marked.set_fragment(Some(&format!(
        "{}{SECRET}",
        url.fragment().unwrap_or_default()
    )));
    check_hidden(marked.as_str(), before, after);
    let mut login = url.clone();
    if login.set_username(&format!("{after}{SECRET}")).is_ok() {
        check_hidden(login.as_str(), before, after);
    }
    let mut login = url;
    if login
        .set_password(Some(&format!("{after}{SECRET}")))
        .is_ok()
    {
        check_hidden(login.as_str(), before, after);
    }
});
