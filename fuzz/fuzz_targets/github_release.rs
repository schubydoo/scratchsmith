#![no_main]
use libfuzzer_sys::fuzz_target;
use scratchsmith::fetch::github::{parse_release, parse_release_spec, Release};

// The repository in an attestation check is the one that GitHub names. It may differ from the one of the
// command line only in case.
fn check_repository(release: &Release) -> Result<String, anyhow::Error> {
    let spec = parse_release_spec("Owner/repo@v1").expect("a plain spec");
    let named = release.repository(&spec);
    let page = release.html_url.as_deref().unwrap_or_default();
    // The name is at 19 to 29.
    let start = "https://github.com/owner/repo/releases/";
    let same = |own: &str| own.eq_ignore_ascii_case(&start[19..29]);
    let want = page.get(19..29).filter(|own| same(own));
    let want = want.filter(|own| page.starts_with(&start.replace("owner/repo", own)));
    assert_eq!(named.as_deref().ok(), want, "{page:?}");
    named
}

// Random input rarely gets to a name that fits.
fn before_the_first_run() {
    for (page, fits) in [
        ("https://github.com/oWner/Repo/releases/tag/v1", true),
        ("https://github.com/owner/repo2/releases/tag/v1", false),
        ("http://github.com/owner/repo/releases/tag/v1", false),
    ] {
        let json = format!(r#"{{"tag_name":"v1","html_url":"{page}","assets":[]}}"#);
        let release = parse_release(json.as_bytes()).expect("a release");
        assert_eq!(check_repository(&release).is_ok(), fits, "{page}");
    }
}

// Fuzz the reader of the GitHub API's release JSON behind `pack github`, and the pick of the file
// in it. The bytes come from the network, and a release's owner chooses the file names, which an
// error lists.
fuzz_target!(init: before_the_first_run(), |data: &[u8]| {
    let safe = |error: anyhow::Error| {
        let message = format!("{error:#}");
        assert!(
            !message.chars().any(scratchsmith::display::breaks_a_line),
            "message {message:?}"
        );
    };
    let release = match parse_release(data) {
        Ok(release) => release,
        Err(error) => return safe(error),
    };
    if let Err(error) = check_repository(&release) {
        safe(error);
    }
    for asset in &release.assets {
        // The first file of that name.
        let picked = release.asset(&asset.name).expect("the file is there");
        assert_eq!(picked.name, asset.name);
    }
    if !release.assets.iter().any(|asset| asset.name == "tool") {
        safe(release.asset("tool").expect_err("no such file"));
    }
});
