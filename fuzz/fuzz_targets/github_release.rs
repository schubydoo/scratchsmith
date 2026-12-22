#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the reader of the GitHub API's release JSON behind `pack github`, and the pick of the file
// in it. The bytes come from the network, and a release's owner chooses the file names, which an
// error lists.
fuzz_target!(|data: &[u8]| {
    let safe = |error: anyhow::Error| {
        let message = format!("{error:#}");
        assert!(
            !message.chars().any(scratchsmith::display::breaks_a_line),
            "message {message:?}"
        );
    };
    let release = match scratchsmith::fetch::github::parse_release(data) {
        Ok(release) => release,
        Err(error) => return safe(error),
    };
    for asset in &release.assets {
        // The first file of that name.
        let picked = release.asset(&asset.name).expect("the file is there");
        assert_eq!(picked.name, asset.name);
    }
    if !release.assets.iter().any(|asset| asset.name == "tool") {
        safe(release.asset("tool").expect_err("no such file"));
    }
});
