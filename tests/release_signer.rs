//! Every place that checks who signed a release's `checksums.txt` accepts the release workflow
//! on `main` and nothing else. A pattern that ends at `@` also accepts a signature that the
//! workflow made on any other branch (TASK-729).

use std::path::Path;
use std::process::Command;

const PLACES: [(&str, usize); 6] = [
    ("install.sh", 1),
    ("action.yml", 1),
    ("docs/verifying.md", 1),
    (".github/workflows/packaging-bump.yml", 1),
    ("scripts/verify-release-tarballs.sh", 1),
    // The comment for users, the check right after signing, and the check before the publish.
    (".github/workflows/knope-release.yml", 3),
];

const SIGNER: &str =
    "https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/heads/main";

const OTHERS: [&str; 8] = [
    "https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/heads/other",
    "https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/heads/main-2",
    "https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/tags/main",
    "https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/pull/1/merge",
    "https://github.com/schubydoo/scratchsmith/.github/workflows/release.yml@refs/heads/main",
    "https://github.com/someone/scratchsmith/.github/workflows/knope-release.yml@refs/heads/main",
    "https://evil.example/?https://github.com/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/heads/main",
    "https://githubXcom/schubydoo/scratchsmith/.github/workflows/knope-release.yml@refs/heads/main",
];

// Bash expands the argument as the file quotes it, so a `$` that the shell would eat shows too.
fn accepts(quoted: &str, identity: &str) -> bool {
    let status = Command::new("bash")
        .args(["-uc", &format!("p={quoted}; [[ $1 =~ $p ]]"), "_", identity])
        .env("REPO", "schubydoo/scratchsmith")
        .env("GITHUB_REPOSITORY", "schubydoo/scratchsmith")
        .status()
        .unwrap();
    // 1 is "no match". Anything else is a broken pattern or a variable that is not set here.
    assert!(
        matches!(status.code(), Some(0 | 1)),
        "bash cannot read {quoted}: {status}"
    );
    status.success()
}

#[test]
fn checksums_signer_is_the_release_workflow_on_main_only() {
    for (file, count) in PLACES {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        let text = std::fs::read_to_string(path).unwrap();
        let patterns: Vec<_> = text
            .lines()
            .filter_map(|line| line.split_once("--certificate-identity-regexp "))
            .map(|(_, arg)| arg.trim_end_matches('\\').trim())
            .filter(|arg| arg.contains("/knope-release"))
            .collect();
        assert_eq!(patterns.len(), count, "{file}: {patterns:?}");
        for pattern in patterns {
            assert!(accepts(pattern, SIGNER), "{file} refuses {SIGNER}");
            for other in OTHERS {
                assert!(!accepts(pattern, other), "{file} accepts {other}");
            }
        }
    }
}
