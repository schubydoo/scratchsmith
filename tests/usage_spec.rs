//! The CLI as a usage spec (https://usage.jdx.dev), for the `usage diff --breaking` CI check.
//! `tests/scratchsmith.usage.kdl` is the spec of this tree, and
//! `tests/scratchsmith.released.usage.kdl` is the spec of the last release. The `usage diff`
//! CI job compares the two and fails on a breaking change: a removed flag, spelling, short,
//! choice or subcommand, a changed default, a newly required flag, a new conflict, or a flag
//! that is no longer global. knope's prepare-release copies this golden over the released
//! spec, so each release becomes the next baseline.
//!
//! cli_surface.rs pins the same surface in its own format. The spec adds conflicts, groups and
//! `global`. Neither one sees clap's `requires` rules (clap has no getter for them) or a
//! default set in code, so review those by hand.
//!
//! After an INTENTIONAL, reviewed change, regenerate the golden:
//!   BLESS=1 cargo test --test usage_spec

use clap::CommandFactory;
use scratchsmith::cli::Cli;

fn spec() -> String {
    let mut spec: usage::Spec = Cli::command().into();
    spec.bin = "scratchsmith".into();
    // The crate version changes at every release prep. `usage diff` ignores it, and without it
    // the golden does not change in the release PR.
    spec.version = None;
    spec.to_string()
}

#[test]
fn usage_spec_matches_the_golden() {
    let actual = spec();
    let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/scratchsmith.usage.kdl");

    if std::env::var_os("BLESS").is_some() {
        std::fs::write(golden, &actual).expect("writing the golden spec");
        return;
    }

    let expected = std::fs::read_to_string(golden).unwrap_or_default();
    assert_eq!(
        actual, expected,
        "\n\nCLI usage spec changed vs tests/scratchsmith.usage.kdl.\n\
         If this is an INTENTIONAL, reviewed change:\n  \
         1. Confirm whether it is BREAKING (a removed/renamed flag, a dropped short alias, a\n     \
            changed default, a newly-required flag, a new conflict, or a removed enum value).\n     \
            Those are major changes and need the deprecation cycle in COMPATIBILITY.md. The\n     \
            `usage diff` CI job checks this against the last release.\n  \
         2. Regenerate the golden: BLESS=1 cargo test --test usage_spec\n"
    );
}
