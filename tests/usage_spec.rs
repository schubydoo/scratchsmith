//! The CLI as a usage spec (<https://usage.jdx.dev>), for the `usage diff --breaking` CI check.
//! `tests/scratchsmith.usage.kdl` is the spec of this tree, and
//! `tests/scratchsmith.released.usage.kdl` is the spec of the last release. The `usage diff`
//! CI job compares the two and fails on a breaking change: a removed flag, spelling, short,
//! choice or subcommand, a changed default, a newly required flag, a new conflict, or a flag
//! that is no longer global. knope's prepare-release copies this golden over the released
//! spec, so each release becomes the next baseline. Help text is left out, so a help edit
//! changes neither file.
//!
//! `cli_surface.rs` pins the same surface in its own format. The spec adds conflicts, groups and
//! `global`. Neither one sees clap's `requires` rules (clap has no getter for them) or a
//! default set in code, so review those by hand.
//!
//! After an INTENTIONAL, reviewed change, regenerate the golden:
//!   `BLESS=1 cargo test --test usage_spec`

use clap::CommandFactory;
use scratchsmith::cli::Cli;

// By path and not through `tests/common`: CONTRIBUTING.md has this file copied into
// the last tag, and one more file to copy is enough.
#[path = "../src/test_support.rs"]
mod test_support;

// Help text is not part of the contract and `usage diff --breaking` ignores it, so it stays out
// of the spec: a help edit needs no BLESS.
fn strip_help_of_arg(arg: &mut usage::SpecArg) {
    (arg.help, arg.help_long, arg.help_md, arg.help_first_line) = (None, None, None, None);
    for choice in arg.choices.iter_mut().flat_map(|c| c.details.iter_mut()) {
        choice.help = None;
    }
}

fn strip_help(cmd: &mut usage::SpecCommand) {
    (cmd.help, cmd.help_long, cmd.help_md) = (None, None, None);
    (cmd.before_help, cmd.before_help_long, cmd.before_help_md) = (None, None, None);
    (cmd.after_help, cmd.after_help_long, cmd.after_help_md) = (None, None, None);
    for flag in &mut cmd.flags {
        (
            flag.help,
            flag.help_long,
            flag.help_md,
            flag.help_first_line,
        ) = (None, None, None, None);
        flag.arg.iter_mut().for_each(strip_help_of_arg);
    }
    cmd.args.iter_mut().for_each(strip_help_of_arg);
    cmd.subcommands.values_mut().for_each(strip_help);
}

fn spec() -> String {
    let mut spec: usage::Spec = Cli::command().into();
    spec.bin = "scratchsmith".into();
    // The crate version changes at every release prep. `usage diff` ignores it, and without it
    // the golden does not change in the release PR.
    spec.version = None;
    (spec.about, spec.about_long, spec.about_md) = (None, None, None);
    (spec.before_help, spec.before_help_long) = (None, None);
    (spec.after_help, spec.after_help_long) = (None, None);
    strip_help(&mut spec.cmd);
    spec.to_string()
}

// usage-lib writes both specs and the CI job's usage CLI reads them. A spec from another version
// can read as a false break, so the two versions move together.
#[test]
fn the_usage_cli_in_ci_is_the_usage_lib_version() {
    let root = env!("CARGO_MANIFEST_DIR");
    let ci = std::fs::read_to_string(format!("{root}/.github/workflows/ci.yml")).unwrap();
    let lock = std::fs::read_to_string(format!("{root}/Cargo.lock")).unwrap();
    let cli = ci
        .lines()
        .find_map(|l| l.trim().strip_prefix("USAGE_VERSION:"))
        .map(|v| v.trim().trim_matches('"'))
        .expect("USAGE_VERSION in .github/workflows/ci.yml");
    let lib = lock
        .split("[[package]]")
        .find(|p| p.contains("\nname = \"usage-lib\"\n"))
        .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = \"")))
        .map(|v| v.trim_end_matches('"'))
        .expect("usage-lib in Cargo.lock");
    assert_eq!(
        cli, lib,
        "USAGE_VERSION in .github/workflows/ci.yml differs from usage-lib in Cargo.lock. Bump both \
         in one PR, then regenerate tests/scratchsmith.usage.kdl (BLESS=1) and the released spec \
         from the last tag."
    );
}

#[test]
fn usage_spec_matches_the_golden() {
    let actual = spec();
    let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/scratchsmith.usage.kdl");

    if test_support::blessing() {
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
