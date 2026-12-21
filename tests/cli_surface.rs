//! Golden snapshot of the **full CLI surface** — every subcommand and every flag with its
//! short alias, whether it takes a value or is repeatable, whether it's required, its
//! clap-declared default, and its enum values. This pins the v1.0 CLI contract: a removed or
//! renamed flag, a dropped short alias, a changed clap default, a flipped required-ness, or a
//! removed enum value all change this snapshot and fail the test — forcing a conscious review
//! (and a major bump if the change is breaking). See the compatibility policy in
//! COMPATIBILITY.md (it ships alongside this test).
//!
//! Scope caveat: this captures the surface clap *declares*. Effective defaults applied later
//! in code — e.g. `--sbom-format` defaulting to `cyclonedx-json` (`sbom_request`, and
//! `run_command` for `verify`), `--scan-fail-on` implying `--scan` (`scan_request`), or the
//! config merge in `merge_pack_options` — are NOT in this snapshot. Nor are the refusals the
//! CLI makes after the parse. A change to one of those won't trip this test, so review those
//! deliberately.
//!
//! After an INTENTIONAL, reviewed surface change, regenerate the golden:
//!   `BLESS=1 cargo test --test cli_surface`
//! and confirm in review that the diff is additive (minor) or a deliberate major change.

use clap::{ArgAction, CommandFactory};
use scratchsmith::cli::Cli;
use std::fmt::Write as _;

// By path and not through `tests/common`: this crate needs only `blessing` and `rerun`.
#[path = "../src/test_support.rs"]
mod test_support;

// Render one command's args in a stable, sorted, contract-relevant form. clap's own
// auto-generated `--help`/`--version` are skipped: they are clap-managed and would churn
// the snapshot across clap versions without reflecting our surface.
fn render(cmd: &clap::Command, out: &mut String) {
    let mut args: Vec<_> = cmd
        .get_arguments()
        .filter(|a| !matches!(a.get_id().as_str(), "help" | "version"))
        .collect();
    args.sort_by_key(|a| a.get_id().as_str().to_string());
    for a in args {
        let name = match a.get_long() {
            Some(long) => format!("--{long}"),
            None => format!("<{}>", a.get_id()), // positional
        };
        let short = a.get_short().map(|c| format!(" -{c}")).unwrap_or_default();
        // The action is the contract truth: Set/Append take a value; SetTrue/SetFalse/Count
        // are valueless flags. (`num_args` is usually unset, so it can't be trusted here.)
        let action = a.get_action();
        let takes_value = matches!(action, ArgAction::Set | ArgAction::Append);
        let multiple = matches!(action, ArgAction::Append)
            || a.get_num_args()
                .map(|r| r.max_values() > 1)
                .unwrap_or(false);
        let required = a.is_required_set();
        let defaults: Vec<String> = a
            .get_default_values()
            .iter()
            .map(|v| v.to_string_lossy().into_owned())
            .collect();
        // Enum values only for value-taking args — a boolean flag's clap-internal
        // `[true,false]` possible values are not part of our surface.
        let values: Vec<String> = if takes_value {
            a.get_possible_values()
                .iter()
                .map(|p| p.get_name().to_string())
                .collect()
        } else {
            Vec::new()
        };

        write!(
            out,
            "  {name}{short}  value={takes_value}  multiple={multiple}  required={required}"
        )
        .unwrap();
        if !defaults.is_empty() {
            write!(out, "  default={}", defaults.join(",")).unwrap();
        }
        if !values.is_empty() {
            write!(out, "  values=[{}]", values.join(",")).unwrap();
        }
        out.push('\n');
    }
}

// The whole surface: top-level flags, then each subcommand (sorted) with its flags.
fn dump() -> String {
    let cmd = Cli::command();
    let mut out = String::from("[scratchsmith]\n");
    render(&cmd, &mut out);
    let mut subs: Vec<_> = cmd.get_subcommands().collect();
    subs.sort_by_key(|c| c.get_name().to_string());
    for sub in subs {
        writeln!(out, "\n[{}]", sub.get_name()).unwrap();
        render(sub, &mut out);
    }
    // The ecosystem word of `pack <ecosystem> <source>` and `[fetch] ecosystem`. A free
    // positional has no clap values, so the words are listed here.
    out.push_str("\n[pack ecosystems]\n");
    for ecosystem in scratchsmith::fetch::Ecosystem::ALL {
        writeln!(out, "  {}", ecosystem.word()).unwrap();
    }
    out
}

// The word is the same in all three places, so one golden line covers them.
#[test]
fn each_ecosystem_word_is_the_same_on_the_command_line_in_the_config_and_in_the_report() {
    for &ecosystem in scratchsmith::fetch::Ecosystem::ALL {
        let word = ecosystem.word();
        assert_eq!(
            scratchsmith::fetch::Ecosystem::from_word(word),
            Some(ecosystem)
        );
        assert_eq!(serde_json::to_value(ecosystem).unwrap(), word);
        let fetch: scratchsmith::config::Fetch = toml::from_str(&format!(
            "ecosystem = \"{word}\"\nsource = \"a.com/b@v1.0.0\"\n"
        ))
        .unwrap();
        assert_eq!(fetch.ecosystem, ecosystem);
    }
}

#[test]
fn cli_surface_matches_the_golden_snapshot() {
    let actual = dump();
    let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cli_surface.txt");

    if test_support::blessing() {
        std::fs::write(golden, &actual).expect("writing the golden snapshot");
        return;
    }

    let expected = std::fs::read_to_string(golden).unwrap_or_default();
    assert_eq!(
        actual, expected,
        "\n\nCLI surface changed vs tests/cli_surface.txt.\n\
         If this is an INTENTIONAL, reviewed change:\n  \
         1. Confirm whether it is BREAKING (a removed/renamed flag, a dropped short alias, a\n     \
            changed default, a newly-required flag, or a removed enum value) — those are\n     \
            major changes and need the deprecation cycle in COMPATIBILITY.md.\n  \
         2. Regenerate the golden: BLESS=1 cargo test --test cli_surface\n"
    );
}

// The test runs itself in a child, since `BLESS` and `CI` belong to the whole process.
#[test]
fn bless_is_refused_in_ci() {
    const CHILD: &str = "SCRATCHSMITH_TEST_BLESS_CHILD";
    if std::env::var_os(CHILD).is_some() {
        assert!(test_support::blessing());
        return;
    }
    let child = |ci| {
        let envs = [
            (CHILD, "1"),
            ("BLESS", "1"),
            ("CI", ci),
            // Empty counts as unset.
            ("SCRATCHSMITH_NO_CI_GATE", ""),
        ];
        test_support::rerun("bless_is_refused_in_ci", envs)
    };
    child("false").unwrap();
    let refused = child("true").unwrap_err();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("BLESS and CI are both set"), "{stderr}");
}

#[test]
#[should_panic(expected = "the child did not run the test no_such_test to its end")]
fn a_rerun_that_runs_no_test_panics() {
    let _ = test_support::rerun("no_such_test", [("SCRATCHSMITH_TEST_NO_CHILD", "1")]);
}
