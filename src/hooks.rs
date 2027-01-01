//! `[hooks]`: the user's own commands, run before and after `pack`. Each is an argv run with no
//! shell, from the directory where scratchsmith runs, with this process's environment plus
//! two variables. Its output goes to stderr, so stdout stays the report.
//! A future `--dry-run` must not run hooks (decision-057).

use crate::config::Hooks;
use anyhow::{bail, Result};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// The absolute path of the binary to pack, set for both stages. With a program from a source it is
/// in a temporary folder that goes when the pack ends.
pub const BINARY_ENV: &str = "SCRATCHSMITH_BINARY";
/// A file holding the pack report as JSON, set for post-pack only.
pub const REPORT_ENV: &str = "SCRATCHSMITH_REPORT";

const DEFAULT_TIMEOUT_SECS: u64 = 600;

/// When a stage runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    PrePack,
    PostPack,
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stage::PrePack => "pre-pack",
            Stage::PostPack => "post-pack",
        })
    }
}

/// The hooks a pack runs: none when the table is empty, turned off by `enabled = false`, or
/// skipped with `--no-hooks`.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    pre_pack: Vec<Vec<String>>,
    post_pack: Vec<Vec<String>>,
    limit: Duration,
}

impl Plan {
    /// Check the table's values and keep what will run. The refusals are parses that a value
    /// makes meaningless, so the caller reports them as usage errors. `from` names the file.
    ///
    /// # Errors
    ///
    /// The error is the message to show, when `timeout-secs` is 0 or a command is empty. Both are
    /// checked even when the hooks are off.
    pub fn new(hooks: Hooks, no_hooks: bool, from: &str) -> std::result::Result<Plan, String> {
        if hooks.timeout_secs == Some(0) {
            return Err(format!(
                "{from}: [hooks] timeout-secs = 0 would stop every hook at once. Set a number \
                 of seconds above 0, or leave it out for {DEFAULT_TIMEOUT_SECS}"
            ));
        }
        for (stage, list) in [
            (Stage::PrePack, &hooks.pre_pack),
            (Stage::PostPack, &hooks.post_pack),
        ] {
            if let Some(at) = list.iter().position(Vec::is_empty) {
                return Err(format!(
                    "{from}: [hooks] {stage} command {} is empty. Each command is a list that \
                     starts with the program, such as [\"./scripts/check.sh\", \"--fast\"]",
                    at + 1
                ));
            }
        }
        if no_hooks || hooks.enabled == Some(false) {
            return Ok(Plan::default());
        }
        Ok(Plan {
            pre_pack: hooks.pre_pack,
            post_pack: hooks.post_pack,
            limit: Duration::from_secs(hooks.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS)),
        })
    }

    /// Whether any command will run.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pre_pack.is_empty() && self.post_pack.is_empty()
    }

    #[must_use]
    pub fn has(&self, stage: Stage) -> bool {
        !self.commands(stage).is_empty()
    }

    fn commands(&self, stage: Stage) -> &[Vec<String>] {
        match stage {
            Stage::PrePack => &self.pre_pack,
            Stage::PostPack => &self.post_pack,
        }
    }

    /// Run a stage's commands in order, and stop at the first that fails. Each argv is shown
    /// on stderr before it runs, since a config file is making this host run it.
    ///
    /// # Errors
    ///
    /// Fails at the first command that cannot start, exits non-zero or runs past the time limit.
    pub fn run(&self, stage: Stage, binary: &Path, report: Option<&Path>) -> Result<()> {
        let binary = std::path::absolute(binary)?;
        for argv in self.commands(stage) {
            let shown = crate::display::quoted_list(argv);
            crate::stderr::line(format_args!("running the {stage} hook {shown}"));
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]).env(BINARY_ENV, &binary);
            match report {
                Some(path) => command.env(REPORT_ENV, path),
                None => command.env_remove(REPORT_ENV),
            };
            let status = crate::proc::run_streaming(
                &mut command,
                &format!("the {stage} hook {shown}"),
                "a relative path in [hooks] is read from the directory where you run \
                 scratchsmith, and a bare name from PATH",
                self.limit,
                crate::proc::Output::Hook,
            )?;
            if !status.success() {
                bail!("the {stage} hook {shown} failed ({status})");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn hooks(pre: &[&[&str]], post: &[&[&str]]) -> Hooks {
        let list = |l: &[&[&str]]| {
            l.iter()
                .map(|argv| argv.iter().map(ToString::to_string).collect())
                .collect()
        };
        Hooks {
            pre_pack: list(pre),
            post_pack: list(post),
            timeout_secs: None,
            enabled: None,
        }
    }

    #[test]
    fn zero_seconds_and_an_empty_command_are_refused() {
        let zero = Hooks {
            timeout_secs: Some(0),
            ..Hooks::default()
        };
        let err = Plan::new(zero, false, "s.toml").unwrap_err();
        assert!(err.starts_with("s.toml: [hooks] timeout-secs = 0"), "{err}");
        let err = Plan::new(hooks(&[&["true"]], &[&["true"], &[]]), false, "s.toml").unwrap_err();
        assert!(
            err.starts_with("s.toml: [hooks] post-pack command 2 is empty"),
            "{err}"
        );
        // The values are checked even when the hooks are off, so a typo does not wait.
        let err = Plan::new(hooks(&[&[]], &[]), true, "s.toml").unwrap_err();
        assert!(err.contains("pre-pack command 1 is empty"), "{err}");
    }

    #[test]
    fn a_command_may_run_600_seconds_by_default() {
        let limit = |hooks| Plan::new(hooks, false, "s").unwrap().limit;
        assert_eq!(limit(hooks(&[&["true"]], &[])), Duration::from_secs(600));
        let set = Hooks {
            timeout_secs: Some(5),
            ..hooks(&[&["true"]], &[])
        };
        assert_eq!(limit(set), Duration::from_secs(5));
    }

    #[test]
    fn no_hooks_and_enabled_false_turn_them_off() {
        assert!(!Plan::new(hooks(&[&["true"]], &[]), false, "s")
            .unwrap()
            .is_empty());
        assert!(Plan::new(hooks(&[&["true"]], &[]), true, "s")
            .unwrap()
            .is_empty());
        let off = Hooks {
            enabled: Some(false),
            ..hooks(&[&["true"]], &[&["true"]])
        };
        assert!(Plan::new(off, false, "s").unwrap().is_empty());
        let on = Hooks {
            enabled: Some(true),
            ..hooks(&[], &[&["true"]])
        };
        let plan = Plan::new(on, false, "s").unwrap();
        assert!(!plan.has(Stage::PrePack));
        assert!(plan.has(Stage::PostPack));
    }

    #[test]
    fn a_stage_runs_in_order_with_the_variables_and_stops_at_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let report = dir.path().join("report.json");
        std::fs::write(&report, "{}").unwrap();
        let line = |tag: &str| {
            format!(
                "echo {tag} \"${BINARY_ENV}\" \"${{{REPORT_ENV}-unset}}\" >> {}",
                log.display()
            )
        };
        let (one, two, three) = (line("one"), line("two"), line("three"));
        let plan = Plan::new(
            hooks(
                &[&["sh", "-c", &one], &["sh", "-c", &two]],
                &[&["sh", "-c", &one], &["false"], &["sh", "-c", &three]],
            ),
            false,
            "s",
        )
        .unwrap();
        plan.run(Stage::PrePack, Path::new("app"), None).unwrap();
        let err = plan
            .run(Stage::PostPack, Path::new("/abs/app"), Some(&report))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the post-pack hook [\"false\"] failed (exit status: 1)"
        );
        let abs = std::path::absolute("app").unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            format!(
                "one {abs} unset\ntwo {abs} unset\none /abs/app {}\n",
                report.display(),
                abs = abs.display()
            )
        );
    }

    #[test]
    fn a_missing_program_names_the_hook() {
        let plan = Plan::new(hooks(&[&["./scratchsmith-no-such-hook"]], &[]), false, "s").unwrap();
        let err = plan
            .run(Stage::PrePack, Path::new("app"), None)
            .unwrap_err();
        assert!(
            err.to_string()
                .starts_with("the pre-pack hook [\"./scratchsmith-no-such-hook\"] not found,"),
            "{err}"
        );
    }
}
