//! TASK-404 (F84): in GitHub Actions, scratchsmith's output and its children's cannot carry a
//! workflow command, and `--format json` still parses to the same values.

mod common;

use common::{skip_required, small_fixture};
use std::process::Command;

fn run(dir: &std::path::Path, args: &[&str], actions: bool) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    cmd.current_dir(dir).args(args).env_remove("GITHUB_ACTIONS");
    if actions {
        cmd.env("GITHUB_ACTIONS", "true");
    }
    cmd.output().unwrap()
}

#[test]
fn workflow_commands_in_names_and_hook_output_are_rewritten() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("##[error]dir");
    std::fs::create_dir(&dir).unwrap();
    std::fs::copy(fixture, dir.join("app")).unwrap();
    let binary = dir.join("app");
    let binary = binary.to_str().unwrap();

    // The JSON report names the binary's path, and parses to the same value either way.
    let plain = run(tmp.path(), &["lint", "--format", "json", binary], false);
    let routed = run(tmp.path(), &["lint", "--format", "json", binary], true);
    assert!(String::from_utf8_lossy(&plain.stdout).contains("##[error]dir"));
    assert!(!String::from_utf8_lossy(&routed.stdout).contains("##["));
    let plain: serde_json::Value = serde_json::from_slice(&plain.stdout).unwrap();
    let routed: serde_json::Value = serde_json::from_slice(&routed.stdout).unwrap();
    assert_eq!(plain, routed);

    // A child's output (a hook here) and scratchsmith's own error pass the same filter.
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"printf '::add-mask::secret\\\\n##[warning]w\\\\n'\"]]\n",
    )
    .unwrap();
    let missing = "/nonexistent/##[error]x";
    let args = ["pack", "--config", "s.toml", "-n", "-o", "rootfs", missing];
    let out = run(tmp.path(), &args, true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(!stderr.contains("##["), "{stderr}");
    assert!(stderr.contains("#\\u0023[error]x"), "{stderr}");
    assert!(stderr.contains("#\\u0023[warning]w"), "{stderr}");
    // TASK-432 (F1): the hook's `::add-mask::` reaches the runner unchanged, so its secret stays
    // masked. Only the hook's own output has it at a line start; the echoed argv does not.
    let lines = stderr.lines().map(str::trim_start);
    assert!(lines.clone().any(|l| l == "::add-mask::secret"), "{stderr}");
    assert!(
        !lines
            .clone()
            .any(|l| l.starts_with("::") && !l.starts_with("::add-mask::")),
        "{stderr}"
    );
    let out = run(tmp.path(), &args, false);
    assert!(String::from_utf8_lossy(&out.stderr).contains("##[error]x"));
}
