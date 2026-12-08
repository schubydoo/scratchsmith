//! `[hooks]`: the user's commands before and after `pack`, end to end through the binary.

mod common;

use common::{skip_required, small_fixture};
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn scratchsmith(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

// The names are a contract (COMPATIBILITY.md): a hook script reads them.
#[test]
fn hook_variable_names_are_stable() {
    assert_eq!(scratchsmith::hooks::BINARY_ENV, "SCRATCHSMITH_BINARY");
    assert_eq!(scratchsmith::hooks::REPORT_ENV, "SCRATCHSMITH_REPORT");
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn hooks_run_around_the_pack_and_keep_stdout_the_report() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    // The pre-pack hook writes the binary, as a build step would, so nothing reads it sooner.
    std::fs::write(
        tmp.path().join("scratchsmith.toml"),
        format!(
            r#"
binary = "app"

[hooks]
pre-pack = [["cp", "{fixture}", "app"], ["sh", "-c", "echo pre $SCRATCHSMITH_BINARY >> log"]]
post-pack = [["sh", "-c", "echo post-pack on stdout; cp \"$SCRATCHSMITH_REPORT\" report.json"]]
"#,
            fixture = fixture.display()
        ),
    )
    .unwrap();
    let out = scratchsmith(
        tmp.path(),
        &[
            "pack",
            "--config",
            "scratchsmith.toml",
            "-n",
            "-o",
            "rootfs",
            "--format",
            "json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    // Stdout is the report alone, and the hook's own stdout went to stderr.
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let stderr = text(&out.stderr);
    assert!(stderr.contains("post-pack on stdout"), "{stderr}");
    assert!(
        stderr.contains("running the pre-pack hook [\"cp\""),
        "{stderr}"
    );
    let app = std::path::absolute(tmp.path().join("app")).unwrap();
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("log")).unwrap(),
        format!("pre {}\n", app.display())
    );
    // The post-pack hook read the same report from its file.
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join("report.json")).unwrap())
            .unwrap();
    assert_eq!(file["staged_dir"], report["staged_dir"]);
    assert_eq!(file["entrypoint"], report["entrypoint"]);
}

#[test]
fn a_failed_post_pack_hook_still_prints_the_report_and_exits_1() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npost-pack = [[\"false\"], [\"touch\", \"never\"]]\n",
    )
    .unwrap();
    let out = scratchsmith(
        tmp.path(),
        &[
            "pack",
            "--config",
            "s.toml",
            "-n",
            "-o",
            "rootfs",
            "--format",
            "json",
            fixture.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["staged_dir"].is_string());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("after the rootfs was staged in rootfs: the post-pack hook"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the post-pack hook [\"false\"] failed"),
        "{stderr}"
    );
    // Later hooks do not run.
    assert!(!tmp.path().join("never").exists());
}

#[test]
fn a_failed_pre_pack_hook_stops_the_pack() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"./missing.sh\"]]\npost-pack = [[\"touch\", \"post\"]]\n",
    )
    .unwrap();
    let out = scratchsmith(
        tmp.path(),
        &[
            "pack",
            "--config",
            "s.toml",
            "-n",
            "-o",
            "rootfs",
            fixture.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("the pre-pack hook [\"./missing.sh\"] not found"),
        "{}",
        text(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(!tmp.path().join("rootfs").exists());
    assert!(!tmp.path().join("post").exists());
}

#[test]
fn a_hook_past_its_limit_is_stopped() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sleep\", \"30\"]]\ntimeout-secs = 1\n",
    )
    .unwrap();
    let started = Instant::now();
    let out = scratchsmith(
        tmp.path(),
        &[
            "pack",
            "--config",
            "s.toml",
            "-n",
            "-o",
            "rootfs",
            fixture.to_str().unwrap(),
        ],
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("did not finish within 1 second"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn no_hooks_and_enabled_false_skip_them() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"false\"]]\n\n[profile.off.hooks]\nenabled = false\n",
    )
    .unwrap();
    let fixture = fixture.to_str().unwrap();
    for (extra, out_dir) in [(&["--no-hooks"][..], "a"), (&["--profile", "off"][..], "b")] {
        let mut args = vec!["pack", "--config", "s.toml", "-n", "-o", out_dir];
        args.extend_from_slice(extra);
        args.push(fixture);
        let out = scratchsmith(tmp.path(), &args);
        assert!(out.status.success(), "{extra:?}: {}", text(&out.stderr));
        assert!(!text(&out.stderr).contains("running the"), "{extra:?}");
    }
}

#[test]
fn bad_values_and_conflicts_exit_2_before_anything_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let cases: [(&str, &[&str], &str); 7] = [
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\ntimeout-secs = 0\n",
            &["/usr/bin/id"],
            "timeout-secs = 0",
        ),
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"], []]\n",
            &["/usr/bin/id"],
            "pre-pack command 2 is empty",
        ),
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &["--watch", "/usr/bin/id"],
            "[hooks] cannot run with --watch",
        ),
        (
            "[fetch]\necosystem = \"go\"\nsource = \"example.com/m@v1.0.0\"\n\n\
             [hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &[],
            "[hooks] cannot run with a program built from a source",
        ),
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &["go", "example.com/m@v1.0.0"],
            "[hooks] cannot run with a program built from a source",
        ),
        // A locale name needs no file to check, so it is refused before the hook too.
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &["--locale", "../x", "/usr/bin/id"],
            "name a locale such as en_US.UTF-8, not a path",
        ),
        (
            "locale = [\"\"]\n\n[hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &["/usr/bin/id"],
            "the locale name must not be empty",
        ),
    ];
    for (toml, extra, want) in cases {
        std::fs::write(tmp.path().join("s.toml"), toml).unwrap();
        let mut args = vec!["pack", "--config", "s.toml"];
        args.extend_from_slice(extra);
        let out = scratchsmith(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{toml}: {}", text(&out.stderr));
        assert!(
            text(&out.stderr).contains(want),
            "{toml}: {}",
            text(&out.stderr)
        );
        assert!(!tmp.path().join("ran").exists(), "{toml}");
    }
}

#[test]
fn a_killed_pack_stops_the_running_hook() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"echo $$ > pid.tmp; mv pid.tmp pid; exec sleep 60\"]]\n",
    )
    .unwrap();
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs"])
        .arg(fixture)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pidfile = tmp.path().join("pid");
    let until = Instant::now() + Duration::from_secs(20);
    while !pidfile.exists() {
        assert!(Instant::now() < until, "the hook never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    pack.kill().unwrap();
    pack.wait().unwrap();
    // Gone, or a zombie that init has yet to reap.
    let gone = || {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map(|s| s.split(") ").nth(1).is_some_and(|f| f.starts_with('Z')))
            .unwrap_or(true)
    };
    let until = Instant::now() + Duration::from_secs(10);
    while !gone() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        gone(),
        "the hook {pid} still runs after scratchsmith was killed"
    );
}
