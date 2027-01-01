//! `[hooks]`: the user's commands before and after `pack`, end to end through the binary.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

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
    assert_eq!(text(&out.stdout), "", "stdout of the refused pack");
    assert!(!tmp.path().join("rootfs").exists());
    assert!(!tmp.path().join("post").exists());
}

// TASK-289: the pack itself fails, on its size gate, after the pre-pack hook. Post-pack runs
// only after a pack that worked.
#[test]
fn a_failed_pack_runs_no_post_pack_hook() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"touch\", \"pre\"]]\npost-pack = [[\"touch\", \"post\"]]\n",
    )
    .unwrap();
    let fixture = fixture.to_str().unwrap();
    let pack = |out_dir, extra: &[&str]| {
        let mut args = vec!["pack", "--config", "s.toml", "-n", "-o", out_dir];
        args.extend_from_slice(extra);
        args.push(fixture);
        scratchsmith(tmp.path(), &args)
    };
    let out = pack("over", &["--max-size", "1"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("over the --max-size limit"),
        "{}",
        text(&out.stderr)
    );
    assert!(tmp.path().join("pre").exists(), "the pre-pack hook ran");
    assert!(!tmp.path().join("post").exists());
    // The same pack without the gate runs the hook.
    let out = pack("fits", &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(tmp.path().join("post").exists());
}

// TASK-289: a hook runs with no shell, so an argument reaches the program as it is written.
#[test]
fn a_shell_metacharacter_in_a_hook_is_not_expanded() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let name = "$HOME *; touch ran; `touch ran` $(touch ran) > ran";
    std::fs::write(
        tmp.path().join("s.toml"),
        format!("[hooks]\npre-pack = [[\"touch\", \"{name}\"]]\n"),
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
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(tmp.path().join(name).exists(), "{}", text(&out.stderr));
    assert!(!tmp.path().join("ran").exists());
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

// TASK-289: a profile that adds hooks does not turn them on again. Its own `enabled` does.
#[test]
fn hooks_off_in_the_base_stay_off_when_a_profile_adds_some() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\nenabled = false\n\n\
         [profile.adds.hooks]\npre-pack = [[\"touch\", \"adds\"]]\n\n\
         [profile.on.hooks]\nenabled = true\npre-pack = [[\"touch\", \"on\"]]\n",
    )
    .unwrap();
    let fixture = fixture.to_str().unwrap();
    for (profile, runs) in [("adds", false), ("on", true)] {
        let rootfs = format!("rootfs-{profile}");
        let mut args = vec!["pack", "--config", "s.toml", "--profile", profile];
        args.extend(["-n", "-o", &rootfs, fixture]);
        let out = scratchsmith(tmp.path(), &args);
        assert!(out.status.success(), "{profile}: {}", text(&out.stderr));
        assert_eq!(tmp.path().join(profile).exists(), runs, "{profile}");
    }
}

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn bad_values_and_conflicts_exit_2_before_anything_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let cases: [(&str, &[&str], &str); 10] = [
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
            "[hooks]\npost-pack = [[\"touch\", \"ran\"]]\n",
            &["--watch", "/usr/bin/id"],
            "[hooks] cannot run with --watch",
        ),
        // A source takes post-pack hooks only. Each of these packs exits 1 if it gets as far as
        // the fetch, which finds no such module or release.
        (
            "[fetch]\necosystem = \"go\"\nsource = \"example.com/m@v1.0.0\"\n\n\
             [hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
            &[],
            "[hooks] pre-pack cannot run with a program from a source",
        ),
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\npost-pack = [[\"touch\", \"ran\"]]\n",
            &["go", "example.com/m@v1.0.0"],
            "[hooks] pre-pack cannot run with a program from a source",
        ),
        (
            "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\npost-pack = [[\"touch\", \"ran\"]]\n",
            &["github", "o/r@v1", "--asset", "tool", "--sha256", HASH],
            "[hooks] pre-pack cannot run with a program from a source",
        ),
        (
            "[hooks]\npost-pack = [[\"touch\", \"ran\"]]\n",
            &["--watch", "go", "example.com/m@v1.0.0"],
            "a program from a source has no file to watch",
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

// The refusals that run last, the sink rules and the push reference, come before the
// pre-pack hook too. The last pack shows that the hook would run.
#[test]
fn the_last_refusals_run_no_hook() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"touch\", \"ran\"]]\n",
    )
    .unwrap();
    let cases: [(&[&str], &str); 8] = [
        (&["--sign"], "--sign needs a push target"),
        (&["--sign", "--oci-archive", "x.tar"], "Drop --oci-archive"),
        (
            &["--push-untagged", "-n", "-o", "rootfs"],
            "Drop --no-build and -o",
        ),
        (
            &["--push", "localhost:5000/Bad:1"],
            "invalid image reference",
        ),
        (
            &["--push", "localhost:5000/x:1", "--push-untagged"],
            "drop `:1` from localhost:5000/x:1",
        ),
        (
            &["--smoke", "--oci-archive", "x.tar"],
            "isn't supported with --oci-archive",
        ),
        (
            &["--add-file", "./a:/etc/x", "--add-file", "./b:/etc/x"],
            "/etc/x is given more than once",
        ),
        (&["--max-size", "big"], "invalid size 'big'"),
    ];
    for (extra, want) in cases {
        let mut args = vec!["pack", "--config", "s.toml"];
        args.extend_from_slice(extra);
        args.push("/nonexistent/scratchsmith-xyz");
        let out = scratchsmith(tmp.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{extra:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains(want),
            "{extra:?}: {}",
            text(&out.stderr)
        );
        assert!(!tmp.path().join("ran").exists(), "{extra:?} ran the hook");
    }
    scratchsmith(
        tmp.path(),
        &[
            "pack",
            "--config",
            "s.toml",
            "-n",
            "-o",
            "rootfs",
            "/nonexistent/scratchsmith-xyz",
        ],
    );
    assert!(tmp.path().join("ran").exists(), "the hook never ran");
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
    let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs"])
        .arg(fixture)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    common::killing_scratchsmith_stops(pack, &tmp.path().join("pid"), "hook");
}

// The check behind the test above. A reaped hook's pid can go to another test's process, so
// a process on the pid counts as the hook only with the hook's start time (field 22).
#[test]
fn a_reused_pid_counts_as_gone_and_a_surviving_hook_does_not() {
    let line = |state: &str, start: &str| {
        format!("4242 (a) b) {state} 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start} 1 1")
    };
    assert_eq!(
        common::start_time(&line("S", "777")).as_deref(),
        Some("777")
    );
    assert!(common::gone_since(None, "777"));
    assert!(common::gone_since(Some(&line("Z", "777")), "777"));
    assert!(common::gone_since(Some(&line("X", "777")), "777"));
    assert!(common::gone_since(Some(&line("x", "777")), "777"));
    assert!(common::gone_since(Some(&line("S", "778")), "777"));
    assert!(!common::gone_since(Some(&line("S", "777")), "777"));

    // A stub pid that another process took: gone at the first read, with no second read.
    let reads = std::cell::Cell::new(0);
    let reused = || {
        reads.set(reads.get() + 1);
        Some(line("S", "900"))
    };
    assert!(common::waits_gone(reused, "777", Duration::from_secs(10)));
    assert_eq!(reads.get(), 1);
    // A hook that survives is still not gone when the time runs out.
    let survivor = || Some(line("S", "777"));
    assert!(!common::waits_gone(
        survivor,
        "777",
        Duration::from_millis(200)
    ));

    // The real stat line of this process agrees on the field.
    let own = std::fs::read_to_string("/proc/self/stat").unwrap();
    let start = common::start_time(&own).unwrap();
    assert!(!common::gone_since(Some(&own), &start));
}

// A name can hold a terminal escape. Neither the report nor the hook's report file shows it raw.
#[test]
fn the_json_report_and_the_hooks_report_file_show_no_control_character() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npost-pack = [[\"sh\", \"-c\", \"cp \\\"$SCRATCHSMITH_REPORT\\\" report.json\"]]\n",
    )
    .unwrap();
    let dir = "root\u{9b}2J\u{202e}\u{2028}\u{7f}";
    let args = ["pack", "--config", "s.toml", "--format", "json", "-n", "-o"];
    let out = scratchsmith(
        tmp.path(),
        &[&args[..], &[dir, fixture.to_str().unwrap()]].concat(),
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    for json in [
        out.stdout,
        std::fs::read(tmp.path().join("report.json")).unwrap(),
    ] {
        let json = text(&json);
        let raw = json.contains(|c| c != '\n' && scratchsmith::display::breaks_a_line(c));
        assert!(!raw, "{json:?}");
        let report: serde_json::Value = serde_json::from_str(&json).unwrap();
        let staged = report["staged_dir"].as_str().unwrap();
        assert!(staged.ends_with(dir), "{staged:?}");
    }
}
