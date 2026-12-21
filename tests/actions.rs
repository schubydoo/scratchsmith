//! TASK-404 (F84): in GitHub Actions, scratchsmith's output and its children's cannot carry a
//! workflow command, and `--format json` still parses to the same values.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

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
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"printf '::add-mask::secret\\\\n##[warning]w\\\\n'; printf '::add-mask::other\\\\n::error::e\\\\n' >&2\"]]\n",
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
    // TASK-432 (F1): the hook's `::add-mask::`, on its standard output and its standard error,
    // reaches the runner unchanged, so its secret stays masked. Nothing else starts a line with
    // `::`: not the hook's other command, and not the echoed argv, which is scratchsmith's own.
    let commands: Vec<&str> = stderr
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("::"))
        .collect();
    assert_eq!(
        commands,
        ["::add-mask::secret", "::add-mask::other"],
        "{stderr}"
    );
    assert!(stderr.contains(":\\u003aerror::e"), "{stderr}");
    let out = run(tmp.path(), &args, false);
    assert!(String::from_utf8_lossy(&out.stderr).contains("##[error]x"));
}

#[test]
fn hook_output_is_written_before_the_step_after_the_hook() {
    // TASK-443: the hook's pipe is drained before scratchsmith goes on. Here a process the hook
    // left running writes the last line after the hook exits, and scratchsmith's own error
    // follows. Without the wait, scratchsmith exits first and that line is lost.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"printf first; (sleep 1; printf ' last') &\"]]\n",
    )
    .unwrap();
    let args = [
        "pack",
        "--config",
        "s.toml",
        "-n",
        "-o",
        "rootfs",
        "/nonexistent/x",
    ];
    let out = run(tmp.path(), &args, true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    let hook = stderr
        .find("first last")
        .unwrap_or_else(|| panic!("{stderr}"));
    let error = stderr
        .find("/nonexistent/x")
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(hook < error, "{stderr}");
}

#[test]
fn scratchsmith_own_output_keeps_no_add_mask() {
    // TASK-432 (F1): a mask matches any part of a value, so a binary named
    // `::add-mask::sha256:` must not make the runner blank every job output that holds a digest.
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let binary = tmp.path().join("::add-mask::sha256:");
    std::fs::copy(fixture, &binary).unwrap();
    let binary = binary.to_str().unwrap();
    for actions in [false, true] {
        let out = run(tmp.path(), &["graph", binary], actions);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        // The graph's first line starts with a fixed word, so the name cannot start it.
        assert!(stdout.starts_with("binary: "), "{stdout}");
        assert!(
            !stdout.lines().any(|l| l.trim_start().starts_with("::")),
            "{stdout}"
        );
    }
}

// `pack --oci-archive <out>` of the fixture under GitHub Actions, with standard output and
// standard error going where the caller says. `label` puts `##[` in the image config, which the
// tar holds as it is.
fn pack_archive(
    dir: &std::path::Path,
    out: &str,
    label: bool,
    streams: [std::process::Stdio; 2],
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    cmd.current_dir(dir).arg("pack");
    if label {
        cmd.args(["--label", "note=##[error]x"]);
    }
    let [stdout, stderr] = streams;
    cmd.args([
        "--oci-archive",
        out,
        small_fixture().unwrap().to_str().unwrap(),
    ])
    .env("GITHUB_ACTIONS", "true")
    .stdout(stdout)
    .stderr(stderr)
    .output()
    .unwrap()
}

// TASK-654 (decision-126): `--oci-archive /dev/stdout` opened the filter's pipe, so the filter
// rewrote the archive and the pack exited 0. Now the archive goes past the filter: as it is to a
// regular file, and to any other stream only while the runner would read no workflow command in
// it. Each case runs for standard output and for standard error.
const STREAMS: [&str; 2] = ["/dev/stdout", "/dev/stderr"];

// The archive of the fixture in a file, with or without the label.
fn file_archive(dir: &std::path::Path, label: bool) -> Vec<u8> {
    use std::process::Stdio;
    let out = pack_archive(dir, "img.tar", label, [Stdio::null(), Stdio::piped()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(dir.join("img.tar")).unwrap()
}

// The streams for a pack whose stream `i` (0 standard output, 1 standard error) is `at`, with
// the other one piped, and a way to read stream `i` back from a piped run.
fn streams_for(i: usize, at: std::process::Stdio) -> [std::process::Stdio; 2] {
    use std::process::Stdio;
    match i {
        0 => [at, Stdio::piped()],
        _ => [Stdio::piped(), at],
    }
}

fn stream_of(i: usize, out: &std::process::Output) -> &[u8] {
    match i {
        0 => &out.stdout,
        _ => &out.stderr,
    }
}

#[test]
fn an_oci_archive_on_a_stream_redirected_to_a_file_is_exact() {
    if small_fixture().is_none() {
        return skip_required("no /usr/bin/id to pack");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = file_archive(tmp.path(), true);
    assert!(archive.windows(3).any(|w| w == b"##["));
    for (i, path) in STREAMS.into_iter().enumerate() {
        let file = tmp.path().join("redirected");
        let at = std::process::Stdio::from(std::fs::File::create(&file).unwrap());
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        assert!(out.status.success(), "{path}: {out:?}");
        let got = std::fs::read(&file).unwrap();
        assert!(
            got.starts_with(&archive),
            "{path}: the redirected archive differs"
        );
    }
}

#[test]
fn an_oci_archive_with_no_command_on_a_piped_stream_is_exact() {
    if small_fixture().is_none() {
        return skip_required("no /usr/bin/id to pack");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = file_archive(tmp.path(), false);
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::piped();
        let out = pack_archive(tmp.path(), path, false, streams_for(i, at));
        assert!(out.status.success(), "{path}: {out:?}");
        let got = stream_of(i, &out);
        assert!(
            got.starts_with(&archive),
            "{path}: the piped archive differs"
        );
    }
}

#[test]
fn an_oci_archive_with_a_command_on_a_piped_stream_fails_the_pack() {
    // A pipe may be the runner's log, so the command never reaches it.
    if small_fixture().is_none() {
        return skip_required("no /usr/bin/id to pack");
    }
    let tmp = tempfile::tempdir().unwrap();
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::piped();
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{path}: {stderr}");
        let error = format!("error: writing the OCI archive {path}: ");
        assert!(stderr.contains(&error), "{path}: {stderr}");
        assert!(stderr.contains("Name a file path"), "{path}: {stderr}");
        let got = stream_of(i, &out);
        let command = got.windows(10).any(|w| w == b"##[error]x");
        assert!(!command, "{path}: the command reached the stream");
    }
}

#[test]
fn an_oci_archive_on_a_stream_sent_to_the_null_device_is_not_refused() {
    // No runner reads the null device as a log, so the archive goes there as it is.
    if small_fixture().is_none() {
        return skip_required("no /usr/bin/id to pack");
    }
    let tmp = tempfile::tempdir().unwrap();
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::null();
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        assert!(out.status.success(), "{path}: {out:?}");
    }
}

#[test]
fn text_before_an_archive_on_stderr_is_written_out_first() {
    // The verbose lines wait in the stderr filter, which waits for room on a full pipe, when
    // the archive starts. The archive must wait for the filter to write them out first.
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let archive = file_archive(tmp.path(), false);
    let (mut reader, mut writer) = std::io::pipe().unwrap();
    // One page, nearly full: a verbose line no longer fits until this test reads.
    // SAFETY: fcntl on a pipe this test owns, with integer arguments only.
    let size = unsafe {
        libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, 4096);
        libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ)
    };
    let filler = vec![b'.'; usize::try_from(size).unwrap() - 16];
    writer.write_all(&filler).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["--verbose", "pack", "--oci-archive", "/dev/stderr"])
        .arg(fixture)
        .env("GITHUB_ACTIONS", "true")
        .stdout(std::process::Stdio::null())
        .stderr(writer)
        .spawn()
        .unwrap();
    // Long enough for the pack to reach the archive, and well within the 5 s drain limit.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert!(
        child.wait().unwrap().success(),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let got = &got[filler.len()..];
    let at = got
        .windows(archive.len())
        .position(|w| w == archive.as_slice())
        .expect("the archive is not on stderr whole");
    let before = String::from_utf8_lossy(&got[..at]);
    assert!(before.contains("verbose: "), "{before}");
    let after = String::from_utf8_lossy(&got[at + archive.len()..]);
    assert!(
        !after.contains("verbose: "),
        "a verbose line came after the archive: {after}"
    );
}
