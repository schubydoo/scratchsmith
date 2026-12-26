//! TASK-404 (F84): in GitHub Actions, scratchsmith's output and its children's cannot carry a
//! workflow command, and `--format json` still parses to the same values.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

mod common;

use common::{fake_tools, one_page_pipe, skip_required, small_fixture, small_program};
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
fn a_hook_outlives_a_failed_write_to_stderr() {
    // TASK-667: the hook filter stopped at a failed write and closed its pipe, so SIGPIPE ended
    // the hook at a later line, and the pack failed. Now the filter reads on. The hook waits
    // between its lines, so the filter meets the error before the next one.
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"for i in 1 2 3; do echo $i; sleep 0.2; done; : > ended\"]]\n",
    )
    .unwrap();
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs"])
        .arg(fixture)
        .env("GITHUB_ACTIONS", "true")
        .stderr(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(tmp.path().join("ended").exists(), "the hook was cut short");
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
    cmd.args(["--oci-archive", out])
        .arg(small_program(dir).unwrap())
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
    let tmp = tempfile::tempdir().unwrap();
    if small_program(tmp.path()).is_none() {
        return skip_required("no program to pack");
    }
    let archive = file_archive(tmp.path(), true);
    assert!(archive.windows(3).any(|w| w == b"##["));
    for (i, path) in STREAMS.into_iter().enumerate() {
        let file = tmp.path().join("redirected");
        let at = std::process::Stdio::from(std::fs::File::create(&file).unwrap());
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        assert!(out.status.success(), "{path}: {out:?}");
        let got = std::fs::read(&file).unwrap();
        // Standard output carries nothing before the archive.
        assert!(
            i == 1 || got.starts_with(&archive),
            "{path}: text before the archive"
        );
        assert!(
            from_the_archive(&got, &archive).starts_with(&archive),
            "{path}: the redirected archive differs"
        );
    }
}

// The stream from the archive's first block on. Standard error can carry text before it, such
// as a warning.
fn from_the_archive<'a>(got: &'a [u8], archive: &[u8]) -> &'a [u8] {
    let head = &archive[..archive.len().min(512)];
    match got.windows(head.len()).position(|w| w == head) {
        Some(at) => &got[at..],
        None => got,
    }
}

// The part of a refused pack's stream `i` before the error: standard error carries the error
// after the archive's start, on a new line.
fn before_the_error<'a>(i: usize, got: &'a [u8], archive: &[u8]) -> &'a [u8] {
    if i == 0 {
        return got;
    }
    let error = b"error: writing the OCI archive /dev/stderr";
    let at = got
        .windows(error.len())
        .position(|w| w == error)
        .expect("no error on stderr");
    let before = &got[..at];
    match before.strip_suffix(b"\n") {
        Some(cut) if !archive.starts_with(before) => cut,
        _ => before,
    }
}

#[test]
fn an_oci_archive_on_a_piped_stream_is_exact_or_refused_as_the_filter_decides() {
    // The compressed layer can hold a command by chance, and a new build of the fixture is a
    // new draw. So the filter's own verdict on the file archive says which outcome is right.
    let tmp = tempfile::tempdir().unwrap();
    if small_program(tmp.path()).is_none() {
        return skip_required("no program to pack");
    }
    let archive = file_archive(tmp.path(), false);
    let clean = scratchsmith::actions::neutralise(&archive) == archive;
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::piped();
        let out = pack_archive(tmp.path(), path, false, streams_for(i, at));
        let got = stream_of(i, &out);
        if clean {
            assert!(out.status.success(), "{path}: {out:?}");
            assert!(
                i == 1 || got.starts_with(&archive),
                "{path}: text before the archive"
            );
            assert!(
                from_the_archive(got, &archive).starts_with(&archive),
                "{path}: the piped archive differs"
            );
        } else {
            assert_eq!(out.status.code(), Some(1), "{path}: {out:?}");
            let sent = from_the_archive(before_the_error(i, got, &archive), &archive);
            assert!(
                archive.starts_with(sent),
                "{path}: not a prefix of the archive"
            );
            let filtered = scratchsmith::actions::neutralise(sent);
            assert_eq!(filtered, sent, "{path}: the sent part holds a command");
        }
    }
}

#[test]
fn an_oci_archive_with_a_command_on_a_piped_stream_fails_the_pack() {
    // A pipe may be the runner's log, so the command never reaches it.
    let tmp = tempfile::tempdir().unwrap();
    if small_program(tmp.path()).is_none() {
        return skip_required("no program to pack");
    }
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::piped();
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{path}: {stderr}");
        let error = format!("error: writing the OCI archive {path}: ");
        assert!(stderr.contains(&error), "{path}: {stderr}");
        assert!(
            stderr.contains("Name a file path for --oci-archive"),
            "{path}: {stderr}"
        );
        let got = stream_of(i, &out);
        let command = got.windows(10).any(|w| w == b"##[error]x");
        assert!(!command, "{path}: the command reached the stream");
    }
}

#[test]
fn an_oci_archive_on_another_path_to_a_stream_is_unchecked_and_warns() {
    // TASK-662: 3.0 checks it as it does `/dev/stdout`. Until then it goes out as in 2.6.x, a
    // command included, and the warning comes after it, as the stream can be standard error.
    let tmp = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let archive = file_archive(tmp.path(), true);
    assert!(archive.windows(3).any(|w| w == b"##["));
    for (i, redirect) in ["3>&1", "3>&2"].into_iter().enumerate() {
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "exec \"$0\" pack --label \"note=##[error]x\" --oci-archive /dev/fd/3 \"$1\" {redirect}"
            ))
            .arg(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg(&fixture)
            .env("GITHUB_ACTIONS", "true")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{redirect}");
        let after = stream_of(i, &out).strip_prefix(archive.as_slice());
        let after = after.unwrap_or_else(|| panic!("{redirect}: the archive differs"));
        let stderr = if i == 0 { &out.stderr[..] } else { after };
        let stderr = String::from_utf8_lossy(stderr);
        let start = "warning: in GitHub Actions, --oci-archive /dev/fd/3 leads to standard output";
        assert!(stderr.starts_with(start), "{redirect}: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{redirect}: {stderr}");
    }
    // No runner reads the null device, though it is standard output here.
    let streams = [std::process::Stdio::null(), std::process::Stdio::piped()];
    let out = pack_archive(tmp.path(), "/dev/null", true, streams);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn an_oci_archive_on_another_path_to_a_streams_file_starts_the_file() {
    // TASK-662: such a path opens the file again, at offset 0 and truncated. The text after the
    // archive then went to the stream's old offset, over the archive's start.
    let tmp = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let archive = file_archive(tmp.path(), false);
    let hook = "[hooks]\npost-pack = [[\"echo\", \"after\"]]\n";
    std::fs::write(tmp.path().join("post.toml"), hook).unwrap();
    std::os::unix::fs::symlink("f", tmp.path().join("link")).unwrap();
    let report = "wrote OCI archive";
    // Text of an earlier command of the step. A stream that is already past the archive's end
    // stays there, so the report does not go over what the file holds.
    let long = archive.len() + 100_000;
    for (redirect, before, args, after) in [
        ("> f 3>&1", 0, "pack --oci-archive /dev/fd/3", report),
        ("> f", 0, "pack --oci-archive link", report),
        ("1<> f 3>&1", 0, "pack --oci-archive /dev/fd/3", report),
        (">> f 3>&1", 0, "pack --oci-archive /dev/fd/3", report),
        ("> f 3>&1", 4, "pack --oci-archive /dev/fd/3", report),
        ("> f 3>&1", long, "pack --oci-archive /dev/fd/3", report),
        (
            "> f 3>&1",
            0,
            "pack --format json --oci-archive /dev/fd/3",
            "\"packages\"",
        ),
        (
            "> f 2>&1 3>&1",
            0,
            "--verbose pack --oci-archive /dev/fd/3",
            report,
        ),
        (
            "2> f 3>&2",
            0,
            "pack --config post.toml --oci-archive /dev/fd/3",
            "\nafter\n",
        ),
    ] {
        starts_the_file(
            tmp.path(),
            &fixture,
            &archive,
            redirect,
            before,
            args,
            after,
        );
    }
}

#[test]
fn an_oci_archive_starts_the_file_while_a_process_that_a_hook_left_writes() {
    // Apart from the test above, as the hook's end waits 5 s for that process.
    let tmp = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let archive = file_archive(tmp.path(), false);
    // The process writes on until this pack ends and SIGPIPE stops it.
    let hook =
        "[hooks]\npre-pack = [[\"sh\", \"-c\", \"while sleep 0.01; do echo busy; done &\"]]\n";
    std::fs::write(tmp.path().join("busy.toml"), hook).unwrap();
    let args = "pack --config busy.toml --oci-archive /dev/fd/3";
    let report = "wrote OCI archive";
    starts_the_file(
        tmp.path(),
        &fixture,
        &archive,
        "> f 2>&1 3>&1",
        0,
        args,
        report,
    );
}

// Pack in `dir` with `args`, its streams sent by `redirect` to the file `f` after `before` bytes of
// other text. The file must start with `archive`, and hold `after` past it.
fn starts_the_file(
    dir: &std::path::Path,
    fixture: &std::path::Path,
    archive: &[u8],
    redirect: &str,
    before: usize,
    args: &str,
    after: &str,
) {
    let case = format!("{args} {redirect}, after {before} bytes");
    let file = dir.join("f");
    std::fs::write(&file, b"kept\n").unwrap();
    let out = Command::new("sh")
        .current_dir(dir)
        .arg("-c")
        .arg(format!(
            "exec {redirect}; yes | head -c {before}; exec \"$0\" {args} \"$1\""
        ))
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg(fixture)
        .env("GITHUB_ACTIONS", "true")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{case}: {stderr}");
    assert_eq!(stderr, "", "{case}");
    let got = std::fs::read(&file).unwrap();
    let rest = got.strip_prefix(archive);
    let mut rest = rest.unwrap_or_else(|| panic!("{case}: the archive is not whole"));
    if before > archive.len() {
        let gap;
        (gap, rest) = rest.split_at(before - archive.len());
        assert!(gap.iter().all(|&b| b == 0), "{case}");
    }
    let rest = std::str::from_utf8(rest).unwrap();
    assert!(
        !rest.starts_with('\0') && rest.contains(after),
        "{case}: {rest}"
    );
}

#[test]
fn an_oci_archive_on_a_stream_sent_to_the_null_device_is_not_refused() {
    // No runner reads the null device as a log, so the archive goes there as it is.
    let tmp = tempfile::tempdir().unwrap();
    if small_program(tmp.path()).is_none() {
        return skip_required("no program to pack");
    }
    for (i, path) in STREAMS.into_iter().enumerate() {
        let at = std::process::Stdio::null();
        let out = pack_archive(tmp.path(), path, true, streams_for(i, at));
        assert!(out.status.success(), "{path}: {out:?}");
    }
}

// Whether `/proc/<pid>/wchan` names what a sleeping child waits on. It reads `0` where the
// kernel hides it.
fn wait_channels_show() -> bool {
    let Ok(mut sleep) = Command::new("sleep").arg("10").spawn() else {
        return false;
    };
    let wchan = format!("/proc/{}/wchan", sleep.id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut shows = false;
    while !shows && std::time::Instant::now() < deadline {
        let now = std::fs::read_to_string(&wchan).unwrap_or_default();
        shows = !now.is_empty() && now != "0";
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = sleep.kill();
    let _ = sleep.wait();
    shows
}

#[test]
fn text_before_an_archive_on_stderr_is_written_out_first() {
    verbose_text_comes_before_the_archive("/dev/stderr");
}

#[test]
fn with_2_1_text_on_stderr_before_an_archive_on_stdout_is_written_out_first() {
    // TASK-663: both filters write to the one stream, so the archive waits for both.
    verbose_text_comes_before_the_archive("/dev/stdout");
}

// Pack to `path`, with both streams on one pipe.
fn verbose_text_comes_before_the_archive(path: &str) {
    // The verbose lines wait in the stderr filter, which waits for room on a full pipe, when
    // the archive starts. The archive must wait for the filter to write them out first. The
    // archive may hold a command by chance and be refused, so the check is on its first
    // block, a tar header with no command, which goes out in both outcomes.
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    if !wait_channels_show() {
        return skip_required("/proc/<pid>/wchan names no wait on this host");
    }
    let tmp = tempfile::tempdir().unwrap();
    // Verbose lines name the binary's path, so a long one gives many KiB of text that the
    // filter is still working through when it next takes the lock. With the short path, a
    // pack without the drain still passed: the filter took the lock first.
    let mut long = tmp.path().to_path_buf();
    for _ in 0..14 {
        long.push("d".repeat(200));
    }
    std::fs::create_dir_all(&long).unwrap();
    let binary = long.join("id");
    std::fs::copy(fixture, &binary).unwrap();
    let reference = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--oci-archive", "img.tar"])
        .arg(&binary)
        .env("GITHUB_ACTIONS", "true")
        .output()
        .unwrap();
    assert!(reference.status.success(), "{reference:?}");
    let archive = std::fs::read(tmp.path().join("img.tar")).unwrap();
    let header = &archive[..512];
    assert_eq!(scratchsmith::actions::neutralise(header), header);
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
        .args(["--verbose", "pack", "--oci-archive", path])
        .arg(&binary)
        .env("GITHUB_ACTIONS", "true")
        .stdout(writer.try_clone().unwrap())
        .stderr(writer)
        .spawn()
        .unwrap();
    // Wait until scratchsmith's main thread sleeps for good: on the filter's end with the
    // drain, or, without it, on the lock that the filter holds while it waits for room, or on
    // the full pipe. Only a read here lets it go, so a missing drain shows, and the drain has
    // no time limit while the filter writes. Before the archive, the main thread sleeps only
    // for moments, so two looks apart rule those out.
    let wchan = format!("/proc/{}/wchan", child.id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let waits = |now: &str| now.contains("futex") || now.contains("pipe");
    loop {
        let now = std::fs::read_to_string(&wchan).unwrap_or_default();
        if waits(&now) {
            std::thread::sleep(std::time::Duration::from_millis(20));
            if waits(&std::fs::read_to_string(&wchan).unwrap_or_default()) {
                break;
            }
        }
        if std::time::Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            panic!("scratchsmith's main thread never waited: {now}");
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    let status = child.wait().unwrap();
    let got = &got[filler.len()..];
    let at = got
        .windows(header.len())
        .position(|w| w == header)
        .expect("the archive's first block is not on the stream whole");
    let before = String::from_utf8_lossy(&got[..at]);
    assert!(before.contains("verbose: "), "{before}");
    // About 20 KB here. Over the 64 KiB of the filter's pipe, the main thread waits on that full
    // pipe before the archive, the wait above starts too early, and the test proves nothing.
    assert!(
        before.len() < 32 * 1024,
        "{} bytes of verbose text",
        before.len()
    );
    let after = String::from_utf8_lossy(&got[at..]);
    assert!(
        !after.contains("verbose: "),
        "a verbose line came after the archive started: {after}"
    );
    if scratchsmith::actions::neutralise(&archive) == archive {
        assert!(status.success(), "{after}");
        assert!(got[at..].starts_with(&archive), "the archive differs");
    } else {
        assert_eq!(status.code(), Some(1), "{after}");
    }
}

#[test]
fn a_reader_slower_than_the_filters_wait_still_gets_all_of_stdout() {
    // TASK-655: the filter's pipe takes the whole output, so scratchsmith's own writes end at
    // once, and only the filter waits for this reader. Before, the filter's end waited 5 s for
    // it, then the run exited 0, and the rest of the output was lost.
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("a")).unwrap();
    std::fs::create_dir(tmp.path().join("b")).unwrap();
    let (mut reader, writer, size) = one_page_pipe();
    // About 8 pages of names.
    for i in 0..size / 11 {
        let name = format!("file-{i}-{}", "x".repeat(80));
        std::fs::write(tmp.path().join("b").join(name), b"").unwrap();
    }
    let plain = run(tmp.path(), &["diff", "a", "b"], false);
    assert!(plain.status.success(), "{plain:?}");
    // More than the pipe below holds, and less than the filter's own pipe.
    assert!(
        (4 * size..12 * size).contains(&plain.stdout.len()),
        "{}",
        plain.stdout.len()
    );
    let child = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["diff", "a", "b"])
        .env("GITHUB_ACTIONS", "true")
        .stdin(std::process::Stdio::null())
        .stdout(writer)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Nothing is read for longer than the filter's 5 s wait.
    std::thread::sleep(std::time::Duration::from_secs(8));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut got = Vec::new();
        let _ = reader.read_to_end(&mut got);
        let _ = tx.send(got);
    });
    let Ok(got) = rx.recv_timeout(std::time::Duration::from_secs(60)) else {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        panic!("scratchsmith did not end once its output was read");
    };
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        got == plain.stdout,
        "{} of {} bytes",
        got.len(),
        plain.stdout.len()
    );
}

#[test]
fn a_reader_slower_than_the_filters_wait_still_gets_all_of_a_hooks_output() {
    // TASK-664: the hook's pipe takes its whole output, so the hook ends at once, and only the
    // hook filter waits for this reader. Before, that wait ended after 5 s, the run exited 0,
    // and the rest of the hook's output was lost with no word. The hook runs last, so nothing
    // else on standard error keeps the run waiting.
    use std::io::Read;
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let (mut reader, writer, size) = one_page_pipe();
    let text = "a line of text\n".repeat(8 * size / 15);
    std::fs::write(tmp.path().join("text"), &text).unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npost-pack = [[\"cat\", \"text\"]]\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs"])
        .arg(fixture)
        .env("GITHUB_ACTIONS", "true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(writer)
        .spawn()
        .unwrap();
    // Nothing is read for longer than a 5 s wait, or until a run that did not wait ends.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while std::time::Instant::now() < until && child.try_wait().unwrap().is_none() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut got = String::new();
    reader.read_to_string(&mut got).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "{got}");
    assert!(
        got.ends_with(&text),
        "{} bytes of the hook's {}",
        got.len(),
        text.len()
    );
}

#[test]
fn a_hooks_last_line_that_a_process_it_left_keeps_from_ending_gets_a_warning() {
    // TASK-664: the filter holds `no end` until its line ends, which the silent process prevents
    // for longer than the run waits.
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    // In a file, as scratchsmith prints a hook's command.
    std::fs::write(
        tmp.path().join("hook.sh"),
        "echo whole; printf 'no end'; sleep 60 & echo $! > holder\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"hook.sh\"]]\n",
    )
    .unwrap();
    let start = std::time::Instant::now();
    // Standard error goes to a file, which has no end to wait for.
    let file = tmp.path().join("stderr");
    let status = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs"])
        .arg(fixture)
        .env("GITHUB_ACTIONS", "true")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&file).unwrap())
        .status()
        .unwrap();
    let took = start.elapsed();
    let holder = std::fs::read_to_string(tmp.path().join("holder")).unwrap();
    let killed = Command::new("kill").arg(holder.trim()).status().unwrap();
    assert!(killed.success(), "the process ended before the run");
    let stderr = std::fs::read_to_string(&file).unwrap();
    assert!(status.success(), "{stderr}");
    assert!(took.as_secs() < 40, "{took:?}");
    assert!(stderr.contains("\nwhole\n"), "{stderr}");
    assert!(!stderr.contains("no end"), "{stderr}");
    assert!(
        stderr.contains("warning: the output filter could not write the end of stderr"),
        "{stderr}"
    );
}

#[test]
fn a_process_left_holding_the_stream_cannot_hang_the_end() {
    // TASK-655: a process that `go install` leaves holds only the pipe of the build, which
    // scratchsmith no longer reads. So a silent one costs no wait, and nor does one that keeps
    // writing.
    let tmp = tempfile::tempdir().unwrap();
    let pidfile = tmp.path().join("holder");
    let holders = [
        ("silent", "sleep 60"),
        ("writer", "sh -c 'while :; do echo late; done'"),
    ];
    for (name, holder) in holders {
        let go = format!(
            "case \"$1\" in\n\
             env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\"}}' ;;\n\
             install) {holder} </dev/null & echo $! > '{pid}'; exit 3 ;;\n\
             esac",
            pid = pidfile.display()
        );
        let path = fake_tools(&tmp.path().join(name), &[("go", &go)]);
        let start = std::time::Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(tmp.path())
            .args([
                "pack",
                "go",
                "example.com/hello@v1.0.0",
                "-n",
                "-o",
                "rootfs",
            ])
            .env("PATH", &path)
            .env("GITHUB_ACTIONS", "true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let _ = std::io::Read::read_to_end(&mut err, &mut got);
            got
        });
        let deadline = start + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let took = start.elapsed();
        if let Ok(pid) = std::fs::read_to_string(&pidfile) {
            // A holder that writes is gone already, by SIGPIPE.
            let _ = Command::new("kill")
                .arg(pid.trim())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = std::fs::remove_file(&pidfile);
        }
        let text = String::from_utf8_lossy(&reader.join().unwrap()).into_owned();
        let tail = &text[text.len().saturating_sub(2000)..];
        let status = status.unwrap_or_else(|| panic!("{name}: the end hung: {tail}"));
        assert_eq!(status.code(), Some(1), "{name}: {tail}");
        assert!(text.contains("go install"), "{name}: {tail}");
        assert!(took.as_secs() < 4, "{name}: {took:?}");
    }
}

#[test]
fn a_mask_from_go_install_does_not_reach_the_runner() {
    // TASK-629: `go install` runs a fetched module's build, so its output goes behind a bar, and not
    // through the hook's filter, which keeps a line-start `::add-mask::`.
    let tmp = tempfile::tempdir().unwrap();
    let go = "case \"$1\" in\n\
              env) echo '{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\"}' ;;\n\
              install) echo '::add-mask::out'; echo '::add-mask::err' >&2; exit 3 ;;\n\
              esac";
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "go", "example.com/hello@v1.0.0"])
        .env("PATH", fake_tools(tmp.path(), &[("go", go)]))
        .env("GITHUB_ACTIONS", "true")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let masks: Vec<&str> = stderr.lines().filter(|l| l.contains("add-mask")).collect();
    assert_eq!(
        masks,
        ["  | ::add-mask::out", "  | ::add-mask::err"],
        "{stderr}"
    );
}

// TASK-885: a string of the report can be longer than the line that the filter ends.
#[test]
fn a_json_report_with_a_long_string_stays_whole() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let long = format!("a.com/##[error]{}", "d".repeat(200_000));
    std::fs::write(
        tmp.path().join("info"),
        format!("x: go1.24.7\n\tpath\ta.com/b\n\tmod\ta.com/b\tv1.0.0\n\tdep\t{long}\tv1.0.0\n"),
    )
    .unwrap();
    let go = format!(
        r#"case "$1" in
env) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"amd64","GONOSUMDB":"*"}}' ;;
install) cp '{}' "$GOBIN/b" ;;
version) cat '{}' ;;
esac"#,
        fixture.display(),
        tmp.path().join("info").display()
    );
    let path = fake_tools(tmp.path(), &[("go", &go)]);
    let pack = |actions: &str, stdout: std::process::Stdio| {
        // The report names the directory, so each run gets the same one, not made yet.
        let _ = std::fs::remove_dir_all(tmp.path().join("rootfs"));
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(tmp.path())
            .args(["pack", "go", "a.com/b@v1.0.0", "--packages", "none"])
            .args(["--format", "json", "-n", "-o", "rootfs"])
            .env("PATH", &path)
            .env("GITHUB_ACTIONS", actions)
            .stdout(stdout)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap()
    };
    let reports = ["false", "true"].map(|actions| {
        let out = pack(actions, std::process::Stdio::piped());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            text.contains("##["),
            actions == "false",
            "{actions}: {text:.900}"
        );
        let longest = text.lines().map(str::len).max().unwrap();
        assert!(longest > scratchsmith::actions::LONGEST_LINE, "{longest}");
        let mut report: serde_json::Value = serde_json::from_str(&text).unwrap();
        report["timings"].take();
        report
    });
    assert_eq!(reports[0], reports[1]);
    assert!(reports[0]["warnings"].to_string().contains(&long));
    // A failed write of it fails the run, as one of the filter does.
    let full = std::fs::File::options().write(true).open("/dev/full");
    let out = pack("true", full.unwrap().into());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let error = "error: writing stdout failed: No space left on device";
    assert!(stderr.contains(error), "{stderr}");
}

// TASK-884: clap's own text repeats what was typed.
#[test]
fn a_parse_error_shows_no_workflow_command() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["pack", "x", "--strip=##[error]x"][..],
        &["##[error]x"],
        &["pack", "x", "--##[error]x"],
    ] {
        let plain = run(tmp.path(), args, false);
        let routed = run(tmp.path(), args, true);
        let (before, after) = (plain.stderr, routed.stderr);
        assert_eq!(plain.status.code(), Some(2));
        assert_eq!(routed.status.code(), Some(2));
        assert!(before.windows(3).any(|w| w == b"##["), "{args:?}");
        assert_eq!(after, scratchsmith::actions::neutralise(&before));
    }
    // A failed write of the help still exits 0, with no message.
    let full = std::fs::File::options().write(true).open("/dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("--help")
        .env("GITHUB_ACTIONS", "true")
        .stdout(full.unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty(), "{out:?}");
}

// TASK-888: with too few file descriptors for its pipes, the filter cannot start.
#[test]
fn a_filter_that_cannot_start_gets_a_warning() {
    let lint = |limit: &str| {
        Command::new("sh")
            .args(["-c", &format!("{limit} exec \"$0\" lint \"$0\"")])
            .arg(env!("CARGO_BIN_EXE_scratchsmith"))
            .env("GITHUB_ACTIONS", "true")
            .output()
            .unwrap()
    };
    let warning = "warning: the output filter for GitHub Actions cannot start: ";
    let few = lint("ulimit -n 8;");
    let stderr = String::from_utf8_lossy(&few.stderr);
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    let enough = lint("");
    assert!(enough.stderr.is_empty(), "{enough:?}");
    assert_eq!(few.stdout, enough.stdout);
    assert_eq!(few.status.code(), enough.status.code());
}

// TASK-780: a signal ends the hook, and its last line, which has no line break, still comes out.
#[test]
fn a_signal_still_writes_out_the_last_line_of_a_hook() {
    use std::io::BufRead;
    use std::os::unix::process::ExitStatusExt;
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("hook.sh"),
        "trap 'printf \"the last words\"; exit 1' TERM\necho started\nwhile :; do :; done\n",
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("s.toml"),
        "[hooks]\npre-pack = [[\"sh\", \"hook.sh\"]]\n",
    )
    .unwrap();
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .args(["pack", "--config", "s.toml", "-n", "-o", "rootfs", "app"])
        .env("GITHUB_ACTIONS", "true")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(pack.stderr.take().unwrap());
    let mut line = String::new();
    while line != "started\n" {
        line.clear();
        assert!(stderr.read_line(&mut line).unwrap() > 0, "it never started");
    }
    let pid = pack.id().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).unwrap();
    assert_eq!(pack.wait().unwrap().signal(), Some(libc::SIGTERM));
    assert_eq!(rest, "the last words");
}

// TASK-654: a process that a hook leaves behind still holds the pipe of the hook's filter, so before
// an archive on that stream the filter never ends. A silent holder gets one warning and the
// archive. A holder that writes while the archive goes out fails the pack.
#[test]
fn a_process_a_hook_leaves_on_stderr_gets_a_warning_or_fails_the_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(program) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let config = "[hooks]\npre-pack = [[\"sh\", \"hook.sh\"]]\n";
    std::fs::write(tmp.path().join("s.toml"), config).unwrap();
    let file = tmp.path().join("stderr");
    let pack = |holder: &str, archive: &str, piped: bool| {
        let hook = format!("{holder} </dev/null &\necho $! > holder\n");
        std::fs::write(tmp.path().join("hook.sh"), hook).unwrap();
        // A file gets the exact archive, and a pipe only one that the filter would not change.
        let stderr = if piped {
            std::process::Stdio::piped()
        } else {
            std::fs::File::create(&file).unwrap().into()
        };
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(tmp.path())
            .args(["pack", "--config", "s.toml", "--oci-archive", archive])
            .arg(&program)
            .env("GITHUB_ACTIONS", "true")
            .stdout(std::process::Stdio::null())
            .stderr(stderr)
            .output()
            .unwrap();
        let pid = std::fs::read_to_string(tmp.path().join("holder")).unwrap();
        let _ = Command::new("kill").arg(pid.trim()).output();
        let said = if piped {
            out.stderr
        } else {
            std::fs::read(&file).unwrap()
        };
        (out.status.code(), said)
    };
    let (code, said) = pack(":", "ref.tar", false);
    assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&said));
    let archive = std::fs::read(tmp.path().join("ref.tar")).unwrap();
    let rewritten = scratchsmith::actions::neutralise(&archive) != archive;
    let writer = "sh -c 'while :; do echo late; done'";
    for (holder, piped) in [
        ("sleep 60", false),
        ("sleep 60", true),
        (writer, false),
        (writer, true),
    ] {
        let (code, said) = pack(holder, "/dev/stderr", piped);
        let refused = piped && rewritten;
        let whole = said.windows(archive.len()).any(|w| w == archive);
        let text = String::from_utf8_lossy(&said);
        let warning = "warning: before the archive, the output filter got text from a process";
        assert_eq!(text.matches(warning).count(), 1, "{holder}: {text}");
        // Whether a write lands inside the archive depends on the scheduler: on one CPU the archive
        // often goes out whole between two of them (TASK-665).
        if code == Some(0) || (holder != writer && !refused) {
            assert_eq!((code, whole), (Some(0), true), "{holder}: {text}");
        } else {
            let command = "the runner would read as a workflow command";
            let broken = "wrote to the stream while scratchsmith wrote the archive there";
            assert_eq!(code, Some(1), "{holder}: {text}");
            let said_why =
                (holder == writer && text.contains(broken)) || (refused && text.contains(command));
            assert!(said_why, "{holder}: {text}");
        }
    }
}
