//! Run a long external step, such as `go install`, with a time limit. Its output streams to
//! scratchsmith's stderr as it runs, so stdout stays the report. The step runs in a process
//! group of its own, so the limit stops it and every process it started.

use anyhow::{bail, Context, Result};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Run `command` until it exits or `limit` passes. `what` names it in messages, and `hint` says
/// how to get the program when it is not installed. A run past the limit is an error, after
/// its whole process group is killed. A non-zero exit is returned, not an error: the caller
/// knows what the step was for. A `hook` is the user's own command: in GitHub Actions its output
/// passes the hook filter, which keeps `::add-mask::` (TASK-432). Any other step's output passes
/// scratchsmith's own filter.
pub fn run_streaming(
    command: &mut Command,
    what: &str,
    hint: &str,
    limit: Duration,
    hook: bool,
) -> Result<ExitStatus> {
    let hook_output = match hook {
        true => crate::actions::hook_output().context("making a pipe for the hook's output")?,
        false => None,
    };
    match &hook_output {
        Some(pipe) => {
            let (out, err) = pipe.stdio().context("duplicating the hook's pipe")?;
            command.stdout(out).stderr(err);
        }
        None => {
            let stderr = std::io::stderr()
                .as_fd()
                .try_clone_to_owned()
                .context("duplicating stderr")?;
            command.stdout(Stdio::from(stderr)).stderr(Stdio::inherit());
        }
    }
    command.stdin(Stdio::null());
    own_group(command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{what} not found, or its #! interpreter is missing; {hint}")
        }
        Err(e) => return Err(e).with_context(|| format!("running {what}")),
    };
    // The command keeps its copies of the pipe, and the filter would wait for them to close.
    if let Some(pipe) = hook_output {
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let status = wait(&mut child, what, limit);
        pipe.finish();
        return status;
    }
    wait(&mut child, what, limit)
}

/// Start `command`'s child in a process group of its own, so `wait_within` can stop it and every
/// process in that group.
pub(crate) fn own_group(command: &mut Command) {
    command.process_group(0);
    // Its own group keeps a terminal's Ctrl-C from reaching the child, so the kernel stops it
    // when scratchsmith ends instead.
    dies_with_scratchsmith(command);
}

/// Have the kernel kill `command`'s child when scratchsmith ends, however it ends.
pub(crate) fn dies_with_scratchsmith(command: &mut Command) {
    // The signal is sent when the thread that spawned the child exits, so the thread that
    // spawns the child must also wait for it, for example with `wait_within`. It reaches the
    // direct child only: what that child started runs on.
    let parent = rustix::process::getpid();
    // SAFETY: the closure runs in the child between fork and exec, and makes only two raw
    // system calls (prctl and getppid), which allocate nothing and take no lock.
    unsafe {
        command.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
            // A parent that ended before the call above left the child to init, and no signal
            // will come: stop now rather than run on unwatched.
            if rustix::process::getppid() != Some(parent) {
                return Err(std::io::Error::other(
                    "scratchsmith exited before the step started",
                ));
            }
            Ok(())
        });
    }
}

fn wait(child: &mut std::process::Child, what: &str, limit: Duration) -> Result<ExitStatus> {
    match wait_within(child, what, limit)? {
        Some(status) => Ok(status),
        None => bail!(
            "{what} did not finish within {}, so scratchsmith stopped it and every process it \
             started",
            limit_text(limit)
        ),
    }
}

/// Wait for `child` to exit, or for `limit` to pass. Past it, kill the child's process group and
/// the child, and return `None`.
pub(crate) fn wait_within(
    child: &mut std::process::Child,
    what: &str,
    limit: Duration,
) -> Result<Option<ExitStatus>> {
    // A limit past what `Instant` can hold (a huge `timeout-secs`) means no deadline.
    let deadline = Instant::now().checked_add(limit);
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {what}"))?
        {
            return Ok(Some(status));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            // After `own_group` the group id is the child's pid. A child without its own group
            // has no group of that id, so only the direct kill reaches it. A group already gone
            // is fine.
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Kill the process group that `own_group` gave `child`: its id is the child's pid. Call it
/// only while `child` is unreaped, a zombie included. After the reap that pid is free, and the
/// kernel can give it to another process group. A group already gone is fine.
pub(crate) fn kill_group(child: &std::process::Child) {
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

pub(crate) fn limit_text(limit: Duration) -> String {
    let secs = limit.as_secs();
    match (secs / 60, secs % 60) {
        (1, 0) => "1 minute".into(),
        (m, 0) if m > 0 => format!("{m} minutes"),
        _ if secs == 1 => "1 second".into(),
        _ => format!("{secs} seconds"),
    }
}

/// How much of a child's stderr scratchsmith returns: the last 64 KiB. While it reads, it holds
/// about twice that per pipe. A tool, or a packed binary in a smoke run, can print without end,
/// and only the tail is quoted.
pub(crate) const STDERR_KEPT: usize = 64 * 1024;

/// Read `pipe` to its end, keeping only its last `max` bytes.
pub(crate) fn read_tail(mut pipe: impl std::io::Read, max: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                kept.extend_from_slice(&chunk[..n]);
                // Trim in steps, so a long stream is not shifted on every read.
                if kept.len() > max.saturating_mul(2) {
                    kept.drain(..kept.len() - max);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    if kept.len() > max {
        kept.drain(..kept.len() - max);
    }
    kept
}

/// The most lines of a child's output that an error quotes, and the most bytes of each.
pub(crate) const QUOTED_LINES: usize = 20;
const QUOTED_LINE_MAX: usize = 512;

/// What a child tool wrote, for an error line, after a `:`. Its words come from the tool, or
/// through it from a registry, an image or a packed binary, so each line is escaped when it
/// holds a character that breaks or reorders a line, and cut at a fixed length. One line
/// stays on the error's own line. More go on lines of their own, each behind `  | `, so none
/// can pass for a line of scratchsmith's own or start with `::`, and only the last `lines`
/// of them are kept.
pub(crate) fn quote_output(raw: &[u8], lines: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let all: Vec<&str> = text.trim().lines().collect();
    let kept = &all[all.len().saturating_sub(lines)..];
    let shown: Vec<String> = kept.iter().map(|line| quote_line(line)).collect();
    match shown.as_slice() {
        [] => " (no messages)".to_string(),
        [one] if all.len() == 1 => format!(" {one}"),
        _ => {
            let mut out = String::new();
            if all.len() > kept.len() {
                out.push_str(&format!(
                    "\n  | …({} earlier lines)",
                    all.len() - kept.len()
                ));
            }
            for line in shown {
                out.push_str("\n  | ");
                out.push_str(&line);
            }
            out
        }
    }
}

fn quote_line(line: &str) -> String {
    let mut end = line.len().min(QUOTED_LINE_MAX);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let shown = crate::resolver::escape_if_line_breaking(&line[..end]).into_owned();
    match line.len() - end {
        0 => shown,
        cut => format!("{shown}…(+{cut} bytes)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // TASK-427: the kept stderr is 64 KiB.
    #[test]
    fn stderr_kept_is_64_kib() {
        assert_eq!(STDERR_KEPT, 1 << 16);
    }

    // A reader that gives each of its reads in turn: bytes, or an error of that kind.
    struct Reads(std::collections::VecDeque<std::result::Result<Vec<u8>, std::io::ErrorKind>>);

    impl std::io::Read for Reads {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                None => Ok(0),
                Some(Err(kind)) => Err(kind.into()),
                Some(Ok(bytes)) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
            }
        }
    }

    // TASK-427 (criterion 1): read_tail keeps exactly the last `max` bytes at twice `max` and
    // one byte past it, and with a `max` of 0 keeps nothing.
    #[test]
    fn read_tail_keeps_exactly_the_last_max_bytes() {
        let max = 100;
        for len in [max, 2 * max, 2 * max + 1, 3 * max + 7] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let reads = data.chunks(30).map(|c| Ok(c.to_vec())).collect();
            assert_eq!(
                read_tail(Reads(reads), max),
                data[len - max..],
                "{len} bytes"
            );
        }
        assert!(read_tail(&b"some output"[..], 0).is_empty());
    }

    // TASK-427: a read cut short by a signal is tried again, and any other error ends the
    // stream with what was read before it.
    #[test]
    fn read_tail_retries_an_interrupted_read_only() {
        use std::io::ErrorKind;
        let reads = |kind| Reads([Ok(b"a".to_vec()), Err(kind), Ok(b"b".to_vec())].into());
        assert_eq!(read_tail(reads(ErrorKind::Interrupted), 10), b"ab");
        assert_eq!(read_tail(reads(ErrorKind::Other), 10), b"a");
    }

    // TASK-427: one line in all stays on the error's line, and one kept line out of more goes
    // on a line of its own after the count of the earlier ones.
    #[test]
    fn quote_output_keeps_one_line_inline_only_when_it_is_all() {
        assert_eq!(quote_output(b"only", 1), " only");
        assert_eq!(
            quote_output(b"first\nlast", 1),
            "\n  | …(1 earlier lines)\n  | last"
        );
    }

    // TASK-427 (criterion 2): a line cut at QUOTED_LINE_MAX inside a multi-byte character ends
    // before that character.
    #[test]
    fn quote_line_cuts_before_a_character_across_the_limit() {
        let line = format!("{}é and more", "a".repeat(QUOTED_LINE_MAX - 1));
        let cut = line.len() - (QUOTED_LINE_MAX - 1);
        assert_eq!(
            quote_line(&line),
            format!("{}…(+{cut} bytes)", "a".repeat(QUOTED_LINE_MAX - 1))
        );
    }

    #[test]
    fn a_limit_too_large_for_a_deadline_runs_with_none() {
        let ok = run_streaming(&mut Command::new("true"), "true", "", Duration::MAX, false);
        assert!(ok.unwrap().success());
    }

    #[test]
    fn returns_the_exit_status() {
        let ok = run_streaming(
            Command::new("true").arg("x"),
            "true",
            "",
            Duration::from_secs(30),
            false,
        );
        assert!(ok.unwrap().success());
        let fail = run_streaming(
            &mut Command::new("false"),
            "false",
            "",
            Duration::from_secs(30),
            false,
        );
        assert_eq!(fail.unwrap().code(), Some(1));
    }

    #[test]
    fn a_missing_program_names_it_and_the_hint() {
        let err = run_streaming(
            &mut Command::new("scratchsmith-no-such-program"),
            "the tool",
            "install it",
            Duration::from_secs(5),
            false,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the tool not found, or its #! interpreter is missing; install it"
        );
    }

    #[test]
    fn the_limit_kills_the_whole_group() {
        // The shell starts a grandchild that would outlive a kill of the shell alone. It writes
        // its pid first, so the test can check that it is gone.
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let started = Instant::now();
        let err = run_streaming(
            Command::new("sh").args(["-c", &script]),
            "the step",
            "",
            Duration::from_secs(1),
            false,
        )
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(
            err.to_string(),
            "the step did not finish within 1 second, so scratchsmith stopped it and every \
             process it started"
        );
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            crate::test_support::ended(pid),
            "the grandchild {pid} is still running"
        );
    }

    #[test]
    fn limit_text_reads_naturally() {
        assert_eq!(limit_text(Duration::from_secs(30 * 60)), "30 minutes");
        assert_eq!(limit_text(Duration::from_secs(60)), "1 minute");
        assert_eq!(limit_text(Duration::from_secs(1)), "1 second");
        assert_eq!(limit_text(Duration::from_secs(90)), "90 seconds");
    }
    #[test]
    fn quoted_output_cannot_forge_a_line_and_is_bounded() {
        // TASK-333, TASK-354, TASK-378 (F20, F58, F82): a child's stderr in an error line.
        assert_eq!(quote_output(b"  one line\n", 10), " one line");
        assert_eq!(quote_output(b"", 10), " (no messages)");
        // Each line stays on its own line behind a prefix, and one that hides a CR, an
        // escape or a bidi override is escaped whole.
        let got = quote_output(
            b"error: a\n::error::forged\nx\ry\x1b[2J\n\xe2\x80\xaedone",
            10,
        );
        assert_eq!(
            got,
            "\n  | error: a\n  | ::error::forged\n  | x\\ry\\u{1b}[2J\n  | \\u{202e}done"
        );
        for line in got.lines().skip(1) {
            assert!(line.starts_with("  | "), "{line}");
        }
        // Only the last lines, and a long line is cut.
        let many: String = (1..=30).map(|i| format!("line {i}\n")).collect();
        let got = quote_output(many.as_bytes(), 3);
        assert_eq!(
            got,
            "\n  | …(27 earlier lines)\n  | line 28\n  | line 29\n  | line 30"
        );
        let long = "é".repeat(600);
        let got = quote_output(long.as_bytes(), 3);
        assert!(got.len() < 600, "{}", got.len());
        assert!(got.ends_with("…(+688 bytes)"), "{got}");
    }

    #[test]
    fn read_tail_keeps_the_last_bytes() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(read_tail(&data[..], 1000), data[data.len() - 1000..]);
        assert_eq!(read_tail(&data[..10], 1000), data[..10]);
    }
}
