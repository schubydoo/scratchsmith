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
/// knows what the step was for.
pub fn run_streaming(
    command: &mut Command,
    what: &str,
    hint: &str,
    limit: Duration,
) -> Result<ExitStatus> {
    let stderr = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .context("duplicating stderr")?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stderr))
        .stderr(Stdio::inherit())
        .process_group(0);
    // Its own group keeps a terminal's Ctrl-C from reaching the step, so the kernel stops it
    // when scratchsmith ends instead, however it ends. The signal is sent when the thread that
    // spawned the child exits, so this must run on a thread that waits for the child, as the
    // loop below does. It reaches the direct child only: what that child started runs on.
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
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{what} not found, or its #! interpreter is missing; {hint}")
        }
        Err(e) => return Err(e).with_context(|| format!("running {what}")),
    };
    // A limit past what `Instant` can hold (a huge `timeout-secs`) means no deadline.
    let deadline = Instant::now().checked_add(limit);
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {what}"))?
        {
            return Ok(status);
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            // The group id is the child's pid (`process_group(0)`). A group already gone is fine.
            if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = child.wait();
            bail!(
                "{what} did not finish within {}, so scratchsmith stopped it and every process \
                 it started",
                limit_text(limit)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn limit_text(limit: Duration) -> String {
    let secs = limit.as_secs();
    match (secs / 60, secs % 60) {
        (1, 0) => "1 minute".into(),
        (m, 0) if m > 0 => format!("{m} minutes"),
        _ if secs == 1 => "1 second".into(),
        _ => format!("{secs} seconds"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_too_large_for_a_deadline_runs_with_none() {
        let ok = run_streaming(&mut Command::new("true"), "true", "", Duration::MAX);
        assert!(ok.unwrap().success());
    }

    #[test]
    fn returns_the_exit_status() {
        let ok = run_streaming(
            Command::new("true").arg("x"),
            "true",
            "",
            Duration::from_secs(30),
        );
        assert!(ok.unwrap().success());
        let fail = run_streaming(
            &mut Command::new("false"),
            "false",
            "",
            Duration::from_secs(30),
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
        // A killed process may linger as a zombie of init for a moment, so poll its state.
        let gone = || {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map(|s| s.split(") ").nth(1).is_some_and(|f| f.starts_with('Z')))
                .unwrap_or(true)
        };
        let until = Instant::now() + Duration::from_secs(10);
        while !gone() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone(), "the grandchild {pid} is still running");
    }

    #[test]
    fn limit_text_reads_naturally() {
        assert_eq!(limit_text(Duration::from_secs(30 * 60)), "30 minutes");
        assert_eq!(limit_text(Duration::from_secs(60)), "1 minute");
        assert_eq!(limit_text(Duration::from_secs(1)), "1 second");
        assert_eq!(limit_text(Duration::from_secs(90)), "90 seconds");
    }
}
