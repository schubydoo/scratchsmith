//! Runs of dpkg-query, rpm and rpmdb with limits. The database of a `--sysroot` root can come from
//! anywhere, so a tool that reads its private copy gets a time limit and a memory limit, and ends
//! with scratchsmith. The host's own database is read with neither: a SIGKILL there can leave
//! stale Berkeley DB locks (see `crate::rpm`), and in a private copy those harm nobody.

use anyhow::{anyhow, bail, Context, Result};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// For a whole lookup, however many files it asks about. With 9,000 rpm packages, or dpkg packages
/// that list 3 million files, one took under 5 seconds.
const LIMIT: Duration = Duration::from_mins(5);

/// The most writable memory of one tool. rpm stays below 10 MB with 9,000 packages, and up to
/// 8 of them run at once. dpkg-query, which runs alone, holds the whole file list: 600 MB for
/// 3 million files.
const RPM_MEMORY: u64 = 256 << 20;
const DPKG_MEMORY: u64 = 2 << 30;

/// The most output of one run, far above the names of every package of a distribution.
const MAX_OUTPUT: u64 = 32 << 20;

/// When a lookup has to end.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    at: Instant,
    limit: Duration,
}

impl Deadline {
    pub(crate) fn start() -> Self {
        Self::after(limit())
    }

    pub(crate) fn after(limit: Duration) -> Self {
        Deadline {
            at: Instant::now() + limit,
            limit,
        }
    }

    pub(crate) fn passed(self) -> bool {
        Instant::now() >= self.at
    }

    /// Why a tool is stopped at the deadline.
    pub(crate) fn error(self) -> anyhow::Error {
        anyhow!(
            "the lookup did not finish within {}",
            crate::proc::limit_text(self.limit)
        )
    }
}

fn limit() -> Duration {
    #[cfg(test)]
    if let Some(ms) = std::env::var_os("SCRATCHSMITH_TEST_LOOKUP_MS") {
        return Duration::from_millis(ms.to_str().unwrap().parse().unwrap());
    }
    LIMIT
}

/// Where the tools read a database: the host's `/`, or a private copy with a deadline.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Source<'a> {
    pub(crate) root: &'a Path,
    pub(crate) deadline: Option<Deadline>,
}

impl Source<'static> {
    pub(crate) fn host() -> Self {
        Source {
            root: Path::new("/"),
            deadline: None,
        }
    }
}

/// Put `command` in a group of its own that ends with scratchsmith, and cap its memory.
pub(crate) fn confine(command: &mut Command) {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    use std::os::unix::process::CommandExt;
    crate::proc::own_group(command);
    let memory = if command.get_program() == "dpkg-query" {
        DPKG_MEMORY
    } else {
        RPM_MEMORY
    };
    let capped = |resource, most: u64| {
        let now = getrlimit(resource);
        let cap = |old: Option<u64>| Some(old.map_or(most, |old| old.min(most)));
        let new = Rlimit {
            current: cap(now.current),
            maximum: cap(now.maximum),
        };
        (resource, new)
    };
    // A tool that runs out of memory aborts, and the core file would be the size of that memory.
    let limits = [capped(Resource::Data, memory), capped(Resource::Core, 0)];
    // SAFETY: the closure runs in the child between fork and exec, and makes only raw system
    // calls (setrlimit), which allocate nothing and take no lock.
    unsafe {
        command.pre_exec(move || {
            for (resource, limit) in limits {
                // Without it, the time limit still holds.
                let _ = setrlimit(resource, limit);
            }
            Ok(())
        });
    }
}

/// `command`'s output, as `Command::output` gives it. With a `deadline`, a run past it, or one that
/// prints more than `MAX_OUTPUT`, is stopped and is an error.
pub(crate) fn output(command: &mut Command, deadline: Option<Deadline>) -> Result<Output> {
    let tool = command.get_program().to_string_lossy().into_owned();
    match deadline {
        None => command.output().with_context(|| format!("running {tool}")),
        Some(deadline) => run(command, &tool, None, deadline).map(|(out, _)| out),
    }
}

/// [`output`] with a deadline for a command that reads `input`. The inner `Result` is that of the
/// write to it.
pub(crate) fn feed(
    command: &mut Command,
    tool: &str,
    input: &[u8],
    deadline: Deadline,
) -> Result<(Output, std::io::Result<()>)> {
    run(command, tool, Some(input.to_vec()), deadline)
}

fn run(
    command: &mut Command,
    tool: &str,
    input: Option<Vec<u8>>,
    deadline: Deadline,
) -> Result<(Output, std::io::Result<()>)> {
    let late = || anyhow!("{tool} was stopped, because {}", deadline.error());
    if deadline.passed() {
        return Err(late());
    }
    confine(command);
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child =
        crate::proc::spawn_watched(command).with_context(|| format!("running {tool}"))?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    // Closing the pipe at the cap ends a tool that is still writing.
    let printed = on_thread(move || {
        let mut text = Vec::new();
        let read = stdout.map(|pipe| pipe.take(MAX_OUTPUT + 1).read_to_end(&mut text));
        read.transpose().map(|_| text)
    });
    let said = on_thread(move || {
        stderr.map_or_else(Vec::new, |pipe| {
            crate::proc::read_tail(pipe, crate::proc::STDERR_KEPT)
        })
    });
    let fed = on_thread(move || match (stdin, input) {
        (Some(mut stdin), Some(input)) => stdin.write_all(&input),
        _ => Ok(()),
    });
    let left = deadline.at.saturating_duration_since(Instant::now());
    let Some(status) = crate::proc::wait_within(&mut child, tool, left)? else {
        return Err(late());
    };
    // The pipes close as the tool exits, unless a process that it left behind holds them.
    let held = |_| anyhow!("{tool} exited, but a process it left behind still held its pipes open");
    let stdout = printed
        .recv_timeout(crate::proc::GRACE)
        .map_err(held)?
        .with_context(|| format!("reading the output of {tool}"))?;
    if stdout.len() as u64 > MAX_OUTPUT {
        bail!(
            "{tool} printed more than {} MiB, so it was stopped",
            MAX_OUTPUT >> 20
        );
    }
    let stderr = said.recv_timeout(crate::proc::GRACE).map_err(held)?;
    let fed = fed.recv_timeout(crate::proc::GRACE).map_err(held)?;
    let out = Output {
        status,
        stdout,
        stderr,
    };
    Ok((out, fed))
}

// `work`'s result, from a thread that the caller can stop waiting for.
fn on_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> std::sync::mpsc::Receiver<T> {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    result
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::ended;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn soon() -> Deadline {
        Deadline::after(Duration::from_millis(500))
    }

    // The tool and what it started, which both would run on, are gone at the deadline. After it,
    // no tool starts.
    #[test]
    fn a_run_past_the_deadline_is_stopped_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pids = dir.path().join("pids");
        let script = "/bin/sleep 60 & echo $$ $! > \"$PIDS\"; echo row; wait";
        let deadline = Some(soon());
        let started = Instant::now();
        let err = output(sh(script).env("PIDS", &pids), deadline).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(
            err.to_string(),
            "/bin/sh was stopped, because the lookup did not finish within 0 seconds"
        );
        for pid in std::fs::read_to_string(&pids).unwrap().split_whitespace() {
            assert!(ended(pid.parse().unwrap()), "{pid} runs on");
        }
        std::fs::remove_file(&pids).unwrap();
        output(sh(script).env("PIDS", &pids), deadline).unwrap_err();
        assert!(!pids.exists(), "a tool started after the deadline");
        // A tool that does not read its input cannot hold the pack either.
        let input = vec![0; 1 << 20];
        let err = feed(&mut sh("exec /bin/sleep 60"), "it", &input, soon()).unwrap_err();
        assert!(err.to_string().starts_with("it was stopped"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(40));
    }

    #[test]
    fn a_run_in_time_gives_its_output_and_status() {
        let limit = Deadline::after(Duration::from_mins(1));
        let out = output(&mut sh("echo row; echo why >&2; exit 3"), Some(limit)).unwrap();
        assert_eq!(
            (&out.stdout[..], &out.stderr[..]),
            (&b"row\n"[..], &b"why\n"[..])
        );
        assert_eq!(out.status.code(), Some(3));
        let (out, fed) = feed(&mut sh("/bin/cat"), "cat", b"headers", limit).unwrap();
        assert_eq!(out.stdout, b"headers");
        fed.unwrap();
        let err = output(&mut sh("exec /usr/bin/yes"), Some(limit)).unwrap_err();
        assert!(
            err.to_string().contains("printed more than 32 MiB"),
            "{err}"
        );
    }

    // Only a run with a deadline is in a group of its own and has the limits. One on the host's own
    // database runs as before.
    #[test]
    fn only_a_run_with_a_deadline_is_confined() {
        let script = "ulimit -d; ulimit -c; read -r _ _ _ _ group _ < /proc/$$/stat; \
                      [ \"$group\" = $$ ] && echo own || echo shared";
        let told = |deadline| {
            let out = output(&mut sh(script), deadline).unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let confined = told(Some(Deadline::after(Duration::from_mins(1))));
        assert_eq!(confined, format!("{}\n0\nown\n", RPM_MEMORY >> 10));
        let plain = sh(script).output().unwrap();
        let plain = String::from_utf8(plain.stdout).unwrap();
        assert_eq!(told(None), plain);
        assert!(
            plain.ends_with("\nshared\n") && plain != confined,
            "{plain}"
        );
    }

    #[test]
    fn the_limits_are_pinned() {
        assert_eq!(LIMIT, Duration::from_mins(5));
        assert_eq!((RPM_MEMORY, DPKG_MEMORY), (256 << 20, 2 << 30));
    }
}
