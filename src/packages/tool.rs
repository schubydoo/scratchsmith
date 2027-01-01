//! Runs of dpkg-query, rpm and rpmdb for a lookup. The database of a `--sysroot` root can come
//! from anywhere, so a tool that reads its private copy, or imports its headers, gets a time limit
//! and a memory limit, writes only in its private directory if `--packages-confine` asks for that
//! (`crate::confine`), and ends with scratchsmith. The host's own database has no such limit, and
//! its `rpm` and `dpkg-query` get no SIGKILL: one can leave stale Berkeley DB locks (see
//! `crate::rpm`). In a private directory those harm nobody.

use super::PackagesConfine;
use crate::rpm::{until_sent, Unsent};
use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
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

/// How much of its messages a run with a deadline returns: the last of them. dpkg-query prints a
/// line for each path that no package owns, and `packages::said_no` needs every one. The arguments
/// of one exec (3 MiB at most, `proc::exec_args_budget`) make under 16 MiB of them, and dpkg prints
/// its warnings first. So a longer text loses only warnings, and is not refused.
fn messages_kept(program: &str) -> usize {
    if program == "dpkg-query" {
        32 << 20
    } else {
        crate::proc::STDERR_KEPT
    }
}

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
        let limit = crate::proc::limit_text(self.limit);
        PastLimit(format!("the lookup did not finish within {limit}")).into()
    }
}

/// A run or its output went past a limit of this module.
#[derive(Debug)]
pub(crate) struct PastLimit(pub(crate) String);

impl std::fmt::Display for PastLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PastLimit {}

/// The way out of a lookup past a limit, to end its error with. The import of the records needs
/// none: `pack` adds one of its own to that error.
pub(crate) const WAY_OUT: &str = ". To pack without the lookup, use --packages none";

/// The memory limit that a tool got from this module, if any.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cap(Option<u64>);

impl Cap {
    /// That of `child`, a run of `program` with this `deadline` that is not reaped yet. Read from
    /// the child, because the system can refuse the limit, and the user's own can be lower.
    pub(crate) fn of(child: &Child, program: &str, deadline: Option<Deadline>) -> Self {
        let most = memory(program);
        Cap(deadline
            .and_then(|_| data_limit(child))
            .filter(|limit| *limit == most))
    }
}

// The limit on the writable memory of `child`, exited or not.
fn data_limit(child: &Child) -> Option<u64> {
    let pid = libc::pid_t::try_from(child.id()).ok()?;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: with no new limit, the call only writes the present one to `limit`.
    let read = unsafe { libc::prlimit(pid, libc::RLIMIT_DATA, std::ptr::null(), &raw mut limit) };
    (read == 0).then_some(limit.rlim_cur)
}

/// `status` of a failed tool, with its memory limit if it had one. Only a hint: a tool can fail for
/// any other reason too.
pub(crate) fn ended(status: ExitStatus, cap: Cap) -> String {
    match cap.0 {
        None => status.to_string(),
        Some(most) => format!(
            "{status}, with its memory limited to {} MiB by scratchsmith",
            most >> 20
        ),
    }
}

/// What a finished tool gave.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    cap: Cap,
}

impl Ran {
    pub(crate) fn ended(&self) -> String {
        ended(self.status, self.cap)
    }

    /// The messages for an error. With a `deadline`, only the last `STDERR_KEPT` bytes count, however
    /// many the run returned.
    pub(crate) fn quoted(&self, deadline: Option<Deadline>) -> String {
        let kept = deadline.map_or(usize::MAX, |_| crate::proc::STDERR_KEPT);
        let from = self.stderr.len().saturating_sub(kept);
        crate::proc::quote_output(&self.stderr[from..], crate::proc::QUOTED_LINES)
    }
}

fn memory(program: &str) -> u64 {
    if program == "dpkg-query" {
        DPKG_MEMORY
    } else {
        RPM_MEMORY
    }
}

fn limit() -> Duration {
    #[cfg(test)]
    if let Some(ms) = std::env::var_os("SCRATCHSMITH_TEST_LOOKUP_MS") {
        return Duration::from_millis(ms.to_str().unwrap().parse().unwrap());
    }
    LIMIT
}

/// Where the tools read or make a database: the host's `/`, or a private directory. That one has a
/// deadline if what they read comes from a `--sysroot` root.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Source<'a> {
    pub(crate) root: &'a Path,
    pub(crate) deadline: Option<Deadline>,
    /// With a deadline, the tools write only in `root` ([`limits_writes`]).
    pub(crate) confined: bool,
}

impl Source<'static> {
    pub(crate) fn host() -> Self {
        Source {
            root: Path::new("/"),
            deadline: None,
            confined: false,
        }
    }
}

/// Whether the tools on a private copy get the write limit that `mode` asks for. If this host cannot
/// give it, `auto` warns and `on` fails.
pub(crate) fn limits_writes(mode: PackagesConfine) -> Result<bool> {
    if mode == PackagesConfine::Off {
        return Ok(false);
    }
    // A library that the user preloads into each program, such as that of fakeroot or faketime, can
    // need a connection or a file of its own, and ends the tool without it.
    let preloads = std::env::var_os("LD_PRELOAD").is_some_and(|libraries| !libraries.is_empty());
    let why = if preloads {
        "LD_PRELOAD is set, and the library that it names can need more".to_string()
    } else {
        match crate::confine::probe() {
            Ok(()) => return Ok(true),
            Err(why) => format!("{why:#}"),
        }
    };
    if mode == PackagesConfine::On {
        bail!(
            "--packages-confine on cannot limit where the package tools write: {why}. To run them \
             without that limit, use --packages-confine off"
        );
    }
    crate::stderr::once(format_args!(
        "warning: --packages-confine auto does not limit where the package tools write: {why}"
    ));
    Ok(false)
}

/// Put `command` in a group of its own that ends with scratchsmith, cap its memory, and let it write
/// only in the private directory of `from` if that is confined.
pub(crate) fn confine(command: &mut Command, from: Source) -> Result<()> {
    crate::proc::own_group(command);
    cap_memory(command);
    if from.confined {
        write_only_in(command, from.root)?;
    }
    Ok(())
}

fn write_only_in(command: &mut Command, root: &Path) -> Result<()> {
    // It can read everything. rpm's macros can name a file at any path, and so can a tool that is a
    // script or is installed outside /usr. A macro file that rpm cannot read gives no error, only
    // another answer, such as another place of the database.
    let read = Path::new("/");
    crate::confine::confine(command, &[read], &[], &[root, Path::new("/dev/null")])?;
    // SQLite, and a tool that is a shell script, can need a temporary file.
    command.env("TMPDIR", root).env_remove("SQLITE_TMPDIR");
    Ok(())
}

fn cap_memory(command: &mut Command) {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    use std::os::unix::process::CommandExt;
    let memory = memory(&command.get_program().to_string_lossy());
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

/// The output of `command`, which reads the database in `from`, as `Command::output` gives it. With a
/// deadline, a run past it, or one that prints more than `MAX_OUTPUT`, is stopped and is an error.
pub(crate) fn output(command: &mut Command, from: Source) -> Result<Ran> {
    let tool = command.get_program().to_string_lossy().into_owned();
    match from.deadline {
        None => {
            let out = command.output();
            let out = out.with_context(|| format!("running {tool}"))?;
            Ok(Ran {
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
                cap: Cap(None),
            })
        }
        Some(_) => match run(command, &tool, None, from) {
            Err(e) if e.is::<PastLimit>() => bail!("{e:#}{WAY_OUT}"),
            ran => ran.map(|(out, _)| out),
        },
    }
}

/// Run a command that reads `input` and works in a private directory, the root of `to`: it ends with
/// scratchsmith, and only a deadline gives it the limits of [`output`]. The inner `Result` is that of
/// the write to it.
pub(crate) fn feed(
    command: &mut Command,
    tool: &str,
    input: &[u8],
    to: Source,
) -> Result<(Ran, std::io::Result<()>)> {
    run(command, tool, Some(input.to_vec()), to)
}

fn run(
    command: &mut Command,
    tool: &str,
    input: Option<Vec<u8>>,
    from: Source,
) -> Result<(Ran, std::io::Result<()>)> {
    let deadline = from.deadline;
    let late = |deadline: Deadline| -> anyhow::Error {
        PastLimit(format!("{tool} was stopped, because {}", deadline.error())).into()
    };
    if let Some(deadline) = deadline.filter(|d| d.passed()) {
        return Err(late(deadline));
    }
    if deadline.is_some() {
        confine(command, from)?;
    } else {
        crate::proc::own_group(command);
    }
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child =
        crate::proc::spawn_watched(command).with_context(|| format!("running {tool}"))?;
    let cap = Cap::of(&child, &command.get_program().to_string_lossy(), deadline);
    let read = pipes(&mut child, tool, input, deadline);
    // The child is not reaped yet, so its pid is still the id of its group.
    let in_time = match &read {
        Ok(Ok((stdout, ..))) if deadline.is_none() || stdout.len() as u64 <= MAX_OUTPUT => deadline
            .map_or(Duration::MAX, |d| {
                d.at.saturating_duration_since(Instant::now())
            }),
        // The pid may no longer be held, so no kill by it.
        Ok(Err(Unsent::Unchecked)) => Duration::ZERO,
        _ => {
            crate::proc::kill_group(&child);
            Duration::ZERO
        }
    };
    let status = crate::proc::wait_within(&mut child, tool, in_time)?;
    let (stdout, stderr, fed) = match read? {
        Ok(read) => read,
        Err(Unsent::Late(deadline)) => return Err(late(deadline)),
        Err(Unsent::Open) => {
            bail!("{tool} exited, but a process it left behind still held its pipes open")
        }
        Err(Unsent::Unchecked) => bail!("scratchsmith could not check whether {tool} still runs"),
        Err(Unsent::ReaderFailed) => bail!("the reader of the output of {tool} failed"),
    };
    if deadline.is_some() && stdout.len() as u64 > MAX_OUTPUT {
        bail!(PastLimit(format!(
            "{tool} printed more than {} MiB, so it was stopped",
            MAX_OUTPUT >> 20
        )));
    }
    let status = match (status, deadline) {
        (Some(status), _) => status,
        (None, Some(deadline)) => return Err(late(deadline)),
        (None, None) => bail!("waiting for {tool} failed"),
    };
    let out = Ran {
        status,
        stdout,
        stderr,
        cap,
    };
    Ok((out, fed))
}

// The output, the messages, and the result of the write of `input`.
type Pipes = (Vec<u8>, Vec<u8>, std::io::Result<()>);

// Serve the child's pipes until they close. A process that the child left in its group and that
// holds one is killed (`until_sent`).
fn pipes(
    child: &mut Child,
    tool: &str,
    input: Option<Vec<u8>>,
    deadline: Option<Deadline>,
) -> Result<Result<Pipes, Unsent>> {
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let most = deadline.map_or(u64::MAX, |_| MAX_OUTPUT + 1);
    let printed = on_thread(move || {
        let mut text = Vec::new();
        let read = stdout.map(|pipe| pipe.take(most).read_to_end(&mut text));
        read.transpose().map(|_| text)
    })?;
    let kept = messages_kept(tool);
    let said =
        on_thread(move || stderr.map_or_else(Vec::new, |pipe| crate::proc::read_tail(pipe, kept)))?;
    let fed = on_thread(move || match (stdin, input) {
        (Some(mut stdin), Some(input)) => stdin.write_all(&input),
        _ => Ok(()),
    })?;
    let mut grace_spent = false;
    let stdout = match until_sent(&printed, child, &mut grace_spent, deadline) {
        Ok(text) => text.with_context(|| format!("reading the output of {tool}"))?,
        Err(why) => return Ok(Err(why)),
    };
    if deadline.is_some() && stdout.len() as u64 > MAX_OUTPUT {
        return Ok(Ok((stdout, Vec::new(), Ok(()))));
    }
    let rest = until_sent(&said, child, &mut grace_spent, deadline).and_then(|stderr| {
        let fed = until_sent(&fed, child, &mut grace_spent, deadline)?;
        Ok((stdout, stderr, fed))
    });
    Ok(rest)
}

// `work`'s result, from a thread that the caller can stop waiting for. `work` must start no tool. An error if the system
// gives no thread, where `std::thread::spawn` would panic.
fn on_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<std::sync::mpsc::Receiver<T>> {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            crate::proc::take_no_signals();
            let _ = done.send(work());
        })
        .context("starting a thread for a package tool")?;
    Ok(result)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::{ended, required};
    use std::os::unix::process::CommandExt;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn soon() -> Deadline {
        Deadline::after(Duration::from_millis(500))
    }

    // A private directory as the root of a run with the limits.
    fn limited(root: &Path, deadline: Deadline) -> Source<'_> {
        let deadline = Some(deadline);
        Source {
            root,
            deadline,
            confined: false,
        }
    }

    // The tool and what it started, which both would run on, are gone at the deadline. After it,
    // no tool starts.
    #[test]
    fn a_run_past_the_deadline_is_stopped_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pids = dir.path().join("pids");
        let script = "/bin/sleep 60 & echo $$ $! > \"$PIDS\"; echo row; wait";
        let to = limited(dir.path(), soon());
        let started = Instant::now();
        let err = output(sh(script).env("PIDS", &pids), to).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(
            err.to_string(),
            "/bin/sh was stopped, because the lookup did not finish within 0 seconds. To pack \
             without the lookup, use --packages none"
        );
        for pid in std::fs::read_to_string(&pids).unwrap().split_whitespace() {
            assert!(ended(pid.parse().unwrap()), "{pid} runs on");
        }
        std::fs::remove_file(&pids).unwrap();
        output(sh(script).env("PIDS", &pids), to).unwrap_err();
        assert!(!pids.exists(), "a tool started after the deadline");
        // A tool that does not read its input cannot hold the pack either.
        let input = vec![0; 1 << 20];
        let to = limited(dir.path(), soon());
        let err = feed(&mut sh("exec /bin/sleep 60"), "it", &input, to).unwrap_err();
        assert!(err.to_string().starts_with("it was stopped"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(40));
    }

    #[test]
    fn a_run_in_time_gives_its_output_and_status() {
        let dir = tempfile::tempdir().unwrap();
        let limit = limited(dir.path(), Deadline::after(Duration::from_mins(1)));
        let out = output(&mut sh("echo row; echo why >&2; exit 3"), limit).unwrap();
        assert_eq!(
            (&out.stdout[..], &out.stderr[..]),
            (&b"row\n"[..], &b"why\n"[..])
        );
        assert_eq!(out.status.code(), Some(3));
        let (out, fed) = feed(&mut sh("/bin/cat"), "cat", b"headers", limit).unwrap();
        assert_eq!(out.stdout, b"headers");
        fed.unwrap();
        let err = output(&mut sh("exec /usr/bin/yes"), limit).unwrap_err();
        assert_eq!(
            err.to_string(),
            "/bin/sh printed more than 32 MiB, so it was stopped. To pack without the lookup, use \
             --packages none"
        );
    }

    // The longer messages of a dpkg-query do not change what an error quotes.
    #[test]
    fn an_error_quotes_the_same_end_of_the_messages_however_many_are_kept() {
        let limit = Some(Deadline::after(Duration::from_mins(1)));
        let dir = tempfile::tempdir().unwrap();
        let from = Source {
            root: dir.path(),
            deadline: limit,
            confined: false,
        };
        let tool = dir.path().join("tool");
        let script =
            "#!/bin/sh\ni=0; while [ $i -lt 9000 ]; do echo \"message $i\"; i=$((i+1)); done >&2\n";
        crate::test_support::write_program(&tool, script);
        let run = |name: &str| {
            let mut command = Command::new(&tool);
            run(command.arg0(name), name, None, from).unwrap().0
        };
        let (dpkg, rpm) = (run("dpkg-query"), run("rpm"));
        assert_eq!(rpm.stderr.len(), crate::proc::STDERR_KEPT);
        assert!(dpkg.stderr.starts_with(b"message 0\n"));
        assert!(dpkg.stderr.ends_with(&rpm.stderr));
        assert_eq!(dpkg.quoted(limit), rpm.quoted(limit));
        assert_ne!(dpkg.quoted(limit), dpkg.quoted(None));
    }

    // Only a run with a deadline is in a group of its own and has the limits. One on the host's own
    // database runs as before.
    #[test]
    fn only_a_run_with_a_deadline_is_confined() {
        let script = "ulimit -d; ulimit -c; read -r _ _ _ _ group _ < /proc/$$/stat; \
                      [ \"$group\" = $$ ] && echo own || echo shared";
        let told = |from| {
            let out = output(&mut sh(script), from).unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let limit = Deadline::after(Duration::from_mins(1));
        let confined = told(limited(dir.path(), limit));
        assert_eq!(confined, format!("{}\n0\nown\n", RPM_MEMORY >> 10));
        let plain = sh(script).output().unwrap();
        let plain = String::from_utf8(plain.stdout).unwrap();
        assert_eq!(told(Source::host()), plain);
        assert!(
            plain.ends_with("\nshared\n") && plain != confined,
            "{plain}"
        );
    }

    // The words name the limit only if the tool had it. Here a lower one of the user makes the system
    // refuse it, except to a process with CAP_SYS_RESOURCE.
    #[test]
    fn a_failed_run_names_only_a_memory_limit_that_was_set() {
        use rustix::process::{setrlimit, Resource, Rlimit};
        use std::os::unix::process::CommandExt;
        let named = "exit status: 3, with its memory limited to 256 MiB by scratchsmith";
        let dir = tempfile::tempdir().unwrap();
        let limit = limited(dir.path(), Deadline::after(Duration::from_mins(1)));
        let failed = |lower: bool, from| {
            let mut command = sh("ulimit -d; exit 3");
            if lower {
                let own = Rlimit {
                    current: Some(100 << 20),
                    maximum: Some(100 << 20),
                };
                // SAFETY: one system call between fork and exec.
                unsafe { command.pre_exec(move || Ok(setrlimit(Resource::Data, own)?)) };
            }
            output(&mut command, from).unwrap()
        };
        assert_eq!(failed(false, limit).ended(), named);
        assert_eq!(failed(false, Source::host()).ended(), "exit status: 3");
        let refused = failed(true, limit);
        if refused.stdout == b"262144\n" {
            assert_eq!(refused.ended(), named);
        } else {
            assert_eq!(refused.stdout, b"102400\n");
            assert_eq!(refused.ended(), "exit status: 3");
        }
    }

    // The import of the host's own headers: it ends with scratchsmith, and has no limit.
    #[test]
    fn a_fed_run_without_a_deadline_has_no_limits() {
        let script = "/bin/cat; ulimit -d; ulimit -c; /usr/bin/yes | /usr/bin/head -c 40000000";
        let (out, fed) = feed(&mut sh(script), "it", b"in\n", Source::host()).unwrap();
        fed.unwrap();
        assert!(out.status.success() && out.stdout.len() > 40_000_000);
        let plain = sh("echo in; ulimit -d; ulimit -c").output().unwrap();
        assert!(out.stdout.starts_with(&plain.stdout));
    }

    // It holds the pipes, so without the kill the run would fail, and the process would run on.
    #[test]
    fn a_process_that_a_tool_left_in_its_group_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let limit = limited(dir.path(), Deadline::after(Duration::from_mins(1)));
        let out = output(&mut sh("/bin/sleep 60 & echo $!"), limit).unwrap();
        let pid = String::from_utf8(out.stdout).unwrap();
        assert!(ended(pid.trim().parse().unwrap()), "{pid} runs on");
    }

    // Says whether a tool could write in its private directory and beside it, and names its TMPDIR.
    const WRITES: &str = r#"echo x 2> /dev/null > "$DIR/private/f" && echo in
        { echo x > "$DIR/beside"; } 2> /dev/null && echo out
        read -r x < "$DIR/readable" && echo "$x ${TMPDIR-none} ${SQLITE_TMPDIR-none}""#;

    #[test]
    fn only_a_confined_run_is_held_to_its_private_directory() {
        required!(crate::confine::check().ok(), "no Landlock with TCP rules");
        let dir = tempfile::tempdir().unwrap();
        let (private, beside) = (dir.path().join("private"), dir.path().join("beside"));
        std::fs::create_dir(&private).unwrap();
        std::fs::write(dir.path().join("readable"), "read\n").unwrap();
        let minute = Deadline::after(Duration::from_mins(1));
        for confined in [true, false] {
            let mut command = sh(WRITES);
            command.env("DIR", dir.path()).env("TMPDIR", "/t");
            command.env("SQLITE_TMPDIR", "/s");
            let from = Source {
                confined,
                ..limited(&private, minute)
            };
            let out = output(&mut command, from).unwrap();
            let expected = if confined {
                format!("in\nread {} none\n", private.display())
            } else {
                "in\nout\nread /t /s\n".to_string()
            };
            assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
            assert_eq!(beside.exists(), !confined);
        }
    }

    #[test]
    fn the_limits_are_pinned() {
        assert_eq!(LIMIT, Duration::from_mins(5));
        assert_eq!((RPM_MEMORY, DPKG_MEMORY), (256 << 20, 2 << 30));
    }
}
