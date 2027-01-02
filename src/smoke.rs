//! Run a packed image once (`--smoke`) and judge whether it started. Also the clap value
//! parsers for `--label` and `--env`.

use crate::image::{bare_entry_error, host_architecture, image_architecture, Runtime};
use crate::stager::Machine;
use anyhow::{Context, Result};
use std::process::Command;

/// The `--platform` a smoke run and `nerdctl load` pass, `linux/<arch>`, when the image's
/// architecture is not the host's. The runtime then runs it under emulation, or fails with
/// `exec format error`, unless the host's CPU runs it itself, such as a `386` program on amd64.
#[must_use]
pub fn smoke_platform(machine: Option<Machine>) -> Option<String> {
    let arch = image_architecture(machine);
    (arch != host_architecture()).then(|| format!("linux/{arch}"))
}

/// Whether the host's CPU surely runs a program for `platform` (from [`smoke_platform`]) itself, with
/// no emulator. Some arm64 CPUs run `arm` too, but not all, so that one does not count.
pub(crate) fn host_cpu_runs(platform: &str) -> bool {
    host_architecture() == "amd64" && platform == "linux/386"
}

/// clap `value_parser` for `--label`: refuses a value with no `=`, so the CLI exits 2.
///
/// # Errors
///
/// The error is the message to show, when `s` has no `=`.
pub fn label_pair(s: &str) -> Result<String, String> {
    named_pair("a label", s)
}

/// clap `value_parser` for `--env`, as `label_pair`.
///
/// # Errors
///
/// As [`label_pair`].
pub fn env_pair(s: &str) -> Result<String, String> {
    named_pair("an env entry", s)
}

// The body of both parsers: clap takes one function per flag. `kind` as in `bare_entry_error`.
fn named_pair(kind: &str, s: &str) -> Result<String, String> {
    if s.contains('=') {
        Ok(s.to_string())
    } else {
        Err(bare_entry_error(kind, s))
    }
}

/// What the engine says about the start of a smoke run's container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    Yes,
    Never,
    /// No clear answer.
    Unclear,
}

/// The result of running a packed image once.
#[derive(Debug, Clone)]
pub struct SmokeOutcome {
    /// Process exit code, or `None` if the container was killed (e.g. timeout).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// What the whole of the standard error said about library versions. `stderr` is its end.
    pub(crate) versions: VersionWords,
    /// Stopped at the time limit. A run with no code can also be an engine's CLI that a signal ended.
    pub timed_out: bool,
    /// `None`: not asked, because the exit code settles it (0, 126 or 127).
    pub engine_says_started: Option<Started>,
    /// The exit code that the engine gives for a container that had ended at the time limit, although
    /// the engine's CLI had not.
    pub(crate) code_at_limit: Option<i32>,
}

impl SmokeOutcome {
    // A run with this code and all of its standard error, for the tests.
    #[cfg(test)]
    pub(crate) fn of(code: Option<i32>, stderr: &str) -> Self {
        let mut versions = VersionWords::default();
        versions.look(stderr.as_bytes());
        Self {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
            versions,
            timed_out: false,
            engine_says_started: None,
            code_at_limit: None,
        }
    }

    /// True when the kernel could not exec the entrypoint at all: a foreign-arch image on a
    /// host with no emulator registered for that arch (`binfmt_misc`). A program that started can
    /// print the phrase too, so it counts only after a non-zero exit code. nerdctl prints it in its
    /// own warning when it finds no emulator by a name that it knows. The program can still start
    /// then, so that line does not count.
    #[must_use]
    pub fn exec_format_failed(&self) -> bool {
        self.code.is_some_and(|code| code != 0)
            && self.stderr.lines().any(|line| {
                line.to_ascii_lowercase().contains("exec format error")
                    && !line.contains("seems incompatible with the host platform")
            })
    }

    /// True when the runtime says that the kernel refused to execute `entrypoint`, such as a file
    /// that is no program. The started program can print the phrase too, about a file of its own,
    /// so only the runtime's own line counts, and only after a non-zero exit code.
    #[must_use]
    pub fn exec_refused(&self, entrypoint: &str) -> bool {
        self.code.is_some_and(|code| code != 0)
            && self
                .stderr
                .lines()
                .any(|line| exec_format_line(line.trim_end(), entrypoint))
    }

    /// The kernel refused the program, but the run was stopped at the time limit, and the engine does
    /// not say that the container started: on a busy host, the engine's CLI can still run long after
    /// the refusal. `start_refused` has the other runs.
    #[must_use]
    pub fn refused_at_limit(&self, entrypoint: &str, behind_init: Option<&str>) -> bool {
        // Mostly there is no exit code then, and this only words a warning.
        let tini_code = self.code_at_limit.is_none_or(|code| code == 1);
        self.timed_out
            && self.engine_says_started != Some(Started::Yes)
            && self.says_refused(entrypoint, behind_init.filter(|_| tini_code))
    }

    /// The kernel refused the program, by the line of the runtime or by that of the tini of `--init`,
    /// which starts `behind_init`. 2.11.0 missed some: crun's line for a bare or relative
    /// `entrypoint` and tini's (TASK-1207), and each one from a container that had ended when the
    /// run was stopped at the time limit (TASK-1206). A run that has a warning passed with it in
    /// 2.x, so it does not count before 3.0.
    #[must_use]
    pub fn start_refused(&self, entrypoint: &str, behind_init: Option<&str>) -> bool {
        let (code, started) = if self.timed_out {
            let started = self.engine_says_started == Some(Started::Yes);
            (self.code_at_limit, started)
        } else {
            (self.code, !self.start_unproven())
        };
        started
            && code.is_some_and(|code| code != 0)
            && self.says_refused(entrypoint, behind_init.filter(|_| code == Some(1)))
    }

    // Any line that says so, for the program of `start_refused`.
    fn says_refused(&self, entrypoint: &str, behind_init: Option<&str>) -> bool {
        self.stderr.lines().any(|line| {
            exec_format_line(line.trim_end(), entrypoint)
                || crun_found_line(line, entrypoint)
                || behind_init.is_some_and(|program| tini_line(line.trim_end(), program))
        })
    }

    /// True when the dynamic loader failed to start the binary — a missing library,
    /// missing interpreter, or bad exec. This is the staging failure a smoke-run
    /// exists to catch, distinct from the app's own non-zero exit.
    pub fn loader_failed(&self) -> bool {
        matches!(self.code, Some(126 | 127))
            || self.stderr.contains("error while loading shared libraries")
            || self.stderr.contains("cannot open shared object file")
            // musl's loader: a missing library, and a symbol no loaded library defines.
            || self.stderr.contains("Error loading shared library")
            || self.stderr.contains("Error relocating")
            || self.version_refused()
            || self.stderr.contains("version lookup error")
            || self.stderr.lines().any(exec_not_found)
    }

    /// Exit code 125, which docker and podman use for most failures of their own, from a
    /// container that the engine does not say has started. A program can exit 125 itself too,
    /// so the code alone does not tell them apart.
    #[must_use]
    pub fn runtime_failed(&self) -> bool {
        self.code == Some(125) && self.engine_says_started != Some(Started::Yes)
    }

    /// The engine says that the container never started, after an exit code that reads as the
    /// program's own. A 125 is not one: it has its own deprecation (`runtime_failed`). At the time
    /// limit it does not count either: a slow engine may not have started it yet.
    #[must_use]
    pub fn never_started(&self) -> bool {
        !self.timed_out
            && self.code != Some(125)
            && self.engine_says_started == Some(Started::Never)
    }

    /// The signal that the exit code stands for (128 plus its number), if it is one of a crash. A
    /// program can also exit with such a code itself, and a crash in the loader looks the same.
    /// Not SIGKILL, SIGTERM and the like, which come from outside. A run stopped at the time limit
    /// has no code.
    #[must_use]
    pub fn crash_signal(&self) -> Option<&'static str> {
        Some(match self.code? {
            132 => "SIGILL",
            133 => "SIGTRAP",
            134 => "SIGABRT",
            135 => "SIGBUS",
            136 => "SIGFPE",
            139 => "SIGSEGV",
            159 => "SIGSYS",
            _ => return None,
        })
    }

    /// For a run that passes: it has a warning that the program did not start, may not
    /// have started or probably crashed.
    #[must_use]
    pub fn start_unproven(&self) -> bool {
        self.runtime_failed()
            || self.crash_signal().is_some()
            || matches!(
                self.engine_says_started,
                Some(Started::Never | Started::Unclear)
            )
    }

    // glibc's ld.so refusing a binary that needs a newer library version, such as "version
    // `GLIBC_2.38' not found (required by /app)", which exits 1. For a version that the binary
    // needs only weakly, it prints "weak version `...' not found (required by ...)" and starts the
    // program. The names in both are the ELF's own text: one can hold the weak form, or a line
    // break before it. So the strong form wins, wherever it was. ld.so can print any number of
    // other lines after a refusal, so with its exit code 1 the strong form counts wherever it was.
    // Else only the kept end counts: a program that started can print the message about a file of
    // its own, and then much more.
    pub(crate) fn version_refused(&self) -> bool {
        let seen = self.versions;
        if self.stderr.contains(NOT_FOUND) {
            seen.strong || !seen.weak
        } else {
            self.code == Some(1) && seen.not_found && seen.strong
        }
    }
}

const NOT_FOUND: &str = "not found (required by";
const STRONG: &str = ": version `";
const WEAK: &str = ": weak version `";

/// Which parts of ld.so's version messages a stream held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct VersionWords {
    not_found: bool,
    strong: bool,
    weak: bool,
}

impl VersionWords {
    pub(crate) fn look(&mut self, bytes: &[u8]) {
        let has = |word: &str| bytes.windows(word.len()).any(|w| w == word.as_bytes());
        self.not_found = self.not_found || has(NOT_FOUND);
        self.strong = self.strong || has(STRONG);
        self.weak = self.weak || has(WEAK);
    }
}

// Passes `pipe` through and looks for the `VersionWords` in all of it.
struct Watching<R> {
    pipe: R,
    seen: VersionWords,
    // The end of what was read, for a word across two reads.
    end: Vec<u8>,
}

impl<R: std::io::Read> std::io::Read for Watching<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.pipe.read(buf)?;
        self.end.extend_from_slice(&buf[..n]);
        self.seen.look(&self.end);
        let done = self.end.len().saturating_sub(NOT_FOUND.len() - 1);
        self.end.drain(..done);
        Ok(n)
    }
}

// The line of a runtime whose exec of the entrypoint failed with ENOEXEC. runc: `exec /app: exec
// format error`, which a program can print about another file, so the path must be the entrypoint's.
// Older runc: `standard_init_linux.go:228: exec user process caused: exec format error`, or with the
// error in quotes. crun: "exec container process `/app`: Exec format error", inside a line of its own.
fn exec_format_line(line: &str, entrypoint: &str) -> bool {
    let runc = line
        .strip_prefix("exec ")
        .and_then(|rest| rest.strip_suffix(": exec format error"))
        // For a bare name, runc prints the file that it found in `$PATH`.
        .is_some_and(|path| {
            path == entrypoint
                || (!entrypoint.contains('/') && path.rsplit('/').next() == Some(entrypoint))
        });
    let after = |word: &str| {
        line.split_once(word)
            .is_some_and(|(_, rest)| rest.to_ascii_lowercase().contains("exec format error"))
    };
    runc || (line.starts_with("standard_init_linux.go:") && after("exec user process caused"))
        || after(&format!("exec container process `{entrypoint}`: "))
}

// crun names the file that it found: `/usr/bin/app` for `app`, and `/work/./app` for `./app`.
fn crun_found_line(line: &str, entrypoint: &str) -> bool {
    line.split_once("exec container process `")
        .and_then(|(_, rest)| rest.split_once("`: Exec format error"))
        .and_then(|(path, _)| path.strip_suffix(entrypoint))
        .is_some_and(|dir| dir.starts_with('/') && dir.ends_with('/'))
}

// A musl-built tini: "[FATAL tini (7)] exec /app failed: Exec format error", with exit code 1. In a
// glibc-built one, `execvp` then tries `/bin/sh`, so it mostly exits 127.
fn tini_line(line: &str, program: &str) -> bool {
    line.strip_prefix("[FATAL tini (")
        .and_then(|rest| rest.split_once(")] exec "))
        .and_then(|(_, rest)| rest.strip_suffix(" failed: Exec format error"))
        == Some(program)
}

// The runtime's own line for an entrypoint it could not exec, such as runc's
// `exec /app: no such file or directory` or crun's `exec container process `/app`: No such
// file or directory`. A missing PT_INTERP fails this way. The phrase alone is not enough: an
// app that fails to open one of its own files prints it too. The mid-line `exec ` form is
// needed for podman with runc (`... container process: exec /app: ...`), so an app's own
// `myapp: exec /helper: ...` still counts. A `/` before it, as in Go's `fork/exec`, does not.
fn exec_not_found(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    line.find("no such file or directory").is_some_and(|at| {
        let before = &line[..at];
        ["exec ", "exec:", "exec container process"]
            .iter()
            .any(|word| before.starts_with(word) || before.contains(&format!(" {word}")))
    })
}

/// Run the packed image once (`<runtime> run <image> <args>`) under a timeout, so a
/// missing-library or missing-loader failure is caught before the image is trusted.
/// A long-running entrypoint is not a failure: at the limit, the engine is asked whether the
/// container started.
/// The container is removed afterwards, also on an error and when a signal ends scratchsmith.
/// `image` must be in the engine: it is never pulled.
///
/// # Errors
///
/// Fails when the runtime cannot be started or waited for. A container that fails is not an error:
/// the outcome tells.
pub fn smoke_run(
    runtime: Runtime,
    image: &str,
    platform: Option<&str>,
    args: &[&str],
    timeout_secs: u32,
) -> Result<SmokeOutcome> {
    // Without `--pull=never`, podman can ask a registry about the image. An engine too old for the
    // option refuses it before it makes a container, so then run without it.
    let run = |pull: &[&str]| run_container(runtime, image, pull, platform, args, timeout_secs);
    let outcome = run(&["--pull=never"])?;
    if pull_refused(&outcome) {
        return run(&[]);
    }
    Ok(outcome)
}

// The engine does not know `--pull` (docker and nerdctl), or not its value (podman, where it was a
// switch). The program can print that too, but then its container started.
fn pull_refused(outcome: &SmokeOutcome) -> bool {
    matches!(outcome.code, Some(1 | 125))
        && outcome.engine_says_started != Some(Started::Yes)
        && [
            "unknown flag: --pull",
            "invalid argument \"never\" for \"--pull\"",
        ]
        .iter()
        .any(|said| outcome.stderr.contains(said))
}

fn run_container(
    runtime: Runtime,
    image: &str,
    pull: &[&str],
    platform: Option<&str>,
    args: &[&str],
    timeout_secs: u32,
) -> Result<SmokeOutcome> {
    let container = Container::new(runtime);
    // Not `--rm`: `started` needs the container.
    let mut cmd = container.engine(&["run"]);
    cmd.args(pull).args(["--name", &container.name]);
    if runtime != Runtime::Nerdctl {
        // `podman rm -f` sends SIGTERM and waits 10 s before SIGKILL, where docker and nerdctl
        // send SIGKILL at once. `docker` can be podman too, by the podman-docker package.
        cmd.args(["--stop-timeout", "0"]);
    }
    if let Some(platform) = platform {
        cmd.args(["--platform", platform]);
    }
    cmd.arg(image).args(args);
    let limit = std::time::Duration::from_secs(timeout_secs.into());
    // Signalling the CLI at the limit is not enough: it forwards SIGTERM to the container, and
    // a PID 1 with no handler ignores it, so the CLI waits for good.
    // Ask first: after the removal there is no answer.
    let mut at_limit = None;
    let stop = || {
        at_limit = Some(container.state(""));
        container.stop();
    };
    let mut outcome = run_bounded(cmd, limit, SMOKE_GRACE, true, stop)
        .with_context(|| format!("running {} run for the smoke test", runtime.binary()))?;
    // nerdctl exits 1 for its own failure, where docker and podman mostly exit 125, 126 or 127.
    // `loader_failed` takes the last two. Docker also exits 1 when its daemon does not answer.
    outcome.engine_says_started = match (at_limit, outcome.code) {
        (Some((started, code)), _) => {
            outcome.code_at_limit = code;
            Some(started)
        }
        (None, Some(0 | 126 | 127)) => None,
        _ => Some(container.state(&outcome.stderr).0),
    };
    Ok(outcome)
}

// The container of one smoke run. It belongs to the engine, so it outlives the engine's CLI and
// scratchsmith: it is removed on drop, or by `AtSignal` when a signal ends scratchsmith. After a
// SIGKILL it stays, and its name tells what it is.
struct Container {
    runtime: Runtime,
    name: String,
    // Set once `stop` has removed it, so the drop has nothing left to do.
    removed: std::cell::Cell<bool>,
    _at_signal: crate::proc::AtSignal,
}

impl Container {
    fn new(runtime: Runtime) -> Self {
        let name = container_name();
        let rm = [runtime.binary(), "rm", "-f", &name].map(String::from);
        Self {
            runtime,
            _at_signal: crate::proc::AtSignal::new(rm.into()),
            name,
            removed: std::cell::Cell::new(false),
        }
    }

    fn engine(&self, args: &[&str]) -> Command {
        let mut cmd = crate::proc::tool(self.runtime.binary());
        cmd.args(args);
        cmd
    }

    // Ask the engine whether the container started, and for its exit code if it has ended.
    // `run_stderr` is what its `run` printed.
    fn state(&self, run_stderr: &str) -> (Started, Option<i32>) {
        let nerdctl = self.runtime == Runtime::Nerdctl;
        let format = if nerdctl {
            "{{.State.Status}}|{{.State.Error}}|{{.State.ExitCode}}"
        } else {
            "{{.State.StartedAt}}|{{.State.Status}}|{{.State.ExitCode}}"
        };
        let cmd = self.engine(&[
            "inspect",
            "--type",
            "container",
            "--format",
            format,
            &self.name,
        ]);
        match ask_engine(cmd) {
            Ok(mut got) => {
                let (rest, code) = split_code(&got.stdout, nerdctl);
                let started = if nerdctl {
                    got.stdout = rest.to_owned();
                    nerdctl_started(&got, run_stderr)
                } else if got.code == Some(0) {
                    start_time(rest)
                } else {
                    Started::Unclear
                };
                (started, code)
            }
            Err(_) => (Started::Unclear, None),
        }
    }

    // Remove it while its CLI still runs. An `rm -f` that prints no name found no container, and
    // the CLI can still make one, so then the drop tries again.
    fn stop(&self) {
        let done = |got: SmokeOutcome| got.code == Some(0) && !got.stdout.trim().is_empty();
        self.removed.set(self.remove().is_ok_and(done));
    }

    fn remove(&self) -> Result<SmokeOutcome> {
        let cmd = self.engine(&["rm", "-f", &self.name]);
        ask_engine(cmd)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        if self.removed.get() {
            return;
        }
        let why = match self.remove() {
            // nerdctl's `rm -f` exits 0 also when it fails. It prints the name of what it removed.
            Ok(got)
                if got.code == Some(0)
                    && (self.runtime != Runtime::Nerdctl || !got.stdout.trim().is_empty()) =>
            {
                return
            }
            Ok(got) => got.stderr,
            Err(e) => format!("{e:#}"),
        };
        // nerdctl and an older docker say this when the run made no container.
        if why.to_ascii_lowercase().contains("no such container") {
            return;
        }
        let engine = self.runtime.binary();
        crate::stderr::line(format_args!(
            "warning: {engine} did not remove the smoke-run's container. Remove it with \
             `{engine} rm -f {}`. Its messages:{}",
            self.name,
            crate::proc::quote_output(why.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    }
}

/// A second name for the image of one smoke run. Two packs of programs with one name load their
/// images under one tag, so a run by the tag could test the other pack's image. Made before the
/// load. The drop removes the name, and so does `AtSignal` when a signal ends scratchsmith. The
/// engine keeps the image while it has another name, such as the tag.
pub(crate) struct SmokeImage {
    runtime: Runtime,
    name: String,
    loaded: std::cell::Cell<bool>,
    _at_signal: crate::proc::AtSignal,
}

impl SmokeImage {
    pub(crate) fn new(runtime: Runtime) -> Self {
        // `localhost/`, so no engine reads it as a name on Docker Hub.
        let name = format!("localhost/scratchsmith-smoke:{}", unique());
        // Never `-f`: podman then also removes containers that use the image.
        let rmi = [runtime.binary(), "rmi", &name].map(String::from);
        Self {
            runtime,
            _at_signal: crate::proc::AtSignal::new(rmi.into()),
            name,
            loaded: std::cell::Cell::new(false),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The load gave the image this name, so from now on a removal that fails is worth a warning.
    pub(crate) fn loaded(&self) {
        self.loaded.set(true);
    }
}

impl Drop for SmokeImage {
    fn drop(&mut self) {
        let engine = self.runtime.binary();
        let mut cmd = crate::proc::tool(engine);
        cmd.args(["rmi", &self.name]);
        let why = match ask_engine(cmd) {
            Ok(got) if got.code == Some(0) => return,
            Ok(got) => got.stderr,
            Err(e) => format!("{e:#}"),
        };
        // docker and nerdctl, then podman, when something else removed it.
        let said = why.to_ascii_lowercase();
        let gone = said.contains("no such image") || said.contains("image not known");
        // A load that failed says why itself, and mostly left no name.
        if gone || !self.loaded.get() {
            return;
        }
        crate::stderr::line(format_args!(
            "warning: {engine} did not remove the smoke-run's second name for the image. Remove it \
             with `{engine} rmi {}`. Its messages:{}",
            self.name,
            crate::proc::quote_output(why.as_bytes(), crate::proc::QUOTED_LINES)
        ));
    }
}

fn container_name() -> String {
    format!("scratchsmith-smoke-{}", unique())
}

// Random, not only the pid: packs in two containers can share an engine and a pid, and a removal
// must never reach another pack's container or image.
fn unique() -> String {
    use std::hash::{BuildHasher, Hasher};
    let random = std::hash::RandomState::new().build_hasher().finish();
    format!("{}-{random:016x}", std::process::id())
}

// Split the exit code from the end of an engine's answer. `None` unless the container has ended. The
// error of nerdctl before it can hold a `|`.
fn split_code(answer: &str, nerdctl: bool) -> (&str, Option<i32>) {
    let answer = answer.trim();
    let split = answer.rsplit_once('|');
    let Some((rest, code)) = split.and_then(|(rest, code)| Some((rest, code.parse().ok()?))) else {
        return (answer, None);
    };
    // podman says `stopped` until it has cleaned up.
    let status = rest.split('|').nth(usize::from(!nerdctl));
    let ended = matches!(status, Some("exited" | "stopped"));
    (rest, ended.then_some(code))
}

// Read docker's or podman's `State.StartedAt`. A container that never started has Go's zero time,
// `0001-01-01T00:00:00Z` from docker and `0001-01-01 00:00:00 +0000 UTC` from podman.
fn start_time(answer: &str) -> Started {
    match answer.trim().split_once('-') {
        Some(("0001", rest)) if rest.starts_with("01-01") => Started::Never,
        Some((year, _)) if year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()) => {
            Started::Yes
        }
        _ => Started::Unclear,
    }
}

// Read nerdctl's answer, `State.Status` and `State.Error`. `Never` fails the pack, so anything
// less than clear is `Unclear`.
fn nerdctl_started(got: &SmokeOutcome, run_stderr: &str) -> Started {
    if got.code != Some(0) {
        // `run` made no container, or something else removed it since. nerdctl logs its own
        // failures as fatal, which tells the two apart. That is an inference: a program can print
        // `level=fatal` too, as one with logrus does.
        let never = got.stderr.contains("no such object") && run_stderr.contains("level=fatal");
        return if never {
            Started::Never
        } else {
            Started::Unclear
        };
    }
    match got.stdout.trim().split_once('|') {
        Some(("exited" | "running", _)) => Started::Yes,
        // `run` records an error only when it fails before the program starts. An empty status
        // alone is no proof: nerdctl also gives it when it fails to read the task.
        Some(("", error)) if !error.is_empty() => Started::Never,
        _ => Started::Unclear,
    }
}

// How long the engine gets to answer about the container, or to remove it.
const ENGINE_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

// How long the CLI gets to exit once its container is removed, before it is killed.
const SMOKE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

// A short call of the engine, about the container or the image.
fn ask_engine(cmd: Command) -> Result<SmokeOutcome> {
    run_bounded(cmd, ENGINE_LIMIT, std::time::Duration::ZERO, false, || {})
}

// Run `cmd` to completion or until `limit`. At the limit, call `stop` and give the process
// `grace` to exit, then kill it. A run stopped at the limit has no exit code. With `look`, all of
// its standard error is searched for the `VersionWords`.
fn run_bounded(
    mut cmd: Command,
    limit: std::time::Duration,
    grace: std::time::Duration,
    look: bool,
    stop: impl FnOnce(),
) -> Result<SmokeOutcome> {
    use std::io::Read;
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Watched, so a signal that ends scratchsmith ends the CLI before the container is removed.
    let mut child = crate::proc::spawn_watched(&mut cmd)?;
    // Drain both pipes on threads, so a chatty process cannot fill one and stall.
    // The packed binary writes them, so only their tails are held (TASK-333).
    let drain = |pipe: Option<Box<dyn Read + Send>>, look: bool| {
        std::thread::spawn(move || {
            let mut pipe = Watching {
                pipe: pipe.unwrap_or_else(|| Box::new(std::io::empty())),
                seen: VersionWords::default(),
                end: Vec::new(),
            };
            let max = crate::proc::STDERR_KEPT;
            let bytes = if look {
                crate::proc::read_tail(&mut pipe, max)
            } else {
                crate::proc::read_tail(&mut pipe.pipe, max)
            };
            (String::from_utf8_lossy(&bytes).into_owned(), pipe.seen)
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _), false);
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _), look);
    let wait_until = |child: &mut std::process::Child, deadline: std::time::Instant| loop {
        match crate::proc::try_reap(child) {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if std::time::Instant::now() >= deadline => return Ok(None),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(e),
        }
    };
    let start = std::time::Instant::now();
    let ended = wait_until(&mut child, start + limit)?;
    let timed_out = ended.is_none();
    let status = if let Some(status) = ended {
        status.code()
    } else {
        stop();
        if wait_until(&mut child, std::time::Instant::now() + grace)?.is_none() {
            let _ = child.kill();
            crate::proc::reap(&mut child);
        }
        None
    };
    let (stdout, _) = stdout.join().unwrap_or_default();
    let (stderr, versions) = stderr.join().unwrap_or_default();
    Ok(SmokeOutcome {
        code: status,
        stdout,
        stderr,
        versions,
        timed_out,
        engine_says_started: None,
        code_at_limit: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(code: Option<i32>, stderr: &str) -> SmokeOutcome {
        SmokeOutcome::of(code, stderr)
    }

    #[test]
    fn loader_failure_is_detected_by_exit_code_or_message() {
        // A missing library shows up as exit 127 and/or the loader's message.
        assert!(outcome(Some(127), "").loader_failed());
        assert!(
            outcome(Some(1), "error while loading shared libraries: libz.so.1").loader_failed()
        );
        assert!(outcome(Some(126), "").loader_failed());
    }

    #[test]
    fn a_library_that_cannot_be_opened_is_a_loader_failure() {
        // ld.so's line at the start of a program, and what dlopen says for a missing plugin.
        for line in [
            "./app: error while loading shared libraries: libzz.so: cannot open shared object \
             file: No such file or directory",
            "libplugin.so.1: cannot open shared object file: No such file or directory",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
    }

    #[test]
    fn a_runtime_that_cannot_exec_the_entrypoint_is_a_loader_failure() {
        // A missing PT_INTERP: runc, crun (podman) and an older Docker daemon.
        for line in [
            "exec /app: no such file or directory",
            "Error: crun: exec container process `/app`: No such file or directory: OCI runtime \
             attempted to invoke a command that was not found",
            "docker: Error response from daemon: failed to create task for container: \
             unable to start container process: exec: \"/app\": stat /app: no such file or \
             directory: unknown.",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
    }

    #[test]
    fn musls_loader_errors_are_loader_failures() {
        // musl exits 127 on these too; the text catches a runtime that reports another code.
        for line in [
            "Error loading shared library libz.so.1: No such file or directory (needed by /app)",
            "Error relocating /app: deflate: symbol not found",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
    }

    #[test]
    fn glibc_version_errors_and_a_runtime_failure_fail_the_smoke_run() {
        // TASK-346 (F27): ld.so refuses a binary built against a newer glibc with exit 1.
        for line in [
            "/app: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required \
             by /app)",
            "/app: relocation error: /app: symbol foo version FOO_1 not defined in file \
             libfoo.so.1 with link time reference: version lookup error",
        ] {
            assert!(outcome(Some(1), line).loader_failed(), "{line}");
        }
        // Exit code 125 is the runtime's own failure, unless the container started.
        let mut failed = outcome(Some(125), "docker: Error response from daemon");
        assert!(failed.runtime_failed());
        failed.engine_says_started = Some(Started::Unclear);
        assert!(failed.runtime_failed());
        failed.engine_says_started = Some(Started::Yes);
        assert!(!failed.runtime_failed());
        failed.engine_says_started = Some(Started::Never);
        assert!(!failed.never_started(), "a 125 only warns until 3.0");
        // At the time limit, a slow engine may not have started it yet.
        (failed.code, failed.timed_out) = (None, true);
        assert!(!failed.never_started());
        // A signal ended the engine's CLI before the limit.
        failed.timed_out = false;
        assert!(failed.never_started());
        failed.code = Some(1);
        assert!(failed.never_started());
        // What the text report says of a run that passes.
        for (code, timed_out, says, unproven) in [
            (Some(125), false, None, true),
            (Some(125), false, Some(Started::Yes), false),
            (Some(1), false, Some(Started::Unclear), true),
            (None, true, Some(Started::Never), true),
            (None, true, Some(Started::Yes), false),
            (Some(0), false, None, false),
            (Some(139), false, Some(Started::Yes), true),
            (Some(137), false, Some(Started::Yes), false),
        ] {
            (failed.code, failed.timed_out) = (code, timed_out);
            failed.engine_says_started = says;
            let case = format!("{code:?} {timed_out} {says:?}");
            assert_eq!(failed.start_unproven(), unproven, "{case}");
        }
        assert!(!outcome(Some(1), "").runtime_failed());
        assert!(!outcome(None, "").runtime_failed());
    }

    #[test]
    fn a_missing_weak_version_is_not_a_loader_failure() {
        // TASK-757. What glibc 2.41 prints: it starts the program in the first case only.
        let weak = "/app: /lib/libfoo.so.1: weak version `FOO_2' not found (required by /app)";
        let strong = "/app: /lib/libfoo.so.1: version `FOO_3' not found (required by /app)";
        for code in [0, 1] {
            assert!(!outcome(Some(code), weak).loader_failed(), "{code}");
        }
        assert!(outcome(Some(1), strong).loader_failed());
        for mixed in [format!("{weak}\n{strong}\n"), format!("{strong}\n{weak}\n")] {
            assert!(outcome(Some(1), &mixed).loader_failed(), "{mixed}");
        }
        // A strong need whose version name holds the weak form, on one line and after a break.
        for name in ["A: weak version `B", "A\nB: weak version `C"] {
            let crafted = strong.replace("FOO_3", name);
            assert!(outcome(Some(1), &crafted).loader_failed(), "{crafted}");
        }
    }

    #[test]
    fn a_refused_version_counts_however_much_output_follows() {
        // TASK-776. `sh` prints as ld.so does, then more than the kept end holds.
        let run = |script: &str| {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", script]);
            let limit = std::time::Duration::from_secs(30);
            run_bounded(cmd, limit, limit, true, || panic!("not at the limit")).unwrap()
        };
        let line = |kind: &str| {
            format!("echo '/app: /l.so: {kind} `F_3'\\'' not found (required by /app)' >&2; ")
        };
        let (strong, weak) = (line("version"), line("weak version"));
        let much = "head -c 200000 /dev/zero | tr '\\0' a >&2; ";
        let latin1 = "head -c 25000 /dev/zero | tr '\\0' '\\351' >&2; ";
        for (script, failed) in [
            (format!("{strong}{much}exit 1"), true),
            (format!("{much}{strong}{much}exit 1"), true),
            // The program started, so the message was about a file of its own.
            (format!("{strong}{much}exit 0"), false),
            (format!("{weak}{much}exit 1"), false),
            // No message of ld.so's.
            (
                format!("echo 'x not found (required by y)' >&2; {much}exit 1"),
                false,
            ),
            (format!("{much}{weak}exit 0"), false),
            (format!("{weak}{latin1}exit 0"), false),
        ] {
            let got = run(&script);
            assert_eq!(got.loader_failed(), failed, "{script}: {:?}", got.versions);
        }
        // A name so long that the kept end of the output starts behind the strong form.
        let name = "head -c 70000 /dev/zero | tr '\\0' A >&2; ";
        let long = format!(
            "printf '/app: /l.so: version `' >&2; {name}\
             echo ': weak version `B'\\'' not found (required by /app)' >&2; exit 1"
        );
        assert!(run(&long).loader_failed());
    }

    #[test]
    fn a_word_across_two_reads_is_seen() {
        let text = format!("x{STRONG}F' {NOT_FOUND} /app)");
        for at in 1..text.len() {
            let (a, b) = text.as_bytes().split_at(at);
            let mut pipe = Watching {
                pipe: std::io::Read::chain(a, b),
                seen: VersionWords::default(),
                end: Vec::new(),
            };
            std::io::copy(&mut pipe, &mut std::io::sink()).unwrap();
            assert!(pipe.seen.strong && pipe.seen.not_found, "{at}");
            assert!(!pipe.seen.weak, "{at}");
        }
    }

    #[test]
    fn only_the_runtimes_line_about_the_entrypoint_says_that_the_kernel_refused_it() {
        // TASK-801. runc (docker, podman and nerdctl), older runc, and crun.
        for line in [
            "exec /app: exec format error",
            "standard_init_linux.go:228: exec user process caused: exec format error",
            "standard_init_linux.go:211: exec user process caused \"exec format error\"",
            "Error: crun: exec container process `/app`: Exec format error: OCI runtime error",
            "{\"msg\":\"exec container process `/app`: Exec format error\",\"level\":\"error\"}",
        ] {
            assert!(outcome(Some(255), line).exec_refused("/app"), "{line}");
            // Such a run has an exit code, and not 0.
            assert!(!outcome(Some(0), line).exec_refused("/app"), "{line}");
            assert!(!outcome(None, line).exec_refused("/app"), "{line}");
        }
        let found = outcome(Some(255), "exec /usr/bin/app: exec format error");
        assert!(found.exec_refused("app"));
        assert!(!found.exec_refused("/app"));
        // What a program that started prints about another file.
        for line in [
            "exec format error",
            "exec /helper: exec format error",
            "fork/exec /app: exec format error",
            "app: exec /app: exec format error",
            "/app: 1: /helper: Exec format error",
            "OSError: [Errno 8] Exec format error: '/helper'",
        ] {
            assert!(!outcome(Some(1), line).exec_refused("/app"), "{line}");
        }
    }

    // TASK-1207. The lines are those of crun 1.32 and 1.19.1, and of tini 0.19.0 built with musl.
    #[test]
    fn crun_and_a_musl_tini_say_that_the_kernel_refused_the_program() {
        let crun = |path: &str| {
            format!("  \"msg\": \"exec container process `{path}`: Exec format error\",")
        };
        let tini = "[FATAL tini (7)] exec /app failed: Exec format error";
        let refused = |code, line: &str, entrypoint, behind_init| {
            outcome(code, line).start_refused(entrypoint, behind_init)
        };
        for (path, entrypoint) in [
            ("/usr/bin/app", "app"),
            ("//usr/bin/app", "app"),
            ("/usr/bin/app", "bin/app"),
            ("/usr/./bin/app", "./bin/app"),
            ("/usr/../usr/bin/app", "../usr/bin/app"),
        ] {
            assert!(refused(Some(1), &crun(path), entrypoint, None), "{path}");
            assert!(!refused(Some(0), &crun(path), entrypoint, None), "{path}");
            assert!(!refused(None, &crun(path), entrypoint, None), "{path}");
        }
        let old = "Error: crun: exec container process `/usr/bin/app`: Exec format error: OCI runtime error";
        assert!(refused(Some(126), old, "app", None));
        assert!(refused(Some(1), tini, "/tini", Some("/app")));
        // Another file, another error, and a tini that `--init` did not add.
        for (path, entrypoint) in [
            ("/usr/bin/helper", "app"),
            ("/usr/bin/my-app", "app"),
            ("/usr/sbin/app", "bin/app"),
        ] {
            assert!(!refused(Some(1), &crun(path), entrypoint, None), "{path}");
        }
        let gone = old.replace("Exec format error", "Permission denied");
        assert!(!refused(Some(1), &gone, "app", None));
        assert!(!refused(Some(1), tini, "/tini", None));
        for line in [
            "[FATAL tini (7)] exec /helper failed: Exec format error",
            "app: [FATAL tini (7)] exec /app failed: Exec format error",
            "[FATAL tini (7)] exec /app failed: No such file or directory",
            "exec /app failed: Exec format error",
        ] {
            assert!(!refused(Some(1), line, "/tini", Some("/app")), "{line}");
        }
        assert!(!refused(Some(3), tini, "/tini", Some("/app")));
        // Each of these had a warning in 2.11.0.
        for (code, says) in [
            (125, Started::Never),
            (125, Started::Unclear),
            (1, Started::Unclear),
            (139, Started::Yes),
        ] {
            let mut warned = outcome(Some(code), &crun("/usr/bin/app"));
            warned.engine_says_started = Some(says);
            assert!(!warned.start_refused("app", None), "{code} {says:?}");
        }
    }

    #[test]
    fn a_refusal_at_the_time_limit_counts_unless_the_container_runs() {
        // TASK-1206. Docker gives a start time for a refused program too.
        let crun = "exec container process `/usr/bin/app`: Exec format error";
        let tini = "[FATAL tini (7)] exec app failed: Exec format error";
        for (line, entrypoint, init) in [
            ("exec /app: exec format error\n", "/app", None),
            (crun, "app", None),
            (tini, "/tini", Some("app")),
        ] {
            for (says, code, unproven, proven) in [
                (Started::Unclear, None, true, false),
                (Started::Never, None, true, false),
                // Tini exits 1 then.
                (Started::Unclear, Some(255), init.is_none(), false),
                (Started::Yes, Some(1), false, true),
                (Started::Yes, Some(255), false, init.is_none()),
                (Started::Yes, Some(0), false, false),
                (Started::Yes, None, false, false),
            ] {
                let case = format!("{line} {says:?} {code:?}");
                let mut slow = outcome(None, line);
                slow.engine_says_started = Some(says);
                slow.code_at_limit = code;
                assert!(!slow.refused_at_limit(entrypoint, init), "in time: {case}");
                slow.timed_out = true;
                let found = slow.refused_at_limit(entrypoint, init);
                assert_eq!(found, unproven, "{case}");
                let found = slow.start_refused(entrypoint, init);
                assert_eq!(found, proven, "{case}");
                // Another program, and a tini that `--init` did not add.
                let other = init.map_or("/other", |_| entrypoint);
                assert!(!slow.refused_at_limit(other, None), "{case}");
                assert!(!slow.start_refused(other, None), "{case}");
            }
        }
    }

    #[test]
    fn the_exit_code_of_an_ended_container_is_split_from_the_answer() {
        for (nerdctl, answer, rest, code) in [
            (
                false,
                "2026-12-22T09:13:10Z|exited|255\n",
                "2026-12-22T09:13:10Z|exited",
                Some(255),
            ),
            (
                false,
                "2026-12-22 01:13:17 -0800 PST|stopped|1",
                "2026-12-22 01:13:17 -0800 PST|stopped",
                Some(1),
            ),
            (
                false,
                "2026-12-22T09:13:10Z|running|1",
                "2026-12-22T09:13:10Z|running",
                None,
            ),
            (false, "2026-12-22T09:13:10Z", "2026-12-22T09:13:10Z", None),
            (true, "exited||255\n", "exited|", Some(255)),
            (true, "running||1\n", "running|", None),
            (true, "|a|b|0", "|a|b", None),
            (true, "|no users found", "|no users found", None),
        ] {
            assert_eq!(split_code(answer, nerdctl), (rest, code), "{answer:?}");
        }
    }

    #[test]
    fn two_smoke_runs_of_one_pid_never_share_a_container_name() {
        assert_ne!(container_name(), container_name());
    }

    #[test]
    fn only_the_zero_time_says_that_the_container_never_started() {
        // TASK-415. What docker 29.10 and podman 5.4 print for a program that ran.
        for ran in [
            "2026-12-22T09:13:10.379108087Z\n",
            "2026-12-22 01:13:17.789920954 -0800 PST\n",
        ] {
            assert_eq!(start_time(ran), Started::Yes, "{ran:?}");
        }
        // And for a container that never started.
        for never in ["0001-01-01T00:00:00Z\n", "0001-01-01 00:00:00 +0000 UTC\n"] {
            assert_eq!(start_time(never), Started::Never, "{never:?}");
        }
        // Answers of another shape prove nothing.
        for not in ["\n", "", "<no value>\n", "not-a-time\n", "2026\n"] {
            assert_eq!(start_time(not), Started::Unclear, "{not:?}");
        }
    }

    #[test]
    fn only_a_clear_answer_of_nerdctl_says_that_the_container_never_started() {
        // TASK-746. What nerdctl 2.4.3 answers, then answers that prove nothing.
        let fatal = "time=\"2026-12-22T09:50:55-08:00\" level=fatal msg=\"no users found\"";
        let gone = "level=fatal msg=\"1 errors: [no such object scratchsmith-smoke-1-2]\"";
        for (code, stdout, stderr, run_stderr, expected) in [
            (0, "exited|\n", "", "", Started::Yes),
            (0, "running|\n", "", "", Started::Yes),
            (
                0,
                "|failed to create shim task\n",
                "",
                fatal,
                Started::Never,
            ),
            (1, "", gone, fatal, Started::Never),
            (1, "", gone, "app: failed", Started::Unclear),
            (
                1,
                "",
                "cannot access containerd socket",
                fatal,
                Started::Unclear,
            ),
            (0, "|\n", "failed to inspect Task", fatal, Started::Unclear),
            (0, "created|\n", "", fatal, Started::Unclear),
            (0, "\n", "", fatal, Started::Unclear),
        ] {
            let mut got = outcome(Some(code), stderr);
            got.stdout = stdout.into();
            assert_eq!(nerdctl_started(&got, run_stderr), expected, "{got:?}");
        }
    }

    #[test]
    fn an_app_that_prints_the_phrase_is_not_a_loader_failure() {
        // TASK-211: the app started and failed to open one of its own files.
        for line in [
            "open /data/config.yml: no such file or directory",
            "error: /usr/libexec/helper: no such file or directory",
            "executor: cache dir: No such file or directory",
            "fork/exec /usr/bin/helper: no such file or directory",
        ] {
            assert!(!outcome(Some(1), line).loader_failed(), "{line}");
        }
        // A known limit: an app's own failed exec of a helper reads like the runtime's line.
        let line = "myapp: exec /helper: No such file or directory";
        assert!(outcome(Some(1), line).loader_failed(), "{line}");
    }

    #[test]
    fn a_bounded_run_returns_the_exit_code_and_output() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo out; echo err >&2; exit 3"]);
        let limit = std::time::Duration::from_secs(10);
        let got = run_bounded(cmd, limit, limit, true, || panic!("not at the limit")).unwrap();
        assert_eq!(got.code, Some(3));
        assert_eq!(
            (got.stdout.as_str(), got.stderr.as_str()),
            ("out\n", "err\n")
        );
    }

    #[test]
    fn a_bounded_run_holds_only_the_tail_of_its_output() {
        // TASK-333 (F20). The packed binary writes the smoke run's output, so it is bounded.
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "head -c 300000 /dev/zero | tr '\\0' a >&2; echo last >&2; exit 1",
        ]);
        let limit = std::time::Duration::from_secs(30);
        let got = run_bounded(cmd, limit, limit, true, || panic!("not at the limit")).unwrap();
        // docs/reference.md promises the last 64 KiB, so pin the number, not the constant.
        assert_eq!(got.stderr.len(), 64 * 1024);
        assert!(
            got.stderr.ends_with("alast\n"),
            "{}",
            &got.stderr[got.stderr.len() - 9..]
        );
    }

    #[test]
    fn a_bounded_run_that_ignores_sigterm_ends_at_the_limit() {
        // A PID 1 with no handler ignores SIGTERM. `stop` stands in for `rm -f` and does
        // nothing here, so the grace runs out and the process is killed.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "trap '' TERM; exec sleep 30"]);
        let short = std::time::Duration::from_millis(200);
        let stopped = std::cell::Cell::new(false);
        let start = std::time::Instant::now();
        let got = run_bounded(cmd, short, short, true, || stopped.set(true)).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert!(stopped.get());
        assert_eq!(got.code, None);
        assert!(!got.loader_failed());
    }

    #[test]
    fn an_app_nonzero_exit_is_not_a_loader_failure() {
        // The binary started fine and chose to exit non-zero (e.g. bad args).
        assert!(!outcome(Some(2), "error: missing subcommand").loader_failed());
        // A run stopped at the limit has no code.
        assert!(!outcome(None, "").loader_failed());
    }

    #[test]
    fn stops_a_run_at_its_limit() {
        // The child of the test below. On its own it does nothing.
        if std::env::var_os("FAKE_LOG").is_some() {
            let outcome = smoke_run(Runtime::Docker, "x", None, &[], 1).unwrap();
            assert_eq!(outcome.code, None);
        }
    }

    #[test]
    fn a_container_removed_at_the_limit_is_not_removed_again() {
        // TASK-415. The fake `rm` ends the run, as a real one does. It prints the name when it
        // removed a container, and nothing when it found none: then the drop tries again.
        let dir = crate::tempdir::private_tempdir(".tmp").unwrap();
        for (says, removals) in [("echo \"$3\"", 1), (":", 2)] {
            let (log, docker) = (dir.path().join("log"), dir.path().join("docker"));
            let script = format!(
                "#!/bin/sh\necho \"$1\" >> \"$FAKE_LOG\"\ncase \"$1\" in\n\
                 run) echo $$ > \"$FAKE_LOG.pid\"; exec sleep 30 ;;\n\
                 rm) kill \"$(cat \"$FAKE_LOG.pid\")\" 2>/dev/null; {says} ;;\nesac\n"
            );
            crate::test_support::write_program(&docker, script);
            let path = format!(
                "{}:{}",
                dir.path().display(),
                std::env::var("PATH").unwrap()
            );
            let envs = [("PATH", path), ("FAKE_LOG", log.display().to_string())];
            crate::test_support::rerun("smoke::tests::stops_a_run_at_its_limit", envs).unwrap();
            let calls = std::fs::read_to_string(&log).unwrap();
            let expected = format!("run\ninspect\n{}", "rm\n".repeat(removals));
            assert_eq!(calls, expected, "{says}");
            std::fs::remove_file(&log).unwrap();
        }
    }

    // A smoke run names the platform only for an image of another architecture than the host's.
    #[test]
    fn a_foreign_image_smokes_with_its_platform() {
        use goblin::elf::header::{EM_386, EM_AARCH64, EM_MIPS, EM_RISCV, EM_X86_64};
        let smoke_platform = |number, is_64| {
            smoke_platform(Some(Machine {
                number,
                is_64,
                big_endian: false,
            }))
        };
        let host = crate::resolver::host_machine();
        assert_eq!(smoke_platform(host, true), None);
        assert_eq!(super::smoke_platform(None), None);
        // TASK-1196: each machine with an image architecture of its own is named too.
        assert_eq!(
            smoke_platform(EM_RISCV, true).as_deref(),
            Some("linux/riscv64")
        );
        assert_eq!(smoke_platform(EM_386, false).as_deref(), Some("linux/386"));
        assert_eq!(smoke_platform(EM_MIPS, false), None);
        let (other, arch) = match host {
            EM_AARCH64 => (EM_X86_64, "linux/amd64"),
            _ => (EM_AARCH64, "linux/arm64"),
        };
        assert_eq!(smoke_platform(other, true).as_deref(), Some(arch));
        // Only an amd64 CPU runs `386` programs itself.
        assert_eq!(host_cpu_runs("linux/386"), host == EM_X86_64);
        assert!(!host_cpu_runs(arch) && !host_cpu_runs("linux/arm"));
    }

    #[test]
    fn a_foreign_image_that_the_kernel_could_not_exec_reads_as_a_missing_emulator() {
        let failed = |code, line: &str| outcome(code, line).exec_format_failed();
        // crun names the file that it found for a bare entrypoint, and tini the program.
        for line in [
            "exec /app: exec format error\n",
            "Error: crun: exec container process `//usr/bin/app`: Exec format error: OCI runtime error",
            "[FATAL tini (7)] exec /app failed: Exec format error",
        ] {
            assert!(failed(Some(1), line), "{line}");
            assert!(!failed(Some(0), line) && !failed(None, line), "{line}");
        }
        assert!(!failed(Some(1), "exec /app: no such file or directory\n"));
        // nerdctl's own warning, which it prints also if the program starts.
        let warning =
            "level=warning msg=\"Platform \\\"linux/arm\\\" seems incompatible with the host \
                       platform \\\"linux/amd64\\\". If you see \\\"exec format error\\\", see \
                       https://github.com/\"\n";
        assert!(!failed(Some(3), warning));
        assert!(failed(
            Some(1),
            &format!("{warning}exec /app: exec format error\n")
        ));
    }
}
