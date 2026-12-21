//! Run a packed image once (`--smoke`) and judge whether it started. Also the clap value
//! parsers for `--label` and `--env`.

use crate::image::{bare_entry_error, host_architecture, image_architecture, Runtime};
use anyhow::{Context, Result};
use std::process::Command;

/// The `--platform` a smoke run passes, `linux/<arch>`, when the image's architecture is not
/// the host's. The runtime then runs it under emulation, or fails with `exec format error`.
#[must_use]
pub fn smoke_platform(machine: Option<u16>) -> Option<String> {
    let arch = image_architecture(machine);
    (arch != host_architecture()).then(|| format!("linux/{arch}"))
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

/// The result of running a packed image once.
#[derive(Debug, Clone)]
pub struct SmokeOutcome {
    /// Process exit code, or `None` if the container was killed (e.g. timeout).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl SmokeOutcome {
    /// True when the kernel could not exec the entrypoint at all: a foreign-arch image on a
    /// host with no emulator registered for that arch (`binfmt_misc`).
    #[must_use]
    pub fn exec_format_failed(&self) -> bool {
        self.stderr
            .to_ascii_lowercase()
            .contains("exec format error")
    }

    /// True when the dynamic loader failed to start the binary — a missing library,
    /// missing interpreter, or bad exec. This is the staging failure a smoke-run
    /// exists to catch, distinct from the app's own non-zero exit.
    pub fn loader_failed(&self) -> bool {
        matches!(self.code, Some(126) | Some(127))
            || self.stderr.contains("error while loading shared libraries")
            || self.stderr.contains("cannot open shared object file")
            // musl's loader: a missing library, and a symbol no loaded library defines.
            || self.stderr.contains("Error loading shared library")
            || self.stderr.contains("Error relocating")
            // glibc's ld.so refusing a binary that needs a newer library version, such as
            // "version `GLIBC_2.38' not found (required by /app)", which exits 1.
            || self.stderr.contains("not found (required by")
            || self.stderr.contains("version lookup error")
            || self.stderr.lines().any(exec_not_found)
    }

    /// Exit code 125, which docker, podman and nerdctl use when they cannot run the image at
    /// all. A program can exit 125 itself too, so the code alone does not tell them apart.
    #[must_use]
    pub fn runtime_failed(&self) -> bool {
        self.code == Some(125)
    }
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

/// Run the packed image once (`<runtime> run --rm <tag> <args>`) under a timeout, so a
/// missing-library or missing-loader failure is caught before the image is trusted.
/// A timeout is treated as "started" — a long-running entrypoint is not a failure.
///
/// # Errors
///
/// Fails when the runtime cannot be started or waited for. A container that fails is not an error:
/// the outcome tells.
pub fn smoke_run(
    runtime: Runtime,
    tag: &str,
    platform: Option<&str>,
    args: &[&str],
    timeout_secs: u32,
) -> Result<SmokeOutcome> {
    // A name, so the container can be removed at the limit. Signalling the CLI is not enough:
    // it forwards SIGTERM to the container, and a PID 1 with no handler ignores it, so the
    // CLI waits for good.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let name = format!("scratchsmith-smoke-{}-{nanos}", std::process::id());
    let mut cmd = Command::new(runtime.binary());
    cmd.args(["run", "--rm", "--name", &name]);
    if let Some(platform) = platform {
        cmd.args(["--platform", platform]);
    }
    cmd.arg(tag).args(args);
    let remove = || {
        let _ = Command::new(runtime.binary())
            .args(["rm", "-f", &name])
            .output();
    };
    let limit = std::time::Duration::from_secs(timeout_secs.into());
    run_bounded(cmd, limit, SMOKE_GRACE, remove)
        .with_context(|| format!("running {} run for the smoke test", runtime.binary()))
}

// How long the CLI gets to exit once its container is removed, before it is killed.
const SMOKE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

// Run `cmd` to completion or until `limit`. At the limit, call `stop` and give the process
// `grace` to exit, then kill it. A run stopped at the limit has no exit code.
fn run_bounded(
    mut cmd: Command,
    limit: std::time::Duration,
    grace: std::time::Duration,
    stop: impl FnOnce(),
) -> Result<SmokeOutcome> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Drain both pipes on threads, so a chatty process cannot fill one and stall.
    // The packed binary writes them, so only their tails are held (TASK-333).
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let bytes = pipe.map_or_else(Vec::new, |pipe| {
                crate::proc::read_tail(pipe, crate::proc::STDERR_KEPT)
            });
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let wait_until = |child: &mut std::process::Child, deadline: std::time::Instant| loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if std::time::Instant::now() >= deadline => return Ok(None),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(e),
        }
    };
    let start = std::time::Instant::now();
    let status = match wait_until(&mut child, start + limit)? {
        Some(status) => status.code(),
        None => {
            stop();
            if wait_until(&mut child, std::time::Instant::now() + grace)?.is_none() {
                let _ = child.kill();
                child.wait()?;
            }
            None
        }
    };
    Ok(SmokeOutcome {
        code: status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(code: Option<i32>, stderr: &str) -> SmokeOutcome {
        SmokeOutcome {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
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
        // Exit code 125 is the runtime's own failure: the binary never ran.
        assert!(outcome(Some(125), "docker: Error response from daemon").runtime_failed());
        assert!(!outcome(Some(1), "").runtime_failed());
        assert!(!outcome(None, "").runtime_failed());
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
        let got = run_bounded(cmd, limit, limit, || panic!("not at the limit")).unwrap();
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
        let got = run_bounded(cmd, limit, limit, || panic!("not at the limit")).unwrap();
        // docs/usage.md promises the last 64 KiB, so pin the number, not the constant.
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
        let got = run_bounded(cmd, short, short, || stopped.set(true)).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert!(stopped.get());
        assert_eq!(got.code, None);
        assert!(!got.loader_failed());
    }

    #[test]
    fn an_app_nonzero_exit_is_not_a_loader_failure() {
        // The binary started fine and chose to exit non-zero (e.g. bad args).
        assert!(!outcome(Some(2), "error: missing subcommand").loader_failed());
        // A timeout (code None) means it started and kept running.
        assert!(!outcome(None, "").loader_failed());
    }

    // A smoke run names the platform only for an image of another architecture than the
    // host's, and a run the kernel could not exec reads as a missing emulator.
    #[test]
    fn a_foreign_image_smokes_with_its_platform() {
        use goblin::elf::header::{EM_AARCH64, EM_RISCV, EM_X86_64};
        let host = crate::resolver::host_machine();
        assert_eq!(smoke_platform(Some(host)), None);
        assert_eq!(smoke_platform(None), None);
        assert_eq!(smoke_platform(Some(EM_RISCV)), None);
        let (other, arch) = match host {
            EM_AARCH64 => (EM_X86_64, "linux/amd64"),
            _ => (EM_AARCH64, "linux/arm64"),
        };
        assert_eq!(smoke_platform(Some(other)).as_deref(), Some(arch));
        let outcome = |stderr: &str| SmokeOutcome {
            code: Some(255),
            stdout: String::new(),
            stderr: stderr.into(),
        };
        assert!(outcome("exec /app: exec format error\n").exec_format_failed());
        assert!(!outcome("exec /app: no such file or directory\n").exec_format_failed());
    }
}
