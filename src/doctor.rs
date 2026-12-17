//! `scratchsmith doctor`: report which external tools are available and what each
//! is for, so a user can see what will and won't work before packing.

use anyhow::Result;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

// A version command answers in well under a second. A stuck tool or wrapper must not hold up
// the report. `NO_ANSWER` names this limit.
const PROBE_LIMIT: Duration = Duration::from_secs(5);
const NO_ANSWER: &str = "did not answer within 5 seconds, so doctor stopped it";
const RPMDB_NO_ANSWER: &str = "`rpmdb --help` did not answer within 5 seconds, so doctor stopped \
     it and cannot tell whether `--packages image` works";

/// A probe that did not end within its limit.
struct TimedOut;

struct Tool {
    name: &'static str,
    version_args: &'static [&'static str],
    purpose: &'static str,
    hint: &'static str,
}

// ldconfig lives in a system sbin that may be off PATH, so it gets extra candidates.
const TOOLS: &[Tool] = &[
    Tool {
        name: "ldconfig",
        version_args: &["--version"],
        purpose: "regenerate the loader cache (dynamic glibc binaries only)",
        hint: "install glibc tools (libc-bin)",
    },
    Tool {
        name: "docker",
        version_args: &["--version"],
        purpose: "load the image into a container engine (default --runtime)",
        hint: "install Docker",
    },
    Tool {
        name: "podman",
        version_args: &["--version"],
        purpose: "load the image (--runtime podman) — a Docker alternative",
        hint: "install Podman",
    },
    Tool {
        name: "nerdctl",
        version_args: &["--version"],
        purpose: "load the image (--runtime nerdctl) — a Docker alternative",
        hint: "install nerdctl",
    },
    Tool {
        name: "strip",
        version_args: &["--version"],
        purpose: "--strip (shrink the binary and libraries)",
        hint: "install binutils",
    },
    Tool {
        name: "syft",
        version_args: &["version"],
        purpose: "--sbom (generate the SBOM)",
        hint: "https://github.com/anchore/syft",
    },
    Tool {
        name: "grype",
        version_args: &["version"],
        purpose: "--scan (vulnerability scan)",
        hint: "https://github.com/anchore/grype",
    },
    Tool {
        name: "cosign",
        version_args: &["version"],
        purpose: "--sign (sign the pushed image or index, attest any SBOM) and verify",
        hint: "https://github.com/sigstore/cosign",
    },
    Tool {
        name: "upx",
        version_args: &["--version"],
        purpose: "--upx (compress the packed binary further)",
        hint: "install upx",
    },
    Tool {
        name: "tini",
        version_args: &["--version"],
        purpose: "--init (minimal pid-1 init wrapping the entrypoint)",
        hint: "install tini",
    },
    // On a host that keeps every locale in a locale-archive, compiling is the only way to
    // stage one, so a missing localedef turns --locale into a pack-time failure.
    Tool {
        name: "localedef",
        version_args: &["--version"],
        purpose: "--locale, glibc binaries only (compile a locale the host has no directory for)",
        hint: "install glibc tools (libc-bin) and the locale sources (locales)",
    },
    // Absent on every host that is not Debian-based, and that is fine: an rpm host uses rpm,
    // and with neither the report says `null` and the SBOM is as it was.
    Tool {
        name: "dpkg-query",
        version_args: &["--version"],
        purpose: "--packages (name the package that owns each bundled library)",
        hint: "present on Debian and Ubuntu; an rpm host uses rpm, below",
    },
    // `pack go` builds with the host's Go, and only that one: it sets GOTOOLCHAIN=local.
    Tool {
        name: "go",
        version_args: &["version"],
        purpose: "pack go (build a Go program from its module)",
        hint: "https://go.dev/dl/",
    },
    // cgo runs `$CC`, which is gcc unless CC names another compiler.
    Tool {
        name: "gcc",
        version_args: &["--version"],
        purpose: "pack go --cgo (the C compiler Go uses, unless CC names another)",
        hint: "install gcc (pack go --cgo runs $CC instead when CC is set; doctor checks gcc only)",
    },
    // The rpm half of --packages. `rpmdb` ships in the same package as `rpm`.
    Tool {
        name: "rpm",
        version_args: &["--version"],
        purpose: "--packages on an rpm host (Fedora, RHEL and their relatives)",
        hint: "present on rpm-based hosts; a host with neither gets no package data, and --packages image fails there, as does sbom with --sbom or --scan",
    },
];

/// One tool's availability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolStatus {
    pub name: &'static str,
    /// The tool's version (its `Version:` or `GitVersion:` line, else the first line) when
    /// found; `None` when absent. `Some("no answer")` (tini: then its path) when the tool did not
    /// answer within `PROBE_LIMIT`, with `limit` set to `NO_ANSWER`.
    pub version: Option<String>,
    pub purpose: &'static str,
    pub hint: &'static str,
    /// Set when the tool is present and cannot do all of its job on this host.
    pub limit: Option<&'static str>,
}

/// Probe every known tool. Always succeeds — reporting absence is the job.
pub fn probe() -> Vec<ToolStatus> {
    TOOLS.iter().map(probe_tool).collect()
}

/// Print the report. `doctor` itself always exits 0; missing tools are informational.
pub fn run() -> Result<()> {
    for status in probe() {
        match &status.version {
            Some(v) => match status.limit {
                None => println!("  ok    {:10} {}  ({})", status.name, v, status.purpose),
                Some(limit) => println!(
                    "  warn  {:10} {}  ({}) — {}",
                    status.name, v, status.purpose, limit
                ),
            },
            None => println!(
                "  MISS  {:10} not found — {}; {}",
                status.name, status.purpose, status.hint
            ),
        }
    }
    Ok(())
}

fn probe_tool(tool: &Tool) -> ToolStatus {
    if tool.name == "tini" {
        return tini_status(tool, crate::stager::find_tini().ok());
    }
    let version = match locate(tool.name, tool.version_args) {
        Ok(found) => found.map(|out| version_text(&out)),
        Err(TimedOut) => {
            return ToolStatus {
                name: tool.name,
                version: Some("no answer".to_string()),
                purpose: tool.purpose,
                hint: tool.hint,
                limit: Some(NO_ANSWER),
            }
        }
    };
    // `rpmdb` ships with `rpm`, so its help text is asked only where rpm answered.
    let limit = (tool.name == "rpm" && version.is_some())
        .then(|| {
            let mut rpmdb = Command::new("rpmdb");
            rpmdb.arg("--help").env("LC_ALL", "C");
            let Ok(out) = run_limited(rpmdb, PROBE_LIMIT) else {
                return Some(RPMDB_NO_ANSWER);
            };
            // Both streams joined, stdout then stderr: the help text can come on either.
            let help = out.map(|out| [out.stdout, out.stderr].concat());
            rpm_records_limit(help.as_ref().map(|text| String::from_utf8_lossy(text)))
        })
        .flatten();
    ToolStatus {
        name: tool.name,
        version,
        purpose: tool.purpose,
        hint: tool.hint,
        limit,
    }
}

// tini is probed where `--init` looks, not on PATH, so `doctor` names the binary a pack would
// stage. `picked` is `find_tini`'s answer: the path, and a warning when it is dynamic.
fn tini_status(tool: &Tool, picked: Option<(PathBuf, Option<String>)>) -> ToolStatus {
    let (version, limit) = match picked {
        None => (None, None),
        Some((path, warning)) => {
            // A timed-out tini row shows only the timeout, not also the dynamic-link warning.
            let (version, limit) = match run_version(&path, tool.version_args) {
                Err(TimedOut) => ("no answer".to_string(), Some(NO_ANSWER)),
                Ok(found) => (
                    found
                        .map(|out| version_text(&out))
                        .unwrap_or_else(|| "version unknown".to_string()),
                    warning.is_some().then_some(
                        "dynamically linked, so --init stages it with a warning; install \
                         tini-static for an init that needs nothing from the image",
                    ),
                ),
            };
            (Some(format!("{version} ({})", path.display())), limit)
        }
    };
    ToolStatus {
        name: tool.name,
        version,
        purpose: tool.purpose,
        hint: tool.hint,
        limit,
    }
}

// The package records for `--packages sbom` and `image` come from `rpmdb --exportdb`, and an
// old rpm (4.11 on CentOS 7 and Amazon Linux 2) does not have it. It answers every other
// question, so without this line the user learns it from a failed pack. The help text is the
// cheap way to ask: the export itself reads every package on the host.
fn rpm_records_limit(rpmdb_help: Option<impl AsRef<str>>) -> Option<&'static str> {
    let has_export = rpmdb_help.is_some_and(|help| help.as_ref().contains("--exportdb"));
    (!has_export).then_some(
        "no `rpmdb --exportdb` here (an rpm too old for it, or no `rpmdb` on PATH), so \
         `--packages image` fails, as does `--packages sbom` with `--sbom` or `--scan`; \
         `--packages report` works",
    )
}

// Try the bare name (PATH) then the system sbins where ldconfig usually lives, and return the
// first answer to the tool's own version command. cosign takes no `--version`, only `version`.
// With no answer, a candidate that timed out makes the whole tool a timeout.
fn locate(name: &str, version_args: &[&str]) -> Result<Option<String>, TimedOut> {
    let mut timed_out = false;
    for candidate in [
        name.to_string(),
        format!("/usr/sbin/{name}"),
        format!("/sbin/{name}"),
    ] {
        if candidate.contains('/') && !std::path::Path::new(&candidate).exists() {
            continue;
        }
        match run_version(std::path::Path::new(&candidate), version_args) {
            Ok(Some(out)) => return Ok(Some(out)),
            Ok(None) => {}
            Err(TimedOut) => timed_out = true,
        }
    }
    if timed_out {
        Err(TimedOut)
    } else {
        Ok(None)
    }
}

fn run_version(path: &std::path::Path, args: &[&str]) -> Result<Option<String>, TimedOut> {
    // GOTOOLCHAIN=local: in a module that asks for a newer Go, `go version` would otherwise
    // download that toolchain and report it instead of the one `pack go` uses.
    let mut command = Command::new(path);
    command.args(args).env("GOTOOLCHAIN", "local");
    let Some(out) = run_limited(command, PROBE_LIMIT)? else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let text = if text.trim().is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        text.into_owned()
    };
    Ok(Some(text))
}

// Run `command` to its end and capture the head of its output, or kill its whole process group
// at `limit`. Both pipes must reach EOF in time too: a background child of the tool can hold
// one open after the tool exits. `None`: the command did not start.
fn run_limited(mut command: Command, limit: Duration) -> Result<Option<Output>, TimedOut> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::proc::own_group(&mut command);
    // Watched, so a Ctrl-C reaches the probe's group too.
    let Ok(mut child) = crate::proc::spawn_watched(&mut command) else {
        return Ok(None);
    };
    let deadline = Instant::now() + limit;
    let (tx, rx) = std::sync::mpsc::channel();
    let pipes: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|p| Box::new(p) as _),
        child.stderr.take().map(|p| Box::new(p) as _),
    ];
    let mut open = 0;
    for (i, pipe) in pipes.into_iter().enumerate() {
        let Some(pipe) = pipe else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((i, read_head(pipe, crate::proc::STDERR_KEPT)));
        });
        open += 1;
    }
    // A drain thread whose pipe a process outside the group holds open is left behind.
    let mut out = [Vec::new(), Vec::new()];
    for _ in 0..open {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((i, bytes)) => out[i] = bytes,
            Err(_) => return Err(stop(&mut child)),
        }
    }
    // Both pipes are at EOF, so the tool has exited or is about to, unless it closed them itself.
    loop {
        match crate::proc::try_reap(&mut child) {
            Ok(Some(status)) => {
                let [stdout, stderr] = out;
                return Ok(Some(Output {
                    status,
                    stdout,
                    stderr,
                }));
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(1)),
            _ => return Err(stop(&mut child)),
        }
    }
}

// Kill `child`'s group and reap it. The only caller of `kill_group` here, and only ever reached
// with `child` unreaped: the one reap that returns a status above returns at once.
fn stop(child: &mut std::process::Child) -> TimedOut {
    crate::proc::kill_group(child);
    let _ = child.kill();
    crate::proc::reap(child);
    TimedOut
}

// The first `max` bytes of `pipe`: `version_text` reads the head. The rest is read and dropped,
// so the tool never blocks on a full pipe, and EOF still marks its end.
fn read_head(mut pipe: impl Read, max: usize) -> Vec<u8> {
    let mut head = Vec::new();
    let _ = (&mut pipe).take(max as u64).read_to_end(&mut head);
    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
    head
}

// The version to show. syft and grype open with `Application: syft` and cosign with an ASCII
// banner, so a `Version:` or `GitVersion:` line wins over the first line.
fn version_text(s: &str) -> String {
    let keyed = s.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        (matches!(key.trim(), "Version" | "GitVersion") && !value.is_empty()).then_some(value)
    });
    keyed
        .unwrap_or_else(|| s.lines().next().unwrap_or(""))
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_reports_every_known_tool() {
        let statuses = probe();
        assert_eq!(statuses.len(), TOOLS.len());
        // strip is optional; when the host does have it, probe() must report it —
        // a regression signal on capable hosts (incl. CI), without requiring the tool.
        let host_has_strip = Command::new("strip")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !host_has_strip {
            return crate::test_support::skip_optional("strip is not on PATH");
        }
        let strip = statuses.iter().find(|s| s.name == "strip").unwrap();
        assert!(
            strip.version.is_some(),
            "strip is on PATH but probe missed it"
        );
    }

    #[test]
    fn an_rpm_without_the_export_option_is_limited() {
        // The line that matters from the help of rpm 4.14 and newer, and from rpm 4.11.
        let new = "  --exportdb    export database to stdout header list";
        let old = "  --initdb      initialize database\n  --rebuilddb   rebuild database";
        assert!(rpm_records_limit(Some(new)).is_none());
        assert!(rpm_records_limit(Some(old)).is_some_and(|l| l.contains("--exportdb")));
        // No rpmdb to ask at all: the records cannot be built either.
        assert!(rpm_records_limit(None::<&str>).is_some());
    }

    fn tini_tool() -> &'static Tool {
        TOOLS.iter().find(|t| t.name == "tini").unwrap()
    }

    #[test]
    fn tini_reports_the_binary_init_would_stage() {
        // Not executable, so no version answers: the path still shows, and nothing is limited.
        let picked = (PathBuf::from("/nonexistent/tini-static"), None);
        let status = tini_status(tini_tool(), Some(picked));
        assert_eq!(
            status.version.as_deref(),
            Some("version unknown (/nonexistent/tini-static)")
        );
        assert!(status.limit.is_none());
    }

    #[test]
    fn a_dynamic_tini_is_limited_and_no_tini_is_missing() {
        let picked = (
            PathBuf::from("/nonexistent/tini"),
            Some("dynamic".to_string()),
        );
        let status = tini_status(tini_tool(), Some(picked));
        assert!(status.version.is_some());
        assert!(status.limit.is_some_and(|l| l.contains("tini-static")));

        let status = tini_status(tini_tool(), None);
        assert!(status.version.is_none() && status.limit.is_none());
    }

    #[test]
    fn the_limit_text_matches_the_limit() {
        let within = format!("within {},", crate::proc::limit_text(PROBE_LIMIT));
        assert!(NO_ANSWER.contains(&within), "{NO_ANSWER}");
        assert!(RPMDB_NO_ANSWER.contains(&within), "{RPMDB_NO_ANSWER}");
    }

    #[test]
    fn the_limit_stops_a_hang_and_a_child_that_holds_the_pipe() {
        let limit = Duration::from_millis(300);
        for script in ["sleep 30", "sleep 30 & echo early"] {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            let started = Instant::now();
            assert!(run_limited(command, limit).is_err(), "{script}");
            assert!(started.elapsed() < Duration::from_secs(5), "{script}");
        }
        let mut command = Command::new("sh");
        command.args(["-c", "echo out; echo err >&2"]);
        let out = run_limited(command, limit).ok().flatten().unwrap();
        assert_eq!(
            (&out.stdout[..], &out.stderr[..]),
            (&b"out\n"[..], &b"err\n"[..])
        );
        assert!(matches!(
            run_limited(Command::new("/nonexistent/tool"), limit),
            Ok(None)
        ));
    }

    #[test]
    fn probes_a_tool() {
        // The stand-in of `an_interrupt_stops_a_probe_and_what_it_started`. On its own it does
        // nothing.
        let Some(dir) = std::env::var_os(crate::proc::tests::STAND_IN) else {
            return;
        };
        let mut command = Command::new("sh");
        command.args(crate::proc::tests::tool_args(std::path::Path::new(&dir)));
        let _ = run_limited(command, Duration::from_secs(60));
    }

    #[test]
    fn an_interrupt_stops_a_probe_and_what_it_started() {
        // TASK-556. A probe leads a group of its own, so scratchsmith passes a Ctrl-C on to it.
        let ended = crate::proc::tests::stand_in_ends_by(
            "doctor::tests::probes_a_tool",
            &[],
            rustix::process::Signal::INT,
        );
        assert!(
            ended.interrupted(),
            "the probe did not run its SIGINT handler"
        );
        assert!(ended.tool(), "the probe is still running");
        assert!(ended.grandchild(), "the probe's child is still running");
        assert!(
            ended.grandchild_interrupted(),
            "the probe's child did not run its SIGINT handler"
        );
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&ended.status),
            Some(rustix::process::Signal::INT.as_raw())
        );
    }

    #[test]
    fn read_head_keeps_the_first_bytes_and_reads_to_the_end() {
        let mut pipe: &[u8] = b"abcdef";
        assert_eq!(read_head(&mut pipe, 3), b"abc");
        assert!(pipe.is_empty());
    }

    #[test]
    fn a_missing_tool_reports_no_version() {
        assert!(matches!(
            locate("scratchsmith-definitely-not-a-real-tool", &["--version"]),
            Ok(None)
        ));
    }

    #[test]
    fn the_version_comes_from_a_version_line_else_the_first_line() {
        let syft = "Application:   syft\nVersion:       1.18.1\nBuildDate:     2024-11-01\n";
        assert_eq!(version_text(syft), "1.18.1");
        let cosign = "  ______   ______\ncosign: A tool for Container Signing\n\
                      GitVersion:    v2.4.1\nGitCommit:     abc\n";
        assert_eq!(version_text(cosign), "v2.4.1");
        assert_eq!(
            version_text("GNU strip (GNU Binutils) 2.42\nCopyright (C) 2024\n"),
            "GNU strip (GNU Binutils) 2.42"
        );
        // A key with nothing after it is not a version.
        assert_eq!(version_text("tool 1.0\nVersion:\n"), "tool 1.0");
    }
}
