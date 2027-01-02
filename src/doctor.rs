//! `scratchsmith doctor`: report which external tools are available and what each
//! is for, so a user can see what will and won't work before packing.

use anyhow::Result;
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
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
    probe: Probe,
}

// How `doctor` asks a tool for its version.
#[derive(PartialEq, Eq)]
enum Probe {
    // Only `locate`, which every probe but `Tini` runs.
    OnPath,
    // Where `--init` looks, not PATH: see `tini_status`.
    Tini,
    // Also asks `rpmdb` whether it can export the package records.
    Rpm,
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "ldconfig",
        version_args: &["--version"],
        purpose: "regenerate the loader cache (dynamic glibc binaries only)",
        hint: "install glibc tools (libc-bin)",
        probe: Probe::OnPath,
    },
    Tool {
        name: "docker",
        version_args: &["--version"],
        purpose: "load the image into a container engine (default --runtime)",
        hint: "install Docker",
        probe: Probe::OnPath,
    },
    Tool {
        name: "podman",
        version_args: &["--version"],
        purpose: "load the image (--runtime podman) — a Docker alternative",
        hint: "install Podman",
        probe: Probe::OnPath,
    },
    Tool {
        name: "nerdctl",
        version_args: &["--version"],
        purpose: "load the image (--runtime nerdctl) — a Docker alternative",
        hint: "install nerdctl",
        probe: Probe::OnPath,
    },
    Tool {
        name: "strip",
        version_args: &["--version"],
        purpose: "--strip (shrink the binary and libraries)",
        hint: "install binutils",
        probe: Probe::OnPath,
    },
    Tool {
        name: "syft",
        version_args: &["version"],
        purpose: "--sbom (generate the SBOM)",
        hint: crate::supplychain::SYFT_URL,
        probe: Probe::OnPath,
    },
    Tool {
        name: "grype",
        version_args: &["version"],
        purpose: "--scan (vulnerability scan)",
        hint: crate::supplychain::GRYPE_URL,
        probe: Probe::OnPath,
    },
    Tool {
        name: "cosign",
        version_args: &["version"],
        purpose: "--sign (sign the pushed image or index, attest any SBOM or provenance record), verify and pack github --asset-bundle or --asset-attestation",
        hint: crate::supplychain::COSIGN_URL,
        probe: Probe::OnPath,
    },
    Tool {
        name: "upx",
        version_args: &["--version"],
        purpose: "--upx (compress the packed binary further)",
        hint: "install upx",
        probe: Probe::OnPath,
    },
    Tool {
        name: "tini",
        version_args: &["--version"],
        purpose: "--init (minimal pid-1 init wrapping the entrypoint)",
        hint: "install tini",
        probe: Probe::Tini,
    },
    // On a host that keeps every locale in a locale-archive, compiling is the only way to
    // stage one, so a missing localedef turns --locale into a pack-time failure.
    Tool {
        name: "localedef",
        version_args: &["--version"],
        purpose: "--locale, glibc binaries only (compile a locale the host has no directory for)",
        hint: "install glibc tools (libc-bin) and the locale sources (locales)",
        probe: Probe::OnPath,
    },
    // Absent on every host that is not Debian-based, and that is fine: an rpm host uses rpm,
    // and with neither the report says `null` and the SBOM is as it was.
    Tool {
        name: "dpkg-query",
        version_args: &["--version"],
        purpose: "--packages (name the package that owns each bundled library)",
        hint: "present on Debian and Ubuntu; an rpm host uses rpm, below, and an apk host (Alpine, Wolfi) needs no tool",
        probe: Probe::OnPath,
    },
    // `pack go` builds with the host's Go, and only that one: it sets GOTOOLCHAIN=local.
    Tool {
        name: "go",
        version_args: &["version"],
        purpose: "pack go (build a Go program from its module)",
        hint: crate::fetch::GO_URL,
        probe: Probe::OnPath,
    },
    // cgo runs `$CC`, which is gcc unless CC names another compiler.
    Tool {
        name: "gcc",
        version_args: &["--version"],
        purpose: "pack go --cgo (the C compiler Go uses, unless CC names another)",
        hint: "install gcc (pack go --cgo runs $CC instead when CC is set; doctor checks gcc only)",
        probe: Probe::OnPath,
    },
    // The rpm half of --packages. `rpmdb` ships in the same package as `rpm`.
    Tool {
        name: "rpm",
        version_args: &["--version"],
        purpose: "--packages on an rpm host (Fedora, RHEL and their relatives)",
        hint: "present on rpm-based hosts; a host with no dpkg, rpm or apk database gets no package data, and --packages image fails there, as does sbom with --sbom or --scan",
        probe: Probe::Rpm,
    },
];

/// One tool's availability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolStatus {
    pub name: &'static str,
    /// The tool's version (its `Version:` or `GitVersion:` line, else the first line) when
    /// found; `None` when absent, or when its version command failed (tini: then
    /// `Some("version unknown")` and its path). `Some("no answer")` (tini: then its path) when the
    /// tool did not answer within `PROBE_LIMIT`, with `limit` set to `NO_ANSWER`.
    pub version: Option<String>,
    pub purpose: &'static str,
    pub hint: &'static str,
    /// Set when the tool is present and cannot do all of its job on this host.
    pub limit: Option<&'static str>,
}

// Runs one probe command: `run_limited` here, a fake in the probe tests, so they start no tool.
type Runner = fn(Command) -> Result<Option<Output>, TimedOut>;

fn run_for_real(command: Command) -> Result<Option<Output>, TimedOut> {
    run_limited(command, PROBE_LIMIT)
}

/// Probe every known tool. Always succeeds — reporting absence is the job.
pub fn probe() -> Vec<ToolStatus> {
    probe_with(run_for_real)
}

fn probe_with(run: Runner) -> Vec<ToolStatus> {
    TOOLS.iter().map(|tool| probe_tool(tool, run)).collect()
}

/// Print the report. `doctor` exits 0 whatever tools are missing; they are informational.
///
/// # Errors
///
/// Never fails: [`crate::stdout::Stdout`] keeps a failed write for `main` to report.
pub fn run() -> Result<()> {
    // A failed write is kept for main, which reports it.
    Ok(render(&probe(), &mut crate::stdout::Stdout)?)
}

fn render(statuses: &[ToolStatus], out: &mut impl Write) -> std::io::Result<()> {
    for status in statuses {
        // A tool's own text: one line, which can still hold a carriage return or an escape.
        let version = status
            .version
            .as_deref()
            .map(crate::display::escape_if_line_breaking);
        match version {
            Some(v) => match status.limit {
                None => writeln!(
                    out,
                    "  ok    {:10} {}  ({})",
                    status.name, v, status.purpose
                )?,
                Some(limit) => writeln!(
                    out,
                    "  warn  {:10} {}  ({}) — {}",
                    status.name, v, status.purpose, limit
                )?,
            },
            None => writeln!(
                out,
                "  MISS  {:10} not found, or it failed — {}; {}",
                status.name, status.purpose, status.hint
            )?,
        }
    }
    Ok(())
}

fn probe_tool(tool: &Tool, run: Runner) -> ToolStatus {
    if tool.probe == Probe::Tini {
        return tini_status(tool, crate::stager::find_tini().ok(), run);
    }
    let version = match locate(tool.name, tool.version_args, run) {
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
    let limit = (tool.probe == Probe::Rpm && version.is_some())
        .then(|| {
            let mut rpmdb = crate::proc::tool("rpmdb");
            rpmdb.arg("--help").env("LC_ALL", "C");
            let Ok(out) = run(rpmdb) else {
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
fn tini_status(tool: &Tool, picked: Option<(PathBuf, Option<String>)>, run: Runner) -> ToolStatus {
    let (version, limit) = match picked {
        None => (None, None),
        Some((path, warning)) => {
            // A timed-out tini row shows only the timeout, not also the dynamic-link warning.
            let (version, limit) = match run_version(Command::new(&path), tool.version_args, run) {
                Err(TimedOut) => ("no answer".to_string(), Some(NO_ANSWER)),
                Ok(found) => (
                    found
                        .and_then(|out| said(&out))
                        .map_or_else(|| "version unknown".to_string(), |text| version_text(&text)),
                    warning.is_some().then_some(
                        "dynamically linked, so --init also stages its loader and libraries where \
                         the image lacks them; install tini-static for an init that needs none",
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

// What the tool answers to its own version command: cosign takes no `--version`, only `version`. The
// first program that is there decides, as in the pack, also when it fails or does not answer.
fn locate(name: &str, version_args: &[&str], run: Runner) -> Result<Option<String>, TimedOut> {
    for command in crate::proc::tool_commands(name) {
        if let Some(out) = run_version(command, version_args, run)? {
            return Ok(said(&out));
        }
    }
    Ok(None)
}

fn run_version(
    mut command: Command,
    args: &[&str],
    run: Runner,
) -> Result<Option<Output>, TimedOut> {
    // GOTOOLCHAIN=local: in a module that asks for a newer Go, `go version` would otherwise
    // download that toolchain and report it instead of the one `pack go` uses.
    command.args(args).env("GOTOOLCHAIN", "local");
    run(command)
}

// The text of a version command that did not fail.
fn said(out: &Output) -> Option<String> {
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(if text.trim().is_empty() {
        String::from_utf8_lossy(&out.stderr).into_owned()
    } else {
        text.into_owned()
    })
}

// Run `command` to its end and capture the head of its output, or kill its whole process group
// at `limit`. Both pipes must reach EOF in time too: a background child of the tool can hold
// one open after the tool exits. `None`: there is no such program.
fn run_limited(mut command: Command, limit: Duration) -> Result<Option<Output>, TimedOut> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::proc::own_group(&mut command);
    // Watched, so a Ctrl-C reaches the probe's group too.
    let mut child = match crate::proc::spawn_watched(&mut command) {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // It is there and cannot start, so the pack fails with it: the code that a shell gives.
        Err(_) => {
            return Ok(Some(Output {
                status: std::process::ExitStatus::from_raw(126 << 8),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }))
        }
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
        crate::proc::spawn_reader(move || {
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

    const NEW_RPMDB_HELP: &str = "  --exportdb    export database to stdout header list\n";
    const OLD_RPMDB_HELP: &str = "  --initdb      initialize database\n";

    // A host where only strip and rpm answer, and `rpmdb --help` prints `rpmdb_help`.
    fn fake(command: &Command, rpmdb_help: &str) -> Option<Output> {
        let program = command.get_program().to_str().unwrap();
        let args: Vec<_> = command.get_args().map(|a| a.to_str().unwrap()).collect();
        let stdout = match (program, &args[..]) {
            ("strip", ["--version"]) => "GNU strip (GNU Binutils) 2.42\nCopyright\n",
            ("rpm", ["--version"]) => "RPM version 4.18.2\n",
            ("rpmdb", ["--help"]) => rpmdb_help,
            _ => return None,
        };
        Some(Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    const FAKE_NEW_RPM: Runner = |command| Ok(fake(&command, NEW_RPMDB_HELP));
    const FAKE_OLD_RPM: Runner = |command| Ok(fake(&command, OLD_RPMDB_HELP));

    fn tool(name: &str) -> &'static Tool {
        TOOLS.iter().find(|t| t.name == name).unwrap()
    }

    fn status(name: &str, version: Option<&str>, limit: Option<&'static str>) -> ToolStatus {
        let tool = tool(name);
        ToolStatus {
            name: tool.name,
            version: version.map(str::to_string),
            purpose: tool.purpose,
            hint: tool.hint,
            limit,
        }
    }

    #[test]
    fn probes_through_the_runner() {
        assert_eq!(
            probe_tool(tool("strip"), FAKE_NEW_RPM),
            status("strip", Some("GNU strip (GNU Binutils) 2.42"), None)
        );
        assert_eq!(
            probe_tool(tool("docker"), FAKE_NEW_RPM),
            status("docker", None, None)
        );
        assert_eq!(
            probe_tool(tool("rpm"), FAKE_NEW_RPM),
            status("rpm", Some("RPM version 4.18.2"), None)
        );
        assert_eq!(
            probe_tool(tool("rpm"), FAKE_OLD_RPM),
            status(
                "rpm",
                Some("RPM version 4.18.2"),
                rpm_records_limit(Some(OLD_RPMDB_HELP))
            )
        );
        let old = probe_tool(tool("rpm"), FAKE_OLD_RPM);
        assert!(
            old.limit.is_some_and(|l| l.contains("--exportdb")),
            "{old:?}"
        );
    }

    fn fake_timeout(_: Command) -> Result<Option<Output>, TimedOut> {
        Err(TimedOut)
    }

    // rpm answers, but its rpmdb hangs.
    const FAKE_RPMDB_HANGS: Runner = |command| {
        if command.get_program() == "rpmdb" {
            return Err(TimedOut);
        }
        Ok(fake(&command, NEW_RPMDB_HELP))
    };

    #[test]
    fn a_probe_that_times_out_says_no_answer() {
        assert_eq!(
            probe_tool(tool("docker"), fake_timeout),
            status("docker", Some("no answer"), Some(NO_ANSWER))
        );
        assert_eq!(
            probe_tool(tool("rpm"), FAKE_RPMDB_HANGS),
            status("rpm", Some("RPM version 4.18.2"), Some(RPMDB_NO_ANSWER))
        );
        let picked = (PathBuf::from("/x/tini"), Some("dynamic".to_string()));
        let tini = tini_status(tini_tool(), Some(picked), fake_timeout);
        assert_eq!(tini.version.as_deref(), Some("no answer (/x/tini)"));
        assert_eq!(tini.limit, Some(NO_ANSWER));
    }

    #[test]
    fn probe_reports_every_known_tool_in_order() {
        let names: Vec<_> = probe_with(FAKE_NEW_RPM).iter().map(|s| s.name).collect();
        let tools: Vec<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names, tools);
    }

    #[test]
    fn only_tini_and_rpm_have_their_own_probe() {
        for tool in TOOLS {
            let tini = tool.probe == Probe::Tini;
            let rpm = tool.probe == Probe::Rpm;
            assert_eq!(tini, tool.name == "tini", "{}", tool.name);
            assert_eq!(rpm, tool.name == "rpm", "{}", tool.name);
        }
    }

    #[test]
    fn renders_an_ok_a_warn_and_a_miss_row() {
        let statuses = [
            ToolStatus {
                name: "strip",
                version: Some("2.42".to_string()),
                purpose: "shrink",
                hint: "install binutils",
                limit: None,
            },
            ToolStatus {
                name: "rpm",
                version: Some("4.11".to_string()),
                purpose: "records",
                hint: "install rpm",
                limit: Some("too old"),
            },
            ToolStatus {
                name: "docker",
                version: None,
                purpose: "load",
                hint: "install docker",
                limit: None,
            },
        ];
        let mut out = Vec::new();
        render(&statuses, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "  ok    strip      2.42  (shrink)\n\
             \x20 warn  rpm        4.11  (records) — too old\n\
             \x20 MISS  docker     not found, or it failed — load; install docker\n"
        );
    }

    #[test]
    fn a_version_text_cannot_forge_a_row() {
        // TASK-683. A tool's first line of output can hold a carriage return and an escape.
        let plain = ToolStatus {
            name: "syft",
            version: Some("v1\r  ok    cosign\x1b[2J".to_string()),
            purpose: "scan",
            hint: "install syft",
            limit: None,
        };
        let limited = ToolStatus {
            limit: Some("too old"),
            ..plain.clone()
        };
        let mut out = Vec::new();
        render(&[plain, limited], &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "  ok    syft       v1\\r  ok    cosign\\u{1b}[2J  (scan)\n\
             \x20 warn  syft       v1\\r  ok    cosign\\u{1b}[2J  (scan) — too old\n"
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
        // No version answers: the path still shows, and nothing is limited.
        let picked = (PathBuf::from("/nonexistent/tini-static"), None);
        let status = tini_status(tini_tool(), Some(picked), FAKE_NEW_RPM);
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
        let status = tini_status(tini_tool(), Some(picked), FAKE_NEW_RPM);
        assert!(status.version.is_some());
        assert!(status.limit.is_some_and(|l| l.contains("tini-static")));

        let status = tini_status(tini_tool(), None, FAKE_NEW_RPM);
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
        assert_eq!(pipe, b"");
    }

    fn answer(code: i32) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: b"1.0\n".to_vec(),
            stderr: Vec::new(),
        }
    }

    fn by_path(command: &Command) -> bool {
        command.get_program().to_string_lossy().contains('/')
    }

    // TASK-1102. The pack looks for ldconfig alone beside PATH.
    #[test]
    fn only_ldconfig_is_found_in_a_system_sbin() {
        const NOT_ON_PATH: Runner = |command| Ok(by_path(&command).then(|| answer(0)));
        // Any program that is there.
        let other = std::fs::read_dir("/usr/sbin")
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|name| name != "ldconfig")
            .expect("/usr/sbin is empty");
        let locate = |name: &str| locate(name, &[], NOT_ON_PATH).ok().flatten();
        assert_eq!(locate(&other), None, "{other}");
        assert_eq!(locate("ldconfig").as_deref(), Some("1.0\n"));
    }

    // TASK-1102. The pack runs the first ldconfig that is there, and fails with it.
    #[test]
    fn a_first_ldconfig_that_fails_or_hangs_decides() {
        const FAILS: Runner = |command| Ok(Some(answer(i32::from(!by_path(&command)))));
        const HANGS: Runner = |command| by_path(&command).then(|| Some(answer(0))).ok_or(TimedOut);
        assert!(matches!(locate("ldconfig", &[], FAILS), Ok(None)));
        assert!(locate("ldconfig", &[], HANGS).is_err());
        // One that cannot start is there too.
        let no_program = Command::new("/etc/passwd");
        let out = run_limited(no_program, PROBE_LIMIT).ok().flatten();
        assert!(said(&out.expect("it counts as not there")).is_none());
    }

    #[test]
    fn a_missing_tool_reports_no_version() {
        assert!(matches!(
            locate(
                "scratchsmith-definitely-not-a-real-tool",
                &["--version"],
                run_for_real
            ),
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
