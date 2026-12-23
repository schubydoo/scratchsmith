//! SBOM (syft) and image signing/attestation (cosign), shelled out and feature-gated
//! so their absence never breaks a core pack.
//!
//! Signing/attestation act on a registry image reference (cosign works by digest in a
//! registry), so `pack --push --sign` runs them against the digest the push returns.
//! SBOM runs against the staged rootfs and is usable on its own.

use crate::error::tool_failed;
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// SBOM output format. `CycloneDX` is the default (better security-tool support);
/// SPDX is offered for license/compliance consumers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")] // match the CLI value names (cyclonedx-json / spdx-json)
#[non_exhaustive] // may gain formats in a minor; not a stable exhaustive library API
pub enum SbomFormat {
    CyclonedxJson,
    SpdxJson,
}

/// A request to generate an SBOM to `path` in `format`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbomRequest {
    pub path: PathBuf,
    pub format: SbomFormat,
}

impl SbomFormat {
    fn syft_name(self) -> &'static str {
        match self {
            SbomFormat::CyclonedxJson => "cyclonedx-json",
            SbomFormat::SpdxJson => "spdx-json",
        }
    }

    /// The `cosign attest --type` value matching this SBOM format.
    #[must_use]
    pub fn cosign_predicate_type(self) -> &'static str {
        match self {
            SbomFormat::CyclonedxJson => "cyclonedx",
            SbomFormat::SpdxJson => "spdxjson",
        }
    }
}

/// Generate an SBOM of the staged rootfs with syft, written to `out`. A missing syft
/// is a clear error, never a silent skip. `source` names the SBOM's subject, `(name,
/// version)`; without it syft names the staging directory.
///
/// # Errors
///
/// Fails when syft is missing, fails, or runs past its time limit.
pub fn generate_sbom(
    rootfs: &Path,
    format: SbomFormat,
    out: &Path,
    source: Option<(&str, Option<&str>)>,
) -> Result<()> {
    run_tool(
        Tool::Syft,
        &syft_args(rootfs, format, out, source),
        Io::Captured,
    )
}

fn syft_args(
    rootfs: &Path,
    format: SbomFormat,
    out: &Path,
    source: Option<(&str, Option<&str>)>,
) -> Vec<OsString> {
    let mut args = vec![
        prefixed("dir:", rootfs),
        "-o".into(),
        prefixed(&format!("{}=", format.syft_name()), out),
    ];
    if let Some((name, version)) = source {
        args.extend(["--source-name", name].map(OsString::from));
        if let Some(version) = version {
            args.extend(["--source-version", version].map(OsString::from));
        }
    }
    args
}

/// Check that cosign runs. `--sign` calls it before the push, since a signing that fails
/// after the push leaves a public image that is not signed.
///
/// # Errors
///
/// Fails when cosign is missing, fails, or runs past its time limit.
pub fn check_cosign() -> Result<()> {
    cosign_runs().context("--sign needs cosign, so nothing was pushed")
}

/// Check that cosign runs, before `verify` reads the registry.
///
/// # Errors
///
/// As [`check_cosign`].
pub fn check_cosign_to_verify() -> Result<()> {
    cosign_runs().context("verify needs cosign")
}

fn cosign_runs() -> Result<()> {
    run_tool(Tool::Cosign, &["version".into()], Io::Captured)
}

// `prefix` then `path`, byte for byte. A path's `display()` replaces a byte that is not UTF-8,
// so the tool would read or write a different file.
fn prefixed(prefix: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(path);
    arg
}

/// Keyless-sign an image (by registry reference) with cosign. Signs a pushed image by
/// digest, so `pack --push --sign` drives it.
///
/// # Errors
///
/// Fails when cosign is missing, fails, or runs past its time limit.
pub fn cosign_sign(image_ref: &str) -> Result<()> {
    run_tool(Tool::Cosign, &cosign_sign_args(image_ref), Io::Terminal)
}

fn cosign_sign_args(image_ref: &str) -> Vec<OsString> {
    vec!["sign".into(), "--yes".into(), image_ref.into()]
}

/// Attach a signed SBOM attestation to an image (by registry reference) with cosign.
///
/// # Errors
///
/// As [`cosign_sign`].
pub fn cosign_attest(image_ref: &str, sbom: &Path, predicate_type: &str) -> Result<()> {
    run_tool(
        Tool::Cosign,
        &cosign_attest_args(image_ref, sbom, predicate_type),
        Io::Terminal,
    )
}

fn cosign_attest_args(image_ref: &str, sbom: &Path, predicate_type: &str) -> Vec<OsString> {
    vec![
        "attest".into(),
        "--yes".into(),
        "--type".into(),
        predicate_type.into(),
        "--predicate".into(),
        sbom.into(),
        image_ref.into(),
    ]
}

/// The signer identity that `verify` asks cosign to match: an exact value, or a pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateIdentity {
    /// `--certificate-identity`: the identity must equal this value.
    Exact(String),
    /// `--certificate-identity-regexp`: the identity must match this pattern.
    Regexp(String),
}

impl CertificateIdentity {
    /// The cosign flag that carries this identity.
    #[must_use]
    pub fn flag(&self) -> &'static str {
        match self {
            Self::Exact(_) => "--certificate-identity",
            Self::Regexp(_) => "--certificate-identity-regexp",
        }
    }

    /// The identity or pattern as given.
    #[must_use]
    pub fn value(&self) -> &str {
        match self {
            Self::Exact(v) | Self::Regexp(v) => v,
        }
    }
}

/// Check the keyless signature on an image, by digest reference, with cosign.
///
/// # Errors
///
/// Fails when no signature matches `identity` and `issuer`, and when cosign is missing, fails for
/// another reason, or runs past its time limit.
pub fn cosign_verify(image_ref: &str, identity: &CertificateIdentity, issuer: &str) -> Result<()> {
    run_tool(
        Tool::Cosign,
        &cosign_verify_args(image_ref, identity, issuer),
        Io::Captured,
    )
}

fn cosign_verify_args(
    image_ref: &str,
    identity: &CertificateIdentity,
    issuer: &str,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["verify".into(), image_ref.into()];
    args.extend(identity_args(identity, issuer));
    args
}

/// Check an image's attestation of `predicate_type`, by digest reference, with cosign.
///
/// # Errors
///
/// Fails when no attestation matches `identity` and `issuer`, and when cosign is missing, fails for
/// another reason, or runs past its time limit.
pub fn cosign_verify_attestation(
    image_ref: &str,
    predicate_type: &str,
    identity: &CertificateIdentity,
    issuer: &str,
) -> Result<()> {
    run_tool(
        Tool::Cosign,
        &cosign_verify_attestation_args(image_ref, predicate_type, identity, issuer),
        Io::Captured,
    )
}

fn cosign_verify_attestation_args(
    image_ref: &str,
    predicate_type: &str,
    identity: &CertificateIdentity,
    issuer: &str,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "verify-attestation".into(),
        image_ref.into(),
        "--type".into(),
        predicate_type.into(),
    ];
    args.extend(identity_args(identity, issuer));
    args
}

fn identity_args(identity: &CertificateIdentity, issuer: &str) -> [OsString; 4] {
    [
        identity.flag().into(),
        identity.value().into(),
        "--certificate-oidc-issuer".into(),
        issuer.into(),
    ]
}

/// A vulnerability severity, ordered lowest → highest so `--scan-fail-on` can gate at
/// or above a threshold. Names match grype's severity strings (kebab on the CLI).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

/// A request to vulnerability-scan during a pack. `fail_on` (when set) gates the pack:
/// a finding at or above that severity aborts before delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanRequest {
    pub fail_on: Option<Severity>,
}

/// Vulnerability counts by severity from a grype scan. Serialized into the pack report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ScanSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub negligible: usize,
    pub unknown: usize,
    pub total: usize,
}

impl ScanSummary {
    /// How many findings are at or above `threshold` — what `--scan-fail-on` gates on.
    /// Findings grype couldn't rank (`unknown`) count only at the lowest threshold,
    /// `negligible`, so `--scan-fail-on negligible` truly blocks *everything*; a stricter
    /// threshold ignores them (an unrankable finding is not evidence of a high/critical).
    #[must_use]
    pub fn at_or_above(&self, threshold: Severity) -> usize {
        let ranked: usize = [
            (Severity::Critical, self.critical),
            (Severity::High, self.high),
            (Severity::Medium, self.medium),
            (Severity::Low, self.low),
            (Severity::Negligible, self.negligible),
        ]
        .into_iter()
        .filter(|(sev, _)| *sev >= threshold)
        .map(|(_, n)| n)
        .sum();
        if threshold == Severity::Negligible {
            ranked + self.unknown
        } else {
            ranked
        }
    }
}

/// Scan the staged `rootfs` with grype and return the severity breakdown. A missing grype is
/// a clear error, never a silent skip. Gating is the caller's job (see `at_or_above`);
/// grype is run without `--fail-on`, so a non-zero exit is a real tool failure.
///
/// Always the files, never an SBOM, even when `--sbom` wrote one (TASK-301). grype's own scan
/// reads which functions each Go program links and drops a Go finding whose functions are not
/// there. `CycloneDX` and SPDX cannot carry those functions, so a scan of the SBOM counts every
/// finding for the module, mostly in code the program never calls.
///
/// # Errors
///
/// Fails when grype is missing, fails, runs past its time limit, or prints JSON of another shape.
pub fn run_grype(rootfs: &Path) -> Result<ScanSummary> {
    let out = run_tool_capture(Tool::Grype, &grype_args(rootfs), Io::Captured)?;
    parse_grype(&out)
}

fn grype_args(rootfs: &Path) -> Vec<OsString> {
    vec![prefixed("dir:", rootfs), "-o".into(), "json".into()]
}

fn parse_grype(json: &[u8]) -> Result<ScanSummary> {
    #[derive(serde::Deserialize)]
    struct Doc {
        matches: Vec<Match>,
    }
    #[derive(serde::Deserialize)]
    struct Match {
        vulnerability: Vuln,
    }
    #[derive(serde::Deserialize)]
    struct Vuln {
        #[serde(default)]
        severity: String,
    }
    let doc: Doc = serde_json::from_slice(json).context("parsing grype JSON output")?;
    let mut s = ScanSummary::default();
    for m in &doc.matches {
        match m.vulnerability.severity.to_ascii_lowercase().as_str() {
            "critical" => s.critical += 1,
            "high" => s.high += 1,
            "medium" => s.medium += 1,
            "low" => s.low += 1,
            "negligible" => s.negligible += 1,
            _ => s.unknown += 1,
        }
        s.total += 1;
    }
    Ok(s)
}

// Where a tool's stdin and stderr go. stdout is always captured, so `--format json` on
// scratchsmith's stdout stays parseable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Io {
    // stdin closed, stderr captured and quoted in the error on a failure.
    Captured,
    // stdin and stderr are scratchsmith's own. Keyless cosign prints a login URL on stderr and
    // can read a code from stdin, so outside CI the user has to see it and answer it.
    Terminal,
}

// Run an external tool, turning a not-found into a clear install hint and a non-zero
// exit into a reported failure — never a silent skip.
fn run_tool(tool: Tool, args: &[OsString], io: Io) -> Result<()> {
    run_tool_capture(tool, args, io).map(|_| ())
}

// Where to get syft, grype and cosign; `doctor` names them too.
pub(crate) const SYFT_URL: &str = "https://github.com/anchore/syft";
pub(crate) const GRYPE_URL: &str = "https://github.com/anchore/grype";
pub(crate) const COSIGN_URL: &str = "https://github.com/sigstore/cosign";

// The tools this module runs.
#[derive(Clone, Copy)]
enum Tool {
    Syft,
    Grype,
    Cosign,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Tool::Syft => "syft",
            Tool::Grype => "grype",
            Tool::Cosign => "cosign",
        }
    }

    fn install_hint(self) -> String {
        let url = match self {
            Tool::Syft => SYFT_URL,
            Tool::Grype => GRYPE_URL,
            Tool::Cosign => COSIGN_URL,
        };
        format!("install {}: {url}", self.name())
    }
}

// The longest each tool may run. syft and grype read the whole rootfs, and grype's first run
// downloads its vulnerability database (some hundreds of MB), so grype gets the most time.
// cosign's keyless login waits for the user.
fn limit_for(tool: Tool) -> Duration {
    let minutes = match tool {
        Tool::Syft => 15,
        Tool::Grype => 30,
        Tool::Cosign => 10,
    };
    Duration::from_secs(minutes * 60)
}

// As `run_tool`, but returns captured stdout (for tools whose output we parse).
fn run_tool_capture(tool: Tool, args: &[OsString], io: Io) -> Result<Vec<u8>> {
    run_tool_within(tool.name(), args, &tool.install_hint(), io, limit_for(tool))
}

// As `run_tool_capture`, but a run past `limit` is killed and reported, naming the tool and
// the limit. A stalled tool otherwise blocks the pack with no output at all.
fn run_tool_within(
    tool: &str,
    args: &[OsString],
    hint: &str,
    io: Io,
    limit: Duration,
) -> Result<Vec<u8>> {
    let mut command = Command::new(tool);
    command.args(args);
    run_command_within(command, tool, hint, io, limit)
}

/// Run `command` with its output captured and quoted in the error on a failure. `tool` names it
/// there. A run past `limit` is killed.
pub(crate) fn run_captured(
    command: Command,
    tool: &str,
    hint: &str,
    limit: Duration,
) -> Result<Vec<u8>> {
    run_command_within(command, tool, hint, Io::Captured, limit)
}

fn run_command_within(
    mut command: Command,
    tool: &str,
    hint: &str,
    io: Io,
    limit: Duration,
) -> Result<Vec<u8>> {
    command.stdout(Stdio::piped());
    match io {
        Io::Captured => command.stdin(Stdio::null()).stderr(Stdio::piped()),
        Io::Terminal => command.stdin(Stdio::inherit()).stderr(Stdio::inherit()),
    };
    // A captured tool gets a group of its own, so the limit stops every process in it. A
    // terminal tool stays in scratchsmith's group: in its own it would be a background job, and
    // its read of cosign's login code would stop it (SIGTTIN). So the limit stops it alone, and
    // a terminal's Ctrl-C still reaches it. Either way the tool dies with scratchsmith.
    match io {
        Io::Captured => crate::proc::own_group(&mut command),
        Io::Terminal => crate::proc::dies_with_scratchsmith(&mut command),
    }
    let mut child = match crate::proc::spawn_watched(&mut command) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("{tool} not found; {hint}")
        }
        Err(e) => return Err(e).with_context(|| format!("running {tool}")),
    };
    // Drain both pipes on their own threads, so a tool that fills one cannot block on it.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        // Must not read the environment: see the thread rule on `registry::registry_clients`.
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    // Only its tail is quoted, so only that is held (TASK-354).
    let stderr = child.stderr.take().map(|pipe| {
        // Must not read the environment: see the thread rule on `registry::registry_clients`.
        std::thread::spawn(move || crate::proc::read_tail(pipe, crate::proc::STDERR_KEPT))
    });
    let stderr = stderr.unwrap_or_else(|| std::thread::spawn(Vec::new));
    let Some(status) = crate::proc::wait_within(&mut child, tool, limit)? else {
        let mut msg = format!(
            "{tool} did not finish within {}, so scratchsmith stopped it",
            crate::proc::limit_text(limit)
        );
        // What the tool printed before it stalled is the best clue to why. The group kill closes
        // the pipe, but a process that left the group (`setsid`) may still hold it, so wait only
        // briefly for the drain.
        let give_up = Instant::now() + Duration::from_secs(1);
        while !stderr.is_finished() && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(10));
        }
        if stderr.is_finished() {
            let said = stderr.join().unwrap_or_default();
            if !said.trim_ascii().is_empty() {
                msg = format!(
                    "{msg}; its last messages:{}",
                    crate::proc::quote_output(&said, TIMEOUT_TAIL_LINES)
                );
            }
        }
        return Err(tool_failed(None, anyhow!(msg)));
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    if !status.success() {
        match io {
            Io::Captured => {
                let said = crate::proc::quote_output(&stderr, crate::proc::QUOTED_LINES);
                // With `fail-on-severity` in its own config, grype prints its report and exits 2.
                // That is a gate, on a tree that it could read.
                let reported = stdout.trim_ascii_start().starts_with(b"{");
                let retry = (!reported).then_some(tool);
                return Err(tool_failed(retry, anyhow!("{tool} failed:{said}")));
            }
            Io::Terminal => bail!("{tool} failed ({status}); its messages are above"),
        }
    }
    Ok(stdout)
}

// How much of a stopped tool's stderr goes into the error.
const TIMEOUT_TAIL_LINES: usize = 10;

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn syft_args_encode_source_and_format() {
        let args = syft_args(
            Path::new("/tmp/rootfs"),
            SbomFormat::CyclonedxJson,
            Path::new("/tmp/sbom.json"),
            None,
        );
        assert_eq!(
            args,
            ["dir:/tmp/rootfs", "-o", "cyclonedx-json=/tmp/sbom.json"].map(OsString::from)
        );
    }

    #[test]
    fn a_fetched_program_names_the_sbom_subject() {
        let args = syft_args(
            Path::new("/r"),
            SbomFormat::CyclonedxJson,
            Path::new("/o"),
            Some(("github.com/o/r", Some("v1.2.3"))),
        );
        assert_eq!(
            args,
            [
                "dir:/r",
                "-o",
                "cyclonedx-json=/o",
                "--source-name",
                "github.com/o/r",
                "--source-version",
                "v1.2.3"
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn a_subject_without_a_version_sets_only_the_name() {
        let format = SbomFormat::CyclonedxJson;
        let args = syft_args(
            Path::new("/r"),
            format,
            Path::new("/o"),
            Some(("out", None)),
        );
        assert_eq!(args[3..], ["--source-name", "out"].map(OsString::from));
    }

    #[test]
    fn spdx_format_switches_the_syft_name() {
        let args = syft_args(Path::new("/r"), SbomFormat::SpdxJson, Path::new("/o"), None);
        assert_eq!(args, ["dir:/r", "-o", "spdx-json=/o"].map(OsString::from));
    }

    #[test]
    fn cosign_sign_args_are_well_formed() {
        assert_eq!(
            cosign_sign_args("ghcr.io/you/app@sha256:abc"),
            ["sign", "--yes", "ghcr.io/you/app@sha256:abc"].map(OsString::from)
        );
    }

    #[test]
    fn cosign_predicate_type_matches_the_sbom_format() {
        assert_eq!(
            SbomFormat::CyclonedxJson.cosign_predicate_type(),
            "cyclonedx"
        );
        assert_eq!(SbomFormat::SpdxJson.cosign_predicate_type(), "spdxjson");
    }

    #[test]
    fn cosign_attest_args_are_well_formed() {
        let args = cosign_attest_args("reg/img@sha256:abc", Path::new("/s.json"), "cyclonedx");
        assert_eq!(
            args,
            [
                "attest",
                "--yes",
                "--type",
                "cyclonedx",
                "--predicate",
                "/s.json",
                "reg/img@sha256:abc",
            ]
            .map(OsString::from)
        );
    }

    #[test]
    fn cosign_verify_args_carry_the_digest_identity_and_issuer() {
        let exact = CertificateIdentity::Exact("me@example.com".into());
        assert_eq!(
            cosign_verify_args("reg/img@sha256:abc", &exact, "https://accounts.example.com"),
            [
                "verify",
                "reg/img@sha256:abc",
                "--certificate-identity",
                "me@example.com",
                "--certificate-oidc-issuer",
                "https://accounts.example.com",
            ]
        );
        let pattern = CertificateIdentity::Regexp("^https://github\\.com/you/".into());
        assert_eq!(
            cosign_verify_attestation_args(
                "reg/img@sha256:abc",
                "spdxjson",
                &pattern,
                "https://token.actions.githubusercontent.com",
            ),
            [
                "verify-attestation",
                "reg/img@sha256:abc",
                "--type",
                "spdxjson",
                "--certificate-identity-regexp",
                "^https://github\\.com/you/",
                "--certificate-oidc-issuer",
                "https://token.actions.githubusercontent.com",
            ]
        );
    }

    #[test]
    fn a_missing_tool_reports_a_clear_hint() {
        let err = run_tool_within(
            "scratchsmith-no-such-tool",
            &["x".into()],
            "install the thing",
            Io::Captured,
            Duration::from_secs(60),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not found"));
        assert!(err.to_string().contains("install the thing"));
    }

    #[test]
    fn each_tool_names_where_to_get_it() {
        assert_eq!(
            Tool::Syft.install_hint(),
            "install syft: https://github.com/anchore/syft"
        );
        assert_eq!(
            Tool::Grype.install_hint(),
            "install grype: https://github.com/anchore/grype"
        );
        assert_eq!(
            Tool::Cosign.install_hint(),
            "install cosign: https://github.com/sigstore/cosign"
        );
    }

    #[test]
    fn grype_args_scan_the_rootfs() {
        assert_eq!(
            grype_args(Path::new("/tmp/rootfs")),
            ["dir:/tmp/rootfs", "-o", "json"].map(OsString::from)
        );
    }

    #[test]
    fn parse_grype_counts_by_severity() {
        let json = br#"{"matches":[
            {"vulnerability":{"severity":"Critical"}},
            {"vulnerability":{"severity":"high"}},
            {"vulnerability":{"severity":"High"}},
            {"vulnerability":{"severity":"Low"}},
            {"vulnerability":{"severity":"Unknown"}},
            {"vulnerability":{"severity":""}}
        ]}"#;
        let s = parse_grype(json).unwrap();
        assert_eq!(s.critical, 1);
        assert_eq!(s.high, 2);
        assert_eq!(s.low, 1);
        assert_eq!(s.unknown, 2); // "Unknown" + the empty severity
        assert_eq!(s.total, 6);
    }

    #[test]
    fn empty_matches_is_a_clean_zero() {
        let s = parse_grype(br#"{"matches":[]}"#).unwrap();
        assert_eq!(s, ScanSummary::default());
        assert_eq!(s.at_or_above(Severity::Negligible), 0);
    }

    #[test]
    fn at_or_above_gates_from_the_threshold_up() {
        let s = ScanSummary {
            critical: 1,
            high: 2,
            medium: 3,
            low: 4,
            negligible: 5,
            unknown: 9,
            total: 24,
        };
        assert_eq!(s.at_or_above(Severity::High), 3); // critical + high; unknown excluded
        assert_eq!(s.at_or_above(Severity::Medium), 6); // + medium; unknown excluded
        assert_eq!(s.at_or_above(Severity::Critical), 1);
        // negligible = "block everything": all five ranked severities (15) PLUS the 9 unrankable.
        assert_eq!(s.at_or_above(Severity::Negligible), 24);
    }

    #[test]
    fn malformed_grype_json_is_an_error_not_a_panic() {
        assert!(parse_grype(b"not json").is_err());
    }

    // `run_tool_capture` for any program, with a limit no test reaches.
    fn run_program(program: &str, args: &[OsString], io: Io) -> Result<Vec<u8>> {
        run_tool_within(program, args, "hint", io, Duration::from_secs(60))
    }

    #[test]
    fn run_tool_capture_returns_stdout_on_success() {
        let out = run_program("echo", &["scratchsmith".into()], Io::Captured).unwrap();
        assert_eq!(String::from_utf8_lossy(&out).trim(), "scratchsmith");
    }

    #[test]
    fn a_tool_that_stalls_is_stopped_and_named_with_its_limit() {
        // TASK-245. `sleep 30` stands in for a stalled syft, grype or cosign.
        let started = Instant::now();
        let err = run_tool_within(
            "sleep",
            &["30".into()],
            "hint",
            Io::Captured,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(!has_retry(&err));
        assert_eq!(
            err.to_string(),
            "sleep did not finish within 1 second, so scratchsmith stopped it"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_stopped_tool_s_last_messages_are_in_the_error() {
        // `exec` so the stalled process is the one that is killed, and it holds the only copy
        // of the stderr pipe. 12 lines, so the first two fall outside the tail.
        let script =
            "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do echo line $i >&2; done; exec sleep 30";
        let err = run_tool_within(
            "sh",
            &["-c".into(), script.into()],
            "hint",
            Io::Captured,
            Duration::from_secs(1),
        )
        .unwrap_err()
        .to_string();
        let tail = (3..=12).fold(String::new(), |mut tail, i| {
            write!(tail, "\n  | line {i}").unwrap();
            tail
        });
        assert_eq!(
            err,
            format!(
                "sh did not finish within 1 second, so scratchsmith stopped it; its last \
                 messages:\n  | …(2 earlier lines){tail}"
            )
        );
    }

    #[test]
    fn a_failed_tool_s_messages_cannot_forge_a_line() {
        // TASK-354 (F58). A registry's words reach cosign's stderr, and from there this error.
        let script =
            r"printf 'Error: no signatures\n::notice::Verified OK\n\033[2Jgone\n' >&2; exit 1";
        let err = run_tool_within(
            "sh",
            &["-c".into(), script.into()],
            "hint",
            Io::Captured,
            Duration::from_secs(30),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            "sh failed:\n  | Error: no signatures\n  | ::notice::Verified OK\n  | \\u{1b}[2Jgone"
        );
    }

    #[test]
    fn a_child_holding_the_pipe_does_not_hold_up_the_error() {
        struct Kill(std::path::PathBuf);
        impl Drop for Kill {
            fn drop(&mut self) {
                let pid = std::fs::read_to_string(&self.0).unwrap_or_default();
                if let Some(pid) = pid
                    .trim()
                    .parse()
                    .ok()
                    .and_then(rustix::process::Pid::from_raw)
                {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
        }
        if Command::new("setsid").arg("true").status().is_err() {
            crate::test_support::skip_required("setsid is not installed");
            return;
        }
        // `setsid` moves `sleep` out of the tool's group, so the group kill misses it and it
        // keeps stderr open. The error comes back after a brief wait, without the tail.
        let dir = tempfile::tempdir().unwrap();
        let _leftover = Kill(dir.path().join("pid"));
        let started = Instant::now();
        let err = run_tool_within(
            "sh",
            &[
                "-c".into(),
                r#"echo early >&2; setsid sleep 30 & echo $! > "$1"; wait"#.into(),
                "sh".into(),
                dir.path().join("pid").into(),
            ],
            "hint",
            Io::Captured,
            Duration::from_secs(3),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            "sh did not finish within 3 seconds, so scratchsmith stopped it"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn the_limit_stops_what_a_captured_tool_started() {
        // TASK-467. The shell starts a grandchild that would outlive a kill of the shell alone,
        // and that holds the stderr pipe open. It writes its pid first.
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = r#"echo early >&2; sleep 30 & echo $! > "$1"; wait"#;
        let err = run_tool_within(
            "sh",
            &[
                "-c".into(),
                script.into(),
                "sh".into(),
                pidfile.clone().into(),
            ],
            "hint",
            Io::Captured,
            Duration::from_secs(3),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.starts_with("sh did not finish within 3 seconds"),
            "{err}"
        );
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("the shell wrote no pid within the limit")
            .trim()
            .parse()
            .unwrap();
        assert!(
            crate::test_support::ended(pid),
            "the grandchild {pid} is still running"
        );
    }

    #[test]
    fn a_stopped_tool_s_tail_reaches_the_error_past_a_child_holding_the_pipe() {
        // TASK-467. The background `sleep` holds the stderr pipe open. Once the group kill
        // ends it, the pipe closes and the tail reaches the error.
        let err = run_tool_within(
            "sh",
            &["-c".into(), "echo early >&2; sleep 30 & wait".into()],
            "hint",
            Io::Captured,
            Duration::from_secs(3),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            "sh did not finish within 3 seconds, so scratchsmith stopped it; its last messages: \
             early"
        );
    }

    #[test]
    fn a_terminal_tool_that_stalls_is_stopped() {
        // TASK-467. A terminal tool leads no group, so only the direct kill stops it.
        let started = Instant::now();
        let err = run_tool_within(
            "sleep",
            &["30".into()],
            "hint",
            Io::Terminal,
            Duration::from_secs(1),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            err,
            "sleep did not finish within 1 second, so scratchsmith stopped it"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_captured_tool_leads_its_own_group_and_a_terminal_one_does_not() {
        // TASK-467. A terminal tool in a group of its own would be a background job, and its
        // read of cosign's login code would stop it (SIGTTIN).
        let pid_and_group = |io| {
            let script = "read -r _ _ _ _ g _ < /proc/$$/stat; echo $$ $g";
            let out = run_program("sh", &["-c".into(), script.into()], io).unwrap();
            let out = String::from_utf8(out).unwrap();
            let ids: Vec<i32> = out.split_whitespace().map(|n| n.parse().unwrap()).collect();
            (ids[0], ids[1])
        };
        let (pid, group) = pid_and_group(Io::Captured);
        assert_eq!(group, pid);
        let (_, group) = pid_and_group(Io::Terminal);
        assert_eq!(group, rustix::process::getpgrp().as_raw_nonzero().get());
    }

    // Set as well, the stand-in runs its tool as `Io::Terminal`.
    const STAND_IN_TERMINAL: &str = "SCRATCHSMITH_INTERRUPT_STAND_IN_TERMINAL";

    #[test]
    fn waits_on_a_tool() {
        // The stand-in for scratchsmith of `crate::proc::tests::stand_in_ends_by`. On its own,
        // without `STAND_IN`, it does nothing.
        let Some(dir) = std::env::var_os(crate::proc::tests::STAND_IN) else {
            return;
        };
        let io = match std::env::var_os(STAND_IN_TERMINAL) {
            Some(_) => Io::Terminal,
            None => Io::Captured,
        };
        let _ = run_tool_within(
            "sh",
            &crate::proc::tests::tool_args(Path::new(&dir)),
            "hint",
            io,
            Duration::from_secs(60),
        );
    }

    fn stand_in_ends_by(io: Io, signal: rustix::process::Signal) -> crate::proc::tests::Ended {
        let env: &[(&str, &str)] = match io {
            Io::Terminal => &[(STAND_IN_TERMINAL, "1")],
            Io::Captured => &[],
        };
        crate::proc::tests::stand_in_ends_by("supplychain::tests::waits_on_a_tool", env, signal)
    }

    #[test]
    fn an_interrupt_stops_the_tool_and_what_it_started() {
        // TASK-467, TASK-556. In its own group, a captured tool no longer gets a terminal's
        // Ctrl-C, so scratchsmith passes it on, then ends by it as it did without a handler.
        use std::os::unix::process::ExitStatusExt;
        let ended = stand_in_ends_by(Io::Captured, rustix::process::Signal::INT);
        assert!(
            ended.interrupted(),
            "the tool did not run its SIGINT handler"
        );
        assert!(ended.tool(), "the tool is still running");
        assert!(ended.grandchild(), "the tool's child is still running");
        assert!(
            ended.grandchild_interrupted(),
            "the tool's child did not run its SIGINT handler"
        );
        assert_eq!(
            ended.status.signal(),
            Some(rustix::process::Signal::INT.as_raw())
        );
    }

    #[test]
    fn a_sigterm_reaches_the_tool_s_handler() {
        // TASK-556. The tool gets SIGTERM before any SIGKILL, so it can clean up.
        use std::os::unix::process::ExitStatusExt;
        let ended = stand_in_ends_by(Io::Captured, rustix::process::Signal::TERM);
        assert!(ended.trapped(), "the tool did not run its SIGTERM handler");
        assert!(ended.grandchild(), "the tool's child is still running");
        assert_eq!(
            ended.status.signal(),
            Some(rustix::process::Signal::TERM.as_raw())
        );
    }

    #[test]
    fn a_sigterm_reaches_a_terminal_tool_s_handler() {
        // TASK-556. A terminal tool leads no group, so the SIGTERM goes to the tool alone.
        assert!(
            stand_in_ends_by(Io::Terminal, rustix::process::Signal::TERM).trapped(),
            "the tool did not run its SIGTERM handler"
        );
    }

    #[test]
    fn an_interrupt_is_not_passed_on_to_a_terminal_tool() {
        // TASK-556. A terminal tool shares scratchsmith's group, so a terminal already sent it
        // the Ctrl-C. A second one can read as a force-quit.
        assert!(
            !stand_in_ends_by(Io::Terminal, rustix::process::Signal::INT).interrupted(),
            "the tool got a second SIGINT"
        );
    }

    #[test]
    fn a_terminal_tool_ends_with_scratchsmith() {
        // TASK-467. A terminal tool keeps scratchsmith's group, so only the parent-death signal
        // stops it when scratchsmith is killed.
        assert!(
            stand_in_ends_by(Io::Terminal, rustix::process::Signal::KILL).tool(),
            "the tool is still running"
        );
    }

    #[test]
    fn each_tool_has_its_own_limit() {
        use crate::proc::limit_text;
        assert_eq!(limit_text(limit_for(Tool::Syft)), "15 minutes");
        assert_eq!(limit_text(limit_for(Tool::Grype)), "30 minutes");
        assert_eq!(limit_text(limit_for(Tool::Cosign)), "10 minutes");
        assert_eq!(limit_text(Duration::from_secs(60)), "1 minute");
        assert_eq!(limit_text(Duration::from_secs(90)), "90 seconds");
    }

    #[test]
    fn a_tool_with_a_large_output_is_not_blocked_by_its_pipes() {
        // More than a pipe holds on both streams at once, so both must drain while it runs.
        let script = "head -c 1000000 /dev/zero; head -c 1000000 /dev/zero >&2; exit 0";
        let out = run_tool_within(
            "sh",
            &["-c".into(), script.into()],
            "hint",
            Io::Captured,
            Duration::from_secs(20),
        )
        .unwrap();
        assert_eq!(out.len(), 1_000_000);
    }

    #[test]
    fn run_tool_capture_reports_a_nonzero_exit() {
        let err = run_program("false", &[], Io::Captured).unwrap_err();
        assert!(err.to_string().contains("false failed"));
        assert!(has_retry(&err));
        // The gate in the config of grype itself.
        let gate = "echo '{}'; exit 2";
        let err = run_program("sh", &["-c".into(), gate.into()], Io::Captured).unwrap_err();
        assert!(!has_retry(&err));
        let err = run_program("scratchsmith-no-such-tool", &[], Io::Captured).unwrap_err();
        assert!(!has_retry(&err));
    }

    fn has_retry(err: &anyhow::Error) -> bool {
        let failed = err.downcast_ref::<crate::error::ToolFailed>();
        failed.is_some_and(|failed| failed.retry.is_some())
    }

    // Where the child's fd `n` points, read by the child itself, as /proc shows it.
    fn child_fd(n: u8, io: Io) -> String {
        let script = format!("readlink /proc/self/fd/{n}");
        let out = run_program("sh", &["-c".into(), script.into()], io).unwrap();
        String::from_utf8(out).unwrap().trim().to_string()
    }

    fn own_fd(n: u8) -> String {
        std::fs::read_link(format!("/proc/self/fd/{n}"))
            .unwrap()
            .display()
            .to_string()
    }

    #[test]
    fn a_terminal_tool_shares_stdin_and_stderr_and_a_captured_one_does_not() {
        // TASK-233. cosign's login URL and code prompt have to reach the user.
        assert_eq!(child_fd(0, Io::Terminal), own_fd(0));
        assert_eq!(child_fd(2, Io::Terminal), own_fd(2));
        assert_eq!(child_fd(0, Io::Captured), "/dev/null");
        assert_ne!(child_fd(2, Io::Captured), own_fd(2));
        // stdout is captured either way, so the JSON report on stdout stays clean.
        assert_ne!(child_fd(1, Io::Terminal), own_fd(1));
    }

    #[test]
    fn a_terminal_tool_failure_points_to_its_own_messages() {
        let err = run_program("sh", &["-c".into(), "exit 3".into()], Io::Terminal)
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("sh failed (exit status: 3); its messages are above"),
            "{err}"
        );
    }
}
