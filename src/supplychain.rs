//! SBOM (syft) and image signing/attestation (cosign), shelled out and feature-gated
//! so their absence never breaks a core pack.
//!
//! Signing/attestation act on a registry image reference (cosign works by digest in a
//! registry), so `pack --push --sign` runs them against the digest the push returns.
//! SBOM runs against the staged rootfs and is usable on its own. `pack github` has cosign check
//! the signature or the GitHub attestation of a release file.

use crate::error::{tool_failed, ToolFailed, ToolMissing};
use anyhow::{anyhow, bail, Context, Result};
use std::cell::OnceCell;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod project;
pub(crate) use project::project_configuration;
pub use project::{project_threshold, Unread};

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
    /// The user named no path. A link at `path` can then come with the project, so the SBOM takes its
    /// place and does not follow it.
    pub default_path: bool,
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
/// version)`; without it syft takes its own setting, or else names `rootfs`. Returns what syft
/// could not write or read.
///
/// # Errors
///
/// Fails when syft is missing, fails, or runs past its time limit.
pub fn generate_sbom(
    rootfs: &Path,
    format: SbomFormat,
    out: &Path,
    source: Option<(&str, Option<&str>)>,
) -> Result<Option<Loss>> {
    let args = syft_args(&absolute(rootfs), format, &from_here(out), source);
    run_cataloger(Tool::Syft, &args).map(|(_, loss)| loss)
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

/// As [`check_cosign`], and that cosign knows the type of a provenance record, which 2.2.1 added.
///
/// # Errors
///
/// As [`check_cosign`], and when the version is an older one. One that cannot be read passes, because a
/// build of cosign's sources can name none.
pub(crate) fn check_cosign_for_provenance() -> Result<()> {
    let needs = "--provenance needs cosign 2.2.1 or later, so nothing was pushed";
    let json = cosign_version_json(limit_for(Tool::Cosign)).context(needs)?;
    if let Some(version) = too_old_for_provenance(&json) {
        bail!("{needs}. The installed cosign is {version}");
    }
    Ok(())
}

fn too_old_for_provenance(json: &[u8]) -> Option<String> {
    let (version, release) = cosign_release(json)?;
    (release < [2, 2, 1]).then_some(version)
}

// The version in the output of `cosign version --json`, such as `v2.2.1`, and its numbers. `None` too for
// the pseudo-version that Go gives a build of sources with no tag, such as
// `v2.0.0-20240102030405-0123456789ab`: it names no release.
fn cosign_release(json: &[u8]) -> Option<(String, [u32; 3])> {
    let json: serde_json::Value = serde_json::from_slice(json).ok()?;
    let version = json["gitVersion"].as_str()?;
    let release = version.strip_prefix('v').unwrap_or(version);
    let release = release.split('+').next()?;
    let (numbers, pre) = release.split_once('-').unwrap_or((release, ""));
    let is_untagged = pre.split_once('-').is_some_and(|(time, commit)| {
        time.len() == 14
            && time.bytes().all(|b| b.is_ascii_digit())
            && commit.len() == 12
            && commit.bytes().all(|b| b.is_ascii_hexdigit())
    });
    if is_untagged && numbers.ends_with(".0.0") {
        return None;
    }
    let mut numbers = numbers.split('.').map(str::parse);
    let mut next = || numbers.next()?.ok();
    let release = [next()?, next()?, next()?];
    Some((crate::display::escape_for_display(version), release))
}

/// Check that cosign runs, before `verify` reads the registry.
///
/// # Errors
///
/// As [`check_cosign`].
pub fn check_cosign_to_verify() -> Result<()> {
    cosign_runs().context("verify needs cosign")
}

/// Check that cosign runs, before `pack github` downloads a file whose signer it must check.
///
/// # Errors
///
/// As [`check_cosign`].
pub fn check_cosign_to_verify_a_file() -> Result<()> {
    cosign_runs()
        .context("the check of the release file's signer needs cosign, so nothing was downloaded")
}

fn cosign_runs() -> Result<()> {
    run_cosign(&["version".into()], &[], Io::Captured, Reads::Nothing).map(|_| ())
}

// Far above the few hundred bytes of `cosign version --json`.
const VERSION_MAX: usize = 64 << 10;

/// What `cosign version --json` prints.
///
/// # Errors
///
/// Fails when cosign is missing, fails, prints more than `VERSION_MAX`, or runs past `limit`.
pub(crate) fn cosign_version_json(limit: Duration) -> Result<Vec<u8>> {
    let tool = Tool::Cosign;
    let mut command = crate::proc::tool(tool.name());
    command.args(["version", "--json"]);
    let (name, hint) = (tool.name(), tool.install_hint());
    let (out, _) = run_to_end(command, name, &hint, Io::Captured, limit, Reads::Version)?;
    if out.len() > VERSION_MAX {
        bail!("{name} printed more than {} KiB", VERSION_MAX >> 10);
    }
    Ok(out)
}

// cosign reads each option that its command line does not set from `COSIGN_<OPTION>`. These would make
// a check or a signature something else than scratchsmith reports. Settings for roots, logs and
// registries stay the user's, and for a signature its key too.
//
// Another signer than the identity and issuer on the command line (a pattern wins over an exact value),
// another image, or no comparison with the digest. `certificate-github-workflow-repository` stays the
// user's, as in `NOT_FOR_VERIFY_BLOB`. `certificate` can stay: cosign checks the identity
// and the chain of that certificate too, or refuses it (2.6.1 and 3.1.7).
const NOT_FOR_VERIFY: [&str; 8] = [
    "attachment",
    "certificate-identity",
    "certificate-identity-regexp",
    "certificate-oidc-issuer-regexp",
    "check-claims",
    "key",
    "local-image",
    "sk",
];
// Another signer, or another signature or certificate than those in the bundle. The last one can turn
// off the reader of the bundle. `check-claims` is for an attestation: with `false`, cosign does not
// compare its digests with the file's.
//
// `certificate-github-workflow-repository` stays the user's too: it only makes the check stricter.
// `environment_names_a_repository` depends on that.
const NOT_FOR_VERIFY_BLOB: [&str; 9] = [
    "certificate",
    "certificate-identity",
    "certificate-identity-regexp",
    "certificate-oidc-issuer-regexp",
    "check-claims",
    "key",
    "signature",
    "sk",
    "new-bundle-format",
];
// A signature for something else than the pushed digest, or one that stays out of the registry.
const NOT_FOR_SIGN: [&str; 3] = ["attachment", "payload", "upload"];
const NOT_FOR_ATTEST: [&str; 1] = ["no-upload"];

// Run cosign without the variables of the options in `ignored`.
fn run_cosign(args: &[OsString], ignored: &[&str], io: Io, reads: Reads) -> Result<Vec<u8>> {
    run_cosign_within(limit_for(Tool::Cosign), args, ignored, io, reads)
}

fn run_cosign_within(
    limit: Duration,
    args: &[OsString],
    ignored: &[&str],
    io: Io,
    reads: Reads,
) -> Result<Vec<u8>> {
    let tool = Tool::Cosign;
    let mut command = crate::proc::tool(tool.name());
    command.args(args);
    for option in ignored {
        // cosign reads the name with `-` too.
        let name = format!("COSIGN_{}", option.to_ascii_uppercase());
        command.env_remove(name.replace('-', "_")).env_remove(name);
    }
    let hint = tool.install_hint();
    let (out, _) = run_to_end(command, tool.name(), &hint, io, limit, reads)?;
    Ok(out)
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
    run_cosign(
        &cosign_sign_args(image_ref),
        &NOT_FOR_SIGN,
        Io::Terminal,
        Reads::Nothing,
    )
    .map(|_| ())
}

fn cosign_sign_args(image_ref: &str) -> Vec<OsString> {
    vec!["sign".into(), "--yes".into(), image_ref.into()]
}

/// Attach the file `predicate` to an image (by registry reference) as a signed attestation of
/// `predicate_type`, with cosign.
///
/// # Errors
///
/// As [`cosign_sign`].
pub fn cosign_attest(image_ref: &str, predicate: &Path, predicate_type: &str) -> Result<()> {
    run_cosign(
        &cosign_attest_args(image_ref, predicate, predicate_type),
        &NOT_FOR_ATTEST,
        Io::Terminal,
        Reads::Nothing,
    )
    .map(|_| ())
}

fn cosign_attest_args(image_ref: &str, predicate: &Path, predicate_type: &str) -> Vec<OsString> {
    vec![
        "attest".into(),
        "--yes".into(),
        "--type".into(),
        predicate_type.into(),
        "--predicate".into(),
        predicate.into(),
        image_ref.into(),
    ]
}

/// The signer identity that `verify` and `pack github` ask cosign to match: an exact value, or a
/// pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateIdentity {
    /// `--certificate-identity`, or `--asset-certificate-identity` of `pack github`: the identity
    /// must equal this value.
    Exact(String),
    /// `--certificate-identity-regexp`, or `--asset-certificate-identity-regexp` of `pack github`:
    /// the identity must match this pattern.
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

/// The issuer of each workflow of github.com.
pub(crate) const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Have `cosign` check `what`, such as a signature, for a workflow run of `repository`. The result says
/// whether it confirmed that one. If it did not, it checks again without a repository, and only that
/// run decides if the check passes. So a check that passes at once costs one run, as without
/// `repository`. `limit` is that of each run.
///
/// # Errors
///
/// Fails when the second run does, and when the first one takes the whole `limit`, because the second
/// would take as long.
pub(crate) fn confirms_repository(
    what: &str,
    repository: &str,
    limit: Duration,
    cosign: impl Fn(Option<&str>) -> Result<()>,
) -> Result<bool> {
    let started = Instant::now();
    match cosign(Some(repository)) {
        Ok(()) => return Ok(true),
        Err(e) if started.elapsed() >= limit => return Err(e),
        // cosign can also fail for another reason.
        Err(e) => crate::verbose::line(|| {
            format!("the {what} is not confirmed for the repository {repository}: {e:#}")
        }),
    }
    cosign(None).map(|()| false)
}

/// The limit of each run of [`cosign_verify`] and [`cosign_verify_attestation`].
pub(crate) fn cosign_limit() -> Duration {
    limit_for(Tool::Cosign)
}

/// Check the keyless signature on an image, by digest reference, with cosign. With a `repository`, the
/// signature must come from a workflow run of that GitHub repository.
///
/// # Errors
///
/// Fails when no signature matches all of these, when cosign reports no signature among
/// what it checked, and when cosign is missing, fails for another reason, or runs past its time
/// limit.
pub fn cosign_verify(
    image_ref: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    repository: Option<&str>,
) -> Result<()> {
    let stdout = run_cosign(
        &cosign_verify_args(image_ref, identity, issuer, repository),
        &NOT_FOR_VERIFY,
        Io::Captured,
        Reads::Json,
    )?;
    require_signature(&stdout)
}

// The `critical.type` of an image signature in the output of `cosign verify`. The first is the
// predicate type of a signature in a Sigstore bundle, the default of cosign 3
// (`CosignSignPredicateType` in cosign's pkg/types/predicate.go). The second is the older form
// (`CosignSignatureType` in sigstore's pkg/signature/payload/payload.go).
const SIGNATURE_TYPES: [&str; 2] = [
    "https://sigstore.dev/cosign/sign/v1",
    "cosign container image signature",
];

/// Check that the output of `cosign verify` lists an image signature. The attestations in it come
/// from the registry, so it is untrusted. Public for the `registry_parse` fuzz target.
///
/// # Errors
///
/// Fails when `json` is not cosign's list, or no entry of it is an image signature.
// cosign 3 before 3.1.6 lists attestations here too, and exits 0 when it found nothing else. An
// entry has an empty type when such a cosign could not convert one of the attestations.
pub fn require_signature(json: &[u8]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Entry {
        critical: Critical,
    }
    #[derive(serde::Deserialize)]
    struct Critical {
        #[serde(rename = "type")]
        kind: String,
    }
    // serde's message can quote the output, so only the place of the error is shown.
    let entries: Vec<Entry> = serde_json::from_slice(json).map_err(|e| {
        anyhow!(
            "cosign exited 0, but its output is not the expected JSON list of signatures (line \
             {}, column {})",
            e.line(),
            e.column()
        )
    })?;
    if entries
        .iter()
        .any(|e| SIGNATURE_TYPES.contains(&e.critical.kind.as_str()))
    {
        return Ok(());
    }
    let Some(first) = entries.first() else {
        bail!("cosign exited 0, but it reported no signature");
    };
    if entries.iter().all(|e| e.critical.kind.is_empty()) {
        bail!(
            "cosign did not say whether it found a signature or an attestation. cosign 3 before \
             3.1.6 can do that for a signed image too, so try cosign 3.1.6 or later"
        );
    }
    let kind: String = first.critical.kind.chars().take(200).collect();
    bail!(
        "cosign found no signature from this identity and issuer, only entries of another type, \
         such as an attestation (type of the first: {}). If the image has a signature made by \
         cosign 2, sign its digest again with cosign 3",
        crate::display::quoted(&kind)
    )
}

fn cosign_verify_args(
    image_ref: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    repository: Option<&str>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["verify".into(), image_ref.into()];
    args.extend(identity_args(identity, issuer));
    args.extend(repository_args(repository));
    // `COSIGN_OUTPUT` can ask for text, which `require_signature` cannot read.
    args.extend(["--output".into(), "json".into()]);
    args
}

/// Check an image's attestation of `predicate_type`, by digest reference, with cosign. `repository` is
/// as in [`cosign_verify`].
///
/// # Errors
///
/// Fails when no attestation matches all of these, and when cosign is missing, fails for
/// another reason, or runs past its time limit.
pub fn cosign_verify_attestation(
    image_ref: &str,
    predicate_type: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    repository: Option<&str>,
) -> Result<()> {
    run_cosign(
        &cosign_verify_attestation_args(image_ref, predicate_type, identity, issuer, repository),
        &NOT_FOR_VERIFY,
        Io::Captured,
        Reads::Nothing,
    )
    .map(|_| ())
}

/// Check an image's attestations of `predicate_type` as [`cosign_verify_attestation`] does, and return
/// what cosign prints: each one that matches, in a line of its own. It is untrusted.
///
/// # Errors
///
/// As [`cosign_verify_attestation`], and when cosign prints more than 16 MiB.
pub(crate) fn cosign_attestations(
    image_ref: &str,
    predicate_type: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    repository: Option<&str>,
) -> Result<Vec<u8>> {
    let printed = run_cosign(
        &cosign_verify_attestation_args(image_ref, predicate_type, identity, issuer, repository),
        &NOT_FOR_VERIFY,
        Io::Captured,
        Reads::Records,
    )?;
    if printed.len() > RECORDS_MAX {
        bail!("cosign printed more than 16 MiB of attestations, which is too much to read");
    }
    Ok(printed)
}

const RECORDS_MAX: usize = 16 << 20;

fn cosign_verify_attestation_args(
    image_ref: &str,
    predicate_type: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    repository: Option<&str>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "verify-attestation".into(),
        image_ref.into(),
        "--type".into(),
        predicate_type.into(),
    ];
    args.extend(identity_args(identity, issuer));
    args.extend(repository_args(repository));
    args
}

/// Check the keyless signature on the file `blob` with cosign. `bundle` is a Sigstore bundle with a
/// signature of a file: see [`crate::fetch::github::require_file_signature`]. On a pass, `cosign
/// verify-blob` only exits 0 and prints "Verified OK", with no signer or digest to compare. With a
/// `repository`, the signature must come from a workflow run of that GitHub repository.
///
/// # Errors
///
/// Fails when the signature is not good for `blob` and all of these, and when cosign is missing, fails
/// for another reason, or runs past `limit`.
pub fn cosign_verify_blob(
    blob: &Path,
    bundle: &Path,
    repository: Option<&str>,
    identity: &CertificateIdentity,
    issuer: &str,
    limit: Duration,
) -> Result<()> {
    let mut args: Vec<OsString> = vec!["verify-blob".into(), "--bundle".into(), bundle.into()];
    args.extend(identity_args(identity, issuer));
    args.extend(repository_args(repository));
    args.push(blob.into());
    let ignored = &NOT_FOR_VERIFY_BLOB;
    run_cosign_within(limit, &args, ignored, Io::Captured, Reads::Nothing).map(|_| ())
}

// cosign compares the value with upper and lower case.
pub(crate) const WORKFLOW_REPOSITORY: &str = "--certificate-github-workflow-repository";

fn repository_args(repository: Option<&str>) -> impl Iterator<Item = OsString> + '_ {
    repository
        .into_iter()
        .flat_map(|repository| [WORKFLOW_REPOSITORY.into(), repository.into()])
}

/// Whether the user's environment names the repository that cosign must find in a certificate. cosign
/// reads both spellings, and takes an empty value as none.
pub(crate) fn environment_names_a_repository() -> bool {
    [
        "COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY",
        "COSIGN_CERTIFICATE-GITHUB-WORKFLOW-REPOSITORY",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Check with cosign that the Sigstore bundle `bundle` holds an attestation of `predicate_type` for a
/// file with the SHA-256 `digest`, made in a workflow run of the GitHub repository `repository`.
/// `bundle` passed [`crate::fetch::github::provenance_bundle`], because some versions of cosign accept
/// another type. Needs cosign 2.6.0 or later.
///
/// # Errors
///
/// Fails when the attestation is not good for all of these, `identity` and `issuer`, and when cosign is
/// missing, fails for another reason, or runs past `limit`.
pub fn cosign_verify_blob_attestation(
    digest: &str,
    bundle: &Path,
    predicate_type: &str,
    repository: &str,
    identity: &CertificateIdentity,
    issuer: &str,
    limit: Duration,
) -> Result<()> {
    let mut args: Vec<OsString> = vec![
        "verify-blob-attestation".into(),
        "--bundle".into(),
        bundle.into(),
    ];
    args.extend(identity_args(identity, issuer));
    args.extend(
        [
            WORKFLOW_REPOSITORY,
            repository,
            "--type",
            predicate_type,
            "--digest",
            digest,
            "--digestAlg",
            "sha256",
        ]
        .map(OsString::from),
    );
    let ignored = &NOT_FOR_VERIFY_BLOB;
    run_cosign_within(limit, &args, ignored, Io::Captured, Reads::Nothing).map(|_| ())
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanRequest {
    pub fail_on: Option<Severity>,
    /// The `fail-on-severity` of a project's grype configuration, which `pack` reads itself. It gates
    /// the findings too, but it does not refuse `--upx`, so such a pack works as when grype read it.
    pub project_fail_on: Option<Severity>,
}

impl ScanRequest {
    /// The severity that gates the pack: the stricter of the two.
    #[must_use]
    pub fn gate(&self) -> Option<Severity> {
        self.fail_on.into_iter().chain(self.project_fail_on).min()
    }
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

/// The `fail-on-severity` of grype's own configuration, from any file or variable that grype reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnLimit {
    Unset,
    Set,
    /// grype's report does not say, so there can be one.
    Unreported,
}

/// Scan the staged `rootfs` with grype and return the severity breakdown, grype's limit of its own,
/// and what it could not write or read. A missing grype is a clear error, never a silent skip. Gating
/// is the caller's job (see `at_or_above`); grype is run without `--fail-on`, so a non-zero exit is a
/// real tool failure.
///
/// Always the files, never an SBOM, even when `--sbom` wrote one (TASK-301). grype's own scan
/// reads which functions each Go program links and drops a Go finding whose functions are not
/// there. `CycloneDX` and SPDX cannot carry those functions, so a scan of the SBOM counts every
/// finding for the module, mostly in code the program never calls.
///
/// # Errors
///
/// Fails when grype is missing, fails, runs past its time limit, or prints JSON of another shape.
pub fn run_grype(rootfs: &Path) -> Result<(ScanSummary, OwnLimit, Option<Loss>)> {
    let (out, loss) = grype_json(rootfs)?;
    let (summary, own_limit) = parse_grype(&out)?;
    Ok((summary, own_limit, loss))
}

fn grype_json(rootfs: &Path) -> Result<(Vec<u8>, Option<Loss>)> {
    let rootfs = absolute(rootfs);
    match run_cataloger(Tool::Grype, &grype_args(&rootfs)) {
        // A grype without `--from` stops there, and so can a script of the user in place of grype that
        // looks for `dir:`. Such a script fails with any text, so this does not look for "unknown flag". A
        // gate of grype itself and a time limit have no `retry`.
        Err(e) if matches!(e.downcast_ref(), Some(ToolFailed { retry: Some(_), .. })) => {
            run_cataloger(Tool::Grype, &old_grype_args(&rootfs))
        }
        ran => ran,
    }
}

// grype first opens its argument as a file, and `dir:/tree` is a relative path. So the path of the tree
// stands alone, and an entry of the directory where grype starts can never be read in its place.
fn grype_args(rootfs: &Path) -> Vec<OsString> {
    let mut args = vec![rootfs.into()];
    args.extend(["-o", "json", "--from", "dir"].map(OsString::from));
    args
}

// For grype before 0.104, which has no `--from`. The path alone would not do: such a grype can take a
// directory for an image.
fn old_grype_args(rootfs: &Path) -> Vec<OsString> {
    vec![prefixed("dir:", rootfs), "-o".into(), "json".into()]
}

// The path of a Nix database from the root of an image.
const NIX_DATABASE: &str = "nix/var/nix/db/db.sqlite";

/// A Nix database of the image that grype cannot copy to `$TMPDIR`.
#[derive(Debug, PartialEq, Eq)]
pub struct NixDatabase {
    /// Its path in the image.
    pub path: PathBuf,
    pub size: u64,
    /// The error of a write to `$TMPDIR`, and what helps. Without one, the database is larger than the
    /// room there.
    pub unwritable: Option<(&'static str, &'static str)>,
}

/// The Nix databases of a tree. The tree is walked once, when they are first asked for.
pub struct NixDatabases {
    tree: PathBuf,
    // With what `note_unread` gave for the walk.
    all: OnceCell<(Vec<NixFile>, Option<crate::resolver::Unread>)>,
}

struct NixFile {
    /// Its path from the root of the tree, where a tool finds it.
    path: PathBuf,
    /// The file itself, which is another path behind a link.
    file: PathBuf,
    size: u64,
}

impl NixDatabases {
    #[must_use]
    pub fn of(tree: &Path) -> Self {
        Self {
            tree: absolute(tree),
            all: OnceCell::new(),
        }
    }

    fn all(&self) -> &[NixFile] {
        &self.walked().0
    }

    /// The first path in the image that an I/O error hides, with the error. A Nix database can be there.
    #[must_use]
    pub fn unread(&self) -> Option<(PathBuf, &str)> {
        let crate::resolver::Unread { path, error } = self.walked().1.as_ref()?;
        let path = path.strip_prefix(&self.tree).unwrap_or(path);
        Some((Path::new("/").join(path), error))
    }

    fn walked(&self) -> &(Vec<NixFile>, Option<crate::resolver::Unread>) {
        let walk = || {
            // An error in the middle of a directory names no path.
            let tell = |at: Option<&Path>, error: Option<&std::io::Error>| {
                if let Some(error) = error {
                    crate::resolver::tell_unread(at.unwrap_or(&self.tree), error);
                }
            };
            // grype finds one at any depth, and the first also behind a link to a directory.
            let below = crate::walk(&self.tree).into_iter();
            let below = below.filter_map(|entry| {
                let entry = entry.inspect_err(|e| tell(e.path(), e.io_error()));
                #[cfg(test)]
                if tests::list_fails(entry.as_ref().ok()?.path(), tell) {
                    return None;
                }
                entry.ok()
            });
            let below = below.map(walkdir::DirEntry::into_path);
            let first = self.tree.join(NIX_DATABASE);
            let found = below.filter(|path| path.ends_with(NIX_DATABASE) && *path != first);
            let all = std::iter::once(first.clone()).chain(found);
            let files = all.filter_map(|path| {
                let file = crate::resolver::canonical_in(&self.tree, &path)?;
                let meta = crate::resolver::own_meta_of(&file)?;
                let path = path.strip_prefix(&self.tree).ok()?.to_path_buf();
                let size = meta.len();
                meta.is_file().then_some(NixFile { path, file, size })
            });
            files.collect()
        };
        self.all.get_or_init(|| crate::resolver::note_unread(walk))
    }

    /// One that does not fit in `$TMPDIR`, or any if nothing can be written there. grype reads a copy
    /// there, and when the copy fails, it reports no Nix package and its log says nothing.
    #[must_use]
    pub fn without_copy(&self) -> Option<NixDatabase> {
        if self.all().is_empty() {
            return None;
        }
        let write = || {
            let dir = crate::tempdir::private_tempdir(".tmp")?;
            std::fs::write(dir.path().join("x"), "x")
        };
        let unwritable = write().err().map(|e| reason_of(&e));
        let room = match rustix::fs::statvfs(std::env::temp_dir().join(".")) {
            _ if unwritable.is_some() => None,
            // A file system without a limit has 0 blocks. Not `f_bfree`, which can count blocks that no
            // process gets.
            Ok(stat) if stat.f_blocks > 0 => Some(stat.f_bavail.saturating_mul(stat.f_frsize)),
            _ => return None,
        };
        let mut all = self.all().iter();
        let found = all.find(|found| room.is_none_or(|room| found.size > room))?;
        Some(NixDatabase {
            path: Path::new("/").join(&found.path),
            size: found.size,
            unwritable,
        })
    }

    /// `loss` of a run of `tool` on this tree, with what the tool lost of the databases if it found no
    /// Nix package. It logs nothing about that, and an empty or damaged database gives the same result.
    pub(crate) fn second_look(&self, tool: Tool, loss: Option<Loss>) -> Option<Loss> {
        let mut loss = loss?;
        if loss.nix == Nix::NoPackage {
            // A lost file already fails the gate.
            loss.nix = if loss.what == Unwritten::ImageFile || self.all().is_empty() {
                Nix::Fine
            } else {
                let (nix, late) = self.try_again(tool);
                loss.late |= late;
                nix
            };
        }
        Some(loss).filter(|loss| *loss != Loss::NONE)
    }

    // Makes the same copies as `tool`, and then lets it read the databases once more. Returns what that
    // showed, and whether an entry came during that run. The databases are alone then, at the same paths,
    // because the user's configuration can leave out a path. If they cannot be linked there, the tool
    // reads the whole tree: copies of them would take the room that it needs for its own.
    fn try_again(&self, tool: Tool) -> (Nix, bool) {
        let own = match crate::tempdir::private_tempdir(".tmp") {
            Ok(own) => own,
            Err(e) => return (Nix::NotCopied(reason_of(&e)), false),
        };
        let mut alone = true;
        for found in self.all() {
            let to = own.path().join(&found.path);
            if let Err(e) = copy_in_full(&found.file, found.size, &to) {
                return (Nix::NotCopied(reason_of(&e)), false);
            }
            // Behind a link, a path that the user leaves out can be that of the link or of the file.
            alone &= found.file == self.tree.join(&found.path)
                && std::fs::remove_file(&to).is_ok()
                && std::fs::hard_link(&found.file, &to).is_ok();
        }
        let own = alone.then_some(own);
        let tree = own.as_ref().map_or(&*self.tree, |own| own.path());
        let ran = match tool {
            // Not the output file of the first run.
            Tool::Syft => {
                let args = [prefixed("dir:", tree), "-o".into(), "json".into()];
                run_cataloger(tool, &args)
            }
            _ => grype_json(tree),
        };
        match ran.map(|(_, loss)| loss.unwrap_or(Loss::NONE)) {
            // First: the log is not read on after a lost file, so `nix` can be unset then.
            Ok(loss) if is_lost(&loss) => (Nix::Incomplete((loss.reason, loss.hint)), loss.late),
            Ok(loss) if loss.nix == Nix::NoPackage => (Nix::NoPackage, loss.late),
            Ok(loss) => (Nix::FoundAgain, loss.late),
            Err(e) => (Nix::Failed(format!("{e:#}")), false),
        }
    }
}

// Copies the file `from` with plain writes, as the tools do, and reads the copy back. `std::fs::copy` can
// share the blocks, and then it needs no room.
fn copy_in_full(from: &Path, size: u64, to: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    // A write past this limit would end scratchsmith by SIGXFSZ.
    let limit = rustix::process::getrlimit(rustix::process::Resource::Fsize).current;
    if limit.is_some_and(|limit| size > limit) {
        return Err(rustix::io::Errno::FBIG.into());
    }
    std::fs::create_dir_all(to.parent().unwrap_or(to))?;
    let mut from = std::fs::File::open(from)?.take(size);
    let mut copy = std::fs::File::create(to)?;
    let mut buf = vec![0; 1 << 16];
    loop {
        match from.read(&mut buf)? {
            0 => break,
            n => copy.write_all(&buf[..n])?,
        }
    }
    std::io::copy(&mut std::fs::File::open(to)?, &mut std::io::sink()).map(|_| ())
}

// How a loss names the error `e`, and what helps.
fn reason_of(e: &std::io::Error) -> (&'static str, &'static str) {
    let said = e.to_string().to_ascii_lowercase();
    let mut all = WRITE_ERRORS.iter().chain(&UNUSABLE).chain(&MORE_ERRORS);
    let known = all.find(|(reason, _)| said.starts_with(reason));
    *known.unwrap_or(&ANOTHER)
}

fn parse_grype(json: &[u8]) -> Result<(ScanSummary, OwnLimit)> {
    #[derive(serde::Deserialize)]
    struct Doc {
        matches: Vec<Match>,
        #[serde(default)]
        descriptor: serde_json::Value,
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
    // grype reports it as empty when unset.
    let own_limit = match doc.descriptor["configuration"]["fail-on-severity"].as_str() {
        Some("") => OwnLimit::Unset,
        Some(_) => OwnLimit::Set,
        None => OwnLimit::Unreported,
    };
    Ok((s, own_limit))
}

// Where a tool's stdin and stderr go. stdout is always captured, so `--format json` on
// scratchsmith's stdout stays parseable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Io {
    // stdin closed, stderr captured and quoted in the error on a failure.
    Captured,
    // stdin is scratchsmith's own, and stderr is quoted to it as it comes. Keyless cosign prints a
    // login URL on stderr and can read a code from stdin, so outside CI the user has to see it and
    // answer it. A registry's words reach that stderr too.
    Terminal,
}

// Where to get syft, grype and cosign; `doctor` names them too.
pub(crate) const SYFT_URL: &str = "https://github.com/anchore/syft";
pub(crate) const GRYPE_URL: &str = "https://github.com/anchore/grype";
pub(crate) const COSIGN_URL: &str = "https://github.com/sigstore/cosign";

// The tools this module runs.
#[derive(Clone, Copy)]
pub(crate) enum Tool {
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

/// What syft or grype could not write in `$TMPDIR`, or read back from it, although it exited 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwritten {
    /// An archive or another file of the image, so the tool left it out.
    ImageFile,
    /// The update of grype's database, so grype used the one it had.
    Database,
    Other,
    /// Nothing: only other fields of [`Loss`] are set.
    Nothing,
}

/// What a tool lost of the Nix databases of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nix {
    /// It found packages, there is no such database, or a lost file already fails the gate.
    Fine,
    /// It found no package there, also in a second try.
    NoPackage,
    /// It found no package, and another copy in `$TMPDIR` failed: the error, and what helps.
    NotCopied((&'static str, &'static str)),
    /// It found no package, but a second try did.
    FoundAgain,
    /// It found no package, and the second try lost a file of the image: the error, and what helps.
    Incomplete((&'static str, &'static str)),
    /// It found no package, and the second try failed with this error.
    Failed(String),
}

/// The files that a tool can fail to read because of what is in them, as an error names them.
pub const DAMAGED: [&str; 4] = [
    "an archive",
    "an RPM database",
    "a kernel module",
    "a GGUF file",
];

/// What syft or grype left out: a failed write, with the error of the system and what helps, or a file
/// that it could not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loss {
    pub what: Unwritten,
    pub reason: &'static str,
    /// The rest of a sentence, or empty.
    pub hint: &'static str,
    /// Which of `DAMAGED` the tool could not read, because of what is in the file. Not set for
    /// `ImageFile`, whose error can look the same.
    pub unread: [bool; DAMAGED.len()],
    /// Until `NixDatabases::second_look`, only `Fine`, or `NoPackage` for any tree.
    pub nix: Nix,
    /// Whether an entry came into the directory of the pack while the tool ran there, and it could read
    /// that as its configuration, or in place of the tree.
    pub late: bool,
}

impl Loss {
    const NONE: Self = Self {
        what: Unwritten::Nothing,
        reason: "",
        hint: "",
        unread: [false; DAMAGED.len()],
        nix: Nix::Fine,
        late: false,
    };

    /// Whether the tool can have missed something of the image, so that a scan gate must not pass.
    #[must_use]
    pub fn fails_a_gate(&self) -> bool {
        let nix = !matches!(self.nix, Nix::Fine | Nix::NoPackage);
        self.what == Unwritten::ImageFile || nix || self.late
    }
}

pub(crate) const MORE_ROOM: &str = ". Set TMPDIR to a writable directory with more room";
const WRITABLE: &str = ". Set TMPDIR to a writable directory";
// The errors of a write, wherever it is below `$TMPDIR`.
const WRITE_ERRORS: [(&str, &str); 7] = [
    ("no space left on device", MORE_ROOM),
    ("disk quota exceeded", MORE_ROOM),
    ("read-only file system", WRITABLE),
    ("file too large", ""),
    ("too many open files", ""),
    ("input/output error", ""),
    TOO_LONG,
];
// Of a copy, whose name is longer than that of the file in the image.
const TOO_LONG: (&str, &str) = ("file name too long", ". Give the archive a shorter name");
// The errors that count only for `$TMPDIR` itself, the tool's folder in it, grype's database and an
// operation in `WRITES`.
const UNUSABLE: [(&str, &str); 3] = [
    ("no such file or directory", WRITABLE),
    ("permission denied", WRITABLE),
    ("not a directory", WRITABLE),
];
// More errors of an operation in `WRITES`. Any other one counts too, as `ANOTHER`.
const MORE_ERRORS: [(&str, &str); 5] = [
    ("cannot allocate memory", ""),
    // The file system refuses the name of the copy.
    (
        "invalid argument",
        ". Set TMPDIR to a writable directory on another file system",
    ),
    ("stale file handle", WRITABLE),
    ("stale NFS file handle", WRITABLE),
    ("operation not permitted", WRITABLE),
];
const ANOTHER: (&str, &str) = ("another error of the system", "");
// How Go names the operations with which syft makes a copy of a file of the image. It names the copies
// itself, each in a folder that it just made, so an archive has a part in their errors only by a name
// in it.
const WRITES: [&str; 3] = ["open", "write", "mkdir"];
// The same for a read of a copy, at the start of an error. A damaged archive can name a place in itself
// that no file has.
const READS: [&[u8]; 2] = [b": read", b"=read"];
const NO_SUCH_PLACE: [&str; 2] = [
    ": invalid argument",
    ": value too large for defined data type",
];
// How syft starts the error for an archive that it cannot read, or cannot read to its end while it makes
// the copy. For one with no package in it, it logs other text.
const UNREAD: [&str; 6] = [
    "unable to copy archive: ",
    "unable to read files from java archive: ",
    "unable to extract files from zip: ",
    "unable to extract files from tar: ",
    "unable to extract maven files: ",
    "unable to extract java manifests (",
];
// The parts of syft that read the other files in `DAMAGED`, in its order. The log names the part before
// its error.
const PARTS: [&str; 3] = [
    "rpm-db-cataloger",
    "linux-kernel-cataloger",
    "gguf-cataloger",
];
// How SQLite says that it could not read the copy of an RPM database. For a damaged one, it has other
// text, which can go on with a name from the database after a `(`.
const UNREAD_COPY: [&str; 2] = ["disk I/O error", "unable to open database file"];
// How the Go runtime starts a crash. For a signal, it is the whole line.
const CRASHES: [&str; 3] = ["panic: ", "fatal error: ", "runtime: "];
const SIGNALS: [&str; 9] = [
    "SIGABRT: abort",
    "SIGBUS: bus error",
    "SIGFPE: floating-point exception",
    "SIGILL: illegal instruction",
    "SIGQUIT: quit",
    "SIGSEGV: segmentation violation",
    "SIGSTKFLT: stack fault",
    "SIGSYS: bad system call",
    "SIGTRAP: trace trap",
];

// The variables that name a path for syft or grype, each with what separates the paths in it. The
// tools can run in another directory than scratchsmith, and then a relative path here must not be theirs
// to resolve. No `XDG_*`: the tools ignore a relative one. No `*_CONFIG`: a tool with a named
// configuration runs where scratchsmith does.
const PATH_VARIABLES: [(&str, Option<u8>); 16] = [
    ("PATH", Some(b':')),
    ("HOME", None),
    ("GRYPE_LOG_FILE", None),
    ("SYFT_LOG_FILE", None),
    ("GRYPE_DB_CACHE_DIR", None),
    ("GRYPE_DB_CA_CERT", None),
    ("GRYPE_VEX_DOCUMENTS", Some(b',')),
    ("SYFT_CACHE_DIR", None),
    ("SYFT_GOLANG_LOCAL_MOD_CACHE_DIR", None),
    ("SYFT_GOLANG_LOCAL_VENDOR_DIR", None),
    ("SYFT_JAVA_MAVEN_LOCAL_REPOSITORY_DIR", None),
    ("SYFT_SOURCE_BASE_PATH", None),
    ("VCPKG_ROOT", None),
    ("GOPATH", Some(b':')),
    ("SSL_CERT_FILE", None),
    ("SSL_CERT_DIR", Some(b':')),
];
// The ones in which the tools read a leading `~` as the home directory.
const HOME_VARIABLES: [&str; 2] = ["GRYPE_DB_CACHE_DIR", "SYFT_CACHE_DIR"];

// `path` from the root. Without a working directory it stays as it is.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

// As `absolute`, for a path in which the tool reads a leading `~` as the home directory.
fn from_here(path: &Path) -> PathBuf {
    if path.starts_with("~") {
        return path.to_path_buf();
    }
    absolute(path)
}

// The relative `path` as another process can name it without the path of this directory, which has the
// separator of a list in it. Without `/proc` it stays as it is.
fn through_proc(path: &Path) -> PathBuf {
    let here = PathBuf::from(format!("/proc/{}/cwd", std::process::id()));
    let seen = std::fs::read_link(&here).ok();
    if seen.is_some() && seen == std::env::current_dir().ok() {
        return here.join(path);
    }
    path.to_path_buf()
}

// `value` of the variable `name` with each relative path in it made absolute. The tools split a list at
// each separator, so a path with one goes through `/proc`.
fn paths_from_here(name: &str, value: &OsStr, separator: Option<u8>) -> OsString {
    let parts = value.as_bytes().split(|b| Some(*b) == separator);
    let parts = parts.map(|part| {
        let part = match separator {
            // The tools drop the spaces around a comma.
            Some(b',') => part.trim_ascii(),
            _ => part,
        };
        // An empty entry of `PATH` is the current directory. Elsewhere it is no path.
        let part = if part.is_empty() && name == "PATH" {
            &b"."[..]
        } else {
            part
        };
        let given = Path::new(OsStr::from_bytes(part));
        let mut path = if HOME_VARIABLES.contains(&name) {
            from_here(given)
        } else {
            absolute(given)
        };
        if separator.is_some_and(|s| path.as_os_str().as_bytes().contains(&s)) {
            path = through_proc(given);
        }
        path.into_os_string().into_vec()
    });
    let parts: Vec<_> = parts.collect();
    OsString::from_vec(parts.join(&separator.unwrap_or_default()))
}

// Run syft or grype. Returns its stdout, and what it could not write or read.
fn run_cataloger(tool: Tool, args: &[OsString]) -> Result<(Vec<u8>, Option<Loss>)> {
    let limit = limit_for(tool);
    let (out, ran) = run_traced(tool.name(), args, &tool.install_hint(), limit)?;
    let mut loss = ran.loss.unwrap_or(Loss::NONE);
    if ran.no_nix {
        loss.nix = Nix::NoPackage;
    }
    loss.late = ran.late;
    Ok((out, Some(loss).filter(|loss| *loss != Loss::NONE)))
}

// What a run of syft or grype showed beside its stdout.
#[derive(Debug, Default, PartialEq)]
struct Traced {
    loss: Option<Loss>,
    // The part of syft that reads Nix databases ran and found no package.
    no_nix: bool,
    late: bool,
}

// syft and grype exit 0 when they cannot unpack an archive in `$TMPDIR`, or copy another file of
// the image there. Only their trace log (`-vvv`) tells it, and not for a Nix database (TASK-781,
// TASK-790). That log also shows their configuration, so an error quotes only its warnings, its
// errors and the start of a crash.
//
// Both tools also take a configuration from their working directory, which can be a project of
// someone else, so with one there they run in a private directory (TASK-857). Without one they run in
// the directory of the pack: a shim of a version manager looks there for the version, and a relative
// path in the user's own configuration starts there. So they do with a configuration that the user
// named, as they then search for no other. `args` hold no relative path.
fn run_traced(
    tool: &str,
    args: &[OsString],
    hint: &str,
    limit: Duration,
) -> Result<(Vec<u8>, Traced)> {
    // A directory of its own has a name that no file in the image can hold. Without one, a file
    // name can at most fail a gate: it cannot hide a loss.
    let own = crate::tempdir::private_tempdir(".tmp").ok();
    // The `.` keeps an empty `$TMPDIR`, which is the current directory, a path.
    let temp = own.as_ref().map_or_else(
        || std::env::temp_dir().join("."),
        |dir| dir.path().to_path_buf(),
    );
    // The log can leave out a `.` or a doubled `/` of `TMPDIR`, so the tool gets the path without
    // them, also when it does not resolve.
    let temp =
        std::fs::canonicalize(&temp).unwrap_or_else(|_| absolute(&temp).components().collect());
    let mut command = crate::proc::tool(tool);
    command.args(args).arg("-vvv");
    command.env("TMPDIR", &temp);
    // Now, and not earlier in the pack, so that a file that came meanwhile counts.
    let tree = if args[0].as_bytes().starts_with(b"dir:") {
        args[0].clone()
    } else {
        prefixed("dir:", Path::new(&args[0]))
    };
    // The arguments for a grype before 0.104. syft never opens the whole argument.
    let old_grype = tool == "grype" && args[0] == tree;
    let kept_out = if project::names_configuration(tool) {
        None
    } else {
        project::keeps_out(tool, &tree, Path::new("."))
    };
    if kept_out.is_some() {
        for (name, separator) in PATH_VARIABLES {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, paths_from_here(name, &value, separator));
            }
        }
        // syft looks for `vendor` in its working directory if the user turned the search for
        // licenses there on and named no directory.
        if let Some(own) = own
            .as_ref()
            .filter(|_| tool == "syft" && Path::new("vendor").is_dir())
        {
            let vendor = own.path().join("vendor");
            let _ = std::os::unix::fs::symlink(absolute(Path::new("vendor")), vendor);
        }
        // Without a private folder, only root can put a configuration in `/`.
        command.current_dir(own.as_ref().map_or(Path::new("/"), |dir| dir.path()));
    } else if tool == "grype" {
        // For a grype without `--from`. The path of the tree is known in advance if the pack stages in
        // the output directory.
        project::refuse_in_place_of(&tree, Path::new("."))?;
    }
    // `log.quiet` in the user's configuration would win over the flag.
    command.envs(["SYFT_LOG_QUIET", "GRYPE_LOG_QUIET"].map(|name| (name, "false")));
    let ran = run_to_end(
        command,
        tool,
        hint,
        Io::Captured,
        limit,
        Reads::Trace(&temp),
    );
    let ran = ran.map(|(out, mut ran)| {
        let tree = old_grype.then_some(&*tree);
        ran.late = kept_out.is_none() && project::came(tool, tree, Path::new("."));
        (out, ran)
    });
    ran.map_err(|e| match (kept_out, e.downcast::<ToolFailed>()) {
        // A gate of the tool's own and a time limit have no `retry`, and another start does not help.
        (Some(why), Ok(failed)) if failed.retry.is_some() => {
            let here = crate::display::printable(&absolute(Path::new(".")));
            let var = tool.to_ascii_uppercase();
            let said = anyhow!(
                "{failed:#}\n{tool} did not start in {here}, because {why}. If it needs that directory, \
                 set {var}_CONFIG to a configuration file that you trust. If it is a shim of a \
                 version manager, you can also put the real {tool} first in PATH"
            );
            tool_failed(failed.retry.as_deref(), said)
        }
        (_, Ok(failed)) => failed.into(),
        (_, Err(e)) => e,
    })
}

// The trace log of syft or grype on its way through. It finds a loss in `temp` and a file that the
// tool could not read, and lets only the warnings, the errors and the start of a crash pass, which is
// what the tool prints without `-vvv`. A file name with a line break and `[0000] ERROR` or `panic: `
// lets the rest of its own entry pass too.
struct TraceLog<R> {
    log: R,
    /// ` DIR`, as in `write DIR/x: no space left on device`.
    temp: Vec<u8>,
    recent: Vec<u8>,
    loss: Option<Loss>,
    unread: [bool; DAMAGED.len()],
    no_nix: bool,
    /// The start of a line, until it tells if the line passes.
    head: Vec<u8>,
    in_line: bool,
    /// Whether the entry that the text belongs to is a warning, an error or a crash. `None` before the
    /// first entry: a wrapper, or a tool that cannot start, prints plain text there.
    quoted: Option<bool>,
    /// The lines so far of the crash that the text belongs to, if it does.
    crash: Option<usize>,
    out: Vec<u8>,
}

impl<R> TraceLog<R> {
    // How much of an error after `temp` is read.
    const REST: usize = 8192;
    // More than `[0012] DEBUG`, also behind the time that a wrapper can put before it.
    const HEAD: usize = 1024;
    // Hundreds of lines about each goroutine follow, and an error quotes only the last lines.
    const CRASH_LINES: usize = 10;

    fn new(log: R, temp: &Path) -> Self {
        let temp = temp.as_os_str().as_bytes();
        let temp = temp.strip_suffix(b"/").unwrap_or(temp);
        Self {
            log,
            temp: [b" ", temp].concat(),
            recent: Vec::new(),
            loss: None,
            unread: [false; DAMAGED.len()],
            no_nix: false,
            head: Vec::new(),
            in_line: false,
            quoted: None,
            crash: None,
            out: Vec::new(),
        }
    }

    // Not by line: the path ends in a name from the image, which can hold a line break. Before the end
    // of the log, a path waits until all of `REST` is there, or the result depends on how the log was
    // cut.
    fn look(&mut self, new: &[u8], ends: bool) {
        self.recent.extend_from_slice(new);
        let waits = if ends {
            0
        } else {
            self.temp.len() + Self::REST
        };
        let ready = self.recent.len().saturating_sub(waits);
        for at in 0..ready {
            let (before, rest) = self.recent.split_at(at);
            if let Some(rest) = rest.strip_prefix(&*self.temp) {
                let loss = loss_at(before, &rest[..rest.len().min(Self::REST)]);
                // A file of the image can still be lost after another write failed.
                if loss.as_ref().is_some_and(is_lost) {
                    self.loss = loss;
                    break;
                }
                self.loss = self.loss.take().or(loss);
            } else if rest.starts_with(b"unable to ") {
                // At the start of an error, also in a log with colors, or after what it is about. A file
                // name can hold that too. Then the warning is needless, but none is lost.
                let starts = [&b"error="[..], b"\x1b[0m=", b": "];
                let starts = starts.iter().any(|start| before.ends_with(start));
                let unread = UNREAD.iter().any(|text| rest.starts_with(text.as_bytes()));
                self.unread[0] |= starts && unread;
            } else if rest.starts_with(b"discovered 0 packages") {
                self.no_nix |= plain_line(rest).contains("cataloger=nix-cataloger");
            } else if let Some(at) = PARTS.iter().position(|p| rest.starts_with(p.as_bytes())) {
                let line = plain_line(rest);
                let Some(error) = line[PARTS[at].len()..].strip_prefix(" error=") else {
                    continue;
                };
                let error = error.split('(').next().unwrap_or_default();
                if let Some(why) = UNREAD_COPY.iter().find(|why| error.contains(**why)) {
                    self.loss = Some(Loss {
                        what: Unwritten::ImageFile,
                        reason: why,
                        ..Loss::NONE
                    });
                    break;
                }
                self.unread[at + 1] = true;
            }
        }
        // With the ` mkdir` before the path.
        self.recent.drain(..ready.saturating_sub(8));
    }

    // What the log told, once it was read to its end.
    fn found(&self) -> Option<Loss> {
        let mut loss = self.loss.clone().unwrap_or(Loss::NONE);
        if loss.what != Unwritten::ImageFile {
            loss.unread = self.unread;
        }
        Some(loss).filter(|loss| *loss != Loss::NONE)
    }

    fn pass(&mut self, new: &[u8]) {
        for part in new.split_inclusive(|b| *b == b'\n') {
            let ends = part.ends_with(b"\n");
            let mut rest = part;
            if !self.in_line {
                // Never more than `HEAD`, or the verdict depends on how the log was cut.
                let head = part.len().min(Self::HEAD - self.head.len());
                self.head.extend_from_slice(&part[..head]);
                rest = &part[head..];
                if self.head.len() == Self::HEAD || (ends && rest.is_empty()) {
                    self.settle();
                }
            }
            if !rest.is_empty() {
                self.emit(rest);
            }
            self.in_line = self.head.is_empty() && !ends;
        }
    }

    fn settle(&mut self) {
        let head = std::mem::take(&mut self.head);
        let line = plain(&String::from_utf8_lossy(&head));
        if let Some(said) = entry(&line) {
            self.crash = None;
            self.quoted = Some(["WARN", "ERROR"].iter().any(|l| said.starts_with(l)));
        } else if CRASHES.iter().any(|l| line.starts_with(l)) || SIGNALS.contains(&line.trim_end())
        {
            // A name with such a line must not use up the lines of the real crash after it.
            self.crash = Some(0);
        } else if self.quoted.is_none() && self.crash.is_none() {
            // A log in a form that is not known here passes nothing, as it can hold a secret.
            let is_log = line.starts_with('{')
                || ["TRACE", "DEBUG", "INFO", "level"]
                    .iter()
                    .any(|part| line.contains(part));
            self.quoted = is_log.then_some(false);
        }
        if let Some(lines) = &mut self.crash {
            *lines += 1;
            self.quoted = Some(*lines <= Self::CRASH_LINES);
        }
        self.emit(&head);
    }

    fn emit(&mut self, text: &[u8]) {
        if self.quoted != Some(false) {
            self.out.extend_from_slice(text);
        }
    }
}

/// What scratchsmith finds in the trace log of syft or grype whose `$TMPDIR` was `temp`: a file that
/// the tool could not write or read, and the text that scratchsmith quotes in an error. The log holds names
/// from the image, so it is untrusted. Public for the `trace_log` fuzz target.
pub fn read_trace_log(log: impl Read, temp: &Path) -> (Option<Loss>, Vec<u8>) {
    let mut log = TraceLog::new(log, temp);
    let (mut buf, mut passed) = (vec![0; 1 << 16], Vec::new());
    while let Ok(n @ 1..) = log.read(&mut buf) {
        passed.extend_from_slice(&buf[..n]);
    }
    (log.found(), passed)
}

fn is_lost(loss: &Loss) -> bool {
    loss.what == Unwritten::ImageFile
}

// The loss that the log tells of, with ` DIR` between `before` and `rest`.
fn loss_at(before: &[u8], rest: &[u8]) -> Option<Loss> {
    let text = String::from_utf8_lossy(rest);
    let loss = |what, &(reason, hint)| Loss {
        what,
        reason,
        hint,
        ..Loss::NONE
    };
    // `stat DIR: no such file or directory`, `mkdir DIR/syft-cataloger-1: permission denied`
    let folder = text
        .strip_prefix("/syft-")
        .filter(|_| before.ends_with(b"mkdir"));
    let folder = folder.and_then(|rest| rest.split_once(':'));
    let folder = folder.filter(|(name, _)| !name.contains('/'));
    let own = text.strip_prefix(':').or(folder.map(|(_, why)| why));
    let own = own.and_then(|why| {
        let mut all = WRITE_ERRORS.iter().chain(&UNUSABLE);
        all.find(|(reason, _)| why.trim_start().starts_with(reason))
    });
    if let Some(error) = own {
        return Some(loss(Unwritten::ImageFile, error));
    }
    // `write DIR/syft-cataloger-1/archive-contents-2/archive-app.jar: no space left on device`
    let path = text.strip_prefix('/')?;
    // The link to the user's own directory, in which syft only reads.
    if path.starts_with("vendor/") {
        return None;
    }
    // A Go module that syft downloads for its license is no file of the image.
    // Only up to the first `:`, because an image path can follow the error.
    let own = path.split(':').next().unwrap_or_default();
    let module = own.split_once('/').and_then(|(_, name)| {
        let number = name.strip_prefix("gomodule-")?.strip_suffix(".zip")?;
        Some(!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
    });
    let module = module.unwrap_or(false);
    let (what, unusable) = if path.starts_with("syft-") && !module {
        (Unwritten::ImageFile, &[][..])
    } else if path.starts_with("getter") || path.starts_with("grype-") {
        // `getter1/archive` or `grype-db-listing1`
        (Unwritten::Database, &UNUSABLE[..])
    } else {
        (Unwritten::Other, &[][..])
    };
    let errors = WRITE_ERRORS.iter().chain(unusable);
    let told = errors.filter_map(|error| Some((path.find(&format!(": {}", error.0))?, error)));
    // The first one in the text, so that the result does not depend on how the log was cut. It can
    // stand in the name of a file whose real error is another one. That counts as a loss too,
    // because the two cannot be told apart.
    // Only the last part of the path has a name from the image. A space before it means that
    // the error belongs to a later entry of the log, about another file.
    let of_path = |at: usize| {
        let folder = path[..at].rsplit_once('/').map_or("", |(folder, _)| folder);
        !folder.contains(char::is_whitespace)
    };
    let told = told.min_by_key(|(at, _)| *at);
    if let Some((_, error)) = told.filter(|(at, _)| of_path(*at)) {
        return Some(loss(what, error));
    }
    let reads = READS.iter().any(|op| before.ends_with(op));
    let copies = reads || WRITES.iter().any(|op| before.ends_with(op.as_bytes()));
    if what != Unwritten::ImageFile || !copies {
        return None;
    }
    // A name in an archive can have 65535 bytes, so the reason can stand after `REST` or be cut there.
    // The system takes no path of more than 4096 bytes.
    let end = path.find(": ");
    let long = end.map_or(rest.len() == TraceLog::<()>::REST, |at| at > 4096);
    let at = end
        .or(long.then_some(path.len()))
        .filter(|at| of_path(*at))?;
    // A name with a zero byte in it never reaches the system. Only an archive can hold one.
    if path[..at].contains('\0') {
        return None;
    }
    let no_place = NO_SUCH_PLACE
        .iter()
        .find_map(|e| path[at..].strip_prefix(e));
    // The error itself can be a part of the name. A name holds no `/`, so then the real error is before the
    // next one. Not only up to the end of the line, because a name can hold a line break. The log has
    // `location=/` right after the error, so a later line does not count here.
    let ends = |rest: &str| !rest.split('/').next().unwrap_or_default().contains(": ");
    if reads && (long || no_place.is_some_and(ends)) {
        return None;
    }
    if long {
        return Some(loss(what, &TOO_LONG));
    }
    let errors = UNUSABLE.iter().chain(&MORE_ERRORS);
    let told = errors.filter_map(|error| Some((path.find(&format!(": {}", error.0))?, error)));
    let told = told.min_by_key(|(at, _)| *at);
    Some(loss(what, told.map_or(&ANOTHER, |(_, error)| error)))
}

// A line of the log without its colors. Old versions color the log always.
fn plain(line: &str) -> String {
    let mut parts = line.split("\x1b[");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |plain, part| {
        plain + part.split_once('m').map_or("", |(_, text)| text)
    })
}

// The start of `rest` up to the end of its line, without colors.
fn plain_line(rest: &[u8]) -> String {
    let line = rest[..rest.len().min(TraceLog::<()>::HEAD)].split(|b| *b == b'\n');
    plain(&String::from_utf8_lossy(
        line.into_iter().next().unwrap_or_default(),
    ))
}

// What follows `[0012]` in the first line of an entry: `[0012]  WARN text`. A line without that belongs
// to the entry before.
fn entry(line: &str) -> Option<&str> {
    let (secs, said) = line.strip_prefix('[')?.split_once(']')?;
    secs.parse::<u32>().ok()?;
    Some(said.trim_start())
}

impl<R: Read> Read for TraceLog<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.out.is_empty() {
            let n = self.log.read(buf)?;
            if !self.loss.as_ref().is_some_and(is_lost) {
                self.look(&buf[..n], n == 0);
            }
            if n == 0 && self.head.is_empty() {
                return Ok(0);
            }
            if n == 0 {
                self.settle();
                continue;
            }
            self.pass(&buf[..n]);
        }
        let n = self.out.len().min(buf.len());
        buf[..n].copy_from_slice(&self.out[..n]);
        self.out.drain(..n);
        Ok(n)
    }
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

// Returns captured stdout. A run past `limit` is killed and reported, naming the tool and the limit.
// A stalled tool otherwise blocks the pack with no output at all.
fn run_command_within(
    command: Command,
    tool: &str,
    hint: &str,
    io: Io,
    limit: Duration,
) -> Result<Vec<u8>> {
    run_to_end(command, tool, hint, io, limit, Reads::All).map(|(stdout, _)| stdout)
}

// What scratchsmith reads of a tool's output.
#[derive(Clone, Copy)]
enum Reads<'a> {
    // All of stdout, so its end is waited for, also when a process that the tool started holds it.
    All,
    // As `All`, and stderr is a trace log of a tool with this `$TMPDIR`: see `TraceLog`.
    Trace(&'a Path),
    // Nothing of stdout: cosign. A process that it leaves running, such as a browser, can hold its
    // pipes, so they are waited for only briefly.
    Nothing,
    // As `Nothing`, but stdout is one JSON value, which is waited for until it is whole.
    Json,
    // As `Nothing`, but stdout counts, and the read stops soon after `VERSION_MAX`.
    Version,
    // As `All`, but soon after `RECORDS_MAX`, the rest is read and dropped, so that the tool can end.
    Records,
}

fn run_to_end(
    mut command: Command,
    tool: &str,
    hint: &str,
    io: Io,
    limit: Duration,
    reads: Reads,
) -> Result<(Vec<u8>, Traced)> {
    command.stdout(Stdio::piped());
    // Dropped on every way out, so the tool's messages are out before the error that follows. It
    // does not wait for the end of the pipe: a browser that cosign started can hold it.
    let relay = match io {
        Io::Captured => None,
        Io::Terminal => {
            let relay = crate::proc::Relay::start();
            Some(relay.with_context(|| format!("starting the copy of the output of {tool}"))?)
        }
    };
    if let Some(relay) = &relay {
        let (_, stderr) = relay
            .stdio()
            .with_context(|| format!("duplicating the pipe of {tool}"))?;
        command.stdin(Stdio::inherit()).stderr(stderr);
    } else {
        command.stdin(Stdio::null()).stderr(Stdio::piped());
    }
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
            return Err(ToolMissing(format!("{tool} not found; {hint}")).into());
        }
        Err(e) => return Err(e).with_context(|| format!("running {tool}")),
    };
    let pipes = Pipes::drain(&mut child, reads);
    let Some(status) = crate::proc::wait_within(&mut child, tool, limit)? else {
        let mut msg = format!(
            "{tool} did not finish within {}, so scratchsmith stopped it",
            crate::proc::limit_text(limit)
        );
        // What the tool printed before it stalled is the best clue to why. The group kill closes
        // the pipe, but a process that left the group (`setsid`) may still hold it, so wait only
        // briefly for the drain.
        let give_up = Instant::now() + Duration::from_secs(1);
        while !pipes.stderr.is_finished() && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(10));
        }
        if pipes.stderr.is_finished() {
            let said = std::mem::take(&mut *lock(&pipes.said));
            if !said.trim_ascii().is_empty() {
                msg = format!(
                    "{msg}; its last messages:{}",
                    crate::proc::quote_output(&said, TIMEOUT_TAIL_LINES)
                );
            }
        }
        return Err(tool_failed(None, anyhow!(msg)));
    };
    let (stdout, stderr, traced) = pipes
        .finish(reads, status.success())
        .with_context(|| format!("reading the output of {tool}"))?;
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
    Ok((stdout, traced))
}

// A tool's stdout and stderr, each read on a thread of its own, so a tool that fills one cannot block on
// it. What was read so far can be taken while the pipe is still open.
struct Pipes {
    stdout: JoinHandle<std::io::Result<()>>,
    printed: Arc<Mutex<Vec<u8>>>,
    stderr: JoinHandle<Traced>,
    // Only its tail is quoted, so only that is held (TASK-354).
    said: Arc<Mutex<Vec<u8>>>,
}

impl Pipes {
    fn drain(child: &mut Child, reads: Reads) -> Self {
        let (printed, said) = (Arc::default(), Arc::default());
        let (pipe, into) = (child.stdout.take(), Arc::clone(&printed));
        let short = matches!(reads, Reads::Version);
        let capped = matches!(reads, Reads::Records);
        let stdout = crate::proc::spawn_reader(move || {
            let Some(mut pipe) = pipe else { return Ok(()) };
            let mut chunk = vec![0; 1 << 16];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        let mut into = lock(&into);
                        if capped && into.len() > RECORDS_MAX {
                            continue;
                        }
                        into.extend_from_slice(&chunk[..n]);
                        if short && into.len() > VERSION_MAX {
                            return Ok(());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        });
        let temp = match reads {
            Reads::Trace(temp) => Some(temp.to_path_buf()),
            Reads::All | Reads::Nothing | Reads::Json | Reads::Version | Reads::Records => None,
        };
        let (pipe, into) = (child.stderr.take(), Arc::clone(&said));
        let stderr = crate::proc::spawn_reader(move || {
            let kept = crate::proc::STDERR_KEPT;
            let Some(pipe) = pipe else {
                return Traced::default();
            };
            let Some(temp) = temp else {
                crate::proc::read_tail_into(pipe, kept, &into);
                return Traced::default();
            };
            let mut log = TraceLog::new(pipe, &temp);
            crate::proc::read_tail_into(&mut log, kept, &into);
            Traced {
                loss: log.found(),
                no_nix: log.no_nix,
                late: false,
            }
        });
        Self {
            stdout,
            printed,
            stderr,
            said,
        }
    }

    // The stdout and the stderr of a tool that ended, and if it `worked`. An output that is needed is
    // never cut off: then this waits for the end of the pipe, whatever holds it.
    fn finish(self, reads: Reads, worked: bool) -> std::io::Result<(Vec<u8>, Vec<u8>, Traced)> {
        let briefly = matches!(reads, Reads::Nothing | Reads::Json | Reads::Version);
        let give_up = Instant::now() + crate::proc::GRACE;
        let ended = || self.stdout.is_finished() && self.stderr.is_finished();
        while briefly && !ended() && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(10));
        }
        let whole = |out: &[u8]| serde_json::from_slice::<serde::de::IgnoredAny>(out).is_ok();
        let enough = match reads {
            Reads::All | Reads::Trace(_) | Reads::Records => false,
            Reads::Nothing | Reads::Version => true,
            Reads::Json => !worked || whole(&lock(&self.printed)),
        };
        if !enough {
            self.stdout.join().unwrap_or(Ok(()))?;
        }
        let traced = if briefly {
            Traced::default()
        } else {
            self.stderr.join().unwrap_or_default()
        };
        let stdout = std::mem::take(&mut *lock(&self.printed));
        let stderr = std::mem::take(&mut *lock(&self.said));
        Ok((stdout, stderr, traced))
    }
}

fn lock(of: &Mutex<Vec<u8>>) -> MutexGuard<'_, Vec<u8>> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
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

    // Has the walk of a tree fail with EIO at this path. The error names the path if the flag is set.
    thread_local!(static LIST_FAILS_AT: std::cell::RefCell<Option<(PathBuf, bool)>> =
        const { std::cell::RefCell::new(None) });

    pub(super) fn list_fails(
        path: &Path,
        tell: impl Fn(Option<&Path>, Option<&std::io::Error>),
    ) -> bool {
        let named =
            LIST_FAILS_AT.with_borrow(|at| at.as_ref().filter(|at| at.0 == path).map(|at| at.1));
        if let Some(named) = named {
            tell(named.then_some(path), Some(&rustix::io::Errno::IO.into()));
        }
        named.is_some()
    }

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
    fn the_version_of_cosign_is_read_if_it_names_a_release() {
        for (version, release) in [
            ("v2.2.0", Some([2, 2, 0])),
            ("2.2.1", Some([2, 2, 1])),
            ("v3.1.7-rc.1+a", Some([3, 1, 7])),
            ("v10.0.0", Some([10, 0, 0])),
            ("devel", None),
            ("v2.2", None),
            ("", None),
            // Go's pseudo-versions: with no tag before the commit, and after v2.2.0.
            ("v2.0.0-20240102030405-0123456789ab", None),
            ("v2.0.0-20240102030405-0123456789ab+dirty", None),
            ("v0.0.0-20240102030405-0123456789ab", None),
            ("v2.2.1-0.20240102030405-0123456789ab", Some([2, 2, 1])),
            ("v2.0.0-rc.1", Some([2, 0, 0])),
            ("v2.0.0", Some([2, 0, 0])),
        ] {
            let json = serde_json::json!({ "gitVersion": version }).to_string();
            let read = cosign_release(json.as_bytes());
            assert_eq!(read, release.map(|r| (version.to_string(), r)));
        }
        assert_eq!(cosign_release(b"GitVersion: v2.2.0"), None);
    }

    #[test]
    fn a_provenance_record_needs_cosign_2_2_1_or_a_version_that_names_no_release() {
        for (version, is_old) in [
            ("v2.2.0", true),
            ("v2.0.0", true),
            ("v2.1.2-0.20240102030405-0123456789ab", true),
            ("v2.2.1", false),
            ("2.2.1", false),
            ("v3.0.0", false),
            ("v2.0.0-20240102030405-0123456789ab", false),
            ("devel", false),
        ] {
            let json = serde_json::json!({ "gitVersion": version }).to_string();
            let old = too_old_for_provenance(json.as_bytes());
            assert_eq!(old, is_old.then(|| version.to_owned()));
        }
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

    // The output of `cosign verify`, with one entry for each type.
    fn verify_output(types: &[&str]) -> String {
        let entries: Vec<_> = types
            .iter()
            .map(|kind| {
                serde_json::json!({
                    "critical": {
                        "identity": {"docker-reference": "ghcr.io/you/app@sha256:abc"},
                        "image": {"docker-manifest-digest": "sha256:abc"},
                        "type": kind,
                    },
                    "optional": null,
                })
            })
            .collect();
        format!("\n{}\n", serde_json::Value::from(entries))
    }

    // Written out, not taken from `SIGNATURE_TYPES`, so a change there fails a test.
    const BUNDLE: &str = "https://sigstore.dev/cosign/sign/v1";
    const LEGACY: &str = "cosign container image signature";
    const SBOM_TYPE: &str = "https://cyclonedx.org/bom";

    #[test]
    fn a_signature_of_either_form_passes() {
        for types in [
            &[BUNDLE][..],
            &[LEGACY],
            &[LEGACY, LEGACY],
            &[SBOM_TYPE, BUNDLE],
            &[LEGACY, SBOM_TYPE],
        ] {
            require_signature(verify_output(types).as_bytes()).unwrap();
        }
    }

    #[test]
    fn output_with_no_signature_type_fails() {
        for types in [
            &[SBOM_TYPE][..],
            &[SBOM_TYPE, "https://slsa.dev/provenance/v1"],
            &["https://sigstore.dev/cosign/sign/v10"],
        ] {
            let err = require_signature(verify_output(types).as_bytes()).unwrap_err();
            let err = err.to_string();
            assert!(err.contains("cosign found no signature"), "{err}");
            assert!(err.contains(&format!("{:?}", types[0])), "{err}");
        }
    }

    #[test]
    fn output_with_no_type_fails_and_names_the_cosign_version() {
        for types in [&[""][..], &["", ""]] {
            let err = require_signature(verify_output(types).as_bytes()).unwrap_err();
            let err = err.to_string();
            assert!(err.contains("try cosign 3.1.6 or later"), "{err}");
            assert!(!err.contains("cosign found no signature"), "{err}");
        }
    }

    #[test]
    fn empty_or_unreadable_verify_output_fails() {
        for out in [
            "",
            "\n",
            "{}",
            "[{}]",
            "[1]",
            "error decoding the payload: x",
        ] {
            let err = require_signature(out.as_bytes()).unwrap_err().to_string();
            assert!(err.contains("not the expected JSON list"), "{out}: {err}");
        }
        let cut = verify_output(&[BUNDLE]);
        assert!(require_signature(&cut.as_bytes()[..cut.len() - 3]).is_err());
        for out in ["[]", "null"] {
            assert!(require_signature(out.as_bytes()).is_err(), "{out}");
        }
    }

    #[test]
    fn text_from_the_registry_cannot_break_the_verify_error_or_the_parse() {
        let forged = format!("a\nerror: forged\u{202e}{}", "x".repeat(100_000));
        let err = require_signature(verify_output(&[&forged]).as_bytes()).unwrap_err();
        let err = err.to_string();
        assert!(!err.chars().any(crate::display::breaks_a_line), "{err}");
        assert!(err.contains(r"a\nerror: forged"), "{err}");
        assert!(err.len() < 1000, "{}", err.len());
        // An entry that is a string: serde would quote it.
        let err = require_signature(br#"["forged"]"#).unwrap_err().to_string();
        assert!(!err.contains("forged"), "{err}");
        // `optional` holds the annotations of the signer, at any depth.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let signed = verify_output(&[BUNDLE]).replace("null", &deep);
        require_signature(signed.as_bytes()).unwrap();
    }

    #[test]
    fn cosign_verify_args_carry_the_digest_identity_and_issuer() {
        let exact = CertificateIdentity::Exact("me@example.com".into());
        assert_eq!(
            cosign_verify_args(
                "reg/img@sha256:abc",
                &exact,
                "https://accounts.example.com",
                None
            ),
            [
                "verify",
                "reg/img@sha256:abc",
                "--certificate-identity",
                "me@example.com",
                "--certificate-oidc-issuer",
                "https://accounts.example.com",
                "--output",
                "json",
            ]
        );
        let pattern = CertificateIdentity::Regexp("^https://github\\.com/you/".into());
        assert_eq!(
            cosign_verify_attestation_args(
                "reg/img@sha256:abc",
                "spdxjson",
                &pattern,
                GITHUB_ISSUER,
                Some("you/app"),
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
                "--certificate-github-workflow-repository",
                "you/app",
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

    // TASK-790
    #[test]
    fn a_nix_database_without_room_is_found_at_any_depth_and_behind_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let tree = |name: &str, dir: &str, size: u64| {
            let root = tmp.path().join(name);
            let dir = root.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = std::fs::File::create(dir.join("db.sqlite")).unwrap();
            file.set_len(size).unwrap();
            root
        };
        // A sparse file, larger than the room.
        let stat = rustix::fs::statvfs(std::env::temp_dir().as_path()).unwrap();
        let limited = (stat.f_blocks > 0).then_some(());
        crate::test_support::optional!(limited, "TMPDIR has no limit");
        let huge = stat.f_bavail * stat.f_frsize + (1 << 30);
        let probe = std::fs::File::create(tmp.path().join("probe")).unwrap();
        let sparse = probe.set_len(huge).ok();
        crate::test_support::optional!(sparse, "TMPDIR takes no sparse file of that size");
        let shown = |path: &str| {
            Some(NixDatabase {
                path: path.into(),
                size: huge,
                unwritable: None,
            })
        };
        let root = tree("root", "nix/var/nix/db", huge);
        let found = NixDatabases::of(&root).without_copy();
        assert_eq!(found, shown("/nix/var/nix/db/db.sqlite"));
        let deep = NixDatabases::of(&tree("deep", "a/nix/var/nix/db", huge)).without_copy();
        assert_eq!(deep, shown("/a/nix/var/nix/db/db.sqlite"));
        let linked = tree("linked", "data", huge);
        std::fs::create_dir_all(linked.join("nix/var/nix")).unwrap();
        std::os::unix::fs::symlink("/data", linked.join("nix/var/nix/db")).unwrap();
        let found = NixDatabases::of(&linked).without_copy();
        assert_eq!(found, shown("/nix/var/nix/db/db.sqlite"));
        for (name, dir, size) in [("fits", "nix/var/nix/db", 4096), ("other", "var/db", huge)] {
            let root = tree(name, dir, size);
            assert_eq!(NixDatabases::of(&root).without_copy(), None, "{name}");
        }
    }

    // decision-285
    #[test]
    fn a_path_that_can_hide_a_nix_database_is_named() {
        use crate::resolver::WALK_FAILS_AT;
        const EIO: &str = "Input/output error (os error 5)";
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for dir in ["nix/var/nix/db", "a/nix/var/nix/db"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("db.sqlite"), "x").unwrap();
        }
        // No I/O error.
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        let databases = NixDatabases::of(&root);
        assert_eq!((databases.all().len(), databases.unread()), (2, None));
        let first = "nix/var/nix/db/db.sqlite";
        let deep = "a/nix/var/nix/db/db.sqlite";
        for (at, named) in [("nix", first), (first, first), (deep, deep)] {
            let databases = NixDatabases::of(&root);
            WALK_FAILS_AT.set(Some(root.join(at)));
            let unread = databases.unread();
            WALK_FAILS_AT.set(None);
            assert_eq!(unread, Some((Path::new("/").join(named), EIO)));
            assert_eq!(databases.all().len(), 1, "{at}");
        }
        // The file itself, after the walk to it.
        let databases = NixDatabases::of(&root);
        crate::resolver::META_FAILS_AT.set(Some(root.join(deep)));
        let unread = databases.unread();
        crate::resolver::META_FAILS_AT.set(None);
        assert_eq!(unread, Some((Path::new("/").join(deep), EIO)));
        // The walk of the tree itself. An error in the middle of a directory names no path.
        for (named, shown) in [(true, "/a/nix"), (false, "/")] {
            let databases = NixDatabases::of(&root);
            LIST_FAILS_AT.set(Some((root.join("a/nix"), named)));
            let unread = databases.unread();
            LIST_FAILS_AT.set(None);
            assert_eq!(unread, Some((shown.into(), EIO)));
        }
    }

    #[test]
    fn grype_args_scan_the_rootfs() {
        assert_eq!(
            grype_args(Path::new("/tmp/rootfs")),
            ["/tmp/rootfs", "-o", "json", "--from", "dir"].map(OsString::from)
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
        let (s, _) = parse_grype(json).unwrap();
        assert_eq!(s.critical, 1);
        assert_eq!(s.high, 2);
        assert_eq!(s.low, 1);
        assert_eq!(s.unknown, 2); // "Unknown" + the empty severity
        assert_eq!(s.total, 6);
    }

    #[test]
    fn empty_matches_is_a_clean_zero() {
        let (s, _) = parse_grype(br#"{"matches":[]}"#).unwrap();
        assert_eq!(s, ScanSummary::default());
        assert_eq!(s.at_or_above(Severity::Negligible), 0);
    }

    #[test]
    fn the_limit_of_grypes_own_is_unset_only_if_grype_reports_it_as_empty() {
        for (configuration, limit) in [
            (r#"{"fail-on-severity":""}"#, OwnLimit::Unset),
            (r#"{"fail-on-severity":"High"}"#, OwnLimit::Set),
            (r#"{"fail-on-severity":null}"#, OwnLimit::Unreported),
            ("{}", OwnLimit::Unreported),
            ("null", OwnLimit::Unreported),
        ] {
            let json =
                format!(r#"{{"matches":[],"descriptor":{{"configuration":{configuration}}}}}"#);
            assert_eq!(parse_grype(json.as_bytes()).unwrap().1, limit, "{json}");
        }
        let bare = parse_grype(br#"{"matches":[]}"#).unwrap().1;
        assert_eq!(bare, OwnLimit::Unreported);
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

    // `run_tool_within` for any program, with a limit no test reaches.
    fn run_program(program: &str, args: &[OsString], io: Io) -> Result<Vec<u8>> {
        run_tool_within(program, args, "hint", io, Duration::from_secs(60))
    }

    #[test]
    fn run_tool_within_returns_stdout_on_success() {
        let out = run_program("echo", &["scratchsmith".into()], Io::Captured).unwrap();
        assert_eq!(String::from_utf8_lossy(&out).trim(), "scratchsmith");
    }

    // The loss that a `TraceLog` for `/t/.tmpAb` finds in `log`, and what it lets pass, read in
    // steps of `step` bytes.
    fn read_log(log: &[u8], step: usize) -> (Option<(Unwritten, &'static str)>, String) {
        let mut trace = TraceLog::new(log, Path::new("/t/.tmpAb"));
        let (mut chunk, mut passed) = (vec![0; step], Vec::new());
        loop {
            let n = trace.read(&mut chunk).unwrap();
            assert!(trace.recent.len() < trace.temp.len() + TraceLog::<&[u8]>::REST + 9);
            if n == 0 {
                break;
            }
            passed.extend_from_slice(&chunk[..n]);
        }
        let passed = String::from_utf8(passed).unwrap();
        (trace.found().map(|loss| (loss.what, loss.reason)), passed)
    }

    #[test]
    fn a_loss_is_found_in_the_log_wherever_it_is_cut() {
        let quota = format!(
            "mkdir /t/.tmpAb/syft-1/{}: disk quota exceeded",
            "x".repeat(4096)
        );
        for (error, reason) in [
            // syft 1.51, with a line break in the name of the archive.
            (
                "error=unable to copy archive: write /t/.tmpAb/syft-1/archive-a\n[0000] TRACE \
                 b.jar: no space left on device location=/app/a\n[0000] TRACE b.jar",
                "no space left on device",
            ),
            (
                "error=failed to read archive entry: write /t/.tmpAb/syft-1/c/x.jar-31: no space \
                 left on device",
                "no space left on device",
            ),
            (&*quota, "disk quota exceeded"),
            (
                "error=write /t/.tmpAb/syft-1/x: file too large",
                "file too large",
            ),
            // Other files of the image that syft copies there.
            (
                "error=failed to copy rpmdb contents to temp file: write /t/.tmpAb/syft-1/rpmdb-2: \
                 no space left on device",
                "no space left on device",
            ),
            // syft 1.51.0 drops this error, a later version can log it.
            (
                "error=write /t/.tmpAb/syft-1/nix-db-3.sqlite: no space left on device",
                "no space left on device",
            ),
            (
                "error=write /t/.tmpAb/syft-1/syft-gguf-4.gguf: no space left on device",
                "no space left on device",
            ),
            (
                "error=unable to decompress kernel module \"/lib/x.ko.xz\": unable to write \
                 decompressed kernel module: write /t/.tmpAb/syft-1/syft-kmod-5.ko: no space left \
                 on device",
                "no space left on device",
            ),
            (
                "error=open /t/.tmpAb/syft-1/x: too many open files",
                "too many open files",
            ),
            (
                "error=write /t/.tmpAb/syft-1/c/x.jar: input/output error",
                "input/output error",
            ),
            (
                "error=mkdir /t/.tmpAb/syft-1: permission denied x",
                "permission denied",
            ),
            (
                "error=mkdir /t/.tmpAb/syft-1: not a directory x",
                "not a directory",
            ),
            (
                "error=mkdir /t/.tmpAb/syft-1: read-only file system",
                "read-only file system",
            ),
            (
                "dir: stat /t/.tmpAb: no such file or directory location=/app/a",
                "no such file or directory",
            ),
            // What follows the error does not change what was lost.
            (
                "error=open /t/.tmpAb/syft-1: too many open files location=/gomodule-1/a",
                "too many open files",
            ),
            // Two reasons, in an order that `WRITE_ERRORS` does not have.
            (
                "error=write /t/.tmpAb/syft-1/a: file too large: no space left on device",
                "file too large",
            ),
            // `archive-` and a name of 248 bytes or more, or for an archive in an archive, a name of
            // about 245 bytes or more and a random number.
            (
                "error=unable to process java archive: unable to create archive: open \
                 /t/.tmpAb/syft-1/archive-contents-2/archive-a.jar: file name too long from=syft",
                "file name too long",
            ),
            (
                "open /t/.tmpAb/syft-1/a.jar-1038607288: file name too long location=/outer.jar",
                "file name too long",
            ),
        ] {
            let log = format!("{}\n{error}\n{}", "a".repeat(9000), "b".repeat(20_000));
            for step in [61, 8192, 100_000] {
                let found = read_log(log.as_bytes(), step).0;
                assert_eq!(found, Some((Unwritten::ImageFile, reason)), "{step}: {error}");
            }
        }
        let mut root = TraceLog::new(
            &b"write /syft-1/x: no space left on device"[..],
            "/".as_ref(),
        );
        root.read_to_end(&mut Vec::new()).unwrap();
        assert!(root.loss.is_some());
    }

    // TASK-952
    #[test]
    fn a_copy_that_fails_for_any_reason_is_a_loss() {
        let copies = [
            "mkdir /t/.tmpAb/syft-cataloger-1",
            "mkdir /t/.tmpAb/syft-cataloger-1/archive-contents-2",
            "open /t/.tmpAb/syft-1/archive-contents-2/archive-a b.jar",
            "write /t/.tmpAb/syft-1/archive-contents-2/archive-a: b.jar",
            "open /t/.tmpAb/syft-1/archive-contents-2/archive-a\n[0000] TRACE b.jar",
            "open /t/.tmpAb/syft-1/archive-contents-2/contents/a.jar-1038607288",
            "write /t/.tmpAb/syft-1/rpmdb-2",
            "write /t/.tmpAb/syft-1/syft-kmod-5.ko: copy_file_range",
        ];
        for copy in copies {
            for (error, reason) in [
                ("cannot allocate memory", "cannot allocate memory"),
                ("invalid argument", "invalid argument"),
                ("stale NFS file handle", "stale NFS file handle"),
                ("operation not permitted", "operation not permitted"),
                ("no such file or directory", "no such file or directory"),
                ("permission denied", "permission denied"),
                ("structure needs cleaning", ANOTHER.0),
                ("errno 524", ANOTHER.0),
            ] {
                let log = format!("{}error={copy}: {error} location=/a: b\n", "a".repeat(9000));
                let colored = log.replace("error=", "\x1b[0;95merror\x1b[0m=");
                let colored = colored.replace("location", "\x1b[0;95mlocation\x1b[0m");
                for (log, step) in [(&log, 1), (&log, 61), (&log, 100_000), (&colored, 100_000)] {
                    let found = read_log(log.as_bytes(), step).0;
                    assert_eq!(found, Some((Unwritten::ImageFile, reason)), "{step}: {log}");
                }
            }
        }
    }

    // TASK-1003: the errors of syft 1.51.0 when a read of its own copy fails.
    #[test]
    fn a_copy_that_cannot_be_read_back_is_a_loss() {
        let rpm = "cataloger returned errors cataloger=rpm-db-cataloger error=";
        for (error, reason) in [
            (
                "error=unable to read files from java archive: read \
                 /t/.tmpAb/syft-1/archive-contents-2/archive-a.jar: stale file handle location=/a",
                "stale file handle",
            ),
            (
                "error=read /t/.tmpAb/syft-1/rpmdb-2: cannot allocate memory",
                "cannot allocate memory",
            ),
            // The name holds the error for a place that no file has.
            (
                "error=read /t/.tmpAb/syft-1/c/archive-x: invalid argument.jar: stale file handle \
                 location=/x: invalid argument.jar",
                "invalid argument",
            ),
            (
                "error=read /t/.tmpAb/syft-1/c/archive-x: value too large for defined data type \
                 location=\n[0000] TRACE b.jar: errno 524 location=/x",
                ANOTHER.0,
            ),
            (
                &format!("{rpm}failed to SELECT query: disk I/O error (10) location=/x"),
                "disk I/O error",
            ),
            (
                &format!("{rpm}failed to SELECT query: unable to open database file: x (14)"),
                "unable to open database file",
            ),
        ] {
            let log = format!("{}\n{error}\n{}", "a".repeat(9000), "b".repeat(20_000));
            let colored = log.replace("error=", "\x1b[0;95merror\x1b[0m=");
            for (log, step) in [(&log, 1), (&log, 61), (&log, 100_000), (&colored, 100_000)] {
                let found = read_log(log.as_bytes(), step).0;
                let want = Some((Unwritten::ImageFile, reason));
                assert_eq!(found, want, "{step}: {error}");
            }
        }
    }

    #[test]
    fn a_copy_that_cannot_be_made_names_the_error() {
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("from");
        std::fs::write(&from, "all of it").unwrap();
        let to = tmp.path().join("a/b/to");
        copy_in_full(&from, 9, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"all of it");
        let under_a_file = copy_in_full(&from, 9, &from.join("a/to")).unwrap_err();
        assert_eq!(reason_of(&under_a_file).0, "not a directory");
        let full = copy_in_full(&from, 9, Path::new("/dev/full")).unwrap_err();
        assert_eq!(reason_of(&full), ("no space left on device", MORE_ROOM));
        let other = std::io::Error::from_raw_os_error(libc::EUCLEAN);
        assert_eq!(reason_of(&other), ANOTHER);
    }

    // TASK-1003: the errors of syft 1.51.0 for damaged files. The names in them come from the image.
    #[test]
    fn a_damaged_database_module_or_model_is_found() {
        for (entry, at) in [
            (
                "cataloger=rpm-db-cataloger error=failed to SELECT query: database disk image is \
                 malformed: malformed database schema (disk I/O error) - near \"(\": syntax error (11)",
                1,
            ),
            ("cataloger=rpm-db-cataloger error=unable to determine packages", 1),
            (
                "cataloger=linux-kernel-cataloger error=unable to decompress kernel module \
                 \"/lib/modules/6/x.ko.xz\": unable to write decompressed kernel module: xz: data is \
                 truncated or corrupt",
                2,
            ),
            (
                "\x1b[0;95mcataloger\x1b[0m=gguf-cataloger \x1b[0;95merror\x1b[0m=invalid GGUF \
                 header: metadata key 0: unexpected EOF",
                3,
            ),
            // A place in the copy that no file has.
            (
                "error=unable to read files from java archive: read /t/.tmpAb/syft-1/c/archive-a.jar: \
                 invalid argument location=/a.jar",
                0,
            ),
            // The file of the image, and not the copy.
            (
                "error=unable to copy archive: read /t/tree/a.jar: input/output error location=/a.jar",
                0,
            ),
        ] {
            let log = format!("{}\n{entry}\n{}", "a".repeat(9000), "b".repeat(20_000));
            let (found, _) = read_trace_log(log.as_bytes(), Path::new("/t/.tmpAb"));
            let mut want = Loss::NONE;
            want.unread[at] = true;
            assert_eq!(found, Some(want), "{entry}");
        }
        for fine in [
            "starting package cataloger from=syft name=rpm-db-cataloger",
            "discovered 0 packages cataloger=rpm-db-cataloger from=syft",
        ] {
            assert_eq!(read_log(fine.as_bytes(), 8192).0, None, "{fine}");
        }
    }

    #[test]
    fn a_nix_run_that_found_no_package_is_seen() {
        let discovered = |n: u32, by: &str| {
            let log = format!("[0001] DEBUG discovered {n} packages cataloger={by} from=syft\n");
            let mut trace = TraceLog::new(log.as_bytes(), Path::new("/t"));
            trace.read_to_end(&mut Vec::new()).unwrap();
            trace.no_nix
        };
        assert!(discovered(0, "nix-cataloger"));
        assert!(!discovered(10, "nix-cataloger"));
        assert!(!discovered(0, "dpkg-db-cataloger"));
    }

    // TASK-929. The leftover of a tool holds both pipes.
    #[test]
    fn a_leftover_that_holds_the_output_delays_only_what_needs_the_output() {
        let run = |script: &str, reads| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            let started = Instant::now();
            let limit = Duration::from_secs(60);
            let ran = run_to_end(command, "sh", "hint", Io::Captured, limit, reads);
            (ran.map(|(out, _)| out), started.elapsed())
        };
        let short = Duration::from_secs(5);
        for (print, reads) in [
            ("text", Reads::Nothing),
            ("[1]", Reads::Json),
            ("{", Reads::Version),
        ] {
            let (out, took) = run(&format!("echo '{print}'; sleep 8 &"), reads);
            assert_eq!(out.unwrap(), format!("{print}\n").as_bytes());
            assert!(took < short, "{print}: {took:?}");
        }
        // The messages of a failed tool still reach the error.
        let (out, took) = run("sleep 8 & echo '['; echo why >&2; exit 1", Reads::Json);
        assert_eq!(out.unwrap_err().to_string(), "sh failed: why");
        assert!(took < short, "{took:?}");
        // A value that has only started is not cut off, and neither is any other output.
        for reads in [Reads::Json, Reads::All, Reads::Trace(Path::new("/t"))] {
            let (out, _) = run("printf '[1,'; { sleep 3; echo '2]'; } &", reads);
            assert_eq!(out.unwrap(), b"[1,2]\n");
        }
    }

    #[test]
    fn records_past_the_limit_are_dropped_and_the_tool_still_ends() {
        let run = |reads| {
            let mut command = Command::new("sh");
            command.args(["-c", "head -c 40000000 /dev/zero"]);
            let limit = Duration::from_secs(60);
            let ran = run_to_end(command, "sh", "hint", Io::Captured, limit, reads);
            ran.unwrap().0.len()
        };
        assert_eq!(run(Reads::All), 40_000_000);
        let kept = run(Reads::Records);
        assert!(
            kept > RECORDS_MAX && kept < RECORDS_MAX + (1 << 20),
            "{kept}"
        );
    }

    #[test]
    fn a_failed_copy_with_a_very_long_name_is_a_loss() {
        let copy = "/t/.tmpAb/syft-1/archive-contents-2/contents/";
        for len in (8100..8200).chain([255, 9000, 65535]) {
            let name = "n".repeat(len);
            let error = format!("error=unable to create temp file: open {copy}{name}-3");
            let log = format!(
                "{error}: file name too long location=/a.jar\n{}",
                "b\n".repeat(9000)
            );
            for step in [61, 100_000] {
                let found = read_log(log.as_bytes(), step).0;
                let want = Some((Unwritten::ImageFile, "file name too long"));
                assert_eq!(found, want, "{len} {step}");
            }
            // A path without an error, and an operation that makes no copy.
            for fine in [
                format!("open {copy}x\n{}", "[0001] TRACE path=/a\n".repeat(900)),
                format!("error=seek {copy}{name}: invalid argument"),
            ] {
                assert_eq!(read_log(fine.as_bytes(), 8192).0, None, "{len}");
            }
        }
    }

    // TASK-968: the entries of syft 1.51.0 and of older versions.
    #[test]
    fn an_archive_that_a_tool_could_not_read_is_found() {
        let damaged = [
            "[0000] TRACE cataloger returned errors cataloger=java-archive-cataloger error=unable to \
             read files from java archive: zip: not a valid zip file location=/x.jar",
            "[0000] DEBUG unable to discover java packages from opener error=unable to process nested \
             java archive (BOOT-INF/lib/x.jar): unable to read files from java archive: zip: not a \
             valid zip file location=/outer.jar",
            "[0000] TRACE cataloger returned errors error=unable to extract maven files: handling file \
             1: pom.properties: unable to copy source=\"pom.properties\" for \
             zip=\"/t/.tmpAb/syft-1/archive-contents-2/archive-x.jar\": failed to read archive entry: \
             zip: checksum error location=/x.jar",
            "[0000]  WARN cataloger failed error=unable to extract files from zip: unable to open zip",
            "[0000] TRACE error=could not generate package from /x.jar: unable to extract java \
             manifests (/x.jar): flate: corrupt input before offset 5",
            "\x1b[0;90m[0002]\x1b[0m \x1b[0;95mTRACE\x1b[0m cataloger returned errors \
             \x1b[0;95merror\x1b[0m=unable to read files from java archive: zip: not a valid zip file",
            // A name with a line break that looks like the next entry.
            "[0000] DEBUG error=unable to process nested java archive (a\n[0000] TRACE x.jar): unable to \
             read files from java archive: zip: not a valid zip file location=/outer.jar",
        ];
        for entry in damaged {
            let log = format!("{}\n{entry}\n{}", "a".repeat(9000), "b".repeat(20_000));
            for step in [1, 61, 100_000] {
                let (found, _) = read_log(log.as_bytes(), step);
                assert_eq!(found, Some((Unwritten::Nothing, "")), "{step}: {entry}");
            }
            // Another failed write does not hide it, and a lost file of the image counts for more.
            let near = |path: &str| {
                let log = format!("{entry}\nerror=write /t/.tmpAb/{path}: file too large");
                read_trace_log(log.as_bytes(), Path::new("/t/.tmpAb"))
                    .0
                    .unwrap()
            };
            let (other, lost) = (near("getter1/archive"), near("syft-1/archive-a"));
            assert!(other.what == Unwritten::Database && other.unread[0]);
            assert!(lost.what == Unwritten::ImageFile && !lost.unread[0]);
        }
        for entry in [
            "[0000] TRACE cataloger returned errors cataloger=java-archive-cataloger error=/x.jar: no \
             package identified in archive location=/x.jar",
            "[0000] TRACE error attempting to find licenses error=unable to resolve pom a b 1",
            // The name of a healthy archive.
            "[0000] TRACE parsing file contents path=/unable to extract java manifests (x).jar",
            "[0000] TRACE error=/unable to extract java manifests (x).jar: no package identified in \
             archive location=/unable to extract java manifests (x).jar",
        ] {
            for step in [1, 8192] {
                assert_eq!(read_log(entry.as_bytes(), step).0, None, "{step}: {entry}");
            }
        }
    }

    #[test]
    fn text_that_the_image_controls_is_no_loss() {
        for line in [
            "path=/app/x: no space left on device.jar",
            "path=/app/write /t/.tmpXy/x: no space left on device",
            "error=open /cache/x: no space left on device",
            "error=stat /t/.tmpAbc: no such file or directory",
            // A broken archive with such a name.
            "for zip=\"/t/.tmpAb/c/archive-x\": zip: checksum error location=/x: no space left on device",
            // An operation that makes no copy, as on a damaged database.
            "error=seek /t/.tmpAb/syft-1/rpmdb-2: invalid argument",
            "error=readat /t/.tmpAb/syft-1/rpmdb-2: negative offset",
            // The name of a file in an archive, which no file system holds.
            "error=open /t/.tmpAb/syft-1/archive-contents-2/contents/a\0b.jar-3: invalid argument",
            // The user's own directory.
            "error=open /t/.tmpAb/vendor/x: too many open files",
            // The path of a copy with no error.
            "copying to open /t/.tmpAb/syft-1/x\n[0001] DEBUG path=/a b/c: 1",
            // The error is about another file, in a later entry.
            "error=seek /t/.tmpAb/syft-1/c/x: bad\n[0001]  WARN error=write /cache/x: no space left \
             on device",
        ] {
            assert_eq!(read_log(line.as_bytes(), 8192).0, None, "{line}");
        }
    }

    // TASK-781: grype 0.122 writes the update of its database to `$TMPDIR` too, at the same time.
    #[test]
    fn a_failed_write_of_a_tool_s_own_file_is_no_lost_file_of_the_image() {
        let full = "no space left on device";
        let update = "[0000]  WARN error updating db error=";
        let archive = "\n[0001] TRACE error=write /t/.tmpAb/syft-1/c/archive-a.jar: file too large";
        for (error, what, reason) in [
            (
                "unable to update vulnerability database: unable to download db: write \
                 /t/.tmpAb/getter4000997494/archive: no space left on device",
                Unwritten::Database,
                full,
            ),
            (
                "unable to create listing temp file: open /t/.tmpAb/grype-db-listing857420194: \
                 read-only file system",
                Unwritten::Database,
                "read-only file system",
            ),
            (
                "unable to create listing temp file: open /t/.tmpAb/grype-db-listing386751763: no \
                 such file or directory",
                Unwritten::Database,
                "no such file or directory",
            ),
            (
                "failed to download module zip: write /t/.tmpAb/syft-1/gomodule-3.zip: no space \
                 left on device",
                Unwritten::Other,
                full,
            ),
            (
                "write /t/.tmpAb/new: no space left on device",
                Unwritten::Other,
                full,
            ),
        ] {
            let alone = format!("{update}{error}");
            // The path of an archive without an error of its own, before or after.
            let near = format!("zip=\"/t/.tmpAb/syft-1/c/x\": zip: bad\n{alone}\n{error}");
            for log in [&alone, &near] {
                let found = read_log(log.as_bytes(), 61).0;
                assert_eq!(found, Some((what, reason)), "{log}");
            }
            for log in [format!("{alone}{archive}"), format!("{archive}\n{alone}")] {
                let found = read_log(log.as_bytes(), 61).0;
                assert_eq!(
                    found,
                    Some((Unwritten::ImageFile, "file too large")),
                    "{log}"
                );
            }
        }
    }

    #[test]
    fn only_warnings_and_errors_pass_the_trace() {
        let filler = "x".repeat(200);
        let config = "[0000] DEBUG config:\n\x1b[35m  key: hunter2\n";
        let kept = [
            &format!("plain {filler}\nno luck\n"),
            &format!("[0000]  WARN {filler}\n"),
            "[0001] ERROR \x1b[31mno answer\nfrom \x1b[0mit\n",
            // syft 0.84 always colors it.
            "\x1b[0;90m[0002]\x1b[0m \x1b[0;33m WARN\x1b[0m slow\n",
            "[0002] ERROR end",
        ];
        let color = "\x1b[0;90m[0000]\x1b[0m \x1b[0;34mDEBUG\x1b[0m config:\n  key: hunter2\n";
        let log = kept.join(&format!("{config}{color}[0001] TRACE hunter2 {filler}\n"));
        for step in [1, 7, 63, 64, 8192] {
            assert_eq!(read_log(log.as_bytes(), step).1, kept.concat(), "{step}");
        }
        // The verdict on a line does not depend on how it was cut.
        for (before, passes) in [(200, false), (1100, true)] {
            let line = format!("{} DEBUG x\n", "x".repeat(before));
            for step in [1, 100, 8192] {
                let passed = read_log(line.as_bytes(), step).1;
                assert_eq!(passed == line, passes, "{before} {step}");
            }
        }
        // Forms that syft and grype do not use here.
        for first in [
            "2026-12-22T14:08:06.123456789Z [0000] DEBUG config:",
            r#"{"msg":"config:"}"#,
            "time=1 level=debug msg=config:",
        ] {
            let log = format!("no luck\n{first}\n  key: hunter2\n");
            assert_eq!(read_log(log.as_bytes(), 8192).1, "no luck\n", "{first}");
        }
    }

    #[test]
    fn a_crash_passes_the_trace() {
        let trace = "[0001] TRACE hunter2\n  panic: hunter2 is indented\n";
        for crash in [
            "panic: no luck",
            "fatal error: out of memory",
            "runtime: cannot allocate memory\nfatal error: out of memory",
            "SIGABRT: abort",
            "SIGQUIT: quit",
        ] {
            let crash = format!("{crash}\n[signal SIGSEGV: x]\n\ngoroutine 1 [running]:\nmain()\n");
            let log = format!("{trace}{crash}{trace}");
            for step in [1, 8192] {
                assert_eq!(read_log(log.as_bytes(), step).1, crash, "{step}");
            }
        }
    }

    #[test]
    fn only_the_start_of_a_crash_passes_the_trace() {
        let crash = format!("SIGABRT: abort\nPC=0x1\n{}", "goroutine\n".repeat(900));
        let log = format!("[0000]  WARN early\n{crash}[0001] TRACE hunter2\n[0001] ERROR late\n");
        let start: String = crash.split_inclusive('\n').take(10).collect();
        let want = format!("[0000]  WARN early\n{start}[0001] ERROR late\n");
        for step in [1, 8192] {
            assert_eq!(read_log(log.as_bytes(), step).1, want, "{step}");
        }
        // A file name with such lines does not use up the lines of the real crash.
        let name = format!("[0000] TRACE path=/a{}\n", "\npanic: x".repeat(20));
        let (_, passed) = read_log(format!("{name}{crash}").as_bytes(), 8192);
        assert!(passed.ends_with(&start), "{passed}");
        // The configuration in the log is indented, and a signal is a whole line.
        for line in [
            "\x1b[35m  SIGABRT: abort",
            "  runtime: hunter2",
            "SIGABRT: abort hunter2",
            "SIGABRT: hunter2",
            "runtime:",
        ] {
            let log = format!("[0000] DEBUG config:\n{line}\n  key: hunter2\n");
            assert_eq!(read_log(log.as_bytes(), 8192).1, "", "{line}");
        }
    }

    #[test]
    fn a_relative_path_for_a_tool_starts_at_the_directory_of_the_pack() {
        let here = std::env::current_dir().unwrap();
        let here = here.display();
        for (name, value, separator, want) in [
            ("HOME", "h", None, format!("{here}/h")),
            ("HOME", "", None, String::new()),
            ("SYFT_CACHE_DIR", "~/c", None, "~/c".into()),
            ("VCPKG_ROOT", "~/c", None, format!("{here}/~/c")),
            ("GRYPE_LOG_FILE", "a,b:c", None, format!("{here}/a,b:c")),
            (
                "GRYPE_VEX_DOCUMENTS",
                "a, /b,",
                Some(b','),
                format!("{here}/a,/b,"),
            ),
            ("GOPATH", "/a:~/b:", Some(b':'), format!("/a:{here}/~/b:")),
            ("PATH", ":/a:b", Some(b':'), format!("{here}:/a:{here}/b")),
        ] {
            let got = paths_from_here(name, OsStr::new(value), separator);
            assert_eq!(got, OsString::from(want), "{name}={value}");
        }
    }

    fn traced(script: &str, limit: u64) -> Result<(Vec<u8>, Traced)> {
        let args = ["-c", script, "sh"].map(OsString::from);
        run_traced("sh", &args, "hint", Duration::from_secs(limit))
    }

    // TASK-781: an early message counts too, although the trace after it is longer than what
    // `read_tail` holds.
    #[test]
    fn a_failed_tool_runs_once_and_is_quoted_without_its_trace() {
        let tmp = tempfile::tempdir().unwrap();
        let calls = tmp.path().join("calls");
        let fails = format!(
            r#"echo "$1" >> '{}'
echo "[0000]  WARN early
[0000] DEBUG token: hunter2" >&2
yes "[0000] TRACE hunter2" | head -n 20000 >&2
echo "[0001] ERROR no such thing" >&2; exit 1"#,
            calls.display()
        );
        let err = traced(&fails, 60).unwrap_err();
        assert!(has_retry(&err));
        assert_eq!(
            err.to_string(),
            "sh failed:\n  | [0000]  WARN early\n  | [0001] ERROR no such thing"
        );
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "-vvv\n");
    }

    #[test]
    fn a_stalled_tool_is_quoted_without_its_trace() {
        let stalls = r"cat >&2 <<'E'
[0000]  WARN slow mirror
[0000] DEBUG config:
  token: hunter2
[0001] ERROR no answer
from it
[0001] TRACE hunter2
E
sleep 30";
        let err = traced(stalls, 1).unwrap_err().to_string();
        assert!(err.contains("did not finish within 1 second"), "{err}");
        let said =
            "messages:\n  | [0000]  WARN slow mirror\n  | [0001] ERROR no answer\n  | from it";
        assert!(err.ends_with(said), "{err}");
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
    fn run_tool_within_reports_a_nonzero_exit() {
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
    fn a_terminal_tool_shares_stdin_and_a_captured_one_does_not() {
        // TASK-233. The answer to cosign's code prompt has to reach it.
        assert_eq!(child_fd(0, Io::Terminal), own_fd(0));
        // Its stderr goes through the escaper, never straight to scratchsmith's own.
        assert_ne!(child_fd(2, Io::Terminal), own_fd(2));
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
