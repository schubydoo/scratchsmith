//! The check of who signed a release file: the `--asset-certificate-*` options, the cosign bundle
//! from the same release or GitHub's attestations of the file, and the run of cosign on them.

use super::attestation::{only_newest, Attestations, PREDICATE_TYPE};
use super::{is_safe_name, repository_parts, NamedIn, Options};
use crate::display::{escape_if_line_breaking, quoted};
use crate::supplychain::CertificateIdentity;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::File;
use std::io::Seek;
use std::time::{Duration, Instant};

/// The issuer of each workflow of github.com, and the default with `--asset-attestation`.
const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

const REPOSITORY: &str = "--asset-certificate-github-workflow-repository";

/// How long `cosign version --json` may take. It normally takes under a second.
pub(super) const VERSION_LIMIT: Duration = Duration::from_mins(1);

/// The signer that a release file had to have, as the user named it. cosign does not report the
/// identity that a pattern matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Signer {
    /// The identity, or the identity pattern, that the signer had to match.
    pub identity: String,
    /// Whether `identity` is a pattern (`--asset-certificate-identity-regexp`).
    pub identity_is_regexp: bool,
    /// The OIDC issuer that the signer's certificate had to name.
    pub issuer: String,
}

/// What shows who signed the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum By {
    /// The release file of this name, which holds the signature (`--asset-bundle`).
    Bundle(String),
    /// The build provenance that GitHub has for the file (`--asset-attestation`).
    Attestation,
}

// The key of a flag is its name.
fn key(flag: &str) -> &str {
    flag.trim_start_matches('-')
}

/// The checked options of a signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Check {
    pub(super) by: By,
    pub(super) signer: Signer,
    /// What cosign gets: a pattern is anchored as a whole.
    identity: CertificateIdentity,
    /// The GitHub repository that the user named for the signature in a bundle.
    repository: Option<String>,
    named_in: NamedIn,
    /// Why the pattern needs a cosign built with a newer Go, until `check_installed_cosign` found one.
    pub(super) needs_newer_go: Option<String>,
}

impl Check {
    /// The check that `options` ask for, if any. The error is the message to show.
    pub(super) fn new(
        options: &Options,
        named_in: NamedIn,
    ) -> std::result::Result<Option<Self>, String> {
        const EXACT: &str = "--asset-certificate-identity";
        const REGEXP: &str = "--asset-certificate-identity-regexp";
        const ISSUER: &str = "--asset-certificate-oidc-issuer";
        const BUNDLE: &str = "--asset-bundle";
        const ATTESTATION: &str = "--asset-attestation";
        let named = |flag| named_in.flag(flag, key(flag));
        let proof = if options.attestation {
            "attestation"
        } else {
            "signature"
        };
        let missing = |flag, value: &str| {
            format!(
                "the check of the release file's {proof} also needs {value}. Pass {flag}{}",
                named_in.or_set(key(flag))
            )
        };
        let exact = &options.certificate_identity;
        let regexp = &options.certificate_identity_regexp;
        let issuer = &options.certificate_oidc_issuer;
        let repository = &options.certificate_github_workflow_repository;
        let bundle = &options.bundle;
        let all = [exact, regexp, issuer, repository, bundle];
        if all.iter().all(|o| o.is_none()) && !options.attestation {
            return Ok(None);
        }
        if options.attestation && bundle.is_some() {
            return Err(format!(
                "{} and {} both name the proof of the signer. Keep one of them",
                named(ATTESTATION),
                named(BUNDLE)
            ));
        }
        if let Some(repository) = repository {
            check_repository(repository, options.attestation, &named(REPOSITORY))?;
        }
        let given = match (exact, regexp) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "{} and {} both name the signer. Keep one of them",
                    named(EXACT),
                    named(REGEXP)
                ))
            }
            (Some(exact), None) => CertificateIdentity::Exact(exact.clone()),
            (None, Some(regexp)) => CertificateIdentity::Regexp(regexp.clone()),
            (None, None) => {
                let value = format!("the signer's identity, or a pattern for it with {REGEXP}");
                return Err(missing(EXACT, &value));
            }
        };
        let issuer = issuer
            .clone()
            .or_else(|| options.attestation.then(|| GITHUB_ISSUER.to_string()))
            .ok_or_else(|| missing(ISSUER, "the issuer of the signer's certificate"))?;
        let by = match bundle {
            _ if options.attestation => By::Attestation,
            Some(bundle) => By::Bundle(bundle.clone()),
            None => {
                let value = format!(
                    "the name of the release file that holds the signature, or {ATTESTATION} for \
                     the file's attestation on GitHub"
                );
                return Err(missing(BUNDLE, &value));
            }
        };
        let id_flag = if exact.is_some() { EXACT } else { REGEXP };
        for (flag, value) in [(id_flag, given.value()), (ISSUER, &issuer)] {
            if value.is_empty() {
                return Err(format!("{} is empty", named(flag)));
            }
        }
        if let By::Bundle(bundle) = &by {
            if !is_safe_name(bundle) {
                return Err(format!(
                    "{} takes the plain name of a release file, not {}",
                    named(BUNDLE),
                    quoted(bundle)
                ));
            }
        }
        crate::verify::check_anchored(&given, REGEXP).map_err(|e| e.to_string())?;
        let identity = crate::verify::anchor_whole(&given).map_err(|e| e.to_string())?;
        let needs_newer_go = needs_newer_go(&given, &named(REGEXP))?;
        Ok(Some(Self {
            by,
            signer: Signer {
                identity: given.value().to_string(),
                identity_is_regexp: matches!(given, CertificateIdentity::Regexp(_)),
                issuer,
            },
            identity,
            repository: repository.clone(),
            named_in,
            needs_newer_go,
        }))
    }

    /// See [`super::Request::check_installed_cosign`].
    pub(super) fn check_installed_cosign(
        &mut self,
        limit: Duration,
    ) -> std::result::Result<(), String> {
        if let Some(needs) = &self.needs_newer_go {
            let json = crate::supplychain::cosign_version_json(limit).map_err(|e| {
                format!("{needs}. `cosign version --json` gave no usable answer: {e:#}")
            })?;
            self.check_cosign_version(&json)?;
            self.needs_newer_go = None;
        }
        Ok(())
    }

    /// See [`super::Request::check_cosign_version`].
    pub(super) fn check_cosign_version(&self, json: &[u8]) -> std::result::Result<(), String> {
        let Some(needs) = &self.needs_newer_go else {
            return Ok(());
        };
        match super::pattern::go_version(json) {
            Some(go) if super::pattern::reads_alternations(&go) => Ok(()),
            Some(go) => Err(format!(
                "{needs}. The installed cosign was built with {}",
                quoted(&go)
            )),
            None => Err(format!(
                "{needs}. `cosign version --json` names no Go version that scratchsmith can read"
            )),
        }
    }

    /// Have cosign check that the signer signed the content of `file`, which is the release file
    /// `asset`. `bundle` is the content of the release file `name`, which passed `require_file_signature`.
    /// `source` is the repository of the release, as GitHub writes it. Each run of cosign gets `limit`.
    /// The result is a warning, if the signature is not known to be for `source` and nothing else says
    /// for which repository it must be.
    pub(super) fn run(
        &self,
        asset: &str,
        file: &mut File,
        name: &str,
        bundle: &[u8],
        source: &str,
        limit: Duration,
    ) -> Result<Option<String>> {
        // cosign gets copies under names of our own, which are gone before anything is unpacked, and
        // which a signal that ends scratchsmith removes too.
        let dir = private_dir()?;
        let blob = dir.path().join("file");
        file.rewind().context("reading the download")?;
        File::create(&blob)
            .and_then(|mut copy| std::io::copy(file, &mut copy))
            .context("copying the download for the signature check")?;
        let signature = dir.path().join("bundle.json");
        std::fs::write(&signature, bundle).context("writing the signature bundle")?;
        let Signer {
            identity, issuer, ..
        } = &self.signer;
        let cosign = |repository: Option<&str>| {
            crate::supplychain::cosign_verify_blob(
                &blob,
                &signature,
                repository,
                &self.identity,
                issuer,
                limit,
            )
        };
        let failed = || {
            let from = self.repository.as_ref().map_or_else(String::new, |name| {
                format!(", from a workflow run of {name}")
            });
            format!(
                "the signature check of {} failed, so nothing was packed. It needs a signature in \
                 {} by {}, issued by {}{from}",
                quoted(asset),
                quoted(name),
                escape_if_line_breaking(identity),
                escape_if_line_breaking(issuer)
            )
        };
        // The identity of a reusable workflow is the same for each repository that calls it. 2.x only
        // warns about another repository, so a failure here counts only if the user's own check, which
        // is the second run, fails too. That run gets the whole limit, as it had before 2.11. After a
        // first run that took the whole limit there is none: it would take as long.
        let mut warning = None;
        if self.repository.is_none()
            && issuer == GITHUB_ISSUER
            && !crate::supplychain::environment_names_a_repository()
        {
            let started = Instant::now();
            match cosign(Some(source)) {
                Ok(()) => return Ok(None),
                Err(e) if started.elapsed() >= limit => return Err(e).with_context(failed),
                // cosign can also fail for another reason, so the warning does not name one.
                Err(e) => {
                    crate::verbose::line(|| {
                        format!("the signature is not confirmed for the repository {source}: {e:#}")
                    });
                    warning = Some(format!(
                        "cosign did not confirm that the signature of {} is from a workflow run of \
                         {source}, the repository of the release. This is deprecated, and 3.0 will \
                         refuse the file. If another repository signs it, name that one with \
                         {REPOSITORY}{}",
                        quoted(asset),
                        self.named_in.or_set(key(REPOSITORY))
                    ));
                }
            }
        }
        cosign(self.repository.as_deref()).with_context(failed)?;
        Ok(warning)
    }

    /// Have cosign check that one of the attestations in `found` is by the signer, from a workflow run
    /// of the release's own repository, and for a file with the SHA-256 `digest`. All runs together
    /// get `limit`.
    // The repository is part of the check.
    pub(super) fn run_attestations(
        &self,
        asset: &str,
        digest: &str,
        found: &Attestations,
        limit: Duration,
    ) -> Result<()> {
        let dir = private_dir()?;
        let path = dir.path().join("bundle.json");
        let started = Instant::now();
        let mut newest = None;
        for bundle in &found.bundles {
            std::fs::write(&path, bundle).context("writing the attestation")?;
            let checked = crate::supplychain::cosign_verify_blob_attestation(
                digest,
                &path,
                PREDICATE_TYPE,
                &found.repository,
                &self.identity,
                &self.signer.issuer,
                limit.saturating_sub(started.elapsed()),
            );
            let Err(e) = checked else { return Ok(()) };
            if started.elapsed() >= limit {
                return Err(e).with_context(|| {
                    format!(
                        "the attestation check of {} took longer than {} in all, so nothing was \
                         packed{}",
                        quoted(asset),
                        crate::proc::limit_text(limit),
                        found.unusable
                    )
                });
            }
            newest = newest.or(Some(e));
        }
        let e = newest.context("there is no attestation to check")?;
        Err(e).with_context(|| {
            format!(
                "the attestation check of {} failed, so nothing was packed. It needs a build \
                 provenance attestation by {}, issued by {}, from a workflow run of {}{}{}. The \
                 newest of {} failed",
                quoted(asset),
                escape_if_line_breaking(&self.signer.identity),
                escape_if_line_breaking(&self.signer.issuer),
                found.repository,
                only_newest(found.more),
                found.unusable,
                found.bundles.len()
            )
        })
    }
}

// Check the `repository` that the user named for the signature. `flag` names the option.
fn check_repository(
    repository: &str,
    attestation: bool,
    flag: &str,
) -> std::result::Result<(), String> {
    // It could only repeat the source, or never pass.
    if attestation {
        return Err(format!(
            "{flag} is for --asset-bundle. --asset-attestation always checks that the attestation is \
             from the repository of the source. Drop one of them"
        ));
    }
    if repository_parts(repository).is_none() {
        return Err(format!(
            "{flag} takes a GitHub repository as OWNER/REPO, such as cli/cli, not {}",
            quoted(repository)
        ));
    }
    Ok(())
}

// See `Check::needs_newer_go`. `flag` names the pattern. An error when cosign may not read it at all.
fn needs_newer_go(
    given: &CertificateIdentity,
    flag: &str,
) -> std::result::Result<Option<String>, String> {
    let CertificateIdentity::Regexp(pattern) = given else {
        return Ok(None);
    };
    let shown = escape_if_line_breaking(pattern);
    let misread = super::pattern::check(pattern).map_err(|reason| {
        format!(
            "{flag} does not take the pattern {shown}: {}",
            escape_if_line_breaking(&reason)
        )
    })?;
    Ok(misread.map(|part| {
        format!(
            "{flag} takes the pattern {shown} only with a cosign built with a release of Go from \
             1.26.0 on, because an older Go may match something else with {} there",
            escape_if_line_breaking(part)
        )
    }))
}

// What is in it is removed by a signal that ends scratchsmith too.
fn private_dir() -> Result<crate::proc::DirAtSignal> {
    crate::proc::DirAtSignal::new(|| crate::tempdir::private_tempdir("scratchsmith-signature-"))
        .context("creating a directory for the signature check")
}

/// Check that `json` is a Sigstore bundle with a signature of a file. Whether that signature is
/// good is for cosign to say.
///
/// `cosign verify-blob` also takes two kinds of bundle that prove less. An attestation passes for
/// each file it names, whatever it says about the file. And in cosign's own older bundle, a public
/// key can take the place of the certificate. cosign 3.0.6 and 2.6.1 then check no identity.
///
/// # Errors
///
/// Fails when `json` is anything else.
// cosign falls back to the older form when it cannot read the new one, and Go reads the keys of the
// older form in any case. So an unknown key is refused too.
pub fn require_file_signature(json: &[u8]) -> Result<()> {
    type Object = serde_json::Map<String, serde_json::Value>;
    // serde's message can quote the content, so it is not shown.
    let Ok(bundle) = serde_json::from_slice::<Object>(json) else {
        bail!("it is not a cosign bundle, which is a JSON object");
    };
    // protobuf's JSON has two spellings of each key.
    if bundle.contains_key("dsseEnvelope") || bundle.contains_key("dsse_envelope") {
        bail!("it holds an attestation, not a signature of the file");
    }
    let known = ["mediaType", "verificationMaterial", "messageSignature"];
    let signed = bundle
        .get("messageSignature")
        .is_some_and(serde_json::Value::is_object);
    if !signed || !bundle.keys().all(|key| known.contains(&key.as_str())) {
        bail!(
            "it is not a Sigstore bundle with a signature of a file, which cosign sign-blob \
             --bundle writes from cosign 3 on, or with --new-bundle-format before. scratchsmith \
             does not read the older form of cosign 2"
        );
    }
    Ok(())
}
