//! The check of who signed a release file: the `--asset-certificate-*` options, the cosign bundle
//! from the same release, and the run of `cosign verify-blob` on the two.

use super::{is_safe_name, NamedIn, Options};
use crate::display::{escape_if_line_breaking, quoted};
use crate::supplychain::CertificateIdentity;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::fs::File;
use std::io::Seek;
use std::time::Duration;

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

/// The checked options of a signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Check {
    /// The release file that holds the signature.
    pub(super) bundle: String,
    signer: Signer,
    /// What cosign gets: a pattern is anchored as a whole.
    identity: CertificateIdentity,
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
        // The key of a flag is its name.
        let key = |flag: &'static str| flag.trim_start_matches('-');
        let named = |flag| named_in.flag(flag, key(flag));
        let missing = |flag, value: &str| {
            format!(
                "the check of the release file's signature also needs {value}. Pass {flag}{}",
                named_in.or_set(key(flag))
            )
        };
        let exact = &options.certificate_identity;
        let regexp = &options.certificate_identity_regexp;
        let issuer = &options.certificate_oidc_issuer;
        let bundle = &options.bundle;
        if [exact, regexp, issuer, bundle].iter().all(|o| o.is_none()) {
            return Ok(None);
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
            .ok_or_else(|| missing(ISSUER, "the issuer of the signer's certificate"))?;
        let bundle = bundle.clone().ok_or_else(|| {
            missing(
                BUNDLE,
                "the name of the release file that holds the signature",
            )
        })?;
        let by = if exact.is_some() { EXACT } else { REGEXP };
        for (flag, value) in [(by, given.value()), (ISSUER, &issuer)] {
            if value.is_empty() {
                return Err(format!("{} is empty", named(flag)));
            }
        }
        if !is_safe_name(&bundle) {
            return Err(format!(
                "{} takes the plain name of a release file, not {}",
                named(BUNDLE),
                quoted(&bundle)
            ));
        }
        crate::verify::check_anchored(&given, REGEXP).map_err(|e| e.to_string())?;
        let identity = crate::verify::anchor_whole(&given).map_err(|e| e.to_string())?;
        let mut needs_newer_go = None;
        if let CertificateIdentity::Regexp(pattern) = &given {
            let shown = escape_if_line_breaking(pattern);
            let misread = super::pattern::check(pattern).map_err(|reason| {
                format!(
                    "{} does not take the pattern {shown}: {}",
                    named(REGEXP),
                    escape_if_line_breaking(&reason)
                )
            })?;
            needs_newer_go = misread.map(|part| {
                format!(
                    "{} takes the pattern {shown} only with a cosign built with a release of Go \
                     from 1.26.0 on, because an older Go may match something else with {} there",
                    named(REGEXP),
                    escape_if_line_breaking(part)
                )
            });
        }
        Ok(Some(Self {
            bundle,
            signer: Signer {
                identity: given.value().to_string(),
                identity_is_regexp: matches!(given, CertificateIdentity::Regexp(_)),
                issuer,
            },
            identity,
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
    /// `asset`. `bundle` is the content of the bundle, which passed `require_file_signature`.
    pub(super) fn run(&self, asset: &str, file: &mut File, bundle: &[u8]) -> Result<Signer> {
        // cosign gets copies under names of our own, which are gone before anything is unpacked, and
        // which a signal that ends scratchsmith removes too.
        let dir = crate::proc::DirAtSignal::new(|| {
            crate::tempdir::private_tempdir("scratchsmith-signature-")
        })
        .context("creating a directory for the signature check")?;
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
        crate::supplychain::cosign_verify_blob(&blob, &signature, &self.identity, issuer)
            .with_context(|| {
                format!(
                    "the signature check of {} failed, so nothing was packed. It needs a \
                     signature in {} by {}, issued by {}",
                    quoted(asset),
                    quoted(&self.bundle),
                    escape_if_line_breaking(identity),
                    escape_if_line_breaking(issuer)
                )
            })?;
        Ok(self.signer.clone())
    }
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
