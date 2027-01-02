//! The `verify` report: what the signature check proved, and what it did not.

use super::{shown, TextReport};
use serde::Serialize;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// The outcome of a passing `verify`. A failing check prints no report: the error and the
/// exit code carry it. Fields are a contract, like `IndexReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VerifyReport {
    /// The image reference as given.
    pub requested: String,
    /// The by-digest reference that cosign checked.
    pub image: String,
    /// Whether that digest is an image or an image index.
    pub kind: crate::registry::ManifestKind,
    /// The identity, or the identity pattern, that the signer had to match.
    pub identity: String,
    /// Whether `identity` is a pattern (`--certificate-identity-regexp`).
    pub identity_is_regexp: bool,
    /// The OIDC issuer that the signer's certificate had to name.
    pub issuer: String,
    /// The GitHub repository that scratchsmith had cosign check, and that cosign confirmed for the
    /// signature and, with `--sbom` and `--provenance`, for the attestations. `None` also when only the user's own
    /// `COSIGN_*` variable named one.
    pub github_workflow_repository: Option<String>,
    /// The signature check passed. Always true in a report.
    pub signature: bool,
    /// The attestation type checked with `--sbom`, such as `cyclonedx`.
    pub attestation: Option<String>,
    /// What the provenance records checked with `--provenance` say, each claim once.
    pub provenance: Option<Vec<ProvenanceClaim>>,
    /// The digest the tag in `requested` pointed to, when a tag was given. Text only.
    #[serde(skip)]
    pub tag_digest: Option<String>,
}

/// What one record of `pack --provenance` says. Only who signed it was checked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProvenanceClaim {
    /// The kind of source, as the URI of its section in the docs.
    pub build_type: String,
    /// The source as the packer gave it, such as `OWNER/REPO@TAG`.
    pub source: String,
    /// The hash in the form of `source.digest` in the pack report. `None` for a module that Go's
    /// checksum database did not check.
    pub digest: Option<String>,
    /// The builder, as the URI of its section in the docs.
    pub builder: String,
}

impl TextReport for VerifyReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        // The identity and the issuer are free text from the command line, which a CI job can
        // fill from an input it did not write. oci-client parsed the two references and checked
        // the digest, so those hold no control character, but nothing here enforces that.
        let mut out = format!("verified signature: {}\n", shown(&self.image));
        if self.identity_is_regexp {
            let _ = writeln!(
                out,
                "  signed by an identity that matches {}",
                shown(&self.identity)
            );
        } else {
            let _ = writeln!(out, "  signed by the identity {}", shown(&self.identity));
        }
        let _ = writeln!(out, "  issued by {}", shown(&self.issuer));
        let mut same = "identity and issuer";
        if let Some(repository) = &self.github_workflow_repository {
            let _ = writeln!(out, "  from a workflow run of {}", shown(repository));
            same = "identity, issuer and repository";
        }
        if let Some(kind) = &self.attestation {
            // Trusted: one of scratchsmith's own words (`SbomFormat::cosign_predicate_type`).
            let _ = writeln!(out, "verified attestation: {kind} SBOM, same {same}");
        }
        if let Some(claims) = &self.provenance {
            let _ = writeln!(out, "verified provenance: same {same}");
            for claim in claims {
                let digest = claim.digest.as_deref().map(shown);
                let _ = writeln!(
                    out,
                    "  the signer says: packed from {}, {}",
                    shown(&claim.source),
                    digest.as_deref().unwrap_or("with no checked hash")
                );
            }
        }
        out.push_str(
            "note: this proves who signed this image digest. It does not prove that the image \
             is safe, or that the SBOM is complete.\n",
        );
        if let Some(digest) = &self.tag_digest {
            let _ = writeln!(
                out,
                "note: {} is a tag. It pointed to {} when verify ran. A tag can move, so pin \
                 the digest.",
                shown(&self.requested),
                shown(digest)
            );
        }
        if self.kind == crate::registry::ManifestKind::Index {
            out.push_str(
                "note: this checked the signature on the index. It did not check the images \
                 that the index lists.\n",
            );
        }
        out.trim_end().to_string()
    }
}

#[cfg(test)]
mod tests;
