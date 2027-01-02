//! Daemonless registry push via oci-client (blobs before manifest), the image index, and the lookup
//! of an image's digest. The pull of an image is in `src/registry/pull.rs`, the login and the
//! transport are in `src/registry/session.rs`.

mod docker_sbom;
mod fields;
mod pull;
mod session;

pub use self::docker_sbom::{one_image_index, Attestation, OneImage};
pub use self::pull::{image_blobs, image_for, Blob};
pub(crate) use self::pull::{pinned, sysroot};
pub(crate) use self::session::explicit_trust_store;
pub use self::session::{bearer_in, extract_challenge_param, select_token, shown};

use self::fields::Fields;
use self::session::{
    open_session, registry_error, Access, Session, NO_TOKEN, OVER_LIMIT, REFUSED_REDIRECT,
    TOO_MANY_REDIRECTS,
};
use crate::image::{self, ImageConfig};
use crate::platform::Platform;
use crate::stager::StagedTree;
use anyhow::{bail, Context, Result};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use oci_client::client::{Config as OciConfig, ImageLayer, ManifestPushResponse};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::{OciDescriptor, OciImageIndex, OciImageManifest, OciManifest};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference, RegistryOperation};
use reqwest::header::{HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, PoisonError};

/// Push the assembled image straight to a registry — **no Docker daemon**. The config and
/// layer blobs and the manifest go up over HTTPS. A blob the registry already has, by a HEAD
/// check, is not sent again. Credentials come from the local Docker config
/// (`~/.docker/config.json`, incl. credential helpers); a localhost registry is treated as
/// plain-HTTP (matching Docker's insecure-localhost default), which also lets CI test
/// against a local `registry:2`. Returns what the registry said about the pushed manifest's
/// digest; a plain push succeeds whatever it said, and only `--sign` needs a confirmed one.
///
/// With `sbom`, an SPDX document of syft, the push also sends it in Docker's form, and the tag names
/// an index of the image and that SBOM. The index goes last, so a push that fails before it leaves the
/// tag as it was.
///
/// # Errors
///
/// Fails on a bad reference, a rootfs or a login that cannot be read, a login that is refused, except
/// where `login_with_password` goes on without it, and an upload that does not succeed. A digest
/// mismatch is not an error here: [`Pushed::digest`] holds it.
pub fn push_to_registry(
    staged: &StagedTree,
    reference: &str,
    cfg: &ImageConfig,
    untagged: bool,
    sbom: Option<&str>,
) -> Result<Pushed> {
    // Everything cheap first. Building the image stages and gzips the whole rootfs, so a bad
    // reference, a broken credential helper or a missing trust store used to surface only
    // after all of that work — where `index` reports the same failures instantly.
    let reference: Reference = if untagged {
        untagged_reference(reference)?
    } else {
        reference.parse().with_context(|| {
            format!(
                "invalid image reference {}",
                crate::display::quoted(reference)
            )
        })?
    };
    let sbom = sbom
        .map(|sbom| {
            index_reference(&reference)?;
            docker_sbom::reproducible_spdx(sbom.as_bytes())
        })
        .transpose()?;
    if let Some(digest) = reference.digest() {
        crate::stderr::line(format_args!("warning: {}", digest_push_deprecation(digest)));
    }

    let Session {
        client,
        rt,
        auth,
        last_put,
    } = open_session(&reference, Access::Push)?;

    let built = image::build_image(staged, cfg)?;
    let platform = parse_child_config(&built.config_bytes, "the image");
    let layer = ImageLayer::oci_v1_gzip(built.layer.gzip, None);
    let config = OciConfig::oci_v1(built.config_bytes, None);
    // The manifest is built here from the known digests, so its digest is known before the push.
    let manifest = image_manifest(&layer, &built.layer.digest, &config, &built.config_digest);
    let image_manifest = manifest_bytes(&OciManifest::Image(manifest.clone()))?;
    let image_digest = digest_of(&image_manifest);
    let mut docker = sbom
        .map(|sbom| {
            let (architecture, os, variant) = platform?;
            let platform = Platform {
                os,
                architecture,
                variant,
            };
            docker_sbom::docker_form(&sbom, &image_manifest, &platform)
        })
        .transpose()?;
    let pushed_digest = docker
        .as_ref()
        .map_or_else(|| image_digest.clone(), |docker| digest_of(&docker.index));
    // An untagged push PUTs the manifest under its own digest, which names no tag. The digest
    // goes where the tag would, as `manifest_target` does for a digest reference.
    let target = if untagged {
        under_digest(&reference, &pushed_digest)
    } else {
        manifest_target(&reference)
    };

    let digest_ref = rt.block_on(async {
        let (auth, _) = auth.await?;
        // The pack report is the single user-facing line (like the other sinks); don't
        // print here too.
        client
            .store_auth_if_needed(target.resolve_registry(), &auth)
            .await;
        // Blobs before the manifest, as oci-client's `push` does, but a blob the registry
        // already has is not sent again: a reproducible layer is the same bytes on every
        // re-run or new tag. `blob_exists` asks as a pull, which a push-only credential may
        // not be allowed, so any answer but "present" uploads.
        let mut blobs = vec![
            (layer.data, manifest.layers[0].digest.clone(), false),
            (config.data, manifest.config.digest.clone(), false),
        ];
        if let Some(docker) = &mut docker {
            let statement = std::mem::take(&mut docker.statement);
            for blob in [docker_sbom::EMPTY_CONFIG.to_vec(), statement] {
                let digest = digest_of(&blob);
                blobs.push((blob.into(), digest, true));
            }
        }
        for (data, digest, for_docker) in blobs {
            let present = client
                .blob_exists(&target, &digest)
                .await
                .map_err(blob_check_failure);
            crate::verbose::line(|| blob_decision(&digest, &present));
            if !matches!(present, Ok(true)) {
                let sent = client.push_blob(&target, data, &digest).await;
                sent.map_err(|e| {
                    if for_docker {
                        docker_sbom_failure(&reference, e, false, untagged)
                    } else {
                        registry_error(e).context(format!("pushing to {reference}"))
                    }
                })?;
            }
        }
        let image = OciManifest::Image(manifest);
        if let Some(docker) = docker {
            let at = (&target, untagged);
            return push_docker_form(&client, &reference, at, &image, docker, &last_put).await;
        }
        let answer = client.push_manifest(&target, &image).await;
        manifest_answer(&reference, answer, &last_put, &pushed_digest)
            .with_context(|| format!("pushing to {reference}"))
    })?;
    Ok(Pushed {
        digest: digest_ref,
        by_digest: by_digest(&reference, &pushed_digest),
        image: (image_digest != pushed_digest).then(|| by_digest(&reference, &image_digest)),
    })
}

// Push the manifests of `--push-docker-sbom`, the image and its SBOM by digest and then the index to
// `target`. Each must get the digest that the index lists, so an answer that names another one counts as
// one for the index.
async fn push_docker_form(
    client: &Client,
    reference: &Reference,
    (target, untagged): (&Reference, bool),
    image: &OciManifest,
    docker: docker_sbom::DockerForm,
    last_put: &LastPut,
) -> Result<PushedDigest> {
    let digest = digest_of(&manifest_bytes(image)?);
    let answer = client
        .push_manifest(&under_digest(reference, &digest), image)
        .await;
    let image = manifest_answer(reference, answer, last_put, &digest)
        .with_context(|| format!("pushing to {reference}"))?;

    let put = async |to: &Reference, manifest: Vec<u8>, media_type, last| {
        let digest = digest_of(&manifest);
        let media_type = HeaderValue::from_static(media_type);
        let answer = client.push_manifest_raw(to, manifest, media_type).await;
        let answer = answer.map_err(|e| docker_sbom_failure(reference, e, last, untagged))?;
        manifest_answer(reference, Ok(answer), last_put, &digest)
    };
    let to = under_digest(reference, &digest_of(&docker.attestation));
    let sbom = put(&to, docker.attestation, image::OCI_MANIFEST, false).await?;
    let index = put(target, docker.index, image::OCI_INDEX, true).await?;
    let other = [image, sbom]
        .into_iter()
        .find(|answer| matches!(answer, PushedDigest::Mismatch(_)));
    Ok(other.unwrap_or(index))
}

// `digest` in the repository of `reference`, as `manifest_target` gives it.
fn under_digest(reference: &Reference, digest: &str) -> Reference {
    Reference::with_tag(
        reference.registry().to_string(),
        reference.repository().to_string(),
        digest.to_string(),
    )
}

// A failure to push what `--push-docker-sbom` adds to the image. `last`: it was the index, which goes to
// the tag. Only an answer of 4xx tells that the registry did not take that one.
fn docker_sbom_failure(
    reference: &Reference,
    err: OciDistributionError,
    last: bool,
    untagged: bool,
) -> anyhow::Error {
    use OciDistributionError as E;
    let refused = match &err {
        E::ServerError { code, .. } | E::RegistryError { code, .. } => Some(*code),
        _ => None,
    };
    let mut text = format!(
        "pushing the SBOM in Docker's form to {reference}: {:#}",
        registry_error(err)
    );
    if !untagged && (!last || refused.is_some_and(|code| (400..500).contains(&code))) {
        text.push_str(". The tag was not changed");
    }
    // 401 and 403 are about the login and what it may push.
    if refused.is_some_and(|code| !matches!(code, 401 | 403)) {
        text.push_str(
            ". Some registries do not take this kind of manifest: drop --push-docker-sbom to push the \
             image alone",
        );
    }
    anyhow::Error::msg(text)
}

/// Check that `reference` can name the index of `--push-docker-sbom`.
///
/// # Errors
///
/// Fails when it names a digest.
pub fn index_reference(reference: &Reference) -> Result<()> {
    if reference.digest().is_some() {
        bail!(
            "--push-docker-sbom pushes an index with a digest of its own, so the --push reference \
             cannot name one"
        );
    }
    Ok(())
}

// Why a blob check answered neither "present" nor "absent", for the `--verbose` line.
#[derive(Debug)]
struct BlobCheckFailure {
    // Escaped and cut, with no query of a URL in it.
    shown: String,
    // 401 or 403: the login may not pull.
    denied: bool,
}

// No URL of oci-client is shown: a HEAD redirected to blob storage (S3, CloudFront, Azure SAS) carries
// a signature in its query, and oci-client puts the final URL in its errors.
fn blob_check_failure(err: OciDistributionError) -> BlobCheckFailure {
    use OciDistributionError as E;
    // The status alone. `message` and `reason` are the server's own text.
    let named = |code: u16| {
        reqwest::StatusCode::from_u16(code).map_or_else(|_| code.to_string(), |s| s.to_string())
    };
    let (text, status) = match err {
        E::RequestError(e) => (format!("{:#}", anyhow::Error::new(e.without_url())), None),
        E::ServerError { code, .. } | E::RegistryError { code, .. } => (named(code), Some(code)),
        E::UnauthorizedError { .. } => (named(401), Some(401)),
        E::AuthenticationFailure { status, .. } => (
            format!("the token server answered {}", named(status)),
            Some(status),
        ),
        // The first names only the registry, which the user typed. The second is url::ParseError's
        // fixed text per variant about the registry address.
        e @ (E::UntrustedTokenRealm { .. } | E::UrlParseError(_)) => (e.to_string(), None),
        E::RegistryTokenDecodeError(_) => (NO_TOKEN.to_string(), None),
        // http's fixed text for a token that no header can hold. Other GenericError sites carry
        // dynamic text, such as the one for a realm that reqwest takes for too long a URL. But for
        // that one, these arms are all that blob_exists returns in oci-client 0.20.0: re-read them
        // on a bump.
        E::GenericError(Some(s)) if s == "failed to parse header value" => (s, None),
        // The errors of `follow`, which show no query, and of `capped`, for a token.
        E::TransportError(e)
            if [TOO_MANY_REDIRECTS, REFUSED_REDIRECT, OVER_LIMIT]
                .iter()
                .any(|text| e.to_string().starts_with(text)) =>
        {
            (e.to_string(), None)
        }
        // A variant that reaches here after a bump may hold a URL or a token.
        _ => (
            "a registry client error that scratchsmith does not show; report it with the \
             scratchsmith version"
                .to_string(),
            None,
        ),
    };
    BlobCheckFailure {
        shown: shown(&text),
        denied: matches!(status, Some(401 | 403)),
    }
}

// The `--verbose` line for one blob check. A failed check is otherwise silent, so a user whose
// pushes never skip a blob can see why.
fn blob_decision(digest: &str, present: &std::result::Result<bool, BlobCheckFailure>) -> String {
    match present {
        Ok(true) => format!("the registry has blob {digest}, so it is not uploaded again"),
        Ok(false) => format!("the registry does not have blob {digest}, so it is uploaded"),
        Err(BlobCheckFailure { shown, denied }) => {
            let hint = if *denied {
                "; a login that can pull lets a push skip a blob the registry has"
            } else {
                ""
            };
            format!(
                "the registry did not say whether it has blob {digest} ({shown}), so it is \
                 uploaded{hint}"
            )
        }
    }
}

// A descriptor's `size`, which oci-client holds as an i64.
#[allow(clippy::cast_possible_wrap)] // a slice is never longer than isize::MAX bytes
fn blob_size(bytes: &[u8]) -> i64 {
    bytes.len() as i64
}

/// `OciImageManifest::build` for one layer, from digests `build_image` already took: `build`
/// hashes every blob again. The blob check and the upload use the same digests.
fn image_manifest(
    layer: &ImageLayer,
    layer_digest: &str,
    config: &OciConfig,
    config_digest: &str,
) -> OciImageManifest {
    OciImageManifest {
        config: OciDescriptor {
            media_type: config.media_type.clone(),
            digest: format!("sha256:{config_digest}"),
            size: blob_size(&config.data),
            ..Default::default()
        },
        layers: vec![OciDescriptor {
            media_type: layer.media_type.clone(),
            digest: format!("sha256:{layer_digest}"),
            size: blob_size(&layer.data),
            annotations: layer.annotations.clone(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// What [`push_to_registry`] pushed.
#[derive(Debug)]
pub struct Pushed {
    /// What the registry said about the pushed manifest's digest.
    pub digest: PushedDigest,
    /// `registry/repo@sha256:…` for the manifest scratchsmith PUT, which is the index if there is one.
    pub by_digest: String,
    /// The same for the image in that index, or `None` for a push of the image alone.
    pub image: Option<String>,
}

/// Parse a `--push-untagged` reference, which names a repository and nothing else. oci-client
/// reads a bare `app` as `app:latest`, so a tag the user wrote is found in the text: it is a
/// `:` after the last `/` (a registry port comes before the first one).
///
/// # Errors
///
/// Fails when `raw` is not an image reference, or names a tag or a digest.
pub fn untagged_reference(raw: &str) -> Result<Reference> {
    let reference: Reference = raw
        .parse()
        .with_context(|| format!("invalid image reference {}", crate::display::quoted(raw)))?;
    let shown = crate::display::escape_for_display(raw);
    if reference.digest().is_some() {
        bail!(
            "--push-untagged pushes by the image's own digest, so the --push reference names a \
             repository with no digest: {shown}"
        );
    }
    if raw
        .rsplit('/')
        .next()
        .is_some_and(|last| last.contains(':'))
    {
        bail!(
            "--push-untagged pushes no tag, so the --push reference names a repository with no \
             tag: drop `:{}` from {shown}, or drop --push-untagged (or `push-untagged` in the config) \
             to push to that tag",
            crate::display::escape_for_display(reference.tag().unwrap_or_default())
        );
    }
    Ok(reference)
}

/// A per-arch image that went into an index, for the report.
#[derive(Debug)]
pub struct IndexEntry {
    /// The source reference the user supplied.
    pub source: String,
    /// The detected platform, e.g. `linux/amd64`.
    pub platform: String,
    /// The child manifest's digest (`sha256:…`).
    pub digest: String,
    /// The digest that the source names: `digest`, or that of an index of this one image.
    pub named: String,
}

/// The result of assembling and pushing a multi-arch index.
#[derive(Debug)]
pub struct IndexOutcome {
    /// The per-arch children that were assembled, in input order.
    pub entries: Vec<IndexEntry>,
    /// What the registry said about the pushed index's digest.
    pub digest_ref: PushedDigest,
}

/// What a push response says about the digest of the manifest just pushed. cosign signs by
/// digest, so `--sign` refuses only `Mismatch`; a plain push succeeds with any of the three.
#[derive(Debug)]
#[must_use = "a `Mismatch` must reach the user, as a refusal or a warning"]
pub enum PushedDigest {
    /// The by-digest reference (`registry/repo@sha256:…`) of the manifest pushed.
    Confirmed(String),
    /// The response named no `sha256:` digest. Holds the by-digest reference of the manifest that
    /// scratchsmith PUT, which is what gets signed.
    Unreported(String),
    /// The response named a digest other than the manifest pushed. Holds the two digests.
    Mismatch(anyhow::Error),
}

impl PushedDigest {
    /// What the report warns about, for a push that does not fail on it.
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Confirmed(_) | Self::Unreported(_) => None,
            Self::Mismatch(err) => Some(format!("{err:#}")),
        }
    }

    /// The reference to sign, or why there is none.
    ///
    /// # Errors
    ///
    /// Fails on a [`PushedDigest::Mismatch`].
    pub fn for_signing(self) -> Result<String> {
        match self {
            // `Unreported`: the registry named no `sha256:` digest (a tag-based `Location`), so it
            // chose nothing: sign the digest of the bytes we sent. cosign looks it up, so a registry
            // that stored other bytes fails the signing instead of passing it.
            Self::Confirmed(reference) | Self::Unreported(reference) => Ok(reference),
            // The same refusal text as before the enum: the facts, framed as a refusal.
            Self::Mismatch(err) => {
                bail!("cannot sign: {err:#}; refusing to sign a digest the registry chose")
            }
        }
    }
}

/// Whether a manifest is a single image or an image index (a multi-arch list). The value
/// names are a `verify --format json` contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ManifestKind {
    Image,
    Index,
}

/// An image reference resolved to the digest it named when it was read.
#[derive(Debug)]
pub struct Resolved {
    /// The by-digest reference, `registry/repo@sha256:…`.
    pub digest_ref: String,
    /// The digest alone, `sha256:…`.
    pub digest: String,
    /// What the manifest at that digest is.
    pub kind: ManifestKind,
    /// It is an index of one image with the mark of `pack --push-docker-sbom`, which `--sign` attests
    /// the SBOM and the provenance record on.
    pub docker_sbom: bool,
    /// Whether the reference named a tag and no digest, so the digest came from the registry.
    pub by_tag: bool,
}

/// Parse an image reference given on the command line. A bad one is a usage error.
///
/// # Errors
///
/// Fails with a usage error when `image` is not an image reference.
pub fn parse_image_reference(image: &str) -> Result<Reference> {
    image
        .parse()
        .with_context(|| format!("invalid image reference {}", crate::display::quoted(image)))
        .map_err(crate::error::usage)
}

/// Read `reference` from its registry, once, and return its digest and manifest kind. A tag
/// is resolved to the digest it points to now, so a caller that checks the digest checks what
/// it reports, even if the tag moves later.
///
/// # Errors
///
/// Fails when the login cannot be read or is refused, except where `login_with_password` goes on
/// without it, and when the registry serves no readable manifest for `reference`.
pub fn resolve(reference: &Reference) -> Result<Resolved> {
    let image = reference.whole();
    let Session {
        client, rt, auth, ..
    } = open_session(reference, Access::Pull)?;
    let (raw, served) = rt.block_on(async {
        let (auth, _) = auth.await?;
        client
            .pull_manifest_raw(reference, &auth, CHILD_MANIFEST_TYPES)
            .await
            .map_err(registry_error)
            .with_context(|| format!("pulling the manifest for {image}"))
    })?;
    // oci-client checked the bytes against both the digest asked for and the one served. A
    // digest the user gave stays the one reported, in the algorithm they wrote.
    let digest = reference.digest().map_or(served, str::to_string);
    let kind = manifest_kind(&raw).with_context(|| format!("reading the manifest for {image}"))?;
    Ok(Resolved {
        digest_ref: by_digest(reference, &digest),
        docker_sbom: one_image_index(&raw).is_some_and(|index| index.marked),
        by_tag: reference.digest().is_none(),
        digest,
        kind,
    })
}

// What `verify` and `index` read of a manifest and of an image config.
const MANIFEST: Fields = Fields(&[
    ("mediaType", Fields(&[])),
    ("config", Fields(&[("digest", Fields(&[]))])),
    ("manifests", Fields(&[])),
]);
const CONFIG: Fields = Fields(&[
    ("architecture", Fields(&[])),
    ("os", Fields(&[])),
    ("variant", Fields(&[])),
]);

/// Read whether registry-served manifest bytes are an image or an index. The OCI spec makes
/// `mediaType` optional, so with none a `manifests` array marks an index. A byte-level entry
/// point for fuzzing, since the bytes are untrusted.
///
/// # Errors
///
/// Fails when `raw` is not a JSON object.
pub fn manifest_kind(raw: &[u8]) -> Result<ManifestKind> {
    let manifest = fields::read(raw, &MANIFEST).context("parsing the manifest")?;
    let Some(fields) = manifest.as_object() else {
        bail!("the manifest is not a JSON object");
    };
    let is_index = match fields.get("mediaType").and_then(|v| v.as_str()) {
        Some(media_type) => is_multi_arch_media_type(media_type),
        None => fields
            .get("manifests")
            .is_some_and(serde_json::Value::is_array),
    };
    Ok(if is_index {
        ManifestKind::Index
    } else {
        ManifestKind::Image
    })
}

// How many sources an index push fetches at a time. A bound keeps a long source list from
// opening one connection per source at once (TASK-463).
const INDEX_FETCHES: usize = 4;

// Manifest media types accepted on a manifest pull. For `index`, both OCI and Docker
// single-image manifests are valid children. The two list types are for an index of one image and
// its attestation manifests, and so that any other index is rejected with a clear message.
// `resolve` (for `verify`) accepts an index on purpose, since an index is signed by its own digest.
const CHILD_MANIFEST_TYPES: &[&str] = &[
    crate::image::OCI_MANIFEST,
    "application/vnd.docker.distribution.manifest.v2+json",
    crate::image::OCI_INDEX,
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// Assemble a multi-arch OCI image index from per-arch images **already pushed** to the
/// registry (a native-arch CI matrix) and push it to `target` — the daemonless equivalent
/// of `docker manifest create`. Each source is pulled to read its manifest digest and size
/// and its platform (architecture/os, from the image config); no image is built and no
/// cross-arch resolution happens. Children must live in the target's registry (a manifest
/// list references them by digest, within the same repository). A source can also be an index of
/// one image and its attestation manifests, as buildx pushes it: the new index lists them too.
/// Returns the assembled entries and the pushed index's by-digest reference.
///
/// # Errors
///
/// A bad reference, or a source outside the target's repository, is a usage error. Also fails with
/// no sources, when a source is any other index, when two sources have one platform, when a pull or
/// the push does not succeed, and when the login does not, except where `login_with_password` goes on
/// without it.
pub fn push_index(target: &str, sources: &[String]) -> Result<IndexOutcome> {
    if sources.is_empty() {
        bail!("no source images given to assemble into an index");
    }
    let target_ref: Reference = target
        .parse()
        .with_context(|| {
            format!(
                "invalid target reference {}",
                crate::display::quoted(target)
            )
        })
        .map_err(crate::error::usage)?;
    let source_refs = sources
        .iter()
        .map(|s| {
            let r: Reference = s
                .parse()
                .with_context(|| format!("invalid source reference {}", crate::display::quoted(s)))
                .map_err(crate::error::usage)?;
            // An image index references its children by digest, resolved within the
            // repository it was pulled from — so every source must be in the target's
            // repository (this push publishes only the list, never copies child blobs).
            // The usual shape is the same repo, a different tag: app:1.0-amd64 -> app:1.0.
            if r.registry() != target_ref.registry() || r.repository() != target_ref.repository() {
                bail!(crate::error::UsageError(format!(
                    "source {s} is {}/{} but the target index is {}/{}; an image index \
                     references its children by digest within one repository, so every \
                     source must be in the target's repository (typically the same repo, a \
                     different tag)",
                    r.registry(),
                    r.repository(),
                    target_ref.registry(),
                    target_ref.repository()
                )));
            }
            Ok((s.clone(), r))
        })
        .collect::<Result<Vec<_>>>()?;

    // Only after the usage checks above, so a usage error is not reported as a credential one.
    let Session {
        client,
        rt,
        auth,
        last_put,
    } = open_session(&target_ref, Access::Push)?;
    rt.block_on(async {
        let (auth, holds_login) = auth.await?;
        // On a registry that sends a Bearer challenge, get the pull token once. The fetches
        // below share the cache, and on a cold cache each would ask for its own token. A
        // failure here is left to the fetches, which report it per source as before. Not with a
        // Basic login held: this asks without it, so a registry that asks for Bearer by now would
        // give an anonymous token, which takes the login's place.
        if let Some((_, first)) = source_refs.first().filter(|_| !holds_login) {
            let _ = client.auth(first, &auth, RegistryOperation::Pull).await;
        }
        // `buffered` keeps input order, so the index and its digest do not depend on which
        // registry answer came first, and an error names the first bad source in that order.
        let children: Vec<Child> = stream::iter(&source_refs)
            .map(|(source, r)| fetch_child(&client, r, &auth, source))
            .buffered(INDEX_FETCHES)
            .try_collect()
            .await?;
        let index = build_index(&children)?;
        let pushed_digest = digest_of(&manifest_bytes(&index)?);
        let answer = client
            .push_manifest_list(&manifest_target(&target_ref), &auth, index)
            .await;
        let digest_ref = manifest_answer(&target_ref, answer, &last_put, &pushed_digest)
            .with_context(|| format!("pushing the image index to {target}"))?;
        let entries = children
            .into_iter()
            .map(|c| IndexEntry {
                platform: platform_label(&c),
                source: c.source,
                digest: c.digest,
                named: c.named,
            })
            .collect();
        Ok(IndexOutcome {
            entries,
            digest_ref,
        })
    })
}

// A child manifest gathered from the registry — everything an index entry needs.
struct Child {
    source: String,
    media_type: String,
    digest: String,
    size: i64,
    architecture: String,
    os: String,
    // CPU variant (e.g. `v7` for arm), when the config declares one. Part of a platform's
    // identity: without it, arm/v7 and arm/v6 collide and runtime matching can miss.
    variant: Option<String>,
    // The digest that the source names, which is that of an index if it is one.
    named: String,
    // Those of that index.
    attestations: Vec<Attestation>,
}

// Pull one source: its raw manifest (for the exact stored size, digest, and media type) and
// its config (for the platform). Size and digest must be the registry's own bytes, so they
// come from the raw manifest — never a re-serialization, which may not be byte-identical.
async fn fetch_child(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    source: &str,
) -> Result<Child> {
    let (mut raw, named) = client
        .pull_manifest_raw(reference, auth, CHILD_MANIFEST_TYPES)
        .await
        .map_err(registry_error)
        .with_context(|| format!("pulling the manifest for {source}"))?;
    let mut digest = named.clone();
    let index = one_image_index(&raw);
    if let Some(index) = &index {
        digest.clone_from(&index.image);
        (raw, _) = client
            .pull_manifest_raw(
                &reference.clone_with_digest(digest.clone()),
                auth,
                CHILD_MANIFEST_TYPES,
            )
            .await
            .map_err(registry_error)
            .with_context(|| format!("pulling the manifest {digest} for {source}"))?;
    }
    // If what the index lists turns out to be no image, it is refused as any other index.
    let refused = |e: anyhow::Error| match &index {
        Some(index) => e.context(index_refusal(source, index.media_type)),
        None => e,
    };
    let (media_type, config_digest) = parse_child_manifest(&raw, source).map_err(refused)?;
    let size = blob_size(&raw);
    // Up to `INDEX_FETCHES` sources are in memory at a time, so do not hold it during the next pull.
    drop(raw);
    // We already have the manifest bytes, so pull only the config blob it names — one GET
    // instead of re-fetching the manifest. Addressing it by digest (from the manifest we
    // just verified) keeps it immutable, so a tag re-pushed mid-run can't swap the platform
    // under the size/digest recorded above. Auth was primed by the pull_manifest_raw above.
    // `registry_transport` limits its size, as that of the manifest.
    let mut config_bytes = Vec::new();
    client
        .pull_blob(reference, config_digest.as_str(), &mut config_bytes)
        .await
        .map_err(registry_error)
        .with_context(|| format!("pulling the config for {source}"))?;
    let (architecture, os, variant) = parse_child_config(&config_bytes, source).map_err(refused)?;
    Ok(Child {
        source: source.to_string(),
        media_type,
        digest,
        size,
        architecture,
        os,
        variant,
        named,
        attestations: index.map_or_else(Vec::new, |index| index.attestations),
    })
}

// `release.yml` greps for the words "is itself a multi-arch index".
fn index_refusal(source: &str, media_type: &str) -> String {
    format!(
        "source {source} is itself a multi-arch index ({}); pass the single-arch images, \
         not an index",
        // A registry-served string, which `is_multi_arch_media_type` matches only by a substring.
        shown(media_type)
    )
}

/// Parse a child image's manifest bytes into `(media_type, config_digest)`. A byte-level entry
/// point for fuzzing — the manifest is whatever a registry chose to serve, so it is untrusted.
///
/// # Errors
///
/// Fails when `raw` is not JSON, is a multi-arch index, or has no `config.digest`.
pub fn parse_child_manifest(raw: &[u8], source: &str) -> Result<(String, String)> {
    let manifest = fields::read(raw, &MANIFEST)
        .with_context(|| format!("parsing the manifest for {source}"))?;
    let media_type = manifest
        .get("mediaType")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::image::OCI_MANIFEST)
        .to_string();
    if is_multi_arch_media_type(&media_type) {
        bail!(index_refusal(source, &media_type));
    }
    let config_digest = manifest
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|v| v.as_str())
        .with_context(|| format!("the manifest for {source} has no config.digest"))?
        .to_string();
    Ok((media_type, config_digest))
}

/// Parse a child image's config bytes into `(architecture, os, variant)`. A byte-level entry
/// point for fuzzing — the config blob is registry-served, so it is untrusted.
///
/// # Errors
///
/// Fails when `bytes` is not JSON, or has no `architecture` or no `os`.
pub fn parse_child_config(bytes: &[u8], source: &str) -> Result<(String, String, Option<String>)> {
    let config =
        fields::read(bytes, &CONFIG).with_context(|| format!("parsing the config for {source}"))?;
    let architecture = config
        .get("architecture")
        .and_then(|v| v.as_str())
        .with_context(|| format!("the config for {source} has no architecture"))?
        .to_string();
    // Fail loud on a missing `os`, like a missing architecture — never silently stamp
    // `linux` on a foreign image and ship a quietly-wrong platform in the index.
    let os = config
        .get("os")
        .and_then(|v| v.as_str())
        .with_context(|| format!("the config for {source} has no os"))?
        .to_string();
    let variant = config
        .get("variant")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok((architecture, os, variant))
}

// An OCI image index or a Docker manifest list — a multi-arch manifest, not a single image.
// As an index child, only what `one_image_index` reads is accepted.
fn is_multi_arch_media_type(media_type: &str) -> bool {
    media_type.contains("index") || media_type.contains("manifest.list")
}

// Human platform label `os/arch` (or `os/arch/variant`), for the report and error messages.
fn platform_label(c: &Child) -> String {
    match &c.variant {
        Some(v) => format!("{}/{}/{}", c.os, c.architecture, v),
        None => format!("{}/{}", c.os, c.architecture),
    }
}

// Assemble the gathered children into an OCI image index. Built as JSON and deserialized
// into oci-client's typed index so an unknown architecture degrades to `Arch::Other`
// rather than failing. Rejects duplicate platforms: two children claiming the same os/arch
// make an ambiguous index and usually mean a mislabeled or wrong source. The attestation manifests
// come after all images, as in an index of BuildKit, and their `unknown/unknown` is no platform.
fn build_index(children: &[Child]) -> Result<OciImageIndex> {
    let mut seen = std::collections::HashSet::new();
    for c in children {
        // Variant is part of the platform's identity, so arm/v7 and arm/v6 are distinct.
        if !seen.insert((c.os.as_str(), c.architecture.as_str(), c.variant.as_deref())) {
            bail!(
                "two source images resolve to the same platform {}; each platform must be \
                 unique in an index",
                // The os/arch/variant strings come from a registry-served config blob.
                shown(&platform_label(c))
            );
        }
    }
    let manifests: Vec<serde_json::Value> = children
        .iter()
        .map(|c| {
            let mut platform = serde_json::json!({
                "architecture": c.architecture,
                "os": c.os,
            });
            if let Some(variant) = &c.variant {
                platform["variant"] = serde_json::json!(variant);
            }
            serde_json::json!({
                "mediaType": c.media_type,
                "digest": c.digest,
                "size": c.size,
                "platform": platform,
            })
        })
        .chain(
            children
                .iter()
                .flat_map(|c| c.attestations.iter().map(|a| a.entry(&c.digest))),
        )
        .collect();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": crate::image::OCI_INDEX,
        "manifests": manifests,
    });
    serde_json::from_value(index).context("assembling the OCI image index")
}

// The deprecation line for a `--push` reference that names a digest. A registry stores a
// manifest under its own digest, so a push to any other digest fails there, and one to the
// right digest needs a digest nobody knows before the build. 3.0 refuses it (TASK-254).
fn digest_push_deprecation(digest: &str) -> String {
    format!(
        "a digest in the --push reference ({}) is deprecated, and 3.0 will refuse it. Push to \
         a tag instead",
        crate::display::escape_for_display(digest)
    )
}

// The reference to hand oci-client for the manifest PUT. When a push to a digest gets no
// `Location` back, oci-client 0.20.0 panics (src/client/manifests.rs:527, "The manifest URL always
// ends with the image tag suffix"): its fallback strips the tag, not the digest, off the URL. With
// the digest as the tag, the URL is the same (`/v2/<repo>/manifests/<digest>`) and the
// fallback strips what the URL ends with.
fn manifest_target(reference: &Reference) -> Reference {
    match reference.digest() {
        Some(digest) => under_digest(reference, digest),
        None => reference.clone(),
    }
}

// Build a by-digest reference (`registry/repo@sha256:…`) for `pushed`, the digest of the
// manifest we uploaded. cosign signs by digest, so this is what `--sign` targets — precise and
// immune to a tag being moved after the push. `named` is what the registry's answer names: its
// `Location` and `Docker-Content-Digest` headers. Each `sha256:` digest there must be that same
// one: signing another would let the registry pick the image our identity signs. Without `--sign`,
// another one is a warning, so no answer fails a plain push.
fn digest_ref_from<'a>(
    reference: &Reference,
    named: impl IntoIterator<Item = &'a str>,
    pushed: &str,
) -> PushedDigest {
    let ours = by_digest(reference, pushed);
    let mut confirmed = false;
    let digests = named
        .into_iter()
        .filter_map(|n| n.rsplit("/manifests/").next()?.split(['?', '#']).next())
        .filter(|d| d.starts_with("sha256:"));
    for reported in digests {
        // Exact equality with our own `sha256:` + 64 lowercase hex also refuses a malformed digest.
        if reported != pushed {
            // The facts only: without `--sign` this is a warning, and nothing was asked to sign.
            return PushedDigest::Mismatch(anyhow::anyhow!(
                "the registry reported digest {} for the manifest just pushed, but that \
                 manifest's digest is {pushed}",
                shown(reported)
            ));
        }
        confirmed = true;
    }
    if confirmed {
        PushedDigest::Confirmed(ours)
    } else {
        PushedDigest::Unreported(ours)
    }
}

const CONTENT_DIGEST: &str = "docker-content-digest";

// The headers of the answer to the last PUT of a session. A push PUTs its manifest last, so after
// it they are the manifest's. `registry_transport` keeps them, because oci-client reports only a
// part: no `Docker-Content-Digest` without a `Location`, and no `Location` with a digest it refuses.
type LastPut = Arc<Mutex<HeaderMap>>;

// What the answer to a manifest PUT says about the digest `pushed`.
fn manifest_answer(
    reference: &Reference,
    answer: std::result::Result<ManifestPushResponse, OciDistributionError>,
    last_put: &LastPut,
    pushed: &str,
) -> Result<PushedDigest> {
    answer.map_err(registry_error)?;
    let headers = last_put.lock().unwrap_or_else(PoisonError::into_inner);
    // A header that is not text names no digest.
    let named = [reqwest::header::LOCATION.as_str(), CONTENT_DIGEST]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .filter_map(|value| value.to_str().ok());
    Ok(digest_ref_from(reference, named, pushed))
}

// The by-digest reference `registry/repo@digest`. cosign signs it, so it keeps the reference's
// own registry (`docker.io`), never the endpoint `resolve_registry()` names
// (`index.docker.io`): that would change the name a signature is stored under.
fn by_digest(reference: &Reference, digest: &str) -> String {
    format!(
        "{}/{}@{}",
        reference.registry(),
        reference.repository(),
        digest
    )
}

// The manifest bytes oci-client PUTs: `push_manifest` serializes the
// `OciManifest` with olpc-cjson's canonical formatter (oci-client 0.20.0 client/manifests.rs:457-474),
// so the same value through the same formatter is the same bytes. `OciManifest` is untagged, so an index
// without it gives the same bytes too.
fn manifest_bytes(manifest: &impl serde::Serialize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut ser =
        serde_json::Serializer::with_formatter(&mut body, olpc_cjson::CanonicalFormatter::new());
    serde::Serialize::serialize(manifest, &mut ser).context("serializing the manifest")?;
    Ok(body)
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", image::hex(Sha256::digest(bytes)))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
