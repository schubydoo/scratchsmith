//! Daemonless registry push via oci-client: blobs before manifest, auth from the Docker
//! config. A username and password and an identity token are both exchanged here for a bearer
//! token, at a checked realm. A Basic login goes to oci-client only through its token cache.

use crate::image::{self, ImageConfig};
use crate::stager::StagedTree;
use anyhow::{bail, Context, Result};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use oci_client::client::{
    ClientConfig, ClientProtocol, Config as OciConfig, ImageLayer, ManifestPushResponse,
};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::{OciDescriptor, OciImageIndex, OciImageManifest, OciManifest};
use oci_client::secrets::RegistryAuth;
use oci_client::token_cache::RegistryTokenType;
use oci_client::transport::{self, BoxError, EffectiveUrl, NoRedirect};
use oci_client::{Client, Reference, RegistryOperation};
use reqwest::header::HeaderMap;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Push the assembled image straight to a registry — **no Docker daemon**. The config and
/// layer blobs and the manifest go up over HTTPS. A blob the registry already has, by a HEAD
/// check, is not sent again. Credentials come from the local Docker config
/// (`~/.docker/config.json`, incl. credential helpers); a localhost registry is treated as
/// plain-HTTP (matching Docker's insecure-localhost default), which also lets CI test
/// against a local `registry:2`. Returns what the registry said about the pushed manifest's
/// digest; a plain push succeeds whatever it said, and only `--sign` needs a confirmed one.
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
    let layer = ImageLayer::oci_v1_gzip(built.layer.gzip, None);
    let config = OciConfig::oci_v1(built.config_bytes, None);
    // The manifest is built here from the known digests, so its digest is known before the push.
    let manifest = image_manifest(&layer, &built.layer.digest, &config, &built.config_digest);
    let pushed_digest = manifest_digest(&OciManifest::Image(manifest.clone()))?;
    // An untagged push PUTs the manifest under its own digest, which names no tag. The digest
    // goes where the tag would, as `manifest_target` does for a digest reference.
    let target = if untagged {
        Reference::with_tag(
            reference.registry().to_string(),
            reference.repository().to_string(),
            pushed_digest.clone(),
        )
    } else {
        manifest_target(&reference)
    };
    let by_digest = by_digest(&reference, &pushed_digest);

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
        let blobs = [
            (layer.data, &manifest.layers[0].digest),
            (config.data, &manifest.config.digest),
        ];
        for (data, digest) in blobs {
            let present = client
                .blob_exists(&target, digest)
                .await
                .map_err(blob_check_failure);
            crate::verbose::line(|| blob_decision(digest, &present));
            if !matches!(present, Ok(true)) {
                client
                    .push_blob(&target, data, digest)
                    .await
                    .map_err(registry_error)
                    .with_context(|| format!("pushing to {reference}"))?;
            }
        }
        let answer = client
            .push_manifest(&target, &OciManifest::Image(manifest))
            .await;
        manifest_answer(&reference, answer, &last_put, &pushed_digest)
            .with_context(|| format!("pushing to {reference}"))
    })?;
    Ok(Pushed {
        digest: digest_ref,
        by_digest,
    })
}

// Why a blob check answered neither "present" nor "absent", for the `--verbose` line.
#[derive(Debug)]
struct BlobCheckFailure {
    // Escaped and cut, with no URL in it.
    shown: String,
    // 401 or 403: the login may not pull.
    denied: bool,
}

// No URL is shown: a HEAD redirected to blob storage (S3, CloudFront, Azure SAS) carries a
// signature in its query, and oci-client puts the final URL in its errors.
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
        E::TransportError(e) if e.to_string().starts_with(TOO_MANY_REDIRECTS) => {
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
    /// `registry/repo@sha256:…` for the manifest scratchsmith PUT.
    pub by_digest: String,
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
        by_tag: reference.digest().is_none(),
        digest,
        kind,
    })
}

/// Read whether registry-served manifest bytes are an image or an index. The OCI spec makes
/// `mediaType` optional, so with none a `manifests` array marks an index. A byte-level entry
/// point for fuzzing, since the bytes are untrusted.
///
/// # Errors
///
/// Fails when `raw` is not a JSON object.
pub fn manifest_kind(raw: &[u8]) -> Result<ManifestKind> {
    let manifest: serde_json::Value =
        serde_json::from_slice(raw).context("parsing the manifest")?;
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
// single-image manifests are valid children, and the two list types are accepted only so a
// mistakenly passed index is fetched and rejected with a clear message. `resolve` (for
// `verify`) accepts an index on purpose, since an index is signed by its own digest.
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
/// list references them by digest, within the same repository). Returns the assembled
/// entries and the pushed index's by-digest reference.
///
/// # Errors
///
/// A bad reference, or a source outside the target's repository, is a usage error. Also fails with
/// no sources, when a source is itself an index, when two sources have one platform, when a pull or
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
        let pushed_digest = manifest_digest(&OciManifest::ImageIndex(index.clone()))?;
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
    let (raw, digest) = client
        .pull_manifest_raw(reference, auth, CHILD_MANIFEST_TYPES)
        .await
        .map_err(registry_error)
        .with_context(|| format!("pulling the manifest for {source}"))?;
    let (media_type, config_digest) = parse_child_manifest(&raw, source)?;
    // We already have the manifest bytes, so pull only the config blob it names — one GET
    // instead of re-fetching the manifest. Addressing it by digest (from the manifest we
    // just verified) keeps it immutable, so a tag re-pushed mid-run can't swap the platform
    // under the size/digest recorded above. Auth was primed by the pull_manifest_raw above.
    let mut config_bytes = Vec::new();
    client
        .pull_blob(reference, config_digest.as_str(), &mut config_bytes)
        .await
        .map_err(registry_error)
        .with_context(|| format!("pulling the config for {source}"))?;
    let (architecture, os, variant) = parse_child_config(&config_bytes, source)?;
    Ok(Child {
        source: source.to_string(),
        media_type,
        digest,
        size: blob_size(&raw),
        architecture,
        os,
        variant,
    })
}

/// Parse a child image's manifest bytes into `(media_type, config_digest)`. A byte-level entry
/// point for fuzzing — the manifest is whatever a registry chose to serve, so it is untrusted.
///
/// # Errors
///
/// Fails when `raw` is not JSON, is a multi-arch index, or has no `config.digest`.
pub fn parse_child_manifest(raw: &[u8], source: &str) -> Result<(String, String)> {
    let manifest: serde_json::Value = serde_json::from_slice(raw)
        .with_context(|| format!("parsing the manifest for {source}"))?;
    let media_type = manifest
        .get("mediaType")
        .and_then(|v| v.as_str())
        .unwrap_or(crate::image::OCI_MANIFEST)
        .to_string();
    if is_multi_arch_media_type(&media_type) {
        bail!(
            "source {source} is itself a multi-arch index ({}); pass the single-arch images, \
             not an index",
            // A registry-served string, matched only by a substring test above.
            shown(&media_type)
        );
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
    let config: serde_json::Value = serde_json::from_slice(bytes)
        .with_context(|| format!("parsing the config for {source}"))?;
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
// Passing one as an index child is a mistake we reject with a clear message.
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
// make an ambiguous index and usually mean a mislabeled or wrong source.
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
        Some(digest) => Reference::with_tag(
            reference.registry().to_string(),
            reference.repository().to_string(),
            digest.to_string(),
        ),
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

// The digest of the manifest bytes oci-client PUTs: `push_manifest` serializes the
// `OciManifest` with olpc-cjson's canonical formatter (oci-client 0.20.0 client/manifests.rs:457-474),
// so the same value through the same formatter is the same bytes.
fn manifest_digest(manifest: &OciManifest) -> Result<String> {
    let mut body = Vec::new();
    let mut ser =
        serde_json::Serializer::with_formatter(&mut body, olpc_cjson::CanonicalFormatter::new());
    serde::Serialize::serialize(manifest, &mut ser).context("serializing the manifest")?;
    Ok(format!("sha256:{}", image::hex(Sha256::digest(&body))))
}

/// What to do with a Docker-config credential. "No credential" resolves to a `RegistryAuth`
/// directly; an identity token, and a username and password at a token-auth registry, need a
/// network exchange first, so they're kept distinct. Split from the exchange as a pure function so every arm is unit-testable
/// without real creds or a network.
enum CredentialPlan {
    Ready(RegistryAuth),
    IdentityToken(String),
    // A username and password: which auth they become depends on the registry's challenge.
    Login(String, String),
}

// Split "no credential is configured" from "the credential lookup FAILED".
//
// Both used to collapse to `None` via `.ok()` and push ANONYMOUSLY. Against a registry that
// requires auth the user then got an opaque 401 instead of "your credential helper failed";
// against one that accepts anonymous writes, the push SUCCEEDED under an identity they did not
// choose.
//
// The split is by "is there a credential here at all", NOT by how the variant name reads -- two
// of them read as failures and are not. Each arm below says which it is and why.
//
// Pure and takes the Result directly, so every variant is unit-testable without a Docker config
// on the machine.
fn credential_or_anonymous(
    got: std::result::Result<
        docker_credential::DockerCredential,
        docker_credential::CredentialRetrievalError,
    >,
    registry: &str,
) -> Result<Option<docker_credential::DockerCredential>> {
    use docker_credential::CredentialRetrievalError as E;

    // A credential helper reports "I have no entry for this server" by EXITING NON-ZERO with
    // this exact message, not by printing nothing. That is the docker-credential-helpers
    // protocol; the native stores print it on stdout.
    const CREDENTIALS_NOT_FOUND: &str = "credentials not found in native keychain";

    match got {
        Ok(cred) => Ok(Some(cred)),
        // A helper saying "nothing here" -- NOT a broken helper, despite the variant name.
        // `creds_store` is consulted for EVERY registry (docker_credential lib.rs:143-145),
        // so without this arm no machine carrying a `credsStore` could push anonymously --
        // Docker Desktop writes one, and so does `docker login` with pass or secretservice.
        // Docker's own CLI carves out the same case by name, in
        // cli/config/credentials/native_store.go. A helper reporting not-found with a
        // NON-standard message (ecr-login, gcloud) still lands in the fatal arm below, which
        // is the safe side to err on.
        Err(E::HelperFailure { stdout, stderr, .. })
            if stdout.trim() == CREDENTIALS_NOT_FOUND || stderr.trim() == CREDENTIALS_NOT_FOUND =>
        {
            Ok(None)
        }
        // Nothing to find. `ConfigReadError` belongs here and it is NOT obvious: the crate
        // returns it both when the config cannot be OPENED (`File::open`, lib.rs:232 -- the
        // ordinary "this machine has no Docker config" case) and when it cannot be PARSED
        // (config.rs:89). So an unreadable or corrupt config also pushes anonymously in
        // silence. The missing-file case dominates by far, and classifying the variant as a
        // failure broke every anonymous push to a local registry, which is how this was
        // caught. `ConfigNotFound` is narrower: the config PATH could not be resolved.
        Err(E::NoCredentialConfigured | E::ConfigNotFound | E::ConfigReadError) => Ok(None),
        // A credential for this registry EXISTS and something about using it broke. This is
        // the set the user must hear about: it used to become an anonymous push.
        Err(
            e @ (E::HelperCommunicationError
            | E::MalformedHelperResponse
            | E::HelperFailure { .. }
            | E::CredentialDecodingError
            | E::CredentialMismatchError),
        ) => Err(anyhow::Error::new(e)).with_context(|| {
            format!(
                "looking up the credential for {registry}; fix the credential helper or the \
                 stored login, or remove the entry to push anonymously"
            )
        }),
    }
}

/// The key `docker login` stores a Docker Hub login under.
const DOCKER_HUB_LOGIN_KEY: &str = "https://index.docker.io/v1/";

// The registry names a Docker Hub reference can carry (oci-client reports `docker.io`).
fn is_docker_hub(registry: &str) -> bool {
    matches!(
        registry,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    )
}

// The stored credential for `registry`, or `None` to go anonymous.
fn lookup_credential(registry: &str) -> Result<Option<docker_credential::DockerCredential>> {
    lookup_credential_with(registry, docker_credential::get_credential)
}

// Docker CLI keeps the Hub login under `https://index.docker.io/v1/`, and the pass,
// secretservice, osxkeychain and wincred helpers match that string or its host exactly, so a
// helper asked for `docker.io` misses it (TASK-202). Ask for the CLI's key first. `docker.io`
// stays as the fallback, which still finds an `auths` or `credHelpers` entry keyed that way.
// A broken helper on the first ask is fatal, as on any other.
fn lookup_credential_with(
    registry: &str,
    get: impl Fn(
        &str,
    ) -> std::result::Result<
        docker_credential::DockerCredential,
        docker_credential::CredentialRetrievalError,
    >,
) -> Result<Option<docker_credential::DockerCredential>> {
    if is_docker_hub(registry) {
        if let Some(cred) = credential_or_anonymous(get(DOCKER_HUB_LOGIN_KEY), registry)? {
            return Ok(Some(cred));
        }
    }
    credential_or_anonymous(get(registry), registry)
}

fn plan_credential(cred: Option<docker_credential::DockerCredential>) -> CredentialPlan {
    use docker_credential::DockerCredential::{IdentityToken, UsernamePassword};
    match cred {
        // Token-auth registries (GHCR, Docker Hub) exchange these for a token at the realm
        // they name, which `resolve_auth` checks first (TASK-322).
        Some(UsernamePassword(user, pass)) => CredentialPlan::Login(user, pass),
        Some(IdentityToken(token)) => CredentialPlan::IdentityToken(token),
        // No credential is genuinely anonymous (public pull-through / local registry).
        None => CredentialPlan::Ready(RegistryAuth::Anonymous),
    }
}

/// What a token is asked for: a read (`resolve`, so `verify`) asks for pull only, a push or an
/// index push for pull and push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Pull,
    Push,
}

impl Access {
    fn scope(self, repository: &str) -> String {
        match self {
            Access::Pull => format!("repository:{repository}:pull"),
            Access::Push => format!("repository:{repository}:pull,push"),
        }
    }
}

async fn resolve_auth(
    plan: CredentialPlan,
    endpoint: &str,
    repository: &str,
    access: Access,
    http: &reqwest::Client,
) -> Result<RegistryAuth> {
    let scope = access.scope(repository);
    match plan {
        CredentialPlan::Ready(auth) => Ok(auth),
        CredentialPlan::IdentityToken(token) => {
            let access = exchange_identity_token(http, endpoint, &scope, &token).await?;
            Ok(RegistryAuth::Bearer(access))
        }
        CredentialPlan::Login(user, pass) => {
            login_with_password(http, endpoint, &scope, user, pass).await
        }
    }
}

/// Use a username and password the way the registry's challenge asks, with the realm checked
/// first (TASK-322). For a Bearer challenge the exchange runs here, at a realm `token_realm`
/// allows, with the token client, which follows no redirect, and oci-client gets the token. A
/// registry that asks for auth but not for Bearer gets the login itself, as Basic. One that
/// names no challenge gets no login: nothing asked for it. One whose probe keeps failing gets
/// none either, with a warning: it can still take requests without a login.
///
/// Never give the `RegistryAuth::Basic` from here to oci-client as it is: see `hold_basic`.
async fn login_with_password(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
    user: String,
    pass: String,
) -> Result<RegistryAuth> {
    // Text from a registry or token host in `why` is escaped where it is made, so escaping all of it
    // again would double each backslash. This keeps one line whatever a caller passes.
    let without_login = |why: &str| {
        let why = crate::display::escape_if_line_breaking(why);
        crate::stderr::line(format_args!(
            "warning: {why}; scratchsmith goes on without the stored login for {endpoint}"
        ));
        Ok(RegistryAuth::Anonymous)
    };
    let (mut url, service, late) = match auth_challenge(http, endpoint).await? {
        Challenge::Bearer {
            realm,
            service,
            late,
        } => (realm, service, late),
        Challenge::Other => return Ok(RegistryAuth::Basic(user, pass)),
        Challenge::None => {
            crate::verbose::line(|| {
                format!(
                    "{endpoint} asks for no login at /v2/, so the stored login for it is not used"
                )
            });
            return Ok(RegistryAuth::Anonymous);
        }
        Challenge::Failed(why) => return without_login(&why),
    };
    url.query_pairs_mut()
        .append_pair("service", &service)
        .append_pair("scope", scope);
    let res = http
        .get(url.clone())
        .basic_auth(&user, Some(&pass))
        .send()
        .await
        .map_err(registry_error)
        .with_context(|| format!("logging in at {}", shown(url.as_str())));
    let redirected = matches!(&res, Ok(r) if r.status().is_redirection());
    let token = match res {
        Ok(res) => read_token(res, &url, "login").await,
        Err(e) => Err(e),
    };
    match token {
        Ok(token) => Ok(RegistryAuth::Bearer(token)),
        // Through 2.7.0 oci-client ran this exchange, and went on without a login when it failed.
        // A redirect stays refused: it asks for the login at an address that nothing checked.
        Err(e) if late && !redirected => without_login(&format!("{e:#}")),
        Err(e) => Err(e),
    }
}

/// Make the auth safe to give to oci-client. Given `RegistryAuth::Basic`, it answers a Bearer
/// challenge with the login, at a realm that has the registry's own origin, or Docker Hub's token
/// server. So a registry that changes its answer after our probe would get the login sent to a
/// realm that `token_realm` never saw. A Basic login in its token cache is used as it is, for
/// requests to the registry itself, and never expires. Only a token that oci-client got without the
/// login can take its place. The cache is keyed by registry and scope, so the session must stay in
/// `reference`'s repository. A request that misses the cache finds only `Anonymous`, so no login
/// can leave by that way.
///
/// All this is how oci-client 0.20.0 works inside. On each bump, read `answer_challenge`,
/// `Client::auth` and `apply_auth_for_scopes` again. Read these too, for `follow` and
/// `registry_transport`: `targets_credential_registry`, which puts a login only on a request to the
/// registry, and `fetch_token`, the only place that marks a request `NoRedirect`.
async fn hold_basic(client: &Client, reference: &Reference, auth: RegistryAuth) -> RegistryAuth {
    let RegistryAuth::Basic(user, pass) = auth else {
        return auth;
    };
    for op in [RegistryOperation::Pull, RegistryOperation::Push] {
        let login = RegistryTokenType::Basic(user.clone(), pass.clone());
        client.tokens.insert(reference, op, login).await;
    }
    RegistryAuth::Anonymous
}

/// The token that a registry with its token server elsewhere, as GitLab has, gives without a login.
/// oci-client 0.20.0 asks only a realm that has the registry's own origin, or Docker Hub's. That
/// rule protects a login, and no credential is sent here, so any realm will do. `None` leaves the
/// token to oci-client: for Docker Hub and for a realm at the registry, where it also gets a new one
/// when the first expires, and when the registry names no realm that can be asked, or its `/v2/` gives
/// no answer. An error is a token server that gave no token. The caller must show it: oci-client then
/// says only that it does not trust the realm. A redirect of the realm is followed, as
/// `registry_transport` follows one for oci-client's own request.
async fn anonymous_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
) -> Result<Option<String>> {
    if is_docker_hub(endpoint) {
        return Ok(None);
    }
    let Ok(Probe::Answer { answer, .. }) = probe_v2(http, endpoint).await else {
        return Ok(None);
    };
    let found = bearer_challenges(&answer);
    let Some(challenge) = first_with_realm(&found) else {
        return Ok(None);
    };
    let realm = extract_challenge_param(challenge, "realm");
    let Some(mut url) = realm.and_then(|r| reqwest::Url::parse(&r).ok()) else {
        return Ok(None);
    };
    let registry = format!("{}://{endpoint}", registry_scheme(endpoint));
    if reqwest::Url::parse(&registry).is_ok_and(|r| r.origin() == url.origin()) {
        return Ok(None);
    }
    if let Some(service) = extract_challenge_param(challenge, "service") {
        url.query_pairs_mut().append_pair("service", &service);
    }
    url.query_pairs_mut().append_pair("scope", scope);
    let asked = shown(shown_url(&url).as_str());
    let request = http.get(url).build().map_err(with_shown_url);
    let res = match request {
        Ok(request) => follow(http, request).await,
        Err(e) => Err(e.into()),
    };
    let res = res
        .map_err(|e| registry_error(anyhow::Error::from_boxed(e)))
        .with_context(|| format!("asking {asked} for an anonymous token"))?;
    let url = res.url().clone();
    if res.status().is_redirection() {
        bail!(
            "the token endpoint {} answered with a redirect ({}) that scratchsmith cannot follow",
            shown(url.as_str()),
            res.status()
        );
    }
    read_token(res, &url, "anonymous login").await.map(Some)
}

/// What a registry's answer to `/v2/` asks for.
enum Challenge {
    /// A token from this realm, which `token_realm` allows, for this service. `late` when the
    /// first answer was a redirect or a failure, so that a later one named the realm.
    Bearer {
        realm: reqwest::Url,
        service: String,
        late: bool,
    },
    /// Auth, but no Bearer challenge that we can read: in practice Basic.
    Other,
    /// Nothing: the answer has no `WWW-Authenticate` header, and is no failure.
    None,
    /// Not known: every probe failed, the last one for this reason, escaped for display.
    Failed(String),
}

// The waits before each probe of `/v2/`. A failed probe says nothing about the login, so a short
// outage must not turn into a push without it. An answer can ask for a longer wait.
const PROBE_WAITS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

// The longest wait that a `Retry-After` header gets. The registry chooses its value.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(10);

// The auth challenge that `/v2/` answers with, its realm checked by `token_realm`. Both logins use
// it, so both see every challenge and the same checks (TASK-468). A failed probe is repeated if
// that can help, and each repeat gets every check. A registry that cannot be reached at the first
// try is an error.
async fn auth_challenge(http: &reqwest::Client, endpoint: &str) -> Result<Challenge> {
    let mut why = String::new();
    let mut answered = None;
    let mut asked = Duration::ZERO;
    for (n, wait) in PROBE_WAITS.into_iter().enumerate() {
        tokio::time::sleep(wait.max(asked)).await;
        let failed = match probe_v2(http, endpoint).await {
            Ok(Probe::Answer {
                answer,
                redirected,
                plain_hop,
            }) => {
                answered = Some((answer, plain_hop, redirected || n > 0));
                break;
            }
            Err(failed) if n == 0 => return Err(anyhow::Error::msg(failed.why)),
            Ok(Probe::Failed(failed)) | Err(failed) => failed,
        };
        why = failed.why;
        let Some(after) = failed.again else { break };
        asked = after.min(RETRY_AFTER_MAX);
    }
    let Some((probe, plain_hop, late)) = answered else {
        return Ok(Challenge::Failed(why));
    };
    let found = bearer_challenges(&probe);
    let Some(challenge) = first_with_realm(&found) else {
        let asks = probe
            .headers()
            .contains_key(reqwest::header::WWW_AUTHENTICATE);
        return Ok(if asks {
            Challenge::Other
        } else {
            Challenge::None
        });
    };
    // Anyone on the path of a plain http answer could name an https realm of their own.
    if let Some(hop) = plain_hop {
        anyhow::bail!(
            "{endpoint} redirects its auth challenge to {}, which is not https; scratchsmith \
             exchanges a registry login or identity token only where an https answer asks for it",
            shown(hop.as_str())
        );
    }
    let realm = extract_challenge_param(challenge, "realm").with_context(|| {
        format!(
            "no realm in the auth challenge from {endpoint}: \"{}\"",
            shown(challenge)
        )
    })?;
    let realm = token_realm(&realm, endpoint)?;
    let service =
        extract_challenge_param(challenge, "service").unwrap_or_else(|| endpoint.to_string());
    Ok(Challenge::Bearer {
        realm,
        service,
        late,
    })
}

// The Bearer challenge of each `WWW-Authenticate` line that has one.
fn bearer_challenges(answer: &reqwest::Response) -> Vec<&str> {
    answer
        .headers()
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .filter_map(bearer_in)
        .collect()
}

// One probe of `/v2/`, after its redirects.
enum Probe {
    // The last answer, whether a redirect led to it, and the first redirect target that
    // `may_get_login` refuses.
    Answer {
        answer: reqwest::Response,
        redirected: bool,
        plain_hop: Option<reqwest::Url>,
    },
    // No challenge, but a 429 or 5xx, or a redirect target that gave no answer.
    Failed(FailedProbe),
}

struct FailedProbe {
    // Escaped for display.
    why: String,
    // Whether to probe again, after this wait or a longer one.
    again: Option<Duration>,
}

// Whether a request that got no answer is worth another try. An address that reqwest cannot ask
// and a certificate that is not trusted stay as they are. No crate here names the rustls type, so
// the certificate is known by its text.
fn can_pass(e: &reqwest::Error) -> bool {
    let untrusted = std::iter::successors(std::error::Error::source(e), |e| e.source())
        .any(|e| e.to_string().contains("invalid peer certificate"));
    !e.is_builder() && !untrusted
}

// Ask `/v2/` for the auth challenge, with no login. A registry can redirect `/v2/` to the
// address that holds its challenge, so the redirects are followed, by hand because the token
// client follows none. An answer that already has a challenge is the last one. So is a redirect
// with no `Location` that parses. An error when the registry itself gives no answer.
async fn probe_v2(
    http: &reqwest::Client,
    endpoint: &str,
) -> std::result::Result<Probe, FailedProbe> {
    let no_answer = |what: String, e: reqwest::Error| FailedProbe {
        again: can_pass(&e).then_some(Duration::ZERO),
        why: format!("{what}: {}", registry_error(with_shown_url(e))),
    };
    let v2 = format!("{}://{endpoint}/v2/", registry_scheme(endpoint));
    let mut answer = http
        .get(&v2)
        .send()
        .await
        .map_err(|e| no_answer(format!("probing {v2} for an auth challenge"), e))?;
    let (mut redirected, mut plain_hop) = (false, None);
    for _ in 0..REDIRECTS {
        let headers = answer.headers();
        // The statuses that reqwest follows.
        if !matches!(answer.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            || headers.contains_key(reqwest::header::WWW_AUTHENTICATE)
        {
            break;
        }
        let Some(next) = headers
            .get(reqwest::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .and_then(|l| answer.url().join(l).ok())
        else {
            break;
        };
        let followed = match http.get(next.clone()).send().await {
            Ok(followed) => followed,
            Err(e) => {
                return Ok(Probe::Failed(no_answer(
                    format!("{endpoint} redirects {v2} to an address that gives no answer"),
                    e,
                )));
            }
        };
        redirected = true;
        if plain_hop.is_none() && !may_get_login(&next, endpoint) {
            plain_hop = Some(next);
        }
        answer = followed;
    }
    let status = answer.status();
    let asks = answer
        .headers()
        .contains_key(reqwest::header::WWW_AUTHENTICATE);
    if !asks && (status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS) {
        // In seconds. The other form, a date, is not read.
        let after = answer
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.trim().parse().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        return Ok(Probe::Failed(FailedProbe {
            why: format!(
                "{} answered {status} and named no login challenge",
                shown(answer.url().as_str())
            ),
            again: Some(after),
        }));
    }
    Ok(Probe::Answer {
        answer,
        redirected,
        plain_hop,
    })
}

/// The Bearer challenge in one `WWW-Authenticate` line, from its scheme to the next challenge.
/// One line can hold several (RFC 7235), as in `Basic realm="x", Bearer realm="y"`, and the
/// realm must come from the Bearer one. A comma-separated item starts a challenge when its first
/// token is not followed by `=`. A comma inside a quoted string separates nothing.
///
/// The line comes from the registry, so it is untrusted: this never panics. `None` when the line
/// holds no Bearer challenge; a Bearer challenge with no readable realm is returned, so the login
/// fails closed with "no realm".
///
/// Invariant: where oci-client's http-auth parser finds a Bearer challenge with a realm, this finds
/// a Bearer challenge, and `extract_challenge_param` reads the same realm from it. The
/// `bearer_realm` fuzz target checks both. Where it misses one, a password login goes to the
/// registry as Basic auth, with no token exchange. Through 2.7.0, oci-client then sent it to that
/// realm with no https check. Like oci-client, it prefers the first Bearer challenge with a realm.
#[must_use]
pub fn bearer_in(line: &str) -> Option<&str> {
    // Where each challenge starts, and whether it is Bearer.
    let mut starts = Vec::new();
    let (mut item, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in line.char_indices().chain([(line.len(), ',')]) {
        if quoted && i < line.len() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => {
                let text = line[item..i].trim_start();
                let name = text
                    .split(|c: char| c.is_whitespace() || c == '=')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() && !text[name.len()..].trim_start().starts_with('=') {
                    starts.push((i - text.len(), name.eq_ignore_ascii_case("bearer")));
                }
                item = i + 1;
            }
            _ => {}
        }
    }
    let bearers: Vec<&str> = (0..starts.len())
        .filter(|&n| starts[n].1)
        .map(|n| {
            let end = starts.get(n + 1).map_or(line.len(), |&(at, _)| at);
            line[starts[n].0..end].trim_end_matches(|c: char| c == ',' || c.is_whitespace())
        })
        .collect();
    first_with_realm(&bearers)
}

// The first challenge that names a realm, else the first, whose error then says it has none.
fn first_with_realm<'a>(challenges: &[&'a str]) -> Option<&'a str> {
    challenges
        .iter()
        .find(|c| extract_challenge_param(c, "realm").is_some())
        .or(challenges.first())
        .copied()
}

/// Exchange a Docker identity token (an OAuth 2.0 refresh token) for a short-lived bearer
/// access token, per the Docker token-auth spec. oci-client only knows how to obtain a token
/// from Basic creds, so we run the `grant_type=refresh_token` POST ourselves and hand the
/// result back as `RegistryAuth::Bearer`. Two steps: read the Bearer challenge from `/v2/`
/// to find the realm (`auth_challenge`), then POST the grant.
async fn exchange_identity_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
    refresh_token: &str,
) -> Result<String> {
    // 1. Discover the token realm from the registry's Bearer challenge.
    let (realm, service) = match auth_challenge(http, endpoint).await? {
        Challenge::Bearer { realm, service, .. } => (realm, service),
        Challenge::Failed(why) => bail!("{why}; cannot exchange the identity token"),
        Challenge::Other | Challenge::None => {
            bail!("{endpoint} presented no Bearer challenge; cannot exchange the identity token")
        }
    };

    // 2. Run the refresh-token grant and pull the access token out of the response.
    let params = [
        ("grant_type", "refresh_token"),
        ("service", service.as_str()),
        ("scope", scope),
        ("client_id", "scratchsmith"),
        ("refresh_token", refresh_token),
    ];
    let res = http
        .post(realm.clone())
        .form(&params)
        .send()
        .await
        .map_err(registry_error)
        .with_context(|| format!("exchanging the identity token at {}", shown(realm.as_str())))?;
    read_token(res, &realm, "identity-token exchange").await
}

// The token from a token endpoint's answer to a request sent to `url`. `what` names the
// exchange in an error.
async fn read_token(res: reqwest::Response, url: &reqwest::Url, what: &str) -> Result<String> {
    let status = res.status();
    // The token client follows no redirect, so the credential is never sent on to a host the
    // challenge did not name. A redirect is refused, not followed by hand. A client that did
    // follow one has already resent the credential, and its answer is not used either.
    let bare = |url: &reqwest::Url| {
        let mut url = url.clone();
        // reqwest sends user info as a header, not in the URL.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url
    };
    if status.is_redirection() || bare(res.url()) != bare(url) {
        anyhow::bail!(
            "the token endpoint {} answered with a redirect ({status}); scratchsmith does not \
             send a registry credential on to another address",
            shown(url.as_str())
        );
    }
    let at = shown(url.as_str());
    // A body that cannot be READ is not an empty body. `unwrap_or_default()` turned a
    // connection reset mid-response into "", which then surfaced as a token-decoding error
    // that named the wrong cause. The status rides along in the context, so a non-success
    // exchange still reports it even when the body is unreadable.
    if !status.is_success() {
        // More than `shown` keeps, because it cuts the text only after the URLs in it.
        let (body, _) = read_capped(res, TOKEN_BODY_LIMIT)
            .await
            .with_context(|| format!("reading the {what} response from {at} ({status})"))?;
        let body = String::from_utf8_lossy(&body);
        anyhow::bail!("{what} at {at} failed ({status}): {}", shown(&body));
    }
    let (body, cut) = read_capped(res, TOKEN_BODY_LIMIT)
        .await
        .with_context(|| format!("reading the {what} response from {at} ({status})"))?;
    if cut {
        anyhow::bail!("the token response from {at} is larger than {TOKEN_BODY_LIMIT} bytes");
    }
    select_token(&body, &at)
}

// The most of a token response that is read. A token is a few KiB; this only stops a host
// that streams without end from filling memory.
const TOKEN_BODY_LIMIT: usize = 1 << 20;
const NO_TOKEN: &str = "the answer of the token server holds no token";

// The most that an error shows of one text from a registry or token host.
const REGISTRY_TEXT_SHOWN: usize = 1024;

// An error of oci-client or reqwest, for the chain. Its text can quote the registry's own
// answer or a URL, so all of it goes through `shown` before it joins the chain (TASK-353).
fn registry_error(err: impl Into<anyhow::Error>) -> anyhow::Error {
    let err = err.into();
    let text = match err.downcast_ref() {
        // It displays as `Generic error: Some("...")`.
        Some(OciDistributionError::GenericError(Some(text))) => text.clone(),
        // Its text can quote the answer, which can be a token.
        Some(OciDistributionError::RegistryTokenDecodeError(_)) => NO_TOKEN.to_string(),
        _ => format!("{err:#}"),
    };
    anyhow::Error::msg(shown(&text))
}

/// Text that a registry or token host can choose, for an error or a warning: with no URL secret,
/// cut to 1 KiB and escaped. Text that went through it must not do so again, which would double
/// each backslash. Public for the `registry_text` fuzz target.
#[must_use]
pub fn shown(text: &str) -> String {
    let text = without_queries(&without_url_secrets(text));
    let mut end = text.len().min(REGISTRY_TEXT_SHOWN);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let shown = crate::display::escape_for_display(&text[..end]);
    match text.len() - end {
        0 => shown,
        cut => format!("{shown}…(+{cut} bytes)"),
    }
}

// `text` with the user info, the query and the fragment cut out of each URL in it. A redirect or an
// upload `Location` can name a signed storage URL, whose query lets anyone use it. No serialized URL
// holds whitespace, `<` or `>`, so those end one. A `"` can stand in its host, but not in its user
// info or after its `?`, so only there it ends the part to cut. A query can hold `,` and `;`, so in
// `url=https://h/?a=b,code=1` all after the `?` goes. JSON can write each `/` as `\/`.
fn without_url_secrets(text: &str) -> String {
    let text = text.replace(r"\/", "/");
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(ends_url) {
        let mut rest = word;
        while let Some(at) = rest.find("://") {
            let (before, url) = rest.split_at(at + 3);
            out.push_str(before);
            let authority = &url[..url.find(['/', '?', '#', '"']).unwrap_or(url.len())];
            rest = &url[authority.rfind('@').map_or(0, |user| user + 1)..];
            let next = rest.find("://").unwrap_or(rest.len());
            if let Some(query) = rest[..next].find(['?', '#']) {
                out.push_str(&rest[..query]);
                rest = &rest[query..];
                let cut = &rest[..rest.find('"').unwrap_or(rest.len())];
                rest = &rest[cut.trim_end_matches(closes_url).len()..];
            }
        }
        out.push_str(rest);
    }
    out
}

fn ends_url(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>')
}

// What closes a URL in the text stays, such as the `)` of reqwest's `for url (...)`.
fn closes_url(c: char) -> bool {
    ends_url(c) || matches!(c, ')' | ']' | '}' | ',' | ';' | ':' | '.')
}

// `text` without the query of an address that does not show itself by `://`: one with no scheme, or a
// percent-encoded one. A `?` starts one if a `=` follows it in the same word, as in each signed address.
// So the `?` of a question, of most regular expressions or of a lost letter (`N?o`) stays.
fn without_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(|c| ends_url(c) || c == '"') {
        let is = |at: usize, plain, hex| stands_for(&word[at..], plain, hex);
        let mut places = word.char_indices().map(|(at, _)| at);
        // The last `=` once per word: a host can send a word of 1 MiB that is all `?`.
        let equals = places.clone().rfind(|&at| is(at, '=', "3d")).unwrap_or(0);
        let query = places.find(|&at| at >= equals || is(at, '?', "3f"));
        let query = query.filter(|&at| at < equals).unwrap_or(word.len());
        let (kept, query) = word.split_at(query);
        out.push_str(kept);
        out.push_str(&query[query.trim_end_matches(|c| closes_url(c) || c == '"').len()..]);
    }
    out
}

// Whether `text` starts with `plain`, or with its code `hex`: `%3F`, `%253F` in an address that was
// encoded twice, or `\u003f` in JSON.
fn stands_for(text: &str, plain: char, hex: &str) -> bool {
    let percent = text.strip_prefix('%').map(|c| c.trim_start_matches("25"));
    let code = percent.or(text.strip_prefix(r"\u00"));
    text.starts_with(plain)
        || code
            .and_then(|c| c.get(..2))
            .is_some_and(|c| c.eq_ignore_ascii_case(hex))
}

// Read at most `limit` bytes of the body, and whether there was more.
async fn read_capped(mut res: reqwest::Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        let room = limit - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

// The realm a login or refresh token may be sent to. The registry names it in its challenge, so
// it is untrusted, and `may_get_login` must allow it.
fn token_realm(realm: &str, endpoint: &str) -> Result<reqwest::Url> {
    // The whole text is one address, also where it does not read as a URL in running text.
    let bare = |address: &str| shown(address.split(['?', '#']).next().unwrap_or_default());
    let url = reqwest::Url::parse(realm).with_context(|| {
        format!(
            "the auth challenge from {endpoint} names a realm that is not a URL: \"{}\"",
            bare(realm)
        )
    })?;
    if !may_get_login(&url, endpoint) {
        anyhow::bail!(
            "the auth challenge from {endpoint} names the realm \"{}\", which is not https; \
             scratchsmith sends a registry login or identity token only over https",
            bare(url.as_str())
        );
    }
    Ok(url)
}

// Whether `url` is one the login for `endpoint` may go to: only https, so the login never crosses
// the network in the clear. Plain http only for a loopback address and a local registry, which
// already speaks http (`registry_scheme`) and never leaves the host.
fn may_get_login(url: &reqwest::Url, endpoint: &str) -> bool {
    let loopback = url.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    match url.scheme() {
        "https" => true,
        "http" => loopback && registry_scheme(endpoint) == "http",
        _ => false,
    }
}

/// Pick the usable token from a token-endpoint response body. A byte-level entry point for
/// fuzzing — the body comes from a third-party token host, so it is untrusted.
///
/// # Errors
///
/// Fails when `body` is not a JSON token response, or its tokens are all missing or empty.
pub fn select_token(body: &[u8], realm: &str) -> Result<String> {
    let parsed: TokenResponse = serde_json::from_slice(body)
        .map_err(|e| {
            // An error about the data quotes a value of it, which can be a token. The type that
            // it expected comes after the value, and is our own text. A repeated key names none.
            if e.is_data() {
                let text = e.to_string();
                let expected = text.rsplit_once(", expected ").map(|(_, t)| t);
                let expected = expected.map(|t| format!(": expected {t}"));
                anyhow::anyhow!("{NO_TOKEN}{}", expected.unwrap_or_default())
            } else {
                anyhow::Error::new(e)
            }
        })
        .with_context(|| format!("decoding the token response from {realm}"))?;
    // Prefer a non-empty `access_token`, else a non-empty `token` — filter each candidate
    // before the fallback so an empty `access_token` can't mask a usable `token`.
    let non_empty = |t: String| Some(t).filter(|t| !t.is_empty());
    parsed
        .access_token
        .and_then(non_empty)
        .or_else(|| parsed.token.and_then(non_empty))
        .with_context(|| format!("token endpoint {realm} returned no access_token"))
}

// The registry token endpoint answers with `token` and/or the OAuth2-standard `access_token`;
// accept either (Docker Hub uses `token`, most others `access_token`).
#[derive(serde::Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// One parameter of a challenge such as `Bearer realm="…",service=…`, read as RFC 7235
/// auth-params the way http-auth reads them for oci-client: the key in any case, spaces around
/// `=`, a token or a quoted string with its escapes undone, so a comma or a `key="` inside a
/// quoted value is only text. Like oci-client, a repeated key gives its last value.
///
/// The challenge comes from the registry, so it is untrusted: this never panics. A parameter that
/// does not parse gives nothing, and the read goes on after the next comma, space or tab outside
/// a quoted string. A stray character or quoted string where a key belongs is stepped over, and
/// an unterminated quote ends the read. So a malformed parameter hides the text up to that
/// separator, including a `realm=` joined to it. `None` when no value for `key` can be read.
pub fn extract_challenge_param(challenge: &str, key: &str) -> Option<String> {
    fn tchar(c: char) -> bool {
        c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
    }
    fn ows(s: &str) -> &str {
        s.trim_start_matches([' ', '\t'])
    }
    // Passes `each` the characters of a quoted string with its escapes undone, and returns the
    // text after its closing quote. `s` starts after the opening quote.
    fn quoted(s: &str, mut each: impl FnMut(char)) -> Option<&str> {
        let mut chars = s.char_indices();
        loop {
            match chars.next()? {
                (i, '"') => return Some(&s[i + 1..]),
                (_, '\\') => each(chars.next()?.1),
                (_, c) => each(c),
            }
        }
    }
    // The `key=value` at the start of `rest`: its key, its value, and the text after it.
    // A token value must end at a space, a tab, a comma or the end, or it was cut short.
    fn param(rest: &str) -> Option<(&str, String, &str)> {
        let name = &rest[..rest.find(|c| !tchar(c)).unwrap_or(rest.len())];
        let after = ows(ows(&rest[name.len()..]).strip_prefix('=')?);
        let (value, tail) = if let Some(q) = after.strip_prefix('"') {
            let mut value = String::new();
            let tail = quoted(q, |c| value.push(c))?;
            (value, tail)
        } else {
            let (value, tail) = after.split_at(after.find(|c| !tchar(c)).unwrap_or(after.len()));
            if value.is_empty() || !(tail.is_empty() || tail.starts_with([' ', '\t', ','])) {
                return None;
            }
            (value.to_string(), tail)
        };
        Some((name, value, tail))
    }
    // Past the next comma, space or tab outside a quoted string.
    fn resync(rest: &str) -> &str {
        let (mut in_quotes, mut escaped) = (false, false);
        for (i, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                ',' | ' ' | '\t' if !in_quotes => return &rest[i + 1..],
                _ => {}
            }
        }
        ""
    }
    let mut rest = challenge.trim_start().trim_start_matches(tchar);
    let mut found = None;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        let Some(first) = rest.chars().next() else {
            return found;
        };
        rest = if !tchar(first) {
            // Not a key: step over the character, or over the whole quoted string it opens.
            match rest.strip_prefix('"') {
                Some(q) => quoted(q, |_| {}).unwrap_or(""),
                None => &rest[first.len_utf8()..],
            }
        } else if let Some((name, value, tail)) = param(rest) {
            if name.eq_ignore_ascii_case(key) {
                found = Some(value);
            }
            tail
        } else {
            resync(rest)
        };
    }
}

// `http` for a localhost registry (matching Docker's insecure-localhost default), `https`
// otherwise — the string form of `registry_protocol`, for the URLs we build by hand.
fn registry_scheme(registry: &str) -> &'static str {
    if is_local_registry(registry) {
        "http"
    } else {
        "https"
    }
}

// How long a connect to a registry or token host may take. oci-client and reqwest set none by
// default, so a host that never answers blocked `--push` and `index` with no output.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

// How long the token host may go quiet while it answers. Only the token exchange gets a read
// timeout: reqwest counts upload time against it, and oci-client can send a whole layer in one
// request, so on the registry client it would cut off a slow upload.
const TOKEN_READ_TIMEOUT: Duration = Duration::from_secs(60);

// The client under oci-client. It follows no redirect: `follow` does.
fn registry_client(connect: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(connect)
        .redirect(reqwest::redirect::Policy::none())
}

// The plain client for the token exchanges, with its limits.
// It follows no redirect: one would resend the refresh token to whatever address it names.
fn token_client(connect: Duration, read: Duration) -> reqwest::ClientBuilder {
    registry_client(connect).read_timeout(read)
}

/// What one registry command works with: the registry client, a runtime to drive it, and the
/// auth to use, which is not asked for until `auth` is awaited inside `rt`. With it comes whether
/// `client` holds a Basic login (`hold_basic`).
struct Session {
    client: Client,
    rt: tokio::runtime::Runtime,
    auth: futures_util::future::LocalBoxFuture<'static, Result<(RegistryAuth, bool)>>,
    last_put: LastPut,
}

/// Open the session for `reference`, with a token asked for `access`. The credential lookup comes
/// first, so a broken helper is the error a user sees.
fn open_session(reference: &Reference, access: Access) -> Result<Session> {
    // `registry()` is the Docker-config key (e.g. `docker.io`); `resolve_registry()` is the
    // real endpoint we talk HTTP to (e.g. `index.docker.io`). Look creds up by the
    // former, exchange/probe against the latter.
    let plan = plan_credential(lookup_credential(reference.registry())?);
    let endpoint = reference.resolve_registry().to_string();
    let repository = reference.repository().to_string();
    let Clients {
        registry: client,
        http,
        last_put,
    } = registry_clients(&endpoint)?;
    // oci-client is async; one scoped current-thread runtime per command, rather than making
    // the whole CLI async.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("tokio runtime for the registry")?;
    let (held, reference) = (client.clone(), reference.clone());
    let auth = futures_util::FutureExt::boxed_local(async move {
        let mut auth = resolve_auth(plan, &endpoint, &repository, access, &http).await?;
        if matches!(auth, RegistryAuth::Anonymous) {
            let scope = access.scope(&repository);
            match anonymous_token(&http, &endpoint, &scope).await {
                Ok(Some(token)) => auth = RegistryAuth::Bearer(token),
                Ok(None) => {}
                // Not fatal: the registry can still take requests without a token.
                Err(e) => {
                    let why = format!("{e:#}");
                    let why = crate::display::escape_if_line_breaking(&why);
                    crate::stderr::line(format_args!(
                        "warning: {why}; scratchsmith goes on without a token for {endpoint}"
                    ));
                }
            }
        }
        if let RegistryAuth::Bearer(token) = &auth {
            // oci-client refuses it too, with an error that does not say what is wrong.
            if reqwest::header::HeaderValue::from_str(token).is_err() {
                bail!(
                    "the token server of {endpoint} sent a token that no HTTP header can hold, \
                     such as one with a control character"
                );
            }
        }
        let holds_login = matches!(auth, RegistryAuth::Basic(..));
        Ok((hold_basic(&held, &reference, auth).await, holds_login))
    });
    Ok(Session {
        client,
        rt,
        auth,
        last_put,
    })
}

// The most redirects of one request, also of the `/v2/` probe. reqwest's own limit is the same.
const REDIRECTS: usize = 10;
// How the error for more starts. The rest names a host with no path or query, so it can be shown.
const TOO_MANY_REDIRECTS: &str = "too many redirects, the last from ";

/// `url` as an error may show it. The query of a redirect target can hold a signature that opens
/// the blob. In a URL without `://`, `shown` cuts only the query, and the server can choose such a
/// URL.
fn shown_url(url: &reqwest::Url) -> reqwest::Url {
    let mut url = url.clone();
    // These fail only for a URL that can hold no user info.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn with_shown_url(mut e: reqwest::Error) -> reqwest::Error {
    if let Some(url) = e.url_mut() {
        *url = shown_url(url);
    }
    e
}

/// Send `request` with a client that follows no redirect, and follow its redirects here, as
/// `redirected` says. A redirect that cannot be followed is the answer: one with no `Location` that
/// parses, or for a streamed body, which scratchsmith never sends.
async fn follow(
    client: &reqwest::Client,
    mut request: reqwest::Request,
) -> std::result::Result<reqwest::Response, BoxError> {
    let home = request.url().clone();
    let mut followed = 0;
    loop {
        let again = request.try_clone();
        let answer = client.execute(request).await.map_err(with_shown_url)?;
        let status = answer.status().as_u16();
        let to = answer
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|l| std::str::from_utf8(l.as_bytes()).ok())
            .and_then(|l| answer.url().join(l).ok());
        let (301 | 302 | 303 | 307 | 308, Some(to), Some(again)) = (status, to, again) else {
            return Ok(answer);
        };
        if followed == REDIRECTS {
            let last = answer.url().origin().ascii_serialization();
            return Err(format!("{TOO_MANY_REDIRECTS}{last}").into());
        }
        followed += 1;
        request = redirected(again, status, to, &home);
    }
}

/// The next request after `request` got a redirect with `status` to `to`, by reqwest's rules for the
/// method and the body. The login goes only to the origin of `home`, the first request: a redirect
/// to another scheme, host or port drops it for good, even if a later one leads back, because the
/// other server chose that address. reqwest compares only neighbors, so its own redirects bring the
/// login back on the second hop at the other address.
fn redirected(
    mut request: reqwest::Request,
    status: u16,
    to: reqwest::Url,
    home: &reqwest::Url,
) -> reqwest::Request {
    use reqwest::{header, Method};
    let post = request.method() == Method::POST;
    if status == 303 || (post && matches!(status, 301 | 302)) {
        if request.method() != Method::HEAD {
            *request.method_mut() = Method::GET;
        }
        *request.body_mut() = None;
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
            header::TRANSFER_ENCODING,
        ] {
            request.headers_mut().remove(name);
        }
    }
    if to.origin() != home.origin() {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    *request.url_mut() = to;
    request
}

/// The transport of oci-client over `client`, which follows no redirect. `follow` does that.
/// oci-client marks its token requests `NoRedirect` to protect a login. One with no login is
/// followed, because an anonymous token endpoint can redirect.
///
/// `EffectiveUrl` is what oci-client needs to answer a 401 of the registry. The answer to a PUT goes
/// to `last_put`, and oci-client gets no digest from it: it fails a push whose digest header is wrong
/// or unknown to it, but the registry has the manifest by then, so scratchsmith compares it.
async fn registry_transport(
    client: reqwest::Client,
    last_put: LastPut,
    request: transport::Request,
) -> std::result::Result<transport::Response, BoxError> {
    let stay = request.extensions().get::<NoRedirect>().is_some()
        && request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION);
    let put = request.method() == reqwest::Method::PUT;
    let request = reqwest::Request::try_from(request)?;
    let answer = if stay {
        client.execute(request).await?
    } else {
        follow(&client, request).await?
    };
    let url = answer.url().as_str().parse();
    let mut answer = http::Response::from(answer).map(transport::Body::wrap);
    if let Ok(url) = url {
        answer.extensions_mut().insert(EffectiveUrl(url));
    }
    if put {
        let headers = answer.headers_mut();
        *last_put.lock().unwrap_or_else(PoisonError::into_inner) = headers.clone();
        headers.remove(CONTENT_DIGEST);
    }
    Ok(answer)
}

/// The two HTTP clients a registry command uses: oci-client for the registry protocol, and a
/// plain one for the token exchanges that scratchsmith makes itself: for an identity token, for a
/// password, and for no login at a token server on another host.
struct Clients {
    registry: Client,
    http: reqwest::Client,
    last_put: LastPut,
}

/// Build both clients for `endpoint`, reporting a failure instead of dying on it.
///
/// NOT `Client::new`: its redirects can send the login to another address (`follow`), and it
/// PANICS on a host with no CA certificate store, which is most minimal containers and every
/// `FROM scratch` image. With a transport of our own, oci-client ignores the TLS, proxy and timeout
/// fields of `ClientConfig`, so they are set on the client under it.
///
/// The system trust store comes first, so a corporate CA and `SSL_CERT_FILE` keep working and
/// a host that has a store sees no change. Only when that store cannot be used do the clients
/// fall back to the Mozilla roots compiled into the binary.
fn registry_clients(endpoint: &str) -> Result<Clients> {
    // `roots`: the only roots to trust, or none for the system's store.
    let build = |roots: &[&[u8]]| -> Result<Clients> {
        let mut http = token_client(CONNECT_TIMEOUT, TOKEN_READ_TIMEOUT);
        let mut registry = registry_client(CONNECT_TIMEOUT);
        if !roots.is_empty() {
            let certs = roots
                .iter()
                .map(|der| reqwest::Certificate::from_der(der))
                .collect::<reqwest::Result<Vec<_>>>()?;
            http = http.tls_certs_only(certs.clone());
            registry = registry.tls_certs_only(certs);
        }
        let registry = registry.build()?;
        let last_put = LastPut::default();
        let kept = last_put.clone();
        let config = ClientConfig {
            protocol: registry_protocol(endpoint),
            ..Default::default()
        };
        Ok(Clients {
            registry: Client::new_with_transport(
                config,
                tower::service_fn(move |request| {
                    registry_transport(registry.clone(), kept.clone(), request)
                }),
            ),
            http: http.build()?,
            last_put,
        })
    };
    let system = match build(&[]) {
        Ok(clients) => return Ok(clients),
        Err(e) => e,
    };

    // Fail closed when the user chose the store. SSL_CERT_FILE or SSL_CERT_DIR is an explicit
    // trust decision, often a narrower one (a single corporate CA). Widening it to Mozilla's
    // whole set because the path is wrong or the file is empty would be the opposite of what
    // they asked for, so the bundled roots are only for a host that configured nothing.
    if let Some(var) = explicit_trust_store(|v| std::env::var_os(v).is_some()) {
        return Err(system).with_context(|| {
            format!(
                "building the registry client for {endpoint}; {var} is set, so scratchsmith \
                 does not fall back to its bundled CA roots. Fix what it points at, or unset it"
            )
        });
    }

    let roots: Vec<&[u8]> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(AsRef::as_ref)
        .collect();
    let clients = build(&roots).with_context(|| {
        format!(
            "building the registry client for {endpoint} with the bundled CA roots, after the \
             system trust store failed ({system:#}). Install ca-certificates or set SSL_CERT_FILE"
        )
    })?;
    // A supply-chain tool must not change whom it trusts in silence.
    crate::stderr::line(format_args!(
        "warning: the system CA trust store could not be used ({system:#}), so TLS uses the \
         Mozilla root certificates bundled with scratchsmith. Set SSL_CERT_FILE to use your own."
    ));
    Ok(clients)
}

// The variable that names the user's own trust store, if one is set. `is_set` is a parameter
// so the rule is testable without touching the process environment.
pub(crate) fn explicit_trust_store(is_set: impl Fn(&str) -> bool) -> Option<&'static str> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR"]
        .into_iter()
        .find(|var| is_set(var))
}

// Plain-HTTP for a localhost registry (matching Docker's insecure-localhost default),
// HTTPS otherwise.
fn registry_protocol(registry: &str) -> ClientProtocol {
    if is_local_registry(registry) {
        ClientProtocol::HttpsExcept(vec![registry.to_string()])
    } else {
        ClientProtocol::Https
    }
}

// Is this registry a localhost one? Handles `host[:port]` and bracketed IPv6
// (`[::1]:5000`); the colons inside a bare IPv6 address mean we can't just split on ':'.
fn is_local_registry(registry: &str) -> bool {
    let host = registry
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next()) // [::1]:5000 -> ::1
        .or_else(|| registry.rsplit_once(':').map(|(h, _)| h)) // host:port -> host
        .unwrap_or(registry);
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
