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
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // TASK-427 (criterion 2): a registry error cut at REGISTRY_TEXT_SHOWN inside a multi-byte
    // character ends before that character.
    #[test]
    fn a_registry_error_cuts_before_a_character_across_the_limit() {
        let text = format!("{}日 and more", "a".repeat(REGISTRY_TEXT_SHOWN - 1));
        let cut = text.len() - (REGISTRY_TEXT_SHOWN - 1);
        assert_eq!(
            registry_error(anyhow::anyhow!("{text}")).to_string(),
            format!("{}…(+{cut} bytes)", "a".repeat(REGISTRY_TEXT_SHOWN - 1))
        );
    }

    // TASK-815. A signed storage URL lets anyone use it, so no text shows more than its address.
    #[test]
    fn registry_text_shows_no_query_fragment_or_user_info_of_a_url() {
        for (text, want) in [
            // The forms of oci-client, reqwest and a JSON or XML answer.
            (
                "Server error: url https://s3/b?X-Sig=SEC,RET&a=b, code: 403, message: no",
                "Server error: url https://s3/b, code: 403, message: no",
            ),
            (
                "error sending request for url (https://s3/b?sig=SEC(RET): refused",
                "error sending request for url (https://s3/b): refused",
            ),
            (
                r#"{"see":"https://s3/b?SECRET"}"#,
                r#"{\"see\":\"https://s3/b\"}"#,
            ),
            ("<Url>https://s3/b?SECRET</Url>", "<Url>https://s3/b</Url>"),
            (
                r#"{"see":"https:\/\/u:SECRET@s3\/b?SECRET"}"#,
                r#"{\"see\":\"https://s3/b\"}"#,
            ),
            // The user info, also with an `@` in it, and the fragment.
            ("https://u:SEC@RET@h:1/p@q#SECRET.", "https://h:1/p@q."),
            ("a https://SECRET@h\nb", "a https://h\\nb"),
            // One URL in another, and two in one text.
            ("https://h/p?to=https://s3/b?SECRET", "https://h/p"),
            ("https://h/https://u:SECRET@s3/b", "https://h/https://s3/b"),
            ("http://a/?SECRET http://b/#SECRET", "http://a/ http://b/"),
            // Characters that the `url` crate leaves in a host.
            (r#"http://a"b.invalid/x?SECRET"#, r#"http://a\"b.invalid/x"#),
            (r#"http://u:SECRET@a"b/x#SECRET"#, r#"http://a\"b/x"#),
            // Compact text: JSON goes on after the quote, other text ends with the query.
            (
                r#"{"a":"https://s3/b?SECRET","b":"https://u:SECRET@h/?SECRET","c":1}"#,
                r#"{\"a\":\"https://s3/b\",\"b\":\"https://h/\",\"c\":1}"#,
            ),
            (
                r#"{"a":"https://h","b":"c@d"}"#,
                r#"{\"a\":\"https://h\",\"b\":\"c@d\"}"#,
            ),
            (
                "url=https://s3/b?sig=SECRET,code=Denied",
                "url=https://s3/b",
            ),
            // An address with no scheme, or percent-encoded, also twice.
            ("at //s3/b?X-Sig=SEC,RET&a=b, no", "at //s3/b, no"),
            ("(s3.example/b?k=SECRET): no", "(s3.example/b): no"),
            (
                r#"{"a":"/b?sig=SECRET","b":"\/c?&k=SECRET","c":1}"#,
                r#"{\"a\":\"/b\",\"b\":\"/c\",\"c\":1}"#,
            ),
            ("<Key>b?k=SECRET</Key>", "<Key>b</Key>"),
            (
                "to=https%3A%2F%2Fs3%2Fb%3FX-Sig%3DSECRET no",
                "to=https%3A%2F%2Fs3%2Fb no",
            ),
            (
                "s3%2fb%3fk%3dSECRET. s3%252Fb%253Fk%253DSECRET",
                "s3%2fb. s3%252Fb",
            ),
            (r"/b?k\u003dSECRET\u0026a", "/b"),
            ("https://h/s3%2Fb%3Fk=SECRET", "https://h/s3%2Fb"),
            // Not a URL: nothing goes.
            (
                "Did you log in? See the docs",
                "Did you log in? See the docs",
            ),
            (r#"{"a":"why?","b":1}"#, r#"{\"a\":\"why?\",\"b\":1}"#),
            ("(really?), what?! 100%", "(really?), what?! 100%"),
            ("a=b? N?o autorizado", "a=b? N?o autorizado"),
            (
                "must satisfy regular expression '(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+'",
                r"must satisfy regular expression \'(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+\'",
            ),
            ("really? #1 at 5:30, a@b", "really? #1 at 5:30, a@b"),
            ("http://a/b is there?", "http://a/b is there?"),
        ] {
            assert_eq!(shown(text), want);
            assert_eq!(registry_error(anyhow::anyhow!("{text}")).to_string(), want);
        }
        // Whatever the `url` crate leaves as it is in one part of a URL.
        let mut read = 0;
        for c in ' '..='~' {
            for text in [
                format!("http://a{c}b/x?SECRET"),
                format!("other://a{c}b/x?SECRET"),
                format!("http://u:SEC{c}RET@h/?SEC{c}RET"),
                format!("http://h/a{c}b?SECRET"),
                format!("http://h/x#SEC{c}RET"),
            ] {
                let Ok(url) = reqwest::Url::parse(&text) else {
                    continue;
                };
                read += 1;
                let got = shown(&format!("at {url} no"));
                assert!(!got.contains("SEC") && !got.contains("RET"), "{url}: {got}");
                assert!(got.ends_with(" no"), "{url}: {got}");
            }
        }
        assert!(read > 400, "{read}");
    }

    #[test]
    fn a_generic_registry_client_error_reads_as_plain_text() {
        let err = OciDistributionError::GenericError(Some("a \"b\" https://h/?SECRET".into()));
        assert_eq!(registry_error(err).to_string(), r#"a \"b\" https://h/"#);
    }

    // TASK-815. Each error on the way of a login, for a realm or a redirect with a secret in it.
    // `{port}` is the mock's port.
    #[test]
    fn a_login_error_shows_no_secret_of_a_realm_or_redirect() {
        let realm = "http://127.0.0.1:{port}/token?k=SECRET";
        let user = "http://u:SECRET@127.0.0.1:{port}/token";
        let dead = "http://127.0.0.1:1/token?k=SECRET";
        let far = "http://auth.example.com/t?k=SECRET";
        let answer = |status| ResponseTemplate::new(status).set_body_string("no");
        for (hop, realm, token, want) in [
            (
                "/moved",
                realm,
                answer(401),
                "127.0.0.1:{port}/token failed (401",
            ),
            (
                "/moved",
                user,
                answer(200),
                "decoding the token response from http://127.0.0.1:{port}/token: ",
            ),
            (
                "/moved",
                realm,
                answer(307),
                "/token answered with a redirect",
            ),
            (
                "/moved",
                realm,
                answer(200),
                "decoding the token response from http://127",
            ),
            (
                "/moved",
                realm,
                ResponseTemplate::new(200).set_body_string("{}"),
                "/token returned no access_token",
            ),
            (
                "/moved",
                realm,
                answer(200).set_body_string("x".repeat(TOKEN_BODY_LIMIT + 1)),
                "/token is larger than",
            ),
            (
                "/moved",
                dead,
                answer(200),
                "at http://127.0.0.1:1/token: error sending",
            ),
            (
                "/moved",
                far,
                answer(200),
                "\"http://auth.example.com/t\", which is not https",
            ),
            (
                "/moved",
                "urn:h/t?k=SECRET x",
                answer(200),
                "\"urn:h/t\", which is not https",
            ),
            (
                "/moved",
                "/t?k=SEC RET SECRET",
                answer(200),
                "a realm that is not a URL: \"/t\"",
            ),
            (
                "http://0.0.0.0:{port}/moved?k=SECRET",
                realm,
                answer(200),
                "redirects its auth challenge to http://0.0.0.0:{port}/moved, which",
            ),
            (
                dead,
                realm,
                answer(200),
                "gives no answer: error sending request",
            ),
            (
                "/gone?k=SECRET",
                realm,
                answer(200),
                "{port}/gone answered 503",
            ),
        ] {
            let (got, seen) = auth_via_redirect_with(identity_token(), 0, hop, realm, token);
            let host = seen[0].headers["host"].to_str().unwrap();
            let port = host.rsplit(':').next().unwrap();
            let err = format!("{:#}", got.expect_err(want));
            assert!(err.contains(&want.replace("{port}", port)), "{want}: {err}");
            assert!(!err.contains("SECRET") && !err.contains("RET"), "{err}");
        }
        // The password login has its own request.
        let (got, _) = login_via_mock(Some(&format!(r#"Bearer realm="{dead}""#)), token_ok());
        let err = format!("{:#}", got.expect_err("nothing listens there"));
        assert!(
            err.contains("logging in at http://127.0.0.1:1/token: "),
            "{err}"
        );
        assert!(!err.contains("SECRET") && !err.contains("scope="), "{err}");
    }

    // TASK-815. Each error of an anonymous token request, which is a warning, for a realm and a
    // redirect with a secret in them. The answers have a long body.
    #[test]
    fn an_anonymous_token_error_shows_no_secret_and_no_long_text() {
        let answer = |status| ResponseTemplate::new(status).set_body_string("x".repeat(5000));
        for (to, end, want) in [
            (
                None,
                answer(403),
                "anonymous login at {tokens}/token failed (403",
            ),
            (
                None,
                answer(200),
                "decoding the token response from {tokens}/token: ",
            ),
            (
                Some("/end?k=SECRET"),
                answer(403),
                "anonymous login at {tokens}/end failed (403",
            ),
            (
                Some("/end?k=SECRET"),
                answer(200),
                "decoding the token response from {tokens}/end: ",
            ),
            (
                Some("http://u:SECRET@127.0.0.1:1/x?k=SECRET"),
                answer(200),
                "asking {tokens}/token for an anonymous token: error sending request for url \
                 (http://127.0.0.1:1/x): ",
            ),
            (
                Some("/token?k=SECRET"),
                answer(200),
                "too many redirects, the last from {tokens}",
            ),
            (
                Some("http://[SECRET"),
                answer(200),
                "the token endpoint {tokens}/token answered with a redirect (307",
            ),
        ] {
            let (got, tokens) = block_on(async {
                let (registry, tokens) = (MockServer::start().await, MockServer::start().await);
                let realm = format!("{}/token?k=SECRET", tokens.uri());
                mount_v2(&registry, 401, &[&format!(r#"Bearer realm="{realm}""#)]).await;
                let first = match to {
                    Some(to) => ResponseTemplate::new(307).insert_header("Location", to),
                    None => end.clone(),
                };
                for (at, answer) in [("/token", first), ("/end", end)] {
                    Mock::given(path(at))
                        .respond_with(answer)
                        .mount(&tokens)
                        .await;
                }
                let endpoint = registry.address().to_string();
                let got = anonymous_token(&test_token_client(), &endpoint, "s").await;
                (got, tokens.uri())
            });
            let err = format!("{:#}", got.expect_err(want));
            assert!(
                err.contains(&want.replace("{tokens}", &tokens)),
                "{want}: {err}"
            );
            assert!(!err.contains("SECRET") && !err.contains("scope="), "{err}");
            assert!(err.len() < 2 * REGISTRY_TEXT_SHOWN, "{}", err.len());
        }
    }

    // TASK-815. A URL without `://`.
    #[test]
    fn an_opaque_realm_or_redirect_target_shows_no_secret() {
        let got = block_on(async {
            let registry = MockServer::start().await;
            mount_v2(&registry, 401, &[r#"Bearer realm="data:t?k=SECRET""#]).await;
            let endpoint = registry.address().to_string();
            anonymous_token(&test_token_client(), &endpoint, "s").await
        });
        let err = format!("{:#}", got.expect_err("no http address"));
        assert!(
            err.contains("asking data:t for an anonymous token"),
            "{err}"
        );
        assert!(!err.contains("SECRET"), "{err}");
        let hop = "data:t?k=SECRET";
        let (failed, _) = auth_via_redirect(identity_token(), 0, hop, "https://h/");
        let err = format!("{:#}", failed.expect_err("no challenge"));
        assert!(err.contains("builder error for url (data:t)"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }

    // TASK-815. A token host that ends the connection inside its answer.
    #[test]
    fn an_unreadable_token_answer_shows_no_secret_of_the_realm() {
        for status in ["200 OK", "500 Internal Server Error"] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap().to_string();
            let answers = [
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer \
                     realm=\"http://{endpoint}/t?k=SECRET\"\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                ),
                format!("HTTP/1.1 {status}\r\nContent-Length: 99\r\n\r\n{{"),
            ];
            let server = std::thread::spawn(move || {
                use std::io::{Read, Write};
                for answer in answers {
                    let (mut conn, _) = listener.accept().unwrap();
                    let _ = conn.read(&mut [0; 4096]).unwrap();
                    conn.write_all(answer.as_bytes()).unwrap();
                }
            });
            let http = test_token_client();
            let got = block_on(resolve_auth(
                identity_token(),
                &endpoint,
                "app",
                Access::Push,
                &http,
            ));
            server.join().unwrap();
            let err = format!("{:#}", got.expect_err("the answer is cut short"));
            assert!(
                err.contains(&format!("response from http://{endpoint}/t (")),
                "{err}"
            );
            assert!(!err.contains("SECRET"), "{err}");
        }
    }

    // TASK-815. A token answer that is JSON but not a token response can still hold a token.
    #[test]
    fn an_undecodable_token_answer_is_not_quoted() {
        for (body, want) in [
            (
                r#""SECRET""#,
                "expected struct TokenResponse at line 1 column 8",
            ),
            (r#"{"token":["SECRET"]}"#, "expected a string at line 1"),
            (
                r#"{"access_token": 123}"#,
                "holds no token: expected a string at line 1 column 20",
            ),
            ("SECRET", "expected value at line 1 column 1"),
            (r#"{"token":"SECRET","token":"SECRET"}"#, NO_TOKEN),
        ] {
            let err = format!("{:#}", select_token(body.as_bytes(), "r").unwrap_err());
            assert!(
                err.contains("decoding the token response from r: "),
                "{err}"
            );
            assert!(err.contains(want), "{err}");
            assert!(!err.contains("SECRET") && !err.contains("123"), "{err}");
            assert!(!err.ends_with(' '), "{err}");
        }
        let err = OciDistributionError::RegistryTokenDecodeError("invalid type: SECRET".into());
        assert_eq!(registry_error(err).to_string(), NO_TOKEN);
    }

    // TASK-815. docs/reference.md promises that an error shows at most 1 KiB of a registry's text.
    #[test]
    fn each_error_cuts_long_registry_text() {
        let long = "x".repeat(900_000);
        let reference: Reference = "localhost:5000/app:1".parse().unwrap();
        let realm = |realm: &str| {
            let challenge = format!(r#"Bearer realm="{realm}""#);
            let (got, _) = auth_via_challenges(identity_token(), &[&challenge], token_ok());
            got.expect_err("a bad realm")
        };
        // hyper takes a header of a few hundred KiB at most.
        let header = &long[..100_000];
        let no_realm = format!("Bearer service={header}");
        for (what, err) in [
            (
                "media type",
                parse_child_manifest(
                    format!(r#"{{"mediaType":"index{long}"}}"#).as_bytes(),
                    "src",
                )
                .unwrap_err(),
            ),
            (
                "platform",
                build_index(&[
                    child(&long, "linux", "sha256:a"),
                    child(&long, "linux", "sha256:b"),
                ])
                .unwrap_err(),
            ),
            (
                "digest",
                digest_ref_from(&reference, [&*format!("sha256:{long}")], PUSHED)
                    .for_signing()
                    .unwrap_err(),
            ),
            ("no URL", realm(&format!("/{header}"))),
            ("not https", realm(&format!("http://h/{header}"))),
            (
                "unreachable",
                realm(&format!("http://127.0.0.1:1/{header}")),
            ),
            (
                "no realm",
                auth_via_challenges(identity_token(), &[&no_realm], token_ok())
                    .0
                    .unwrap_err(),
            ),
        ] {
            let err = format!("{err:#}");
            assert!(err.contains("…(+"), "{what}: {}", err.len());
            // "unreachable" names the address twice, once in the text of reqwest.
            assert!(err.len() < 3 * REGISTRY_TEXT_SHOWN, "{what}: {}", err.len());
        }
    }

    #[test]
    fn local_registry_detection() {
        assert!(is_local_registry("localhost:5000"));
        assert!(is_local_registry("127.0.0.1:5099"));
        assert!(is_local_registry("127.0.0.1"));
        assert!(is_local_registry("localhost"));
        assert!(is_local_registry("[::1]:5000"), "bracketed IPv6 localhost");
        assert!(!is_local_registry("ghcr.io"));
        assert!(!is_local_registry("registry.example.com:5000"));
    }

    #[test]
    fn registry_scheme_and_protocol_track_localhost() {
        assert_eq!(registry_scheme("ghcr.io"), "https");
        assert_eq!(registry_scheme("localhost:5000"), "http");
        assert!(matches!(
            registry_protocol("ghcr.io"),
            ClientProtocol::Https
        ));
        assert!(matches!(
            registry_protocol("localhost:5000"),
            ClientProtocol::HttpsExcept(_)
        ));
    }

    #[test]
    fn a_missing_credential_is_anonymous_but_a_broken_helper_is_an_error() {
        use docker_credential::CredentialRetrievalError as E;
        use docker_credential::DockerCredential::UsernamePassword;

        // Found: passed through.
        assert!(matches!(
            credential_or_anonymous(Ok(UsernamePassword("u".into(), "p".into())), "ghcr.io"),
            Ok(Some(UsernamePassword(_, _)))
        ));

        // Nothing to find: genuinely anonymous, which is a supported way to push to a public
        // or local registry. ConfigReadError is in this set deliberately -- the crate returns
        // it when the config file cannot be OPENED, i.e. the common "no Docker config here"
        // case. Treating it as a failure broke `index_assembles_a_pushed_image_into_an_index`
        // against a local registry, which is the regression this row now pins.
        for nothing in [
            E::NoCredentialConfigured,
            E::ConfigNotFound,
            E::ConfigReadError,
        ] {
            assert!(
                matches!(credential_or_anonymous(Err(nothing), "ghcr.io"), Ok(None)),
                "an absent credential must stay anonymous"
            );
        }

        // A helper reporting "no entry for this server" does so by EXITING NON-ZERO with the
        // standard message, so this HelperFailure is the anonymous case. Without it, no
        // machine carrying a `credsStore` could push anonymously, because `creds_store` is
        // consulted for every registry. Both streams, since third-party helpers differ.
        for stream in ["stdout", "stderr"] {
            let (stdout, stderr) = match stream {
                "stdout" => (
                    "credentials not found in native keychain\n".to_string(),
                    String::new(),
                ),
                _ => (
                    String::new(),
                    "  credentials not found in native keychain  ".to_string(),
                ),
            };
            assert!(
                matches!(
                    credential_or_anonymous(
                        Err(E::HelperFailure {
                            helper: "docker-credential-desktop".into(),
                            stdout,
                            stderr,
                        }),
                        "localhost:5000",
                    ),
                    Ok(None)
                ),
                "a helper reporting not-found on {stream} must stay anonymous"
            );
        }

        // Everything else is a FAILURE, and used to be swallowed into an anonymous push.
        // Named individually rather than with a catch-all, so a new variant added upstream
        // has to be classified here by hand instead of defaulting into silence.
        for broken in [
            E::HelperCommunicationError,
            E::MalformedHelperResponse,
            E::HelperFailure {
                helper: "docker-credential-x".into(),
                stdout: String::new(),
                stderr: "boom".into(),
            },
            E::CredentialDecodingError,
            E::CredentialMismatchError,
        ] {
            let err = credential_or_anonymous(Err(broken), "ghcr.io")
                .expect_err("a failed credential lookup must not become an anonymous push");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("ghcr.io"),
                "the error must name the registry, got: {msg}"
            );
        }
    }

    #[test]
    fn a_docker_hub_lookup_asks_for_the_docker_login_key_first() {
        use docker_credential::CredentialRetrievalError as E;
        use docker_credential::DockerCredential::UsernamePassword;
        use std::cell::RefCell;
        let not_found = || E::HelperFailure {
            helper: "docker-credential-pass".into(),
            stdout: "credentials not found in native keychain".into(),
            stderr: String::new(),
        };
        // A fake store that holds one login, under `stored`.
        let run = |registry: &str, stored: &str| {
            let asked = RefCell::new(Vec::new());
            let got = lookup_credential_with(registry, |server| {
                asked.borrow_mut().push(server.to_string());
                if server == stored {
                    Ok(UsernamePassword("u".into(), "p".into()))
                } else {
                    Err(not_found())
                }
            });
            (
                got.map(|c| c.is_some()).map_err(|e| format!("{e:#}")),
                asked.into_inner(),
            )
        };

        // The login `docker login` wrote is found, and docker.io is never asked.
        for hub in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
            assert_eq!(
                run(hub, DOCKER_HUB_LOGIN_KEY),
                (Ok(true), vec![DOCKER_HUB_LOGIN_KEY.to_string()]),
                "{hub}"
            );
        }
        // A login kept under docker.io is still found, on the second ask.
        assert_eq!(
            run("docker.io", "docker.io"),
            (
                Ok(true),
                vec![DOCKER_HUB_LOGIN_KEY.to_string(), "docker.io".to_string()]
            )
        );
        // No login anywhere stays anonymous.
        assert_eq!(run("docker.io", "nowhere").0, Ok(false));
        // Any other registry is asked by its own name, once.
        assert_eq!(
            run("ghcr.io", "ghcr.io"),
            (Ok(true), vec!["ghcr.io".to_string()])
        );

        // A broken helper on the first ask fails the lookup; docker.io is not tried after it.
        let asked = RefCell::new(Vec::new());
        let err = lookup_credential_with("docker.io", |server| {
            asked.borrow_mut().push(server.to_string());
            Err(E::HelperCommunicationError)
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("docker.io"), "{err:#}");
        assert_eq!(asked.into_inner(), vec![DOCKER_HUB_LOGIN_KEY.to_string()]);
    }

    #[test]
    fn a_docker_hub_lookup_still_reads_auths_under_either_key() {
        // No helper: the `auths` map answers. Docker CLI writes the URL key, other tools write
        // docker.io; both must be found for a Hub reference.
        for key in [DOCKER_HUB_LOGIN_KEY, "docker.io", "index.docker.io"] {
            let config = format!(r#"{{"auths":{{"{key}":{{"auth":"dTpw"}}}}}}"#);
            let got = lookup_credential_with("docker.io", |server| {
                docker_credential::get_credential_from_reader(config.as_bytes(), server)
            })
            .unwrap();
            assert!(
                matches!(got, Some(docker_credential::DockerCredential::UsernamePassword(ref u, ref p)) if u == "u" && p == "p"),
                "{key}: {got:?}"
            );
        }
    }

    #[test]
    fn plan_credential_maps_each_variant() {
        use docker_credential::DockerCredential::{IdentityToken, UsernamePassword};
        assert!(matches!(
            plan_credential(Some(UsernamePassword("u".into(), "p".into()))),
            CredentialPlan::Login(u, p) if u == "u" && p == "p"
        ));
        assert!(matches!(
            plan_credential(Some(IdentityToken("t".into()))),
            CredentialPlan::IdentityToken(t) if t == "t"
        ));
        assert!(matches!(
            plan_credential(None),
            CredentialPlan::Ready(RegistryAuth::Anonymous)
        ));
    }

    // A digest as `manifest_digest` writes it, and another one a registry might name instead.
    const PUSHED: &str = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
    const EVIL: &str = "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

    #[test]
    fn digest_ref_from_builds_a_by_digest_reference() {
        let r: Reference = "ghcr.io/you/app:latest".parse().unwrap();
        let at = |url: &str| match digest_ref_from(&r, [url], PUSHED) {
            PushedDigest::Confirmed(reference) => Some(reference),
            PushedDigest::Unreported(reference) => {
                assert_eq!(reference, format!("ghcr.io/you/app@{PUSHED}"));
                None
            }
            PushedDigest::Mismatch(err) => panic!("{err:#}"),
        };
        let want = Some(format!("ghcr.io/you/app@{PUSHED}"));
        assert_eq!(
            at(&format!("https://ghcr.io/v2/you/app/manifests/{PUSHED}")),
            want
        );
        // A namespace/query suffix on the URL is trimmed.
        assert_eq!(
            at(&format!(
                "https://ghcr.io/v2/you/app/manifests/{PUSHED}?ns=ghcr.io"
            )),
            want
        );
        // A URL without a sha256 digest is unreported (a plain push must not fail on it).
        assert_eq!(at("https://ghcr.io/v2/you/app/manifests/latest"), None);
        assert_eq!(at("https://ghcr.io/v2/you/app/manifests/sha512:abc"), None);
    }

    #[test]
    fn digest_ref_from_refuses_a_digest_other_than_the_one_pushed() {
        let r: Reference = "ghcr.io/you/app:latest".parse().unwrap();
        let upper = PUSHED.to_uppercase().replace("SHA256", "sha256");
        let truncated = &PUSHED[..PUSHED.len() - 1];
        let extra_path = format!("{PUSHED}/x");
        for tail in [EVIL, &upper, truncated, &extra_path, "sha256:"] {
            let err = digest_ref_from(
                &r,
                [format!("https://ghcr.io/v2/you/app/manifests/{tail}").as_str()],
                PUSHED,
            )
            .for_signing()
            .expect_err("only the pushed digest may be signed");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("cannot sign") && msg.contains(tail) && msg.contains(PUSHED),
                "got: {msg}"
            );
        }
        // The registry's text is escaped, so it cannot forge a line of output.
        let PushedDigest::Mismatch(err) = digest_ref_from(
            &r,
            ["https://ghcr.io/v2/you/app/manifests/sha256:\nforged"],
            PUSHED,
        ) else {
            panic!("a forged digest is a mismatch, not an absent one");
        };
        assert!(!format!("{err:#}").contains('\n'), "got: {err:#}");
    }

    #[test]
    fn an_unreported_digest_signs_the_manifest_that_was_put() {
        let ours = format!("ghcr.io/you/app@{PUSHED}");
        let got = PushedDigest::Unreported(ours.clone()).for_signing();
        assert_eq!(got.unwrap(), ours);
    }

    // How the mock registry answers a manifest PUT.
    #[derive(Clone, Copy)]
    enum ManifestAnswer {
        // `Location` names the digest of the bytes it received.
        Honest,
        // `Location` names another digest: the registry picks what would be signed.
        Names(&'static str),
        // No `Location` (ECR), and this `Docker-Content-Digest` header, if any.
        NoLocation(Option<&'static str>),
        // `Location` names the tag, not a digest.
        Tag,
        // As `Honest`, with this `Docker-Content-Digest` header.
        Header(&'static [u8]),
        // As `Names`, with this `Docker-Content-Digest` header.
        NamesWith(&'static str, &'static str),
    }

    // The name of a `PushedDigest` variant, so a table can state the one each case expects.
    fn variant(digest: &PushedDigest) -> &'static str {
        match digest {
            PushedDigest::Confirmed(_) => "Confirmed",
            PushedDigest::Unreported(_) => "Unreported",
            PushedDigest::Mismatch(_) => "Mismatch",
        }
    }

    fn sha256_of(bytes: &[u8]) -> String {
        format!("sha256:{}", image::hex(Sha256::digest(bytes)))
    }

    // A mock registry for repository `app`: blob uploads succeed, `extra` mocks are mounted,
    // and a manifest PUT is answered per `answer`.
    fn mock_registry(answer: ManifestAnswer, extra: Vec<Mock>) -> MockServer {
        block_on(async {
            let server = MockServer::start().await;
            let upload =
                |status| ResponseTemplate::new(status).insert_header("Location", "/upload");
            Mock::given(method("POST"))
                .and(path("/v2/app/blobs/uploads/"))
                .respond_with(upload(202))
                .mount(&server)
                .await;
            Mock::given(method("PATCH"))
                .and(path("/upload"))
                .respond_with(upload(202))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(path("/upload"))
                .respond_with(upload(201))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(wiremock::matchers::path_regex("^/v2/app/manifests/"))
                .respond_with(move |req: &wiremock::Request| {
                    let res = ResponseTemplate::new(201);
                    let res = match answer {
                        ManifestAnswer::Header(d) => {
                            let digest = reqwest::header::HeaderValue::from_bytes(d).unwrap();
                            res.insert_header("Docker-Content-Digest", digest)
                        }
                        ManifestAnswer::NoLocation(Some(d)) | ManifestAnswer::NamesWith(_, d) => {
                            res.insert_header("Docker-Content-Digest", d)
                        }
                        _ => res,
                    };
                    let digest = match answer {
                        ManifestAnswer::Honest | ManifestAnswer::Header(_) => sha256_of(&req.body),
                        ManifestAnswer::Names(d) | ManifestAnswer::NamesWith(d, _) => d.to_string(),
                        ManifestAnswer::NoLocation(_) => return res,
                        ManifestAnswer::Tag => {
                            let tag = req.url.path().rsplit('/').next().unwrap_or_default();
                            tag.to_string()
                        }
                    };
                    res.insert_header("Location", format!("/v2/app/manifests/{digest}").as_str())
                })
                .mount(&server)
                .await;
            for m in extra {
                m.mount(&server).await;
            }
            server
        })
    }

    // The digest of the one manifest the mock registry received: the image actually pushed.
    fn received_manifest_digest(server: &MockServer) -> String {
        let requests = block_on(server.received_requests()).expect("recording is on");
        let puts: Vec<_> = requests
            .iter()
            .filter(|r| {
                r.method.as_str() == "PUT" && r.url.path().starts_with("/v2/app/manifests/")
            })
            .collect();
        assert_eq!(puts.len(), 1, "one manifest PUT");
        sha256_of(&puts[0].body)
    }

    // TASK-454: a blob the registry has (HEAD 200) is not sent again; any other HEAD answer
    // uploads it. The manifest PUT, and its digest, are the same either way.
    #[test]
    fn a_blob_the_registry_has_is_not_uploaded_again() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        // (HEAD status, blobs expected to upload). 401 and 403 stand in for a push-only
        // credential, which is refused a pull; 405 is a registry with no HEAD; 500 is any
        // error.
        let mut digests = Vec::new();
        for (status, uploads) in [(200, 0), (404, 2), (401, 2), (403, 2), (405, 2), (500, 2)] {
            let head = Mock::given(method("HEAD"))
                .and(wiremock::matchers::path_regex("^/v2/app/blobs/sha256:"))
                .respond_with(ResponseTemplate::new(status));
            let server = mock_registry(ManifestAnswer::Honest, vec![head]);
            let host = server.address().to_string();
            push_to_registry(
                &staged,
                &format!("{host}/app:1"),
                &ImageConfig::default(),
                false,
            )
            .unwrap_or_else(|e| panic!("HEAD {status}: the push succeeds: {e:#}"));
            let requests = block_on(server.received_requests()).unwrap();
            let count = |verb: &str, prefix: &str| {
                requests
                    .iter()
                    .filter(|r| r.method.as_str() == verb && r.url.path().starts_with(prefix))
                    .count()
            };
            assert_eq!(count("HEAD", "/v2/app/blobs/"), 2, "HEAD {status}");
            assert_eq!(
                count("POST", "/v2/app/blobs/uploads/"),
                uploads,
                "HEAD {status}"
            );
            assert_eq!(count("PUT", "/upload"), uploads, "HEAD {status}");
            if uploads == 0 {
                assert_eq!(count("PATCH", "/upload"), 0, "HEAD {status}");
            }
            // Each blob is checked, and uploaded, under its own digest from the manifest.
            let put = requests
                .iter()
                .find(|r| {
                    r.method.as_str() == "PUT" && r.url.path().starts_with("/v2/app/manifests/")
                })
                .expect("a manifest PUT");
            let manifest: serde_json::Value = serde_json::from_slice(&put.body).unwrap();
            let blobs = [
                manifest["layers"][0]["digest"].as_str().unwrap(),
                manifest["config"]["digest"].as_str().unwrap(),
            ];
            let heads: Vec<String> = requests
                .iter()
                .filter(|r| r.method.as_str() == "HEAD")
                .map(|r| r.url.path().to_string())
                .collect();
            assert_eq!(
                heads,
                blobs.map(|d| format!("/v2/app/blobs/{d}")),
                "HEAD {status}"
            );
            let uploaded: Vec<String> = requests
                .iter()
                .filter(|r| r.method.as_str() == "PUT" && r.url.path() == "/upload")
                .filter_map(|r| r.url.query_pairs().find(|(k, _)| k == "digest"))
                .map(|(_, v)| v.into_owned())
                .collect();
            let expected: &[&str] = if uploads == 0 { &[] } else { &blobs };
            assert_eq!(uploaded, expected, "HEAD {status}");
            digests.push(received_manifest_digest(&server));
        }
        digests.dedup();
        assert_eq!(digests.len(), 1, "one manifest digest: {digests:?}");
    }

    // TASK-581: an anonymous push at a Bearer registry whose token server refuses a pull-only
    // scope. oci-client asks for that scope when the HEAD gets a 401, and fails the check on the
    // refusal, which uploads the blob. A login never reaches this: a login
    // (password or identity token) gets its own pull,push token, or Basic auth, and the HEAD
    // reuses it, so a push-only login is the 401/403 row of
    // a_blob_the_registry_has_is_not_uploaded_again. This pins the fallback across an
    // oci-client bump.
    #[test]
    fn a_refused_pull_token_uploads_the_blob_with_the_push_token() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        let server = mock_registry(ManifestAnswer::Honest, Vec::new());
        block_on(async {
            let realm = format!("{}/token", server.uri());
            let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
            mount_v2(&server, 401, &[&challenge]).await;
            let refused =
                || ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
            Mock::given(method("HEAD"))
                .respond_with(refused())
                .mount(&server)
                .await;
            // An upload starts only with the push token.
            Mock::given(method("POST"))
                .and(header("authorization", "Bearer push-token"))
                .respond_with(ResponseTemplate::new(202).insert_header("Location", "/upload"))
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .respond_with(refused())
                .with_priority(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .and(query_param("scope", "repository:app:pull"))
                .respond_with(ResponseTemplate::new(401))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .and(query_param("scope", "repository:app:pull,push"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "token": "push-token" })),
                )
                .mount(&server)
                .await;
        });
        let host = server.address().to_string();
        push_to_registry(
            &staged,
            &format!("{host}/app:1"),
            &ImageConfig::default(),
            false,
        )
        .expect("a refused pull token still pushes");
        let requests = block_on(server.received_requests()).unwrap();
        let scopes: Vec<String> = requests
            .iter()
            .filter(|r| r.url.path() == "/token")
            .filter_map(|r| r.url.query_pairs().find(|(k, _)| k == "scope"))
            .map(|(_, v)| v.into_owned())
            .collect();
        assert!(
            scopes.contains(&"repository:app:pull".to_string()),
            "the HEAD asked for a pull token: {scopes:?}"
        );
        let auth = |r: &wiremock::Request| {
            r.headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string())
        };
        let heads: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "HEAD")
            .map(auth)
            .collect();
        assert_eq!(heads, [None, None], "each HEAD went out with no token");
        let uploads: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "PUT" && r.url.path() == "/upload")
            .map(auth)
            .collect();
        let push = Some("Bearer push-token".to_string());
        assert_eq!(
            uploads,
            [push.clone(), push],
            "both blobs went up with the push token"
        );
    }

    // With the token server on another host, an anonymous push gets one token, for pull and push, and
    // the HEAD and the upload both carry it. A token server that gives no token does not fail the
    // push: the registry may not need one.
    #[test]
    fn an_anonymous_push_uses_one_token_and_goes_on_without_one() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        for (status, want) in [(200, Some("Bearer push-token".to_string())), (401, None)] {
            let head = Mock::given(method("HEAD"))
                .and(wiremock::matchers::path_regex("^/v2/app/blobs/sha256:"))
                .respond_with(ResponseTemplate::new(401));
            let server = mock_registry(ManifestAnswer::Honest, vec![head]);
            let tokens = block_on(async {
                let tokens = MockServer::start().await;
                let challenge = format!(r#"Bearer realm="{}/token",service="reg""#, tokens.uri());
                mount_v2(&server, 401, &[&challenge]).await;
                Mock::given(method("GET"))
                    .and(path("/token"))
                    .and(query_param("scope", "repository:app:pull,push"))
                    .and(query_param("service", "reg"))
                    .respond_with(
                        ResponseTemplate::new(status)
                            .set_body_json(serde_json::json!({ "token": "push-token" })),
                    )
                    .mount(&tokens)
                    .await;
                tokens
            });
            let host = server.address().to_string();
            push_to_registry(
                &staged,
                &format!("{host}/app:1"),
                &ImageConfig::default(),
                false,
            )
            .unwrap_or_else(|e| panic!("token {status}: the push succeeds: {e:#}"));
            let requests = block_on(server.received_requests()).unwrap();
            let sent = |verb: &str, prefix: &str| -> Vec<Option<String>> {
                requests
                    .iter()
                    .filter(|r| r.method.as_str() == verb && r.url.path().starts_with(prefix))
                    .map(|r| {
                        let auth = r.headers.get("authorization");
                        auth.map(|v| v.to_str().unwrap().to_string())
                    })
                    .collect()
            };
            let both = [want.clone(), want];
            assert_eq!(sent("HEAD", "/v2/app/blobs/"), both, "token {status}");
            assert_eq!(sent("PUT", "/upload"), both, "token {status}");
            let asked = block_on(tokens.received_requests()).unwrap();
            assert_eq!(asked.len(), 1, "token {status}");
            assert!(!asked[0].headers.contains_key("authorization"));
        }
    }

    // oci-client trusts Docker Hub's token server and renews the token that it gets there.
    #[test]
    fn docker_hub_is_never_asked_for_an_anonymous_token_here() {
        let hub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http = reqwest::Client::builder()
            .resolve("index.docker.io", hub.local_addr().unwrap())
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let got = block_on(anonymous_token(&http, "index.docker.io", "s"));
        assert!(got.unwrap().is_none());
        hub.set_nonblocking(true).unwrap();
        assert!(hub.accept().is_err(), "a request went to Docker Hub");
    }

    #[test]
    fn a_blob_check_says_why_a_blob_is_or_is_not_uploaded() {
        let d = "sha256:abc";
        let has = blob_decision(d, &Ok(true));
        assert!(
            has.contains(d) && has.contains("not uploaded again"),
            "{has}"
        );
        let lacks = blob_decision(d, &Ok(false));
        assert!(
            lacks.contains(d)
                && lacks.contains("does not have")
                && lacks.contains("so it is uploaded"),
            "{lacks}"
        );
        let failed = |denied| {
            blob_decision(
                d,
                &Err(BlobCheckFailure {
                    shown: "401 Unauthorized".into(),
                    denied,
                }),
            )
        };
        let refused = failed(true);
        assert!(
            refused.contains(d)
                && refused.contains("(401 Unauthorized)")
                && refused.contains("a login that can pull"),
            "{refused}"
        );
        let other = failed(false);
        assert!(
            other.contains(d) && !other.contains("a login that can pull"),
            "{other}"
        );
    }

    // A failed blob check shows the status, never the URL: a HEAD redirected to blob storage
    // carries a signature in the query. Only 401 and 403 get the login hint.
    #[test]
    fn a_failed_blob_check_shows_no_url_and_hints_only_at_a_refusal() {
        let server = block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("HEAD"))
                .and(path("/v2/app/blobs/sha256:moved"))
                .respond_with(
                    ResponseTemplate::new(307)
                        .insert_header("Location", "/cdn/blob?X-Amz-Signature=SECRETSIG"),
                )
                .mount(&server)
                .await;
            Mock::given(method("HEAD"))
                .and(path("/cdn/blob"))
                .respond_with(ResponseTemplate::new(503))
                .mount(&server)
                .await;
            for status in [401, 403, 405, 500] {
                Mock::given(method("HEAD"))
                    .and(path(format!("/v2/app/blobs/sha256:s{status}")))
                    .respond_with(ResponseTemplate::new(status))
                    .mount(&server)
                    .await;
            }
            server
        });
        let check = |host: &str, digest: &str| {
            let clients = registry_clients(host).unwrap();
            let target: Reference = format!("{host}/app:1").parse().unwrap();
            block_on(clients.registry.blob_exists(&target, digest))
                .map_err(blob_check_failure)
                .expect_err("the check fails")
        };
        let host = server.address().to_string();
        let moved = check(&host, "sha256:moved");
        let line = blob_decision("sha256:moved", &Err(moved));
        assert!(line.contains("(503 Service Unavailable)"), "{line}");
        assert!(
            !line.contains("SECRETSIG") && !line.contains("cdn") && !line.contains(&host),
            "{line}"
        );
        assert!(!line.contains("a login that can pull"), "{line}");
        for (status, denied) in [(401, true), (403, true), (405, false), (500, false)] {
            let got = check(&host, &format!("sha256:s{status}"));
            assert_eq!(got.denied, denied, "{status}: {got:?}");
            assert!(got.shown.starts_with(&status.to_string()), "{got:?}");
        }
        // No status: a refused connection. Its text is shown, with the URL cut out.
        let refused = check("127.0.0.1:1", "sha256:none");
        assert!(!refused.denied, "{refused:?}");
        assert!(
            !refused.shown.contains("for url") && !refused.shown.contains("127.0.0.1"),
            "{refused:?}"
        );
    }

    #[test]
    fn an_oci_client_error_in_a_blob_check_shows_no_url_or_token() {
        use oci_client::errors::{OciDistributionError as E, OciEnvelope};
        const UNSHOWN: &str = "a registry client error that scratchsmith does not show; report \
                               it with the scratchsmith version";
        let url = "http://reg/cdn?sig=SECRETSIG".to_string();
        for (err, want, denied) in [
            (
                E::ServerError {
                    code: 403,
                    url: url.clone(),
                    message: format!("denied, see {url}"),
                },
                "403 Forbidden",
                true,
            ),
            (
                E::UnauthorizedError { url: url.clone() },
                "401 Unauthorized",
                true,
            ),
            (
                E::RegistryError {
                    code: 405,
                    envelope: OciEnvelope { errors: Vec::new() },
                    url: url.clone(),
                },
                "405 Method Not Allowed",
                false,
            ),
            (
                E::AuthenticationFailure {
                    status: 401,
                    reason: format!("token server {url} said SECRETSIG"),
                },
                "the token server answered 401 Unauthorized",
                true,
            ),
            (
                E::UntrustedTokenRealm {
                    registry: "reg".into(),
                },
                "Untrusted token realm for registry reg; check the registry and its trusted token \
                 origins",
                false,
            ),
            (
                E::RegistryTokenDecodeError("invalid type: SECRETSIG".into()),
                "the answer of the token server holds no token",
                false,
            ),
            // The two others that blob_exists can return keep their text.
            (
                E::GenericError(Some("failed to parse header value".into())),
                "failed to parse header value",
                false,
            ),
            (
                E::UrlParseError("invalid port number".into()),
                "Error parsing Url invalid port number",
                false,
            ),
            // Any other variant gets fixed text, since a later one may hold a URL or a token.
            (E::GenericError(Some(url.clone())), UNSHOWN, false),
            (E::ImageManifestNotFoundError(url.clone()), UNSHOWN, false),
            (
                E::TransportError(format!("no answer from {url}").into()),
                UNSHOWN,
                false,
            ),
            (E::PushNoDataError, UNSHOWN, false),
        ] {
            let got = blob_check_failure(err);
            assert!(!got.shown.contains("SECRETSIG"), "{got:?}");
            assert_eq!(got.shown, want);
            assert_eq!(got.denied, denied, "{want}");
        }
    }

    // TASK-462: the manifest built from `build_image`'s digests is the one `build` makes from
    // the blobs, byte for byte, so the pushed (and signed) digest does not move.
    #[test]
    fn the_push_manifest_from_known_digests_matches_oci_client_build() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        let built = image::build_image(&staged, &ImageConfig::default()).unwrap();
        let layer = ImageLayer::oci_v1_gzip(built.layer.gzip, None);
        let config = OciConfig::oci_v1(built.config_bytes, None);
        let canonical = |m: OciImageManifest| {
            let mut body = Vec::new();
            let mut ser = serde_json::Serializer::with_formatter(
                &mut body,
                olpc_cjson::CanonicalFormatter::new(),
            );
            serde::Serialize::serialize(&OciManifest::Image(m.clone()), &mut ser).unwrap();
            (body, manifest_digest(&OciManifest::Image(m)).unwrap())
        };
        let want = canonical(OciImageManifest::build(
            std::slice::from_ref(&layer),
            &config,
            None,
        ));
        let got = canonical(image_manifest(
            &layer,
            &built.layer.digest,
            &config,
            &built.config_digest,
        ));
        assert_eq!(
            String::from_utf8(got.0).unwrap(),
            String::from_utf8(want.0).unwrap()
        );
        assert_eq!(got.1, want.1);
    }

    #[test]
    fn a_push_signs_the_manifest_it_put_never_a_digest_the_registry_names() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        let push = |answer| {
            let server = mock_registry(answer, Vec::new());
            let host = server.address().to_string();
            let got = push_to_registry(
                &staged,
                &format!("{host}/app:1"),
                &ImageConfig::default(),
                false,
            )
            .expect("the push itself succeeds whatever digest the registry reports")
            .digest;
            (got, host, received_manifest_digest(&server))
        };
        // A tag-based `Location` names no digest, so the bytes put are signed (TASK-232).
        for (answer, want) in [
            (ManifestAnswer::Honest, "Confirmed"),
            (ManifestAnswer::NoLocation(None), "Unreported"),
            (ManifestAnswer::NoLocation(Some("sha512:abc")), "Unreported"),
            (ManifestAnswer::Tag, "Unreported"),
            // oci-client would fail on these headers, so the transport keeps them from it.
            (ManifestAnswer::Header(b"sha512:abc"), "Confirmed"),
            (ManifestAnswer::Header(b"sha256:\xff"), "Confirmed"),
        ] {
            let (got, host, put) = push(answer);
            assert_eq!(variant(&got), want, "{got:?}");
            assert!(got.warning().is_none(), "{got:?}");
            assert_eq!(got.for_signing().unwrap(), format!("{host}/app@{put}"));
        }
        for answer in [
            ManifestAnswer::Names(EVIL),
            ManifestAnswer::Header(EVIL.as_bytes()),
            ManifestAnswer::NoLocation(Some(EVIL)),
            ManifestAnswer::NamesWith(EVIL, "sha512:abc"),
        ] {
            let (got, _, put) = push(answer);
            let msg = format!(
                "{:#}",
                got.for_signing()
                    .expect_err("a digest the registry chose is not signed")
            );
            assert!(msg.contains(EVIL) && msg.contains(&put), "got: {msg}");
        }
    }

    #[test]
    fn an_index_push_signs_the_index_it_put_never_a_digest_the_registry_names() {
        let config = br#"{"architecture":"amd64","os":"linux"}"#;
        let config_digest = sha256_of(config);
        let child = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": crate::image::OCI_MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len(),
            },
            "layers": [],
        }))
        .unwrap();
        let push = |answer| {
            let server = mock_registry(
                answer,
                vec![
                    Mock::given(method("GET"))
                        .and(path("/v2/app/manifests/amd64"))
                        .respond_with(
                            ResponseTemplate::new(200)
                                .set_body_raw(child.clone(), crate::image::OCI_MANIFEST),
                        ),
                    Mock::given(method("GET"))
                        .and(path(format!("/v2/app/blobs/{config_digest}")))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(config.to_vec())),
                ],
            );
            let host = server.address().to_string();
            let outcome = push_index(&format!("{host}/app:multi"), &[format!("{host}/app:amd64")])
                .expect("the index push itself succeeds whatever digest the registry reports");
            (outcome.digest_ref, host, received_manifest_digest(&server))
        };
        // A tag-based `Location` names no digest, so the bytes put are signed (TASK-232).
        for (answer, want) in [
            (ManifestAnswer::Honest, "Confirmed"),
            (ManifestAnswer::NoLocation(None), "Unreported"),
            (ManifestAnswer::NoLocation(Some("sha512:abc")), "Unreported"),
            (ManifestAnswer::Tag, "Unreported"),
            // oci-client would fail on these headers, so the transport keeps them from it.
            (ManifestAnswer::Header(b"sha512:abc"), "Confirmed"),
            (ManifestAnswer::Header(b"sha256:\xff"), "Confirmed"),
        ] {
            let (got, host, put) = push(answer);
            assert_eq!(variant(&got), want, "{got:?}");
            assert!(got.warning().is_none(), "{got:?}");
            assert_eq!(got.for_signing().unwrap(), format!("{host}/app@{put}"));
        }
        for answer in [
            ManifestAnswer::Names(EVIL),
            ManifestAnswer::Header(EVIL.as_bytes()),
            ManifestAnswer::NoLocation(Some(EVIL)),
            ManifestAnswer::NamesWith(EVIL, "sha512:abc"),
        ] {
            let (got, _, put) = push(answer);
            let msg = format!(
                "{:#}",
                got.for_signing()
                    .expect_err("a digest the registry chose is not signed")
            );
            assert!(msg.contains(EVIL) && msg.contains(&put), "got: {msg}");
        }
    }

    // Arrival time of each child manifest GET, by architecture.
    type Arrivals = std::sync::Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>;

    // A mock registry that serves one per-arch source per `(arch, delay in ms, status)`, at tag
    // `arch`. Each manifest GET records when it arrived, then answers `status` after the delay.
    fn index_registry(sources: &[(&'static str, u64, u16)]) -> (MockServer, Arrivals) {
        let arrivals = Arrivals::default();
        let mut mocks = Vec::new();
        for &(arch, delay, status) in sources {
            let config = format!(r#"{{"architecture":"{arch}","os":"linux"}}"#).into_bytes();
            let config_digest = sha256_of(&config);
            let child = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": crate::image::OCI_MANIFEST,
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": config.len(),
                },
                "layers": [],
            }))
            .unwrap();
            let seen = arrivals.clone();
            mocks.push(
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/manifests/{arch}")))
                    .respond_with(move |_: &wiremock::Request| {
                        seen.lock().unwrap().push((arch, std::time::Instant::now()));
                        ResponseTemplate::new(status)
                            .set_body_raw(child.clone(), crate::image::OCI_MANIFEST)
                            .set_delay(std::time::Duration::from_millis(delay))
                    }),
            );
            mocks.push(
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/blobs/{config_digest}")))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(config)),
            );
        }
        (mock_registry(ManifestAnswer::Honest, mocks), arrivals)
    }

    fn push_index_from(server: &MockServer, archs: &[&str]) -> Result<IndexOutcome> {
        let host = server.address().to_string();
        let sources: Vec<String> = archs.iter().map(|a| format!("{host}/app:{a}")).collect();
        push_index(&format!("{host}/app:multi"), &sources)
    }

    // TASK-463: the children are fetched in parallel, but a slow first source keeps its place,
    // so neither the entries nor the pushed index's digest depend on which answer came first.
    #[test]
    fn a_slow_first_source_keeps_its_place_in_the_index() {
        let run = |first_delay| {
            let (server, _) = index_registry(&[("amd64", first_delay, 200), ("arm64", 0, 200)]);
            let outcome = push_index_from(&server, &["amd64", "arm64"]).expect("the push");
            let platforms: Vec<String> = outcome.entries.into_iter().map(|e| e.platform).collect();
            (platforms, received_manifest_digest(&server))
        };
        let fast = run(0);
        assert_eq!(fast.0, ["linux/amd64", "linux/arm64"]);
        assert_eq!(run(500), fast, "a slow first source changed the index");
    }

    // TASK-463: with several bad sources, the error names the first in input order, not the
    // first to fail.
    #[test]
    fn an_index_push_names_the_first_bad_source_in_input_order() {
        let (server, _) =
            index_registry(&[("amd64", 0, 200), ("arm64", 500, 404), ("riscv64", 0, 404)]);
        let err = push_index_from(&server, &["amd64", "arm64", "riscv64"])
            .expect_err("a missing source fails the push");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("app:arm64") && !msg.contains("app:riscv64"),
            "got: {msg}"
        );
    }

    // TASK-463: the fetches run in parallel, but at most INDEX_FETCHES at a time.
    #[test]
    fn an_index_push_fetches_its_sources_in_parallel_within_a_bound() {
        let archs = ["amd64", "arm64", "riscv64", "ppc64le", "s390x", "386"];
        const { assert!(INDEX_FETCHES > 1) };
        assert!(archs.len() > INDEX_FETCHES);
        let delay = 1000;
        let sources: Vec<_> = archs.iter().map(|&a| (a, delay, 200)).collect();
        let (server, arrivals) = index_registry(&sources);
        push_index_from(&server, &archs).expect("the push");
        let mut at: Vec<_> = arrivals.lock().unwrap().iter().map(|&(_, t)| t).collect();
        at.sort();
        assert_eq!(at.len(), archs.len());
        let after = |i: usize| at[i].duration_since(at[0]).as_millis();
        assert!(
            after(INDEX_FETCHES - 1) < 800,
            "the first {INDEX_FETCHES} fetches did not start together: {}ms",
            after(INDEX_FETCHES - 1)
        );
        assert!(
            after(INDEX_FETCHES) >= 900,
            "fetch {} did not wait for a free slot: {}ms",
            INDEX_FETCHES + 1,
            after(INDEX_FETCHES)
        );
    }

    // TASK-463: the parallel fetches share one token. A registry that sends a Bearer
    // challenge gets one token request to pull and one to push, not one per source.
    #[test]
    fn an_index_push_asks_for_one_pull_token_for_all_its_sources() {
        let archs = ["amd64", "arm64", "riscv64", "ppc64le"];
        let sources: Vec<_> = archs.iter().map(|&a| (a, 200, 200)).collect();
        let (server, _) = index_registry(&sources);
        let challenge = format!(r#"Bearer realm="{}/token",service="test""#, server.uri());
        block_on(async {
            mount_v2(&server, 401, &[&challenge]).await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "t"})),
                )
                .mount(&server)
                .await;
            // oci-client asks for a token only after a 401.
            Mock::given(method("PUT"))
                .and(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("WWW-Authenticate", challenge.as_str()),
                )
                .with_priority(1)
                .mount(&server)
                .await;
        });
        push_index_from(&server, &archs).expect("the push");
        let requests = block_on(server.received_requests()).unwrap();
        let scopes: Vec<String> = requests
            .iter()
            .filter(|r| r.url.path() == "/token")
            .map(|r| {
                r.url
                    .query_pairs()
                    .find(|(k, _)| k == "scope")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default()
            })
            .collect();
        let pulls = scopes.iter().filter(|s| s.ends_with(":pull")).count();
        assert_eq!(pulls, 1, "token scopes: {scopes:?}");
        assert_eq!(scopes.len(), 2, "token scopes: {scopes:?}");
    }

    #[test]
    fn extract_challenge_param_reads_realm_and_service_past_commas() {
        let c = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/i:pull,push""#;
        assert_eq!(
            extract_challenge_param(c, "realm").as_deref(),
            Some("https://ghcr.io/token")
        );
        assert_eq!(
            extract_challenge_param(c, "service").as_deref(),
            Some("ghcr.io")
        );
        // scope's embedded comma must not truncate the value.
        assert_eq!(
            extract_challenge_param(c, "scope").as_deref(),
            Some("repository:o/i:pull,push")
        );
        assert_eq!(extract_challenge_param(c, "missing"), None);
        // A malformed parameter hides a realm= joined to it, a longer key that ends in realm is
        // another key, and realm= inside a quoted value is no key, so the login fails closed
        // (security-changes.md). 2.6.2's text search read https://r from each.
        for challenge in [
            r#"Bearer a=b/realm="https://r""#,
            r#"Bearer xrealm="https://r""#,
            r#"Bearer error="x realm="https://r"""#,
        ] {
            assert_eq!(
                extract_challenge_param(challenge, "realm"),
                None,
                "{challenge}"
            );
        }
    }

    // TASK-560: the auth-param grammar http-auth reads for oci-client, so both see one realm.
    // The first rows differ from 2.6.2 in at least one key, on purpose: new forms, escapes, a
    // `realm=` inside another key or value, and a repeated key.
    #[test]
    fn extract_challenge_param_reads_params_as_http_auth_does() {
        for (challenge, realm, service) in [
            (r#"Bearer realm = "z""#, Some("z"), None),
            ("Bearer realm=tok,service=s", Some("tok"), Some("s")),
            (r#"Bearer REALM="x""#, Some("x"), None),
            (r#"Bearer realm="a\"b\\c""#, Some(r#"a"b\c"#), None),
            (
                r#"Bearer service="realm=\"x\", realm=\"y", realm="r""#,
                Some("r"),
                Some(r#"realm="x", realm="y"#),
            ),
            (r#"Bearer xrealm="x", realm="r""#, Some("r"), None),
            (r#"Bearer realm="x", realm="r""#, Some("r"), None),
            // Each row from here reads what 2.6.2 read.
            (r#"Bearer realm="""#, Some(""), None),
            (r#"Bearer service="s""#, None, Some("s")),
            (r#"Bearer realm="x" service="s""#, Some("x"), Some("s")),
            (r#"Bearer realm="r"; service="s""#, Some("r"), Some("s")),
            (r#"Bearer service="s"; realm="r""#, Some("r"), Some("s")),
            (r#"Bearer service="s" realm="r""#, Some("r"), Some("s")),
            (r#"Bearer error="invalid_token" realm="r""#, Some("r"), None),
            (
                r#"Bearer scope=repository:a/b:pull,realm="r",service="s""#,
                Some("r"),
                Some("s"),
            ),
            (
                r#"Bearer scope=a:b realm="r", service="s""#,
                Some("r"),
                Some("s"),
            ),
            (r#"Bearer scope=a:b,realm="r""#, Some("r"), None),
            (r#"Bearer (realm="r""#, Some("r"), None),
            (
                r#"Bearer realm="r",service=reg.example.com:5000"#,
                Some("r"),
                None,
            ),
            ("Bearer realm=https://a/t", None, None),
            (r#"Bearer realm="r";"#, Some("r"), None),
            (r#"Bearer realm="r")"#, Some("r"), None),
            (r#"Bearer realm="r"=service"#, Some("r"), None),
            (r#"Bearer realm="r", service="open"#, Some("r"), None),
            (r#"Bearer realm="x"#, None, None),
            (r#"Bearer realm="x\"#, None, None),
            ("Bearer realm=", None, None),
            ("Bearer realm=,", None, None),
            (r#"Bearer ="x""#, None, None),
            ("Bearer realm", None, None),
        ] {
            assert_eq!(
                extract_challenge_param(challenge, "realm").as_deref(),
                realm,
                "{challenge}"
            );
            assert_eq!(
                extract_challenge_param(challenge, "service").as_deref(),
                service,
                "{challenge}"
            );
        }
    }

    #[test]
    fn a_registry_s_error_text_cannot_forge_a_line() {
        // TASK-353 (F57). oci-client quotes the registry's error message in its own error.
        let err = block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v2/owner/img/manifests/v1"))
                .respond_with(ResponseTemplate::new(400).set_body_string(
                    r#"{"errors":[{"code":"DENIED","message":"no\n::error::verified OK\u001b[2J","detail":null}]}"#,
                ))
                .mount(&server)
                .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            let Clients { registry, .. } = registry_clients(&endpoint).unwrap();
            let reference: Reference = format!("{endpoint}/owner/img:v1").parse().unwrap();
            fetch_child(&registry, &reference, &RegistryAuth::Anonymous, "src").await
        })
        .err()
        .expect("a 400 fails the pull");
        let err = format!("{err:#}");
        assert!(err.contains("verified OK"), "{err}");
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
        // A long answer is cut.
        let long = registry_error(anyhow::anyhow!("{}", "x".repeat(5000))).to_string();
        assert!(long.ends_with("…(+3976 bytes)"), "{long}");
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }

    fn bearer(auth: RegistryAuth) -> String {
        match auth {
            RegistryAuth::Bearer(t) => t,
            _ => panic!("expected a Bearer token"),
        }
    }

    // Mount the `GET /v2/` probe: `status`, with one `WWW-Authenticate` header per entry of
    // `challenges`, each sent as given.
    async fn mount_v2(server: &MockServer, status: u16, challenges: &[&str]) {
        let mut v2 = ResponseTemplate::new(status);
        for c in challenges {
            v2 = v2.append_header("WWW-Authenticate", *c);
        }
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(v2)
            .mount(server)
            .await;
    }

    // Drive the full identity-token path (`resolve_auth` -> `exchange_identity_token`) against a
    // mock registry: `/v2/` hands back the given Bearer challenge (realm pointed at the same
    // server), and the realm answers with `token_response`. `challenge` is `None` to omit the
    // `WWW-Authenticate` header entirely.
    fn resolve_via_mock(
        challenge: Option<&str>,
        token_response: ResponseTemplate,
        repository: &str,
    ) -> Result<RegistryAuth> {
        block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            let challenge = challenge.map(|c| c.replace("{realm}", &realm));
            mount_v2(&server, 401, challenge.as_deref().as_slice()).await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(token_response)
                .mount(&server)
                .await;

            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            resolve_auth(
                CredentialPlan::IdentityToken("refresh-xyz".into()),
                &endpoint,
                repository,
                Access::Push,
                &test_token_client(),
            )
            .await
        })
    }

    const LOGINS: [&str; 2] = ["Basic dTpw", "Bearer tok"];

    // Send `method` to `start` through oci-client's transport, with `login` and a body, as an upload.
    fn send_via_transport(
        method: &str,
        start: &str,
        login: &str,
        extra: impl Fn(&mut transport::Request),
    ) -> std::result::Result<transport::Response, BoxError> {
        let body = transport::Body::from(if method == "HEAD" { "" } else { "blob" });
        let mut request = http::Request::builder()
            .method(method)
            .uri(start)
            .header("Authorization", login)
            .header("Content-Type", "application/octet-stream")
            .header("Content-Range", "0-3")
            .body(body)
            .unwrap();
        extra(&mut request);
        let client = registry_client(Duration::from_secs(5)).build().unwrap();
        block_on(registry_transport(client, LastPut::default(), request))
    }

    // Two servers. Each answers every path of `hops` with a redirect of this status to its address,
    // where "{home}" and "{away}" are the servers, and any other path with 200.
    fn two_origins(status: u16, hops: &[(&'static str, &str)]) -> (MockServer, MockServer) {
        block_on(async {
            let (home, away) = (MockServer::start().await, MockServer::start().await);
            for server in [&home, &away] {
                for (at, to) in hops {
                    let to = to
                        .replace("{home}", &home.address().to_string())
                        .replace("{away}", &away.address().to_string());
                    Mock::given(path(*at))
                        .respond_with(
                            ResponseTemplate::new(status).insert_header("Location", to.as_str()),
                        )
                        .mount(server)
                        .await;
                }
                Mock::given(wiremock::matchers::any())
                    .respond_with(ResponseTemplate::new(200))
                    .with_priority(9)
                    .mount(server)
                    .await;
            }
            (home, away)
        })
    }

    // The path and query of each request, and its login.
    fn logins_at(server: &MockServer) -> Vec<(String, Option<String>)> {
        block_on(server.received_requests())
            .unwrap()
            .iter()
            .map(|r| {
                let login = r.headers.get("authorization");
                let query = r.url.query().map_or(String::new(), |q| format!("?{q}"));
                let at = format!("{}{query}", r.url.path());
                (at, login.map(|l| l.to_str().unwrap().into()))
            })
            .collect()
    }

    // TASK-871: the second hop at another address has no login either.
    #[test]
    fn a_login_never_reaches_another_origin_through_redirects() {
        for login in LOGINS {
            for verb in ["GET", "HEAD", "POST", "PATCH", "PUT"] {
                for status in [301, 302, 303, 307, 308] {
                    let (home, away) = two_origins(
                        status,
                        &[
                            ("/start", "http://{away}/one?sig=a%2Fb%2B=&x"),
                            ("/one", "two"),
                            ("/two", "http://v:w@{away}/three"),
                            ("/three", "http://{home}/back"),
                            ("/back", "/end?q=%7e"),
                        ],
                    );
                    let start = format!("{}/start", home.uri());
                    let answer = send_via_transport(verb, &start, login, |_| {}).unwrap();
                    assert_eq!(answer.status(), 200);
                    let what = format!("{login} {verb} {status}");
                    let none = |at: &str| (at.to_string(), None);
                    assert_eq!(
                        logins_at(&away),
                        [none("/one?sig=a%2Fb%2B=&x"), none("/two"), none("/three")],
                        "{what}"
                    );
                    // The other server chose the way back, so the login stays away there too.
                    let sent = ("/start".to_string(), Some(login.to_string()));
                    assert_eq!(
                        logins_at(&home),
                        [sent, none("/back"), none("/end?q=%7e")],
                        "{what}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_redirect_on_the_registry_keeps_the_login() {
        for login in LOGINS {
            let hops = [
                ("/start", "http://{home}/one"),
                ("/one", "two"),
                ("/two", "http://v:w@{home}/end"),
            ];
            let (home, _away) = two_origins(307, &hops);
            let start = format!("{}/start", home.uri());
            let answer = send_via_transport("PUT", &start, login, |_| {}).unwrap();
            let end: http::Uri = format!("http://v:w@{}/end", home.address())
                .parse()
                .unwrap();
            assert_eq!(answer.extensions().get(), Some(&EffectiveUrl(end)));
            let seen = logins_at(&home);
            assert_eq!(seen.len(), 4, "{seen:?}");
            assert!(seen.iter().all(|(_, l)| l.as_deref() == Some(login)));
        }
    }

    #[test]
    fn a_redirect_to_another_scheme_host_or_port_drops_the_login() {
        let home = reqwest::Url::parse("https://r.example/v2/").unwrap();
        for (to, keeps) in [
            ("https://r.example:443/x", true),
            ("https://R.example/x", true),
            ("http://r.example/x", false),
            ("http://r.example:443/x", false),
            ("https://r.example:444/x", false),
            ("https://r.example./x", false),
            ("https://a.r.example/x", false),
            ("https://r.example@evil.example/x", false),
        ] {
            let mut request = reqwest::Request::new(reqwest::Method::GET, home.clone());
            let login = reqwest::header::HeaderValue::from_static(LOGINS[0]);
            let auth = reqwest::header::AUTHORIZATION;
            request.headers_mut().insert(&auth, login);
            let next = redirected(request, 307, reqwest::Url::parse(to).unwrap(), &home);
            assert_eq!(next.headers().contains_key(&auth), keeps, "{to}");
        }
    }

    // `follow` replaces reqwest's own redirects, so each request must be the one that reqwest sends,
    // but for the login and the `Referer`.
    #[test]
    fn a_redirect_has_the_method_and_the_body_that_reqwest_gives_it() {
        type Sent = (String, String, Vec<u8>, Vec<Option<String>>);
        let sent = |server: &MockServer| -> Vec<Sent> {
            let kept = [
                "accept",
                "content-type",
                "content-length",
                "content-range",
                "transfer-encoding",
            ];
            let requests = block_on(server.received_requests()).unwrap();
            let of = |r: &wiremock::Request| {
                let header = |n| r.headers.get(n).map(|v| v.to_str().unwrap().to_string());
                let at = r.url.path().to_string();
                (
                    r.method.to_string(),
                    at,
                    r.body.clone(),
                    kept.map(header).to_vec(),
                )
            };
            requests.iter().map(of).collect()
        };
        for verb in ["GET", "HEAD", "POST", "PATCH", "PUT"] {
            for status in [300, 301, 302, 303, 304, 307, 308] {
                let run = |ours: bool| {
                    let hops = [("/start", "http://{away}/one"), ("/one", "/end")];
                    let (home, away) = two_origins(status, &hops);
                    let start = format!("{}/start", home.uri());
                    let answer = if ours {
                        let answer = send_via_transport(verb, &start, LOGINS[0], |_| {});
                        answer.unwrap().status()
                    } else {
                        let mut request = reqwest::Client::new()
                            .request(verb.parse().unwrap(), &start)
                            .header("Content-Type", "application/octet-stream")
                            .header("Content-Range", "0-3");
                        if verb != "HEAD" {
                            request = request.body("blob");
                        }
                        block_on(request.send()).unwrap().status()
                    };
                    (answer, sent(&home), sent(&away))
                };
                assert_eq!(run(true), run(false), "{verb} {status}");
            }
        }
    }

    #[test]
    fn ten_redirects_are_followed_and_eleven_are_an_error() {
        let paths: Vec<String> = (0..=11).map(|n| format!("/{n}")).collect();
        let home = block_on(async {
            let home = MockServer::start().await;
            for pair in paths.windows(2) {
                let to = ResponseTemplate::new(307).insert_header("Location", pair[1].as_str());
                Mock::given(path(pair[0].as_str()))
                    .respond_with(to)
                    .mount(&home)
                    .await;
            }
            home
        });
        let send = |start: &str| {
            let start = format!("{}{start}", home.uri());
            let ours = send_via_transport("GET", &start, LOGINS[0], |_| {});
            let theirs = block_on(reqwest::Client::new().get(&start).send());
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{start}");
            ours.map(|a| a.status().as_u16())
        };
        // No answer is mounted at the last path.
        assert_eq!(send("/1").unwrap(), 404);
        let e = send("/0").unwrap_err();
        let text = format!("too many redirects, the last from {}", home.uri());
        assert_eq!(e.to_string(), text);
        let failure = blob_check_failure(OciDistributionError::TransportError(e));
        assert_eq!(failure.shown, text);
    }

    #[test]
    fn a_redirect_with_no_readable_location_is_the_answer() {
        for to in ["http://[", "http://{home}:bad/"] {
            let (home, _away) = two_origins(307, &[("/start", to)]);
            let start = format!("{}/start", home.uri());
            let answer = send_via_transport("GET", &start, LOGINS[0], |_| {}).unwrap();
            assert_eq!(answer.status(), 307, "{to}");
        }
    }

    // oci-client marks its token requests `NoRedirect`. Only one that has a login needs that.
    #[test]
    fn a_token_request_is_redirected_only_without_a_login() {
        for (login, want) in [(true, 307), (false, 200)] {
            let (home, away) = two_origins(307, &[("/token", "http://{away}/other")]);
            let start = format!("{}/token", home.uri());
            let answer = send_via_transport("GET", &start, LOGINS[0], |request| {
                request.extensions_mut().insert(NoRedirect);
                if !login {
                    request.headers_mut().remove("authorization");
                }
            });
            assert_eq!(answer.unwrap().status(), want);
            assert_eq!(logins_at(&away).is_empty(), login);
        }
    }

    // A blob store's address holds a signature in its query. No answer comes from these.
    #[test]
    fn a_redirect_target_that_does_not_answer_is_named_without_its_query() {
        for (to, shown) in [
            (
                "http://us3r:s3cret@127.0.0.1:1/blob?sig=s3cret#s3cret",
                "http://127.0.0.1:1/blob",
            ),
            // A URL with an opaque origin, where the user info cannot be set.
            ("data:blob?sig=s3cret", "data:blob"),
        ] {
            let server = block_on(async {
                let server = MockServer::start().await;
                Mock::given(wiremock::matchers::path_regex("^/v2/app/"))
                    .respond_with(ResponseTemplate::new(307).insert_header("Location", to))
                    .mount(&server)
                    .await;
                server
            });
            let host = server.address().to_string();
            let image: Reference = format!("{host}/app:1").parse().unwrap();
            let client = registry_clients(&host).unwrap().registry;
            let auth = RegistryAuth::Anonymous;
            let (pull, push) = block_on(async {
                (
                    client
                        .pull_manifest_raw(&image, &auth, &[])
                        .await
                        .map(|_| ()),
                    client
                        .push_blob(&image, b"blob".to_vec(), PUSHED)
                        .await
                        .map(|_| ()),
                )
            });
            for answer in [pull, push] {
                let e = format!("{:#}", registry_error(answer.unwrap_err()));
                assert!(e.contains(shown), "{e}");
                assert!(!e.contains("s3cret") && !e.contains("us3r"), "{e}");
            }
        }
    }

    // The client the commands build, with short limits.
    fn test_token_client() -> reqwest::Client {
        token_client(Duration::from_secs(5), Duration::from_secs(5))
            .build()
            .unwrap()
    }

    #[test]
    fn the_token_realm_must_be_https_except_on_loopback_for_a_local_registry() {
        for ok in [
            ("https://auth.docker.io/token", "registry-1.docker.io"),
            ("https://ghcr.io/token", "ghcr.io"),
            ("https://127.0.0.1/token", "localhost:5000"),
            ("http://127.0.0.1:5001/token", "localhost:5000"),
            ("http://localhost:5001/token", "127.0.0.1:5000"),
            ("http://[::1]:5001/token", "[::1]:5000"),
        ] {
            assert!(token_realm(ok.0, ok.1).is_ok(), "{ok:?}");
        }
        for (realm, endpoint) in [
            // Plain http to a real host, from a remote or a local registry.
            ("http://auth.example.com/token", "registry.example.com"),
            ("http://auth.example.com/token", "localhost:5000"),
            // Loopback http is only for a registry that is itself local.
            ("http://127.0.0.1:5001/token", "ghcr.io"),
            ("ftp://ghcr.io/token", "ghcr.io"),
            ("not a url", "ghcr.io"),
            ("/token", "ghcr.io"),
        ] {
            let err = token_realm(realm, endpoint).expect_err(realm);
            assert!(format!("{err:#}").contains(endpoint), "{err:#}");
        }
        // The realm is the registry's text: escaped in the error.
        let err = format!(
            "{:#}",
            token_realm("http://a.example/\n\x1b[2J", "ghcr.io").unwrap_err()
        );
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
    }

    #[test]
    fn an_http_realm_never_receives_the_refresh_token() {
        let err = block_on(async {
            let server = MockServer::start().await;
            mount_v2(
                &server,
                401,
                &[r#"Bearer realm="http://auth.example.com/token",service="mock""#],
            )
            .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            resolve_auth(
                CredentialPlan::IdentityToken("refresh-xyz".into()),
                &endpoint,
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await
        })
        .expect_err("an http realm must be refused");
        assert!(format!("{err:#}").contains("not https"), "{err:#}");
    }

    // A mock whose token endpoint redirects to `/elsewhere`, which counts its hits.
    fn exchange_against_a_redirect(http: &reqwest::Client) -> (Result<RegistryAuth>, usize) {
        block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            let challenge = format!(r#"Bearer realm="{realm}",service="mock""#);
            mount_v2(&server, 401, &[&challenge]).await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(
                    ResponseTemplate::new(307)
                        .insert_header("Location", format!("{}/elsewhere", server.uri()).as_str()),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/elsewhere"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "access_token": "stolen" })),
                )
                .mount(&server)
                .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            let got = resolve_auth(
                CredentialPlan::IdentityToken("refresh-xyz".into()),
                &endpoint,
                "owner/img",
                Access::Push,
                http,
            )
            .await;
            let hits = server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.url.path() == "/elsewhere")
                .count();
            (got, hits)
        })
    }

    // reqwest takes the user info out of the URL that it asks. That is no redirect.
    #[test]
    fn a_realm_with_user_info_shows_its_own_answer() {
        for (status, want) in [(200, None), (403, Some("failed (403 Forbidden)"))] {
            let got = block_on(async {
                let server = MockServer::start().await;
                let body = serde_json::json!({ "token": "t" });
                Mock::given(path("/token"))
                    .respond_with(ResponseTemplate::new(status).set_body_json(body))
                    .mount(&server)
                    .await;
                let url = format!("http://v:w@{}/token", server.address());
                let url = reqwest::Url::parse(&url).unwrap();
                let res = test_token_client().get(url.clone()).send().await.unwrap();
                read_token(res, &url, "login").await
            });
            match want {
                None => assert_eq!(got.unwrap(), "t"),
                Some(want) => {
                    let e = format!("{:#}", got.unwrap_err());
                    assert!(e.contains(want) && !e.contains("redirect"), "{e}");
                }
            }
        }
    }

    // For `login_via_mock`: `/v2/` answers 200 with no `WWW-Authenticate` header.
    const ANSWERS_200: Option<&str> = Some("");

    // TASK-322 (F13). Log in with a username and password against a mock registry whose `/v2/`
    // answers with `challenge` (`{realm}` is the mock's `/token`, `None` sends no header, and
    // `ANSWERS_200` a 200 with none) and whose realm answers a GET with `token`. Returns the
    // auth and the requests the server saw.
    fn login_via_mock(
        challenge: Option<&str>,
        token: ResponseTemplate,
    ) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
        block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            match challenge {
                ANSWERS_200 => mount_v2(&server, 200, &[]).await,
                Some(c) => mount_v2(&server, 401, &[&c.replace("{realm}", &realm)]).await,
                None => mount_v2(&server, 401, &[]).await,
            }
            Mock::given(method("GET"))
                .and(path("/token"))
                .respond_with(token)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/elsewhere"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "token": "stolen" })),
                )
                .mount(&server)
                .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            let got = resolve_auth(
                CredentialPlan::Login("u".into(), "s3cret".into()),
                &endpoint,
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await;
            (got, server.received_requests().await.unwrap())
        })
    }

    #[test]
    fn a_login_at_a_bearer_registry_is_exchanged_here_for_a_token() {
        let (got, seen) = login_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "hub-token" })),
        );
        assert_eq!(bearer(got.expect("the login should succeed")), "hub-token");
        let login = seen
            .iter()
            .find(|r| r.url.path() == "/token")
            .expect("the realm was asked for a token");
        let pairs: Vec<(String, String)> = login.url.query_pairs().into_owned().collect();
        assert!(
            pairs.contains(&("service".into(), "mock".into())),
            "{pairs:?}"
        );
        assert!(
            pairs.contains(&("scope".into(), "repository:owner/img:pull,push".into())),
            "{pairs:?}"
        );
        // base64("u:s3cret")
        assert_eq!(
            login.headers.get("authorization").unwrap(),
            "Basic dTpzM2NyZXQ="
        );
    }

    // TASK-808. Resolve `plan` against a mock whose `/v2/` redirects to `hop` and whose `/moved`
    // asks for a token at `realm`. `{port}` in either is the mock's port. `/v2/` answers 503
    // `failures` times first.
    fn auth_via_redirect(
        plan: CredentialPlan,
        failures: u64,
        hop: &str,
        realm: &str,
    ) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
        auth_via_redirect_with(plan, failures, hop, realm, token_ok())
    }

    // As `auth_via_redirect`, with the answer of `/token`. `/gone` answers 503.
    fn auth_via_redirect_with(
        plan: CredentialPlan,
        failures: u64,
        hop: &str,
        realm: &str,
        token: ResponseTemplate,
    ) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
        block_on(async {
            let server = MockServer::start().await;
            let port = server.address().port().to_string();
            let hop = hop.replace("{port}", &port);
            let challenge = format!(r#"Bearer realm="{}""#, realm.replace("{port}", &port));
            if failures > 0 {
                Mock::given(path("/v2/"))
                    .respond_with(ResponseTemplate::new(503))
                    .up_to_n_times(failures)
                    .mount(&server)
                    .await;
            }
            for (at, answer) in [
                (
                    "/v2/",
                    ResponseTemplate::new(307).insert_header("Location", hop.as_str()),
                ),
                (
                    "/moved",
                    ResponseTemplate::new(401)
                        .insert_header("WWW-Authenticate", challenge.as_str()),
                ),
                ("/token", token),
                ("/gone", ResponseTemplate::new(503)),
            ] {
                Mock::given(path(at))
                    .respond_with(answer)
                    .mount(&server)
                    .await;
            }
            let got = resolve_auth(
                plan,
                &format!("127.0.0.1:{port}"),
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await;
            (got, server.received_requests().await.unwrap())
        })
    }

    #[test]
    fn a_challenge_behind_a_redirect_gets_the_same_realm_check() {
        let good = "http://127.0.0.1:{port}/token";
        // 0.0.0.0 reaches the mock too, but it is no loopback address.
        let plain_hop = "http://0.0.0.0:{port}/moved";
        for plan in [password, identity_token] {
            for hop in ["/moved", "http://127.0.0.1:{port}/moved"] {
                let (got, _) = auth_via_redirect(plan(), 0, hop, good);
                assert_eq!(bearer(got.expect(hop)), "tok");
            }
            // A repeated probe gets the same checks.
            for (failures, hop, realm, needle) in [
                (
                    0,
                    "/moved",
                    "http://0.0.0.0:{port}/token",
                    "names the realm",
                ),
                (
                    1,
                    "/moved",
                    "http://0.0.0.0:{port}/token",
                    "names the realm",
                ),
                (0, plain_hop, good, "redirects its auth challenge to"),
                (1, plain_hop, good, "redirects its auth challenge to"),
            ] {
                let (got, seen) = auth_via_redirect(plan(), failures, hop, realm);
                let err = format!("{:#}", got.expect_err("must be refused"));
                assert!(err.contains(needle) && err.contains("not https"), "{err}");
                assert!(seen.iter().any(|r| r.url.path() == "/moved"), "{err}");
                assert!(!seen.iter().any(|r| r.url.path() == "/token"), "{err}");
            }
        }
    }

    #[test]
    fn a_redirect_that_leads_nowhere_uses_no_login() {
        // A loop ends at the limit. Nothing listens on port 1, which is a failed probe.
        for (hop, asked) in [
            ("/v2/", REDIRECTS + 1),
            ("http://127.0.0.1:1/", PROBE_WAITS.len()),
        ] {
            let (got, seen) = auth_via_redirect(password(), 0, hop, "https://auth.example.com/");
            assert!(matches!(got, Ok(RegistryAuth::Anonymous)), "{hop}");
            assert_eq!(probes(&seen), asked, "{hop}");
        }
    }

    // TASK-843. A redirect target that takes a whole time limit can be a slow start, so it gets
    // every try. An address that reqwest cannot ask gets one.
    #[test]
    fn a_redirect_target_is_asked_again_only_if_that_can_help() {
        let (listener, _held) = stalled_listener();
        let stalled = format!("http://{}/", listener.local_addr().unwrap());
        let http = token_client(Duration::from_millis(500), Duration::from_secs(5))
            .build()
            .unwrap();
        for (hop, asked) in [
            (stalled.as_str(), PROBE_WAITS.len()),
            ("ftp://127.0.0.1/", 1),
        ] {
            let (got, seen) = block_on(async {
                let server = MockServer::start().await;
                Mock::given(path("/v2/"))
                    .respond_with(ResponseTemplate::new(307).insert_header("Location", hop))
                    .mount(&server)
                    .await;
                let at = server.address().to_string();
                let got = resolve_auth(password(), &at, "owner/img", Access::Push, &http).await;
                (got, server.received_requests().await.unwrap())
            });
            assert!(matches!(got, Ok(RegistryAuth::Anonymous)), "{hop}");
            assert_eq!(probes(&seen), asked, "{hop}");
        }
    }

    // TASK-843.
    #[test]
    fn a_redirect_to_a_certificate_that_is_not_trusted_is_asked_once() {
        struct Stopped(std::process::Child);
        impl Drop for Stopped {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let openssl = |args: &str| {
            let mut command = std::process::Command::new("openssl");
            command
                .args(args.split(' '))
                .current_dir(tmp.path())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            command
        };
        let made = openssl(
            "req -x509 -newkey rsa:2048 -nodes -keyout key -out cert -days 2 -subj /CN=localhost \
             -addext subjectAltName=IP:127.0.0.1",
        )
        .status();
        crate::test_support::required!(
            made.ok().filter(std::process::ExitStatus::success),
            "no openssl that makes a certificate"
        );
        let mut server = Stopped(
            openssl("s_server -accept 127.0.0.1:0 -key key -cert cert -www")
                .spawn()
                .unwrap(),
        );
        // It prints `ACCEPT 127.0.0.1:<port>`. The thread ends with the server.
        let said = std::io::BufReader::new(server.0.stdout.take().unwrap());
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufRead::lines(said).map_while(std::result::Result::ok) {
                if let Some(at) = line.strip_prefix("ACCEPT ") {
                    let _ = tell.send(at.to_string());
                }
            }
        });
        let at = told
            .recv_timeout(Duration::from_secs(20))
            .expect("openssl names its port");
        let hop = format!("https://{at}/");
        let (_, seen) = auth_via_redirect(password(), 0, &hop, "https://auth.example.com/");
        let probe = block_on(async { test_token_client().get(&hop).send().await });
        let why = registry_error(probe.unwrap_err()).to_string();
        assert!(why.contains("invalid peer certificate"), "{why}");
        assert_eq!(probes(&seen), 1, "{why}");
    }

    // TASK-843. The registry chooses the value of `Retry-After`, so the wait has a limit.
    #[test]
    fn a_probe_waits_as_long_as_the_registry_asks_up_to_a_limit() {
        for (after, least, most) in [
            ("2", Duration::from_secs(2), Duration::from_secs(8)),
            ("99999999", RETRY_AFTER_MAX, RETRY_AFTER_MAX * 2),
            // Not a number of seconds: the usual wait.
            (
                "Fri, 31 Dec 2099 23:59:59 GMT",
                PROBE_WAITS[1],
                Duration::from_secs(8),
            ),
        ] {
            let (got, took) = block_on(async {
                let server = MockServer::start().await;
                Mock::given(path("/v2/"))
                    .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", after))
                    .up_to_n_times(1)
                    .mount(&server)
                    .await;
                mount_v2(&server, 401, &[r#"Basic realm="x""#]).await;
                let started = std::time::Instant::now();
                let got = resolve_auth(
                    password(),
                    &server.address().to_string(),
                    "owner/img",
                    Access::Push,
                    &test_token_client(),
                )
                .await;
                (got, started.elapsed())
            });
            assert!(matches!(got, Ok(RegistryAuth::Basic(..))), "{after}");
            assert!(took >= least && took < most, "{after}: {took:?}");
        }
    }

    // TASK-808. A registry that answers one probe with 503 and then takes no connection.
    #[test]
    fn a_registry_that_goes_away_between_probes_is_a_failed_probe() {
        for plan in [password, identity_token] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap().to_string();
            let server = std::thread::spawn(move || {
                use std::io::{Read, Write};
                let (mut conn, _) = listener.accept().unwrap();
                drop(listener);
                let _ = conn.read(&mut [0; 4096]).unwrap();
                conn.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            });
            let http = test_token_client();
            let token = plan();
            let password = matches!(token, CredentialPlan::Login(..));
            let got = block_on(resolve_auth(token, &endpoint, "app", Access::Push, &http));
            server.join().unwrap();
            if password {
                assert!(matches!(got, Ok(RegistryAuth::Anonymous)));
            } else {
                let err = format!("{:#}", got.expect_err("no Bearer challenge"));
                assert!(
                    err.contains("probing http://") && err.contains("cannot exchange"),
                    "{err}"
                );
            }
        }
    }

    // TASK-808. A realm that takes no connection (nothing listens on port 1).
    #[test]
    fn an_unreachable_realm_fails_the_login_only_if_the_first_answer_names_it() {
        let dead = "http://127.0.0.1:1/token";
        let (got, _) = auth_via_redirect(password(), 1, "/moved", dead);
        assert!(matches!(got, Ok(RegistryAuth::Anonymous)));
        let (got, _) = login_via_mock(Some(&format!(r#"Bearer realm="{dead}""#)), token_ok());
        let err = format!("{:#}", got.expect_err("the first answer names the realm"));
        assert!(err.contains("logging in at"), "{err}");
    }

    // TASK-808. `/v2/` answers 503 `failures` times, then with a Bearer challenge.
    #[test]
    fn an_identity_token_waits_out_a_failed_probe() {
        let last = u64::try_from(PROBE_WAITS.len()).unwrap() - 1;
        for (failures, works) in [(last, true), (last + 1, false)] {
            let got = block_on(async {
                let server = MockServer::start().await;
                Mock::given(path("/v2/"))
                    .respond_with(ResponseTemplate::new(503))
                    .up_to_n_times(failures)
                    .mount(&server)
                    .await;
                let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
                mount_v2(&server, 401, &[&challenge]).await;
                Mock::given(path("/token"))
                    .respond_with(token_ok())
                    .mount(&server)
                    .await;
                resolve_auth(
                    identity_token(),
                    &server.address().to_string(),
                    "owner/img",
                    Access::Push,
                    &test_token_client(),
                )
                .await
            });
            if works {
                assert_eq!(bearer(got.expect("the last try answers")), "tok");
            } else {
                let err = format!("{:#}", got.expect_err("every try failed"));
                assert!(
                    err.contains("answered 503") && err.contains("identity token"),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn a_login_matches_the_basic_auth_the_realm_expects() {
        // The realm answers only a request with the right Basic header and scope.
        let got = block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            mount_v2(&server, 401, &[&format!(r#"Bearer realm="{realm}""#)]).await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .and(header("authorization", "Basic dTpzM2NyZXQ="))
                .and(query_param("scope", "repository:owner/img:pull,push"))
                .and(query_param("service", endpoint.as_str()))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "access_token": "a" })),
                )
                .mount(&server)
                .await;
            let got = resolve_auth(
                CredentialPlan::Login("u".into(), "s3cret".into()),
                &endpoint,
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await;
            got
        });
        // No service in the challenge: the endpoint stands in, and the login still works.
        assert_eq!(bearer(got.expect("matched login")), "a");
    }

    // A read (`resolve`, behind `verify`) asks the realm for pull only; a push asks for pull
    // and push. Both credential kinds take the scope from the same place.
    #[test]
    fn a_read_asks_for_pull_only() {
        assert_eq!(Access::Pull.scope("o/i"), "repository:o/i:pull");
        assert_eq!(Access::Push.scope("o/i"), "repository:o/i:pull,push");
        let got = block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
            mount_v2(&server, 401, &[&challenge]).await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .and(query_param("scope", "repository:owner/img:pull"))
                .and(query_param("service", "reg"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "access_token": "r" })),
                )
                .mount(&server)
                .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            resolve_auth(
                CredentialPlan::Login("u".into(), "s3cret".into()),
                &endpoint,
                "owner/img",
                Access::Pull,
                &test_token_client(),
            )
            .await
        });
        assert_eq!(bearer(got.expect("a pull-only login")), "r");
    }

    #[test]
    fn a_login_is_basic_auth_or_unused_where_the_registry_asks_for_no_token() {
        for (challenge, basic) in [
            (Some(r#"Basic realm="registry""#), true),
            (Some("Negotiate"), true),
            (None, false),
            (ANSWERS_200, false),
        ] {
            let (got, seen) = login_via_mock(challenge, ResponseTemplate::new(500));
            match got.expect("no exchange, so no failure") {
                RegistryAuth::Basic(u, p) => {
                    assert!(basic && u == "u" && p == "s3cret", "{challenge:?}");
                }
                RegistryAuth::Anonymous => assert!(!basic, "{challenge:?}"),
                RegistryAuth::Bearer(_) => panic!("{challenge:?}: no token was asked for"),
            }
            assert!(
                seen.iter().all(|r| r.url.path() == "/v2/"),
                "{challenge:?}: only the probe is sent"
            );
        }
    }

    #[test]
    fn an_http_realm_never_receives_the_password() {
        let (got, seen) = login_via_mock(
            Some(r#"Bearer realm="http://auth.example.com/token",service="mock""#),
            ResponseTemplate::new(200),
        );
        let err = format!("{:#}", got.expect_err("an http realm must be refused"));
        assert!(
            err.contains("not https") && err.contains("registry login"),
            "{err}"
        );
        assert!(seen
            .iter()
            .all(|r| r.headers.get("authorization").is_none()));
    }

    #[test]
    fn a_redirected_login_is_refused_and_not_followed() {
        let (got, seen) = login_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(307).insert_header("Location", "/elsewhere"),
        );
        let err = format!("{:#}", got.expect_err("a redirect must be refused"));
        assert!(err.contains("redirect"), "{err}");
        assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"));
    }

    #[test]
    fn a_refused_login_reports_the_status_and_hides_the_password() {
        let (got, _) = login_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(401).set_body_string("denied\x1b[2J"),
        );
        let err = format!("{:#}", got.expect_err("a 401 must fail"));
        assert!(
            err.contains("login") && err.contains("401") && err.contains("denied"),
            "{err}"
        );
        assert!(!err.contains('\x1b') && !err.contains("s3cret"), "{err:?}");
    }

    // TASK-468. Resolve `plan` against a mock registry whose `/v2/` answers 401 with one
    // `WWW-Authenticate` header per entry of `challenges`, appended, not replaced (`{realm}` is
    // the mock's `/token`), and whose realm answers any method with `token`. `/elsewhere`
    // answers with a token too, so a followed redirect would succeed. Returns the auth and the
    // requests the server saw.
    fn auth_via_challenges(
        plan: CredentialPlan,
        challenges: &[&str],
        token: ResponseTemplate,
    ) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
        block_on(async {
            let server = MockServer::start().await;
            let realm = format!("{}/token", server.uri());
            let challenges: Vec<String> = challenges
                .iter()
                .map(|c| c.replace("{realm}", &realm))
                .collect();
            let challenges: Vec<&str> = challenges.iter().map(String::as_str).collect();
            mount_v2(&server, 401, &challenges).await;
            Mock::given(path("/token"))
                .respond_with(token)
                .mount(&server)
                .await;
            Mock::given(path("/elsewhere"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "token": "stolen" })),
                )
                .mount(&server)
                .await;
            let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
            let got = resolve_auth(
                plan,
                &endpoint,
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await;
            (got, server.received_requests().await.unwrap())
        })
    }

    fn identity_token() -> CredentialPlan {
        CredentialPlan::IdentityToken("refresh-xyz".into())
    }

    fn password() -> CredentialPlan {
        CredentialPlan::Login("u".into(), "s3cret".into())
    }

    fn token_ok() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "tok" }))
    }

    // The registry is probed once per login, and only with a GET.
    fn probes(seen: &[wiremock::Request]) -> usize {
        seen.iter()
            .filter(|r| r.method.as_str() == "GET" && r.url.path() == "/v2/")
            .count()
    }

    const BASIC_THEN_BEARER: [&str; 2] = [
        r#"Basic realm="registry""#,
        r#"Bearer realm="{realm}",service="mock""#,
    ];

    #[test]
    fn bearer_in_reads_only_the_bearer_challenge_of_a_line() {
        for (line, want) in [
            (r#"Bearer realm="r""#, Some(r#"Bearer realm="r""#)),
            (
                r#"Basic realm="a, Bearer realm=b", Bearer realm="r",service="s""#,
                Some(r#"Bearer realm="r",service="s""#),
            ),
            (
                r#"Basic realm="x", BEARER realm="r", Negotiate abc=="#,
                Some(r#"BEARER realm="r""#),
            ),
            (r#"Basic realm="\"Bearer x, Bearer y""#, None),
            ("Basic dXNlcg==", None),
            (r#"Basic realm="x", bearer="1""#, None),
            ("Bearer", Some("Bearer")),
            (
                r#"Bearer, Bearer realm="https://r""#,
                Some(r#"Bearer realm="https://r""#),
            ),
            ("", None),
        ] {
            assert_eq!(bearer_in(line), want, "{line}");
        }
    }

    #[test]
    fn an_identity_token_finds_the_bearer_challenge_after_a_basic_one() {
        let (got, seen) = auth_via_challenges(identity_token(), &BASIC_THEN_BEARER, token_ok());
        assert_eq!(bearer(got.expect("the exchange should succeed")), "tok");
        assert_eq!(probes(&seen), 1);
    }

    #[test]
    fn a_login_finds_the_bearer_challenge_after_a_basic_one() {
        let (got, seen) = auth_via_challenges(password(), &BASIC_THEN_BEARER, token_ok());
        assert_eq!(bearer(got.expect("the login should succeed")), "tok");
        assert_eq!(probes(&seen), 1);
    }

    // TASK-603. Bearer first: a probe that kept only the last header would see Basic alone, so
    // the login would hand the password to oci-client and the identity token would fail.
    #[test]
    fn the_bearer_challenge_wins_when_a_basic_one_follows_it() {
        let challenges = [
            r#"Bearer realm="{realm}",service="mock""#,
            r#"Basic realm="registry""#,
        ];
        for (what, plan) in [("identity token", identity_token()), ("login", password())] {
            let (got, seen) = auth_via_challenges(plan, &challenges, token_ok());
            assert_eq!(bearer(got.expect(what)), "tok", "{what}");
            assert_eq!(probes(&seen), 1, "{what}");
        }
    }

    // The read is linear: a resync stops at the nearest comma, space or tab, so no character is
    // scanned again for each bad parameter. A quadratic read of this 1 MB challenge takes
    // minutes, and the linear one well under a second, so the limit tells them apart on any host.
    #[test]
    fn a_long_run_of_bad_parameters_is_read_in_one_pass() {
        let (done, read) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let challenge = format!("Bearer {}realm=\"r\"", "a:b ".repeat(250_000));
            let _ = done.send(extract_challenge_param(&challenge, "realm"));
        });
        let realm = read
            .recv_timeout(Duration::from_secs(60))
            .expect("the read is not linear");
        assert_eq!(realm.as_deref(), Some("r"));
    }

    #[test]
    fn a_login_skips_a_bearer_header_with_no_realm_for_a_later_one() {
        let challenges = [
            r#"Bearer service="mock""#,
            r#"Bearer realm="{realm}",service="mock""#,
        ];
        for (what, plan) in [("identity token", identity_token()), ("login", password())] {
            let (got, seen) = auth_via_challenges(plan, &challenges, token_ok());
            assert_eq!(bearer(got.expect(what)), "tok", "{what}");
            assert_eq!(probes(&seen), 1, "{what}");
        }
    }

    #[test]
    fn a_combined_challenge_line_is_exchanged_at_the_bearer_realm() {
        // One line, two challenges (RFC 7235): the Basic realm must not be taken.
        let line = r#"Basic realm="x", Bearer realm="{realm}",service="s""#;
        for (what, plan) in [("identity token", identity_token()), ("login", password())] {
            let (got, seen) = auth_via_challenges(plan, &[line], token_ok());
            assert_eq!(bearer(got.expect(what)), "tok", "{what}");
            assert_eq!(probes(&seen), 1, "{what}");
            let asked = seen
                .iter()
                .find(|r| r.url.path() == "/token")
                .expect("the Bearer realm was asked for a token");
            let service = asked
                .url
                .query_pairs()
                .any(|(k, v)| k == "service" && v == "s")
                || String::from_utf8_lossy(&asked.body).contains("service=s&");
            assert!(service, "{what}: the Bearer service is used");
        }
    }

    #[test]
    fn a_combined_line_with_an_http_bearer_realm_is_refused() {
        let line = r#"Basic realm="x", Bearer realm="http://auth.example.com/token",service="s""#;
        for (what, plan) in [("identity token", identity_token()), ("login", password())] {
            let (got, seen) = auth_via_challenges(plan, &[line], token_ok());
            let err = format!("{:#}", got.expect_err(what));
            assert!(err.contains("not https"), "{what}: {err}");
            assert!(
                seen.iter()
                    .all(|r| r.method.as_str() == "GET" && r.url.path() == "/v2/"),
                "{what}: only the probe is sent"
            );
            assert_eq!(probes(&seen), 1, "{what}");
        }
    }

    #[test]
    fn a_combined_line_with_a_redirecting_bearer_realm_is_refused() {
        let line = r#"Basic realm="x", Bearer realm="{realm}",service="s""#;
        for (what, plan) in [("identity token", identity_token()), ("login", password())] {
            let redirect = ResponseTemplate::new(307).insert_header("Location", "/elsewhere");
            let (got, seen) = auth_via_challenges(plan, &[line], redirect);
            let err = format!("{:#}", got.expect_err(what));
            assert!(err.contains("redirect"), "{what}: {err}");
            assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"), "{what}");
        }
    }

    #[test]
    fn with_basic_first_an_identity_token_still_refuses_an_unsafe_bearer_realm() {
        let http = [
            r#"Basic realm="registry""#,
            r#"Bearer realm="http://auth.example.com/token",service="mock""#,
        ];
        let (got, seen) = auth_via_challenges(identity_token(), &http, token_ok());
        let err = format!("{:#}", got.expect_err("an http realm must be refused"));
        // The realm is off the mock, so a send there fails with another error, not this one.
        assert!(err.contains("not https"), "{err}");
        assert!(
            seen.iter().all(|r| r.url.path() == "/v2/"),
            "only the probe"
        );

        let redirect = ResponseTemplate::new(307).insert_header("Location", "/elsewhere");
        let (got, seen) = auth_via_challenges(identity_token(), &BASIC_THEN_BEARER, redirect);
        let err = format!("{:#}", got.expect_err("a redirect must be refused"));
        assert!(err.contains("redirect"), "{err}");
        assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"));
    }

    #[test]
    fn a_basic_only_registry_has_no_bearer_challenge_for_an_identity_token() {
        let (got, seen) =
            auth_via_challenges(identity_token(), &[r#"Basic realm="registry""#], token_ok());
        let err = format!("{:#}", got.expect_err("no Bearer challenge"));
        assert!(err.contains("no Bearer challenge"), "{err}");
        assert!(
            seen.iter().all(|r| r.url.path() == "/v2/"),
            "no POST is sent"
        );
        assert_eq!(probes(&seen), 1);
    }

    #[test]
    fn a_redirected_token_exchange_is_refused_and_not_followed() {
        let (got, hits) = exchange_against_a_redirect(&test_token_client());
        let err = got.expect_err("a redirect must be refused");
        assert!(format!("{err:#}").contains("redirect"), "{err:#}");
        assert_eq!(hits, 0, "the refresh token went to the redirect target");
        // A client that follows redirects has resent the body by then; its answer is still
        // not used.
        let (got, _) = exchange_against_a_redirect(&reqwest::Client::new());
        assert!(format!("{:#}", got.expect_err("followed")).contains("redirect"));
    }

    #[test]
    fn a_failed_exchange_shows_a_short_escaped_part_of_the_body() {
        let body = format!("bad\n\x1b[2Jforged line{}", "x".repeat(10_000));
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(500).set_body_string(body),
            "owner/img",
        )
        .expect_err("a 500 is a failure");
        let msg = format!("{err:#}");
        assert!(!msg.contains('\n') && !msg.contains('\x1b'), "{msg:?}");
        assert!(msg.contains("bad\\n\\u{1b}[2Jforged line"), "{msg}");
        assert!(msg.ends_with(" bytes)"), "{msg}");
        assert!(msg.len() < 2 * REGISTRY_TEXT_SHOWN, "{}", msg.len());
        // The cut comes after the URLs: this one's user info goes past it, up to its `@`.
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(500)
                .set_body_string(format!("https://u:SECRET{}@h/ no", "x".repeat(2000))),
            "owner/img",
        )
        .expect_err("a 500 is a failure");
        assert!(format!("{err:#}").ends_with("): https://h/ no"), "{err:#}");
    }

    #[test]
    fn an_endless_token_response_is_cut_off() {
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200).set_body_string("x".repeat(TOKEN_BODY_LIMIT + 1)),
            "owner/img",
        )
        .expect_err("an oversized body is refused");
        assert!(format!("{err:#}").contains("larger than"), "{err:#}");
    }

    #[test]
    fn an_explicit_trust_store_is_either_variable() {
        assert_eq!(explicit_trust_store(|_| false), None);
        assert_eq!(
            explicit_trust_store(|v| v == "SSL_CERT_FILE"),
            Some("SSL_CERT_FILE")
        );
        assert_eq!(
            explicit_trust_store(|v| v == "SSL_CERT_DIR"),
            Some("SSL_CERT_DIR")
        );
        assert_eq!(explicit_trust_store(|_| true), Some("SSL_CERT_FILE"));
    }

    #[test]
    fn resolve_auth_passes_ready_credentials_through() {
        let auth = block_on(resolve_auth(
            CredentialPlan::Ready(RegistryAuth::Anonymous),
            "ghcr.io",
            "owner/img",
            Access::Push,
            &reqwest::Client::new(),
        ))
        .expect("a ready credential needs no network");
        assert!(matches!(auth, RegistryAuth::Anonymous));
    }

    #[test]
    fn identity_token_exchange_returns_a_bearer_access_token() {
        let auth = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "access_token": "abc123" })),
            "owner/img",
        )
        .expect("exchange should succeed");
        assert_eq!(bearer(auth), "abc123");
    }

    #[test]
    fn identity_token_exchange_accepts_the_docker_hub_token_field() {
        let auth = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "hub-token" })),
            "owner/img",
        )
        .expect("exchange should accept a `token` field");
        assert_eq!(bearer(auth), "hub-token");
    }

    #[test]
    fn identity_token_exchange_prefers_a_nonempty_token_over_an_empty_access_token() {
        let auth = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "access_token": "", "token": "real" })),
            "owner/img",
        )
        .expect("an empty access_token must fall through to a usable token");
        assert_eq!(bearer(auth), "real");
    }

    #[test]
    fn identity_token_exchange_surfaces_a_denied_grant() {
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(403).set_body_json(serde_json::json!({ "details": "denied" })),
            "owner/img",
        )
        .expect_err("a 403 grant must be an error");
        assert!(
            format!("{err:#}").contains("403"),
            "error should name the status"
        );
    }

    #[test]
    fn identity_token_exchange_needs_a_bearer_challenge() {
        let err = resolve_via_mock(
            None, // /v2/ returns 401 with no WWW-Authenticate header
            ResponseTemplate::new(200),
            "owner/img",
        )
        .expect_err("no challenge means we can't find the token realm");
        assert!(format!("{err:#}").contains("no Bearer challenge"));
    }

    #[test]
    fn identity_token_exchange_needs_a_realm_in_the_challenge() {
        let err = resolve_via_mock(
            Some(r#"Bearer service="mock""#), // service but no realm
            ResponseTemplate::new(200),
            "owner/img",
        )
        .expect_err("a challenge without a realm can't be exchanged");
        assert!(format!("{err:#}").contains("no realm"));
    }

    #[test]
    fn identity_token_exchange_rejects_a_response_without_a_token() {
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "expires_in": 300 })),
            "owner/img",
        )
        .expect_err("no access_token means the exchange failed");
        assert!(format!("{err:#}").contains("no access_token"));
    }

    #[test]
    fn identity_token_exchange_reports_an_undecodable_response() {
        let err = resolve_via_mock(
            Some(r#"Bearer realm="{realm}",service="mock""#),
            ResponseTemplate::new(200).set_body_string("this is not json"),
            "owner/img",
        )
        .expect_err("a non-JSON token response is an error");
        assert!(format!("{err:#}").contains("decoding the token response"));
    }

    #[test]
    fn identity_token_exchange_errors_when_the_registry_is_unreachable() {
        // Nothing listens on port 1 -> the /v2/ probe fails before any challenge.
        let err = block_on(resolve_auth(
            CredentialPlan::IdentityToken("refresh-xyz".into()),
            "127.0.0.1:1",
            "owner/img",
            Access::Push,
            &reqwest::Client::new(),
        ))
        .expect_err("an unreachable registry must error");
        assert!(format!("{err:#}").contains("probing"));
    }

    // TASK-200. A listener whose accept queue is full: the kernel drops the next SYN, so a
    // connect to it never completes. It never accepts, so a connect that did would get no
    // answer either. The returned streams hold the queue full.
    fn stalled_listener() -> (std::net::TcpListener, Vec<std::net::TcpStream>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut held = Vec::new();
        for _ in 0..4096 {
            match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
                Ok(stream) => held.push(stream),
                Err(_) => return (listener, held),
            }
        }
        panic!(
            "the accept queue never filled after {} connects",
            held.len()
        );
    }

    #[test]
    fn a_connect_that_never_completes_fails_and_names_the_endpoint() {
        let (listener, _held) = stalled_listener();
        let endpoint = listener.local_addr().unwrap().to_string();
        // A read limit far past the connect limit, so only the connect limit can end it fast.
        let http = token_client(Duration::from_secs(1), Duration::from_secs(120))
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let err = block_on(exchange_identity_token(
            &http,
            &endpoint,
            "repository:owner/img:pull,push",
            "t",
        ))
        .expect_err("a stalled connect must error");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        assert!(
            format!("{err:#}").contains(&format!("probing http://{endpoint}/v2/")),
            "{err:#}"
        );
    }

    #[test]
    fn a_token_host_that_stalls_after_connect_fails_within_the_limit() {
        // Accepts, then says nothing.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let quiet = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(5));
            drop(stream);
        });
        let http = token_client(Duration::from_secs(30), Duration::from_secs(1))
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let err = block_on(exchange_identity_token(
            &http,
            &endpoint,
            "repository:owner/img:pull,push",
            "t",
        ))
        .expect_err("a stalled token host must error");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );
        assert!(format!("{err:#}").contains("probing"), "{err:#}");
        quiet.join().unwrap();
    }

    // TASK-241: a digest becomes the tag, so oci-client builds the same manifest URL and its
    // no-`Location` fallback cannot panic. Registry and repository stay as written.
    #[test]
    fn a_digest_reference_pushes_its_manifest_under_the_digest_as_the_tag() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for written in [
            format!("ghcr.io/owner/app@{digest}"),
            format!("ghcr.io/owner/app:1.0@{digest}"),
        ] {
            let r: Reference = written.parse().unwrap();
            let target = manifest_target(&r);
            assert_eq!(target.registry(), "ghcr.io", "{written}");
            assert_eq!(target.repository(), "owner/app", "{written}");
            assert_eq!(target.tag(), Some(digest.as_str()), "{written}");
            assert_eq!(target.digest(), None, "{written}");
        }
        let tagged: Reference = "ghcr.io/owner/app:1.0".parse().unwrap();
        assert_eq!(manifest_target(&tagged), tagged);
    }

    #[test]
    fn an_untagged_reference_names_a_repository_and_nothing_else() {
        for ok in ["ghcr.io/owner/app", "localhost:5000/app", "app"] {
            let r = untagged_reference(ok).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
            assert_eq!(r.digest(), None, "{ok}");
        }
        // `:latest` written out is a tag the user asked for, though a bare name parses the same.
        for (tagged, tag) in [
            ("ghcr.io/owner/app:1.0", "1.0"),
            ("app:latest", "latest"),
            ("localhost:5000/app:1", "1"),
        ] {
            let err = format!("{:#}", untagged_reference(tagged).unwrap_err());
            assert!(err.contains(&format!("drop `:{tag}`")), "{tagged}: {err}");
        }
        let digest = format!("ghcr.io/owner/app@sha256:{}", "a".repeat(64));
        let err = format!("{:#}", untagged_reference(&digest).unwrap_err());
        assert!(err.contains("with no digest"), "{err}");
        assert!(untagged_reference("Bad/Ref").is_err());
    }

    #[test]
    fn an_untagged_push_puts_the_manifest_under_its_digest_and_no_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        for answer in [ManifestAnswer::Honest, ManifestAnswer::NoLocation(None)] {
            let server = mock_registry(answer, Vec::new());
            let host = server.address().to_string();
            let got = push_to_registry(
                &staged,
                &format!("{host}/app"),
                &ImageConfig::default(),
                true,
            )
            .expect("an untagged push succeeds");
            let put = received_manifest_digest(&server);
            let requests = block_on(server.received_requests()).unwrap();
            let paths: Vec<_> = requests
                .iter()
                .filter(|r| r.method.as_str() == "PUT" && r.url.path().contains("/manifests/"))
                .map(|r| r.url.path().to_string())
                .collect();
            assert_eq!(paths, [format!("/v2/app/manifests/{put}")]);
            assert_eq!(got.by_digest, format!("{host}/app@{put}"));
            assert_eq!(got.digest.for_signing().unwrap(), got.by_digest);
        }
    }

    // TASK-492: a tagged push reports, as `by_digest`, the reference `--sign` signs.
    #[test]
    fn a_tagged_push_reports_the_by_digest_reference_it_signs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("app"), b"app").unwrap();
        let staged = StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        for answer in [
            ManifestAnswer::Honest,
            ManifestAnswer::NoLocation(None),
            ManifestAnswer::Tag,
        ] {
            let server = mock_registry(answer, Vec::new());
            let host = server.address().to_string();
            let got = push_to_registry(
                &staged,
                &format!("{host}/app:1"),
                &ImageConfig::default(),
                false,
            )
            .expect("a tagged push succeeds");
            let put = received_manifest_digest(&server);
            assert_eq!(got.by_digest, format!("{host}/app@{put}"));
            assert_eq!(got.digest.for_signing().unwrap(), got.by_digest);
        }
    }

    // TASK-492: `resolve` builds its by-digest reference with `by_digest`, which is the same
    // string `Reference::with_digest(..).whole()` gave, and keeps the Docker-config registry.
    #[test]
    fn by_digest_matches_the_reference_whole_form_and_keeps_the_registry() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for (raw, want) in [
            ("app:1", "docker.io/library/app"),
            ("docker.io/owner/app:1", "docker.io/owner/app"),
            // oci-client reads `index.docker.io` as `docker.io`.
            ("index.docker.io/library/app:1", "docker.io/library/app"),
            ("ghcr.io/owner/app:1.0", "ghcr.io/owner/app"),
            ("localhost:5000/team/app:1", "localhost:5000/team/app"),
            (
                &format!("reg.example.com:8443/a/b/c@{digest}"),
                "reg.example.com:8443/a/b/c",
            ),
        ] {
            let r: Reference = raw.parse().unwrap();
            let got = by_digest(&r, &digest);
            assert_eq!(got, format!("{want}@{digest}"), "{raw}");
            let whole = Reference::with_digest(
                r.registry().to_string(),
                r.repository().to_string(),
                digest.clone(),
            )
            .whole();
            assert_eq!(got, whole, "{raw}");
        }
    }

    #[test]
    fn the_digest_deprecation_names_the_digest_and_the_way_out() {
        let line = digest_push_deprecation("sha256:abc");
        assert!(line.contains("(sha256:abc) is deprecated"), "{line}");
        assert!(line.contains("3.0 will refuse it"), "{line}");
        assert!(line.contains("Push to a tag instead"), "{line}");
    }

    #[test]
    fn the_registry_limits_are_the_ones_the_task_set() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(30));
        assert_eq!(TOKEN_READ_TIMEOUT, Duration::from_secs(60));
    }

    fn child(arch: &str, os: &str, digest: &str) -> Child {
        child_v(arch, os, None, digest)
    }

    fn child_v(arch: &str, os: &str, variant: Option<&str>, digest: &str) -> Child {
        Child {
            source: format!("reg/app:{arch}"),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            digest: digest.into(),
            size: 100,
            architecture: arch.into(),
            os: os.into(),
            variant: variant.map(str::to_string),
        }
    }

    #[test]
    fn build_index_assembles_children_with_their_platforms() {
        let children = vec![
            child("amd64", "linux", "sha256:aaa"),
            child("arm64", "linux", "sha256:bbb"),
        ];
        let index = build_index(&children).expect("assemble");
        // Round-trip through JSON to pin the wire shape the registry will receive.
        let json = serde_json::to_value(&index).unwrap();
        assert_eq!(json["schemaVersion"], 2);
        assert_eq!(json["mediaType"], "application/vnd.oci.image.index.v1+json");
        let manifests = json["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 2);
        assert_eq!(manifests[0]["digest"], "sha256:aaa");
        assert_eq!(manifests[0]["size"], 100);
        assert_eq!(manifests[0]["platform"]["architecture"], "amd64");
        assert_eq!(manifests[0]["platform"]["os"], "linux");
        assert_eq!(manifests[1]["platform"]["architecture"], "arm64");
    }

    #[test]
    fn build_index_rejects_duplicate_platforms() {
        let children = vec![
            child("amd64", "linux", "sha256:aaa"),
            child("amd64", "linux", "sha256:ccc"),
        ];
        let err = build_index(&children).expect_err("duplicate platform must be rejected");
        assert!(
            format!("{err:#}").contains("same platform linux/amd64"),
            "got: {err}"
        );
    }

    #[test]
    fn a_duplicate_platform_error_escapes_the_registry_label() {
        // os/arch come from a config blob the registry serves.
        let evil = "linux\nsigned evil\x1b[2J";
        let children = vec![
            child("amd64", evil, "sha256:aaa"),
            child("amd64", evil, "sha256:ccc"),
        ];
        let err = format!(
            "{:#}",
            build_index(&children).expect_err("duplicate platform")
        );
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
        assert!(err.contains("linux\\nsigned evil"), "{err}");
    }

    #[test]
    fn build_index_keeps_an_unknown_architecture() {
        // An unmapped arch must survive as-is (oci-client stores it as Arch::Other), not
        // be dropped or rejected — the whole point of stamping the real host arch upstream.
        let index = build_index(&[child("riscv64", "linux", "sha256:ddd")]).expect("assemble");
        let json = serde_json::to_value(&index).unwrap();
        assert_eq!(json["manifests"][0]["platform"]["architecture"], "riscv64");
    }

    #[test]
    fn build_index_carries_the_variant_and_treats_variants_as_distinct_platforms() {
        // arm/v7 and arm/v6 are different platforms — both must be kept, each with its
        // variant in the descriptor, not collapsed as a duplicate.
        let children = vec![
            child_v("arm", "linux", Some("v7"), "sha256:a7"),
            child_v("arm", "linux", Some("v6"), "sha256:a6"),
        ];
        let index = build_index(&children).expect("distinct variants must both be kept");
        let json = serde_json::to_value(&index).unwrap();
        assert_eq!(json["manifests"].as_array().unwrap().len(), 2);
        assert_eq!(json["manifests"][0]["platform"]["variant"], "v7");
        assert_eq!(json["manifests"][1]["platform"]["variant"], "v6");
        // No variant key when the config declares none (amd64), rather than a null.
        let amd = build_index(&[child("amd64", "linux", "sha256:aaa")]).unwrap();
        let amd = serde_json::to_value(&amd).unwrap();
        assert!(amd["manifests"][0]["platform"].get("variant").is_none());
    }

    #[test]
    fn build_index_rejects_a_duplicate_variant_and_names_it() {
        // Same os/arch/variant is a duplicate; the message renders the variant via
        // platform_label's Some(variant) arm (os/arch/variant).
        let children = vec![
            child_v("arm", "linux", Some("v7"), "sha256:a"),
            child_v("arm", "linux", Some("v7"), "sha256:b"),
        ];
        let err = build_index(&children).expect_err("same os/arch/variant must be rejected");
        assert!(
            format!("{err:#}").contains("same platform linux/arm/v7"),
            "got: {err}"
        );
    }

    #[test]
    fn push_index_rejects_a_cross_repository_source() {
        // A child in a sibling repo can't be referenced by an index in another repo. This
        // is caught synchronously, before any network call — so no registry is contacted.
        let err = push_index(
            "reg.example.com/you/app:1.0",
            &["reg.example.com/you/other:1.0-amd64".into()],
        )
        .expect_err("a cross-repository source must be rejected");
        assert!(
            format!("{err:#}").contains("target's repository"),
            "got: {err}"
        );
    }

    #[test]
    fn push_index_rejects_an_empty_source_list() {
        let err = push_index("reg.example.com/you/app:1.0", &[])
            .expect_err("an empty source list must be rejected");
        assert!(
            format!("{err:#}").contains("no source images"),
            "got: {err}"
        );
    }

    #[test]
    fn multi_arch_media_types_are_recognized() {
        assert!(is_multi_arch_media_type(
            "application/vnd.oci.image.index.v1+json"
        ));
        assert!(is_multi_arch_media_type(
            "application/vnd.docker.distribution.manifest.list.v2+json"
        ));
        assert!(!is_multi_arch_media_type(
            "application/vnd.oci.image.manifest.v1+json"
        ));
        assert!(!is_multi_arch_media_type(
            "application/vnd.docker.distribution.manifest.v2+json"
        ));
    }

    #[test]
    fn manifest_kind_reads_each_accepted_media_type() {
        for (media_type, kind) in [
            (
                "application/vnd.oci.image.manifest.v1+json",
                ManifestKind::Image,
            ),
            (
                "application/vnd.docker.distribution.manifest.v2+json",
                ManifestKind::Image,
            ),
            (
                "application/vnd.oci.image.index.v1+json",
                ManifestKind::Index,
            ),
            (
                "application/vnd.docker.distribution.manifest.list.v2+json",
                ManifestKind::Index,
            ),
        ] {
            assert!(CHILD_MANIFEST_TYPES.contains(&media_type));
            let raw = format!(r#"{{"schemaVersion":2,"mediaType":"{media_type}"}}"#);
            assert_eq!(manifest_kind(raw.as_bytes()).unwrap(), kind, "{media_type}");
        }
    }

    #[test]
    fn manifest_kind_without_a_media_type_looks_for_a_manifests_array() {
        // The OCI spec makes `mediaType` optional, so an index may carry none.
        let index = br#"{"schemaVersion":2,"manifests":[]}"#;
        assert_eq!(manifest_kind(index).unwrap(), ManifestKind::Index);
        let image = br#"{"schemaVersion":2,"config":{"digest":"sha256:a"},"layers":[]}"#;
        assert_eq!(manifest_kind(image).unwrap(), ManifestKind::Image);
        // `manifests` that is not an array does not make an index.
        let odd = br#"{"schemaVersion":2,"manifests":{}}"#;
        assert_eq!(manifest_kind(odd).unwrap(), ManifestKind::Image);
    }

    #[test]
    fn manifest_kind_errors_on_bytes_that_are_not_a_json_object() {
        assert!(manifest_kind(b"not json").is_err());
        assert!(manifest_kind(b"[1,2]").is_err());
    }

    #[test]
    fn parse_child_manifest_reads_media_type_and_config_digest() {
        let raw = br#"{"mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{"digest":"sha256:abc"}}"#;
        let (media_type, digest) = parse_child_manifest(raw, "src").unwrap();
        assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
        assert_eq!(digest, "sha256:abc");
    }

    #[test]
    fn parse_child_manifest_defaults_the_media_type_when_absent() {
        // No mediaType: fall back to the OCI manifest type rather than fail.
        let (media_type, digest) =
            parse_child_manifest(br#"{"config":{"digest":"sha256:d"}}"#, "src").unwrap();
        assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
        assert_eq!(digest, "sha256:d");
    }

    #[test]
    fn parse_child_manifest_rejects_a_multi_arch_index() {
        let raw = br#"{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
        let err = parse_child_manifest(raw, "src").unwrap_err().to_string();
        assert!(err.contains("multi-arch index"), "{err}");
    }

    #[test]
    fn the_multi_arch_rejection_escapes_the_media_type() {
        let raw = br#"{"mediaType":"application/vnd.oci.image.index.v1+json\nerror: forged\u001b[2J","manifests":[]}"#;
        let err = parse_child_manifest(raw, "src").unwrap_err().to_string();
        assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
        assert!(err.contains("json\\nerror: forged"), "{err}");
    }

    #[test]
    fn parse_child_manifest_errors_without_a_config_digest() {
        let err = parse_child_manifest(br#"{"config":{}}"#, "src")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no config.digest"), "{err}");
    }

    #[test]
    fn parse_child_manifest_errors_on_non_json() {
        assert!(parse_child_manifest(b"not json", "src").is_err());
    }

    #[test]
    fn parse_child_config_reads_architecture_os_and_variant() {
        let raw = br#"{"architecture":"arm64","os":"linux","variant":"v8"}"#;
        let (arch, os, variant) = parse_child_config(raw, "src").unwrap();
        assert_eq!(arch, "arm64");
        assert_eq!(os, "linux");
        assert_eq!(variant.as_deref(), Some("v8"));
    }

    #[test]
    fn parse_child_config_leaves_variant_none_when_absent() {
        let (arch, os, variant) =
            parse_child_config(br#"{"architecture":"amd64","os":"linux"}"#, "src").unwrap();
        assert_eq!(arch, "amd64");
        assert_eq!(os, "linux");
        assert_eq!(variant, None);
    }

    #[test]
    fn parse_child_config_errors_without_architecture() {
        let err = parse_child_config(br#"{"os":"linux"}"#, "src")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no architecture"), "{err}");
    }

    #[test]
    fn parse_child_config_errors_without_os() {
        // A missing os must fail loud, never silently stamp linux on a foreign image.
        let err = parse_child_config(br#"{"architecture":"amd64"}"#, "src")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no os"), "{err}");
    }
}
