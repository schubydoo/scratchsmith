//! The pull of an image, pinned by its digest, into a private root directory. The registry is not
//! trusted: each blob, and a manifest that an index names, is held to its declared size and its digest,
//! and `unpack` extracts the image.

use super::session::{open_session, registry_error, shown, Access, Session};
use super::{
    manifest_kind, parse_child_config, parse_image_reference, ManifestKind, CHILD_MANIFEST_TYPES,
};
use crate::display::escape_if_line_breaking;
use crate::error::UsageError;
use crate::image::hex;
use crate::platform::Platform;
use crate::proc::DirAtSignal;
use crate::resolver::Root;
use crate::tempdir::private_tempdir;
use crate::unpack::{
    checked_json, run_open_to_owner, Doc, MAX_ENTRY_BYTES, MAX_JSON_BYTES, MAX_LAYERS,
    MAX_TOTAL_BYTES,
};
use anyhow::{bail, ensure, Context, Result};
use futures_util::stream::TryStreamExt;
use oci_client::{Client, Reference};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;

// In `unpack`'s warning about the mode of the image root (TASK-1194). It is for who runs the image, and
// this root is only read.
const ROOT_MODE: &str = "give the root directory of a container the mode";

/// The reference in `image`, which must name a digest.
///
/// # Errors
///
/// A bad reference, or one with no digest, is a usage error.
pub(crate) fn pinned(image: &str) -> Result<Reference> {
    let reference = parse_image_reference(image)?;
    if reference.digest().is_none() {
        bail!(UsageError(format!(
            "the image {} names no digest; write it as name@sha256:…",
            reference.whole()
        )));
    }
    Ok(reference)
}

/// The root of `--sysroot-image`: [`pull_root`], with the warnings of `unpack` on stderr. The
/// directory goes away with the second value.
///
/// # Errors
///
/// As [`pull_root`].
pub(crate) fn sysroot(image: &str, machine: u16) -> Result<(Root, DirAtSignal)> {
    let (dir, warnings) = pull_root(image, machine)?;
    let shown = escape_if_line_breaking(image);
    for warning in warnings {
        crate::stderr::line(format_args!("warning: unpacking {shown}: {warning}"));
    }
    // `$TMPDIR` can be a link, and a root is canonical.
    let real = std::fs::canonicalize(dir.path()).context("finding the unpacked image")?;
    Ok((Root::of_image(real, image), dir))
}

/// Pull `image`, which must name a digest, and unpack it into a new private directory. An image index
/// gives its one linux image for `machine`, the ELF machine of the binary to pack, and an image must
/// be for that machine too. Returns the directory, which is removed when it is dropped, and the
/// warnings of `unpack` that matter for a root that is only read.
///
/// # Errors
///
/// A bad reference, or one with no digest, is a usage error. Also fails when the login, a pull or
/// `unpack` does, when `machine` is neither `x86_64` nor `aarch64`, when the image is for another machine,
/// and when a digest, a size or a limit refuses it.
fn pull_root(image: &str, machine: u16) -> Result<(DirAtSignal, Vec<String>)> {
    let reference = pinned(image)?;
    let platform = platform_of(machine)?;
    // An OCI archive, so that `unpack` makes all of its checks on what the registry sent.
    let download = DirAtSignal::new(|| private_tempdir("scratchsmith-pull-"))
        .context("making a directory for the download")?;
    let archive = download.path().join("image.tar");
    let Session {
        client, rt, auth, ..
    } = open_session(&reference, Access::PullImage)?;
    rt.block_on(async {
        let (auth, _) = auth.await?;
        let manifest = async |reference: &Reference| {
            let pulled = client
                .pull_manifest_raw(reference, &auth, CHILD_MANIFEST_TYPES)
                .await;
            // oci-client checked the bytes against the digest of `reference`.
            pulled.map(|(raw, _)| raw).map_err(registry_error)
        };
        let mut raw = manifest(&reference).await?;
        if manifest_kind(&raw)? == ManifestKind::Index {
            let child = image_for(&raw, &platform)?;
            raw = manifest(&reference.clone_with_digest(child.digest())).await?;
            ensure!(
                raw.len() as u64 == child.size,
                "the manifest {} is {} bytes, and the index says {}",
                child.digest(),
                raw.len(),
                child.size
            );
            ensure!(
                manifest_kind(&raw)? == ManifestKind::Image,
                "the index names another image index for {platform}, not an image"
            );
        }
        let out = File::create_new(&archive).context("making the file for the download")?;
        download_image(&client, &reference, &raw, &platform, out).await
    })
    .with_context(|| format!("pulling {}", reference.whole()))?;

    let root = DirAtSignal::new(|| private_tempdir("scratchsmith-root-"))
        .context("making a directory for the image")?;
    let report = run_open_to_owner(&archive, root.path())
        .with_context(|| format!("unpacking {}", reference.whole()))?;
    let mut warnings = report.warnings;
    warnings.retain(|warning| !warning.contains(ROOT_MODE));
    Ok((root, warnings))
}

// `image::image_architecture` gives the host's architecture for a machine that it does not know.
fn platform_of(machine: u16) -> Result<Platform> {
    use goblin::elf::header::{machine_to_str, EM_AARCH64, EM_X86_64};
    let architecture = match machine {
        EM_X86_64 => "amd64",
        EM_AARCH64 => "arm64",
        _ => bail!(
            "an image can be pulled for an x86_64 or aarch64 binary only, and this one is {}",
            machine_to_str(machine)
        ),
    };
    Ok(Platform {
        os: "linux".to_owned(),
        architecture: architecture.to_owned(),
        variant: None,
    })
}

/// The manifest of the one image in the index `raw` that its descriptor lists for `platform`. Public
/// for the `registry_parse` fuzz target.
///
/// # Errors
///
/// Fails when `raw` is no index that `unpack` would read, when no image or more than one is for
/// `platform`, and when the descriptor has no `sha256:` digest, no size or a size over the limit.
pub fn image_for(raw: &[u8], platform: &Platform) -> Result<Blob> {
    let index = checked_json(raw, Doc::Manifest).context("parsing the image index")?;
    let (mut found, mut listed) = (BTreeMap::new(), BTreeSet::new());
    for descriptor in index["manifests"].as_array().into_iter().flatten() {
        let field = |key: &str| descriptor["platform"][key].as_str();
        let (Some(os), Some(architecture)) = (field("os"), field("architecture")) else {
            continue;
        };
        let variant = field("variant");
        if platform.matches(os, architecture, variant) {
            let blob = Blob::of(descriptor, MAX_JSON_BYTES)?;
            found.insert(blob.digest(), blob);
        }
        let parts = [Some(os), Some(architecture), variant];
        listed.insert(parts.into_iter().flatten().collect::<Vec<_>>().join("/"));
    }
    let list = |of: BTreeSet<String>| shown(&of.into_iter().collect::<Vec<_>>().join(", "));
    match found.len() {
        1 => {
            let (_, blob) = found
                .pop_first()
                .context("the image that matched is gone")?;
            Ok(blob)
        }
        0 if listed.is_empty() => {
            bail!("the image index names no platform, so none for {platform}")
        }
        0 => bail!(
            "the image index has no image for {platform}, the platform of the binary. It lists {}",
            list(listed)
        ),
        n => bail!(
            "the image index has {n} images for {platform}: {}. Name the digest of one of them",
            list(found.into_keys().collect())
        ),
    }
}

/// What a descriptor says of a blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    // Checked to be 64 lowercase hex digits, because it goes into a URL and an archive path.
    sha256: String,
    /// At most the limit that it was read with.
    pub size: u64,
}

impl Blob {
    pub(super) fn of(descriptor: &Value, limit: u64) -> Result<Self> {
        let digest = descriptor["digest"].as_str().unwrap_or_default();
        let sha256 = digest
            .strip_prefix("sha256:")
            .filter(|hex| {
                hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            .with_context(|| format!("a descriptor has no sha256 digest: \"{}\"", shown(digest)))?;
        let size = descriptor["size"]
            .as_u64()
            .with_context(|| format!("the descriptor of {digest} has no size"))?;
        ensure!(
            size <= limit,
            "blob {digest} is {size} bytes, over the limit of {limit} bytes; refusing"
        );
        Ok(Blob {
            sha256: sha256.to_owned(),
            size,
        })
    }

    /// `sha256:` and 64 lowercase hex digits.
    #[must_use]
    pub fn digest(&self) -> String {
        format!("sha256:{}", self.sha256)
    }

    // Copy the blob to `out`: exactly `size` bytes, which hash to its digest.
    async fn pull(&self, client: &Client, from: &Reference, out: &mut impl Write) -> Result<()> {
        let digest = self.digest();
        let mut blob = client
            .pull_blob_stream(from, digest.as_str())
            .await
            .map_err(registry_error)
            .with_context(|| format!("pulling blob {digest}"))?;
        let mut left = self.size;
        // The stream compares the digest at its end, and gives a mismatch as an error.
        while let Some(chunk) = blob
            .try_next()
            .await
            .map_err(registry_error)
            .with_context(|| format!("pulling blob {digest}"))?
        {
            left = left.checked_sub(chunk.len() as u64).with_context(|| {
                format!(
                    "blob {digest} is over its declared size of {} bytes",
                    self.size
                )
            })?;
            out.write_all(&chunk).context("writing the download")?;
        }
        ensure!(
            left == 0,
            "blob {digest} is {left} bytes short of its declared size of {} bytes",
            self.size
        );
        Ok(())
    }
}

/// The layers of the image manifest `raw`, each one once, and its config. Public for the
/// `registry_parse` fuzz target.
///
/// # Errors
///
/// Fails when `raw` is no image manifest that `unpack` would read, when a descriptor has no
/// `sha256:` digest or no size, and when a limit or the type of a layer refuses the image.
pub fn image_blobs(raw: &[u8]) -> Result<(Vec<Blob>, Blob)> {
    let manifest = checked_json(raw, Doc::Manifest).context("parsing the image manifest")?;
    let layers = manifest["layers"]
        .as_array()
        .context("the image manifest has no layers")?;
    ensure!(
        layers.len() <= MAX_LAYERS,
        "the image manifest lists {} layers, over the limit of {MAX_LAYERS}; refusing",
        layers.len()
    );
    let mut blobs: Vec<Blob> = Vec::new();
    let mut total = 0u64;
    for layer in layers {
        let blob = Blob::of(layer, MAX_ENTRY_BYTES)?;
        // An image can list one layer many times, such as an empty one.
        if blobs.iter().all(|seen| seen.sha256 != blob.sha256) {
            total = total.saturating_add(blob.size);
            blobs.push(blob);
        }
    }
    ensure!(
        total <= MAX_TOTAL_BYTES,
        "the image's layers are {total} bytes, over the limit of {MAX_TOTAL_BYTES} bytes; refusing"
    );
    // `unpack` reads only these types, and would say so after the whole download.
    for layer in layers {
        let media = layer["mediaType"].as_str().unwrap_or_default();
        ensure!(
            media.ends_with("gzip") || media.ends_with("tar"),
            "unsupported layer media type: \"{}\"",
            shown(media)
        );
    }

    Ok((blobs, Blob::of(&manifest["config"], MAX_JSON_BYTES)?))
}

// Write the image of the manifest `raw` to `out` as an OCI archive, once its config says that it is
// for `platform`.
async fn download_image(
    client: &Client,
    from: &Reference,
    raw: &[u8],
    platform: &Platform,
    mut out: File,
) -> Result<()> {
    let (blobs, config) = image_blobs(raw)?;
    let mut config_bytes = Vec::new();
    config.pull(client, from, &mut config_bytes).await?;
    let (architecture, os, variant) = parse_child_config(&config_bytes, &from.whole())?;
    ensure!(
        platform.matches(&os, &architecture, variant.as_deref()),
        "the image is for {}, and the binary needs {platform}",
        shown(&format!("{os}/{architecture}"))
    );
    let size: u64 = blobs.iter().map(|blob| blob.size).sum();
    crate::stderr::line(format_args!(
        "pulling {} for {platform} ({} MiB) into $TMPDIR",
        from.whole(),
        size.div_ceil(1 << 20)
    ));

    let name = |sha256: &str| format!("blobs/sha256/{sha256}");
    // The pin can be a sha512 digest, so the archive's name of the manifest is worked out here.
    let sha256 = hex(Sha256::digest(raw));
    let index = serde_json::json!({ "manifests": [{ "digest": format!("sha256:{sha256}") }] });
    let index = serde_json::to_vec(&index)?;
    let config_name = name(&config.sha256);
    for (name, bytes) in [
        ("index.json", index.as_slice()),
        (&name(&sha256), raw),
        (&config_name, &config_bytes),
    ] {
        start_entry(&mut out, name, bytes.len() as u64)?;
        out.write_all(bytes).context("writing the download")?;
        end_entry(&mut out, bytes.len() as u64)?;
    }
    for blob in blobs.iter().filter(|blob| blob.sha256 != config.sha256) {
        start_entry(&mut out, &name(&blob.sha256), blob.size)?;
        blob.pull(client, from, &mut out).await?;
        end_entry(&mut out, blob.size)?;
    }
    // The end of a tar.
    out.write_all(&[0; 1024]).context("writing the download")
}

// `tar::Builder` wants a `Read` for the data, and a blob comes from an async stream.
fn start_entry(out: &mut File, name: &str, size: u64) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_path(name)?;
    header.set_size(size);
    header.set_mode(0o600);
    header.set_cksum();
    out.write_all(header.as_bytes())
        .context("writing the download")
}

// Fill the last 512-byte block of an entry.
fn end_entry(out: &mut File, size: u64) -> Result<()> {
    let used = usize::try_from(size % 512)?;
    out.write_all(&[0; 512][..(512 - used) % 512])
        .context("writing the download")
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
