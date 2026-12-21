//! Extract an OCI image archive back to a directory (`unpack` subcommand): read the
//! OCI-layout tarball (`pack --oci-archive`, or any skopeo/buildah OCI archive), apply its
//! layers in order into a directory, and report what landed. Pairs with `diff` — unpack two
//! images, then compare the directories. Audits an image you did not build, so every step
//! treats the archive as hostile: blobs are digest-verified, decompression is capped, both
//! extraction and whiteout deletion refuse any path that escapes the target, an entry that a
//! Go-based runtime would read another way is refused, and setuid and setgid bits are never
//! applied.

mod archive;
mod blobs;
#[cfg(test)]
mod fixtures;
mod headers;
mod images;
mod json;
mod layer;
mod limits;
mod scan;
mod tar_guard;
mod walk;

use self::archive::{read_archive, Layout};
use self::blobs::{
    blob, gunzip, spool_err, spool_file, spool_for, Region, Rehash, SPOOL, SPOOL_BUF,
};
use self::images::{docker_manifest_agrees, manifest_for, platform_of, strip_sha256};
use self::json::{checked_json, Doc};
use self::layer::{apply_layer, restore_dir_modes, settle_links, Applied};
use self::limits::{gib, shown, Source, MAX_LAYERS, MAX_TOTAL_BYTES, SHOWN_MAX};
use crate::display::printable;
use crate::platform::Platform;
use crate::report::UnpackReport;
use anyhow::{bail, Context, Result};
use std::io::{BufReader, Read, Write as _};
use std::path::{Path, PathBuf};

/// Extract the OCI archive at `archive` into `dest`, applying every layer in order.
pub fn run(archive: &Path, dest: &Path) -> Result<UnpackReport> {
    run_for(archive, dest, None)
}

/// As [`run`], applying the image for `platform` when the archive holds more than one. With no
/// platform, the index's first manifest is applied, with a warning when it lists more.
pub fn run_for(archive: &Path, dest: &Path, platform: Option<&Platform>) -> Result<UnpackReport> {
    run_within(archive, dest, platform, MAX_TOTAL_BYTES)
}

// As `run_for`, with `total` as the most all layers may hold once decompressed, so a test can
// reach the limit without 16 GiB of layers.
fn run_within(
    archive: &Path,
    dest: &Path,
    platform: Option<&Platform>,
    total: u64,
) -> Result<UnpackReport> {
    // A missing archive is named as such, not as a spool file a read-only directory refused.
    std::fs::metadata(archive).with_context(|| format!("opening {}", printable(archive)))?;
    let (first, spool) = spool_for(dest)?;
    let Layout {
        blobs,
        index,
        docker_manifest,
    } = read_archive(archive, first)?;
    #[cfg(test)]
    if let Some(hook) = BETWEEN_PASSES.take() {
        hook(archive);
    }

    let mut warnings = Vec::new();
    let manifest = match platform {
        Some(platform) => manifest_for(&blobs, &index, platform)?,
        None => {
            let manifest_digest = strip_sha256(
                index["manifests"][0]["digest"]
                    .as_str()
                    .context("index.json has no manifest descriptor")?,
            )?;
            // Only the first manifest is applied. With more, say which, so an audit of a
            // multi-platform image does not pass for every platform. The digest named a
            // verified blob, so it is hex.
            if let Some(n) = index["manifests"]
                .as_array()
                .map(Vec::len)
                .filter(|&n| n > 1)
            {
                warnings.push(format!(
                    "the archive's index lists {n} manifests; unpack applied only the first, \
                     sha256:{manifest_digest}{}",
                    platform_of(&index["manifests"][0])
                ));
            }
            checked_json(&blob(&blobs, manifest_digest)?, Doc::Manifest)
                .context("parsing image manifest")?
        }
    };
    // A multi-arch index (what `scratchsmith index` composes) has `manifests`, not `layers`.
    let Some(layers) = manifest["layers"].as_array() else {
        if manifest.get("manifests").is_some() {
            bail!(
                "archive holds a multi-arch image index; pass --platform to unpack one of its \
                 images"
            );
        }
        bail!("image manifest has no layers");
    };
    if let Some(docker_manifest) = &docker_manifest {
        docker_manifest_agrees(&blobs, &index, &manifest, docker_manifest)?;
    }

    // More layers than any runtime stacks (overlay mounts stop near 500, and Docker at 128)
    // would only make unpack inflate one blob again and again (TASK-362).
    if layers.len() > MAX_LAYERS {
        bail!(
            "the image manifest lists {} layers, over the limit of {MAX_LAYERS}, which is more \
             than a container runtime stacks; refusing",
            layers.len()
        );
    }

    std::fs::create_dir_all(dest).with_context(|| format!("creating {}", printable(dest)))?;
    let mut files = 0usize;
    let mut applied = Applied::default();
    let mut left = total;
    for layer in layers {
        let digest = strip_sha256(
            layer["digest"]
                .as_str()
                .context("layer descriptor has no digest")?,
        )?;
        let media = layer["mediaType"].as_str().unwrap_or_default();
        let stored = blobs.reader(digest)?;
        let stored_len = stored.len;
        // The blob is hashed again as it is used, so a blob rewritten since `read_archive`
        // verified it is refused. The sniffed bytes are the first of that hashed read.
        let mut stored = Rehash::new(stored);
        let mut head = Vec::with_capacity(6);
        (&mut stored)
            .take(6)
            .read_to_end(&mut head)
            .context("reading a blob")?;
        // Docker and containerd decompress a layer by its first bytes, not its media type. A
        // blob that reads as a tar and as compressed data would show each a different tree.
        if let Some(sniffed) = compression_of(&head) {
            if !media.ends_with(sniffed) {
                bail!(
                    "layer sha256:{digest} is declared as {}, but its bytes start as {sniffed} \
                     data, which container runtimes decompress; refusing",
                    shown(media, SHOWN_MAX)
                );
            }
        }
        // Each listing costs at least the blob as stored, which unpack reads through again, so
        // a gzip layer that inflates to nothing is not free (TASK-362).
        let over = || {
            format!(
                "the image's layers decompress past {total} bytes ({}) in all; refusing \
                 (possible decompression bomb)",
                gib(total)
            )
        };
        if stored_len > left {
            bail!(over());
        }
        // The layer is read twice, scanned then applied, from a spool file of its own that is
        // gone before the next layer's is made. Each copy is checked before the scan. A piped
        // archive's uncompressed layer is read from the blob spool instead.
        let spooled;
        let tar = if media.ends_with("gzip") {
            spooled = spool_file(&spool)?;
            let len = gunzip(
                std::io::Cursor::new(&head).chain(&mut stored),
                left,
                &spooled,
            )?;
            stored.check(digest)?;
            Region::new(&spooled, SPOOL, digest, (0, len))
        } else if media.ends_with("tar") && blobs.source == Source::File {
            // Copied as it is, so MAX_ENTRY_BYTES, which `read_archive` held it to, bounds it.
            spooled = spool_file(&spool)?;
            let mut out = std::io::BufWriter::with_capacity(SPOOL_BUF, &spooled);
            let mut layer = std::io::Cursor::new(&head).chain(&mut stored);
            let mut chunk = vec![0u8; SPOOL_BUF];
            loop {
                let n = match layer.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(anyhow::Error::from(e).context("reading a layer")),
                };
                out.write_all(&chunk[..n]).map_err(spool_err)?;
            }
            out.flush().map_err(spool_err)?;
            drop(out);
            stored.check(digest)?;
            Region::new(&spooled, SPOOL, digest, (0, stored_len))
        } else if media.ends_with("tar") {
            // A piped archive's blob is in the spool already: read it in place, no second copy.
            blobs.reader(digest)?
        } else {
            bail!("unsupported layer media type: {}", shown(media, SHOWN_MAX));
        };
        // An uncompressed layer counts too: listed again, it is written again.
        left = left
            .checked_sub(tar.len.max(stored_len))
            .with_context(over)?;
        files += apply_layer(BufReader::with_capacity(SPOOL_BUF, tar), dest, &mut applied)?;
    }
    let dest_canon =
        std::fs::canonicalize(dest).with_context(|| format!("resolving {}", printable(dest)))?;
    settle_links(&dest_canon, &mut applied)?;
    restore_dir_modes(&dest_canon, &applied.dir_modes)?;

    Ok(UnpackReport {
        source: archive.display().to_string(),
        dir: dest.display().to_string(),
        layers: layers.len(),
        files,
        stripped_setid: applied
            .setid
            .iter()
            .map(|p: &PathBuf| p.display().to_string())
            .collect(),
        warnings,
    })
}

// The compression a runtime finds in a layer's first bytes, as Docker's `DetectCompression`
// reads them, or `None` for a plain tar.
fn compression_of(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x1f, 0x8b, 0x08]) {
        Some("gzip")
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || (bytes.len() >= 4 && bytes[0] & 0xf0 == 0x50 && bytes[1..4] == [0x2a, 0x4d, 0x18])
    {
        // A zstd frame, or a skippable frame, which may come first.
        Some("zstd")
    } else if bytes.starts_with(b"BZh") {
        Some("bzip2")
    } else if bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Some("xz")
    } else {
        None
    }
}

/// Archive text for a line `unpack`'s caller prints: escaped, bounded and quoted, as this
/// module's own errors show it.
pub(crate) fn shown_archive_text(text: &str) -> String {
    shown(text, SHOWN_MAX)
}

// Run by `run_within` once `read_archive` has verified every blob, so a test can rewrite the
// archive between the passes.
#[cfg(test)]
type Hook = Box<dyn FnOnce(&Path)>;
#[cfg(test)]
thread_local!(static BETWEEN_PASSES: std::cell::Cell<Option<Hook>> =
    const { std::cell::Cell::new(None) });

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
