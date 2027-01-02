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
mod configs;
#[cfg(test)]
mod fixtures;
mod headers;
mod images;
mod json;
mod layer;
mod limits;
mod scan;
mod sorted;
mod tar_guard;
mod walk;

use self::archive::{read_archive, Layout};
use self::blobs::{
    copy_layer, gunzip, spool_file, spool_for, Blobs, Region, Rehash, SPOOL, SPOOL_BUF,
};
use self::configs::Configs;
pub(crate) use self::headers::is_sparse_member;
use self::headers::Capability;
use self::images::{docker_manifest_agrees, select_manifest, strip_sha256};
pub(crate) use self::json::go_fold_eq;
#[doc(hidden)]
pub use self::json::{checked_json, Doc};
use self::layer::{apply_layer, restore_dir_modes, settle_links, Applied};
pub(crate) use self::limits::{
    escape_tar_err, MAX_ENTRY_BYTES, MAX_JSON_BYTES, MAX_LAYERS, MAX_TOTAL_BYTES,
};
use self::limits::{limit_shown, shown, Budget, MaxSize, Source, SHOWN_MAX};
use self::tar_guard::TarGuard;
pub(crate) use self::walk::remove_deep;
use crate::display::printable;
use crate::platform::Platform;
use crate::report::{FileCapabilities, PrivilegedPath, UnpackReport};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

/// Extract the OCI archive at `archive` into `dest`, applying every layer in order.
///
/// # Errors
///
/// Fails when the archive cannot be read, when a check or a limit refuses it, or when `dest`
/// cannot be written. `dest` may then hold part of the image.
pub fn run(archive: &Path, dest: &Path) -> Result<UnpackReport> {
    run_for(archive, dest, None)
}

/// As [`run`], applying the image for `platform` when the archive holds more than one. With no
/// platform, the index's first manifest is applied, with a warning when it lists more.
///
/// # Errors
///
/// Fails as [`run`] does, and for a `platform` that no image in the archive matches, or more
/// than one.
pub fn run_for(archive: &Path, dest: &Path, platform: Option<&Platform>) -> Result<UnpackReport> {
    run_within(archive, dest, platform, MAX_TOTAL_BYTES)
}

/// As [`run`], for a tree that scratchsmith reads and then removes: a directory whose mode shuts out
/// its owner, as `/usr/bin` with 0555 in Fedora, stays open to them. A user who is not root could
/// not remove what it holds.
pub(crate) fn run_open_to_owner(archive: &Path, dest: &Path) -> Result<UnpackReport> {
    open_to_owner_within(archive, dest, MAX_TOTAL_BYTES)
}

// As `run_open_to_owner`, with the limit as a parameter, so a test can reach it without 16 GiB of layers.
fn open_to_owner_within(archive: &Path, dest: &Path, bytes: u64) -> Result<UnpackReport> {
    let max = MaxSize { bytes, flag: false };
    apply_image(archive, dest, None, max).map(|(report, ..)| report)
}

/// As [`run_for`], with `max_size`, the value of `unpack --max-size`, as the most bytes that all layers
/// may hold once decompressed.
pub(crate) fn run_within(
    archive: &Path,
    dest: &Path,
    platform: Option<&Platform>,
    max_size: u64,
) -> Result<UnpackReport> {
    let max = MaxSize {
        bytes: max_size,
        flag: true,
    };
    let (report, dest, modes) = apply_image(archive, dest, platform, max)?;
    restore_dir_modes(&dest, &modes)?;
    Ok(report)
}

// Extract the image. Returns also what `restore_dir_modes` still has to do: the canonical target, and
// the directory modes that shut out the owner.
fn apply_image(
    archive: &Path,
    dest: &Path,
    platform: Option<&Platform>,
    max: MaxSize,
) -> Result<(UnpackReport, PathBuf, BTreeMap<PathBuf, u32>)> {
    // A missing archive is named as such, not as a spool file a read-only directory refused.
    std::fs::metadata(archive).with_context(|| format!("opening {}", printable(archive)))?;
    let (first, spool) = spool_for(dest)?;
    let Layout {
        blobs,
        index,
        docker_manifest,
    } = read_archive(archive, first, max)?;
    #[cfg(test)]
    if let Some(hook) = BETWEEN_PASSES.take() {
        hook(archive);
    }

    let mut configs = Configs::new(&blobs);
    let mut selected = select_manifest(&blobs, &mut configs, &index, platform)?;
    let manifest = &selected.manifest;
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
        let warning =
            docker_manifest_agrees(&blobs, &mut configs, &index, &selected, docker_manifest)?;
        selected.warnings.extend(warning);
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
    let diff_ids = diff_ids(&mut configs, manifest, layers.len())?;
    if diff_ids.is_none() && !layers.is_empty() {
        selected.warnings.push(
            "the image config names no layers in rootfs.diff_ids, so unpack did not compare the \
             layers with it. This can be an OCI artifact that is not a container image"
                .to_owned(),
        );
    }

    std::fs::create_dir_all(dest).with_context(|| format!("creating {}", printable(dest)))?;
    let mut files = 0usize;
    let mut applied = Applied::default();
    let mut stored = StoredLayers {
        blobs: &blobs,
        spool: &spool,
        max,
        left: max.bytes,
    };
    for (i, layer) in layers.iter().enumerate() {
        // `diff_ids` checked the length, so this refuses only if that check changes.
        let diff_id = diff_ids
            .as_ref()
            .map(|ids| ids.get(i).context("a layer has no diff ID"))
            .transpose()?;
        files += stored.apply(layer, diff_id.map(String::as_str), dest, &mut applied)?;
    }
    let dest_canon =
        std::fs::canonicalize(dest).with_context(|| format!("resolving {}", printable(dest)))?;
    settle_links(&dest_canon, &mut applied)?;
    // Before `restore_dir_modes`, which can close a directory to this look at the tree.
    selected.warnings.extend(applied.warnings(&dest_canon)?);

    let file_capabilities_complete = applied.capabilities_complete();
    let mut stripped_setid = Vec::with_capacity(applied.setid.len());
    let mut privileged_paths = Vec::new();
    for (path, setid) in applied.setid {
        stripped_setid.push(path.display().to_string());
        if !setid.symlink {
            privileged_paths.push(PrivilegedPath {
                path,
                mode: setid.mode,
                uid: setid.uid,
                gid: setid.gid,
            });
        }
    }
    let file_capabilities = applied.capabilities.into_iter().filter_map(capabilities_of);
    let report = UnpackReport {
        source: archive.display().to_string(),
        dir: dest.display().to_string(),
        layers: layers.len(),
        files,
        stripped_setid,
        privileged_paths,
        file_capabilities: file_capabilities.collect(),
        file_capabilities_complete,
        whiteouts_ambiguous: applied.differs.is_some(),
        warnings: selected.warnings,
    };
    Ok((report, dest_canon, applied.dir_modes))
}

// The report's entry for a file with capabilities, if `unpack` could decode them.
fn capabilities_of((path, capability): (PathBuf, Capability)) -> Option<FileCapabilities> {
    match capability {
        Capability::Sets(sets) => Some(FileCapabilities {
            path,
            permitted: sets.permitted,
            inheritable: sets.inheritable,
            effective: sets.effective,
            root_id: sets.root_id,
        }),
        Capability::Unreadable => None,
    }
}

// The diff IDs in the config of the image that `manifest` describes, one for each of its `layers`:
// the digest of each layer once decompressed. Docker takes a layer that it already stores with that
// diff ID on the same lower layers, and then does not read the archive's. So `StoredLayers::apply`
// compares the two (TASK-861). `None` if the config names none, as that of an OCI artifact such as a
// Helm chart, which can be other data than a JSON object. That is safe to unpack: Docker does not run
// it, and podman refuses it or runs the archive's own layers.
fn diff_ids(
    configs: &mut Configs,
    manifest: &serde_json::Value,
    layers: usize,
) -> Result<Option<Vec<String>>> {
    let config = strip_sha256(
        manifest["config"]["digest"]
            .as_str()
            .context("image manifest has no config descriptor")?,
    )?;
    // Docker leaves the key out for an image with no layers, and Go can write null.
    let ids = configs.diff_ids(config)?;
    if ids.is_null() || ids.as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    let ids: Vec<String> = ids
        .as_array()
        .and_then(|ids| {
            ids.iter()
                .map(|id| id.as_str().map(str::to_owned))
                .collect()
        })
        .context("the rootfs.diff_ids of the image config is not a list of strings")?;
    if ids.len() != layers {
        bail!(
            "refusing the image: its config names {} diff IDs in rootfs.diff_ids, and its manifest \
             has {layers} in layers. Each layer needs one",
            ids.len()
        );
    }
    Ok(Some(ids))
}

// The image's layers as the archive stores them, and what they may still hold once decompressed.
struct StoredLayers<'a> {
    blobs: &'a Blobs,
    // Where a layer's own spool file goes.
    spool: &'a Path,
    max: MaxSize,
    left: u64,
}

impl StoredLayers<'_> {
    // Read the layer that `descriptor` names and apply it to `dest`, if it is the layer that the
    // image config names as `diff_id`, or the config names none. A layer copied to a spool file of
    // its own is checked against its digest again. A piped archive's uncompressed layer is not:
    // `read_archive` checked it as it spooled it. Returns how many entries it extracted.
    fn apply(
        &mut self,
        descriptor: &serde_json::Value,
        diff_id: Option<&str>,
        dest: &Path,
        applied: &mut Applied,
    ) -> Result<usize> {
        let digest = strip_sha256(
            descriptor["digest"]
                .as_str()
                .context("layer descriptor has no digest")?,
        )?;
        let media = descriptor["mediaType"].as_str().unwrap_or_default();
        let stored = self.blobs.reader(digest)?;
        let stored_len = stored.len;
        // The sniffed bytes start a read that hashes the blob again. A layer spooled below is
        // checked with it, so a blob rewritten in the archive file since `read_archive` verified
        // it is refused.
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
        let max = self.max;
        let over = || {
            format!(
                "the image's layers decompress past {} in all; refusing (possible decompression \
                 bomb){}",
                limit_shown(max.bytes),
                max.advice()
            )
        };
        if stored_len > self.left {
            bail!(over());
        }
        // The layer is read twice, scanned then applied, from a spool file of its own that is
        // gone before the next layer's is made. Each copy is checked before the scan. A piped
        // archive's uncompressed layer is read from the blob spool instead.
        let spooled;
        // An uncompressed layer's digest is its diff ID.
        let mut unpacked = digest.to_owned();
        let tar = if media.ends_with("gzip") {
            spooled = spool_file(self.spool)?;
            let layer = std::io::Cursor::new(&head).chain(&mut stored);
            let (len, inflated) = gunzip(layer, self.left, &spooled)?;
            unpacked = inflated;
            stored.check(digest)?;
            Region::new(&spooled, SPOOL, digest, (0, len))
        } else if media.ends_with("tar") && self.blobs.source == Source::File {
            // Copied as it is, so `self.left`, which the check above held it to, bounds it.
            spooled = spool_file(self.spool)?;
            copy_layer(std::io::Cursor::new(&head).chain(&mut stored), &spooled)?;
            stored.check(digest)?;
            Region::new(&spooled, SPOOL, digest, (0, stored_len))
        } else if media.ends_with("tar") {
            // A piped archive's blob is in the spool already: read it in place, with no second
            // copy and no second hash.
            self.blobs.reader(digest)?
        } else {
            bail!("unsupported layer media type: {}", shown(media, SHOWN_MAX));
        };
        // An uncompressed layer counts too: listed again, it is written again.
        self.left = self
            .left
            .checked_sub(tar.len.max(stored_len))
            .with_context(over)?;
        if let Some(diff_id) =
            diff_id.filter(|id| id.strip_prefix("sha256:") != Some(unpacked.as_str()))
        {
            bail!(
                "the image config names {} in rootfs.diff_ids, but layer sha256:{digest} holds \
                 sha256:{unpacked}; refusing, because a container runtime can run the layer that \
                 the config names",
                shown(diff_id, SHOWN_MAX)
            );
        }
        apply_layer(BufReader::with_capacity(SPOOL_BUF, tar), dest, applied)
    }
}

// The compression that a runtime or `docker load` finds in the first bytes of a layer or of the whole
// archive, as Docker's `DetectCompression` reads them, or `None` for a plain tar.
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

// The most that `TarGuard` reads of a tar whose caller bounds the whole stream.
const NO_BUDGET: Budget = Budget {
    left: u64::MAX,
    source: Source::File,
    max: MaxSize {
        bytes: u64::MAX,
        flag: false,
    },
};

/// `tar`, a downloaded archive, with its extension entries bounded: the tar crate reads each long name
/// and PAX header whole into memory. The caller bounds the whole stream.
pub(crate) fn bound_archive_meta<R: Read>(tar: R) -> impl Read {
    TarGuard::new(tar, &NO_BUDGET, "the archive")
}

// As `bound_archive_meta`, for a layer. It also refuses a PAX header that a container runtime reads
// another way because of a value with a newline. An error names `place`.
fn bound_tar_meta<R: Read>(tar: R, place: &'static str) -> TarGuard<R> {
    TarGuard::new(tar, &NO_BUDGET, place).checking_pax()
}

// Run by `apply_image` once `read_archive` has verified every blob, so a test can rewrite the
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
