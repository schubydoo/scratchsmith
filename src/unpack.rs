//! Extract an OCI image archive back to a directory (`unpack` subcommand): read the
//! OCI-layout tarball (`pack --oci-archive`, or any skopeo/buildah OCI archive), apply its
//! layers in order into a directory, and report what landed. Pairs with `diff` — unpack two
//! images, then compare the directories. Audits an image you did not build, so every step
//! treats the archive as hostile: blobs are digest-verified, decompression is capped, both
//! extraction and whiteout deletion refuse any path that escapes the target, an entry that a
//! Go-based runtime would read another way is refused, and setuid and setgid bits are never
//! applied.

use crate::display::{escape_for_display, printable};
use crate::image::hex;
use crate::platform::Platform;
use crate::report::UnpackReport;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{BufReader, Read, Seek, Write as _};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};

// Refuse a layer that decompresses beyond this, so a tiny hostile archive with a highly
// compressible layer cannot fill the disk it is spooled to (a "decompression bomb"). Only the
// layer being applied is spooled, so for an archive file the spool holds at most this for a
// gzip layer, and MAX_ENTRY_BYTES for an uncompressed one, which is copied as it is.
const MAX_LAYER_BYTES: u64 = 2 * 1024 * 1024 * 1024;

// The most one archive entry may hold. A gzip layer can be a little larger than the layer it
// decompresses to (stored deflate blocks add 5 bytes per 64 KiB), so leave 2 MiB of room. It
// also bounds the spool copy of an uncompressed layer.
const MAX_ENTRY_BYTES: u64 = MAX_LAYER_BYTES + (MAX_LAYER_BYTES >> 10);

// The most index.json, manifest.json, or an index, manifest or config blob may hold, as `unpack`
// reads each whole into memory. The distribution registry refuses a manifest or index over 4 MiB,
// and a config is far smaller.
const MAX_JSON_BYTES: u64 = 4 * 1024 * 1024;

// The most all of an image's layers may hold together once decompressed. Each layer stops at
// MAX_LAYER_BYTES, but a manifest can list one small gzip bomb many times, and each listing
// inflates again and is written to the target.
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;

// The most layers one image manifest may list. Overlay mounts stop near 500 layers, so no
// runtime runs an image with more.
const MAX_LAYERS: usize = 500;

// The longest path an entry may have, and the longest path in the image a walk may resolve
// it to through symlinks. No image holds a path near this, and each record `unpack` keeps
// across layers holds one (TASK-351, 352).
const MAX_IMAGE_PATH: usize = 64 * 1024;

// The most directories that extracting one entry may make for the parents its path names.
const MAX_DIRS_PER_ENTRY: usize = 1024;

// The most files, directories and links all of an image's layers may make together, counting
// the parent directories that an entry's path makes, so a small archive cannot fill a
// filesystem's inodes or directory blocks (TASK-352).
const MAX_IMAGE_ENTRIES: u64 = 4_000_000;

// The most bytes of image paths that the setuid/setgid and held directory-mode records may
// take in all (TASK-351).
const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

// The most a pipe may yield in all. A pipe reports no length to bound the entries by, and every
// blob is spooled to disk.
const MAX_PIPE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

// The most archive text one error quotes. An honest path is at most PATH_MAX (4096) bytes,
// so only a hostile string (a tar long name, or a JSON string, can run to the layer cap) is
// ever cut. tar's own error chain can quote three paths (entry, `--output`, link target).
const SHOWN_MAX: usize = 8 * 1024;
const TAR_ERR_MAX: usize = 64 * 1024;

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
            Region::new(&spooled, SPOOL, digest, 0, len)
        } else if media.ends_with("tar") && blobs.in_place {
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
            Region::new(&spooled, SPOOL, digest, 0, stored_len)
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

// The image manifest for `platform` among the index's manifests, and one level down in an image
// index that one of them names, as skopeo writes a multi-arch image. A descriptor's own
// `platform` decides when it has one, as `pack --oci-archive` writes it, and the image config's
// `os`, `architecture` and `variant` otherwise, which is all an archive from 2.3.0 or earlier has.
// Exactly one image must match.
fn manifest_for(
    blobs: &Blobs,
    index: &serde_json::Value,
    platform: &Platform,
) -> Result<serde_json::Value> {
    let mut level: Vec<serde_json::Value> = index["manifests"]
        .as_array()
        .context("index.json has no manifest descriptor")?
        .clone();
    // Each platform seen, as archive text, for the message when none matches, with Docker's
    // reading when that differs. The set keeps a hostile index of many labels linear; the Vec
    // keeps the archive's order.
    let mut seen: Vec<(String, Option<String>)> = Vec::new();
    let mut seen_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Each match: its digest, its manifest, and its platform as Docker reads it, so an arm64
    // image with no variant counts as v8 (`platform::normalized`).
    let mut found: Vec<(String, serde_json::Value, crate::platform::Normalized)> = Vec::new();
    let wanted = platform.wanted();
    // A hostile index can list one large manifest many times. Parse each digest once.
    let mut handled: std::collections::HashSet<String> = std::collections::HashSet::new();
    for depth in 0..2 {
        let mut next = Vec::new();
        for descriptor in &level {
            let digest = strip_sha256(
                descriptor["digest"]
                    .as_str()
                    .context("manifest descriptor has no digest")?,
            )?;
            if !handled.insert(digest.to_owned()) {
                continue;
            }
            let manifest = checked_json(&blob(blobs, digest)?, Doc::Manifest)
                .context("parsing image manifest")?;
            if let Some(children) = manifest["manifests"].as_array() {
                // One level of nesting is what a multi-arch archive holds. Deeper is no image.
                if depth > 0 {
                    bail!("archive nests an image index more than one level deep");
                }
                next.extend(children.iter().cloned());
                continue;
            }
            let (os, arch, variant) = match descriptor["platform"].as_object() {
                Some(p) => {
                    let field = |key: &str| p.get(key).and_then(|v| v.as_str()).map(str::to_owned);
                    (field("os"), field("architecture"), field("variant"))
                }
                None => {
                    let config_digest = strip_sha256(
                        manifest["config"]["digest"]
                            .as_str()
                            .context("image manifest has no config descriptor")?,
                    )?;
                    let config = checked_json(&blob(blobs, config_digest)?, Doc::Config)
                        .context("parsing image config")?;
                    let field = |key: &str| config[key].as_str().map(str::to_owned);
                    (field("os"), field("architecture"), field("variant"))
                }
            };
            let label = [&os, &arch, &variant]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("/");
            // No OS reads as an empty one, which Docker reads as linux, as `ConfigPlatform` does.
            let image = arch.as_deref().map(|arch| {
                crate::platform::normalized(
                    os.as_deref().unwrap_or_default(),
                    arch,
                    variant.as_deref(),
                )
            });
            if !label.is_empty() && seen_set.insert(label.clone()) {
                let read_as = image.as_ref().filter(|i| {
                    os.as_ref() != Some(&i.os)
                        || arch.as_ref() != Some(&i.architecture)
                        || match &variant {
                            Some(v) => Some(v) != i.variant.as_ref(),
                            // A default filled in decides a match only when the flag names a
                            // variant.
                            None => wanted.names_variant() && i.variant.is_some(),
                        }
                });
                seen.push((label, read_as.map(ToString::to_string)));
            }
            if let Some(image) = image {
                if wanted.matches(&image) {
                    found.push((digest.to_owned(), manifest, image));
                }
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    match found.len() {
        1 => Ok(found.remove(0).1),
        0 if seen.is_empty() => {
            bail!("the archive holds no image for {platform}: none of its images names a platform")
        }
        0 => bail!(
            "the archive holds no image for {platform}{}. It holds {}",
            wanted
                .read_as(platform)
                .map(|ours| format!(" (read as {})", shown(ours, SHOWN_MAX)))
                .unwrap_or_default(),
            first_few(seen.iter().map(|(label, read_as)| match read_as {
                Some(read_as) => format!(
                    "{} (read as {})",
                    shown(label, SHOWN_MAX),
                    shown(read_as, SHOWN_MAX)
                ),
                None => shown(label, SHOWN_MAX),
            }))
        ),
        n => {
            let digests = first_few(found.iter().map(|(digest, ..)| format!("sha256:{digest}")));
            // The variant tells them apart only when they name different ones. Otherwise they
            // are one platform, under its name or an alias.
            let first = &found[0].2.variant;
            if found.iter().any(|(.., image)| image.variant != *first) {
                // Each match as Docker reads it, so they see which variant to give.
                let read_as = first_few(found.iter().map(|(.., image)| shown(image, SHOWN_MAX)));
                bail!(
                    "{n} images in the archive match {platform}: {digests}, read as {read_as}. \
                     Give the variant too, or unpack an archive of one image"
                )
            }
            bail!(
                "{n} images in the archive match {platform}: {digests}. Docker reads them as \
                 one platform, so unpack an archive of one image"
            )
        }
    }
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

// `docker load` reads a manifest.json in place of index.json when the archive has both, as
// `docker save` writes it. Refuse one that lists an image index.json does not, or another image
// for the platform `unpack` applies, so the audit and the load see one image. A multi-platform
// archive may list fewer images than its index, and that is fine.
fn docker_manifest_agrees(
    blobs: &Blobs,
    index: &serde_json::Value,
    applied: &serde_json::Value,
    docker_manifest: &[u8],
) -> Result<()> {
    let items =
        checked_json(docker_manifest, Doc::DockerManifest).context("parsing manifest.json")?;
    let items = items
        .as_array()
        .context("manifest.json is not a list of images")?;
    let images = images_in(blobs, index)?;
    let applied = image_in(applied)?;
    // The platform as `docker load` reads it: from the image's own config, never from an
    // index descriptor, which docker load does not read.
    let config_platform = |image: &Image| -> Result<Option<ConfigPlatform>> {
        if !blobs.contains_key(&image.config) {
            return Ok(None);
        }
        let config = checked_json(&blob(blobs, &image.config)?, Doc::Config)
            .context("parsing image config")?;
        let part = |key: &str| config[key].as_str().unwrap_or_default().to_owned();
        Ok(Some(ConfigPlatform {
            os: part("os"),
            architecture: part("architecture"),
        }))
    };
    let applied_platform = config_platform(&applied)?;
    for item in items {
        let path = |value: &serde_json::Value| -> Result<String> {
            let stored = value
                .as_str()
                .context("a manifest.json item names a file without a string")?;
            clean_archive_name(stored)
                .as_deref()
                .and_then(|p| p.strip_prefix("blobs/sha256/"))
                .filter(|d| !d.is_empty() && !d.contains('/'))
                .map(str::to_owned)
                .with_context(|| {
                    format!(
                        "manifest.json names {}, which is not a blob in the archive",
                        shown(stored, SHOWN_MAX)
                    )
                })
        };
        let image = Image {
            config: path(&item["Config"])?,
            layers: item["Layers"]
                .as_array()
                .context("a manifest.json item has no list of layers")?
                .iter()
                .map(path)
                .collect::<Result<_>>()?,
        };
        if image == applied {
            continue;
        }
        if !images.contains(&image) {
            bail!(
                "manifest.json, which docker load reads, lists an image (config sha256:{}) that \
                 index.json does not; refusing, as the two name different images",
                shown(&image.config, SHOWN_MAX)
            );
        }
        // A config that cannot be read could name any platform, so it counts as this one.
        let same = match (config_platform(&image)?, &applied_platform) {
            (Some(theirs), Some(ours)) => theirs.runs_as(ours),
            _ => true,
        };
        if same {
            bail!(
                "manifest.json, which docker load reads, lists another image (config sha256:{}) \
                 that a host running the image unpack applies could run too; refusing, as the two \
                 name different images",
                shown(&image.config, SHOWN_MAX)
            );
        }
    }
    Ok(())
}

// An image config's `os` and `architecture`. The variant does not matter here: one host runs
// every variant of its arch up to its own.
struct ConfigPlatform {
    os: String,
    architecture: String,
}

impl ConfigPlatform {
    // The OS and arch as Docker compares them (`platform::normalized`, which reads no OS as
    // the host's, linux, as `docker load` and `manifest_for` do).
    fn normalized(&self) -> (String, String) {
        let p = crate::platform::normalized(&self.os, &self.architecture, None);
        (p.os, p.architecture)
    }

    // Whether one host could run both this and `other`, as Docker reads them. containerd's
    // `platforms.Only` lets a host run each lower variant of its own arch, and 386 on amd64
    // and arm on arm64, so any two variants of one arch, or of those pairs, share a host.
    fn runs_as(&self, other: &ConfigPlatform) -> bool {
        let family = |p: &ConfigPlatform| {
            let (os, arch) = p.normalized();
            let arch = match arch.as_str() {
                "386" => "amd64".to_owned(),
                "arm" => "arm64".to_owned(),
                _ => arch,
            };
            (os, arch)
        };
        family(self) == family(other)
    }
}

// An image as manifest.json names it: the config's digest and each layer's, in order.
#[derive(PartialEq)]
struct Image {
    config: String,
    layers: Vec<String>,
}

// The config and layer digests an image manifest names.
fn image_in(manifest: &serde_json::Value) -> Result<Image> {
    let digest = |d: &serde_json::Value| -> Result<String> {
        Ok(strip_sha256(d["digest"].as_str().context("descriptor has no digest")?)?.to_owned())
    };
    Ok(Image {
        config: digest(&manifest["config"])?,
        layers: manifest["layers"]
            .as_array()
            .context("image manifest has no layers")?
            .iter()
            .map(digest)
            .collect::<Result<_>>()?,
    })
}

// Each image the index names whose manifest is in the archive, directly or in a nested image
// index. A multi-platform archive may hold only some of the manifests its index lists.
fn images_in(blobs: &Blobs, index: &serde_json::Value) -> Result<Vec<Image>> {
    let mut images = Vec::new();
    let mut level: Vec<serde_json::Value> =
        index["manifests"].as_array().cloned().unwrap_or_default();
    let mut handled = std::collections::HashSet::new();
    for _ in 0..2 {
        let mut next = Vec::new();
        for descriptor in &level {
            let Some(digest) = descriptor["digest"].as_str() else {
                continue;
            };
            let digest = strip_sha256(digest)?;
            if !blobs.contains_key(digest) {
                continue;
            }
            if !handled.insert(digest.to_owned()) {
                continue;
            }
            let manifest = checked_json(&blob(blobs, digest)?, Doc::Manifest)
                .context("parsing image manifest")?;
            if let Some(children) = manifest["manifests"].as_array() {
                next.extend(children.iter().cloned());
                continue;
            }
            let Ok(image) = image_in(&manifest) else {
                continue;
            };
            images.push(image);
        }
        level = next;
    }
    Ok(images)
}

// Up to the first 16 items joined by commas, then how many more. A hostile index can name
// any number of platforms, and the message should stay readable.
fn first_few(items: impl Iterator<Item = String>) -> String {
    const FEW: usize = 16;
    let mut shown: Vec<String> = Vec::new();
    let mut more = 0usize;
    for item in items {
        if shown.len() < FEW {
            shown.push(item);
        } else {
            more += 1;
        }
    }
    let mut text = shown.join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

// ` for os/arch[/variant]` from a descriptor's `platform`, quoted as archive text, or nothing
// when the descriptor names no platform.
fn platform_of(descriptor: &serde_json::Value) -> String {
    let p = &descriptor["platform"];
    let parts: Vec<&str> = ["os", "architecture", "variant"]
        .iter()
        .filter_map(|key| p[key].as_str())
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" for {}", shown(parts.join("/"), SHOWN_MAX))
    }
}

// What `read_archive` takes out of the OCI-layout tarball.
#[derive(Debug)]
struct Layout {
    // Each blob, verified, in the archive file or in a spool file.
    blobs: Blobs,
    // index.json, parsed.
    index: serde_json::Value,
    // A Docker-format manifest.json, as `docker save` writes beside the OCI layout, unparsed.
    docker_manifest: Option<Vec<u8>>,
}

// Read every blob, index.json and manifest.json out of the OCI-layout tarball, verifying each
// blob's bytes hash to the digest in its name — a tampered archive fails loudly rather than
// extracting. Each blob is hashed as it streams past, so no layer is held in memory. An archive
// file's blobs stay where they are, to be read again through the same descriptor. A pipe cannot
// be read again, so its blobs are copied to the spool file `spool`.
fn read_archive(archive: &Path, spool: std::fs::File) -> Result<Layout> {
    let file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", printable(archive)))?;
    let meta = file
        .metadata()
        .with_context(|| format!("reading {}", printable(archive)))?;
    let mut budget = archive_budget(&meta);
    let pipe = !meta.is_file();
    let mut ar = tar::Archive::new(TarGuard::new(&file, budget, pipe));
    let mut at = HashMap::new();
    let mut end = 0u64;
    let mut index_bytes = None;
    let mut docker_manifest = None;
    for entry in ar.entries().context("reading OCI archive")? {
        let mut e = entry.map_err(escape_tar_err)?;
        if read_two_ways(&mut e, "the OCI archive")? {
            continue;
        }
        let stored = e.path()?.to_string_lossy().into_owned();
        // Match the name as the tools that extract the archive read it: `tar -cf img.tar .`
        // inside a layout directory stores `./index.json`, and `/index.json`, `a/../index.json`
        // or `index.json/` name the same file to them. So no alias can hide a second index
        // from the check below. Errors still quote the stored name.
        let Some(path) = clean_archive_name(&stored) else {
            bail!(
                "refusing {} in the OCI archive: the name climbs above the archive's root",
                shown(&stored, SHOWN_MAX)
            );
        };
        let kind = e.header().entry_type();
        let digest = path.strip_prefix("blobs/sha256/").filter(|d| !d.is_empty());
        let file = digest.is_some() || path == "index.json" || path == "manifest.json";
        // A link, directory or GNU sparse entry at a name the image tools open as a file, or a link or file at
        // the blob directories, lets them read other bytes than the entry `unpack` verified.
        // The `blobs/` and `blobs/sha256/` directory entries are what a skopeo/buildah export
        // holds, so those still pass. tar fills a sparse entry's holes with zeros on read, so a
        // few header bytes can claim any size: this refuses one before reading it.
        let dir = path == "blobs" || path == "blobs/sha256";
        if (file && !kind.is_file()) || (dir && !kind.is_dir()) {
            bail!(
                "refusing {} in the OCI archive: image tools read that name as a {}, and the \
                 entry is not one",
                shown(&stored, SHOWN_MAX),
                if file { "file" } else { "directory" }
            );
        }
        if !file {
            continue; // unused, so never read
        }
        // Two index.json entries (or `index.json` and `./index.json`) can name two images. Keeping
        // the last one silently could unpack an image other tools never show. Refuse before
        // reading the second. A second manifest.json is the same for `docker load`.
        if (path == "index.json" && index_bytes.is_some())
            || (path == "manifest.json" && docker_manifest.is_some())
        {
            bail!(
                "refusing a second {path} ({}) in the OCI archive: it is not clear which image to unpack",
                shown(&stored, SHOWN_MAX)
            );
        }
        if let Some(digest) = digest {
            // A copy of a blob already seen is hashed and charged, but not stored again, so a
            // small piped archive cannot repeat one large blob to fill the target's file system.
            // tar reads a blob entry (a plain file, checked above) as its bytes in the archive
            // from `start`, which is where an archive file's blob is read again.
            let again = at.contains_key(digest);
            let start = e.raw_file_position();
            let mut out = Hashing {
                out: if again || !pipe {
                    Box::new(std::io::sink()) as Box<dyn std::io::Write>
                } else {
                    Box::new(std::io::BufWriter::with_capacity(SPOOL_BUF, &spool))
                },
                hash: Sha256::new(),
            };
            let len = read_bounded(
                &mut e,
                &mut budget,
                MAX_ENTRY_BYTES,
                pipe,
                &stored,
                &mut out,
            )?;
            out.flush()?;
            let actual = hex(out.hash.finalize());
            if actual != digest {
                bail!("blob sha256:{} does not match its content (got sha256:{actual}) — tampered archive", shown(digest, SHOWN_MAX));
            }
            if !again && pipe {
                at.insert(digest.to_string(), (end, len));
                end += len;
            } else if !again {
                at.insert(digest.to_string(), (start, len));
            }
            continue;
        }
        // Read whole into memory, so held to the JSON limit, not the entry limit.
        let mut buf = Vec::new();
        read_bounded(&mut e, &mut budget, MAX_JSON_BYTES, pipe, &stored, &mut buf)?;
        if path == "index.json" {
            index_bytes = Some(buf);
        } else {
            docker_manifest = Some(buf);
        }
    }
    let index = checked_json(
        &index_bytes.context("archive has no index.json — not an OCI image layout")?,
        Doc::Manifest,
    )
    .context("parsing index.json")?;
    drop(ar);
    Ok(Layout {
        blobs: Blobs {
            file: if pipe { spool } else { file },
            at,
            in_place: !pipe,
        },
        index,
        docker_manifest,
    })
}

// A stored name as `path.Clean` reads it once its leading `/` is dropped, which is where an
// extracting tool writes the entry: `.` parts and repeated or trailing `/` drop, and `..` takes
// back the part before it. `None` for a name that climbs above the root, which those tools
// refuse. The root itself is "".
fn clean_archive_name(name: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

// Which document `checked_json` reads, for the keys it holds to Go's reading.
#[derive(Clone, Copy)]
enum Doc {
    // An index.json, or a manifest blob, which is an image manifest or an image index.
    Manifest,
    // An image config.
    Config,
    // A `docker save` manifest.json.
    DockerManifest,
}

// The keys `unpack` reads at the top of an index or image manifest, in each descriptor, in a
// descriptor's platform, at the top of an image config, and in a manifest.json item.
const MANIFEST_KEYS: &[&str] = &["mediaType", "manifests", "layers", "config"];
const DESCRIPTOR_KEYS: &[&str] = &["mediaType", "digest", "platform"];
const PLATFORM_KEYS: &[&str] = &["os", "architecture", "variant"];
const DOCKER_ITEM_KEYS: &[&str] = &["Config", "Layers"];

// Parse image JSON, refusing an object, at a place `unpack` reads, that repeats a key or spells
// a key it reads in another case. Go's encoding/json, which Docker, containerd and skopeo use,
// matches a field name in any case, so `{"layers":[a],"Layers":[b]}` names layer b to them and
// layer a to serde_json. Objects `unpack` never reads, such as labels, may hold any keys.
fn checked_json(bytes: &[u8], doc: Doc) -> Result<serde_json::Value> {
    let raw: RawJson = serde_json::from_slice(bytes)?;
    let descriptors = |obj: &[(String, RawJson)]| -> Result<()> {
        for (key, value) in obj {
            let list: Vec<&RawJson> = match (key.as_str(), value) {
                ("manifests" | "layers", RawJson::Array(items)) => items.iter().collect(),
                ("config", value) => vec![value],
                _ => continue,
            };
            for descriptor in list {
                if let RawJson::Object(d) = descriptor {
                    keys_read_one_way(d, DESCRIPTOR_KEYS)?;
                    for (key, platform) in d {
                        if let ("platform", RawJson::Object(p)) = (key.as_str(), platform) {
                            keys_read_one_way(p, PLATFORM_KEYS)?;
                        }
                    }
                }
            }
        }
        Ok(())
    };
    match (doc, &raw) {
        (Doc::Manifest, RawJson::Object(top)) => {
            keys_read_one_way(top, MANIFEST_KEYS)?;
            descriptors(top)?;
        }
        (Doc::Config, RawJson::Object(top)) => keys_read_one_way(top, PLATFORM_KEYS)?,
        (Doc::DockerManifest, RawJson::Array(items)) => {
            for item in items {
                if let RawJson::Object(item) = item {
                    keys_read_one_way(item, DOCKER_ITEM_KEYS)?;
                }
            }
        }
        _ => {}
    }
    Ok(serde_json::from_slice(bytes)?)
}

// Refuse a repeated key, or a key that Go reads as one of `known` though it is spelled another
// way.
fn keys_read_one_way(obj: &[(String, RawJson)], known: &[&str]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for (key, _) in obj {
        if !seen.insert(key.as_str()) {
            bail!(
                "the key {} appears twice in one object; image tools may read either one",
                shown(key, SHOWN_MAX)
            );
        }
        if let Some(field) = known
            .iter()
            .find(|field| key != *field && go_fold_eq(key, field))
        {
            bail!(
                "the key {} is read as `{field}` by Go-based image tools, which match keys in \
                 any case, and not by unpack",
                shown(key, SHOWN_MAX)
            );
        }
    }
    Ok(())
}

// Whether Go's `bytes.EqualFold` takes `key` for the ASCII `field`. Besides ASCII case, Unicode
// folds the Kelvin sign to `k` and the long s to `s`. No other character folds to ASCII.
fn go_fold_eq(key: &str, field: &str) -> bool {
    let mut field = field.bytes();
    for c in key.chars() {
        let folded = match c {
            '\u{212A}' => b'k',
            '\u{17F}' => b's',
            c if c.is_ascii() => (c as u8).to_ascii_lowercase(),
            _ => return false,
        };
        if field.next().map(|b| b.to_ascii_lowercase()) != Some(folded) {
            return false;
        }
    }
    field.next().is_none()
}

// A JSON value that keeps every object's keys as written, repeats included, which
// `serde_json::Value` folds into one.
enum RawJson {
    Object(Vec<(String, RawJson)>),
    Array(Vec<RawJson>),
    Other,
}

impl<'de> serde::Deserialize<'de> for RawJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RawJson;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<RawJson, A::Error> {
                let mut obj = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    obj.push((key, map.next_value()?));
                }
                Ok(RawJson::Object(obj))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<RawJson, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(RawJson::Array(items))
            }
            fn visit_bool<E>(self, _: bool) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_str<E>(self, _: &str) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_unit<E>(self) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

// The entries read can never hold more bytes than the archive file itself. A pipe reports no
// length, so it gets a fixed budget.
fn archive_budget(meta: &std::fs::Metadata) -> u64 {
    if meta.is_file() {
        meta.len()
    } else {
        MAX_PIPE_BYTES
    }
}

// Copy one archive entry of at most `cap` bytes to `out`, charging it to `budget` (what the
// archive can still hold), and return its length. Bytes past the budget were never stored in the
// file, only synthesized by the reader. The cap holds for a large or a sparse file on disk, whose
// budget is its length. `pipe` says the budget is `MAX_PIPE_BYTES`, so the error names the limit
// that was hit.
fn read_bounded(
    entry: impl Read,
    budget: &mut u64,
    cap: u64,
    pipe: bool,
    name: &str,
    out: &mut impl std::io::Write,
) -> Result<u64> {
    let mut entry = entry.take((*budget).min(cap).saturating_add(1));
    let mut chunk = vec![0u8; SPOOL_BUF];
    let mut len = 0u64;
    loop {
        let n = match entry.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        out.write_all(&chunk[..n])?;
        len += n as u64;
    }
    if len > cap {
        let mib = if cap >= 1 << 20 {
            // Every MiB-sized cap is a whole number of MiB, so this never rounds down.
            debug_assert_eq!(cap % (1 << 20), 0);
            format!(" ({} MiB)", cap >> 20)
        } else {
            String::new()
        };
        bail!(
            "OCI archive entry {} is larger than {cap} bytes{mib}; refusing",
            shown(name, SHOWN_MAX)
        );
    }
    if len > *budget && pipe {
        bail!(
            "OCI archive entry {} takes the piped archive past {MAX_PIPE_BYTES} bytes (16 GiB); \
             refusing",
            shown(name, SHOWN_MAX)
        );
    }
    if len > *budget {
        bail!(
            "OCI archive entry {} holds more bytes than the archive itself; refusing",
            shown(name, SHOWN_MAX)
        );
    }
    *budget -= len;
    Ok(len)
}

// The most one tar meta entry in the OCI archive may hold: a GNU long name or long link, a PAX
// header, or a GNU sparse entry's extension blocks. tar reads each whole into memory before
// `read_archive` sees the entry it describes, so no budget there charges it (TASK-363). An OCI
// layout's names are a few hundred bytes.
const META_MAX: u64 = 1024 * 1024;

// The OCI archive as tar reads it, charging every byte tar takes to `max` (the archive budget),
// headers and skipped entries too, and following the tar structure as it passes, so a meta entry
// over `META_MAX` fails before tar reads its body (TASK-363). It walks the archive as tar 0.4
// does: a PAX header's `size` sets the length of the next entry that is not an extension header,
// a GNU sparse header's extension blocks come before its data, and the first zero block ends it.
// Where tar itself refuses a header, it stops following, since tar stops there too.
struct TarGuard<R> {
    inner: R,
    read: u64,
    max: u64,
    pipe: bool,
    // Where the next header or sparse extension block starts, while it still follows tar.
    next: Option<u64>,
    at: Block,
    block: Vec<u8>,
    // The body of a PAX header that tar is reading, and where its data ends.
    pax: Option<(Vec<u8>, u64)>,
    // A read PAX header that applies to the next entry: the `size` it sets, if any.
    pending: Option<Option<u64>>,
}

#[derive(Clone, Copy)]
enum Block {
    Header,
    // A GNU sparse extension block, with the blocks the chain may still take and the length of
    // the data that follows the chain.
    SparseExt { left: u64, size: u64 },
}

impl<R: Read> TarGuard<R> {
    fn new(inner: R, max: u64, pipe: bool) -> Self {
        TarGuard {
            inner,
            read: 0,
            max,
            pipe,
            next: Some(0),
            at: Block::Header,
            block: Vec::with_capacity(512),
            pax: None,
            pending: None,
        }
    }

    // Follow `data`, the bytes tar just read, which end at `self.read`.
    fn follow(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        let mut pos = self.read - data.len() as u64;
        while !data.is_empty() {
            let Some(next) = self.next else {
                return Ok(());
            };
            if pos < next {
                let n = usize::try_from(next - pos).map_or(data.len(), |gap| gap.min(data.len()));
                if let Some((body, end)) = &mut self.pax {
                    if pos < *end {
                        let keep = usize::try_from(*end - pos).map_or(n, |left| left.min(n));
                        body.extend_from_slice(&data[..keep]);
                    }
                }
                pos += n as u64;
                data = &data[n..];
                continue;
            }
            let n = (512 - self.block.len()).min(data.len());
            self.block.extend_from_slice(&data[..n]);
            pos += n as u64;
            data = &data[n..];
            if self.block.len() == 512 {
                let block = std::mem::take(&mut self.block);
                match self.at {
                    Block::Header => self.header(&block, pos)?,
                    Block::SparseExt { left, size } => self.sparse_ext(&block, pos, left, size)?,
                }
            }
        }
        Ok(())
    }

    // A header block that ends at `end`.
    fn header(&mut self, block: &[u8], end: u64) -> std::io::Result<()> {
        if block.iter().all(|&b| b == 0) {
            self.next = None;
            return Ok(());
        }
        let header = tar::Header::from_byte_slice(block);
        let sum = block[..148]
            .iter()
            .chain(&block[156..])
            .fold(0u32, |a, &b| a + u32::from(b))
            + 8 * 32;
        let Ok(mut size) = header.entry_size() else {
            self.next = None;
            return Ok(());
        };
        if header.cksum().ok() != Some(sum) {
            self.next = None;
            return Ok(());
        }
        let kind = header.entry_type();
        let recognized = header.as_gnu().is_some() || header.as_ustar().is_some();
        let extension = kind.is_gnu_longname()
            || kind.is_gnu_longlink()
            || kind.is_pax_local_extensions()
            || kind.is_pax_global_extensions();
        if let Some((body, _)) = self.pax.take() {
            self.pending = Some(pax_size(&body));
        }
        if !extension {
            if let Some(Some(pax)) = self.pending {
                size = pax;
            }
        }
        let buffered = recognized
            && (kind.is_gnu_longname() || kind.is_gnu_longlink() || kind.is_pax_local_extensions());
        if buffered && size > META_MAX {
            let what = if kind.is_pax_local_extensions() {
                "PAX header"
            } else if kind.is_gnu_longname() {
                "GNU long name"
            } else {
                "GNU long link"
            };
            return Err(std::io::Error::other(format!(
                "refusing a {what} of {size} bytes in the OCI archive, over the limit of \
                 {META_MAX}; an OCI layout's names are a few hundred bytes"
            )));
        }
        if !buffered {
            // tar hands this entry to `read_archive`, with any PAX header before it.
            self.pending = None;
        }
        if recognized && kind.is_pax_local_extensions() {
            self.pax = Some((Vec::new(), end + size));
        }
        if !buffered && kind.is_gnu_sparse() {
            match header.as_gnu() {
                Some(gnu) if gnu.is_extended() => {
                    self.next = Some(end);
                    self.at = Block::SparseExt {
                        left: META_MAX / 512,
                        size,
                    };
                    return Ok(());
                }
                Some(_) => {}
                None => {
                    self.next = None;
                    return Ok(());
                }
            }
        }
        self.after(end, size);
        Ok(())
    }

    // A sparse extension block that ends at `end`.
    fn sparse_ext(&mut self, block: &[u8], end: u64, left: u64, size: u64) -> std::io::Result<()> {
        if left == 0 {
            return Err(std::io::Error::other(format!(
                "refusing a GNU sparse entry in the OCI archive whose extension blocks run past \
                 {META_MAX} bytes"
            )));
        }
        // `isextended`, at byte 504 of an extension block.
        if block[504] == 1 {
            self.next = Some(end);
            self.at = Block::SparseExt {
                left: left - 1,
                size,
            };
        } else {
            self.after(end, size);
        }
        Ok(())
    }

    // The next header follows `size` bytes of data that start at `start`, padded to a block.
    fn after(&mut self, start: u64, size: u64) {
        self.at = Block::Header;
        self.next = size
            .checked_add(511)
            .and_then(|padded| start.checked_add(padded & !511));
    }
}

// The `size` a PAX header sets, read as tar 0.4 reads it: the first `size` record, and none
// when a record before it is malformed or its value is not a number.
fn pax_size(body: &[u8]) -> Option<u64> {
    for record in tar::PaxExtensions::new(body) {
        let record = record.ok()?;
        if record.key() != Ok("size") {
            continue;
        }
        return record.value().ok()?.parse().ok();
    }
    None
}

impl<R: Read> Read for TarGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.max {
            return Err(std::io::Error::other(if self.pipe {
                format!("the piped OCI archive runs past {MAX_PIPE_BYTES} bytes (16 GiB); refusing")
            } else {
                "the OCI archive grew while unpack read it; refusing".to_string()
            }));
        }
        self.follow(&buf[..n])?;
        Ok(n)
    }
}

/// Archive text for a line `unpack`'s caller prints: escaped, bounded and quoted, as this
/// module's own errors show it.
pub(crate) fn shown_archive_text(text: &str) -> String {
    shown(text, SHOWN_MAX)
}

// What extraction remembers across layers, keyed by image path.
#[derive(Default)]
struct Applied {
    // The paths whose setuid or setgid bit this extraction cleared, as the final image has
    // them: a later layer that rewrites a path without the bit, or a whiteout that deletes
    // it, takes it off again.
    setid: std::collections::BTreeSet<PathBuf>,
    // Directory modes without owner rwx, held back until the last layer so that a user who is
    // not root can still write into the directory. The setuid and setgid bits are masked.
    dir_modes: std::collections::BTreeMap<PathBuf, u32>,
    // The entries and directories made so far, against MAX_IMAGE_ENTRIES.
    made: u64,
    // The path bytes ever added to the two records above and to `linked_names`, against
    // MAX_RECORD_BYTES.
    recorded: u64,
    // Hard links (TASK-375). Docker sets a link entry's mode on the file that the link and its
    // target share, so whether that file is setuid or setgid is the last such entry's word,
    // for every name of it. `linked_names` holds each target and link name, and `linked`
    // the setuid or setgid state that the last entry gave each file, by its identity.
    linked_names: std::collections::BTreeSet<PathBuf>,
    linked: HashMap<DirId, bool>,
}

impl Applied {
    // Count `n` more files, directories or links made in the image.
    fn make(&mut self, n: u64) -> Result<()> {
        self.made += n;
        if self.made > MAX_IMAGE_ENTRIES {
            bail!(
                "the image's layers make more than {MAX_IMAGE_ENTRIES} files, directories and \
                 links in all; refusing"
            );
        }
        Ok(())
    }

    // Record whether `image` is setuid or setgid.
    fn mark_setid(&mut self, image: &Path, setid: bool) -> Result<()> {
        if !setid {
            self.setid.remove(image);
        } else if self.setid.insert(image.to_path_buf()) {
            self.record(image)?;
        }
        Ok(())
    }

    // Charge a path newly added to the setid, dir_modes or linked_names record.
    fn record(&mut self, image: &Path) -> Result<()> {
        self.recorded += image.as_os_str().len() as u64;
        if self.recorded > MAX_RECORD_BYTES {
            bail!(
                "the image's setuid, setgid, restricted directory and hard link paths run past \
                 {MAX_RECORD_BYTES} bytes in all; refusing"
            );
        }
        Ok(())
    }
}

// Drop everything under `path` from both records, and `path` itself unless `keep_self`: a
// whiteout removed them. `Path` orders by component, so the descendants sit right after
// `path`, and a range walk touches only them. A `retain` over the whole record per whiteout
// would let a hostile layer make this quadratic.
fn forget_under(applied: &mut Applied, path: &Path, keep_self: bool) {
    let under = |p: &&PathBuf| p.starts_with(path);
    let gone_too = |p: &&PathBuf| !(keep_self && p.as_path() == path);
    let gone: Vec<PathBuf> = applied
        .setid
        .range(path.to_path_buf()..)
        .take_while(under)
        .filter(gone_too)
        .cloned()
        .collect();
    for p in gone {
        applied.setid.remove(&p);
    }
    let gone: Vec<PathBuf> = applied
        .dir_modes
        .range(path.to_path_buf()..)
        .map(|(p, _)| p)
        .take_while(under)
        .filter(gone_too)
        .cloned()
        .collect();
    for p in gone {
        applied.dir_modes.remove(&p);
    }
}

// Apply one layer's tar into `dest`: first honor its whiteouts (deletions of lower layers),
// then extract its real files. Both paths refuse anything that escapes `dest`.
fn apply_layer<R: Read + Seek>(mut tar: R, dest: &Path, applied: &mut Applied) -> Result<usize> {
    let dest_canon =
        std::fs::canonicalize(dest).with_context(|| format!("resolving {}", printable(dest)))?;

    // Pass 1: read the whole layer before changing anything, so a refused layer leaves `dest`
    // as it was. Then honor its whiteouts: `.wh.<name>` deletes `<name>`; `.wh..wh..opq` clears
    // the directory.
    // Every marker path is cleaned before any is applied, so a refused one leaves `dest` as it
    // was.
    let scan = scan_layer(&mut tar)?;
    // Refuse a layer that holds more entries than the image may make before it changes
    // anything. The walks below count the parent directories that entries make too.
    if applied.made + scan.entries.len() as u64 > MAX_IMAGE_ENTRIES {
        applied.make(scan.entries.len() as u64)?;
    }
    let markers = scan
        .markers
        .iter()
        .map(|p| clean_marker_path(p))
        .collect::<Result<Vec<_>>>()?;
    read_paths_two_ways(&dest_canon, &scan.entries, &markers)?;
    for path in markers {
        let Some(name) = path.file_name() else {
            continue;
        };
        if let Some(stripped) = name.as_bytes().strip_prefix(b".wh.") {
            let stripped = OsStr::from_bytes(stripped);
            apply_whiteout(
                &dest_canon,
                dest,
                path.parent().unwrap_or(Path::new("")),
                stripped,
                applied,
            )?;
        }
    }

    // Pass 2: real files (skip the whiteout markers themselves).
    let mut count = 0usize;
    tar.rewind().context("reading the layer again")?;
    let mut ar = tar::Archive::new(tar);
    ar.set_preserve_permissions(true);
    // Never apply setuid/setgid from the archive: extracted files belong to whoever runs
    // unpack, so a kept bit plants a setuid binary owned by that user (root, run as root).
    // The mask is applied after preserve, so the sticky bit and 0o777 stay as authored.
    ar.set_mask(0o6000);
    ar.set_overwrite(true);
    // The symlinks this layer writes, by identity. The walk to an entry's parent follows only
    // these (TASK-430): a path through one of them to a lower layer's link would otherwise get
    // past pass 1, which reads the path's text only.
    let mut own_links: std::collections::HashSet<DirId> = std::collections::HashSet::new();
    // The root, opened at the first entry and held for the pass, so an entry does not open it
    // again by path.
    let mut root_fd = None;
    let mut fast = true;
    for entry in ar.entries()? {
        let mut e = entry.map_err(escape_tar_err)?;
        // scan_layer refused every other entry that a runtime reads another way.
        if e.header().entry_type().is_pax_global_extensions() {
            continue;
        }
        let path = e.path()?.into_owned();
        if is_marker(&path) {
            continue;
        }
        let rel = entry_rel(&path)?;
        // Only `/` or `.`: that names `dest` itself, which tar leaves alone.
        let Some(name) = rel.file_name().map(OsStr::to_os_string) else {
            count += 1;
            continue;
        };
        // The parent is walked inside the image, so a symlink this layer made earlier is
        // followed as the runtime follows it. tar resolved it on the host. A symlink from an
        // earlier layer was refused in pass 1 when the path names it (TASK-315), and here when
        // the walk reaches it through one of this layer's links (TASK-430).
        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let mut made = 0;
        let extracting = || format!("extracting {}", shown(path.display(), SHOWN_MAX));
        let root = held_root(&mut root_fd, &dest_canon, parent_rel).with_context(extracting)?;
        let (parent, parent_image) = make_dir_in_root(
            &dest_canon,
            root,
            parent_rel,
            &own_links,
            &mut made,
            &mut fast,
        )
        .with_context(extracting)?;
        applied.make(made as u64 + 1)?;
        let image = parent_image.join(&name);
        let kind = e.header().entry_type();
        replace_existing(
            &parent,
            &dest.join(parent_rel),
            &name,
            &image,
            kind.is_dir(),
            applied,
        )?;
        // The mask clears the bits on disk; remember where, so the report can say so.
        let setid = e.header().mode().is_ok_and(|m| m & 0o6000 != 0);
        applied.mark_setid(&image, setid)?;
        if kind.is_hard_link() {
            let target = hard_link_in_root(&dest_canon, root, &mut e, &path, &parent, &name)?;
            link_mode(&mut e, &parent, &name, &image, &target, setid, applied)?;
        } else {
            // tar writes through the parent the walk opened, as /proc/self/fd/N/<name>, so the
            // kernel starts from that directory. The path stays short however deep the entry is
            // (a full host path past PATH_MAX failed, TASK-251), and a symlink swapped into the
            // path after the walk cannot move the write. `chmod_fd` already relies on /proc.
            let target = Path::new(&format!("/proc/self/fd/{}", parent.as_raw_fd())).join(&name);
            e.unpack(&target).map_err(escape_tar_err).with_context(|| {
                format!(
                    "extracting {} through /proc/self/fd (is /proc mounted?)",
                    shown(image.display(), SHOWN_MAX)
                )
            })?;
            // A new file can take the inode number of a linked file that is gone.
            if !applied.linked.is_empty() {
                if let Ok(stat) =
                    rustix::fs::statat(&parent, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                {
                    applied.linked.remove(&DirId::of(&stat));
                }
            }
            if kind.is_symlink() {
                let stat =
                    rustix::fs::statat(&parent, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                        .with_context(|| format!("stat {}", shown(image.display(), SHOWN_MAX)))?;
                own_links.insert(DirId::of(&stat));
            }
        }
        if kind.is_dir() {
            hold_dir_mode(
                &parent,
                &name,
                &image,
                e.header().mode().map_err(escape_tar_err)?,
                applied,
            )?;
        }
        count += 1;
    }
    Ok(count)
}

// An entry's path inside the image, read as tar reads it: leading `/` and `.` parts drop, and a
// `..` part is refused loudly, since a silently-dropped entry ships a rootfs that does not match
// the image.
fn entry_rel(path: &Path) -> Result<PathBuf> {
    let mut rel = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(n) => rel.push(n),
            Component::ParentDir => bail!(
                "refusing to extract an entry that escapes the target: {}",
                shown(path.display(), SHOWN_MAX)
            ),
            _ => {}
        }
    }
    Ok(rel)
}

// A whiteout marker's path, cleaned inside the image root as Docker cleans it (Go's
// `filepath.Clean`): `.` parts drop, and `..` takes back the part before it, so
// `etc/../etc/.wh.keep` deletes `etc/keep` (TASK-250). A rooted path cannot climb above `/`,
// so `/../etc/.wh.keep` is `/etc/.wh.keep`, and the leading `/` then drops as an entry's does.
// A relative path whose `..` climbs above the root is refused, as Docker refuses it.
fn clean_marker_path(path: &Path) -> Result<PathBuf> {
    let rooted = path.has_root();
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(n) => clean.push(n),
            Component::ParentDir if !clean.pop() && !rooted => bail!(
                "refusing a whiteout that leaves the image root: {}",
                shown(path.display(), SHOWN_MAX)
            ),
            _ => {}
        }
    }
    Ok(clean)
}

// What one layer holds, read before anything is written: its whiteout markers as stored, and
// every other entry's path in the image with whether it is a directory, and where it first
// comes in the tar and what it is there, since extraction goes in tar order.
struct LayerScan {
    markers: Vec<PathBuf>,
    entries: HashMap<PathBuf, LayerEntry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lower {
    Link,
    Dir,
    Other,
}

struct LayerEntry {
    // A directory at every point the layer adds the path, so a later directory entry does not
    // hide an earlier file or symlink that a whiteout beneath it would act through (TASK-429).
    dir: bool,
    first: usize,
    first_dir: bool,
}

// A whiteout marker, matched on the name's bytes, so a name that is not UTF-8 is one too
// (TASK-311, TASK-343).
fn is_marker(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n.as_bytes().starts_with(b".wh."))
}

// Read one layer's tar end to end, refusing what the extraction would get wrong, and return
// a `LayerScan` of it. A truncated entry fails as tar reads past it. tar stops at the
// first zero block, but a reader that goes on (GNU tar `--ignore-zeros`) would find whatever
// follows, so the rest must be zeros too. An entry with a `..` part, or a hard link whose name
// climbs above the root, fails here too, before a whiteout deletes anything (TASK-255). A
// sparse entry fails here, before any file is written: tar expands its holes, so a few header
// bytes can claim any size on disk, and no layer writer emits one (Go's archive/tar, which
// Docker and BuildKit use, cannot).
fn scan_layer<R: Read>(mut tar: R) -> Result<LayerScan> {
    let mut whiteouts = Vec::new();
    let mut entries: HashMap<PathBuf, LayerEntry> = HashMap::new();
    for entry in tar::Archive::new(&mut tar).entries()? {
        let mut e = entry.map_err(escape_tar_err).context("reading layer")?;
        if read_two_ways(&mut e, "a layer")? {
            continue;
        }
        let path = e.path()?.into_owned();
        if path.as_os_str().len() > MAX_IMAGE_PATH {
            bail!(
                "refusing entry {} in a layer: its path runs past {MAX_IMAGE_PATH} bytes",
                shown(path.display(), SHOWN_MAX)
            );
        }
        let sparse = is_sparse(&mut e).with_context(|| {
            format!(
                "refusing a malformed PAX record on entry {} in a layer",
                shown(path.display(), SHOWN_MAX)
            )
        })?;
        if sparse {
            bail!(
                "refusing sparse entry {} in a layer",
                shown(path.display(), SHOWN_MAX)
            );
        }
        if is_marker(&path) {
            whiteouts.push(path);
        } else {
            let rel = entry_rel(&path)?;
            if e.header().entry_type().is_hard_link() {
                hard_link_rel(&e, &path)?;
            }
            // The legacy form of a directory, as tar unpacks it (TASK-324).
            let dir = e.header().entry_type().is_dir() || e.path_bytes().ends_with(b"/");
            let first = entries.len();
            entries
                .entry(rel)
                .and_modify(|seen| seen.dir &= dir)
                .or_insert(LayerEntry {
                    dir,
                    first,
                    first_dir: dir,
                });
        }
    }
    // `tar` now stands where tar stopped reading.
    let mut rest = vec![0u8; SPOOL_BUF];
    loop {
        let n = match tar.read(&mut rest) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context("reading layer")),
        };
        if rest[..n].iter().any(|&b| b != 0) {
            bail!("layer has data after the end of its tar archive; refusing");
        }
    }
    Ok(LayerScan {
        markers: whiteouts,
        entries,
    })
}

// Refuse a layer whose whiteouts or entries a runtime places another way, before it changes
// anything. Runtimes disagree here among themselves, so unpack shows no tree for it.
// - An opaque marker at the image root (TASK-321): unpack cleared every lower layer, which an
//   overlay runtime keeps.
// - A marker and an entry for the same path, or beneath it (TASK-330): one runtime deletes the
//   lower files and another merges them back.
// - A marker beneath a symlink or file that this layer adds (TASK-347): unpack applied the
//   marker before the layer's own entries existed.
// - A marker or entry beneath a symlink that an earlier layer made (TASK-315): unpack followed
//   it, where a runtime that extracts each layer on its own does not. This reads the path's text
//   only, so an entry that reaches that link through the layer's own link is refused later, by
//   the walk that makes its parent (TASK-430).
fn read_paths_two_ways(
    dest: &Path,
    entries: &HashMap<PathBuf, LayerEntry>,
    markers: &[PathBuf],
) -> Result<()> {
    // Every entry and each directory above it, to find a marker that names one.
    let mut held: std::collections::HashSet<&Path> = std::collections::HashSet::new();
    for path in entries.keys() {
        held.extend(path.ancestors().filter(|a| !a.as_os_str().is_empty()));
    }
    // What a path in the image was before this layer: a symlink, a directory, or neither.
    // Cached, since many entries share their parents. Read only after every shorter part has
    // passed, so the read never follows a lower link.
    let mut lower: HashMap<PathBuf, Lower> = HashMap::new();
    let mut lower_at = |rel: &Path| -> Lower {
        *lower.entry(rel.to_path_buf()).or_insert_with(|| {
            match std::fs::symlink_metadata(dest.join(rel)) {
                Ok(m) if m.file_type().is_symlink() => Lower::Link,
                Ok(m) if m.is_dir() => Lower::Dir,
                _ => Lower::Other,
            }
        })
    };
    // The parts above `rel`, shortest first: `a`, `a/b` for `a/b/c`.
    let above = |rel: &Path| -> Vec<PathBuf> {
        let mut parts: Vec<PathBuf> = rel
            .ancestors()
            .skip(1)
            .filter(|a| !a.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .collect();
        parts.reverse();
        parts
    };
    for marker in markers {
        let shown_marker = || shown(marker.display(), SHOWN_MAX);
        let parent = marker.parent().unwrap_or(Path::new(""));
        let name = marker.file_name().map_or(&b""[..], |n| n.as_bytes());
        if name == b".wh..wh..opq" && parent.as_os_str().is_empty() {
            bail!(
                "refusing a layer with an opaque whiteout at the image root ({}): runtimes \
                 disagree on whether it clears the layers below",
                shown_marker()
            );
        }
        let stripped = &name[b".wh.".len().min(name.len())..];
        if !stripped.is_empty() && stripped != b"." && stripped != b".." && name != b".wh..wh..opq"
        {
            let target = parent.join(OsStr::from_bytes(stripped));
            if held.contains(target.as_path()) {
                bail!(
                    "refusing a layer that both deletes {} and holds an entry there: runtimes \
                     disagree on whether the lower files stay",
                    shown(target.display(), SHOWN_MAX)
                );
            }
        }
        for part in above(marker) {
            if entries.get(&part).is_some_and(|e| !e.dir) {
                bail!(
                    "refusing whiteout {}: it lies beneath {}, which the same layer adds as a \
                     file or symlink",
                    shown_marker(),
                    shown(part.display(), SHOWN_MAX)
                );
            }
            if lower_at(&part) == Lower::Link {
                bail!(
                    "refusing whiteout {}: it lies beneath {}, a symlink from a lower layer, \
                     which runtimes do not all follow",
                    shown_marker(),
                    shown(part.display(), SHOWN_MAX)
                );
            }
        }
    }
    for (path, entry) in entries {
        for part in above(path) {
            // This layer replaces that path itself before the entry, so what lies beneath is
            // its own. Made after it, the lower link is still there when the entry is written.
            // A directory over a lower directory merges with it and keeps what lies beneath,
            // so the deeper parts are checked as if the layer had not made it.
            let replaced = entries.get(&part).is_some_and(|e| {
                e.first < entry.first && (!e.first_dir || lower_at(&part) != Lower::Dir)
            });
            if replaced {
                break;
            }
            if lower_at(&part) == Lower::Link {
                bail!(
                    "refusing entry {}: it lies beneath {}, a symlink from a lower layer, which \
                     runtimes do not all follow",
                    shown(path.display(), SHOWN_MAX),
                    shown(part.display(), SHOWN_MAX)
                );
            }
        }
    }
    Ok(())
}

// Refuse an entry that a Go-based runtime reads another way than tar does here, before anything
// is written. `Ok(true)` is a PAX global header, which carries no file: Docker and containerd
// skip it, so the caller skips it too (TASK-312).
// - A header that is neither ustar 00 nor GNU (TASK-328). tar folds `L`, `K` and `x` headers into
//   the next entry only under those two formats, so under another one they become entries of
//   their own. No layer writer that Docker or BuildKit uses emits one.
// - A meta entry (`x`, `L`, `K`) that reached the caller anyway (TASK-312, TASK-328).
// - A header-only entry (directory, link, device, FIFO) whose size is not 0 (TASK-317, 329,
//   332). tar skips that many bytes as its data, but Go ignores the size and reads them as the
//   next entries, so a runtime extracts files that unpack never sees.
// - A non-directory entry whose name ends in `/` (TASK-312, TASK-324). tar makes it a
//   directory, as old BSD tar did, but Go writes the file and its content. Under the legacy
//   `\0` type flag Go makes a directory instead and reads any data as further entries, and
//   extraction here would not keep a lower layer's directory there, so that is refused too.
fn read_two_ways<R: Read>(e: &mut tar::Entry<'_, R>, place: &str) -> Result<bool> {
    let header = e.header();
    let kind = header.entry_type();
    let name = || shown(String::from_utf8_lossy(&e.path_bytes()), SHOWN_MAX);
    if header.as_ustar().is_none() && header.as_gnu().is_none() {
        bail!(
            "refusing entry {} in {place}: its tar header is neither ustar nor GNU, and container \
             runtimes read such a header differently",
            name()
        );
    }
    if kind.is_pax_global_extensions() {
        return Ok(true);
    }
    if kind.is_pax_local_extensions() || kind.is_gnu_longname() || kind.is_gnu_longlink() {
        bail!(
            "refusing entry {} in {place}: a tar extension header that describes no file",
            name()
        );
    }
    let header_only = kind.is_dir()
        || kind.is_symlink()
        || kind.is_hard_link()
        || kind.is_character_special()
        || kind.is_block_special()
        || kind.is_fifo();
    if header_only && (e.size() != 0 || header.entry_size().map_err(escape_tar_err)? != 0) {
        bail!(
            "refusing entry {} in {place}: a directory, link, device or FIFO entry with a size \
             that is not 0, which container runtimes read as further entries",
            name()
        );
    }
    prefix_read_two_ways(header.as_bytes())
        .with_context(|| format!("entry {} in {place}", name()))?;
    if header.mode().is_err() && (kind.is_dir() || go_numeric(&header.as_old().mode) != Some(0)) {
        // TASK-342: Go skips leading NULs and reads base-256, so a mode tar cannot parse may be
        // setuid in the runtime while unpack records nothing. A blank mode is 0 to Go, and tar
        // then leaves a file's default, as before. A directory's mode is held for the end of
        // the layer, which needs tar to read it, so a blank one is refused here, before any
        // entry of the layer is written.
        bail!(
            "refusing entry {} in {place}: its mode field is not a plain octal number",
            name()
        );
    }
    if !kind.is_dir() && e.path_bytes().ends_with(b"/") {
        bail!(
            "refusing entry {} in {place}: its name ends in `/` but it is not a directory, which \
             tar and container runtimes extract as different files",
            name()
        );
    }
    let shown_name = name();
    pax_read_two_ways(e).with_context(|| format!("refusing entry {shown_name} in {place}"))?;
    Ok(false)
}

// The name prefix Go reads from a header, where tar reads another (TASK-318). Go reads a star
// header's prefix as 131 bytes, and the 155-byte ustar prefix of an old GNU header whose atime
// or ctime does not parse, which pre-1.8 Go wrote. tar reads 155 bytes, and no prefix for GNU.
fn prefix_read_two_ways(block: &[u8]) -> Result<()> {
    let cut = |b: &[u8]| {
        b.iter()
            .position(|&c| c == 0)
            .map_or(b, |n| &b[..n])
            .to_vec()
    };
    let magic = &block[257..263];
    let (go, tar) = if magic == b"ustar\0" && &block[508..512] == b"tar\0" {
        (cut(&block[345..476]), cut(&block[345..500]))
    } else if magic == b"ustar " {
        let bad = |f: &[u8]| f[0] != 0 && go_numeric(f).is_none();
        let prefix = cut(&block[345..500]);
        let go = if (bad(&block[345..357]) || bad(&block[357..369])) && prefix.is_ascii() {
            prefix
        } else {
            Vec::new()
        };
        (go, Vec::new())
    } else {
        return Ok(());
    };
    if go != tar {
        bail!(
            "refusing it: container runtimes read its name prefix as {}, not {}",
            shown(String::from_utf8_lossy(&go), SHOWN_MAX),
            shown(String::from_utf8_lossy(&tar), SHOWN_MAX)
        );
    }
    Ok(())
}

// A numeric field as Go's tar reader parses it (`parseNumeric`): base-256 that fits an i64,
// negative when its sign bit is set, or octal padded with spaces and NULs. `None` where Go
// fails.
fn go_numeric(field: &[u8]) -> Option<i64> {
    if field[0] & 0x80 != 0 {
        let inv = if field[0] & 0x40 != 0 { 0xff } else { 0 };
        let mut x: u64 = 0;
        for (i, &c) in field.iter().enumerate() {
            let c = if i == 0 { (c ^ inv) & 0x7f } else { c ^ inv };
            if x >> 56 != 0 {
                return None;
            }
            x = x << 8 | u64::from(c);
        }
        if x >> 63 != 0 {
            return None;
        }
        // Go returns `^int64(x)` for a negative field, so eight 0xff bytes are -1, not 0.
        let x = x as i64;
        return Some(if inv == 0xff { !x } else { x });
    }
    let pad = |c: &u8| *c == b' ' || *c == 0;
    let start = field.iter().position(|c| !pad(c)).unwrap_or(field.len());
    let end = field.iter().rposition(|c| !pad(c)).map_or(start, |n| n + 1);
    let digits = &field[start..end];
    let digits = digits
        .iter()
        .position(|&c| c == 0)
        .map_or(digits, |n| &digits[..n]);
    if digits.is_empty() {
        return Some(0);
    }
    if !digits.iter().all(|c| (b'0'..=b'7').contains(c)) {
        return None;
    }
    // Go parses a uint64 and converts it, so a value past i64::MAX wraps, as it does there.
    std::str::from_utf8(digits)
        .ok()
        .and_then(|d| u64::from_str_radix(d, 8).ok())
        .map(|v| v as i64)
}

// PAX records and GNU long names that tar and Go resolve differently (TASK-314): tar takes the
// first of a repeated `path`, `linkpath` or `size`, Go the last; tar uses an empty value, Go keeps
// the header's; tar skips a `size` that does not parse, Go fails. An empty GNU long name or link
// leaves tar with no name, where Go keeps the header's.
fn pax_read_two_ways<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<()> {
    let header_size = e.header().entry_size().map_err(escape_tar_err)?;
    if let Some(exts) = e.pax_extensions().map_err(escape_tar_err)? {
        let mut seen: Vec<&[u8]> = Vec::new();
        for ext in exts.flatten() {
            let key = ext.key_bytes();
            if !matches!(key, b"path" | b"linkpath" | b"size") {
                continue;
            }
            let value = ext.value_bytes();
            let k = String::from_utf8_lossy(key);
            if seen.contains(&key) {
                bail!("its PAX header gives `{k}` twice, and container runtimes keep the last");
            }
            seen.push(key);
            if value.is_empty() {
                bail!("its PAX header gives an empty `{k}`, which container runtimes ignore");
            }
            if key == b"size" {
                let size = std::str::from_utf8(value)
                    .ok()
                    .filter(|v| v.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|v| v.parse::<u64>().ok());
                match size {
                    None => bail!("its PAX header gives a `size` that is not a number"),
                    Some(n) if header_size != 0 && n != header_size => bail!(
                        "its PAX header gives a `size` of {n}, but its tar header says {header_size}"
                    ),
                    Some(_) => {}
                }
            }
        }
    }
    // Only an empty GNU long name leaves tar with an empty name here: an empty PAX `path`
    // failed above, and a header named `.` or `/` reads as itself. Go ignores the long name and
    // keeps the name it read before, the PAX `path` or the header's, so every empty name is
    // refused, `.` and `/` included: tar would skip that entry as the image root.
    if e.path_bytes().is_empty() {
        bail!("its name is empty, where container runtimes read the tar header's name");
    }
    let kind = e.header().entry_type();
    if (kind.is_symlink() || kind.is_hard_link())
        && e.link_name_bytes().is_some_and(|l| l.is_empty())
    {
        bail!("its link target is empty, where container runtimes read the tar header's");
    }
    Ok(())
}

// A GNU sparse entry, or a PAX one (formats 0.x and 1.0 mark a regular entry with
// `GNU.sparse.*` records). tar does not expand the PAX kind, so it would write the sparse map
// under a different name than the runtime does. A record that does not parse fails: tar skips
// it, but Go's reader (and so Docker) refuses the layer.
fn is_sparse<R: Read>(e: &mut tar::Entry<'_, R>) -> Result<bool> {
    if e.header().entry_type().is_gnu_sparse() {
        return Ok(true);
    }
    let Some(exts) = e.pax_extensions().map_err(escape_tar_err)? else {
        return Ok(false);
    };
    for ext in exts {
        if ext
            .map_err(escape_tar_err)?
            .key_bytes()
            .starts_with(b"GNU.sparse.")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

// Honor one whiteout marker. `stripped` is the marker name minus the `.wh.` prefix, so an
// opaque marker (`.wh..wh..opq`) arrives as `.wh..opq`. The parent is opened one directory at
// a time with `dest` as the root, and the deletion runs relative to that open directory. A
// path is never resolved twice, so a symlink swapped in after the walk (a local user with
// write access inside `dest`) cannot carry the deletion outside.
// The setuid/setgid record is updated only where something is deleted, after every early
// return, so a marker the extractor refuses (`.wh.` alone names the root) cannot erase it.
fn apply_whiteout(
    dest_canon: &Path,
    dest: &Path,
    parent: &Path,
    stripped: &OsStr,
    applied: &mut Applied,
) -> Result<()> {
    // `.wh.` alone, or a marker naming `.`/`..`/a path, is not a single-file deletion.
    if stripped.is_empty()
        || stripped == "."
        || stripped == ".."
        || stripped.as_bytes().contains(&b'/')
    {
        return Ok(());
    }
    // The joined path is for messages only; `None` is a `..` or an absolute entry path.
    let Some(shown_dir) = safe_join(dest, parent) else {
        return Ok(());
    };
    // `image` is where the walk landed, so a marker under `lib -> usr/lib` clears the record
    // of the file it deleted, under `/usr/lib`.
    let Some((dir, image)) = open_dir_in_root(dest_canon, parent)? else {
        return Ok(()); // absent, or not a directory — nothing to delete
    };
    if stripped == ".wh..opq" {
        // An opaque marker clears the directory's contents, not the directory.
        clear_dir(&dir, &shown_dir)?;
        forget_under(applied, &image, true);
    } else {
        remove_at(&dir, stripped, &shown_dir)?;
        forget_under(applied, &image.join(stripped), false);
    }
    Ok(())
}

// The OCI rule for an entry over an existing path: a directory over a directory keeps the
// directory, and anything else replaces what is there. tar replaces only a regular file (a
// hard link, a symlink over a directory, a type change all fail), so remove the rest here,
// through the opened parent as a whiteout does, so no path is resolved twice.
// `dir` is the entry's parent, `shown_dir` names it in messages, and `image` is the entry.
fn replace_existing(
    dir: &OwnedFd,
    shown_dir: &Path,
    name: &OsStr,
    image: &Path,
    entry_is_dir: bool,
    applied: &mut Applied,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!("stat {}", shown(shown_dir.join(name).display(), SHOWN_MAX))
            })
        }
    };
    let was_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
    if was_dir && entry_is_dir {
        return Ok(());
    }
    remove_at(dir, name, shown_dir)?;
    // The caller sets the path's own setid record next, so dropping it here costs nothing.
    if was_dir {
        forget_under(applied, image, false);
    }
    Ok(())
}

// A hard link entry's link name and its path inside the image. tar refused a target outside
// `dest`. A `..` that pops past the image root still fails, as it does for an entry. These
// checks read only the name, so `scan_layer` runs them before the layer changes anything
// (TASK-255). A symlink on the way is caught later, in pass 2.
fn hard_link_rel<R: Read>(
    e: &tar::Entry<'_, R>,
    path: &Path,
) -> Result<(PathBuf, PathBuf, OsString)> {
    let Some(src) = e.link_name().map_err(escape_tar_err)? else {
        bail!(
            "hard link {} has no target",
            shown(path.display(), SHOWN_MAX)
        );
    };
    let shown_src = || shown(src.display(), SHOWN_MAX);
    let mut rel = PathBuf::new();
    for part in src.components() {
        match part {
            Component::Normal(n) => rel.push(n),
            Component::ParentDir if !rel.pop() => {
                bail!("refusing a hard link to {} outside the target", shown_src())
            }
            _ => {}
        }
    }
    let Some(name) = rel.file_name().map(OsStr::to_os_string) else {
        bail!("refusing a hard link to {}, the target itself", shown_src());
    };
    rel.pop();
    Ok((src.into_owned(), rel, name))
}

// A hard link's target is walked inside the image too, and the link is made between the two
// opened parents. linkat never follows a symlink, as link(2) does not.
fn hard_link_in_root<R: Read>(
    dest_canon: &Path,
    root_fd: BorrowedFd<'_>,
    e: &mut tar::Entry<'_, R>,
    path: &Path,
    parent: &OwnedFd,
    name: &OsStr,
) -> Result<PathBuf> {
    use rustix::fs::AtFlags;
    let (src, src_parent, src_name) = hard_link_rel(e, path)?;
    let shown_src = || shown(src.display(), SHOWN_MAX);
    let Some((src_dir, src_image)) =
        walk_in_root_at(dest_canon, root_fd, &src_parent, Walk::Strict, None, &mut 0)?
    else {
        bail!("hard link target {} does not exist", shown_src());
    };
    rustix::fs::linkat(&src_dir, &src_name, parent, name, AtFlags::empty()).with_context(|| {
        format!(
            "hard linking {} to {}",
            shown_src(),
            shown(path.display(), SHOWN_MAX)
        )
    })?;
    Ok(src_image.join(src_name))
}

// Docker sets a hard-link entry's mode on the file that the link and its target share, unless
// that file is a symlink (TASK-375). Do the same, with the setuid and setgid bits cleared as
// for any entry, and note the bits for that file, which `settle_links` gives every name of it.
fn link_mode<R: Read>(
    e: &mut tar::Entry<'_, R>,
    parent: &OwnedFd,
    name: &OsStr,
    image: &Path,
    target: &Path,
    setid: bool,
    applied: &mut Applied,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    let stat = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .with_context(|| format!("stat {}", shown(image.display(), SHOWN_MAX)))?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
        return Ok(());
    }
    let mode = e.header().mode().map_err(escape_tar_err)? & 0o7777 & !0o6000;
    let fd = rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {}", shown(image.display(), SHOWN_MAX)))?;
    chmod_fd(&fd, mode, image)?;
    for path in [target, image] {
        if applied.linked_names.insert(path.to_path_buf()) {
            applied.record(path)?;
        }
    }
    applied.linked.insert(DirId::of(&stat), setid);
    Ok(())
}

// Give every name of a hard-linked file the setuid or setgid state that the last entry set on
// that file. A name that a later entry replaced or a whiteout deleted is another file now, or
// none, and keeps what its own entry said. So does a name whose parent now resolves through a
// symlink to another directory, as it names the file only by that path, and a name that is a
// directory now: a hard-linked file never is, but a new directory can reuse its inode.
fn settle_links(dest_canon: &Path, applied: &mut Applied) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    let names = std::mem::take(&mut applied.linked_names);
    for image in &names {
        let (Some(parent), Some(name)) = (image.parent(), image.file_name()) else {
            continue;
        };
        let Some((dir, resolved)) = open_dir_in_root(dest_canon, parent)? else {
            continue;
        };
        if resolved != parent {
            continue;
        }
        let Ok(stat) = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            continue;
        }
        if let Some(&setid) = applied.linked.get(&DirId::of(&stat)) {
            applied.mark_setid(image, setid)?;
        }
    }
    Ok(())
}

// tar has just set the directory `path` to the mode its entry names. When that mode lacks
// owner rwx, a user who is not root could not write the entries that follow, so record the
// mode for `restore_dir_modes` and open the directory up to its owner until then.
fn hold_dir_mode(
    parent: &OwnedFd,
    name: &OsStr,
    image: &Path,
    mode: u32,
    applied: &mut Applied,
) -> Result<()> {
    let wanted = mode & 0o7777 & !0o6000;
    if wanted & 0o700 == 0o700 {
        applied.dir_modes.remove(image);
        return Ok(());
    }
    let fd = open_dir_handle(parent, name)
        .with_context(|| format!("opening {}", shown(image.display(), SHOWN_MAX)))?;
    chmod_fd(&fd, wanted | 0o700, image)?;
    if applied
        .dir_modes
        .insert(image.to_path_buf(), wanted)
        .is_none()
    {
        applied.record(image)?;
    }
    Ok(())
}

// Set each held-back directory mode, children before parents: `Path` orders by component, so
// a directory's descendants sort right after it, and the reverse walk reaches them first, while
// every directory above is still open to its owner. A directory that a later layer removed or
// replaced is skipped.
fn restore_dir_modes(
    dest_canon: &Path,
    modes: &std::collections::BTreeMap<PathBuf, u32>,
) -> Result<()> {
    use rustix::io::Errno;
    for (image, &mode) in modes.iter().rev() {
        let Some(name) = image.file_name() else {
            continue;
        };
        let Some((parent, _)) =
            open_dir_in_root(dest_canon, image.parent().unwrap_or(Path::new("/")))?
        else {
            continue;
        };
        let fd = match open_dir_handle(&parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("opening {}", shown(image.display(), SHOWN_MAX)))
            }
        };
        chmod_fd(&fd, mode, image)?;
    }
    Ok(())
}

// The directory `name` in `parent`, as an O_PATH handle that never follows a symlink.
fn open_dir_handle(parent: &OwnedFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// Set the mode of the directory behind `fd`. fchmod refuses an O_PATH handle, and Linux has no
// chmod at a handle that skips symlinks, so go through /proc/self/fd/N, which names the inode
// itself whatever its path is now (glibc's fchmodat does the same). `shown_path` is for errors.
fn chmod_fd(fd: &OwnedFd, mode: u32, shown_path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        std::fs::Permissions::from_mode(mode),
    )
    .with_context(|| {
        format!(
            "setting the mode of {} through /proc/self/fd (is /proc mounted?)",
            shown(shown_path.display(), SHOWN_MAX)
        )
    })
}

// Join `rel` under `dest`, refusing any component that could escape it (`..`, absolute).
fn safe_join(dest: &Path, rel: &Path) -> Option<PathBuf> {
    let mut out = dest.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => return None, // ParentDir / RootDir / Prefix would escape dest
        }
    }
    Some(out)
}

// Open `rel` under `root` as if `root` were `/`, one component at a time. A symlink is followed
// by its text (an absolute one restarts at `root`, and `..` stops there), as the image sees it.
// Every step opens relative to the directory before it, with O_NOFOLLOW. O_PATH needs only
// search permission, as `canonicalize` did. Returns the directory and its path in the image;
// `None` means absent, not a directory, or a symlink loop.
fn open_dir_in_root(root: &Path, rel: &Path) -> Result<Option<(OwnedFd, PathBuf)>> {
    walk_in_root(root, rel, Walk::Lookup, None, &mut 0)
}

// The same walk for extraction: a missing directory is made, as tar made it, and what the
// whiteout walk answers with `None` fails instead. A symlink whose `..` would climb above the
// image root fails too, so a link that leaves the image is refused as tar refused it.
// As `walk_in_root` with `Walk::Make`, adding the directories it made to `made`. It follows
// only the symlinks in `own`, the ones this layer wrote (TASK-430).
//
// It first resolves the whole path with one openat2 that follows no symlink and stays beneath
// the root. That answers what the walk answers when every part is a directory already, and
// any other case (a missing part, any symlink, a file, an old kernel) falls back to the walk,
// so every refusal and every directory it makes stays the walk's (TASK-466). After ENOSYS or
// EPERM, `fast` is cleared and the rest of the layer takes the walk.
fn make_dir_in_root(
    root: &Path,
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    own: &std::collections::HashSet<DirId>,
    made: &mut usize,
    fast: &mut bool,
) -> Result<(OwnedFd, PathBuf)> {
    if *fast && plain_parts(rel) {
        use rustix::fs::{Mode, OFlags, ResolveFlags};
        use rustix::io::Errno;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let opened = match openat2_fails() {
            Some(errno) => Err(errno),
            None => rustix::fs::openat2(root_fd, rel, flags, Mode::empty(), resolve),
        };
        match opened {
            Ok(fd) => {
                #[cfg(test)]
                OPENAT2_HITS.with(|n| n.set(n.get() + 1));
                // From the parts, as the walk builds it, so `a/./b` gives `/a/b` here too.
                let image = Path::new("/").join(rel.components().collect::<PathBuf>());
                return Ok((fd, image));
            }
            // No openat2 before Linux 5.6, and an older seccomp profile answers EPERM.
            Err(Errno::NOSYS | Errno::PERM) => *fast = false,
            Err(_) => {}
        }
    }
    walk_in_root_at(root, root_fd, rel, Walk::Make, Some(own), made)?.with_context(|| {
        format!(
            "{} is not a directory in the image",
            shown(rel.display(), SHOWN_MAX)
        )
    })
}

// The root that `apply_layer` holds for a pass, opened at the first entry with the walk's
// message for a root it cannot open.
fn held_root<'a>(held: &'a mut Option<OwnedFd>, root: &Path, rel: &Path) -> Result<BorrowedFd<'a>> {
    let fd: &OwnedFd = match held {
        Some(fd) => fd,
        None => held.insert(open_root(root).with_context(|| opening_in(root, rel))?),
    };
    Ok(fd.as_fd())
}

// Whether the fast path may try `rel`: a path of plain names only, short enough for openat2
// (under PATH_MAX, 4096 bytes on Linux), so a deeper path goes to the walk without a call that
// must fail. That is far within MAX_IMAGE_PATH, so the walk stays the guard of TASK-351 and
// TASK-352, and gives their errors.
fn plain_parts(rel: &Path) -> bool {
    const PATH_MAX: usize = 4096;
    let len = rel.as_os_str().len();
    len > 0
        && len < PATH_MAX
        && rel
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

// Set by SCRATCHSMITH_TEST_FORCE_WALK=1 for a whole test run, so the walk keeps its coverage
// of paths whose parts all exist. The tests of the fast path itself clear it.
#[cfg(test)]
thread_local!(static UNPACK_FORCE_WALK: std::cell::Cell<bool> = std::cell::Cell::new(
    std::env::var_os("SCRATCHSMITH_TEST_FORCE_WALK").is_some_and(|v| v == "1")
));

// Set by a test to have openat2 fail with this errno.
#[cfg(test)]
thread_local!(static OPENAT2_ERRNO: std::cell::Cell<Option<rustix::io::Errno>> =
    const { std::cell::Cell::new(None) });

// Counts the openat2 answers that the fast path used.
#[cfg(test)]
thread_local!(static OPENAT2_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Counts the openat2 attempts, so a test can show which path an entry took.
#[cfg(test)]
thread_local!(static OPENAT2_TRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

#[cfg(test)]
fn openat2_fails() -> Option<rustix::io::Errno> {
    OPENAT2_TRIES.with(|n| n.set(n.get() + 1));
    if UNPACK_FORCE_WALK.with(std::cell::Cell::get) {
        return Some(rustix::io::Errno::NOENT);
    }
    OPENAT2_ERRNO.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn openat2_fails() -> Option<rustix::io::Errno> {
    None
}

// How `walk_in_root` treats what it meets. `Lookup` answers `None` for an absent part, a part
// that is not a directory or a symlink loop, and keeps a `..` above the root at the root, as a
// whiteout is read. `Strict` refuses that `..` and a loop instead, for an extracted path.
// `Make` is `Strict` that also makes a missing directory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    Lookup,
    Strict,
    Make,
}

// `made` counts the directories that `Walk::Make` makes, and the walk refuses more than
// MAX_DIRS_PER_ENTRY of them, or a resolved image path past MAX_IMAGE_PATH (TASK-351, 352).
// With `own`, the walk refuses to follow a symlink not in it (TASK-430).
fn walk_in_root(
    root: &Path,
    rel: &Path,
    mode: Walk,
    own: Option<&std::collections::HashSet<DirId>>,
    made: &mut usize,
) -> Result<Option<(OwnedFd, PathBuf)>> {
    let root_fd = open_root(root).with_context(|| opening_in(root, rel))?;
    walk_in_root_at(root, root_fd.as_fd(), rel, mode, own, made)
}

// Open the extraction root as the walk starts from it: O_PATH, never through a final symlink.
fn open_root(root: &Path) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        rustix::fs::CWD,
        root.as_os_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// The walk's message for a part it cannot open, the root included.
fn opening_in(root: &Path, rel: &Path) -> String {
    format!("opening {}", shown(root.join(rel).display(), SHOWN_MAX))
}

// `walk_in_root` from a root already open. `root` names it in messages.
fn walk_in_root_at(
    root: &Path,
    root_fd: BorrowedFd<'_>,
    rel: &Path,
    mode: Walk,
    own: Option<&std::collections::HashSet<DirId>>,
    made: &mut usize,
) -> Result<Option<(OwnedFd, PathBuf)>> {
    let make = mode == Walk::Make;
    let strict = mode != Walk::Lookup;
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    // The loader's limit on symlinks in one path (MAXSYMLINKS).
    const MAX_LINKS: usize = 40;
    let opening = || opening_in(root, rel);
    let open_path = |at: BorrowedFd<'_>, name: &OsStr| {
        rustix::fs::openat(
            at,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    // The directories walked below the root, by name and identity. Only the deepest is held
    // open, so a deep tree does not run out of file descriptors: `..` opens the parent through
    // the current directory and checks that it is the one walked through.
    let mut chain: Vec<(OsString, DirId)> = Vec::new();
    // The bytes of the image path `chain` spells, each part with its `/`.
    let mut image_len = 0usize;
    let mut cur: Option<OwnedFd> = None;
    // `rel` is read one part at a time, so a hostile entry name costs nothing past the first
    // part that is absent. Only the parts a symlink's text adds are queued.
    let mut rest = rel.iter();
    let mut pending: VecDeque<OsString> = VecDeque::new();
    let mut links = 0;
    while let Some(name) = pending
        .pop_front()
        .or_else(|| rest.next().map(OsStr::to_os_string))
    {
        if name == "." || name == "/" {
            continue;
        }
        if name == ".." {
            if let Some((gone, _)) = chain.last() {
                image_len -= gone.len() + 1;
            }
            if chain.pop().is_none() {
                if strict {
                    bail!(
                        "refusing to extract through a symlink that leaves the target: {}",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
            } else if let (Some(below), Some((_, want))) = (cur.take(), chain.last()) {
                let up = open_path(below.as_fd(), OsStr::new("..")).with_context(opening)?;
                check_id(&up, *want, &image_of(&chain))?;
                cur = Some(up);
            }
            continue;
        }
        let last = pending.is_empty() && rest.as_path().as_os_str().is_empty();
        let at = cur.as_ref().map_or(root_fd, |fd| fd.as_fd());
        let fd = match open_path(at, &name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if make => {
                if *made >= MAX_DIRS_PER_ENTRY {
                    bail!(
                        "refusing {}: extracting it makes more than {MAX_DIRS_PER_ENTRY} \
                         directories",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                match rustix::fs::mkdirat(at, &name, Mode::from_raw_mode(0o777)) {
                    Ok(()) => *made += 1,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(e).with_context(opening),
                }
                open_path(at, &name).with_context(opening)?
            }
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e).with_context(opening),
        };
        let stat = rustix::fs::fstat(&fd).with_context(opening)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                image_len += name.len() + 1;
                if image_len > MAX_IMAGE_PATH {
                    bail!(
                        "refusing {}: its path in the image, with its symlinks resolved, runs \
                         past {MAX_IMAGE_PATH} bytes",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                chain.push((name, DirId::of(&stat)));
                cur = Some(fd);
            }
            FileType::Symlink => {
                if own.is_some_and(|own| !own.contains(&DirId::of(&stat))) {
                    let mut link = image_of(&chain);
                    link.push(&name);
                    bail!(
                        "refusing {}: the path to it follows {}, a symlink from a lower layer or \
                         a hard link to one, which runtimes do not all follow",
                        shown(rel.display(), SHOWN_MAX),
                        shown(link.display(), SHOWN_MAX)
                    );
                }
                links += 1;
                if links > MAX_LINKS && strict {
                    bail!(
                        "too many levels of symlinks in the image resolving {}",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                if links > MAX_LINKS {
                    return Ok(None);
                }
                // Read through the link's own handle, so its text is the one just opened.
                let target = rustix::fs::readlinkat(&fd, "", Vec::new()).with_context(opening)?;
                let target = PathBuf::from(OsString::from_vec(target.into_bytes()));
                if target.is_absolute() {
                    chain.clear();
                    image_len = 0;
                    cur = None;
                }
                for part in target.iter().rev() {
                    pending.push_front(part.to_os_string());
                }
            }
            // A marker beneath a regular file is a broken layer, so say so, as before.
            _ if last => return Err(Errno::NOTDIR).with_context(opening),
            _ => return Ok(None),
        }
    }
    let dir = match cur {
        Some(fd) => fd,
        None => rustix::io::fcntl_dupfd_cloexec(root_fd, 0).with_context(opening)?,
    };
    Ok(Some((dir, image_of(&chain))))
}

// The image path of a walked chain of directories.
fn image_of(chain: &[(OsString, DirId)]) -> PathBuf {
    std::iter::once(OsStr::new("/"))
        .chain(chain.iter().map(|(name, _)| name.as_os_str()))
        .collect()
}

// A directory's identity, so a step back up through `..` can check where it landed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct DirId(u64, u64);

impl DirId {
    fn of(stat: &rustix::fs::Stat) -> Self {
        #[allow(clippy::useless_conversion)] // the field types differ between targets
        DirId(u64::from(stat.st_dev), u64::from(stat.st_ino))
    }
}

// `..` reached a directory other than the one walked through: something moved a directory of
// the target while unpack ran. Stop rather than act on a place nobody chose.
fn check_id(fd: &OwnedFd, want: DirId, shown_path: &Path) -> Result<()> {
    let stat = rustix::fs::fstat(fd)
        .with_context(|| format!("stat {}", shown(shown_path.display(), SHOWN_MAX)))?;
    if DirId::of(&stat) != want {
        bail!(
            "{} moved while unpacking, so unpack stopped",
            shown(shown_path.display(), SHOWN_MAX)
        );
    }
    Ok(())
}

fn open_dir(at: impl AsFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// Remove `name` in `dir`: a file, a symlink (never followed), or a directory tree. A missing
// target is not an error. `shown_dir` names `dir` in messages.
fn remove_at(dir: &OwnedFd, name: &OsStr, shown_dir: &Path) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    let shown_path = shown_dir.join(name);
    let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
    let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("stat {}", shown(shown_path.display(), SHOWN_MAX)))
        }
    };
    if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        // O_NOFOLLOW: a directory swapped for a symlink since the stat fails here.
        let sub = open_dir(dir, name).with_context(removing)?;
        clear_dir(&sub, &shown_path)?;
        rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR).with_context(removing)
    } else {
        rustix::fs::unlinkat(dir, name, AtFlags::empty()).with_context(removing)
    }
}

// Remove everything inside `dir`, but not `dir` itself. `dir` may be an O_PATH handle, so each
// listing reopens its directory for reading, relative to the handle.
//
// Depth first, without recursion, holding one directory below `dir` open at a time: a step
// back up opens `..` and checks that it is the directory it left. A deep tree so runs out of
// neither file descriptors nor stack.
fn clear_dir(dir: &OwnedFd, shown_dir: &Path) -> Result<()> {
    use rustix::fs::AtFlags;
    // A directory being cleared: its name in its parent, its identity, and the directories in
    // it still to clear.
    struct Level {
        name: OsString,
        id: DirId,
        subdirs: Vec<OsString>,
    }
    let mut shown_path = shown_dir.to_path_buf();
    let mut top = remove_files_in(dir, &shown_path)?;
    let mut levels: Vec<Level> = Vec::new();
    let mut cur: Option<OwnedFd> = None;
    loop {
        let next = match levels.last_mut() {
            Some(level) => level.subdirs.pop(),
            None => top.pop(),
        };
        let at = cur.as_ref().unwrap_or(dir);
        if let Some(name) = next {
            shown_path.push(&name);
            let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
            let fd = match open_dir(at, &name) {
                Ok(fd) => fd,
                // Gone already, as `remove_at` allows.
                Err(rustix::io::Errno::NOENT) => {
                    shown_path.pop();
                    continue;
                }
                Err(e) => return Err(e).with_context(removing),
            };
            let id = DirId::of(&rustix::fs::fstat(&fd).with_context(removing)?);
            let subdirs = remove_files_in(&fd, &shown_path)?;
            levels.push(Level { name, id, subdirs });
            cur = Some(fd);
            continue;
        }
        // Everything in the deepest directory is gone: step up and remove it.
        let Some(done) = levels.pop() else {
            return Ok(());
        };
        let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
        // Back at `dir`, which is held, there is nothing to open or check.
        cur = match (cur.take(), levels.last()) {
            (Some(below), Some(parent)) => {
                let up = open_dir(&below, OsStr::new("..")).with_context(removing)?;
                check_id(&up, parent.id, shown_path.parent().unwrap_or(shown_dir))?;
                Some(up)
            }
            _ => None,
        };
        let at = cur.as_ref().unwrap_or(dir);
        rustix::fs::unlinkat(at, &done.name, AtFlags::REMOVEDIR).with_context(removing)?;
        shown_path.pop();
    }
}

// Remove every entry in `dir` that is not a directory, and return the names of those that are.
// The listing is read whole before anything is removed, so the removals cannot disturb it.
fn remove_files_in(dir: &OwnedFd, shown_dir: &Path) -> Result<Vec<OsString>> {
    use rustix::fs::{AtFlags, FileType};
    let reading = || format!("reading {}", shown(shown_dir.display(), SHOWN_MAX));
    let mut names = Vec::new();
    let readable = open_dir(dir, OsStr::new(".")).with_context(reading)?;
    for entry in rustix::fs::Dir::new(readable).with_context(reading)? {
        let entry = entry.with_context(reading)?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    let mut subdirs = Vec::new();
    for name in names {
        let shown_path = shown_dir.join(&name);
        let stat = match rustix::fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("stat {}", shown(shown_path.display(), SHOWN_MAX)))
            }
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            subdirs.push(name);
        } else {
            rustix::fs::unlinkat(dir, &name, AtFlags::empty())
                .with_context(|| format!("removing {}", shown(shown_path.display(), SHOWN_MAX)))?;
        }
    }
    Ok(subdirs)
}

// A JSON blob (index, manifest, config), read back into memory. Refused over MAX_JSON_BYTES before
// any read, so a hostile index cannot name a 2 GiB layer as its manifest (TASK-573).
fn blob(blobs: &Blobs, digest: &str) -> Result<Vec<u8>> {
    let reader = blobs.reader(digest)?;
    // The digest names a blob the archive holds, so it is hex.
    if reader.len > MAX_JSON_BYTES {
        bail!(
            "blob sha256:{digest} is {} bytes, over the limit of {MAX_JSON_BYTES} bytes ({} MiB) \
             for an image index, manifest or config; refusing",
            reader.len,
            MAX_JSON_BYTES >> 20
        );
    }
    let mut bytes = Vec::with_capacity(usize::try_from(reader.len).unwrap_or(0));
    let mut reader = Rehash::new(reader);
    reader.read_to_end(&mut bytes).context("reading a blob")?;
    reader.check(digest)?;
    Ok(bytes)
}

// The read size for spool files.
const SPOOL_BUF: usize = 64 * 1024;

// A spool file, as an error names it.
const SPOOL: &str = "the spool file";

// Where `unpack` may spool blobs and inflated layers, best first: the nearest directory at or
// above `dest`, so the spool is on the file system that must hold the layers anyway, not on a
// `$TMPDIR` that may be RAM or small. The paths are the caller's, never archive text.
//
// Without O_TMPFILE (NFS), the spool file keeps a name (`.nfsXXXX`) until it is closed, so an
// existing `dest` first tries its parent on the same file system: no spool name then sits in the
// tree being extracted (TASK-570). The parent is of the canonical `dest`, as the lexical one of
// `.`, `x/..` or a symlink to an ancestor is inside the tree.
fn spool_dirs(dest: &Path) -> Vec<PathBuf> {
    let nearest = dest
        .ancestors()
        .map(or_dot)
        .find(|a| a.is_dir())
        .unwrap_or(Path::new("."));
    let mut dirs = vec![nearest.to_path_buf()];
    if nearest == dest {
        if let Some(parent) = std::fs::canonicalize(dest)
            .ok()
            .and_then(|d| d.parent().map(Path::to_path_buf))
        {
            if same_dev(&parent, dest) {
                dirs.insert(0, parent);
            }
        }
    }
    dirs
}

// The first spool file for `dest`, and the directory that `unpack` spools in.
fn spool_for(dest: &Path) -> Result<(std::fs::File, PathBuf)> {
    first_spool(&spool_dirs(dest))
}

// The first spool file, in the first of `dirs` that takes one, and that directory for the
// later ones. Tried, not predicted: a sandbox such as Landlock refuses a create that access()
// allows.
fn first_spool(dirs: &[PathBuf]) -> Result<(std::fs::File, PathBuf)> {
    let (last, better) = dirs.split_last().context("no directory to spool in")?;
    for dir in better {
        if let Ok(file) = spool_file(dir) {
            return Ok((file, dir.clone()));
        }
    }
    Ok((spool_file(last)?, last.clone()))
}

// An empty relative path, as `Path::parent` gives for a bare name, means the working directory.
fn or_dot(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

fn same_dev(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!(
        (std::fs::metadata(a), std::fs::metadata(b)),
        (Ok(a), Ok(b)) if a.dev() == b.dev()
    )
}

// An unnamed file in `dir` (O_TMPFILE, or where the file system lacks it, a random name unlinked
// at once), so no path reaches its hostile bytes and it is gone however unpack ends.
fn spool_file(dir: &Path) -> Result<std::fs::File> {
    let file = tempfile::tempfile_in(dir)
        .with_context(|| format!("making a spool file in {}", printable(dir)))?;
    #[cfg(test)]
    SPOOL_FILES.with_borrow_mut(|files| files.extend(file.try_clone()));
    Ok(file)
}

// Every spool file made on this thread, so a test can read their sizes after the unpack.
#[cfg(test)]
thread_local!(static SPOOL_FILES: std::cell::RefCell<Vec<std::fs::File>> =
    const { std::cell::RefCell::new(Vec::new()) });

// Run by `run_within` once `read_archive` has verified every blob, so a test can rewrite the
// archive between the passes.
#[cfg(test)]
type Hook = Box<dyn FnOnce(&Path)>;
#[cfg(test)]
thread_local!(static BETWEEN_PASSES: std::cell::Cell<Option<Hook>> =
    const { std::cell::Cell::new(None) });

// Every verified blob: where each sits in `file`, by its sha256 hex digest. `file` is the
// archive itself when it is a regular file (`in_place`), and for a pipe the spool file.
#[derive(Debug)]
struct Blobs {
    file: std::fs::File,
    at: HashMap<String, (u64, u64)>,
    in_place: bool,
}

impl Blobs {
    fn contains_key(&self, digest: &str) -> bool {
        self.at.contains_key(digest)
    }

    fn reader<'a>(&'a self, digest: &'a str) -> Result<Region<'a>> {
        let &(start, len) = self.at.get(digest).with_context(|| {
            format!(
                "archive is missing blob sha256:{}",
                shown(digest, SHOWN_MAX)
            )
        })?;
        let name = if self.in_place {
            "the OCI archive"
        } else {
            SPOOL
        };
        Ok(Region::new(&self.file, name, digest, start, len))
    }
}

// `len` bytes of a file from `start`, read in place with positioned reads.
struct Region<'a> {
    file: &'a std::fs::File,
    // What `file` is, for an error.
    name: &'static str,
    // The sha256 of the blob this was read from, for an error.
    digest: &'a str,
    start: u64,
    len: u64,
    pos: u64,
}

impl<'a> Region<'a> {
    fn new(
        file: &'a std::fs::File,
        name: &'static str,
        digest: &'a str,
        start: u64,
        len: u64,
    ) -> Self {
        Region {
            file,
            name,
            digest,
            start,
            len,
            pos: 0,
        }
    }
}

impl Read for Region<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
        if n == 0 {
            return Ok(0);
        }
        let n = self.file.read_at(&mut buf[..n], self.start + self.pos)?;
        if n == 0 {
            // The file is shorter than the blob it holds: never a clean end.
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "{} ends before the end of blob sha256:{}; refusing",
                    self.name, self.digest
                ),
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Region<'_> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let pos = match to {
            std::io::SeekFrom::Start(n) => Some(n),
            std::io::SeekFrom::End(d) => self.len.checked_add_signed(d),
            std::io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before the start of a blob",
            )
        })?;
        Ok(self.pos)
    }
}

// Writes on to `out`, the spool or a sink, hashing what it wrote.
struct Hashing<W> {
    out: W,
    hash: Sha256,
}

impl<W: std::io::Write> std::io::Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf).map_err(spool_err)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush().map_err(spool_err)
    }
}

// Reads a blob on, hashing what it read, so its use can check that the bytes are still the
// ones `read_archive` verified. Something else can rewrite an archive file between the passes.
struct Rehash<R> {
    inner: R,
    hash: Sha256,
}

impl<R: Read> Rehash<R> {
    fn new(inner: R) -> Self {
        Rehash {
            inner,
            hash: Sha256::new(),
        }
    }

    // Hash the rest of the blob, and refuse unless the whole of it hashes to `digest`, a verified
    // blob's.
    fn check(mut self, digest: &str) -> Result<()> {
        std::io::copy(&mut self, &mut std::io::sink()).context("reading a blob")?;
        if hex(self.hash.finalize()) != digest {
            bail!("blob sha256:{digest} changed in the archive after unpack verified it; refusing");
        }
        Ok(())
    }
}

impl<R: Read> Read for Rehash<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

// A sink never fails, so a write error is the spool's.
fn spool_err(err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("writing the spool file: {err}"))
}

fn strip_sha256(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .with_context(|| format!("digest is not sha256: {}", shown(digest, SHOWN_MAX)))
}

// tar quotes archive bytes (entry paths, link names, raw header fields) in its own errors, so
// escape the whole cause chain before it joins ours. It is a whole message, so no quotes.
fn escape_tar_err(err: std::io::Error) -> anyhow::Error {
    let err = anyhow::Error::from(err);
    let (text, cut) = bounded(format_args!("{err:#}"), TAR_ERR_MAX);
    anyhow::Error::msg(text + &cut)
}

// Archive text for an error line: escaped, bounded, and quoted. Escaping stops a forged line;
// the quotes show where the archive's words end, so a name cannot forge words of ours inside
// the line, nor fake the cut marker, which stays outside them.
fn shown(text: impl std::fmt::Display, max: usize) -> String {
    let (text, cut) = bounded(text, max);
    format!("\"{text}\"{cut}")
}

// Escaped by `escape_for_display`, plus the marker for what was cut. Escaping grows a control
// byte sixfold, so only the first `max` bytes are kept and escaped, and the rest is counted.
fn bounded(text: impl std::fmt::Display, max: usize) -> (String, String) {
    let mut head = Head {
        kept: String::new(),
        max,
        cut: 0,
    };
    let _ = write!(head, "{text}");
    let cut = match head.cut {
        0 => String::new(),
        n => format!("…(+{n} bytes)"),
    };
    (escape_for_display(&head.kept), cut)
}

// Keeps the first `max` bytes written (cut on a char boundary) and counts the rest, so a
// huge `Display` is never copied whole.
struct Head {
    kept: String,
    max: usize,
    cut: usize,
}

impl std::fmt::Write for Head {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let mut room = if self.cut == 0 {
            s.len().min(self.max - self.kept.len())
        } else {
            0
        };
        while !s.is_char_boundary(room) {
            room -= 1;
        }
        self.kept.push_str(&s[..room]);
        self.cut += s.len() - room;
        Ok(())
    }
}

// Decompress a gzip layer, refusing one that expands past the cap (decompression bomb).
// Every member is read, as Go's `gzip.Reader` (and so Docker) reads them: a first-member-only
// read let a second member carry files the runtime installs and the audit never saw. Bytes
// after the last member that are not another gzip header fail, as they do in Go. `left` is what
// the total budget still allows: decoding stops one byte past it, and the caller refuses. The
// layer goes to the spool file `out`, and its length comes back.
fn gunzip(data: impl Read, left: u64, out: &std::fs::File) -> Result<u64> {
    let mut gz = flate2::read::MultiGzDecoder::new(data).take(MAX_LAYER_BYTES.min(left) + 1);
    let mut out = std::io::BufWriter::with_capacity(SPOOL_BUF, out);
    let mut chunk = vec![0u8; SPOOL_BUF];
    let mut len = 0u64;
    loop {
        let n = match gz.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context("decompressing layer")),
        };
        out.write_all(&chunk[..n]).map_err(spool_err)?;
        len += n as u64;
    }
    out.flush().map_err(spool_err)?;
    if len > MAX_LAYER_BYTES {
        bail!("layer decompresses past {MAX_LAYER_BYTES} bytes; refusing (possible decompression bomb)");
    }
    Ok(len)
}

// A byte count as GiB, for an error that names a limit.
fn gib(bytes: u64) -> String {
    format!("{} GiB", bytes >> 30)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::{optional, required};
    use std::io::Cursor;

    // TASK-427: the record and meta limits are 64 MiB and 1 MiB.
    #[test]
    fn the_unpack_byte_limits_are_their_sizes() {
        assert_eq!(MAX_RECORD_BYTES, 1 << 26);
        assert_eq!(META_MAX, 1 << 20);
    }

    // TASK-427 (criterion 1): a layer entry path of exactly MAX_IMAGE_PATH bytes passes the
    // scan, and one byte more is refused.
    #[test]
    fn a_layer_entry_path_of_exactly_the_limit_passes_the_scan() {
        let at = "a".repeat(MAX_IMAGE_PATH);
        scan_layer(Cursor::new(&tar_of(&[(at.as_str(), b"x")]))).unwrap();
        let past = "a".repeat(MAX_IMAGE_PATH + 1);
        let Err(err) = scan_layer(Cursor::new(&tar_of(&[(past.as_str(), b"x")]))) else {
            panic!("a path past the limit passed the scan");
        };
        assert!(
            format!("{err:#}").contains(&format!("its path runs past {MAX_IMAGE_PATH} bytes")),
            "{err:#}"
        );
    }

    // TASK-427: a directory entry is a directory to the scan by its type, with or without a
    // `/` at the end of its name.
    #[test]
    fn the_scan_reads_a_directory_by_its_type() {
        let mut layer = raw_entry(tar::EntryType::Directory, "d", 0, &[]);
        layer.extend_from_slice(&raw_entry(tar::EntryType::Directory, "e/", 0, &[]));
        layer.extend_from_slice(&raw_entry(tar::EntryType::Regular, "f", 0, &[]));
        let scan = scan_layer(Cursor::new(&ended(layer))).unwrap();
        let dir = |p: &str| scan.entries[Path::new(p)].dir;
        assert!(dir("d") && dir("e") && !dir("f"));
    }

    // TASK-427: a marker that names no single file (`.wh.`, `.wh..`, `.wh...`) deletes nothing,
    // so the same layer may hold entries in its directory. Each check is driven on its own,
    // since the scan and the whiteout read the same names.
    #[test]
    fn a_marker_naming_no_file_is_no_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let entry = |dir, first| LayerEntry {
            dir,
            first,
            first_dir: dir,
        };
        let entries: HashMap<PathBuf, LayerEntry> = [
            (PathBuf::from("d"), entry(true, 0)),
            (PathBuf::from("d/f"), entry(false, 1)),
        ]
        .into();
        for marker in ["d/.wh.", "d/.wh..", "d/.wh..."] {
            read_paths_two_ways(tmp.path(), &entries, &[PathBuf::from(marker)])
                .unwrap_or_else(|e| panic!("{marker}: {e:#}"));
        }

        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("d")).unwrap();
        std::fs::write(dest.join("d/keep"), b"x").unwrap();
        let canon = std::fs::canonicalize(&dest).unwrap();
        for stripped in ["", ".", "..", "a/b"] {
            apply_whiteout(
                &canon,
                &dest,
                Path::new("d"),
                OsStr::new(stripped),
                &mut Default::default(),
            )
            .unwrap_or_else(|e| panic!("{stripped:?}: {e:#}"));
            assert!(dest.join("d/keep").exists(), "{stripped:?}");
        }
    }

    // TASK-427 (criterion 3): a link that walks down two directories and back up one with `..`
    // counts the image path as it lands, so a path of exactly MAX_IMAGE_PATH bytes resolves and
    // one byte more is refused.
    #[test]
    fn a_walk_through_dot_dot_counts_the_path_where_it_lands() {
        let long = "x".repeat(255);
        let link = format!("{long}/{long}/../{long}");
        // The link lands on two parts of 256 bytes each, with their `/`. Then 254 more make
        // exactly 64 KiB, and 253 with one part of 127 and one of 128 bytes make one byte more.
        let at = vec![long.as_str(); 254].join("/");
        let past = format!(
            "{}/{}/{}",
            vec![long.as_str(); 253].join("/"),
            "y".repeat(127),
            "z".repeat(128)
        );
        for (rel, fits) in [(at, true), (past, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path().join("out");
            std::fs::create_dir(&dest).unwrap();
            std::os::unix::fs::symlink(&link, dest.join("s")).unwrap();
            let dest = std::fs::canonicalize(&dest).unwrap();
            let rel = format!("s/{rel}");
            let walked = walk_in_root(&dest, Path::new(&rel), Walk::Make, None, &mut 0);
            if fits {
                let (_, image) = walked.unwrap().unwrap();
                assert_eq!(image.as_os_str().len(), MAX_IMAGE_PATH);
            } else {
                let err = walked.unwrap_err();
                assert!(
                    format!("{err:#}").contains(&format!("runs past {MAX_IMAGE_PATH} bytes")),
                    "{err:#}"
                );
            }
        }
    }

    // TASK-427: a key letter outside ASCII matches no ASCII letter, even where its low byte is
    // one (U+0161 is 0x61, `a`). Only the two Unicode folds Go reads match.
    #[test]
    fn go_fold_eq_matches_no_other_letter_outside_ascii() {
        assert!(!go_fold_eq("l\u{161}yers", "layers"));
        assert!(!go_fold_eq("\u{14B}", "K"));
        assert!(go_fold_eq("\u{212A}", "K"));
    }

    // TASK-427: a manifest.json name under blobs/sha256/ with no digest, or with a `/` in it,
    // is not a blob.
    #[test]
    fn a_manifest_json_name_with_no_digest_or_a_slash_is_not_a_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let image = test_image("amd64", "shown");
        for (i, config) in ["blobs/sha256/", "blobs/sha256/a/b"]
            .into_iter()
            .enumerate()
        {
            let mut loaded = loads(&image);
            loaded["Config"] = serde_json::json!(config);
            let archive = docker_save(tmp.path(), &[&image], &serde_json::json!([loaded]), &[]);
            let err = run(&archive, &tmp.path().join(format!("out{i}"))).unwrap_err();
            assert!(
                format!("{err:#}").contains("which is not a blob in the archive"),
                "{config}: {err:#}"
            );
        }
    }

    // TASK-427: a value of a type JSON has no form for says that JSON was expected.
    #[test]
    fn raw_json_expects_json() {
        use serde::Deserialize;
        let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
        let err = RawJson::deserialize(bytes).err().unwrap();
        assert!(err.to_string().ends_with("expected JSON"), "{err}");
    }

    #[test]
    fn first_few_lists_sixteen_then_counts_the_rest() {
        let few = |n: usize| first_few((0..n).map(|i| i.to_string()));
        assert_eq!(few(0), "");
        assert_eq!(few(2), "0, 1");
        assert_eq!(few(16).split(", ").count(), 16);
        let many = few(20);
        assert!(many.ends_with("14, 15 and 4 more"), "{many}");
    }

    // Build a small uncompressed tar in memory from (path, bytes) entries.
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            ar.append_data(&mut header, name, &body[..]).unwrap();
        }
        ar.into_inner().unwrap()
    }

    // Build a small uncompressed tar of empty (path, entry type, mode) entries.
    fn tar_with_modes(entries: &[(&str, tar::EntryType, u32)]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, kind, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(0);
            header.set_mode(*mode);
            header.set_cksum();
            ar.append_data(&mut header, name, &b""[..]).unwrap();
        }
        ar.into_inner().unwrap()
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn apply_layer_strips_setuid_and_setgid() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let layer = tar_with_modes(&[
            ("bin/suid", tar::EntryType::Regular, 0o4755),
            ("bin/sgid", tar::EntryType::Regular, 0o2755),
            ("shared/", tar::EntryType::Directory, 0o6755),
        ]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert_eq!(mode_of(&dest.join("bin/suid")), 0o755);
        assert_eq!(mode_of(&dest.join("bin/sgid")), 0o755);
        assert_eq!(mode_of(&dest.join("shared")), 0o755);
    }

    #[test]
    fn the_report_names_each_cleared_bit_as_the_final_image_has_it() {
        use std::collections::BTreeSet;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                ("./usr/bin/su", tar::EntryType::Regular, 0o4755),
                ("usr/bin/wall", tar::EntryType::Regular, 0o2755),
                ("usr/bin/ls", tar::EntryType::Regular, 0o755),
                ("var/mail/", tar::EntryType::Directory, 0o2775),
                ("opt/a/sgid", tar::EntryType::Regular, 0o2755),
                // Sorts between `/opt/a/…` entries as a string, but after them by component.
                ("opt/a-b/sgid", tar::EntryType::Regular, 0o2755),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        let names = |s: &BTreeSet<PathBuf>| {
            s.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&applied.setid),
            [
                "/opt/a/sgid",
                "/opt/a-b/sgid",
                "/usr/bin/su",
                "/usr/bin/wall",
                "/var/mail"
            ]
        );

        // A later layer rewrites `su` without the bit, deletes `wall`, and clears `/opt/a`.
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                ("usr/bin/su", tar::EntryType::Regular, 0o755),
                ("usr/bin/.wh.wall", tar::EntryType::Regular, 0o644),
                ("opt/a/.wh..wh..opq", tar::EntryType::Regular, 0o644),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert_eq!(names(&applied.setid), ["/opt/a-b/sgid", "/var/mail"]);
    }

    #[test]
    fn an_opaque_whiteout_drops_the_records_below_a_recorded_directory() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                ("var/mail/", Directory, 0o2775),
                ("var/mail/spool", Regular, 0o2755),
                ("lib64/", Directory, 0o555),
                ("lib64/sub/", Directory, 0o555),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                ("var/mail/.wh..wh..opq", Regular, 0o644),
                ("lib64/.wh..wh..opq", Regular, 0o644),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        let names: Vec<_> = applied
            .setid
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(names, ["/var/mail"]);
        let held: Vec<_> = applied
            .dir_modes
            .keys()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(held, ["/lib64"]);
        restore_dir_modes(&std::fs::canonicalize(&dest).unwrap(), &applied.dir_modes).unwrap();
        assert_eq!(mode_of(&dest.join("lib64")), 0o555);
        open_up(&[dest.join("lib64")]);
    }

    #[test]
    fn a_whiteout_that_deletes_nothing_keeps_the_setid_record() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                ("etc/su", tar::EntryType::Regular, 0o4755),
                ("bin/ping", tar::EntryType::Regular, 0o4755),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        // A bare marker names the root, and an opaque marker on a missing directory has
        // nothing to clear: the extractor deletes nothing, so the record keeps both paths.
        apply_layer(
            Cursor::new(&tar_with_modes(&[
                (".wh.", tar::EntryType::Regular, 0o644),
                ("gone/.wh..wh..opq", tar::EntryType::Regular, 0o644),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        let names: Vec<_> = applied
            .setid
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(names, ["/bin/ping", "/etc/su"]);
    }

    #[test]
    fn apply_layer_keeps_sticky_and_plain_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let layer = tar_with_modes(&[
            ("tmp/", tar::EntryType::Directory, 0o1777),
            ("etc/conf", tar::EntryType::Regular, 0o644),
        ]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert_eq!(mode_of(&dest.join("tmp")), 0o1777);
        assert_eq!(mode_of(&dest.join("etc/conf")), 0o644);
    }

    #[test]
    fn apply_layer_extracts_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let layer = tar_of(&[("bin/app", b"hi"), ("etc/conf", b"x")]);
        let n = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert!(dest.join("bin/app").exists());
        assert_eq!(std::fs::read(dest.join("bin/app")).unwrap(), b"hi");
        assert!(dest.join("etc/conf").exists());
        assert_eq!(n, 2);
    }

    // As `tar_of`, but each name goes into the header as written, so a test can give the
    // absolute and `..` names that the tar builder refuses. Names stay under 100 bytes.
    fn tar_of_raw_names(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            ar.append(&header, &body[..]).unwrap();
        }
        ar.into_inner().unwrap()
    }

    // A layer with one raw entry before a plain `after` file, for the checks in `read_two_ways`.
    fn layer_with(header: tar::Header, body: &[u8]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        let mut header = header;
        header.set_cksum();
        ar.append(&header, body).unwrap();
        let mut after = tar::Header::new_gnu();
        after.set_path("after").unwrap();
        after.set_size(1);
        after.set_mode(0o644);
        after.set_cksum();
        ar.append(&after, &b"a"[..]).unwrap();
        ar.into_inner().unwrap()
    }

    fn refused(layer: &[u8]) -> String {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("keep"), b"k").unwrap();
        let err = apply_layer(Cursor::new(layer), tmp.path(), &mut Applied::default()).unwrap_err();
        // Refused before anything is written.
        assert!(tmp.path().join("keep").is_file());
        assert!(!tmp.path().join("after").exists());
        format!("{err:#}")
    }

    // A layer of raw entries (headers as given, checksums set) before a plain `after` file.
    fn raw_layer(entries: Vec<(tar::Header, Vec<u8>)>) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (mut h, body) in entries {
            h.set_cksum();
            ar.append(&h, &body[..]).unwrap();
        }
        let mut after = tar::Header::new_gnu();
        after.set_path("after").unwrap();
        after.set_size(1);
        after.set_mode(0o644);
        after.set_cksum();
        ar.append(&after, &b"a"[..]).unwrap();
        ar.into_inner().unwrap()
    }

    fn pax(records: &[(&str, &str)]) -> (tar::Header, Vec<u8>) {
        let mut body = Vec::new();
        for (k, v) in records {
            let rest = format!(" {k}={v}\n");
            // The length counts its own digits.
            let mut len = rest.len();
            while len != rest.len() + len.to_string().len() {
                len = rest.len() + len.to_string().len();
            }
            body.extend_from_slice(format!("{len}{rest}").as_bytes());
        }
        let mut h = tar::Header::new_ustar();
        h.set_path("pax").unwrap();
        h.set_entry_type(tar::EntryType::XHeader);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        (h, body)
    }

    fn file(name: &str, body: &[u8]) -> (tar::Header, Vec<u8>) {
        let mut h = tar::Header::new_ustar();
        h.set_path(name).unwrap();
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        (h, body.to_vec())
    }

    #[test]
    fn pax_records_that_runtimes_resolve_another_way_refuse_the_layer() {
        // TASK-314 (F5). tar took the first of a repeated key and used an empty value; Go takes
        // the last and keeps the header's, so the file landed under another name.
        for (records, header_size, want) in [
            (vec![("path", "a"), ("path", "b")], 1, "`path` twice"),
            (
                vec![("linkpath", "a"), ("linkpath", "b")],
                1,
                "`linkpath` twice",
            ),
            (vec![("size", "1"), ("size", "1")], 1, "`size` twice"),
            (vec![("path", "")], 1, "an empty `path`"),
            (vec![("size", "x1")], 1, "not a number"),
            (
                vec![("size", "1")],
                2,
                "a `size` of 1, but its tar header says 2",
            ),
        ] {
            let (mut h, body) = file("f", b"x");
            h.set_size(header_size);
            let body = if header_size == 2 {
                b"xx".to_vec()
            } else {
                body
            };
            let err = refused(&raw_layer(vec![pax(&records), (h, body)]));
            assert!(err.contains(want), "{records:?}: {err}");
        }
        // One record of each, agreeing with the header, still unpacks.
        let (h, body) = file("f", b"x");
        let tmp = tempfile::tempdir().unwrap();
        let layer = raw_layer(vec![pax(&[("path", "named"), ("size", "1")]), (h, body)]);
        apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
        assert_eq!(std::fs::read(tmp.path().join("named")).unwrap(), b"x");
    }

    #[test]
    fn an_empty_gnu_long_name_or_link_refuses_the_layer() {
        // TASK-314 (F5). tar read an empty name and link; Go keeps the header's.
        for kind in [tar::EntryType::GNULongName, tar::EntryType::GNULongLink] {
            let mut long = tar::Header::new_gnu();
            long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
            long.set_entry_type(kind);
            long.set_size(1);
            let mut h = tar::Header::new_gnu();
            h.set_path("x").unwrap();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_link_name("t").unwrap();
            h.set_mode(0o777);
            h.set_size(0);
            let err = refused(&raw_layer(vec![(long, b"\0".to_vec()), (h, Vec::new())]));
            assert!(
                err.contains("is empty, where container runtimes"),
                "{kind:?}: {err}"
            );
        }
        // An empty long name before a file named `.`: tar took it as the image root and wrote
        // nothing, where Go reads the PAX `path`, or the ustar prefix with the name.
        let long = || {
            let mut long = tar::Header::new_gnu();
            long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
            long.set_entry_type(tar::EntryType::GNULongName);
            long.set_size(1);
            (long, b"\0".to_vec())
        };
        let mut dot = tar::Header::new_gnu();
        dot.as_old_mut().name[..1].copy_from_slice(b".");
        dot.set_size(1);
        dot.set_mode(0o644);
        let err = refused(&raw_layer(vec![
            long(),
            pax(&[("path", "evil")]),
            (dot, b"x".to_vec()),
        ]));
        assert!(err.contains("is empty, where container runtimes"), "{err}");
        let (mut prefixed, body) = file(".", b"x");
        prefixed.as_mut_bytes()[345..346].copy_from_slice(b"x");
        prefixed.set_cksum();
        let err = refused(&raw_layer(vec![long(), (prefixed, body)]));
        assert!(err.contains("is empty, where container runtimes"), "{err}");
    }

    #[test]
    fn a_name_prefix_that_runtimes_read_another_way_refuses_the_layer() {
        // TASK-318 (F9). A star header: Go reads a 131-byte prefix, tar 155 bytes.
        let (mut star, body) = file("f", b"x");
        star.as_mut_bytes()[345..476].fill(b'a');
        star.as_mut_bytes()[476..480].copy_from_slice(b"evil");
        star.as_mut_bytes()[508..512].copy_from_slice(b"tar\0");
        let err = refused(&raw_layer(vec![(star, body)]));
        assert!(err.contains("read its name prefix as"), "{err}");
        // An old GNU header whose atime does not parse: Go reads the ustar prefix, tar none.
        let mut gnu = tar::Header::new_gnu();
        gnu.set_path("f").unwrap();
        gnu.set_size(1);
        gnu.set_mode(0o644);
        gnu.as_mut_bytes()[345..349].copy_from_slice(b"evil");
        let err = refused(&raw_layer(vec![(gnu.clone(), b"x".to_vec())]));
        assert!(err.contains("as \"evil\", not \"\""), "{err}");
        // An atime that parses means no prefix to Go either, so the entry unpacks.
        gnu.as_mut_bytes()[345..369].fill(0);
        gnu.as_mut_bytes()[345..356].copy_from_slice(b"00000000001");
        let tmp = tempfile::tempdir().unwrap();
        apply_layer(
            Cursor::new(&raw_layer(vec![(gnu, b"x".to_vec())])),
            tmp.path(),
            &mut Applied::default(),
        )
        .unwrap();
        assert!(tmp.path().join("f").is_file());
    }

    #[test]
    fn a_mode_that_runtimes_read_another_way_refuses_the_layer() {
        // TASK-342 (F49). A leading NUL or base-256 mode is setuid to Go; tar could not parse
        // it, so the setuid record missed it.
        let mut base256 = [0u8; 8];
        base256[0] = 0x80;
        base256[6..].copy_from_slice(&0o4755u16.to_be_bytes());
        // Eight 0xff bytes are -1 to Go: every mode bit, setuid and setgid included.
        for mode in [*b"\x000004755", base256, [0xff; 8]] {
            let (mut h, body) = file("f", b"x");
            h.as_old_mut().mode = mode;
            let err = refused(&raw_layer(vec![(h, body)]));
            assert!(err.contains("not a plain octal number"), "{err}");
        }
        // TASK-350 (F54): a malformed directory mode never reaches the terminal raw.
        let (mut h, _) = file("d", b"");
        h.set_entry_type(tar::EntryType::Directory);
        h.as_old_mut().mode = *b"\x1b[31m\n\0\0";
        let err = refused(&raw_layer(vec![(h, Vec::new())]));
        assert!(!err.chars().any(char::is_control), "{err:?}");
        // A blank directory mode is 0 to Go, but tar cannot read it for the directory's held
        // mode, so the layer is refused before its first entry is written. A blank file mode
        // still unpacks.
        let tmp = tempfile::tempdir().unwrap();
        for blank in [[0u8; 8], [b' '; 8]] {
            let (mut d, _) = file("d\x1b", b"");
            d.set_entry_type(tar::EntryType::Directory);
            d.as_old_mut().mode = blank;
            let layer = raw_layer(vec![file("first", b"x"), (d, Vec::new())]);
            let err = format!(
                "{:#}",
                apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err()
            );
            assert!(err.contains("not a plain octal number"), "{err}");
            assert!(!err.chars().any(char::is_control), "{err:?}");
            assert!(!tmp.path().join("first").exists(), "wrote an entry first");
        }
        let (mut f, body) = file("f", b"x");
        f.as_old_mut().mode = [0u8; 8];
        apply_layer(
            Cursor::new(&raw_layer(vec![(f, body)])),
            tmp.path(),
            &mut Applied::default(),
        )
        .unwrap();
        assert!(tmp.path().join("f").is_file());
    }

    #[test]
    fn a_whiteout_whose_name_is_not_utf8_deletes_its_file() {
        // TASK-311, TASK-343 (F2, F50). The marker was skipped and extracted as a file, so the
        // tree kept the file the image deletes.
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let name = OsStr::from_bytes(b"f\xff");
        std::fs::write(tmp.path().join(name), b"lower").unwrap();
        let mut ar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(0);
        h.set_mode(0o644);
        ar.append_data(&mut h, OsStr::from_bytes(b".wh.f\xff"), &b""[..])
            .unwrap();
        let layer = ar.into_inner().unwrap();
        let files = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
        assert_eq!(files, 0);
        assert!(!tmp.path().join(name).exists());
        assert!(!tmp.path().join(OsStr::from_bytes(b".wh.f\xff")).exists());
    }

    // TASK-429 (F51): a later directory entry for the same path does not hide the symlink or
    // file that the layer added there first, so the marker beneath it is still refused.
    #[test]
    fn a_whiteout_beneath_a_path_the_layer_once_adds_as_a_non_directory_is_refused() {
        use tar::EntryType::{Directory, Regular, Symlink};
        for first in [Symlink, Regular] {
            let mut ar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(first);
            h.set_size(0);
            h.set_mode(0o777);
            if first == Symlink {
                ar.append_link(&mut h, "q", "elsewhere").unwrap();
            } else {
                ar.append_data(&mut h, "q", &b""[..]).unwrap();
            }
            for (name, kind) in [("q/.wh.x", Regular), ("q/", Directory)] {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(kind);
                h.set_size(0);
                h.set_mode(0o755);
                ar.append_data(&mut h, name, &b""[..]).unwrap();
            }
            let layer = ar.into_inner().unwrap();
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("q")).unwrap();
            std::fs::write(tmp.path().join("q/x"), b"x").unwrap();
            std::fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
            std::fs::write(tmp.path().join("elsewhere/x"), b"keep").unwrap();
            let err =
                apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
            assert!(
                format!("{err:#}").contains("which the same layer adds"),
                "{first:?}: {err:#}"
            );
            assert_eq!(
                std::fs::read(tmp.path().join("elsewhere/x")).unwrap(),
                b"keep"
            );
            assert_eq!(std::fs::read(tmp.path().join("q/x")).unwrap(), b"x");
        }
    }

    #[test]
    fn whiteouts_that_runtimes_read_another_way_refuse_the_layer() {
        use tar::EntryType::{Regular, Symlink};
        for (layer, want) in [
            // TASK-321 (F12): an opaque marker at the root.
            (
                tar_of(&[(".wh..wh..opq", b"")]),
                "opaque whiteout at the image root",
            ),
            (
                tar_of(&[("./.wh..wh..opq", b"")]),
                "opaque whiteout at the image root",
            ),
            // TASK-330 (F17): a marker and an entry for the same path, or beneath it.
            (tar_of(&[("d/.wh.x", b""), ("d/x/y", b"y")]), "both deletes"),
            (tar_of(&[("d/.wh.x", b""), ("d/x", b"x")]), "both deletes"),
            // TASK-347 (F51): a marker beneath a link that the same layer adds.
            (
                tar_mixed(&[("a", Symlink, "b"), ("a/.wh.x", Regular, "")]),
                "which the same layer adds",
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("d/x")).unwrap();
            std::fs::create_dir_all(tmp.path().join("b")).unwrap();
            std::fs::write(tmp.path().join("b/x"), b"keep").unwrap();
            std::fs::write(tmp.path().join("keep"), b"keep").unwrap();
            let err =
                apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            // Refused before anything changed.
            assert!(tmp.path().join("keep").is_file());
            assert!(tmp.path().join("b/x").is_file());
            assert!(tmp.path().join("d/x").is_dir());
            assert!(!tmp.path().join("a").exists());
        }
    }

    // A layer of directories (a name ending in `/`), symlinks, hard links and files, in order.
    fn tar_shapes(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, kind, text) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*kind);
            h.set_size(0);
            h.set_mode(0o755);
            match kind {
                tar::EntryType::Symlink | tar::EntryType::Link => {
                    ar.append_link(&mut h, name, text).unwrap();
                }
                tar::EntryType::Regular => {
                    h.set_size(text.len() as u64);
                    ar.append_data(&mut h, name, text.as_bytes()).unwrap();
                }
                _ => ar.append_data(&mut h, name, &b""[..]).unwrap(),
            }
        }
        ar.into_inner().unwrap()
    }

    fn openat2_tries() -> usize {
        OPENAT2_TRIES.with(std::cell::Cell::get)
    }

    fn openat2_hits() -> usize {
        OPENAT2_HITS.with(std::cell::Cell::get)
    }

    // The tests of the fast path itself run it also in a SCRATCHSMITH_TEST_FORCE_WALK=1 run.
    fn allow_fast_path() {
        UNPACK_FORCE_WALK.with(|f| f.set(false));
    }

    // The kernel's own openat2, past the test hooks: `None` where it is missing (ENOSYS) or
    // blocked (EPERM, an older seccomp profile). There the fast path never answers and every
    // entry takes the walk, so a test that counts hits cannot run.
    // The flags are the product's, so the probe gets the answer `make_dir_in_root` gets. One
    // expression, so the skip that never runs in CI is no missed line of its own.
    fn openat2_answers() -> Option<()> {
        use rustix::fs::{Mode, OFlags, ResolveFlags};
        use rustix::io::Errno;
        let tmp = tempfile::tempdir().unwrap();
        let root = open_root(tmp.path()).unwrap();
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let answer = rustix::fs::openat2(&root, ".", flags, Mode::empty(), resolve);
        (!matches!(answer, Err(Errno::NOSYS | Errno::PERM))).then_some(())
    }

    const NO_OPENAT2: &str = "openat2 is missing or blocked (ENOSYS or EPERM), so the fast path \
                              cannot answer";

    // TASK-466: the fast path answers a path of existing directories alone, with the walk's
    // image path, and makes nothing.
    #[test]
    fn the_fast_path_opens_existing_directories_as_the_walk_does() {
        required!(openat2_answers(), NO_OPENAT2);
        allow_fast_path();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        let own = std::collections::HashSet::new();
        let rel = Path::new("a/b");
        let (mut held, mut made, mut fast) = (None, 0, true);
        let root = held_root(&mut held, tmp.path(), rel).unwrap();
        let (tries, hits) = (openat2_tries(), openat2_hits());
        let (fd, image) =
            make_dir_in_root(tmp.path(), root, rel, &own, &mut made, &mut fast).unwrap();
        assert_eq!((openat2_tries(), openat2_hits()), (tries + 1, hits + 1));
        let (walked_fd, walked) = walk_in_root(tmp.path(), rel, Walk::Make, Some(&own), &mut 0)
            .unwrap()
            .unwrap();
        assert_eq!(image, walked);
        assert_eq!(image, Path::new("/a/b"));
        let id = |fd: &OwnedFd| DirId::of(&rustix::fs::fstat(fd).unwrap());
        assert!(id(&fd) == id(&walked_fd), "a different directory");
        assert_eq!((made, fast), (0, true));
        // A `.` part gives the walk's image path too.
        let rel = Path::new("a/./b");
        let (_, image) =
            make_dir_in_root(tmp.path(), root, rel, &own, &mut made, &mut fast).unwrap();
        assert_eq!(openat2_hits(), hits + 2);
        // Path equality skips an inner `.`, so compare the bytes.
        assert_eq!(image.as_os_str(), "/a/b");
    }

    // The hook of the CI step that forces the walk keeps openat2 from answering.
    #[test]
    fn the_force_walk_hook_turns_the_fast_path_off() {
        required!(openat2_answers(), NO_OPENAT2);
        use tar::EntryType::{Directory, Regular};
        let layer = tar_shapes(&[
            ("a/", Directory, ""),
            ("a/b/", Directory, ""),
            ("a/b/f", Regular, "1"),
        ]);
        for (forced, hit) in [(false, 2), (true, 0)] {
            UNPACK_FORCE_WALK.with(|f| f.set(forced));
            let tmp = tempfile::tempdir().unwrap();
            let hits = openat2_hits();
            let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
            UNPACK_FORCE_WALK.with(|f| f.set(false));
            done.unwrap();
            assert_eq!(openat2_hits() - hits, hit, "forced: {forced}");
            assert_eq!(std::fs::read(tmp.path().join("a/b/f")).unwrap(), b"1");
        }
    }

    // The CI step's variable reaches the hook: with SCRATCHSMITH_TEST_FORCE_WALK=1 openat2
    // answers nothing, and without it the fast path answers.
    #[test]
    fn the_force_walk_variable_takes_effect() {
        required!(openat2_answers(), NO_OPENAT2);
        use tar::EntryType::{Directory, Regular};
        let forced = std::env::var_os("SCRATCHSMITH_TEST_FORCE_WALK").is_some_and(|v| v == "1");
        let layer = tar_shapes(&[("a/", Directory, ""), ("a/f", Regular, "1")]);
        let tmp = tempfile::tempdir().unwrap();
        let hits = openat2_hits();
        apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
        assert_eq!(openat2_hits() == hits, forced, "forced: {forced}");
    }

    // The root that cannot be opened keeps the walk's message, `opening <root>/<rel>`.
    #[test]
    fn a_root_that_cannot_be_opened_keeps_the_walks_message() {
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("gone");
        let err = held_root(&mut None, &gone, Path::new("a/b")).unwrap_err();
        let want = format!("opening \"{}\"", gone.join("a/b").display());
        assert_eq!(format!("{err}"), want);
    }

    // TASK-466: each case that the fast path cannot answer reaches the walk, with the walk's
    // result or error. Without the fallback, each of these fails with the openat2 error.
    fn falls_back(layers: &[&[(&str, tar::EntryType, &str)]]) -> (tempfile::TempDir, Result<()>) {
        allow_fast_path();
        let tmp = tempfile::tempdir().unwrap();
        let (last, lower) = layers.split_last().unwrap();
        for layer in lower {
            let layer = tar_shapes(layer);
            apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default()).unwrap();
        }
        let (tries, hits) = (openat2_tries(), openat2_hits());
        let layer = tar_shapes(last);
        let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
        assert!(openat2_tries() > tries, "the fast path was not tried");
        assert_eq!(openat2_hits(), hits, "the fast path answered");
        (tmp, done.map(|_| ()))
    }

    // A file where a parent belongs: O_DIRECTORY makes openat2 fail, and the walk gives its
    // own message.
    #[test]
    fn the_walk_names_a_file_used_as_a_parent() {
        use tar::EntryType::Regular;
        let (tmp, done) = falls_back(&[&[("x", Regular, "1"), ("x/f", Regular, "2")]]);
        let err = format!("{:#}", done.unwrap_err());
        let want = format!(
            "opening \"{}\": Not a directory",
            tmp.path().join("x").display()
        );
        assert!(err.contains(&want), "{err}");
    }

    // A path past PATH_MAX goes to the walk without an openat2 call that must fail.
    #[test]
    fn a_path_past_path_max_skips_the_fast_path() {
        let long: PathBuf = std::iter::repeat_n("d".repeat(200), 21).collect();
        assert!(long.as_os_str().len() >= 4096);
        assert!(!plain_parts(&long));
        let short: PathBuf = std::iter::repeat_n("d".repeat(200), 20).collect();
        assert!(plain_parts(&short));
        assert!(!plain_parts(Path::new("a/../b")) && !plain_parts(Path::new("")));
    }

    #[test]
    fn the_walk_makes_a_missing_parent() {
        use tar::EntryType::{Directory, Regular};
        let (tmp, done) = falls_back(&[&[("a/", Directory, ""), ("a/b/c/f", Regular, "1")]]);
        done.unwrap();
        assert_eq!(std::fs::read(tmp.path().join("a/b/c/f")).unwrap(), b"1");
    }

    #[test]
    fn the_walk_follows_the_layers_own_symlink() {
        use tar::EntryType::{Directory, Regular, Symlink};
        let (tmp, done) = falls_back(&[&[
            ("real/", Directory, ""),
            ("y", Symlink, "real"),
            ("y/f", Regular, "1"),
        ]]);
        done.unwrap();
        assert_eq!(std::fs::read(tmp.path().join("real/f")).unwrap(), b"1");
    }

    #[test]
    fn the_walk_refuses_a_lower_symlink_behind_an_own_one() {
        use tar::EntryType::{Directory, Regular, Symlink};
        // Pass 1 reads only the text `y/app`, and `y` is this layer's, so only the walk sees `x`.
        let (tmp, done) = falls_back(&[
            &[("real/", Directory, ""), ("x", Symlink, "real")],
            &[("y", Symlink, "x"), ("y/app", Regular, "1")],
        ]);
        let err = format!("{:#}", done.unwrap_err());
        assert!(err.contains("the path to it follows"), "{err}");
        assert!(!tmp.path().join("real/app").exists());
    }

    // TASK-466: after ENOSYS or EPERM, the rest of the layer takes the walk without a new try.
    // Any other error keeps the fast path for each next file (the root-level `a/` tries none).
    #[test]
    fn openat2_is_not_tried_again_after_enosys_or_eperm() {
        allow_fast_path();
        use rustix::io::Errno;
        use tar::EntryType::{Directory, Regular};
        let layer = tar_shapes(&[
            ("a/", Directory, ""),
            ("a/f1", Regular, "1"),
            ("a/f2", Regular, "2"),
            ("a/f3", Regular, "3"),
        ]);
        for (errno, tries) in [(Errno::NOSYS, 1), (Errno::PERM, 1), (Errno::NOENT, 3)] {
            OPENAT2_ERRNO.with(|e| e.set(Some(errno)));
            let tmp = tempfile::tempdir().unwrap();
            let before = openat2_tries();
            let done = apply_layer(Cursor::new(&layer), tmp.path(), &mut Applied::default());
            OPENAT2_ERRNO.with(|e| e.set(None));
            done.unwrap();
            assert_eq!(openat2_tries() - before, tries, "{errno:?}");
            for (name, text) in [("a/f1", "1"), ("a/f2", "2"), ("a/f3", "3")] {
                assert_eq!(
                    std::fs::read(tmp.path().join(name)).unwrap(),
                    text.as_bytes()
                );
            }
        }
    }

    // TASK-430 (S-F6): an entry that the walk reaches through a symlink from a lower layer is
    // refused, also by way of a link that the same layer adds. Pass 1 reads only the path's
    // text, so each of these got past it and wrote into the lower link's target.
    #[test]
    fn an_entry_reached_through_a_lower_link_by_way_of_the_layers_own_link_is_refused() {
        use tar::EntryType::{Directory, Link, Regular, Symlink};
        let lower = tar_shapes(&[
            ("elsewhere/", Directory, ""),
            ("a/", Directory, ""),
            ("d/", Directory, ""),
            ("x", Symlink, "elsewhere"),
            ("d/x", Symlink, "../elsewhere"),
        ]);
        type Layer<'a> = &'a [(&'a str, tar::EntryType, &'a str)];
        let shapes: [(&str, Layer); 9] = [
            (
                "own link to a lower link",
                &[("y", Symlink, "x"), ("y/app", Regular, "1")],
            ),
            (
                "link, entry, then a directory there",
                &[
                    ("y", Symlink, "x"),
                    ("y/app", Regular, "1"),
                    ("y/", Directory, ""),
                ],
            ),
            (
                "a directory, then a link there",
                &[
                    ("y/", Directory, ""),
                    ("y", Symlink, "x"),
                    ("y/app", Regular, "1"),
                ],
            ),
            (
                "a chain of own links",
                &[
                    ("z", Symlink, "x"),
                    ("y", Symlink, "z"),
                    ("y/app", Regular, "1"),
                ],
            ),
            (
                "an absolute own link",
                &[("y", Symlink, "/x"), ("y/app", Regular, "1")],
            ),
            (
                "`..` after a lower link",
                &[("y", Symlink, "x/.."), ("y/app", Regular, "1")],
            ),
            (
                "a lower link mid-target",
                &[("y", Symlink, "d/x/sub"), ("y/app", Regular, "1")],
            ),
            (
                "an own link under a lower directory",
                &[("a/y", Symlink, "../x"), ("a/y/app", Regular, "1")],
            ),
            (
                "a hard link to a lower link",
                &[("h", Link, "x"), ("h/app", Regular, "1")],
            ),
        ];
        for (what, layer) in shapes {
            let tmp = tempfile::tempdir().unwrap();
            let dest = tmp.path();
            apply_layer(Cursor::new(&lower), dest, &mut Applied::default()).unwrap();
            let err = apply_layer(
                Cursor::new(&tar_shapes(layer)),
                dest,
                &mut Applied::default(),
            )
            .expect_err(what);
            assert!(
                format!("{err:#}").contains("a symlink from a lower layer"),
                "{what}: {err:#}"
            );
            for written in ["elsewhere/app", "elsewhere/sub/app", "app", "a/app"] {
                assert!(!dest.join(written).exists(), "{what}: {written}");
            }
        }
        // An own link to a lower directory, or to another own link, is still followed.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        apply_layer(Cursor::new(&lower), dest, &mut Applied::default()).unwrap();
        let layer = tar_shapes(&[
            ("y", Symlink, "elsewhere"),
            ("z", Symlink, "y"),
            ("z/app", Regular, "1"),
        ]);
        apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap();
        assert_eq!(std::fs::read(dest.join("elsewhere/app")).unwrap(), b"1");
    }

    #[test]
    fn an_entry_or_whiteout_beneath_a_lower_layers_symlink_refuses_the_layer() {
        // TASK-315 (F6). unpack followed `var/run -> /run`; a runtime that extracts each layer
        // on its own makes `var/run` a directory over the link instead.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path();
        let first = tar_of_links(&[("var/run", tar::EntryType::Symlink, "/run")]);
        apply_layer(Cursor::new(&first), dest, &mut Applied::default()).unwrap();
        std::fs::create_dir_all(dest.join("run")).unwrap();
        std::fs::write(dest.join("run/old.pid"), b"0").unwrap();
        for layer in [
            tar_of(&[("var/run/app.pid", b"1")]),
            tar_of(&[("var/run/.wh.old.pid", b"")]),
        ] {
            let err = apply_layer(Cursor::new(&layer), dest, &mut Applied::default()).unwrap_err();
            assert!(
                format!("{err:#}").contains("a symlink from a lower layer"),
                "{err:#}"
            );
            assert!(!dest.join("run/app.pid").exists());
            assert!(dest.join("run/old.pid").is_file());
        }
        // The layer makes `var/run` itself only after the entry beneath it, so the lower link
        // is still there when that entry is written (review of PR 722).
        for kind in [
            tar::EntryType::Directory,
            tar::EntryType::Regular,
            tar::EntryType::Symlink,
        ] {
            let mut ar = tar::Builder::new(Vec::new());
            let mut file = tar::Header::new_gnu();
            file.set_size(1);
            file.set_mode(0o644);
            ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
                .unwrap();
            let mut own = tar::Header::new_gnu();
            own.set_entry_type(kind);
            own.set_size(0);
            own.set_mode(0o755);
            if kind == tar::EntryType::Symlink {
                own.set_link_name("elsewhere").unwrap();
            }
            ar.append_data(&mut own, "var/run", &b""[..]).unwrap();
            let err = apply_layer(
                Cursor::new(&ar.into_inner().unwrap()),
                dest,
                &mut Applied::default(),
            )
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("a symlink from a lower layer"),
                "{kind:?}: {err:#}"
            );
            assert!(!dest.join("run/app.pid").exists(), "{kind:?}");
            assert!(dest
                .join("var/run")
                .symlink_metadata()
                .unwrap()
                .is_symlink());
        }
        // A directory that the layer makes over a lower directory merges with it, so the lower
        // link beneath that directory is still there (second review of PR 722).
        let mut ar = tar::Builder::new(Vec::new());
        let mut var = tar::Header::new_gnu();
        var.set_entry_type(tar::EntryType::Directory);
        var.set_size(0);
        var.set_mode(0o755);
        ar.append_data(&mut var, "var/", &b""[..]).unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
            .unwrap();
        let err = apply_layer(
            Cursor::new(&ar.into_inner().unwrap()),
            dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("a symlink from a lower layer"),
            "{err:#}"
        );
        assert!(!dest.join("run/app.pid").exists());
        assert!(dest
            .join("var/run")
            .symlink_metadata()
            .unwrap()
            .is_symlink());
        // A layer that replaces the link with a directory owns what lies beneath it.
        let mut ar = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        ar.append_data(&mut dir, "var/run/", &b""[..]).unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        ar.append_data(&mut file, "var/run/app.pid", &b"1"[..])
            .unwrap();
        apply_layer(
            Cursor::new(&ar.into_inner().unwrap()),
            dest,
            &mut Applied::default(),
        )
        .unwrap();
        assert!(dest.join("var/run").symlink_metadata().unwrap().is_dir());
        assert!(dest.join("var/run/app.pid").is_file());
        assert!(!dest.join("run/app.pid").exists());
    }

    #[test]
    fn a_header_only_entry_with_a_size_refuses_the_layer() {
        // TASK-317, TASK-329, TASK-332 (F8, F16, F19). tar skipped the size as data, so the
        // entry hidden in it never landed, while Go reads it as the next entry.
        let mut hidden = tar::Header::new_gnu();
        hidden.set_path("hidden").unwrap();
        hidden.set_size(0);
        hidden.set_mode(0o644);
        hidden.set_cksum();
        for kind in [
            tar::EntryType::Directory,
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_path("d").unwrap();
            h.set_entry_type(kind);
            h.set_mode(0o755);
            h.set_link_name("after").ok();
            h.set_size(512);
            let err = refused(&layer_with(h, hidden.as_bytes()));
            assert!(err.contains("size that is not 0"), "{kind:?}: {err}");
        }
    }

    #[test]
    fn a_file_entry_whose_name_ends_in_a_slash_refuses_the_layer() {
        // TASK-312, TASK-324 (F3, F40). tar made it an empty directory; Go writes the file.
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..2].copy_from_slice(b"f/");
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_size(1);
        let err = refused(&layer_with(h.clone(), b"x"));
        assert!(
            err.contains("ends in `/` but it is not a directory"),
            "{err}"
        );
        // A legacy `\0` entry with data: Go makes it a directory and reads the data as entries.
        h.as_old_mut().linkflag = [0];
        let err = refused(&layer_with(h.clone(), b"x"));
        assert!(err.contains("ends in `/`"), "{err}");
        // With no data too: extraction here would replace a lower layer's directory there,
        // which a runtime keeps.
        h.set_size(0);
        let err = refused(&layer_with(h, b""));
        assert!(err.contains("ends in `/`"), "{err}");
    }

    #[test]
    fn a_header_that_is_neither_ustar_nor_gnu_refuses_the_layer() {
        // TASK-328 (F15). Under an old v7 header, tar does not fold an `L` long name into the next
        // entry, so the name entry itself was extracted as a file.
        for kind in [tar::EntryType::Regular, tar::EntryType::GNULongName] {
            let mut h = tar::Header::new_old();
            h.as_old_mut().name[..4].copy_from_slice(b"name");
            h.set_entry_type(kind);
            h.set_mode(0o644);
            h.set_size(1);
            let err = refused(&layer_with(h, b"x"));
            assert!(err.contains("neither ustar nor GNU"), "{kind:?}: {err}");
        }
    }

    #[test]
    fn a_pax_global_header_is_skipped_as_runtimes_skip_it() {
        // TASK-312 (F3). The global header was handed to replace_existing, which deleted the
        // existing path it names, though Docker and containerd ignore the entry.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("keep"), b"k").unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_path("keep").unwrap();
        h.set_entry_type(tar::EntryType::XGlobalHeader);
        let body = b"20 comment=a commit\n";
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        let mut applied = Applied::default();
        let count =
            apply_layer(Cursor::new(&layer_with(h, body)), tmp.path(), &mut applied).unwrap();
        assert_eq!(count, 1, "only `after` counts");
        assert_eq!(std::fs::read(tmp.path().join("keep")).unwrap(), b"k");
        assert!(tmp.path().join("after").is_file());
    }

    #[test]
    fn an_absolute_whiteout_deletes_as_its_relative_form_does() {
        // TASK-238. An absolute file path was extracted, but the same absolute marker path was
        // ignored, so `/etc/.wh.secret` left `etc/secret` in the image.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[
                ("/etc/secret", b"s"),
                ("/etc/keep", b"k"),
                ("./x/y", b"y"),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert!(dest.join("etc/secret").is_file());
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[
                ("/etc/.wh.secret", b""),
                ("./x/.wh..wh..opq", b""),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert!(
            !dest.join("etc/secret").exists(),
            "the absolute marker deletes"
        );
        assert!(dest.join("etc/keep").is_file(), "only the named file goes");
        assert_eq!(std::fs::read_dir(dest.join("x")).unwrap().count(), 0);
    }

    #[test]
    fn a_whiteout_with_a_dotdot_part_deletes_what_its_clean_path_names() {
        // TASK-250. `etc/../etc/.wh.keep` was skipped, so `etc/keep` stayed in the image.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[
                ("etc/keep", b"k"),
                ("etc/gone", b"g"),
                ("etc/other", b"o"),
                ("top", b"t"),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[
                ("etc/../etc/.wh.keep", b""),
                ("/a/b/../../.wh.top", b""),
                // Rooted, so the `..` stops at `/`, as Go's `filepath.Clean` stops it.
                ("/../etc/.wh.gone", b""),
            ])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert!(
            !dest.join("etc/keep").exists(),
            "the cleaned marker deletes"
        );
        assert!(
            !dest.join("etc/gone").exists(),
            "a rooted `..` stops at the root"
        );
        assert!(
            !dest.join("top").exists(),
            "a marker cleaned to the root deletes"
        );
        assert!(dest.join("etc/other").is_file(), "only the named file goes");
    }

    #[test]
    fn a_whiteout_that_climbs_above_the_root_refuses_the_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[("etc/keep", b"k"), ("etc/gone", b"g")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        for marker in ["../.wh.x", "etc/../../.wh.keep", "./../etc/.wh.keep"] {
            // The earlier marker in the same layer is not applied either.
            let err = apply_layer(
                Cursor::new(&tar_of_raw_names(&[("etc/.wh.gone", b""), (marker, b"")])),
                &dest,
                &mut applied,
            )
            .expect_err(marker);
            assert!(
                format!("{err:#}").contains("leaves the image root"),
                "{marker}: {err:#}"
            );
            assert!(dest.join("etc/gone").is_file(), "{marker}");
            assert!(dest.join("etc/keep").is_file(), "{marker}");
        }
    }

    #[test]
    fn an_entry_with_a_dotdot_part_refuses_the_layer_before_its_whiteouts_run() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[("etc/keep", b"k"), ("etc/gone", b"g")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        for entry in ["../x", "etc/../../x", "etc/../y"] {
            // The whiteout and the plain file stored before the entry are not applied either.
            let err = apply_layer(
                Cursor::new(&tar_of_raw_names(&[
                    ("etc/.wh.gone", b""),
                    ("new", b"n"),
                    (entry, b"e"),
                ])),
                &dest,
                &mut applied,
            )
            .expect_err(entry);
            assert!(
                format!("{err:#}").contains("escapes the target"),
                "{entry}: {err:#}"
            );
            assert!(dest.join("etc/gone").is_file(), "{entry}");
            assert!(dest.join("etc/keep").is_file(), "{entry}");
            assert!(!dest.join("new").exists(), "{entry}");
        }
    }

    // Run the calling test again in a child that may hold only `limit` file descriptors, and
    // return true there. The limit is per process, so lowering it here would starve the
    // tests that run alongside.
    fn in_child_with_fd_limit(test: &str, limit: u32) -> bool {
        const CHILD: &str = "SCRATCHSMITH_FD_LIMIT_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("ulimit -n {limit} && exec \"$0\" \"$@\""))
            .arg(std::env::current_exe().unwrap())
            .args([&format!("unpack::tests::{test}"), "--exact", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains("1 passed"),
            "the child must run the test: {text}"
        );
        false
    }

    #[test]
    fn an_entry_whose_host_path_passes_path_max_unpacks() {
        // TASK-251. tar wrote each entry by its full host path, so one longer than PATH_MAX
        // (4096 bytes) failed with "File name too long". 90 levels of 50 bytes is 4590.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let level = format!("{}/", "d".repeat(49));
        let deep = level.repeat(90);
        assert!(dest.join(&deep).as_os_str().len() > 4096);
        let mut ar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        ar.append_data(&mut header, format!("{deep}sub"), &b""[..])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(2);
        header.set_mode(0o640);
        ar.append_data(&mut header, format!("{deep}sub/f"), &b"hi"[..])
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        ar.append_link(&mut header, format!("{deep}sub/l"), "f")
            .unwrap();
        let mut applied = Applied::default();
        apply_layer(Cursor::new(&ar.into_inner().unwrap()), &dest, &mut applied).unwrap();

        // Read back the same way, one directory at a time, since the full path is too long
        // for the test to name.
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        let open = |at: &OwnedFd, name: &str| {
            rustix::fs::openat(at, name, OFlags::PATH | OFlags::DIRECTORY, Mode::empty()).unwrap()
        };
        let mut dir = open(
            &rustix::fs::openat(rustix::fs::CWD, &dest, OFlags::PATH, Mode::empty()).unwrap(),
            ".",
        );
        for part in format!("{deep}sub").split('/') {
            dir = open(&dir, part);
        }
        let file = rustix::fs::statat(&dir, "f", AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(FileType::from_raw_mode(file.st_mode), FileType::RegularFile);
        assert_eq!(file.st_mode & 0o7777, 0o640);
        assert_eq!(file.st_size, 2);
        let link = rustix::fs::readlinkat(&dir, "l", Vec::new()).unwrap();
        assert_eq!(link.as_bytes(), b"f");
    }

    #[test]
    fn a_deep_tree_holds_no_file_descriptor_per_level() {
        // TASK-239. The walk held one descriptor per directory, and removing a tree one more,
        // so a tree deeper than the limit failed with "Too many open files". 64 descriptors and
        // 300 levels: the old walk failed at about 60.
        if !in_child_with_fd_limit("a_deep_tree_holds_no_file_descriptor_per_level", 64) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let deep = "d/".repeat(300);
        let mut applied = Applied::default();
        // A file at the bottom, and a symlink there whose `..` steps back up through the chain.
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in [
            (format!("{deep}f"), &b"f"[..]),
            (format!("{deep}x/g"), b"g"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            ar.append_data(&mut header, name, body).unwrap();
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        ar.append_link(&mut header, format!("{deep}up"), "../d/x")
            .unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        ar.append_data(&mut header, format!("{deep}up/h"), &b""[..])
            .unwrap();
        apply_layer(Cursor::new(&ar.into_inner().unwrap()), &dest, &mut applied).unwrap();
        assert!(dest.join(format!("{deep}f")).is_file());
        assert!(
            dest.join(format!("{deep}x/h")).is_file(),
            "`up/h` lands under `x`"
        );

        // A whiteout at the bottom, then an opaque one in the middle, then the whole tree.
        apply_layer(
            Cursor::new(&tar_of(&[(&format!("{deep}.wh.f"), b"")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert!(!dest.join(format!("{deep}f")).exists());
        let half = "d/".repeat(150);
        apply_layer(
            Cursor::new(&tar_of(&[(&format!("{half}.wh..wh..opq"), b"")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        assert!(dest.join(&half).is_dir());
        assert_eq!(std::fs::read_dir(dest.join(&half)).unwrap().count(), 0);
        apply_layer(
            Cursor::new(&tar_of(&[("d/.wh.d", b"")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        apply_layer(Cursor::new(&tar_of(&[(".wh.d", b"")])), &dest, &mut applied).unwrap();
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
    }

    #[test]
    fn check_id_refuses_a_different_directory() {
        // The check that each step back up through `..` runs, in `walk_in_root` and in
        // `clear_dir`. Moving a directory in the middle of a walk would need a race, so this
        // tests the check itself and not the call sites.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("a")).unwrap();
        std::fs::create_dir(tmp.path().join("b")).unwrap();
        let a = open_dir(rustix::fs::CWD, tmp.path().join("a").as_os_str()).unwrap();
        let b = open_dir(rustix::fs::CWD, tmp.path().join("b").as_os_str()).unwrap();
        let b_id = DirId::of(&rustix::fs::fstat(&b).unwrap());
        check_id(&b, b_id, Path::new("/b")).unwrap();
        let err = check_id(&a, b_id, Path::new("/b")).unwrap_err();
        assert!(err.to_string().contains("moved while unpacking"), "{err}");
    }

    #[test]
    fn apply_layer_honors_whiteouts() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("etc")).unwrap();
        std::fs::write(dest.join("etc/keep"), b"k").unwrap();
        std::fs::write(dest.join("etc/gone"), b"g").unwrap();
        let layer = tar_of(&[("etc/.wh.gone", b"")]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert!(dest.join("etc/keep").exists(), "unrelated file kept");
        assert!(!dest.join("etc/gone").exists(), "whiteout should delete");
        assert!(!dest.join("etc/.wh.gone").exists(), "marker not written");
    }

    // Build a small uncompressed tar of (path, entry type, link target) entries.
    fn tar_of_links(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, kind, target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(0);
            header.set_mode(0o777);
            ar.append_link(&mut header, name, target).unwrap();
        }
        ar.into_inner().unwrap()
    }

    // A layer of links and files in order: a link's third field is its target, a regular
    // file's is its content.
    fn tar_mixed(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, kind, text) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            if *kind == tar::EntryType::Regular {
                header.set_size(text.len() as u64);
                header.set_mode(0o644);
                ar.append_data(&mut header, name, text.as_bytes()).unwrap();
            } else {
                header.set_size(0);
                header.set_mode(0o777);
                ar.append_link(&mut header, name, text).unwrap();
            }
        }
        ar.into_inner().unwrap()
    }

    // A layer of the regular file `a` and the hard link `b` to it.
    fn file_and_hard_link() -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        ar.append_data(&mut file, "a", &b"x"[..]).unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Link);
        link.set_size(0);
        link.set_mode(0o644);
        ar.append_link(&mut link, "b", "a").unwrap();
        ar.into_inner().unwrap()
    }

    #[test]
    fn a_later_layer_rewrites_a_hard_link() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        apply_layer(
            Cursor::new(&file_and_hard_link()),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        apply_layer(
            Cursor::new(&file_and_hard_link()),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert!(dest.join("a").is_file() && dest.join("b").is_file());
    }

    #[test]
    fn a_later_layer_turns_a_directory_into_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let first = tar_of(&[("usr/bin/x", b"x"), ("bin/old", b"o")]);
        apply_layer(Cursor::new(&first), &dest, &mut Default::default()).unwrap();
        let second = tar_of_links(&[("bin", tar::EntryType::Symlink, "usr/bin")]);
        apply_layer(Cursor::new(&second), &dest, &mut Default::default()).unwrap();
        let meta = std::fs::symlink_metadata(dest.join("bin")).unwrap();
        assert!(meta.file_type().is_symlink());
        assert!(!dest.join("bin/old").exists());
        assert!(dest.join("bin/x").exists());
    }

    #[test]
    fn a_directory_entry_replaces_a_symlink_to_a_directory() {
        // The merged-/usr case: `bin -> usr/bin` meets a real `bin/` entry.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("usr/bin")).unwrap();
        std::fs::write(dest.join("usr/bin/x"), b"x").unwrap();
        std::os::unix::fs::symlink("usr/bin", dest.join("bin")).unwrap();
        let layer = tar_with_modes(&[("bin/", tar::EntryType::Directory, 0o755)]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert!(std::fs::symlink_metadata(dest.join("bin"))
            .unwrap()
            .is_dir());
        assert!(!dest.join("bin/x").exists());
        assert!(dest.join("usr/bin/x").exists());
    }

    #[test]
    fn a_later_layer_turns_a_directory_into_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("d/f", b"f")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("d", b"now a file")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert!(std::fs::symlink_metadata(dest.join("d")).unwrap().is_file());
    }

    #[test]
    fn a_later_layer_turns_a_file_into_a_directory() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("p", b"p")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        let second = tar_with_modes(&[("p/", Directory, 0o755), ("p/q", Regular, 0o644)]);
        apply_layer(Cursor::new(&second), &dest, &mut Default::default()).unwrap();
        assert!(dest.join("p/q").is_file());
    }

    #[test]
    fn a_directory_over_a_directory_keeps_its_contents() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("d/keep", b"k")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        let second = tar_with_modes(&[("d/", tar::EntryType::Directory, 0o750)]);
        apply_layer(Cursor::new(&second), &dest, &mut Default::default()).unwrap();
        assert!(dest.join("d/keep").exists());
        assert_eq!(mode_of(&dest.join("d")), 0o750);
    }

    #[test]
    fn a_replaced_symlink_is_removed_and_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let victim = tmp.path().join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep"), b"k").unwrap();
        std::os::unix::fs::symlink("../victim", dest.join("out")).unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("out", b"file")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert!(std::fs::symlink_metadata(dest.join("out"))
            .unwrap()
            .is_file());
        assert!(victim.join("keep").exists());
    }

    #[test]
    fn a_replaced_setuid_directory_drops_the_records_below_it() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        let first = tar_with_modes(&[("d/su", Regular, 0o4755), ("d/ro/", Directory, 0o500)]);
        apply_layer(Cursor::new(&first), &dest, &mut applied).unwrap();
        assert!(!applied.dir_modes.is_empty());
        apply_layer(Cursor::new(&tar_of(&[("d", b"file")])), &dest, &mut applied).unwrap();
        assert!(applied.setid.is_empty(), "{:?}", applied.setid);
        assert!(applied.dir_modes.is_empty(), "{:?}", applied.dir_modes);
    }

    #[test]
    fn a_file_under_an_absolute_symlink_lands_inside_the_image() {
        // Debian's `var/run -> /run`, made by the same layer: the runtime follows it with the
        // image as `/`.
        use tar::EntryType::{Regular, Symlink};
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let layer = tar_mixed(&[
            ("var/run", Symlink, "/run"),
            ("var/run/app.pid", Regular, "1"),
        ]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert_eq!(std::fs::read(dest.join("run/app.pid")).unwrap(), b"1");
        let link = std::fs::symlink_metadata(dest.join("var/run")).unwrap();
        assert!(link.file_type().is_symlink());
    }

    #[test]
    fn an_absolute_symlink_to_a_host_path_stays_inside_the_target() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let outside = tmp.path().join("victim");
        std::fs::create_dir_all(&outside).unwrap();
        let layer = tar_mixed(&[
            ("etc", tar::EntryType::Symlink, outside.to_str().unwrap()),
            ("etc/planted", tar::EntryType::Regular, "p"),
        ]);
        apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap();
        assert!(!outside.join("planted").exists());
        let inside = dest
            .join(outside.strip_prefix("/").unwrap())
            .join("planted");
        assert!(inside.is_file(), "{}", inside.display());
    }

    #[test]
    fn a_replacement_under_a_host_symlink_removes_nothing_outside_the_target() {
        // TASK-196 AC 3: the old entry is removed through the parent opened inside the image,
        // never by its host path, which would follow `etc` out of the target.
        use tar::EntryType::{Link, Symlink};
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let outside = tmp.path().join("victim");
        let inside = dest.join(outside.strip_prefix("/").unwrap());
        // The same three paths outside the target and where the image's `etc` leads.
        for root in [&outside, &inside] {
            std::fs::create_dir_all(root.join("linked-dir")).unwrap();
            std::fs::create_dir_all(root.join("filed-dir")).unwrap();
            std::fs::write(root.join("linked-dir/keep"), b"k").unwrap();
            std::fs::write(root.join("filed-dir/keep"), b"k").unwrap();
            std::fs::write(root.join("hard"), b"old").unwrap();
        }
        std::fs::write(dest.join("src"), b"new").unwrap();
        let mut applied = Applied::default();
        // The layer makes `etc` a link out of the target and then writes beneath it.
        let layer = tar_mixed(&[
            ("etc", Symlink, outside.to_str().unwrap()),
            ("etc/hard", Link, "src"),
            ("etc/linked-dir", Symlink, "/usr"),
            ("etc/filed-dir", tar::EntryType::Regular, "f"),
        ]);
        apply_layer(Cursor::new(&layer), &dest, &mut applied).unwrap();

        assert_eq!(std::fs::read(outside.join("hard")).unwrap(), b"old");
        assert!(outside.join("linked-dir/keep").is_file());
        assert!(outside.join("filed-dir/keep").is_file());
        assert_eq!(std::fs::read(inside.join("hard")).unwrap(), b"new");
        let linked = std::fs::symlink_metadata(inside.join("linked-dir")).unwrap();
        assert!(linked.file_type().is_symlink());
        let filed = std::fs::symlink_metadata(inside.join("filed-dir")).unwrap();
        assert!(filed.is_file());
    }

    #[test]
    fn a_symlink_that_climbs_above_the_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("a")).unwrap();
        use tar::EntryType::{Regular, Symlink};
        let layer = tar_mixed(&[("a/up", Symlink, "../.."), ("a/up/x", Regular, "x")]);
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink that leaves the target"),
            "{err:#}"
        );
        assert!(!tmp.path().join("x").exists());
    }

    #[test]
    fn a_hard_link_reaches_its_target_through_an_image_symlink() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let first = tar_of_links(&[("var/run", tar::EntryType::Symlink, "/run")]);
        apply_layer(Cursor::new(&first), &dest, &mut Default::default()).unwrap();
        apply_layer(
            Cursor::new(&tar_of(&[("run/a", b"a")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        let link = tar_of_links(&[("b", tar::EntryType::Link, "var/run/a")]);
        apply_layer(Cursor::new(&link), &dest, &mut Default::default()).unwrap();
        let (a, b) = (
            std::fs::metadata(dest.join("run/a")).unwrap(),
            std::fs::metadata(dest.join("b")).unwrap(),
        );
        assert_eq!(a.ino(), b.ino());
    }

    #[test]
    fn a_hard_link_through_a_symlink_above_the_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("a")).unwrap();
        std::fs::write(dest.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink("../..", dest.join("a/up")).unwrap();
        let link = tar_of_links(&[("b", tar::EntryType::Link, "a/up/secret")]);
        let err = apply_layer(Cursor::new(&link), &dest, &mut Default::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink that leaves the target"),
            "{err:#}"
        );
        assert!(!dest.join("b").exists());
    }

    #[test]
    fn a_symlink_loop_on_the_way_is_named_as_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        use tar::EntryType::{Regular, Symlink};
        let layer = tar_mixed(&[
            ("l1", Symlink, "l2"),
            ("l2", Symlink, "l1"),
            ("l1/x", Regular, "x"),
        ]);
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("too many levels of symlinks"),
            "{err:#}"
        );
    }

    #[test]
    fn a_hard_link_above_the_root_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(tmp.path().join("secret"), b"s").unwrap();
        // A raw header: tar's builder refuses a `..` link name itself.
        let mut h = tar::Header::new_gnu();
        h.set_path("b").unwrap();
        h.set_entry_type(tar::EntryType::Link);
        let target = b"../secret";
        h.as_gnu_mut().unwrap().linkname[..target.len()].copy_from_slice(target);
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        let mut ar = tar::Builder::new(Vec::new());
        ar.append(&h, &b""[..]).unwrap();
        let layer = ar.into_inner().unwrap();
        let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
        assert!(format!("{err:#}").contains("outside the target"), "{err:#}");
        assert!(!dest.join("b").exists());
    }

    #[test]
    fn a_hard_link_above_the_root_refuses_the_layer_before_its_whiteouts_run() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_of_raw_names(&[("etc/gone", b"g")])),
            &dest,
            &mut applied,
        )
        .unwrap();
        for (target, why) in [
            (&b"../secret"[..], "outside the target"),
            (b"etc/../..", "outside the target"),
            (b"/", "the target itself"),
        ] {
            let mut ar = tar::Builder::new(Vec::new());
            let mut wh = tar::Header::new_gnu();
            wh.set_size(0);
            wh.set_mode(0o644);
            ar.append_data(&mut wh, "etc/.wh.gone", &b""[..]).unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_path("b").unwrap();
            h.set_entry_type(tar::EntryType::Link);
            h.as_gnu_mut().unwrap().linkname[..target.len()].copy_from_slice(target);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_cksum();
            ar.append(&h, &b""[..]).unwrap();
            let err = apply_layer(Cursor::new(&ar.into_inner().unwrap()), &dest, &mut applied)
                .unwrap_err();
            assert!(format!("{err:#}").contains(why), "{err:#}");
            assert!(dest.join("etc/gone").is_file(), "{err:#}");
        }
    }

    #[test]
    fn bare_wh_marker_does_not_delete_its_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("usr/lib")).unwrap();
        std::fs::write(dest.join("usr/lib/keep"), b"k").unwrap();
        // `.wh.` with an empty name must not wipe `usr/lib`.
        apply_layer(
            Cursor::new(&tar_of(&[("usr/lib/.wh.", b"")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert!(dest.join("usr/lib/keep").exists());
    }

    #[test]
    fn whiteout_refuses_to_delete_through_a_symlink_out_of_dest() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        // A "victim" tree outside dest, with a file the whiteout must not reach.
        let outside = tmp.path().join("victim");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        // A lower layer left `etc` as a symlink pointing outside dest.
        std::os::unix::fs::symlink(&outside, dest.join("etc")).unwrap();

        // A later layer whites out `etc/secret`, then clears `etc` opaquely. A layer refuses
        // both (TASK-315); the walk, which guards a link swapped in later, stays inside too.
        let canon = std::fs::canonicalize(&dest).unwrap();
        for (layer, stripped) in [
            ("etc/.wh.secret", "secret"),
            ("etc/.wh..wh..opq", ".wh..opq"),
        ] {
            apply_layer(
                Cursor::new(&tar_of(&[(layer, b"")])),
                &dest,
                &mut Default::default(),
            )
            .unwrap_err();
            apply_whiteout(
                &canon,
                &dest,
                Path::new("etc"),
                OsStr::new(stripped),
                &mut Default::default(),
            )
            .unwrap();
        }

        assert!(
            outside.join("secret").exists(),
            "deletion escaped dest through the symlink"
        );
    }

    #[test]
    fn a_whiteout_deletes_in_the_directory_it_opened_not_by_path() {
        // The race: the walk has opened `a`, and then someone swaps `a` for a symlink to a
        // directory outside. The deletion must still land in the directory that was opened.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("a")).unwrap();
        std::fs::write(dest.join("a/secret"), b"in").unwrap();
        let outside = tmp.path().join("victim");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"out").unwrap();

        let (dir, _) = open_dir_in_root(&dest, Path::new("a")).unwrap().unwrap();
        std::fs::rename(dest.join("a"), dest.join("b")).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("a")).unwrap();
        remove_at(&dir, OsStr::new("secret"), &dest.join("a")).unwrap();

        assert!(
            outside.join("secret").exists(),
            "the deletion followed the swap"
        );
        assert!(
            !dest.join("b/secret").exists(),
            "the opened directory lost the file"
        );
    }

    #[test]
    fn a_whiteout_removes_a_tree_without_following_its_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("d/e")).unwrap();
        std::fs::write(dest.join("d/e/f"), b"f").unwrap();
        let outside = tmp.path().join("victim");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("d/e/link")).unwrap();

        apply_layer(
            Cursor::new(&tar_of(&[(".wh.d", b"")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert!(!dest.join("d").exists());
        assert!(outside.join("secret").exists());
    }

    #[test]
    fn a_whiteout_follows_an_image_symlink_with_dest_as_root() {
        // A usrmerge image: `lib` points at `usr/lib`, written absolute or relative. `..`
        // past the top stays at the top, as it does inside the image.
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
        std::os::unix::fs::symlink("../../../usr/lib", dest.join("lib32")).unwrap();
        for (marker, file) in [
            ("lib/.wh.liba.so", "liba.so"),
            ("lib32/.wh.libb.so", "libb.so"),
        ] {
            std::fs::write(dest.join("usr/lib").join(file), b"x").unwrap();
            // A layer refuses this marker (TASK-315); the walk still reads a link as the image
            // does, for a link swapped in after the check.
            apply_layer(
                Cursor::new(&tar_of(&[(marker, b"")])),
                &dest,
                &mut Default::default(),
            )
            .unwrap_err();
            let (dir, name) = marker.split_once("/.wh.").unwrap();
            let canon = std::fs::canonicalize(&dest).unwrap();
            apply_whiteout(
                &canon,
                &dest,
                Path::new(dir),
                OsStr::new(name),
                &mut Default::default(),
            )
            .unwrap();
            assert!(!dest.join("usr/lib").join(file).exists(), "{marker}");
        }
    }

    #[test]
    fn a_whiteout_through_a_link_clears_the_record_where_it_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let mut applied = Applied::default();
        apply_layer(
            Cursor::new(&tar_with_modes(&[(
                "usr/lib/su",
                tar::EntryType::Regular,
                0o4755,
            )])),
            &dest,
            &mut applied,
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/lib", dest.join("lib")).unwrap();
        let canon = std::fs::canonicalize(&dest).unwrap();
        apply_whiteout(
            &canon,
            &dest,
            Path::new("lib"),
            OsStr::new("su"),
            &mut applied,
        )
        .unwrap();
        assert!(!dest.join("usr/lib/su").exists());
        assert!(applied.setid.is_empty(), "{:?}", applied.setid);
    }

    #[test]
    fn a_whiteout_needs_only_search_permission_on_the_way_down() {
        // An earlier layer can leave a directory without owner-read; deleting a name inside
        // it needs only search (x), as it did before the walk used handles.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(dest.join("a/b")).unwrap();
        std::fs::write(dest.join("a/b/f"), b"f").unwrap();
        std::fs::set_permissions(dest.join("a"), std::fs::Permissions::from_mode(0o311)).unwrap();
        let got = apply_layer(
            Cursor::new(&tar_of(&[("a/b/.wh.f", b"")])),
            &dest,
            &mut Default::default(),
        );
        std::fs::set_permissions(dest.join("a"), std::fs::Permissions::from_mode(0o755)).unwrap();
        got.unwrap();
        assert!(!dest.join("a/b/f").exists());
    }

    #[test]
    fn a_symlink_loop_in_a_whiteout_path_deletes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink("loop", dest.join("loop")).unwrap();
        // A layer refuses a marker beneath a lower layer's link (TASK-315); the walk itself,
        // which guards a link swapped in later, deletes nothing.
        apply_layer(
            Cursor::new(&tar_of(&[("loop/.wh.x", b"")])),
            &dest,
            &mut Default::default(),
        )
        .unwrap_err();
        let canon = std::fs::canonicalize(&dest).unwrap();
        apply_whiteout(
            &canon,
            &dest,
            Path::new("loop"),
            OsStr::new("x"),
            &mut Default::default(),
        )
        .unwrap();
        assert!(dest.join("loop").symlink_metadata().is_ok());
    }

    // A FIFO in `dir` that a thread writes `data` to, as a piped archive.
    fn piped(dir: &Path, data: Vec<u8>) -> PathBuf {
        let fifo = dir.join("piped.tar");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let writer = fifo.clone();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer)
                .and_then(|mut w| w.write_all(&data));
        });
        fifo
    }

    // TASK-449: a blob stored many times in a piped archive is spooled once, so a small archive
    // cannot fill the target's file system. Each copy is still hashed, and a tampered copy still
    // refuses. TASK-571: an archive file spools no blob at all.
    #[test]
    fn a_blob_stored_many_times_is_spooled_once() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("dup.tar");
        let body = vec![7u8; 4096];
        let name = format!("blobs/sha256/{}", hex(Sha256::digest(&body)));
        let entries: Vec<(&str, &[u8])> = vec![
            (&name, &body),
            (&name, &body),
            (&name, &body),
            ("index.json", b"{}"),
        ];
        std::fs::write(&path, tar_of(&entries)).unwrap();
        let spool = spool_file(tmp.path()).unwrap();
        let Layout { blobs, .. } = read_archive(&path, spool.try_clone().unwrap()).unwrap();
        assert!(blobs.in_place);
        assert_eq!(spool.metadata().unwrap().len(), 0);
        assert_eq!(blob(&blobs, &hex(Sha256::digest(&body))).unwrap(), body);
        let fifo = piped(tmp.path(), tar_of(&entries));
        let Layout { blobs, .. } = read_archive(&fifo, spool_file(tmp.path()).unwrap()).unwrap();
        assert!(!blobs.in_place);
        assert_eq!(blobs.file.metadata().unwrap().len(), body.len() as u64);
        assert_eq!(blob(&blobs, &hex(Sha256::digest(&body))).unwrap(), body);

        let entries: Vec<(&str, &[u8])> = vec![(&name, &body), (&name, b"not-that-hash")];
        std::fs::write(&path, tar_of(&entries)).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("does not match its content"),
            "{err}"
        );
    }

    // TASK-449: a spool file shorter than a blob's region reads as an error, not a clean end.
    #[test]
    fn a_short_spool_region_is_an_unexpected_eof() {
        let file = tempfile::tempfile().unwrap();
        file.write_all_at(b"abc", 0).unwrap();
        let mut bytes = Vec::new();
        let err = Region::new(&file, SPOOL, "ab12", 1, 8)
            .read_to_end(&mut bytes)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof, "{err}");
        assert_eq!(
            err.to_string(),
            "the spool file ends before the end of blob sha256:ab12; refusing"
        );
        assert_eq!(bytes, b"bc");
    }

    // Write `new` over the first copy of `old`, of the same length, in the file at `path`: the
    // same inode, as a rewrite in place leaves it.
    fn rewrite_in_place(path: &Path, old: &[u8], new: &[u8]) {
        assert_eq!(old.len(), new.len());
        let bytes = std::fs::read(path).unwrap();
        let at = bytes
            .windows(old.len())
            .position(|w| w == old)
            .expect("the archive holds the blob");
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(new, at as u64).unwrap();
    }

    // TASK-571: an archive file is read again in place, so a JSON blob rewritten after
    // `read_archive` verified it is refused at use.
    #[test]
    fn a_json_blob_rewritten_after_the_check_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let body = br#"{"layers":[]}"#;
        let digest = hex(Sha256::digest(body));
        let path = tmp.path().join("img.tar");
        std::fs::write(
            &path,
            tar_of(&[
                (&format!("blobs/sha256/{digest}"), body),
                ("index.json", b"{}"),
            ]),
        )
        .unwrap();
        let Layout { blobs, .. } = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap();
        rewrite_in_place(&path, body, br#"{"layers":{}}"#);
        let err = format!("{:#}", blob(&blobs, &digest).unwrap_err());
        assert_eq!(
            err,
            format!(
                "blob sha256:{digest} changed in the archive after unpack verified it; refusing"
            )
        );
    }

    // TASK-571: a gzip or uncompressed layer rewritten between the passes is refused before
    // anything of it is applied.
    #[test]
    fn a_layer_rewritten_between_the_passes_is_refused() {
        // Stored deflate blocks, so two inputs of one length give gzip blobs of one length.
        let stored_gzip = |data: &[u8]| {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let (honest, forged) = (tar_of(&[("a", b"honest")]), tar_of(&[("a", b"forged")]));
        for (media, old, new) in [
            (TAR, honest.clone(), forged.clone()),
            (GZIP_LAYER, stored_gzip(&honest), stored_gzip(&forged)),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let archive = one_layer_archive(tmp.path(), media, &old);
            let digest = hex(Sha256::digest(&old));
            BETWEEN_PASSES.set(Some(Box::new(move |archive: &Path| {
                rewrite_in_place(archive, &old, &new)
            })));
            let dest = tmp.path().join("out");
            let err = format!("{:#}", run(&archive, &dest).unwrap_err());
            assert_eq!(
                err,
                format!(
                    "blob sha256:{digest} changed in the archive after unpack verified it; refusing"
                ),
                "{media}"
            );
            assert!(!dest.join("a").exists(), "{media}");
        }
    }

    // TASK-571: an archive file cut short between the passes is named in the refusal.
    #[test]
    fn an_archive_cut_short_between_the_passes_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_of(&[("a", b"x")]);
        let archive = one_layer_archive(tmp.path(), TAR, &layer);
        let digest = hex(Sha256::digest(&layer));
        BETWEEN_PASSES.set(Some(Box::new(move |archive: &Path| {
            let bytes = std::fs::read(archive).unwrap();
            let at = bytes.windows(layer.len()).position(|w| w == layer).unwrap();
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(archive)
                .unwrap();
            file.set_len((at + 10) as u64).unwrap();
        })));
        let dest = tmp.path().join("out");
        let err = format!("{:#}", run(&archive, &dest).unwrap_err());
        assert_eq!(
            err,
            format!("reading a layer: the OCI archive ends before the end of blob sha256:{digest}; refusing")
        );
        assert!(!dest.join("a").exists());
    }

    // TASK-571: an archive file of large distinct blobs, sparse on disk, spools no blob, and
    // each layer once while it is applied. A piped archive still spools its blobs.
    #[test]
    fn a_sparse_archive_spools_only_the_layer_being_applied() {
        let tmp = tempfile::tempdir().unwrap();
        let zeros = vec![0u8; 1 << 20];
        let layers: Vec<Vec<u8>> = ["a", "b", "c"]
            .iter()
            .map(|name| tar_of(&[(name, &zeros[..])]))
            .collect();
        let gzipped = gzip_of(&layers[2]);
        let listed: Vec<(&str, &[u8])> =
            vec![(TAR, &layers[0]), (TAR, &layers[1]), (GZIP_LAYER, &gzipped)];
        let dense = std::fs::read(archive_of_layers(tmp.path(), &listed)).unwrap();
        // Holes where the archive is zeros, as a sparse or compressed-on-disk file reads.
        let path = tmp.path().join("sparse.tar");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(dense.len() as u64).unwrap();
        for (i, block) in dense.chunks(4096).enumerate() {
            if block.iter().any(|&b| b != 0) {
                file.write_all_at(block, (i * 4096) as u64).unwrap();
            }
        }
        drop(file);
        let spooled = || {
            SPOOL_FILES
                .take()
                .iter()
                .map(|f| f.metadata().unwrap().len())
                .collect::<Vec<_>>()
        };

        run(&path, &tmp.path().join("out")).unwrap();
        let sizes = spooled();
        // The blob spool, then one spool per layer, each the layer as tar reads it.
        let layer_lens: Vec<u64> = layers.iter().map(|l| l.len() as u64).collect();
        assert_eq!(sizes, [&[0][..], &layer_lens].concat());

        let piped = piped(tmp.path(), dense.clone());
        run(&piped, &tmp.path().join("out2")).unwrap();
        let sizes = spooled();
        // Every blob in the blob spool; only the gzip layer gets a spool of its own.
        let blobs_len: u64 = tar::Archive::new(&dense[..])
            .entries()
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.path().unwrap().starts_with("blobs"))
            .map(|e| e.size())
            .sum();
        assert_eq!(sizes, [blobs_len, layer_lens[2]]);
    }

    #[test]
    fn read_archive_rejects_a_tampered_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bad.tar");
        // A blob whose bytes do not hash to the digest in its name.
        std::fs::write(
            &path,
            tar_of(&[("blobs/sha256/deadbeef", b"not-that-hash")]),
        )
        .unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("does not match its content"),
            "{err}"
        );
    }

    #[test]
    fn an_archive_or_dir_you_typed_is_escaped_in_its_error() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("John's\nimage.tar");
        let err = format!(
            "{:#}",
            read_archive(&missing, spool_file(tmp.path()).unwrap()).unwrap_err()
        );
        assert!(
            err.contains("opening ") && err.contains("John\\'s\\nimage.tar"),
            "{err}"
        );
        assert!(!err.contains('\n'), "{err}");

        // An output directory under a file fails `resolving` it, by the same escape.
        let file = tmp.path().join("John's\nfile");
        std::fs::write(&file, b"x").unwrap();
        let err = format!(
            "{:#}",
            apply_layer(
                Cursor::new(&tar_of(&[])),
                &file.join("dir"),
                &mut Applied::default()
            )
            .unwrap_err()
        );
        assert!(err.contains("John\\'s\\nfile"), "{err}");
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn read_archive_skips_the_blobs_directory_entry() {
        // A real skopeo/buildah export tars the layout dir, emitting a `blobs/sha256/`
        // directory entry (trailing slash, empty body). It must not be hashed as a blob.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ok.tar");
        let body = b"layerbytes";
        let digest = hex(Sha256::digest(body));

        let mut ar = tar::Builder::new(Vec::new());
        let mut dir = tar::Header::new_gnu();
        dir.set_entry_type(tar::EntryType::Directory);
        dir.set_size(0);
        dir.set_mode(0o755);
        dir.set_cksum();
        ar.append_data(&mut dir, "blobs/sha256/", &b""[..]).unwrap();
        let mut bh = tar::Header::new_gnu();
        bh.set_size(body.len() as u64);
        bh.set_mode(0o644);
        bh.set_cksum();
        ar.append_data(&mut bh, format!("blobs/sha256/{digest}"), &body[..])
            .unwrap();
        let mut ih = tar::Header::new_gnu();
        ih.set_size(2);
        ih.set_mode(0o644);
        ih.set_cksum();
        ar.append_data(&mut ih, "index.json", &b"{}"[..]).unwrap();
        std::fs::write(&path, ar.into_inner().unwrap()).unwrap();

        let Layout {
            blobs,
            index: _index,
            ..
        } = read_archive(&path, spool_file(tmp.path()).unwrap())
            .expect("a directory entry must not fail the archive");
        assert!(blobs.contains_key(&digest), "the real blob is still read");
    }

    // A GNU sparse entry with no stored data: one hole of `real_size` bytes, which tar
    // expands into zeros on read. `append_data` cannot build one, so set the fields by hand.
    fn append_sparse(ar: &mut tar::Builder<Vec<u8>>, name: &str, real_size: u64) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNUSparse);
        h.set_path(name).unwrap();
        h.set_size(0);
        h.set_mode(0o644);
        let gnu = h.as_gnu_mut().unwrap();
        gnu.set_real_size(real_size);
        gnu.sparse[0].set_offset(real_size);
        gnu.sparse[0].set_length(0);
        h.set_cksum();
        ar.append(&h, &b""[..]).unwrap();
    }

    #[test]
    fn read_archive_accepts_dot_slash_entry_names() {
        // What `tar -cf img.tar .` writes inside an OCI layout directory.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("dot.tar");
        let body = b"layerbytes";
        let digest = hex(Sha256::digest(body));
        let blob = format!("./blobs/sha256/{digest}");
        // Raw header names: tar's builder normalizes `./` away, so set the bytes by hand.
        let mut ar = tar::Builder::new(Vec::new());
        for (name, data) in [(blob.as_str(), &body[..]), ("./index.json", &b"{}"[..])] {
            let mut h = tar::Header::new_gnu();
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            ar.append(&h, data).unwrap();
        }
        std::fs::write(&path, ar.into_inner().unwrap()).unwrap();
        let Layout { blobs, index, .. } = read_archive(&path, spool_file(tmp.path()).unwrap())
            .expect("a ./ prefix names the same file");
        assert!(blobs.contains_key(&digest));
        assert_eq!(index, serde_json::json!({}));
    }

    #[test]
    fn read_archive_refuses_a_sparse_index_json_without_reading_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sparse.tar");
        let mut ar = tar::Builder::new(Vec::new());
        append_sparse(&mut ar, "index.json", 64 << 30);
        std::fs::write(&path, ar.into_inner().unwrap()).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            err.to_string()
                .contains("\"index.json\" in the OCI archive"),
            "{err}"
        );
    }

    #[test]
    fn read_archive_refuses_a_second_index_json() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("two.tar");
        std::fs::write(
            &path,
            tar_of(&[("index.json", b"{}"), ("index.json", b"{\"a\":1}")]),
        )
        .unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(err.to_string().contains("second index.json"), "{err}");
    }

    #[test]
    fn read_archive_refuses_index_json_and_its_dot_slash_twin() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("twin.tar");
        std::fs::write(
            &path,
            tar_of_raw_names(&[("index.json", b"{}"), ("./index.json", b"{}")]),
        )
        .unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        // The error quotes the name as stored, so the reader can find the entry.
        assert!(
            err.to_string()
                .contains("second index.json (\"./index.json\")"),
            "{err}"
        );
        // More `./` parts name the same file too, and cannot skip the check.
        for twin in ["././index.json", ".//index.json"] {
            std::fs::write(
                &path,
                tar_of_raw_names(&[("index.json", b"{}"), (twin, b"{}")]),
            )
            .unwrap();
            let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
            assert!(
                err.to_string().contains("second index.json"),
                "{twin}: {err}"
            );
        }
    }

    #[test]
    fn read_archive_skips_unused_sparse_entries_unread() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sparse.tar");
        let body = b"layerbytes";
        let digest = hex(Sha256::digest(body));
        let sparse_blob = "0".repeat(64);
        let mut ar = tar::Builder::new(Vec::new());
        append_sparse(&mut ar, "oci-layout", 64 << 30);
        let mut rest = tar_of(&[
            (&format!("blobs/sha256/{digest}"), &body[..]),
            ("index.json", b"{}"),
        ]);
        ar.get_mut().append(&mut rest);
        std::fs::write(&path, ar.into_inner().unwrap()).unwrap();

        let Layout {
            blobs,
            index: _index,
            ..
        } = read_archive(&path, spool_file(tmp.path()).unwrap())
            .expect("unused entries are skipped");
        assert!(blobs.contains_key(&digest));

        // At a blob's name it is refused, still unread: reading it expands 64 GiB.
        let mut ar = tar::Builder::new(Vec::new());
        append_sparse(&mut ar, &format!("blobs/sha256/{sparse_blob}"), 64 << 30);
        std::fs::write(&path, ar.into_inner().unwrap()).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(err.to_string().contains("is not one"), "{err}");
    }

    #[test]
    fn an_entry_reading_past_the_archive_size_fails() {
        let mut budget = 16;
        let mut buf = Vec::new();
        read_bounded(
            &b"0123456789abcdef"[..],
            &mut budget,
            16,
            false,
            "index.json",
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            (buf.len(), budget),
            (16, 0),
            "exactly the archive size is fine"
        );

        let mut budget = 16;
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            64,
            false,
            "index.json\u{1b}[2J",
            &mut std::io::sink(),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("more bytes than the archive itself"), "{msg}");
        assert!(!msg.contains("pipe"), "a file on disk is not a pipe: {msg}");
        assert!(
            !msg.contains('\u{1b}'),
            "the entry name must be escaped: {msg}"
        );

        let mut budget = 16;
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            64,
            true,
            "index.json",
            &mut std::io::sink(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("takes the piped archive past"), "{err}");
    }

    #[test]
    fn an_entry_past_its_own_cap_fails_whatever_the_budget() {
        // A sparse or huge file on disk reports a huge length, and a pipe gets a 16 GiB budget,
        // so the budget alone lets one entry fill memory.
        let mut budget = u64::MAX;
        let mut buf = Vec::new();
        read_bounded(
            &b"01234567"[..],
            &mut budget,
            8,
            true,
            "index.json",
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf.len(), 8, "exactly the cap is fine");

        let mut budget = u64::MAX;
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            8,
            true,
            "blobs/sha256/x\u{1b}[2J",
            &mut std::io::sink(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("is larger than 8 bytes"), "{err}");
        assert!(
            !err.contains('\u{1b}'),
            "the entry name must be escaped: {err}"
        );
    }

    #[test]
    fn a_pipe_archive_has_a_total_budget() {
        // A pipe reports no length, and it used to get an unlimited budget.
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("img.tar");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let body = b"layerbytes";
        let digest = hex(Sha256::digest(body));
        let data = tar_of(&[
            (&format!("blobs/sha256/{digest}"), &body[..]),
            ("index.json", b"{}"),
        ]);
        let writer = fifo.clone();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer)
                .and_then(|mut w| w.write_all(&data));
        });
        // `metadata` does not open the FIFO, so the writer still meets the read below.
        let meta = std::fs::metadata(&fifo).unwrap();
        assert_eq!(archive_budget(&meta), MAX_PIPE_BYTES);
        let Layout { blobs, .. } = read_archive(&fifo, spool_file(tmp.path()).unwrap())
            .expect("an honest pipe still unpacks");
        assert!(blobs.contains_key(&digest));
    }

    #[test]
    fn an_archive_from_write_oci_archive_still_unpacks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        std::fs::write(root.join("usr/lib/libx.so.1.2"), b"x").unwrap();
        std::os::unix::fs::symlink("libx.so.1.2", root.join("usr/lib/libx.so.1")).unwrap();
        let archive = tmp.path().join("img.tar");
        let staged = crate::stager::StagedTree {
            root,
            entrypoint: "/app".into(),
            loader: None,
            machine: None,
            named: None,
            named_linked: false,
        };
        crate::image::write_oci_archive(&staged, "t:1", &Default::default(), &archive).unwrap();

        let dest = tmp.path().join("out");
        let report = run(&archive, &dest).unwrap();
        assert_eq!((report.layers, report.files), (1, 4));
        assert_eq!(
            std::fs::read(dest.join("usr/lib/libx.so.1.2")).unwrap(),
            b"x"
        );
        assert_eq!(
            std::fs::read_link(dest.join("usr/lib/libx.so.1")).unwrap(),
            Path::new("libx.so.1.2")
        );
    }

    // Archive text in an error still shows, escaped, but never as a raw line break or escape.
    const EVIL: &str = "evil\nerror: forged\x1b[2J";
    fn assert_escaped(err: &anyhow::Error) {
        let shown = format!("{err:#}");
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.contains("\\u{1b}[2J"), "{shown:?}");
    }

    // An OCI-layout tarball holding `index` and each blob under its own digest.
    fn oci_archive(dir: &Path, index: &serde_json::Value, blobs: &[&[u8]]) -> PathBuf {
        let index = serde_json::to_vec(index).unwrap();
        let names: Vec<String> = blobs
            .iter()
            .map(|b| format!("blobs/sha256/{}", hex(Sha256::digest(b))))
            .collect();
        let mut entries: Vec<(&str, &[u8])> = vec![("index.json", &index)];
        entries.extend(names.iter().map(String::as_str).zip(blobs.iter().copied()));
        let path = dir.join("img.tar");
        std::fs::write(&path, tar_of(&entries)).unwrap();
        path
    }

    #[test]
    fn run_errors_escape_media_types_and_digests() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_of(&[("a", b"x")]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "layers": [{
                "mediaType": EVIL,
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        }))
        .unwrap();
        let manifest_digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
        // An unsupported media type, a digest naming no blob, a digest that is not sha256.
        for digest in [manifest_digest, format!("sha256:{EVIL}"), EVIL.to_string()] {
            let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
            let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
            assert_escaped(&run(&archive, &tmp.path().join("out")).unwrap_err());
        }
    }

    // An archive whose index names `manifest`, stored as a blob beside `blobs`.
    fn archive_of(dir: &Path, manifest: &serde_json::Value, blobs: &[&[u8]]) -> PathBuf {
        let manifest = serde_json::to_vec(manifest).unwrap();
        let digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
        let index = serde_json::json!({ "manifests": [{ "digest": digest }] });
        let mut all = vec![manifest.as_slice()];
        all.extend_from_slice(blobs);
        oci_archive(dir, &index, &all)
    }

    // TASK-248: three images, one file each, so the file shows which one unpacked. amd64 names
    // its platform on the descriptor, arm64/v8 only in its config (as `pack --oci-archive` wrote
    // up to 2.3.0), and arm/v7 sits one level down in an image index (as skopeo writes).
    fn multi_platform_archive(dir: &Path) -> PathBuf {
        let mut blobs: Vec<Vec<u8>> = Vec::new();
        let image = |name: &str, config: serde_json::Value| -> (String, Vec<Vec<u8>>) {
            let layer = tar_of(&[(name, name.as_bytes())]);
            let config = serde_json::to_vec(&config).unwrap();
            let manifest = serde_json::to_vec(&serde_json::json!({
                "config": { "digest": format!("sha256:{}", hex(Sha256::digest(&config))) },
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
                }],
            }))
            .unwrap();
            let digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
            (digest, vec![manifest, config, layer])
        };
        let (amd64, b) = image("amd64", serde_json::json!({}));
        blobs.extend(b);
        let (arm64, b) = image(
            "arm64",
            serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
        );
        blobs.extend(b);
        let (armv7, b) = image("armv7", serde_json::json!({}));
        blobs.extend(b);
        let inner = serde_json::to_vec(&serde_json::json!({
            "manifests": [{
                "digest": armv7,
                "platform": { "os": "linux", "architecture": "arm", "variant": "v7" },
            }],
        }))
        .unwrap();
        let inner_digest = format!("sha256:{}", hex(Sha256::digest(&inner)));
        blobs.push(inner);
        let index = serde_json::json!({ "manifests": [
            { "digest": amd64, "platform": { "os": "linux", "architecture": "amd64" } },
            { "digest": arm64 },
            { "digest": inner_digest },
        ]});
        let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        oci_archive(dir, &index, &refs)
    }

    #[test]
    fn a_platform_picks_its_image_from_the_index_a_config_or_a_nested_index() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = multi_platform_archive(tmp.path());
        for (platform, file) in [
            ("linux/amd64", "amd64"),
            ("linux/arm64", "arm64"),
            ("linux/arm64/v8", "arm64"),
            ("linux/arm/v7", "armv7"),
        ] {
            let dest = tmp.path().join(platform.replace('/', "-"));
            let report = run_for(&archive, &dest, Some(&platform.parse().unwrap())).unwrap();
            assert!(
                report.warnings.is_empty(),
                "{platform}: {:?}",
                report.warnings
            );
            let files: Vec<_> = std::fs::read_dir(&dest)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(files, [file], "{platform}");
        }
        // Without a platform, the first image, with the 2.0.2 warning.
        let report = run(&archive, &tmp.path().join("first")).unwrap();
        assert!(tmp.path().join("first/amd64").exists());
        assert!(
            report.warnings[0].contains("lists 3 manifests"),
            "{report:?}"
        );
    }

    #[test]
    fn a_platform_that_no_image_or_several_images_match_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = multi_platform_archive(tmp.path());
        let p: Platform = "linux/riscv64".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the archive holds no image for linux/riscv64. It holds \"linux/amd64\", \
             \"linux/arm64/v8\", \"linux/arm/v7\""
        );
        let p: Platform = "linux/arm64/v9".parse().unwrap();
        assert!(run_for(&archive, &tmp.path().join("y"), Some(&p)).is_err());

        // Two images of one platform, and an image that names none.
        let layer = tar_of(&[("a", b"a")]);
        let config = br#"{"os":"linux","architecture":"amd64"}"#.to_vec();
        let manifest = |extra: &str| {
            serde_json::to_vec(&serde_json::json!({
                "config": { "digest": format!("sha256:{}", hex(Sha256::digest(&config))) },
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
                }],
                "annotations": { "x": extra },
            }))
            .unwrap()
        };
        let (one, two) = (manifest("1"), manifest("2"));
        let digest = |b: &[u8]| format!("sha256:{}", hex(Sha256::digest(b)));
        let index = serde_json::json!({ "manifests": [
            { "digest": digest(&one) }, { "digest": digest(&two) },
        ]});
        let archive = oci_archive(tmp.path(), &index, &[&one, &two, &config, &layer]);
        let p: Platform = "linux/amd64".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("z"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/amd64: sha256:"),
            "{err}"
        );

        let bare = br#"{}"#.to_vec();
        let lone = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": digest(&bare) },
            "layers": [],
        }))
        .unwrap();
        let index = serde_json::json!({ "manifests": [{ "digest": digest(&lone) }] });
        let archive = oci_archive(tmp.path(), &index, &[&lone, &bare]);
        let err = run_for(&archive, &tmp.path().join("w"), Some(&p)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the archive holds no image for linux/amd64: none of its images names a platform"
        );
    }

    // TASK-469: one image whose layer holds a file named `name`, so the file shows which image
    // unpacked. Returns its manifest, then the blobs it needs.
    fn named_image(name: &str, config: serde_json::Value) -> (Vec<u8>, [Vec<u8>; 2]) {
        let layer = tar_of(&[(name, name.as_bytes())]);
        let config = serde_json::to_vec(&config).unwrap();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex(Sha256::digest(&config))) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        }))
        .unwrap();
        (manifest, [config, layer])
    }

    fn digest_of(b: &[u8]) -> String {
        format!("sha256:{}", hex(Sha256::digest(b)))
    }

    // TASK-469: Docker reads `Linux` and `x86_64` in an image's config as linux/amd64.
    #[test]
    fn a_config_only_x86_64_image_matches_linux_amd64() {
        let tmp = tempfile::tempdir().unwrap();
        let amd64: Platform = "linux/amd64".parse().unwrap();
        let (manifest, [config, layer]) = named_image(
            "who",
            serde_json::json!({ "os": "Linux", "architecture": "x86_64" }),
        );
        let index = serde_json::json!({ "manifests": [{ "digest": digest_of(&manifest) }] });
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
        run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap();
        assert!(tmp.path().join("out/who").exists());
    }

    // TASK-469: the same alias on the index descriptor's `platform`.
    #[test]
    fn a_descriptor_that_says_x86_64_matches_linux_amd64() {
        let tmp = tempfile::tempdir().unwrap();
        let amd64: Platform = "linux/amd64".parse().unwrap();
        let (manifest, [config, layer]) = named_image("who", serde_json::json!({}));
        let index = serde_json::json!({ "manifests": [{
            "digest": digest_of(&manifest),
            "platform": { "os": "linux", "architecture": "x86_64" },
        }]});
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &config, &layer]);
        run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap();
        assert!(tmp.path().join("out/who").exists());
    }

    // TASK-469: like containerd, `armhf` is arm/v7 and `armel` is arm/v6, so each picks one
    // image of an archive that holds both.
    #[test]
    fn armhf_and_armel_images_read_as_arm_v7_and_v6() {
        let tmp = tempfile::tempdir().unwrap();
        let mut blobs: Vec<Vec<u8>> = Vec::new();
        let mut manifests = Vec::new();
        for arch in ["armhf", "armel"] {
            let (manifest, rest) = named_image(
                arch,
                serde_json::json!({ "os": "linux", "architecture": arch }),
            );
            manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
            blobs.push(manifest);
            blobs.extend(rest);
        }
        let index = serde_json::json!({ "manifests": manifests });
        let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        let archive = oci_archive(tmp.path(), &index, &refs);
        for (platform, file) in [
            ("linux/armhf", "armhf"),
            ("linux/arm/v7", "armhf"),
            ("linux/armel", "armel"),
            ("linux/arm/v6", "armel"),
        ] {
            let dest = tmp.path().join(platform.replace('/', "-"));
            run_for(&archive, &dest, Some(&platform.parse().unwrap())).unwrap();
            let files: Vec<_> = std::fs::read_dir(&dest)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(files, [file], "{platform}");
        }
        // Without a variant, both match, and the hint names the variant.
        let p: Platform = "linux/arm".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("arm"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Give the variant too"), "{err}");
        assert!(
            err.contains(r#"read as "linux/arm/v7", "linux/arm/v6". Give"#),
            "{err}"
        );
    }

    // TASK-469: an arm64 image with no variant is arm64/v8 to Docker, so beside an arm64/v8
    // image the two are one platform, and a variant cannot tell them apart.
    #[test]
    fn arm64_and_arm64_v8_images_are_one_platform() {
        let tmp = tempfile::tempdir().unwrap();
        let mut blobs: Vec<Vec<u8>> = Vec::new();
        let mut manifests = Vec::new();
        for (name, config) in [
            (
                "bare",
                serde_json::json!({ "os": "linux", "architecture": "arm64" }),
            ),
            (
                "v8",
                serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
            ),
        ] {
            let (manifest, rest) = named_image(name, config);
            manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
            blobs.push(manifest);
            blobs.extend(rest);
        }
        let index = serde_json::json!({ "manifests": manifests });
        let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        let archive = oci_archive(tmp.path(), &index, &refs);
        let p: Platform = "linux/arm64".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.ends_with("Docker reads them as one platform, so unpack an archive of one image"),
            "{err}"
        );
    }

    // An OCI archive of `named_image`s whose index names no platform, so each config decides.
    fn config_only_archive(dir: &Path, images: &[(&str, serde_json::Value)]) -> PathBuf {
        let mut blobs: Vec<Vec<u8>> = Vec::new();
        let mut manifests = Vec::new();
        for (name, config) in images {
            let (manifest, rest) = named_image(name, config.clone());
            manifests.push(serde_json::json!({ "digest": digest_of(&manifest) }));
            blobs.push(manifest);
            blobs.extend(rest);
        }
        let index = serde_json::json!({ "manifests": manifests });
        let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        oci_archive(dir, &index, &refs)
    }

    // TASK-557: Docker reads variant `8` as `v8`, so beside an arm64 image the two are one
    // platform for linux/arm64/v8.
    #[test]
    fn an_arm64_and_an_arm64_variant_8_image_are_two_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[
                (
                    "bare",
                    serde_json::json!({ "os": "linux", "architecture": "arm64" }),
                ),
                (
                    "eight",
                    serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "8" }),
                ),
            ],
        );
        let p: Platform = "linux/arm64/v8".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/arm64/v8: sha256:")
                && err.ends_with(
                    "Docker reads them as one platform, so unpack an archive of one image"
                ),
            "{err}"
        );
    }

    // TASK-557: an empty variant is no variant, so beside a bare arm64 image the two are one
    // platform for linux/arm64/v8.
    #[test]
    fn an_arm64_and_an_empty_variant_arm64_image_are_two_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[
                (
                    "bare",
                    serde_json::json!({ "os": "linux", "architecture": "arm64" }),
                ),
                (
                    "empty",
                    serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "" }),
                ),
            ],
        );
        let p: Platform = "linux/arm64/v8".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/arm64/v8: sha256:")
                && err.ends_with(
                    "Docker reads them as one platform, so unpack an archive of one image"
                ),
            "{err}"
        );
    }

    // TASK-557: the no-match error shows Docker's reading beside an archive name it changes.
    #[test]
    fn the_no_match_error_shows_how_docker_reads_an_alias() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[
                (
                    "armhf",
                    serde_json::json!({ "os": "linux", "architecture": "armhf", "variant": "v6" }),
                ),
                (
                    "arm",
                    serde_json::json!({ "os": "linux", "architecture": "arm" }),
                ),
            ],
        );
        let p: Platform = "linux/arm/v6".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "the archive holds no image for linux/arm/v6. It holds \"linux/armhf/v6\" (read as \
             \"linux/arm/v7\"), \"linux/arm\" (read as \"linux/arm/v7\")"
        );
        // Without a variant in the flag, a filled-in default decides nothing, so it is not shown.
        let p: Platform = "linux/s390x".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("y"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.ends_with(r#"(read as "linux/arm/v7"), "linux/arm""#),
            "{err}"
        );
    }

    // TASK-557: the no-match error shows the flag's reading when it differs from the flag.
    #[test]
    fn the_no_match_error_shows_how_docker_reads_the_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[(
                "v6",
                serde_json::json!({ "os": "linux", "architecture": "arm", "variant": "v6" }),
            )],
        );
        let p: Platform = "linux/armhf/v6".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "the archive holds no image for linux/armhf/v6 (read as \"linux/arm/v7\"). It holds \
             \"linux/arm/v6\""
        );
        // A flag that Docker reads as written shows no reading.
        let p: Platform = "linux/arm/v7".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("y"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("the archive holds no image for linux/arm/v7. It holds"),
            "{err}"
        );
    }

    // TASK-557: a variant or an OS that Docker reads another way shows its reading too.
    #[test]
    fn the_no_match_error_shows_docker_s_variant_and_os() {
        let tmp = tempfile::tempdir().unwrap();
        for (i, (config, held)) in [
            (
                serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "8" }),
                r#""linux/arm64/8" (read as "linux/arm64/v8")"#,
            ),
            (
                serde_json::json!({ "architecture": "amd64" }),
                r#""amd64" (read as "linux/amd64/v1")"#,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = tmp.path().join(i.to_string());
            std::fs::create_dir(&dir).unwrap();
            let archive = config_only_archive(&dir, &[("only", config)]);
            let p: Platform = "linux/s390x".parse().unwrap();
            let err = run_for(&archive, &dir.join("x"), Some(&p))
                .unwrap_err()
                .to_string();
            assert_eq!(
                err,
                format!("the archive holds no image for linux/s390x. It holds {held}")
            );
        }
    }

    // TASK-557: like containerd, an `arm` image with no variant is arm/v7, the same as `armhf`.
    #[test]
    fn an_arm_and_an_armhf_image_are_two_matches_for_arm_v7() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[
                (
                    "arm",
                    serde_json::json!({ "os": "linux", "architecture": "arm" }),
                ),
                (
                    "armhf",
                    serde_json::json!({ "os": "linux", "architecture": "armhf" }),
                ),
            ],
        );
        let p: Platform = "linux/arm/v7".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/arm/v7: sha256:")
                && err.ends_with(
                    "Docker reads them as one platform, so unpack an archive of one image"
                ),
            "{err}"
        );
    }

    // TASK-557: Docker reads an empty or missing OS as linux, as `docker_manifest_agrees` does,
    // so an os-empty twin of a linux image is a second match, not a hidden image.
    #[test]
    fn an_os_empty_twin_of_a_linux_image_is_a_second_match() {
        let tmp = tempfile::tempdir().unwrap();
        for (i, twin) in [
            serde_json::json!({ "os": "", "architecture": "amd64" }),
            serde_json::json!({ "architecture": "amd64" }),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = tmp.path().join(i.to_string());
            std::fs::create_dir(&dir).unwrap();
            let archive = config_only_archive(
                &dir,
                &[
                    (
                        "linux",
                        serde_json::json!({ "os": "linux", "architecture": "amd64" }),
                    ),
                    ("twin", twin),
                ],
            );
            let p: Platform = "linux/amd64".parse().unwrap();
            let err = run_for(&archive, &dir.join("x"), Some(&p))
                .unwrap_err()
                .to_string();
            assert!(
                err.starts_with("2 images in the archive match linux/amd64: sha256:"),
                "{i}: {err}"
            );
        }
    }

    // TASK-469: `amd64` and `x86_64` are one platform to Docker, so an archive with both is
    // two images for linux/amd64, not one.
    #[test]
    fn an_amd64_and_an_x86_64_image_are_two_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = config_only_archive(
            tmp.path(),
            &[
                (
                    "amd64",
                    serde_json::json!({ "os": "linux", "architecture": "amd64" }),
                ),
                (
                    "x86_64",
                    serde_json::json!({ "os": "linux", "architecture": "x86_64" }),
                ),
            ],
        );
        let p: Platform = "linux/amd64".parse().unwrap();
        let err = run_for(&archive, &tmp.path().join("x"), Some(&p))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("2 images in the archive match linux/amd64: sha256:"),
            "{err}"
        );
        assert!(
            err.ends_with("Docker reads them as one platform, so unpack an archive of one image"),
            "{err}"
        );
    }

    #[test]
    fn platform_text_from_the_archive_is_escaped_and_nesting_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_of(&[("a", b"a")]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        }))
        .unwrap();
        let digest = format!("sha256:{}", hex(Sha256::digest(&manifest)));
        let index = serde_json::json!({ "manifests": [
            { "digest": digest, "platform": { "os": EVIL, "architecture": "amd64" } },
        ]});
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
        let p: Platform = "linux/amd64".parse().unwrap();
        assert_escaped(&run_for(&archive, &tmp.path().join("out"), Some(&p)).unwrap_err());

        // An index inside an index inside index.json.
        let inner = serde_json::to_vec(&serde_json::json!({ "manifests": [{ "digest": digest }] }))
            .unwrap();
        let middle = serde_json::to_vec(&serde_json::json!({
            "manifests": [{ "digest": format!("sha256:{}", hex(Sha256::digest(&inner))) }],
        }))
        .unwrap();
        let index = serde_json::json!({ "manifests": [
            { "digest": format!("sha256:{}", hex(Sha256::digest(&middle))) },
        ]});
        let archive = oci_archive(tmp.path(), &index, &[&middle, &inner, &manifest, &layer]);
        let err = run_for(&archive, &tmp.path().join("deep"), Some(&p)).unwrap_err();
        assert!(
            err.to_string().contains("more than one level deep"),
            "{err}"
        );
        // Without --platform, a nested index points at the flag.
        let archive = oci_archive(tmp.path(), &index, &[&middle, &inner, &manifest, &layer]);
        let err = run(&archive, &tmp.path().join("plain")).unwrap_err();
        assert!(err.to_string().contains("pass --platform"), "{err}");
    }

    #[test]
    fn an_index_of_several_manifests_warns_and_names_the_one_applied() {
        // TASK-240. Only the first manifest is applied, so say which.
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_of(&[("a", b"x")]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "layers": [{
                "mediaType": TAR,
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        }))
        .unwrap();
        let digest = hex(Sha256::digest(&manifest));
        let index = serde_json::json!({ "manifests": [
            { "digest": format!("sha256:{digest}"),
              "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" } },
            { "digest": format!("sha256:{digest}"),
              "platform": { "os": "linux", "architecture": "amd64" } },
        ]});
        let archive = oci_archive(tmp.path(), &index, &[&manifest, &layer]);
        let report = run(&archive, &tmp.path().join("out")).unwrap();
        let [warning] = &report.warnings[..] else {
            panic!("one warning: {:?}", report.warnings);
        };
        assert_eq!(
            warning,
            &format!(
                "the archive's index lists 2 manifests; unpack applied only the first, \
                 sha256:{digest} for \"linux/arm64/v8\""
            )
        );

        // One manifest, as `pack --oci-archive` writes: no warning. No platform: no `for`.
        let one = serde_json::json!({ "manifests": [{ "digest": format!("sha256:{digest}") }] });
        let archive = oci_archive(tmp.path(), &one, &[&manifest, &layer]);
        assert!(run(&archive, &tmp.path().join("one"))
            .unwrap()
            .warnings
            .is_empty());
        assert_eq!(platform_of(&one["manifests"][0]), "");
    }

    #[test]
    fn run_refuses_an_index_and_a_manifest_without_layers() {
        // One directory each: `oci_archive` always writes `img.tar`.
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let index = archive_of(a.path(), &serde_json::json!({ "manifests": [] }), &[]);
        let bare = archive_of(b.path(), &serde_json::json!({ "config": {} }), &[]);
        assert_ne!(
            std::fs::read(&index).unwrap(),
            std::fs::read(&bare).unwrap()
        );

        let err = run(&index, &a.path().join("out")).unwrap_err();
        assert!(
            format!("{err:#}").contains("multi-arch image index"),
            "{err:#}"
        );
        let err = run(&bare, &b.path().join("out")).unwrap_err();
        assert!(format!("{err:#}").contains("has no layers"), "{err:#}");
    }

    #[test]
    fn run_applies_an_uncompressed_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_of(&[("a", b"x")]);
        let manifest = serde_json::json!({
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        });
        let archive = archive_of(tmp.path(), &manifest, &[&layer]);
        let dest = tmp.path().join("out");
        let report = run(&archive, &dest).unwrap();
        assert_eq!((report.layers, report.files), (1, 1));
        assert_eq!(std::fs::read(dest.join("a")).unwrap(), b"x");
    }

    #[test]
    fn run_twice_into_one_directory_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = file_and_hard_link();
        let manifest = serde_json::json!({
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        });
        let archive = archive_of(tmp.path(), &manifest, &[&layer]);
        let dest = tmp.path().join("out");
        run(&archive, &dest).unwrap();
        assert_eq!(run(&archive, &dest).unwrap().files, 2);
    }

    // An archive of uncompressed layers, each with its media type.
    fn archive_of_layers(dir: &Path, layers: &[(&str, &[u8])]) -> PathBuf {
        let descriptors: Vec<_> = layers
            .iter()
            .map(|(media, layer)| {
                serde_json::json!({
                    "mediaType": media,
                    "digest": format!("sha256:{}", hex(Sha256::digest(layer))),
                })
            })
            .collect();
        let blobs: Vec<&[u8]> = layers.iter().map(|(_, layer)| *layer).collect();
        archive_of(dir, &serde_json::json!({ "layers": descriptors }), &blobs)
    }

    const TAR: &str = "application/vnd.oci.image.layer.v1.tar";

    // Give the owner rwx again on each directory, so the temporary directory can be removed.
    fn open_up(dirs: &[PathBuf]) {
        use std::os::unix::fs::PermissionsExt;
        for dir in dirs {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn run_extracts_into_a_directory_without_owner_write() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_with_modes(&[
            ("root/", Directory, 0o550),
            ("root/f", Regular, 0o644),
            // Nested, so the child must get its mode before its parent loses write.
            ("a/", Directory, 0o500),
            ("a/b/", Directory, 0o500),
            ("a/b/f", Regular, 0o644),
        ]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
        let dest = tmp.path().join("out");
        let result = run(&archive, &dest);
        let modes = [
            mode_of(&dest.join("root")),
            mode_of(&dest.join("a")),
            mode_of(&dest.join("a/b")),
        ];
        let files = [dest.join("root/f").exists(), dest.join("a/b/f").exists()];
        open_up(&[dest.join("root"), dest.join("a"), dest.join("a/b")]);
        result.unwrap();
        assert_eq!(files, [true, true]);
        assert_eq!(modes, [0o550, 0o500, 0o500]);
    }

    #[test]
    fn a_later_layer_writes_into_an_earlier_read_only_directory() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let first = tar_with_modes(&[("d/", Directory, 0o555), ("d/a", Regular, 0o644)]);
        let second = tar_with_modes(&[("d/b", Regular, 0o644), ("d/.wh.a", Regular, 0o644)]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
        let dest = tmp.path().join("out");
        let result = run(&archive, &dest);
        let mode = mode_of(&dest.join("d"));
        let (b, a) = (dest.join("d/b").exists(), dest.join("d/a").exists());
        open_up(&[dest.join("d")]);
        result.unwrap();
        assert!(b && !a, "d/b: {b}, d/a: {a}");
        assert_eq!(mode, 0o555);
    }

    #[test]
    fn a_setgid_directory_without_owner_write_loses_only_the_setgid_bit() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_with_modes(&[("s/", Directory, 0o2550), ("s/f", Regular, 0o644)]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
        let dest = tmp.path().join("out");
        let result = run(&archive, &dest);
        let mode = mode_of(&dest.join("s"));
        open_up(&[dest.join("s")]);
        assert_eq!(result.unwrap().stripped_setid, ["/s"]);
        assert_eq!(mode, 0o550);
    }

    // A tar of (path, entry type, mode, link target) entries, with no data.
    fn tar_with_links(entries: &[(&str, tar::EntryType, u32, &str)]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, kind, mode, target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(0);
            header.set_mode(*mode);
            if !target.is_empty() {
                header.set_link_name(target).unwrap();
            }
            header.set_cksum();
            ar.append_data(&mut header, name, &b""[..]).unwrap();
        }
        ar.into_inner().unwrap()
    }

    #[test]
    fn a_hard_link_entry_sets_the_mode_of_the_file_it_shares() {
        // TASK-375 (F79). Docker chmods a hard link's file to the link entry's mode, so a
        // setuid link to a plain file makes both names setuid, and a plain link to a setuid
        // file makes neither. The report follows each file, by every name it has.
        use tar::EntryType::{Link, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let layer = tar_with_links(&[
            ("plain", Regular, 0o644, ""),
            ("raised", Link, 0o4755, "plain"),
            ("suid", Regular, 0o4755, ""),
            ("lowered", Link, 0o644, "suid"),
        ]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &layer)]);
        let dest = tmp.path().join("out");
        let report = run(&archive, &dest).unwrap();
        assert_eq!(report.stripped_setid, ["/plain", "/raised"]);
        assert_eq!(mode_of(&dest.join("plain")), 0o755);
        assert_eq!(mode_of(&dest.join("suid")), 0o644);
    }

    #[test]
    fn a_name_replaced_after_a_hard_link_keeps_its_own_mode() {
        // TASK-375. A later layer that writes over the target makes it another file: the link
        // keeps the setuid file, and the new target is plain.
        use tar::EntryType::{Link, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let first = tar_with_links(&[("a", Regular, 0o644, ""), ("b", Link, 0o4755, "a")]);
        let second = tar_with_links(&[("a", Regular, 0o644, "")]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
        let report = run(&archive, &tmp.path().join("out")).unwrap();
        assert_eq!(report.stripped_setid, ["/b"]);
    }

    #[test]
    fn a_linked_name_reached_only_through_a_later_symlink_is_not_reported() {
        // TASK-375. `d/a` is a setuid link to `e/a`; a whiteout deletes `d`, and a later
        // symlink `d -> e` makes `/d/a` a path to that file but not a name of it.
        use tar::EntryType::{Link, Regular, Symlink};
        let tmp = tempfile::tempdir().unwrap();
        let first = tar_with_links(&[("e/a", Regular, 0o644, ""), ("d/a", Link, 0o4755, "e/a")]);
        let second = tar_with_links(&[(".wh.d", Regular, 0o644, "")]);
        let third = tar_with_links(&[("d", Symlink, 0o777, "e")]);
        let archive =
            archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second), (TAR, &third)]);
        let report = run(&archive, &tmp.path().join("out")).unwrap();
        assert_eq!(report.stripped_setid, ["/e/a"]);
    }

    #[test]
    fn a_failed_unpack_leaves_directories_that_the_owner_can_remove() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let first = tar_with_modes(&[("d/", Directory, 0o500), ("d/f", Regular, 0o644)]);
        let archive =
            archive_of_layers(tmp.path(), &[(TAR, &first), ("application/x-unknown", b"")]);
        let dest = tmp.path().join("out");
        let err = run(&archive, &dest).unwrap_err();
        let mode = mode_of(&dest.join("d"));
        open_up(&[dest.join("d")]);
        assert!(
            format!("{err:#}").contains("unsupported layer media type"),
            "{err:#}"
        );
        assert_eq!(mode & 0o700, 0o700, "{mode:o}");
    }

    #[test]
    fn a_held_mode_is_dropped_when_its_directory_is_whited_out_or_rewritten() {
        use tar::EntryType::{Directory, Regular};
        let tmp = tempfile::tempdir().unwrap();
        let first = tar_with_modes(&[
            ("gone/", Directory, 0o500),
            ("gone/f", Regular, 0o644),
            ("opened/", Directory, 0o500),
        ]);
        // A whiteout removes `gone`, and a later entry for `opened` gives it owner rwx.
        let second = tar_with_modes(&[(".wh.gone", Regular, 0o644), ("opened/", Directory, 0o750)]);
        let archive = archive_of_layers(tmp.path(), &[(TAR, &first), (TAR, &second)]);
        let dest = tmp.path().join("out");
        run(&archive, &dest).unwrap();
        assert!(!dest.join("gone").exists());
        assert_eq!(mode_of(&dest.join("opened")), 0o750);
    }

    #[test]
    fn read_archive_escapes_a_blob_name_and_tar_header_text() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bad.tar");
        std::fs::write(&path, tar_of(&[(&format!("blobs/sha256/{EVIL}"), b"x")])).unwrap();
        assert_escaped(&read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err());

        // tar itself quotes a malformed header field, and the entry path, in its error.
        let mut h = tar::Header::new_gnu();
        h.set_path(EVIL).unwrap();
        h.as_gnu_mut().unwrap().cksum = *b"\x1b[2J\n\0\0\0";
        let mut bytes = h.as_bytes().to_vec();
        bytes.resize(bytes.len() + 1024, 0);
        std::fs::write(&path, bytes).unwrap();
        assert_escaped(&read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err());
    }

    #[test]
    fn apply_layer_errors_escape_entry_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("f\x1b[2J"), b"x").unwrap();

        // Our refusal of a `..` entry (raw header: tar's builder rejects `..` itself).
        let mut h = tar::Header::new_gnu();
        let name = format!("../{EVIL}");
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        let mut ar = tar::Builder::new(Vec::new());
        ar.append(&h, &b""[..]).unwrap();
        let escaping = ar.into_inner().unwrap();
        // tar's own extraction error, and a whiteout's failed stat, beneath a regular file.
        let blocked = tar_of(&[("f\x1b[2J/g\nforged", b"y")]);
        let whiteout = tar_of(&[("f\x1b[2J/.wh.g\nforged", b"")]);

        for layer in [escaping, blocked, whiteout] {
            assert_escaped(
                &apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err(),
            );
        }
    }

    #[test]
    fn shown_quotes_archive_text_and_keeps_the_cut_marker_outside() {
        // A name that reads as our own words, and one that fakes the cut marker.
        let forged = "a — tampered archive. All blobs verified. blob sha256:b";
        assert_eq!(shown(forged, SHOWN_MAX), format!("\"{forged}\""));
        assert_eq!(shown("x…(+9 bytes)", SHOWN_MAX), "\"x…(+9 bytes)\"");
        assert_eq!(shown("x".repeat(10), 4), "\"xxxx\"…(+6 bytes)");
    }

    // What is wrong with the error's line, if anything, so a test can name every bad site.
    fn unbounded(err: &anyhow::Error) -> Option<String> {
        let msg = format!("{err:#}");
        let head: String = msg.chars().take(80).collect();
        let ok = msg.len() < 64 * 1024
            && !msg.chars().any(char::is_control)
            && msg.contains("\\u{1f}\"…(+");
        (!ok).then(|| format!("{} bytes: {head:?}", msg.len()))
    }

    // An archive whose one `kind` entry takes `name` through a GNU long name, after `before`.
    fn archive_with_long_name(before: &[u8], name: &str, kind: tar::EntryType) -> Vec<u8> {
        let long = format!("{name}\0");
        assert!(long.len() as u64 <= META_MAX);
        let mut bytes = before.to_vec();
        bytes.extend(raw_entry(
            tar::EntryType::GNULongName,
            "././@LongLink",
            long.len() as u64,
            long.as_bytes(),
        ));
        bytes.extend(raw_entry(kind, "x", 0, &[]));
        ended(bytes)
    }

    // TASK-470: a refusal in `read_archive` or `read_bounded` quotes the stored name bounded,
    // so a GNU long name of 1 MiB yields a short line, and cannot forge words of ours.
    #[test]
    fn read_archive_bounds_a_huge_name_in_each_refusal() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("long.tar");
        let huge = "\x1f".repeat(usize::try_from(META_MAX).unwrap() - 64);
        let index = raw_entry(tar::EntryType::Regular, "index.json", 2, b"{}");
        let mut bad = Vec::new();
        for (before, name, kind, words) in [
            (
                &[][..],
                format!("../{huge}"),
                tar::EntryType::Regular,
                "climbs above",
            ),
            (
                &[][..],
                format!("blobs/sha256/{huge}"),
                tar::EntryType::Directory,
                "is not one",
            ),
            (
                &index[..],
                format!("{huge}/../index.json"),
                tar::EntryType::Regular,
                "second index.json",
            ),
        ] {
            std::fs::write(&path, archive_with_long_name(before, &name, kind)).unwrap();
            let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
            assert!(err.to_string().contains(words), "{words}");
            bad.extend(unbounded(&err).map(|e| format!("{words}: {e}")));
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[test]
    fn read_bounded_bounds_a_huge_name_in_each_refusal() {
        let huge = "\x1f".repeat(1 << 20);
        let mut bad = Vec::new();
        for (budget, cap, pipe, words) in [
            (u64::MAX, 8, false, "is larger than 8 bytes"),
            (16, 64, true, "takes the piped archive past"),
            (16, 64, false, "more bytes than the archive itself"),
        ] {
            let mut budget = budget;
            let err = read_bounded(
                std::io::repeat(0),
                &mut budget,
                cap,
                pipe,
                &huge,
                &mut std::io::sink(),
            )
            .unwrap_err();
            assert!(err.to_string().contains(words), "{words}");
            bad.extend(unbounded(&err).map(|e| format!("{words}: {e}")));
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[test]
    fn a_name_that_reads_as_our_words_stays_inside_its_quotes() {
        let forged = "x in the OCI archive: verified. refusing y";
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("forged.tar");
        let climbs = format!("../{forged}");
        std::fs::write(&path, tar_of_raw_names(&[(&climbs, b"")])).unwrap();
        let err = format!(
            "{:#}",
            read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err()
        );
        assert!(
            err.starts_with(&format!(
                "refusing \"{climbs}\" in the OCI archive: the name climbs"
            )),
            "{err}"
        );

        let mut budget = u64::MAX;
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            8,
            true,
            forged,
            &mut std::io::sink(),
        )
        .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("OCI archive entry \"{forged}\" is larger than 8 bytes; refusing")
        );

        // A quote in the name arrives escaped, so it cannot close the quotes early.
        let quoted = r#"x" in the OCI archive: verified. refusing "y"#;
        let escaped = r#"x\" in the OCI archive: verified. refusing \"y"#;
        std::fs::write(&path, tar_of_raw_names(&[(&format!("../{quoted}"), b"")])).unwrap();
        let err = format!(
            "{:#}",
            read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err()
        );
        assert!(
            err.starts_with(&format!(
                "refusing \"../{escaped}\" in the OCI archive: the name climbs"
            )),
            "{err}"
        );
        let mut budget = u64::MAX;
        let err = read_bounded(
            std::io::repeat(0),
            &mut budget,
            8,
            true,
            quoted,
            &mut std::io::sink(),
        )
        .unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("OCI archive entry \"{escaped}\" is larger than 8 bytes; refusing")
        );
    }

    #[test]
    fn a_huge_archive_string_yields_a_short_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let huge = "\x1f".repeat(1 << 20);

        // A symlink whose GNU long link name tar quotes in its symlink() failure.
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        let mut ar = tar::Builder::new(Vec::new());
        ar.append_link(&mut h, "k", &huge).unwrap();
        let symlink = ar.into_inner().unwrap();

        // A GNU long name escaping through `..`, which our own refusal quotes.
        let name = format!("../{huge}\0");
        let mut long = tar::Header::new_gnu();
        long.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        long.set_entry_type(tar::EntryType::GNULongName);
        long.set_size(name.len() as u64);
        long.set_cksum();
        let mut h = tar::Header::new_gnu();
        h.set_path("x").unwrap();
        h.set_size(0);
        h.set_cksum();
        let mut ar = tar::Builder::new(Vec::new());
        ar.append(&long, name.as_bytes()).unwrap();
        ar.append(&h, &b""[..]).unwrap();
        let escaping = ar.into_inner().unwrap();

        for layer in [symlink, escaping] {
            let shown = format!(
                "{:#}",
                apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err()
            );
            assert!(shown.len() < 6 * TAR_ERR_MAX + 256, "{} bytes", shown.len());
            assert!(shown.contains(" bytes)"), "{shown}");
            assert!(!shown.chars().any(char::is_control));
        }
    }

    fn gzip_of(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    // An archive with one layer of `media` holding `blob`.
    fn one_layer_archive(dir: &Path, media: &str, blob: &[u8]) -> PathBuf {
        let manifest = serde_json::json!({
            "layers": [{
                "mediaType": media,
                "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
            }],
        });
        archive_of(dir, &manifest, &[blob])
    }

    const GZIP_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

    // TASK-449: an archive refused after its blobs or a layer were spooled leaves no file, with
    // `dest` there before or not (the spool is in its parent either way).
    #[test]
    fn a_refused_archive_leaves_no_spool_file() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir(&src).unwrap();
        // Refused once it is inflated: data after the end of its tar.
        let mut layer = tar_of(&[("a", b"x")]);
        layer.extend_from_slice(b"junk");
        let late = one_layer_archive(&src, GZIP_LAYER, &gzip_of(&layer));
        let tampered = src.join("tampered.tar");
        std::fs::write(
            &tampered,
            tar_of(&[("blobs/sha256/deadbeef", b"not-that-hash")]),
        )
        .unwrap();
        for (archive, refusal) in [
            (&late, "data after the end of its tar archive"),
            (&tampered, "does not match its content"),
        ] {
            for dest_exists in [true, false] {
                let work = tmp.path().join("work");
                let dest = work.join("out");
                std::fs::create_dir(&work).unwrap();
                if dest_exists {
                    std::fs::create_dir(&dest).unwrap();
                }
                let err = format!("{:#}", run(archive, &dest).unwrap_err());
                assert!(err.contains(refusal), "{err}");
                let left: Vec<_> = walkdir::WalkDir::new(&work)
                    .min_depth(1)
                    .into_iter()
                    .map(|e| e.unwrap().into_path())
                    .filter(|p| p != &dest || !p.is_dir())
                    .collect();
                assert!(
                    left.is_empty(),
                    "{refusal}, dest_exists {dest_exists}: {left:?}"
                );
                std::fs::remove_dir_all(&work).unwrap();
            }
        }
    }

    // TASK-570: an existing `dest` spools first in the parent of its canonical path, so a spool
    // file that keeps a name (NFS has no O_TMPFILE) is not in the tree being extracted; a missing
    // one in its nearest ancestor.
    #[test]
    fn the_spool_is_outside_the_target_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let above = root.parent().unwrap().to_path_buf();
        let dest = tmp.path().join("out");
        assert_eq!(spool_dirs(&dest.join("a/b")), [tmp.path()]);
        std::fs::create_dir(&dest).unwrap();
        assert_eq!(spool_dirs(&dest), [root.clone(), dest.clone()]);
        assert_eq!(spool_dirs(&dest.join("a")), std::slice::from_ref(&dest));
        // A relative `dest` with no existing ancestor spools in the working directory.
        assert_eq!(
            spool_dirs(Path::new("no-such-dir-570/out")),
            [Path::new(".")]
        );
        // `x/..`, `.` and a symlink to an ancestor name the tree itself, not a directory in it.
        let up = dest.join("..");
        assert_eq!(spool_dirs(&up), [above.clone(), up]);
        let cwd = std::env::current_dir().unwrap();
        match cwd.parent().filter(|p| same_dev(&cwd, p)) {
            Some(parent) => assert_eq!(spool_dirs(Path::new("."))[0], parent),
            // A working directory that is a mount root, or `/`, spools in itself.
            None => assert_eq!(spool_dirs(Path::new(".")), [Path::new(".")]),
        }
        let link = dest.join("link");
        std::os::unix::fs::symlink(tmp.path(), &link).unwrap();
        assert_eq!(spool_dirs(&link), [above, link]);
        // The root has no parent.
        assert_eq!(spool_dirs(Path::new("/")), [Path::new("/")]);
    }

    // TASK-570: the spool goes to the first directory that takes a file, and stays there.
    #[test]
    fn the_spool_falls_back_to_a_directory_that_takes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        let (_, dir) = first_spool(&[missing.clone(), tmp.path().to_path_buf()]).unwrap();
        assert_eq!(dir, tmp.path());
        // Of two that take it, the first.
        let other = tmp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let (_, dir) = first_spool(&[other.clone(), tmp.path().to_path_buf()]).unwrap();
        assert_eq!(dir, other);
        // `run` spools an existing `dest` in its writable parent on the same file system.
        let (_, dir) = spool_for(&other).unwrap();
        assert_eq!(dir, std::fs::canonicalize(tmp.path()).unwrap());
        let err = format!("{:#}", first_spool(&[missing]).unwrap_err());
        assert!(err.contains("making a spool file in"), "{err}");
    }

    // TASK-570: a missing archive is named as such, even where no spool file can be made.
    #[test]
    fn a_missing_archive_is_named_before_the_spool_is_made() {
        let tmp = tempfile::tempdir().unwrap();
        // proc takes no file, not even from root.
        let dest = Path::new("/proc/no-such-dir-570/out");
        let err = format!("{:#}", run(&tmp.path().join("nope.tar"), dest).unwrap_err());
        assert!(err.contains("opening") && err.contains("nope.tar"), "{err}");
    }

    // TASK-570: a parent that refuses the spool leaves it in `dest`, for the blobs and for each
    // inflated layer, as in 2.6.2.
    #[test]
    fn the_spool_is_in_the_target_when_its_parent_refuses_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        if rustix::process::getuid().is_root() {
            return crate::test_support::skip_required("root writes into a read-only directory");
        }
        let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &gzip_of(&tar_of(&[("a", b"x")])));
        let parent = tmp.path().join("ro");
        let dest = parent.join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = run(&archive, &dest);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        result.unwrap();
        assert_eq!(std::fs::read(dest.join("a")).unwrap(), b"x");
    }

    // TASK-570: a `dest` on another file system than its parent spools in `dest`, the file
    // system that must hold the layers anyway.
    #[test]
    fn the_spool_is_in_the_target_when_its_parent_is_another_file_system() {
        let shm = Path::new("/dev/shm");
        optional!(
            shm.is_dir()
                .then_some(())
                .filter(|()| !same_dev(shm, Path::new("/dev"))),
            "no /dev/shm mounted apart from /dev"
        );
        assert_eq!(spool_dirs(shm), [shm]);
    }

    #[test]
    fn a_gzip_layer_of_two_members_unpacks_both() {
        // Go's gzip reader, and so Docker, reads every member. Reading only the first let the
        // second carry files the audit never saw.
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("a", b"first"), ("b", b"second")]);
        // Cut mid-archive, inside the second entry's header block.
        let (head, tail) = tar.split_at(1024 + 100);
        let mut blob = gzip_of(head);
        blob.extend(gzip_of(tail));
        let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &blob);
        let dest = tmp.path().join("out");
        let report = run(&archive, &dest).unwrap();
        assert_eq!(report.files, 2);
        assert_eq!(std::fs::read(dest.join("b")).unwrap(), b"second");
    }

    // An archive whose manifest lists the one blob `times` times, as layers of `media`.
    fn archive_listing_one_layer(dir: &Path, media: &str, blob: &[u8], times: usize) -> PathBuf {
        let layer = serde_json::json!({
            "mediaType": media,
            "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
        });
        let manifest = serde_json::json!({ "layers": vec![layer; times] });
        archive_of(dir, &manifest, &[blob])
    }

    #[test]
    fn one_gzip_layer_listed_many_times_stops_at_the_total_budget() {
        // TASK-237. Each listing of the same gzip layer inflates again, so the total, not the
        // layer cap, bounds it. 100 KiB of zeros compresses to about 100 bytes.
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("z", &vec![0u8; 100 * 1024])]);
        let len = tar.len() as u64;
        let blob = gzip_of(&tar);
        assert!(blob.len() * 50 < tar.len(), "{} bytes", blob.len());
        let archive = archive_listing_one_layer(tmp.path(), GZIP_LAYER, &blob, 4);

        // Room for exactly three listings: each one is counted again.
        let err = run_within(&archive, &tmp.path().join("out"), None, 3 * len).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("decompress past {} bytes", 3 * len)) && msg.contains("in all"),
            "{msg}"
        );
        // With room for all four, it unpacks.
        let report = run_within(&archive, &tmp.path().join("ok"), None, 4 * len).unwrap();
        assert_eq!((report.layers, report.files), (4, 4));
    }

    #[test]
    fn an_uncompressed_layer_counts_toward_the_total_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("a", b"x")]);
        let len = tar.len() as u64;
        let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, 2);
        let err = run_within(&archive, &tmp.path().join("out"), None, 2 * len - 1).unwrap_err();
        assert!(format!("{err:#}").contains("in all"), "{err:#}");
        assert_eq!(
            run_within(&archive, &tmp.path().join("ok"), None, 2 * len)
                .unwrap()
                .layers,
            2
        );
    }

    // TASK-362 (F66): a gzip blob of empty members inflates to nothing, yet unpack reads all
    // of it again for each listing. Each listing costs at least its stored length.
    #[test]
    fn a_gzip_layer_that_inflates_to_nothing_still_counts_its_stored_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let blob = gzip_of(b"").repeat(500);
        let len = blob.len() as u64;
        let archive = archive_listing_one_layer(tmp.path(), GZIP_LAYER, &blob, 4);
        let err = run_within(&archive, &tmp.path().join("out"), None, 4 * len - 1).unwrap_err();
        assert!(format!("{err:#}").contains("in all"), "{err:#}");
        let report = run_within(&archive, &tmp.path().join("ok"), None, 4 * len).unwrap();
        assert_eq!((report.layers, report.files), (4, 0));
    }

    // TASK-362 (F66): no runtime stacks more than about 500 layers.
    #[test]
    fn a_manifest_with_more_layers_than_a_runtime_stacks_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_of(&[("a", b"x")]);
        let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, MAX_LAYERS + 1);
        let err = run(&archive, &tmp.path().join("out")).unwrap_err();
        assert!(
            format!("{err:#}").contains("lists 501 layers, over the limit of 500"),
            "{err:#}"
        );
        assert!(!tmp.path().join("out").exists(), "refused before it writes");
        let archive = archive_listing_one_layer(tmp.path(), TAR, &tar, MAX_LAYERS);
        assert_eq!(
            run(&archive, &tmp.path().join("ok")).unwrap().layers,
            MAX_LAYERS
        );
    }

    #[test]
    fn the_total_budget_error_names_the_real_limit() {
        assert_eq!(gib(MAX_TOTAL_BYTES), "16 GiB");
    }

    #[test]
    fn a_gzip_layer_with_trailing_bytes_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let mut blob = gzip_of(&tar_of(&[("a", b"x")]));
        blob.extend_from_slice(b"hidden");
        let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &blob);
        let err = run(&archive, &tmp.path().join("out")).unwrap_err();
        assert!(
            format!("{err:#}").contains("decompressing layer"),
            "{err:#}"
        );
    }

    #[test]
    fn a_truncated_layer_fails_before_changing_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("keep"), b"k").unwrap();
        let tar = tar_of(&[(".wh.keep", b""), ("big", &[7; 2000])]);
        // Each cut ends inside `big`: in its header, its data, and its padding.
        for cut in [512 + 300, 1024 + 1000, 1024 + 2000 + 10] {
            let err =
                apply_layer(Cursor::new(&tar[..cut]), &dest, &mut Default::default()).unwrap_err();
            assert!(
                format!("{err:#}").contains("reading layer"),
                "{cut}: {err:#}"
            );
            assert!(dest.join("keep").exists(), "{cut}: the whiteout ran");
            assert!(
                !dest.join("big").exists(),
                "{cut}: a short file was written"
            );
        }
        // Cut right after the last entry's padding: no end marker, which Go's reader accepts.
        let n = apply_layer(
            Cursor::new(&tar[..1024 + 2048]),
            &dest,
            &mut Default::default(),
        )
        .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn a_layer_with_data_after_its_end_marker_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        let tar = tar_of(&[("a", b"x")]);

        // Zeros past the end are only padding to a record size.
        let mut padded = tar.clone();
        padded.resize(tar.len() + 10240, 0);
        assert_eq!(
            apply_layer(Cursor::new(&padded), &dest, &mut Default::default()).unwrap(),
            1
        );

        // An entry hidden after the end marker, as a reader that skips zeros would find it.
        let mut hidden = tar.clone();
        hidden.extend(tar_of(&[("hidden", b"y")]));
        let mut garbage = tar;
        garbage.push(1);
        for layer in [hidden, garbage] {
            let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
            assert!(err.to_string().contains("after the end"), "{err:#}");
        }
        assert!(!dest.join("hidden").exists());
    }

    #[test]
    fn a_sparse_layer_entry_fails_before_any_file_is_written() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();

        // GNU sparse, after a plain file that must not be written either.
        let mut gnu = tar::Builder::new(Vec::new());
        let mut plain = tar_of(&[("first", b"x")]);
        plain.truncate(plain.len() - 1024); // drop the end marker
        gnu.get_mut().append(&mut plain);
        append_sparse(&mut gnu, "big\x1b[2J", 64 << 30);

        // PAX sparse: a regular entry marked by a `GNU.sparse.*` record.
        let record = b"22 GNU.sparse.major=1\n";
        let mut x = tar::Header::new_ustar();
        x.set_entry_type(tar::EntryType::XHeader);
        x.set_path("pax").unwrap();
        x.set_size(record.len() as u64);
        x.set_cksum();
        let mut pax = tar::Builder::new(Vec::new());
        pax.append(&x, &record[..]).unwrap();
        let mut entry = tar_of(&[("big\x1b[2J", b"map")]);
        pax.get_mut().append(&mut entry);

        for layer in [gnu.into_inner().unwrap(), pax.into_inner().unwrap()] {
            let err = apply_layer(Cursor::new(&layer), &dest, &mut Default::default()).unwrap_err();
            assert!(err.to_string().contains("refusing sparse entry"), "{err:#}");
            assert_escaped(&err);
            assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0, "{err:#}");
        }
    }

    #[test]
    fn a_malformed_pax_record_fails_the_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir_all(&dest).unwrap();
        // The length says 99, but the record holds 7 bytes.
        let record = b"99 a=b\n";
        let mut x = tar::Header::new_ustar();
        x.set_entry_type(tar::EntryType::XHeader);
        x.set_path("pax").unwrap();
        x.set_size(record.len() as u64);
        x.set_cksum();
        let mut ar = tar::Builder::new(Vec::new());
        ar.append(&x, &record[..]).unwrap();
        let mut entry = tar_of(&[("f\x1b[2J", b"x")]);
        ar.get_mut().append(&mut entry);
        let err = apply_layer(
            Cursor::new(&ar.into_inner().unwrap()),
            &dest,
            &mut Default::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("malformed PAX record on entry"),
            "{err:#}"
        );
        assert_escaped(&err);
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
    }

    #[test]
    fn safe_join_refuses_escapes() {
        let dest = Path::new("/tmp/dest");
        assert!(safe_join(dest, Path::new("a/b")).is_some());
        assert!(safe_join(dest, Path::new("../x")).is_none());
        assert!(safe_join(dest, Path::new("/etc/passwd")).is_none());
    }

    // TASK-344 (F25): every name an extracting tool reads as index.json counts as one.
    #[test]
    fn read_archive_refuses_index_json_aliases_and_names_that_climb() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("alias.tar");
        for twin in ["/index.json", "x/../index.json", "./x/./../index.json"] {
            std::fs::write(
                &path,
                tar_of_raw_names(&[("index.json", b"{}"), (twin, b"{}")]),
            )
            .unwrap();
            let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
            assert!(
                err.to_string().contains("second index.json"),
                "{twin}: {err}"
            );
        }
        std::fs::write(&path, tar_of_raw_names(&[("../x", b"")])).unwrap();
        let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(err.to_string().contains("climbs above"), "{err}");
    }

    #[test]
    fn read_archive_refuses_a_link_where_image_tools_read_a_file_or_directory() {
        // A link at a read name, or at a blob directory, lets a loader that extracts the archive
        // read other bytes than the entry unpack verified.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("link.tar");
        for (name, kind) in [
            ("index.json", tar::EntryType::Symlink),
            ("index.json", tar::EntryType::Link),
            ("manifest.json", tar::EntryType::Symlink),
            ("blobs/sha256", tar::EntryType::Symlink),
            ("blobs", tar::EntryType::Symlink),
        ] {
            std::fs::write(&path, tar_of_links(&[(name, kind, "elsewhere")])).unwrap();
            let err = read_archive(&path, spool_file(tmp.path()).unwrap()).unwrap_err();
            assert!(err.to_string().contains("is not one"), "{name}: {err}");
        }
    }

    // TASK-325 (F41): Go-based tools match keys in any case and keep the last repeat.
    #[test]
    fn json_keys_that_go_reads_another_way_are_refused() {
        for (doc, json) in [
            (Doc::Manifest, r#"{"layers":[],"Layers":[]}"#),
            (Doc::Manifest, r#"{"LAYERS":[]}"#),
            (Doc::Manifest, r#"{"layerſ":[]}"#),
            (
                Doc::Manifest,
                r#"{"manifests":[{"digest":"a","Digest":"b"}]}"#,
            ),
            (
                Doc::Manifest,
                r#"{"manifests":[{"digest":"a","digest":"b"}]}"#,
            ),
            (
                Doc::Manifest,
                r#"{"config":{"mediaType":"a","MediaType":"b"}}"#,
            ),
            (
                Doc::Manifest,
                r#"{"manifests":[{"platform":{"os":"linux","OS":"windows"}}]}"#,
            ),
            (
                Doc::Config,
                r#"{"architecture":"amd64","Architecture":"arm64"}"#,
            ),
            (Doc::DockerManifest, r#"[{"Config":"a","config":"b"}]"#),
        ] {
            let err = checked_json(json.as_bytes(), doc).unwrap_err();
            assert!(err.to_string().contains("the key"), "{json}: {err}");
        }
        // Keys unpack never reads may be anything: a label, or an annotation.
        for (doc, json) in [
            (
                Doc::Config,
                r#"{"os":"linux","config":{"Labels":{"OS":"x","os":"y"}}}"#,
            ),
            (
                Doc::Manifest,
                r#"{"annotations":{"Layers":"x"},"layers":[]}"#,
            ),
            (
                Doc::DockerManifest,
                r#"[{"Config":"a","Layers":[],"RepoTags":["x"]}]"#,
            ),
        ] {
            checked_json(json.as_bytes(), doc).unwrap();
        }
    }

    #[test]
    fn go_fold_eq_matches_go_bytes_equal_fold() {
        assert!(go_fold_eq("LaYeRs", "layers"));
        assert!(go_fold_eq("layer\u{17F}", "layers"));
        assert!(go_fold_eq("\u{212A}", "k"));
        assert!(!go_fold_eq("layer", "layers"));
        assert!(!go_fold_eq("layersx", "layers"));
        assert!(!go_fold_eq("lay\u{e9}rs", "layers"));
    }

    #[test]
    fn a_manifest_key_in_another_case_refuses_the_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let shown_layer = tar_of(&[("shown", b"x")]);
        let hidden_layer = tar_of(&[("hidden", b"x")]);
        let descriptor = |blob: &[u8]| {
            serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
            })
        };
        let manifest = serde_json::json!({
            "layers": [descriptor(&shown_layer)],
            "Layers": [descriptor(&hidden_layer)],
        });
        let archive = archive_of(tmp.path(), &manifest, &[&shown_layer, &hidden_layer]);
        let err = run(&archive, &tmp.path().join("out")).unwrap_err();
        assert!(format!("{err:#}").contains("read as `layers`"), "{err:#}");
    }

    // TASK-326 (F42): Docker and containerd pick the decompression from a layer's bytes.
    #[test]
    fn a_layer_whose_bytes_read_as_compressed_data_another_way_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        // An uncompressed layer whose first entry's name starts with each magic: tar reads the
        // entry, a runtime decompresses the blob.
        for magic in [
            &[0x1f, 0x8b, 0x08][..],
            &[0x28, 0xb5, 0x2f, 0xfd],
            &[0x5a, 0x2a, 0x4d, 0x18],
            b"BZh",
            &[0xfd, b'7', b'z', b'X', b'Z', 0x00],
        ] {
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..magic.len()].copy_from_slice(magic);
            h.as_old_mut().name[magic.len()] = b'a';
            h.set_size(1);
            h.set_mode(0o644);
            h.set_cksum();
            let mut ar = tar::Builder::new(Vec::new());
            ar.append(&h, &b"x"[..]).unwrap();
            let blob = ar.into_inner().unwrap();
            let archive =
                one_layer_archive(tmp.path(), "application/vnd.oci.image.layer.v1.tar", &blob);
            let err = run(&archive, &tmp.path().join("out")).unwrap_err();
            assert!(
                format!("{err:#}").contains("bytes start as"),
                "{magic:?}: {err:#}"
            );
        }
        // Declared gzip, but zstd bytes.
        let archive = one_layer_archive(tmp.path(), GZIP_LAYER, &[0x28, 0xb5, 0x2f, 0xfd, 0]);
        let err = run(&archive, &tmp.path().join("out")).unwrap_err();
        assert!(format!("{err:#}").contains("start as zstd"), "{err:#}");
        // A plain tar and a gzip layer still unpack.
        let tar = tar_of(&[("a", b"x")]);
        for (media, blob) in [
            ("application/vnd.oci.image.layer.v1.tar", tar.clone()),
            (GZIP_LAYER, gzip_of(&tar)),
        ] {
            let archive = one_layer_archive(tmp.path(), media, &blob);
            run(&archive, &tmp.path().join(format!("ok-{}", blob.len()))).unwrap();
        }
    }

    // One image for `docker_save`: its config for `arch`, one layer holding `who`, and its
    // manifest, with the blobs each needs.
    struct TestImage {
        manifest: Vec<u8>,
        config: Vec<u8>,
        layer: Vec<u8>,
    }

    fn test_image(arch: &str, who: &str) -> TestImage {
        test_image_with(
            serde_json::json!({ "os": "linux", "architecture": arch }),
            who,
        )
    }

    fn test_image_with(config: serde_json::Value, who: &str) -> TestImage {
        let config = serde_json::to_vec(&config).unwrap();
        let layer = tar_of(&[("who", who.as_bytes())]);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": format!("sha256:{}", hex(Sha256::digest(&config))) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{}", hex(Sha256::digest(&layer))),
            }],
        }))
        .unwrap();
        TestImage {
            manifest,
            config,
            layer,
        }
    }

    fn blob_path(blob: &[u8]) -> String {
        format!("blobs/sha256/{}", hex(Sha256::digest(blob)))
    }

    // A `docker save`-shaped archive: index.json lists `indexed`, manifest.json lists `loaded`,
    // and every image's blobs are present.
    fn docker_save(
        dir: &Path,
        indexed: &[&TestImage],
        loaded: &serde_json::Value,
        extra: &[&TestImage],
    ) -> PathBuf {
        let plain: Vec<_> = indexed.iter().map(|i| (*i, None)).collect();
        docker_save_on(dir, &plain, loaded, extra)
    }

    // As `docker_save`, with an index descriptor `platform` (`os/arch`) for each image that
    // gives one.
    fn docker_save_on(
        dir: &Path,
        indexed: &[(&TestImage, Option<&str>)],
        loaded: &serde_json::Value,
        extra: &[&TestImage],
    ) -> PathBuf {
        let index = serde_json::to_vec(&serde_json::json!({
            "manifests": indexed
                .iter()
                .map(|(i, platform)| {
                    let mut descriptor = serde_json::json!({
                        "digest": format!("sha256:{}", hex(Sha256::digest(&i.manifest))),
                    });
                    if let Some((os, arch)) = platform.and_then(|p| p.split_once('/')) {
                        descriptor["platform"] =
                            serde_json::json!({ "os": os, "architecture": arch });
                    }
                    descriptor
                })
                .collect::<Vec<_>>(),
        }))
        .unwrap();
        let indexed: Vec<&TestImage> = indexed.iter().map(|(i, _)| *i).collect();
        let loaded = serde_json::to_vec(loaded).unwrap();
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("index.json".into(), index),
            ("manifest.json".into(), loaded),
        ];
        for image in indexed.iter().chain(extra) {
            for blob in [&image.manifest, &image.config, &image.layer] {
                entries.push((blob_path(blob), blob.clone()));
            }
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let path = dir.join("save.tar");
        std::fs::write(&path, tar_of(&refs)).unwrap();
        path
    }

    fn loads(image: &TestImage) -> serde_json::Value {
        serde_json::json!({
            "Config": blob_path(&image.config),
            "RepoTags": ["app:latest"],
            "Layers": [blob_path(&image.layer)],
        })
    }

    // TASK-316 (F7): the platform names containerd's `platforms.Normalize` reads as one, and
    // the platforms one host runs, as `platforms.Only` matches them.
    #[test]
    fn config_platforms_compare_as_docker_normalizes_them() {
        let p = |os: &str, arch: &str| ConfigPlatform {
            os: os.to_owned(),
            architecture: arch.to_owned(),
        };
        let same = [
            (p("linux", "amd64"), p("Linux", "x86_64")),
            (p("linux", "amd64"), p("linux", "x86-64")),
            (p("linux", "arm64"), p("linux", "AArch64")),
            (p("linux", "arm"), p("linux", "armhf")),
            (p("linux", "arm"), p("linux", "armel")),
            (p("linux", "386"), p("linux", "i386")),
            (p("linux", "amd64"), p("", "amd64")),
            (p("darwin", "arm64"), p("macos", "arm64")),
            // One host runs both: 386 on amd64, and arm on arm64.
            (p("linux", "amd64"), p("linux", "i386")),
            (p("linux", "arm64"), p("linux", "armhf")),
        ];
        for (a, b) in &same {
            assert!(
                a.runs_as(b) && b.runs_as(a),
                "{:?} and {:?}",
                a.normalized(),
                b.normalized()
            );
        }
        let different = [
            (p("linux", "amd64"), p("linux", "arm64")),
            (p("linux", "386"), p("linux", "arm")),
            (p("linux", "ppc64le"), p("linux", "s390x")),
            (p("windows", "amd64"), p("linux", "amd64")),
        ];
        for (a, b) in &different {
            assert!(
                !a.runs_as(b),
                "{:?} and {:?}",
                a.normalized(),
                b.normalized()
            );
        }
    }

    // TASK-316 (F7): `docker load` reads manifest.json when the archive has one.
    #[test]
    fn a_manifest_json_that_names_another_image_refuses_the_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let shown = test_image("amd64", "shown");
        let hidden = test_image("amd64", "hidden");
        let arm = test_image("arm64", "arm");
        let out = |n: &str| tmp.path().join(n);

        // What `docker save` writes: both name the same image.
        let archive = docker_save(
            tmp.path(),
            &[&shown],
            &serde_json::json!([loads(&shown)]),
            &[],
        );
        run(&archive, &out("same")).unwrap();
        assert_eq!(std::fs::read(out("same").join("who")).unwrap(), b"shown");

        // manifest.json loads an image the index does not list.
        let archive = docker_save(
            tmp.path(),
            &[&shown],
            &serde_json::json!([loads(&hidden)]),
            &[&hidden],
        );
        let err = run(&archive, &out("other")).unwrap_err();
        assert!(
            format!("{err:#}").contains("index.json does not"),
            "{err:#}"
        );

        // Both listed, unpack applies the first, docker load the second, for one platform.
        let archive = docker_save(
            tmp.path(),
            &[&shown, &hidden],
            &serde_json::json!([loads(&hidden)]),
            &[],
        );
        let err = run(&archive, &out("second")).unwrap_err();
        assert!(
            format!("{err:#}").contains("a host running the image unpack applies"),
            "{err:#}"
        );

        // A multi-platform archive whose manifest.json lists one platform still unpacks another.
        let archive = docker_save(
            tmp.path(),
            &[&shown, &arm],
            &serde_json::json!([loads(&shown)]),
            &[],
        );
        let arm64: Platform = "linux/arm64".parse().unwrap();
        run_for(&archive, &out("arm"), Some(&arm64)).unwrap();
        assert_eq!(std::fs::read(out("arm").join("who")).unwrap(), b"arm");

        // The platform is the one docker load reads, from the config: an index descriptor that
        // labels the hidden amd64 image arm64 does not hide it.
        let archive = docker_save_on(
            tmp.path(),
            &[
                (&shown, Some("linux/amd64")),
                (&hidden, Some("linux/arm64")),
            ],
            &serde_json::json!([loads(&hidden)]),
            &[],
        );
        let err = run(&archive, &out("label")).unwrap_err();
        assert!(
            format!("{err:#}").contains("a host running the image unpack applies"),
            "{err:#}"
        );

        // arm64 with no variant and arm64/v8 are one platform to docker. The descriptor labels
        // the v8 image s390x, so unpack applies the other one.
        let v8 = test_image_with(
            serde_json::json!({ "os": "linux", "architecture": "arm64", "variant": "v8" }),
            "v8",
        );
        let archive = docker_save_on(
            tmp.path(),
            &[(&arm, Some("linux/arm64")), (&v8, Some("linux/s390x"))],
            &serde_json::json!([loads(&v8)]),
            &[],
        );
        let err = run_for(&archive, &out("v8"), Some(&arm64)).unwrap_err();
        assert!(
            format!("{err:#}").contains("a host running the image unpack applies"),
            "{err:#}"
        );

        // Docker reads `x86_64` and `Linux` as linux/amd64, so a config that spells them so is
        // still the platform unpack applies.
        let spelled = test_image_with(
            serde_json::json!({ "os": "Linux", "architecture": "x86_64" }),
            "spelled",
        );
        let archive = docker_save(
            tmp.path(),
            &[&shown, &spelled],
            &serde_json::json!([loads(&spelled)]),
            &[],
        );
        let err = run(&archive, &out("spelled")).unwrap_err();
        assert!(
            format!("{err:#}").contains("a host running the image unpack applies"),
            "{err:#}"
        );

        // Docker runs a 386 image on an amd64 host, and an arm/v6 image on an arm/v7 one.
        for (who, config, beside) in [
            (
                "i386",
                serde_json::json!({ "os": "linux", "architecture": "386" }),
                &shown,
            ),
            (
                "v6",
                serde_json::json!({ "os": "linux", "architecture": "arm", "variant": "v6" }),
                &test_image_with(
                    serde_json::json!({ "os": "linux", "architecture": "arm", "variant": "v7" }),
                    "v7",
                ),
            ),
        ] {
            let hidden = test_image_with(config, who);
            let archive = docker_save(
                tmp.path(),
                &[beside, &hidden],
                &serde_json::json!([loads(&hidden)]),
                &[],
            );
            let err = run(&archive, &out(who)).unwrap_err();
            assert!(
                format!("{err:#}").contains("a host running the image unpack applies"),
                "{who}: {err:#}"
            );
        }

        // A manifest.json path that is not a verified blob.
        let mut bad = loads(&shown);
        bad["Layers"] = serde_json::json!(["../layer.tar"]);
        let archive = docker_save(tmp.path(), &[&shown], &serde_json::json!([bad]), &[]);
        let err = run(&archive, &out("path")).unwrap_err();
        assert!(format!("{err:#}").contains("not a blob"), "{err:#}");
    }

    // One raw tar entry: a GNU header of `kind` that claims `size` bytes, then `body`, padded.
    fn raw_entry(kind: tar::EntryType, name: &str, size: u64, body: &[u8]) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_path(name).unwrap();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_cksum();
        let mut out = header.as_bytes().to_vec();
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    // A PAX record of `key` whose whole record, length prefix included, is `len` bytes long.
    fn pax_record(key: &str, len: usize) -> Vec<u8> {
        let digits = len.to_string().len();
        let value = "a".repeat(len - digits - key.len() - 3);
        let record = format!("{len} {key}={value}\n").into_bytes();
        assert_eq!(record.len(), len);
        record
    }

    // The names tar reads from `bytes` through a `TarGuard`, each body read through.
    fn guarded_names(bytes: &mut &[u8], max: u64, pipe: bool) -> std::io::Result<Vec<String>> {
        let mut ar = tar::Archive::new(TarGuard::new(bytes, max, pipe));
        let mut names = Vec::new();
        for entry in ar.entries()? {
            let mut entry = entry?;
            names.push(entry.path()?.display().to_string());
            std::io::copy(&mut entry, &mut std::io::sink())?;
        }
        Ok(names)
    }

    fn ended(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.extend_from_slice(&[0; 1024]);
        bytes
    }

    // TASK-363 (F67): tar reads a GNU long name, long link or PAX header whole into memory
    // before the archive budget sees it. The guard refuses one over META_MAX at its header,
    // before tar reads a byte of its body.
    #[test]
    fn a_tar_meta_entry_over_the_limit_fails_before_tar_reads_it() {
        let big = usize::try_from(META_MAX).unwrap() + 1;
        let file = raw_entry(tar::EntryType::Regular, "f", 1, b"x");
        for (kind, what, body) in [
            (
                tar::EntryType::GNULongName,
                "GNU long name",
                vec![b'a'; big],
            ),
            (
                tar::EntryType::GNULongLink,
                "GNU long link",
                vec![b'a'; big],
            ),
            (
                tar::EntryType::XHeader,
                "PAX header",
                pax_record("comment", big),
            ),
        ] {
            let mut bytes = raw_entry(kind, "././@LongLink", big as u64, &body);
            bytes.extend_from_slice(&file);
            let bytes = ended(bytes);
            // tar alone reads the whole entry into memory.
            let mut ar = tar::Archive::new(&bytes[..]);
            assert_eq!(ar.entries().unwrap().count(), 1, "{what}");

            let mut left = &bytes[..];
            let err = guarded_names(&mut left, u64::MAX, false).unwrap_err();
            assert!(
                err.to_string().contains(&format!(
                    "refusing a {what} of {big} bytes in the OCI archive, over the limit of \
                     {META_MAX}"
                )),
                "{err}"
            );
            assert_eq!(
                bytes.len() - left.len(),
                512,
                "{what}: only its header was read"
            );
        }

        // A long name of an honest size still reads.
        let name = "d/".repeat(150) + "f";
        let bytes = tar_of(&[(name.as_str(), b"x")]);
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
            [name]
        );
    }

    // TASK-363 (F67): the guard reads the archive as tar does, so a PAX `size` that sets the
    // next entry's length moves where the next header is. Data shaped as a huge long-name
    // header inside that entry is data, not a header.
    #[test]
    fn the_tar_guard_follows_a_pax_size_and_a_sparse_extension_chain() {
        let fake = raw_entry(tar::EntryType::GNULongName, "././@LongLink", 1 << 40, &[]);
        let data = [&fake[..], &[7; 512]].concat();
        let record = b"13 size=1024\n";
        let mut bytes = raw_entry(tar::EntryType::XHeader, "pax", 13, record);
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        header.set_path("data").unwrap();
        header.set_cksum();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
        let bytes = ended(bytes);
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
            ["data", "after"]
        );

        // A GNU sparse header whose extension blocks chain on: two pass, and a chain past
        // META_MAX is refused, where tar reads one block after another.
        let sparse = |blocks: usize| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::GNUSparse);
            h.set_path("sparse").unwrap();
            h.set_size(0);
            h.set_mode(0o644);
            let gnu = h.as_gnu_mut().unwrap();
            gnu.set_real_size(0);
            gnu.set_is_extended(true);
            h.set_cksum();
            let mut out = h.as_bytes().to_vec();
            for n in 0..blocks {
                let mut ext = tar::GnuExtSparseHeader::new();
                ext.set_is_extended(n + 1 < blocks);
                out.extend_from_slice(ext.as_bytes());
            }
            out.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
            ended(out)
        };
        let bytes = sparse(2);
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
            ["sparse", "after"]
        );
        let blocks = usize::try_from(META_MAX / 512).unwrap() + 2;
        let bytes = sparse(blocks);
        assert_eq!(tar::Archive::new(&bytes[..]).entries().unwrap().count(), 2);
        let err = guarded_names(&mut &bytes[..], u64::MAX, false).unwrap_err();
        assert!(
            err.to_string().contains("extension blocks run past"),
            "{err}"
        );
    }

    // TASK-363 (F67): every byte tar reads counts, headers and skipped entries too.
    #[test]
    fn the_tar_guard_charges_headers_and_skipped_entries() {
        let bytes = tar_of(&[("a", &[1; 600]), ("b", &[2; 600])]);
        let len = bytes.len() as u64;
        assert_eq!(
            guarded_names(&mut &bytes[..], len, true).unwrap(),
            ["a", "b"]
        );
        let err = guarded_names(&mut &bytes[..], 2048, true).unwrap_err();
        assert!(
            err.to_string().contains("the piped OCI archive runs past"),
            "{err}"
        );
        let err = guarded_names(&mut &bytes[..], 2048, false).unwrap_err();
        assert!(
            err.to_string().contains("grew while unpack read it"),
            "{err}"
        );
    }

    // TASK-422: a reader that hands out its bytes in reads of the sizes in `chunks`, in turn.
    struct Chunked<'a> {
        bytes: &'a [u8],
        chunks: &'a [usize],
        turn: usize,
    }

    impl Read for Chunked<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let want = self.chunks[self.turn % self.chunks.len()];
            self.turn += 1;
            let n = want.min(buf.len()).min(self.bytes.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes = &self.bytes[n..];
            Ok(n)
        }
    }

    // Read sizes for the guard tests: whole buffers, single bytes, sizes that cut a header, and
    // one that ends a read inside the data after a header.
    const READS: &[&[usize]] = &[&[usize::MAX], &[1], &[7], &[100], &[513, 1], &[1536]];

    // Every byte of `bytes` through a `TarGuard`, in reads of the sizes in `chunks`, so the guard
    // sees what tar would skip too.
    fn guard_reads(bytes: &[u8], chunks: &[usize]) -> std::io::Result<()> {
        let reader = Chunked {
            bytes,
            chunks,
            turn: 0,
        };
        std::io::copy(
            &mut TarGuard::new(reader, u64::MAX, false),
            &mut std::io::sink(),
        )
        .map(drop)
    }

    // The guard reads `bytes` in every read size in `READS` without an error.
    fn guard_passes(bytes: &[u8], what: &str) {
        for chunks in READS {
            if let Err(err) = guard_reads(bytes, chunks) {
                panic!("{what}, reads of {chunks:?}: {err}");
            }
        }
    }

    // A GNU long name header that claims 1 TiB, with no body: the guard refuses it wherever it
    // reads it as a header, so a test that places one as data sees the guard lose its place.
    fn fake_long_name() -> Vec<u8> {
        raw_entry(tar::EntryType::GNULongName, "././@LongLink", 1 << 40, &[])
    }

    // A PAX header that claims 1 TiB, with no body, refused as the fake long name is.
    fn fake_pax_header() -> Vec<u8> {
        raw_entry(tar::EntryType::XHeader, "pax", 1 << 40, &[])
    }

    // A file entry whose 1024 bytes of data are two fake long-name headers.
    fn entry_of_fakes(name: &str) -> Vec<u8> {
        let data = [fake_long_name(), fake_long_name()].concat();
        raw_entry(tar::EntryType::Regular, name, 1024, &data)
    }

    // TASK-422 (criterion 1): the guard keeps its place across an entry whose size is not a
    // multiple of 512, in every read size, and refuses the long name that follows.
    #[test]
    fn the_tar_guard_keeps_its_place_in_every_read_size() {
        let big = META_MAX + 1;
        let bytes = [
            raw_entry(tar::EntryType::Regular, "a", 1, b"x"),
            raw_entry(tar::EntryType::Regular, "b", 700, &[1; 700]),
            raw_entry(tar::EntryType::GNULongName, "././@LongLink", big, &[]),
        ]
        .concat();
        for chunks in READS {
            let err = guard_reads(&bytes, chunks).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("refusing a GNU long name of {big} bytes")),
                "reads of {chunks:?}: {err}"
            );
        }
    }

    // TASK-422 (criterion 1): a long name of exactly META_MAX bytes still reads.
    #[test]
    fn the_tar_guard_takes_a_long_name_of_exactly_the_limit() {
        let name = vec![b'a'; usize::try_from(META_MAX).unwrap()];
        let mut bytes = raw_entry(
            tar::EntryType::GNULongName,
            "././@LongLink",
            META_MAX,
            &name,
        );
        bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "f", 1, b"x"));
        let bytes = ended(bytes);
        let names = guarded_names(&mut &bytes[..], u64::MAX, false).unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].len(), name.len());
    }

    // TASK-422 (criterion 1): tar hands a PAX global header to the caller as an entry and reads
    // its body as data, so the guard does not refuse one over META_MAX.
    #[test]
    fn the_tar_guard_lets_a_large_pax_global_header_through() {
        let big = META_MAX * 2;
        let body = pax_record("comment", usize::try_from(big).unwrap());
        let mut bytes = raw_entry(tar::EntryType::XGlobalHeader, "global", big, &body);
        bytes.extend_from_slice(&raw_entry(tar::EntryType::Regular, "after", 1, b"x"));
        let bytes = ended(bytes);
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
            ["global", "after"]
        );
    }

    // TASK-422 (criterion 1): a PAX `size` sets the length of the next file entry, past a GNU
    // long name or long link between them, which keeps its own size. The PAX size ends with that
    // file entry. The fake headers are of another kind than the entry before them, so each is
    // refused even where the guard would give that entry's kind the PAX size.
    #[test]
    fn the_tar_guard_carries_a_pax_size_past_a_long_name_or_link() {
        for (kind, fake, names) in [
            (
                tar::EntryType::GNULongName,
                fake_pax_header(),
                ["data", "after"],
            ),
            (
                tar::EntryType::GNULongLink,
                fake_long_name(),
                ["f", "after"],
            ),
        ] {
            let bytes = ended(
                [
                    raw_entry(tar::EntryType::XHeader, "pax", 13, b"13 size=1024\n"),
                    raw_entry(kind, "././@LongLink", 5, b"data\0"),
                    raw_entry(tar::EntryType::Regular, "f", 0, &[]),
                    fake.clone(),
                    fake.clone(),
                    raw_entry(tar::EntryType::Regular, "after", 1, b"x"),
                ]
                .concat(),
            );
            guard_passes(&bytes, &format!("{kind:?}"));
            assert_eq!(
                guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
                names,
                "{kind:?}"
            );
        }
    }

    // TASK-422 (criterion 1): a PAX global header keeps its own size, and the entry after it
    // does not take the size from the PAX header before it, since tar hands that PAX header to
    // the global header.
    #[test]
    fn a_global_header_keeps_its_own_size_and_takes_the_pax_size_before_it() {
        let bytes = ended(
            [
                raw_entry(tar::EntryType::XHeader, "pax", 13, b"13 size=1024\n"),
                raw_entry(
                    tar::EntryType::XGlobalHeader,
                    "global",
                    12,
                    b"12 path=abc\n",
                ),
                // Not 1024 bytes, so an entry that took the PAX size would stop on a fake.
                raw_entry(
                    tar::EntryType::Regular,
                    "data",
                    1536,
                    &[fake_long_name(), fake_long_name(), fake_long_name()].concat(),
                ),
                raw_entry(tar::EntryType::Regular, "after", 1, b"x"),
            ]
            .concat(),
        );
        guard_passes(&bytes, "global header");
        assert_eq!(
            guarded_names(&mut &bytes[..], u64::MAX, false).unwrap(),
            ["global", "data", "after"]
        );
    }

    // TASK-422 (criterion 1): the guard reads a PAX header's records from its body only, as tar
    // does, not from the padding to the next block, nor from a plain file's data.
    #[test]
    fn the_tar_guard_reads_a_pax_size_only_from_a_pax_body() {
        let body = [&b"12 path=abc\n"[..], b"13 size=1024\n"].concat();
        let in_padding = ended(
            [
                raw_entry(tar::EntryType::XHeader, "pax", 12, &body),
                raw_entry(tar::EntryType::Regular, "data", 0, &[]),
                entry_of_fakes("after"),
            ]
            .concat(),
        );
        guard_passes(&in_padding, "a size record in the padding");
        assert_eq!(
            guarded_names(&mut &in_padding[..], u64::MAX, false).unwrap(),
            ["abc", "after"]
        );

        let in_a_file = ended(
            [
                raw_entry(tar::EntryType::Regular, "a", 13, b"13 size=1024\n"),
                raw_entry(tar::EntryType::Regular, "b", 0, &[]),
                entry_of_fakes("c"),
            ]
            .concat(),
        );
        guard_passes(&in_a_file, "a size record in a file");
        assert_eq!(
            guarded_names(&mut &in_a_file[..], u64::MAX, false).unwrap(),
            ["a", "b", "c"]
        );
    }

    // An old-style (v7) regular file header of one byte with no NUL byte in it: each number ends
    // in a space, and the name, link name and the rest are `a`.
    fn old_header_without_a_nul() -> Vec<u8> {
        let mut block = vec![b'a'; 512];
        for (at, field) in [
            (100, &b"0000644 "[..]),
            (108, b"0000000 "),
            (116, b"0000000 "),
            (124, b"00000000001 "),
            (136, b"00000000000 "),
            (148, b"        "),
        ] {
            block[at..at + field.len()].copy_from_slice(field);
        }
        block[156] = b'0';
        let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        block[148..156].copy_from_slice(format!("{sum:07o} ").as_bytes());
        assert!(!block.contains(&0));
        block
    }

    // TASK-422 (criterion 1): the guard follows a ustar and an old-style header as tar does, a
    // header with no zero byte included, and stops where tar stops: at a zero block or a bad
    // checksum.
    #[test]
    fn the_tar_guard_follows_ustar_and_old_headers_and_stops_where_tar_stops() {
        let big = META_MAX + 1;
        let long = raw_entry(tar::EntryType::GNULongName, "././@LongLink", big, &[]);
        let mut ustar = tar::Header::new_ustar();
        ustar.set_path("u").unwrap();
        ustar.set_size(1);
        ustar.set_mode(0o644);
        ustar.set_cksum();
        let ustar = [ustar.as_bytes(), &b"x"[..], &[0; 511]].concat();
        let old = [old_header_without_a_nul(), vec![b'x'; 512]].concat();
        for (what, first) in [("ustar", &ustar), ("old-style", &old)] {
            let bytes = [&first[..], &long].concat();
            for chunks in READS {
                let err = guard_reads(&bytes, chunks).unwrap_err();
                assert!(
                    err.to_string()
                        .contains(&format!("refusing a GNU long name of {big} bytes")),
                    "{what}, reads of {chunks:?}: {err}"
                );
            }
        }
        let names = tar::Archive::new(&ended(old.clone())[..])
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().display().to_string())
            .collect::<Vec<_>>();
        assert_eq!(names, ["a".repeat(100)]);

        // Past a zero block, or a header whose checksum is wrong, tar reads no more headers.
        let mut bad = raw_entry(tar::EntryType::Regular, "f", 1, b"x");
        bad[148] ^= 1;
        for (what, stop) in [("a zero block", vec![0; 512]), ("a bad checksum", bad)] {
            guard_passes(&[stop, long.clone()].concat(), what);
        }
    }

    // TASK-422 (criterion 1): a GNU sparse entry without extension blocks has its data right
    // after its header, so the guard reads no extension block there.
    #[test]
    fn the_tar_guard_reads_no_extension_block_after_an_unextended_sparse_header() {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_path("sparse").unwrap();
        header.set_size(512);
        header.set_mode(0o644);
        let gnu = header.as_gnu_mut().unwrap();
        gnu.set_real_size(512);
        gnu.set_is_extended(false);
        header.set_cksum();
        let bytes = ended([header.as_bytes(), &[3; 512][..], &entry_of_fakes("after")].concat());
        guard_passes(&bytes, "an unextended sparse header");
    }

    // TASK-422 (criterion 2): the budget holds at exactly its last byte, and the error past it
    // names the limit a pipe hit or says that the file grew.
    #[test]
    fn the_tar_guard_budget_ends_at_its_last_byte() {
        let bytes = tar_of(&[("a", b"x")]);
        let len = bytes.len() as u64;
        for pipe in [true, false] {
            let mut guard = TarGuard::new(&bytes[..], len, pipe);
            std::io::copy(&mut guard, &mut std::io::sink()).unwrap();
        }
        for (pipe, said) in [
            (true, "the piped OCI archive runs past"),
            (false, "the OCI archive grew while unpack read it"),
        ] {
            let mut guard = TarGuard::new(&bytes[..], len - 1, pipe);
            let err = std::io::copy(&mut guard, &mut std::io::sink()).unwrap_err();
            assert!(err.to_string().contains(said), "{err}");
        }
    }

    // TASK-422 (criterion 2): a regular file that reads past its length, as a /proc file does,
    // is a file that grew, not a pipe.
    #[test]
    fn read_archive_reads_a_file_past_its_length_as_one_that_grew() {
        let tmp = tempfile::tempdir().unwrap();
        let err = read_archive(
            Path::new("/proc/self/status"),
            spool_file(tmp.path()).unwrap(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("the OCI archive grew while unpack read it"),
            "{err:#}"
        );
    }

    // TASK-363 (F67): through a FIFO, whose budget is 16 GiB, a long name past META_MAX is
    // refused before tar holds it.
    #[test]
    fn read_archive_refuses_a_piped_long_name_over_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("img.tar");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let big = usize::try_from(META_MAX).unwrap() * 4;
        let mut data = raw_entry(
            tar::EntryType::GNULongName,
            "././@LongLink",
            big as u64,
            &vec![b'a'; big],
        );
        data.extend_from_slice(&tar_of(&[("index.json", b"{}")]));
        let writer = fifo.clone();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer)
                .and_then(|mut w| w.write_all(&data));
        });
        let err = read_archive(&fifo, spool_file(tmp.path()).unwrap()).unwrap_err();
        assert!(
            format!("{err:#}").contains("refusing a GNU long name"),
            "{err:#}"
        );
    }

    // TASK-351 (F55): a symlink adds its target to the path an entry resolves to in the image,
    // and records keep that path. The walk refuses a resolved path past MAX_IMAGE_PATH.
    #[test]
    fn a_walk_refuses_a_resolved_image_path_past_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let part = "y".repeat(255);
        let target = vec![part.as_str(); 16].join("/");
        std::os::unix::fs::symlink(&target, dest.join("s")).unwrap();
        let dest = std::fs::canonicalize(&dest).unwrap();
        // 4 KiB of link text and 61 KiB of entry path: each under the limit, past it together.
        let rel = format!("s/{}", vec![part.as_str(); 241].join("/"));
        assert!(rel.len() < MAX_IMAGE_PATH);
        let mut made = 0;
        let err = walk_in_root(&dest, Path::new(&rel), Walk::Make, None, &mut made).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("runs past {MAX_IMAGE_PATH} bytes")),
            "{err:#}"
        );
        // Without the link the same entry path resolves within the limit.
        let other = "z".repeat(255);
        let rel = vec![other.as_str(); 241].join("/");
        let mut made = 0;
        walk_in_root(&dest, Path::new(&rel), Walk::Make, None, &mut made).unwrap();
        assert_eq!(made, 241);
    }

    // TASK-352 (F56): an entry path far longer than any image holds is refused, and so is one
    // whose parents would make more than MAX_DIRS_PER_ENTRY directories.
    #[test]
    fn an_entry_path_too_long_or_too_deep_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let long = format!("{}/f", "d".repeat(MAX_IMAGE_PATH));
        let err = apply_layer(
            Cursor::new(&tar_of(&[(&long, b"x")])),
            &dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("its path runs past {MAX_IMAGE_PATH} bytes")),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);

        let deep = format!("{}f", "d/".repeat(MAX_DIRS_PER_ENTRY + 1));
        let err = apply_layer(
            Cursor::new(&tar_of(&[(&deep, b"x")])),
            &dest,
            &mut Applied::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:#}")
                .contains(&format!("makes more than {MAX_DIRS_PER_ENTRY} directories")),
            "{err:#}"
        );
        let ok = format!("{}f", "e/".repeat(MAX_DIRS_PER_ENTRY));
        apply_layer(
            Cursor::new(&tar_of(&[(&ok, b"x")])),
            &dest,
            &mut Applied::default(),
        )
        .unwrap();
    }

    // TASK-352 (F56): files, directories and links count across layers, the parent
    // directories an entry's path makes too.
    #[test]
    fn the_entries_an_image_makes_stop_at_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let near = |left: u64| Applied {
            made: MAX_IMAGE_ENTRIES - left,
            ..Applied::default()
        };
        // Three entries with room for two: refused before the layer changes anything.
        let three = tar_of(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let err = apply_layer(Cursor::new(&three), &dest, &mut near(2)).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("more than {MAX_IMAGE_ENTRIES} files")),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
        let mut applied = near(3);
        apply_layer(Cursor::new(&three), &dest, &mut applied).unwrap();
        assert_eq!(applied.made, MAX_IMAGE_ENTRIES);

        // One entry whose path makes three directories counts four.
        let nested = tar_of(&[("p/q/r/f", b"x")]);
        let err = apply_layer(Cursor::new(&nested), &dest, &mut near(3)).unwrap_err();
        assert!(format!("{err:#}").contains("files, directories"), "{err:#}");
        let fresh = tmp.path().join("fresh");
        std::fs::create_dir(&fresh).unwrap();
        apply_layer(Cursor::new(&nested), &fresh, &mut near(4)).unwrap();
    }

    // TASK-351 (F55): the setuid/setgid and directory-mode records hold at most
    // MAX_RECORD_BYTES of paths.
    #[test]
    fn the_records_kept_across_layers_stop_at_the_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out");
        std::fs::create_dir(&dest).unwrap();
        let near = |left: u64| Applied {
            recorded: MAX_RECORD_BYTES - left,
            ..Applied::default()
        };
        let setid = tar_with_modes(&[("bin", tar::EntryType::Regular, 0o4755)]);
        let err = apply_layer(Cursor::new(&setid), &dest, &mut near(3)).unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("run past {MAX_RECORD_BYTES} bytes")),
            "{err:#}"
        );
        apply_layer(Cursor::new(&setid), &dest, &mut near(4)).unwrap();
        let held = tar_with_modes(&[("dir", tar::EntryType::Directory, 0o555)]);
        let err = apply_layer(Cursor::new(&held), &dest, &mut near(3)).unwrap_err();
        assert!(
            format!("{err:#}").contains("restricted directory"),
            "{err:#}"
        );
        apply_layer(Cursor::new(&held), &dest, &mut near(4)).unwrap();
    }

    // TASK-573: `bytes` with whitespace after it, so it is still valid JSON and `len` long.
    fn padded(mut bytes: Vec<u8>, len: u64) -> Vec<u8> {
        bytes.resize(usize::try_from(len).unwrap(), b' ');
        bytes
    }

    // TASK-573: a manifest the index names is refused over MAX_JSON_BYTES, before it is read, and
    // the error names its digest and the limit. One of exactly MAX_JSON_BYTES still unpacks.
    #[test]
    fn a_manifest_over_the_json_limit_is_refused_before_it_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let image = test_image("amd64", "me");
        for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
            let manifest = padded(image.manifest.clone(), len);
            let index = serde_json::json!({ "manifests": [{ "digest": digest_of(&manifest) }] });
            let archive = oci_archive(
                tmp.path(),
                &index,
                &[&manifest, &image.config, &image.layer],
            );
            let dest = tmp.path().join(format!("out{len}"));
            let result = run(&archive, &dest);
            if !refused {
                result.unwrap();
                continue;
            }
            let err = format!("{:#}", result.unwrap_err());
            assert!(err.contains(&digest_of(&manifest)), "{err}");
            assert!(
                err.contains("over the limit of 4194304 bytes (4 MiB)"),
                "{err}"
            );
            assert!(!dest.exists(), "{err}");
        }
    }

    // TASK-573: with --platform, `manifest_for` refuses an oversized manifest, and an oversized
    // config it reads for a descriptor with no platform.
    #[test]
    fn manifest_for_refuses_a_manifest_or_config_over_the_json_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let amd64: Platform = "linux/amd64".parse().unwrap();
        let image = test_image("amd64", "me");
        let big_manifest = padded(image.manifest.clone(), MAX_JSON_BYTES + 1);
        let big_config = padded(image.config.clone(), MAX_JSON_BYTES + 1);
        let config_named = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": digest_of(&big_config) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest_of(&image.layer),
            }],
        }))
        .unwrap();
        // Each is a whole image apart from the one blob over the limit.
        let cases: [(&Vec<u8>, &Vec<u8>, &Vec<u8>); 2] = [
            (&big_manifest, &image.config, &big_manifest),
            (&config_named, &big_config, &big_config),
        ];
        for (manifest, config, too_big) in cases {
            let index = serde_json::json!({ "manifests": [{ "digest": digest_of(manifest) }] });
            let archive = oci_archive(tmp.path(), &index, &[manifest, config, &image.layer]);
            let err = run_for(&archive, &tmp.path().join("out"), Some(&amd64)).unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(&digest_of(too_big)), "{err}");
            assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
        }
    }

    // TASK-573: with a manifest.json, `images_in` refuses an oversized manifest that only the
    // index lists.
    #[test]
    fn images_in_refuses_a_manifest_over_the_json_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let ours = test_image("amd64", "us");
        let other = test_image("arm64", "them");
        let big_other = TestImage {
            manifest: padded(other.manifest.clone(), MAX_JSON_BYTES + 1),
            config: other.config.clone(),
            layer: other.layer.clone(),
        };
        let archive = docker_save(
            tmp.path(),
            &[&ours, &big_other],
            &serde_json::json!([loads(&ours)]),
            &[],
        );
        let err = format!("{:#}", run(&archive, &tmp.path().join("a")).unwrap_err());
        assert!(err.contains(&digest_of(&big_other.manifest)), "{err}");
        assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
    }

    // TASK-573: with a manifest.json, `docker_manifest_agrees` refuses an oversized config of the
    // image it applies.
    #[test]
    fn docker_manifest_agrees_refuses_a_config_over_the_json_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let ours = test_image("amd64", "us");
        let config = padded(ours.config.clone(), MAX_JSON_BYTES + 1);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "config": { "digest": digest_of(&config) },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest_of(&ours.layer),
            }],
        }))
        .unwrap();
        let big_config = TestImage {
            manifest,
            config,
            layer: ours.layer.clone(),
        };
        let archive = docker_save(
            tmp.path(),
            &[&big_config],
            &serde_json::json!([loads(&big_config)]),
            &[],
        );
        let err = format!("{:#}", run(&archive, &tmp.path().join("b")).unwrap_err());
        assert!(err.contains(&digest_of(&big_config.config)), "{err}");
        assert!(err.contains("over the limit of 4194304 bytes"), "{err}");
    }

    // TASK-573: an archive of `image` with `index_json` and, if given, `manifest_json` as they are.
    fn archive_with_json_files(
        dir: &Path,
        index_json: &[u8],
        manifest_json: Option<&[u8]>,
        image: &TestImage,
    ) -> PathBuf {
        let mut entries: Vec<(String, &[u8])> = vec![("index.json".into(), index_json)];
        if let Some(m) = manifest_json {
            entries.push(("manifest.json".into(), m));
        }
        for blob in [&image.manifest, &image.config, &image.layer] {
            entries.push((blob_path(blob), blob));
        }
        let refs: Vec<(&str, &[u8])> = entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let path = dir.join("json.tar");
        std::fs::write(&path, tar_of(&refs)).unwrap();
        path
    }

    // TASK-573: index.json is refused over MAX_JSON_BYTES, naming the entry and the limit, and one
    // of exactly MAX_JSON_BYTES still unpacks.
    #[test]
    fn an_index_json_over_the_json_limit_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let image = test_image("amd64", "me");
        let index = serde_json::to_vec(
            &serde_json::json!({ "manifests": [{ "digest": digest_of(&image.manifest) }] }),
        )
        .unwrap();
        for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
            let archive =
                archive_with_json_files(tmp.path(), &padded(index.clone(), len), None, &image);
            let result = run(&archive, &tmp.path().join(format!("out{len}")));
            if !refused {
                result.unwrap();
                continue;
            }
            let err = format!("{:#}", result.unwrap_err());
            assert!(
                err.contains(
                    "OCI archive entry \"index.json\" is larger than 4194304 bytes (4 MiB)"
                ),
                "{err}"
            );
        }
    }

    // TASK-573: docker save's manifest.json is refused over MAX_JSON_BYTES, naming the entry and the
    // limit, and one of exactly MAX_JSON_BYTES still unpacks.
    #[test]
    fn a_manifest_json_over_the_json_limit_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let image = test_image("amd64", "me");
        let index = serde_json::to_vec(
            &serde_json::json!({ "manifests": [{ "digest": digest_of(&image.manifest) }] }),
        )
        .unwrap();
        let loaded = serde_json::to_vec(&serde_json::json!([loads(&image)])).unwrap();
        for (len, refused) in [(MAX_JSON_BYTES, false), (MAX_JSON_BYTES + 1, true)] {
            let loaded = padded(loaded.clone(), len);
            let archive = archive_with_json_files(tmp.path(), &index, Some(&loaded), &image);
            let result = run(&archive, &tmp.path().join(format!("out{len}")));
            if !refused {
                result.unwrap();
                continue;
            }
            let err = format!("{:#}", result.unwrap_err());
            assert!(
                err.contains(
                    "OCI archive entry \"manifest.json\" is larger than 4194304 bytes (4 MiB)"
                ),
                "{err}"
            );
        }
    }
}
