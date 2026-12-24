//! The images an archive names: the one to apply (the first, or the one for `--platform`), and the
//! check that manifest.json and index.json name the same image.

use super::archive::clean_archive_name;
use super::blobs::{blob, Blobs};
use super::json::{checked_json, Doc};
use super::limits::{shown, SHOWN_MAX};
use crate::platform::Platform;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

// The image to apply.
pub(super) struct Selected {
    pub(super) manifest: serde_json::Value,
    // The platform that its index descriptor names, or for `--platform` its config when it names none.
    listed_as: Option<HostPlatform>,
    pub(super) warnings: Vec<String>,
}

// The image manifest to apply: the one for `platform`, or the index's first with none given, and
// any warnings.
pub(super) fn select_manifest(
    blobs: &Blobs,
    index: &serde_json::Value,
    platform: Option<&Platform>,
) -> Result<Selected> {
    one_image_per_name(index)?;
    let mut warnings = Vec::new();
    if let Some(platform) = platform {
        let (_, manifest, image) = manifest_for(blobs, index, platform)?;
        return Ok(Selected {
            manifest,
            listed_as: Some(HostPlatform {
                os: image.os,
                architecture: image.architecture,
            }),
            warnings,
        });
    }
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
    let manifest = checked_json(&blob(blobs, manifest_digest)?, Doc::Manifest)
        .context("parsing image manifest")?;
    let label = |key: &str| index["manifests"][0]["platform"][key].as_str();
    Ok(Selected {
        manifest,
        listed_as: label("architecture").map(|architecture| HostPlatform {
            os: label("os").unwrap_or_default().to_owned(),
            architecture: architecture.to_owned(),
        }),
        warnings,
    })
}

// Refuse an index.json that gives one name to two images. `docker load` with the containerd image
// store keeps the last of them under that name, whatever platform each entry gives. It takes the
// name from the first of these annotations that is not empty. `docker save app app` lists one image
// twice, which is fine.
fn one_image_per_name(index: &serde_json::Value) -> Result<()> {
    let mut named = HashMap::new();
    for descriptor in index["manifests"].as_array().into_iter().flatten() {
        let name = [
            "io.containerd.image.name",
            "org.opencontainers.image.ref.name",
        ]
        .iter()
        .filter_map(|key| descriptor["annotations"][key].as_str())
        .find(|name| !name.is_empty());
        let Some(name) = name else { continue };
        let digest = descriptor["digest"].as_str().unwrap_or_default();
        let first = *named.entry(name).or_insert(digest);
        if first != digest {
            bail!(
                "index.json gives the name {} to two images, {} and {}; refusing, as docker load \
                 keeps only the last one under that name",
                shown(name, SHOWN_MAX),
                shown(first, SHOWN_MAX),
                shown(digest, SHOWN_MAX)
            );
        }
    }
    Ok(())
}

// An image that `--platform` matches: its digest, its manifest, and its platform as Docker reads
// it, so an arm64 image with no variant counts as v8 (`platform::normalized`).
type Match = (String, serde_json::Value, crate::platform::Normalized);

// The image manifest for `platform` among the index's manifests, and one level down in an image
// index that one of them names, as skopeo writes a multi-arch image. A descriptor's own
// `platform` decides when it has one, as `pack --oci-archive` writes it, and the image config's
// `os`, `architecture` and `variant` otherwise, which is all an archive from 2.3.0 or earlier has.
// Exactly one image must match. `docker save` lists each platform of an image and holds only those
// on the host, so an absent image is skipped when its descriptor names another platform.
fn manifest_for(blobs: &Blobs, index: &serde_json::Value, platform: &Platform) -> Result<Match> {
    let mut level: Vec<serde_json::Value> = index["manifests"]
        .as_array()
        .context("index.json has no manifest descriptor")?
        .clone();
    // Each platform seen, as archive text, for the message when none matches, with Docker's
    // reading when that differs. The set keeps a hostile index of many labels linear; the Vec
    // keeps the archive's order.
    let mut seen: Vec<(String, Option<String>)> = Vec::new();
    let mut seen_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut found: Vec<Match> = Vec::new();
    let wanted = platform.wanted();
    let mut skipped = false;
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
            // Before `handled`, because a later entry can give the same digest the asked platform.
            if !blobs.contains_key(digest)
                && is_for_another(blobs, &level, descriptor, digest, platform, &wanted)?
            {
                skipped = true;
                continue;
            }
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
            let (os, arch, variant) = platform_parts(blobs, descriptor, &manifest)?;
            let label = [&os, &arch, &variant]
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("/");
            // No OS reads as an empty one, which Docker reads as linux, as `HostPlatform` does.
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
        1 => Ok(found.remove(0)),
        0 if seen.is_empty() && skipped => {
            bail!(
                "the archive holds no image for {platform}: its index lists other platforms, whose \
                 images the archive does not hold"
            )
        }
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
        _ => bail!(several_match(platform, &found)),
    }
}

// Whether the descriptor of an absent image gives a platform, and another one than `platform`. An
// error when it gives `platform`, since the archive then lacks the image asked for. `level` is the
// list that names the image.
fn is_for_another(
    blobs: &Blobs,
    level: &[serde_json::Value],
    descriptor: &serde_json::Value,
    digest: &str,
    platform: &Platform,
    wanted: &crate::platform::Wanted,
) -> Result<bool> {
    let read_as = |descriptor: &serde_json::Value| {
        let field = |key: &str| descriptor["platform"][key].as_str();
        let os = field("os").unwrap_or_default();
        Some(crate::platform::normalized(
            os,
            field("architecture")?,
            field("variant"),
        ))
    };
    let Some(image) = read_as(descriptor) else {
        return Ok(false);
    };
    if !wanted.matches(&image) {
        return Ok(true);
    }
    // A flag with no variant matches each one, so name the variants that the archive does hold.
    let held = |d: &&serde_json::Value| {
        let digest = d["digest"].as_str().and_then(|d| strip_sha256(d).ok());
        digest.is_some_and(|digest| blobs.contains_key(digest))
    };
    let others: BTreeSet<String> = level
        .iter()
        .filter(held)
        .filter_map(read_as)
        .filter(|other| wanted.matches(other) && other.variant != image.variant)
        .filter(|other| other.variant.is_some())
        .map(|other| shown(other, SHOWN_MAX))
        .collect();
    let hint = if others.is_empty() {
        String::new()
    } else {
        let others = first_few(others.into_iter());
        format!(". It holds {others}. Give the variant too")
    };
    bail!(
        "the archive's index lists a {} image, which matches {platform}, but the archive does not \
         hold it: archive is missing blob sha256:{}{hint}",
        shown(image, SHOWN_MAX),
        shown(digest, SHOWN_MAX)
    );
}

// An image's `os`, `architecture` and `variant`: its descriptor's `platform`, or without one, its
// config's.
fn platform_parts(
    blobs: &Blobs,
    descriptor: &serde_json::Value,
    manifest: &serde_json::Value,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    if let Some(p) = descriptor["platform"].as_object() {
        let field = |key: &str| p.get(key).and_then(|v| v.as_str()).map(str::to_owned);
        return Ok((field("os"), field("architecture"), field("variant")));
    }
    let config_digest = strip_sha256(
        manifest["config"]["digest"]
            .as_str()
            .context("image manifest has no config descriptor")?,
    )?;
    let config =
        checked_json(&blob(blobs, config_digest)?, Doc::Config).context("parsing image config")?;
    let field = |key: &str| config[key].as_str().map(str::to_owned);
    Ok((field("os"), field("architecture"), field("variant")))
}

// The error for a `platform` that more than one image matches.
fn several_match(platform: &Platform, found: &[Match]) -> String {
    let n = found.len();
    let digests = first_few(found.iter().map(|(digest, ..)| format!("sha256:{digest}")));
    // The variant tells them apart only when they name different ones. Otherwise they
    // are one platform, under its name or an alias.
    let first = &found[0].2.variant;
    if found.iter().any(|(.., image)| image.variant != *first) {
        // Each match as Docker reads it, so they see which variant to give.
        let read_as = first_few(found.iter().map(|(.., image)| shown(image, SHOWN_MAX)));
        return format!(
            "{n} images in the archive match {platform}: {digests}, read as {read_as}. \
             Give the variant too, or unpack an archive of one image"
        );
    }
    format!(
        "{n} images in the archive match {platform}: {digests}. Docker reads them as \
         one platform, so unpack an archive of one image"
    )
}

// `docker load` can read a manifest.json in place of index.json: always with the classic image
// store, and with the containerd one unless the archive has an `oci-layout` that gives a version.
// Refuse one that lists an image index.json does not, or another image for the platform `unpack`
// applies, because Docker then runs that one without a word. `docker save` of a multi-platform image
// lists only the one for its host, so an image for another platform is fine, with the warning that
// this returns.
pub(super) fn docker_manifest_agrees(
    blobs: &Blobs,
    index: &serde_json::Value,
    selected: &Selected,
    docker_manifest: &[u8],
) -> Result<Option<String>> {
    let items =
        checked_json(docker_manifest, Doc::DockerManifest).context("parsing manifest.json")?;
    let items = items
        .as_array()
        .context("manifest.json is not a list of images")?;
    let images = images_in(blobs, index)?;
    let applied = image_in(&selected.manifest)?;
    // The platform as `docker load` reads it: from the image's own config, never from an
    // index descriptor, which it does not read beside a manifest.json.
    let config_platform = |image: &Image| -> Result<Option<HostPlatform>> {
        if !blobs.contains_key(&image.config) {
            return Ok(None);
        }
        #[cfg(test)]
        CONFIG_READS.set(CONFIG_READS.get() + 1);
        let config = checked_json(&blob(blobs, &image.config)?, Doc::Config)
            .context("parsing image config")?;
        let part = |key: &str| config[key].as_str().unwrap_or_default().to_owned();
        Ok(Some(HostPlatform {
            os: part("os"),
            architecture: part("architecture"),
        }))
    };
    let applied_platform = config_platform(&applied)?;
    // The configs found to be for another host. Many items can name one config, which can hold
    // 4 MiB, so read each once (TASK-807).
    let mut elsewhere = HashSet::new();
    let mut others = Vec::new();
    let mut lists_applied = false;
    for item in items {
        let path = |value: &serde_json::Value| -> Result<String> {
            let stored = value
                .as_str()
                .context("a manifest.json item names a file without a string")?;
            clean_archive_name(stored.as_bytes())
                .and_then(|p| String::from_utf8(p).ok())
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
            lists_applied = true;
            continue;
        }
        if !images.contains(&image) {
            bail!(
                "manifest.json, which docker load reads, lists an image (config sha256:{}) that \
                 index.json does not; refusing, as the two name different images",
                shown(&image.config, SHOWN_MAX)
            );
        }
        if elsewhere.contains(&image.config) {
            continue;
        }
        // A config that the archive lacks could name any platform, so it counts as this one. The
        // applied image's descriptor can name another platform than its config, and the user takes
        // the image to be for that one, so either counts.
        let same = match (config_platform(&image)?, &applied_platform) {
            (Some(theirs), Some(ours)) => {
                theirs.runs_as(ours)
                    || selected
                        .listed_as
                        .as_ref()
                        .is_some_and(|label| theirs.runs_as(label))
            }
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
        others.push(format!("sha256:{}", image.config));
        elsewhere.insert(image.config);
    }
    Ok((!others.is_empty()).then(|| {
        format!(
            "docker load can load another image than the one unpack applied: {} it, manifest.json \
             names config {}, for another platform",
            if lists_applied {
                "beside"
            } else {
                "in place of"
            },
            first_few(others.into_iter())
        )
    }))
}

// How many configs `docker_manifest_agrees` has read, for a test.
#[cfg(test)]
thread_local!(static CONFIG_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// The `os` and `architecture` of an image config or an index descriptor. The variant does not
// matter here: one host runs every variant of its arch up to its own.
struct HostPlatform {
    os: String,
    architecture: String,
}

impl HostPlatform {
    // The OS and arch as Docker compares them (`platform::normalized`, which reads no OS as
    // the host's, linux, as `docker load` and `manifest_for` do).
    fn normalized(&self) -> (String, String) {
        let p = crate::platform::normalized(&self.os, &self.architecture, None);
        (p.os, p.architecture)
    }

    // Whether one host could run both this and `other`, as Docker reads them. containerd's
    // `platforms.Only` lets a host run each lower variant of its own arch, and 386 on amd64
    // and arm on arm64, so any two variants of one arch, or of those pairs, share a host.
    fn runs_as(&self, other: &HostPlatform) -> bool {
        let family = |p: &HostPlatform| {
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
        let _ = write!(text, " and {more} more");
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

pub(super) fn strip_sha256(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .with_context(|| format!("digest is not sha256: {}", shown(digest, SHOWN_MAX)))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
