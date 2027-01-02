//! Docker's form of an SBOM, as `BuildKit` pushes it: an image index that lists an attestation manifest
//! beside the image. `one_image_index` reads such an index for `index` and `verify`. The functions that build one
//! give the bytes of `BuildKit` for the same input, apart from the subject's name, the two SPDX fields that
//! `reproducible_spdx` replaces, and `MARK`.

use super::pull::Blob;
use crate::image::{hex, OCI_INDEX, OCI_MANIFEST};
use crate::platform::Platform;
use crate::unpack::{checked_json, go_fold_eq, Doc, MAX_JSON_BYTES};
use anyhow::{Context, Result};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::{self, Write};

const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

const REFERENCE_TYPE: &str = "vnd.docker.reference.type";
const REFERENCE_DIGEST: &str = "vnd.docker.reference.digest";
const ATTESTATION: &str = "attestation-manifest";
// The platform of an attestation manifest, so that no runtime picks it.
const UNKNOWN: &str = "unknown";

// Far above what buildx writes, which is one attestation manifest in an index of about 1 KiB.
const MAX_INDEX_BYTES: usize = 64 << 10;
const MAX_ATTESTATIONS: usize = 16;

/// An image index that lists one image and its attestation manifests. Public for the
/// `registry_parse` fuzz target.
#[derive(Debug, PartialEq, Eq)]
pub struct OneImage {
    /// The media type of the index.
    pub media_type: &'static str,
    /// The image's `sha256:` digest.
    pub image: String,
    /// At least one, in the order of the index.
    pub attestations: Vec<Attestation>,
    /// The index has the mark of `pack --push-docker-sbom`. Anyone can write it, so it proves nothing.
    pub marked: bool,
}

/// The checked fields of an attestation manifest's descriptor, and nothing else of it.
#[derive(Debug, PartialEq, Eq)]
pub struct Attestation {
    /// That of an OCI or a Docker image manifest.
    pub media_type: &'static str,
    /// `sha256:` and 64 lowercase hex digits.
    pub digest: String,
    /// At most 4 MiB.
    pub size: u64,
}

/// Read an index that lists exactly one image, and beside it only attestation manifests that name
/// that image's digest. `None` for everything else, also for such an index with no attestation
/// manifest or with more than a limit allows. The index is untrusted.
#[must_use]
pub fn one_image_index(raw: &[u8]) -> Option<OneImage> {
    // Before the parse, which keeps the whole JSON.
    if raw.len() > MAX_INDEX_BYTES {
        return None;
    }
    // From a key that Go takes in another way, Docker could read another image. `checked_json` keeps too
    // few annotations, so the text is parsed again.
    checked_json(raw, Doc::Manifest).ok()?;
    let index: Value = serde_json::from_slice(raw).ok()?;
    // `unpack` does not read these, nor a size, so `checked_json` takes the key in any case.
    if in_another_case(&index, "annotations") {
        return None;
    }
    let media_type = one_of(&index, &[OCI_INDEX, DOCKER_INDEX])?;
    let (attestations, images): (Vec<&Value>, Vec<&Value>) = index["manifests"]
        .as_array()?
        .iter()
        .partition(|entry| entry["annotations"][REFERENCE_TYPE] == ATTESTATION);
    let [image] = images[..] else {
        return None;
    };
    if attestations.is_empty() || attestations.len() > MAX_ATTESTATIONS {
        return None;
    }
    let platform = |entry: &Value, key| entry["platform"][key].as_str().map(str::to_owned);
    // Without a platform, or with an unknown one, it is an artifact and no image.
    for key in ["os", "architecture"] {
        platform(image, key).filter(|value| value != UNKNOWN)?;
    }
    let image = descriptor(image)?.digest;
    let mut seen = HashSet::from([image.clone()]);
    let attestations = attestations
        .into_iter()
        .map(|entry| {
            let unknown = ["os", "architecture"]
                .iter()
                .all(|key| platform(entry, key).as_deref() == Some(UNKNOWN));
            let ours = entry["annotations"][REFERENCE_DIGEST] == *image;
            descriptor(entry).filter(|new| unknown && ours && seen.insert(new.digest.clone()))
        })
        .collect::<Option<_>>()?;
    Some(OneImage {
        media_type,
        image,
        attestations,
        marked: index["annotations"][MARK] == MARKED,
    })
}

fn descriptor(entry: &Value) -> Option<Attestation> {
    let media_type = one_of(entry, &[OCI_MANIFEST, DOCKER_MANIFEST])?;
    if in_another_case(entry, "size") {
        return None;
    }
    let blob = Blob::of(entry, MAX_JSON_BYTES).ok()?;
    Some(Attestation {
        media_type,
        digest: blob.digest(),
        size: blob.size,
    })
}

// Whether Go would take another key of `object` for `field`.
fn in_another_case(object: &Value, field: &str) -> bool {
    let mut keys = object.as_object().into_iter().flat_map(|o| o.keys());
    keys.any(|key| key != field && go_fold_eq(key, field))
}

fn one_of(value: &Value, media_types: &[&'static str]) -> Option<&'static str> {
    let media_type = value["mediaType"].as_str()?;
    media_types
        .iter()
        .copied()
        .find(|known| *known == media_type)
}

impl Attestation {
    /// The entry for an index that lists `image`, the digest that this manifest is about.
    pub(super) fn entry(&self, image: &str) -> Value {
        serde_json::json!({
            "mediaType": self.media_type,
            "digest": self.digest,
            "size": self.size,
            "annotations": { REFERENCE_DIGEST: image, REFERENCE_TYPE: ATTESTATION },
            "platform": { "architecture": UNKNOWN, "os": UNKNOWN },
        })
    }
}

/// On an index that scratchsmith made for a packed image. `index` never copies it, because
/// `index --sign` attests no SBOM.
pub(super) const MARK: &str = "io.github.schubydoo.scratchsmith.docker-sbom";
const MARKED: &str = "1";

const SPDX: &str = "https://spdx.dev/Document";

/// The config blob of an attestation manifest.
pub(super) const EMPTY_CONFIG: &[u8] = b"{}";

/// syft's SPDX document `sbom`, with the same bytes from each run. syft writes the time and a random
/// UUID into two fields. The time becomes that of the image's history, and the UUID the SHA-256 of the
/// rest.
///
/// # Errors
///
/// Fails when `sbom` is not JSON, or has not both fields.
pub(super) fn reproducible_spdx(sbom: &[u8]) -> Result<Ordered> {
    let mut document: Ordered =
        serde_json::from_slice(sbom).context("parsing the SPDX document of syft")?;
    document.set(&["creationInfo", "created"], "1970-01-01T00:00:00Z")?;
    document.set(&["documentNamespace"], "")?;
    let rest = hex(Sha256::digest(serde_json::to_vec(&document)?));
    let namespace = format!("https://github.com/schubydoo/scratchsmith/spdx/{rest}");
    document.set(&["documentNamespace"], &namespace)?;
    Ok(document)
}

/// What a push in Docker's form sends beside the image.
pub(super) struct DockerForm {
    /// A blob, as `EMPTY_CONFIG`.
    pub(super) statement: Vec<u8>,
    pub(super) attestation: Vec<u8>,
    pub(super) index: Vec<u8>,
}

/// Docker's form of the SBOM `sbom` for the image with the manifest `image`.
///
/// # Errors
///
/// Fails when a part of it cannot be written as JSON.
pub(super) fn docker_form(sbom: &Ordered, image: &[u8], platform: &Platform) -> Result<DockerForm> {
    let image = Descriptor::of(OCI_MANIFEST, image);
    let statement = statement(sbom, &image)?;
    let attestation = attestation_manifest(&statement, &image)?;
    let index = index(&image, platform, &attestation)?;
    Ok(DockerForm {
        statement,
        attestation,
        index,
    })
}

/// The in-toto statement that the SPDX document `predicate` is about `image`.
///
/// # Errors
///
/// Fails when the digest of `image` is not a `sha256:` one.
fn statement(predicate: &Ordered, image: &Descriptor) -> Result<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Statement<'a> {
        #[serde(rename = "_type")]
        kind: &'static str,
        #[serde(rename = "predicateType")]
        predicate_type: &'static str,
        subject: [Subject<'a>; 1],
        predicate: &'a Ordered,
    }
    #[derive(serde::Serialize)]
    struct Subject<'a> {
        name: &'static str,
        digest: BTreeMap<&'static str, &'a str>,
    }
    let sha256 = image
        .digest
        .strip_prefix("sha256:")
        .context("the image has no sha256 digest")?;
    let json = serde_json::to_string(&Statement {
        kind: "https://in-toto.io/Statement/v1",
        predicate_type: SPDX,
        subject: [Subject {
            // BuildKit's docs allow it. A name with the tag in it would give each tag another digest.
            name: "_",
            digest: BTreeMap::from([("sha256", sha256)]),
        }],
        predicate,
    })?;
    // As Go's encoding/json. Outside a string, JSON has none of these characters.
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if matches!(c, '&' | '<' | '>' | '\u{2028}' | '\u{2029}') {
            write!(escaped, "\\u{:04x}", u32::from(c))?;
        } else {
            escaped.push(c);
        }
    }
    Ok(escaped.into_bytes())
}

/// The attestation manifest that attaches `statement` to `image`.
///
/// # Errors
///
/// Fails when the manifest cannot be written as JSON.
fn attestation_manifest(statement: &[u8], image: &Descriptor) -> Result<Vec<u8>> {
    let mut config = Descriptor::of("application/vnd.oci.empty.v1+json", EMPTY_CONFIG);
    config.data = Some("e30=");
    let mut layer = Descriptor::of("application/vnd.in-toto+json", statement);
    layer.annotations = BTreeMap::from([("in-toto.io/predicate-type", SPDX)]);
    to_json(&Manifest {
        schema_version: 2,
        media_type: OCI_MANIFEST,
        artifact_type: Some("application/vnd.docker.attestation.manifest.v1+json"),
        config: Some(&config),
        layers: Some([&layer]),
        manifests: None,
        subject: Some(image),
        annotations: BTreeMap::new(),
    })
}

/// The index of `image`, which is for `platform`, and its `attestation` manifest, with the mark.
///
/// # Errors
///
/// Fails when the index cannot be written as JSON.
fn index(image: &Descriptor, platform: &Platform, attestation: &[u8]) -> Result<Vec<u8>> {
    let mut listed = image.clone();
    listed.platform = Some(ListedPlatform {
        architecture: &platform.architecture,
        os: &platform.os,
        variant: platform.variant.as_deref(),
    });
    let mut attestation = Descriptor::of(OCI_MANIFEST, attestation);
    attestation.annotations = BTreeMap::from([
        (REFERENCE_DIGEST, image.digest.as_str()),
        (REFERENCE_TYPE, ATTESTATION),
    ]);
    attestation.platform = Some(ListedPlatform {
        architecture: UNKNOWN,
        os: UNKNOWN,
        variant: None,
    });
    to_json(&Manifest {
        schema_version: 2,
        media_type: OCI_INDEX,
        artifact_type: None,
        config: None,
        layers: None,
        manifests: Some([&listed, &attestation]),
        subject: None,
        annotations: BTreeMap::from([(MARK, MARKED)]),
    })
}

// BuildKit indents its manifests too.
fn to_json(manifest: &Manifest) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(manifest).context("writing the manifest of the SBOM")
}

// The fields of an image manifest and of an index, and below those of a descriptor, in the order in
// which Go writes them. oci-client's types know no `data`.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest<'a> {
    schema_version: u8,
    media_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<&'a Descriptor<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    layers: Option<[&'a Descriptor<'a>; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifests: Option<[&'a Descriptor<'a>; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a Descriptor<'a>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<&'a str, &'a str>,
}

/// What names a blob or a manifest.
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor<'a> {
    media_type: &'static str,
    digest: String,
    size: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<&'a str, &'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<ListedPlatform<'a>>,
}

#[derive(Clone, serde::Serialize)]
struct ListedPlatform<'a> {
    architecture: &'a str,
    os: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant: Option<&'a str>,
}

impl Descriptor<'_> {
    fn of(media_type: &'static str, bytes: &[u8]) -> Self {
        Descriptor {
            media_type,
            digest: format!("sha256:{}", hex(Sha256::digest(bytes))),
            size: bytes.len(),
            annotations: BTreeMap::new(),
            data: None,
            platform: None,
        }
    }
}

/// JSON whose objects keep the order of their keys, which a `Value` sorts.
pub(super) enum Ordered {
    Object(Vec<(String, Ordered)>),
    Array(Vec<Ordered>),
    Scalar(Value),
}

impl Ordered {
    // Replace the text at `path`, which must be there.
    fn set(&mut self, path: &[&str], text: &str) -> Result<()> {
        let mut at = self;
        for name in path {
            let Ordered::Object(fields) = at else {
                anyhow::bail!("the SPDX document of syft has no {}", path.join("."));
            };
            at = fields
                .iter_mut()
                .find_map(|(key, value)| (key == name).then_some(value))
                .with_context(|| format!("the SPDX document of syft has no {}", path.join(".")))?;
        }
        *at = Ordered::Scalar(text.into());
        Ok(())
    }
}

impl Serialize for Ordered {
    fn serialize<S: Serializer>(&self, json: S) -> Result<S::Ok, S::Error> {
        match self {
            Ordered::Object(fields) => json.collect_map(fields.iter().map(|(k, v)| (k, v))),
            Ordered::Array(items) => json.collect_seq(items),
            Ordered::Scalar(value) => value.serialize(json),
        }
    }
}

impl<'de> Deserialize<'de> for Ordered {
    fn deserialize<D: Deserializer<'de>>(json: D) -> Result<Self, D::Error> {
        struct OrderedVisitor;
        impl<'de> Visitor<'de> for OrderedVisitor {
            type Value = Ordered;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }

            fn visit_unit<E>(self) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(Value::Null))
            }

            fn visit_bool<E>(self, value: bool) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(value.into()))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(value.into()))
            }

            fn visit_str<E>(self, value: &str) -> Result<Ordered, E> {
                Ok(Ordered::Scalar(value.into()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Ordered, A::Error> {
                let mut list = Vec::new();
                while let Some(item) = items.next_element()? {
                    list.push(item);
                }
                Ok(Ordered::Array(list))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Ordered, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = entries.next_entry()? {
                    fields.push(field);
                }
                Ok(Ordered::Object(fields))
            }
        }
        json.deserialize_any(OrderedVisitor)
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
