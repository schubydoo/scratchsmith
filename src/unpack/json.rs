//! Image JSON, refused where Go's encoding/json reads a key another way than `serde_json` does.

use super::limits::{shown, SHOWN_MAX};
use anyhow::{bail, Result};

// Which document `checked_json` reads, for the keys it holds to Go's reading.
#[derive(Clone, Copy)]
pub(super) enum Doc {
    // An index.json, or a manifest blob, which is an image manifest or an image index.
    Manifest,
    // An image config.
    Config,
    // A `docker save` manifest.json.
    DockerManifest,
}

// The keys `unpack` reads at the top of an index or image manifest, in each descriptor, in a
// descriptor's platform, at the top of an image config, in the config's `rootfs`, and in a
// manifest.json item.
const MANIFEST_KEYS: &[&str] = &["mediaType", "manifests", "layers", "config"];
const DESCRIPTOR_KEYS: &[&str] = &["mediaType", "digest", "platform", "annotations"];
const PLATFORM_KEYS: &[&str] = &["os", "architecture", "variant"];
const CONFIG_KEYS: &[&str] = &["os", "architecture", "variant", "rootfs"];
const ROOTFS_KEYS: &[&str] = &["diff_ids"];
const DOCKER_ITEM_KEYS: &[&str] = &["Config", "Layers"];

// Parse image JSON, refusing an object, at a place `unpack` reads, that repeats a key or spells
// a key it reads in another case. Go's encoding/json, which Docker, containerd and skopeo use,
// matches a field name in any case, so `{"layers":[a],"Layers":[b]}` names layer b to them and
// layer a to serde_json. Objects `unpack` never reads, such as labels, may hold any keys. So may
// `annotations`, which it does read: Go puts them in a map, which matches case exactly and keeps the
// last of a repeated key, as serde_json does.
pub(super) fn checked_json(bytes: &[u8], doc: Doc) -> Result<serde_json::Value> {
    #[cfg(test)]
    if matches!(doc, Doc::Config) {
        CONFIG_PARSES.set(CONFIG_PARSES.get() + 1);
    }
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
        (Doc::Config, RawJson::Object(top)) => {
            keys_read_one_way(top, CONFIG_KEYS)?;
            for (key, rootfs) in top {
                if let ("rootfs", RawJson::Object(rootfs)) = (key.as_str(), rootfs) {
                    keys_read_one_way(rootfs, ROOTFS_KEYS)?;
                }
            }
        }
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

// How many image configs `checked_json` has parsed, for a test.
#[cfg(test)]
thread_local!(pub(super) static CONFIG_PARSES: std::cell::Cell<usize> =
    const { std::cell::Cell::new(0) });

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

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
