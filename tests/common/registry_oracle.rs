//! What the registry parsers must give: the same functions over a whole `serde_json::Value`, as they were
//! up to 2.9.1. `tests/registry_parse.rs` and the fuzz target `registry_parse` compare the two.

use anyhow::{bail, Context, Result};
use scratchsmith::registry::{self, ManifestKind};
use serde_json::Value;

fn is_multi_arch(media_type: &str) -> bool {
    media_type.contains("index") || media_type.contains("manifest.list")
}

fn manifest_kind(raw: &[u8]) -> Result<ManifestKind> {
    let manifest: Value = serde_json::from_slice(raw).context("parsing the manifest")?;
    let Some(fields) = manifest.as_object() else {
        bail!("the manifest is not a JSON object");
    };
    let is_index = match fields.get("mediaType").and_then(|v| v.as_str()) {
        Some(media_type) => is_multi_arch(media_type),
        None => fields.get("manifests").is_some_and(Value::is_array),
    };
    Ok(if is_index {
        ManifestKind::Index
    } else {
        ManifestKind::Image
    })
}

fn child_manifest(raw: &[u8], source: &str) -> Result<(String, String)> {
    let manifest: Value = serde_json::from_slice(raw)
        .with_context(|| format!("parsing the manifest for {source}"))?;
    let media_type = manifest
        .get("mediaType")
        .and_then(|v| v.as_str())
        .unwrap_or("application/vnd.oci.image.manifest.v1+json")
        .to_string();
    if is_multi_arch(&media_type) {
        bail!(
            "source {source} is itself a multi-arch index ({}); pass the single-arch images, \
             not an index",
            registry::shown(&media_type)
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

fn child_config(bytes: &[u8], source: &str) -> Result<(String, String, Option<String>)> {
    let config: Value = serde_json::from_slice(bytes)
        .with_context(|| format!("parsing the config for {source}"))?;
    let text = |name| config.get(name).and_then(Value::as_str).map(str::to_string);
    let architecture = text("architecture")
        .with_context(|| format!("the config for {source} has no architecture"))?;
    let os = text("os").with_context(|| format!("the config for {source} has no os"))?;
    Ok((architecture, os, text("variant")))
}

fn same<T: PartialEq + std::fmt::Debug>(now: Result<T>, before: Result<T>, json: &[u8]) -> usize {
    let text = |e: anyhow::Error| format!("{e:#}");
    let (now, before) = (now.map_err(text), before.map_err(text));
    assert_eq!(now, before, "{}", String::from_utf8_lossy(json));
    usize::from(now.is_ok())
}

/// Panics unless the three parsers give the value or the error text of the functions above. Returns
/// how many of the three accept `json`.
pub fn compare(json: &[u8]) -> usize {
    use registry::{parse_child_config, parse_child_manifest};
    same(registry::manifest_kind(json), manifest_kind(json), json)
        + same(
            parse_child_manifest(json, "src"),
            child_manifest(json, "src"),
            json,
        )
        + same(
            parse_child_config(json, "src"),
            child_config(json, "src"),
            json,
        )
}
