//! The image configs that `unpack` reads. Many manifests can name one config, which can hold 4 MiB,
//! so the platform of each comes from one parse (TASK-849). `diff_ids` can need a second parse, of the
//! config of the image to apply only.

use super::blobs::{blob, Blobs};
use super::json::{checked_json, Doc};
use anyhow::{Context, Result};
use std::collections::HashMap;

// An image's `os`, `architecture` and `variant` as its config or its descriptor writes them.
#[derive(Clone)]
pub(super) struct Parts {
    pub(super) os: Option<String>,
    pub(super) architecture: Option<String>,
    pub(super) variant: Option<String>,
}

impl Parts {
    // The platform as Docker reads it, or `None` with no architecture. No OS reads as an empty one,
    // which Docker reads as linux, as `HostPlatform` does.
    pub(super) fn read_as(&self) -> Option<crate::platform::Normalized> {
        self.architecture.as_deref().map(|arch| {
            crate::platform::normalized(
                self.os.as_deref().unwrap_or_default(),
                arch,
                self.variant.as_deref(),
            )
        })
    }
}

// What the parsed configs said. An archive can hold any number of configs, so this keeps only the
// platform of each, and the diff IDs of one.
pub(super) struct Configs<'a> {
    blobs: &'a Blobs,
    platforms: HashMap<String, Parts>,
    // The digest and the `rootfs.diff_ids` of the last config that a caller asked to keep at its
    // first parse.
    kept: Option<(String, serde_json::Value)>,
}

impl<'a> Configs<'a> {
    pub(super) fn new(blobs: &'a Blobs) -> Self {
        Configs {
            blobs,
            platforms: HashMap::new(),
            kept: None,
        }
    }

    // The platform that the config names. `keep` says whether the image can be the one to apply, so
    // that `diff_ids` does not parse its config again. It counts only at the first parse of a config.
    // So `diff_ids` parses again if the index gives the image to apply another platform than its config
    // does, and gives none for another image with the same config. Holding the diff IDs of every
    // config would avoid that, but their number has no bound.
    // A config that was read before is not read again: its platform comes from bytes that matched the
    // digest.
    pub(super) fn platform(
        &mut self,
        digest: &str,
        keep: impl FnOnce(&Parts) -> bool,
    ) -> Result<Parts> {
        match self.platforms.get(digest) {
            Some(parts) => Ok(parts.clone()),
            None => self.checked_platform(digest, keep),
        }
    }

    // As `platform`, `keep` included, but always reads the blob and checks its size and digest.
    pub(super) fn checked_platform(
        &mut self,
        digest: &str,
        keep: impl FnOnce(&Parts) -> bool,
    ) -> Result<Parts> {
        let bytes = blob(self.blobs, digest)?;
        if let Some(parts) = self.platforms.get(digest) {
            return Ok(parts.clone());
        }
        let mut config = parse(&bytes)?;
        let field = |key: &str| config[key].as_str().map(str::to_owned);
        let parts = Parts {
            os: field("os"),
            architecture: field("architecture"),
            variant: field("variant"),
        };
        if keep(&parts) {
            self.kept = Some((digest.to_owned(), take_diff_ids(&mut config)));
        }
        self.platforms.insert(digest.to_owned(), parts.clone());
        Ok(parts)
    }

    // The `rootfs.diff_ids` of the config as written, or null when it has none or is other data than
    // a JSON object. Reads the blob and checks its size and digest.
    pub(super) fn diff_ids(&mut self, digest: &str) -> Result<serde_json::Value> {
        let bytes = blob(self.blobs, digest)?;
        if let Some((_, ids)) = self.kept.take_if(|(kept, _)| kept == digest) {
            return Ok(ids);
        }
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return Ok(serde_json::Value::Null);
        }
        Ok(take_diff_ids(&mut parse(&bytes)?))
    }
}

fn parse(bytes: &[u8]) -> Result<serde_json::Value> {
    checked_json(bytes, Doc::Config).context("parsing image config")
}

fn take_diff_ids(config: &mut serde_json::Value) -> serde_json::Value {
    config
        .pointer_mut("/rootfs/diff_ids")
        .map(serde_json::Value::take)
        .unwrap_or_default()
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
