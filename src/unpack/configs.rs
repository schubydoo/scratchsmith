//! The image configs that `unpack` reads. Many manifests can name one config, which can hold 4 MiB,
//! so `--platform` parses each once to choose an image (TASK-849). The check of manifest.json and
//! `diff_ids` can parse a config again.

use super::blobs::{blob, Blobs};
use super::json::{checked_json, Doc};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::rc::Rc;

// An image's `os`, `architecture` and `variant` as its config or its descriptor writes them.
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

// What the parsed configs said. An archive can hold any number of configs, each with a platform
// string of almost 4 MiB. So this keeps the platform only of those that `--platform` matches, shared
// with the list of matches, and the diff IDs of one.
pub(super) struct Configs<'a> {
    blobs: &'a Blobs,
    // By the digest of each config that `platform` has read: its platform, or `None` if `keep` said no.
    platforms: HashMap<String, Option<Rc<Parts>>>,
    // The digest and the `rootfs.diff_ids` of the last config that a caller asked to keep.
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

    // The platform that the config names, or `None` for a config that was read before and that `keep`
    // refused then. A config that was read before is not read again: the answer comes from bytes that
    // matched the digest.
    //
    // `keep` says whether the image can be the one to apply, so that `diff_ids` does not parse its
    // config again. It counts only at the first parse of a config. So the config of the image to apply
    // is parsed twice if the index gives that image another platform than its config does, and gives
    // none for another image with the same config. Holding the diff IDs of every config would avoid
    // that, but their number has no bound.
    pub(super) fn platform(
        &mut self,
        digest: &str,
        keep: impl FnOnce(&Parts) -> bool,
    ) -> Result<Option<Rc<Parts>>> {
        if let Some(known) = self.platforms.get(digest) {
            return Ok(known.clone());
        }
        let mut kept = false;
        let parts = self.checked_platform(digest, |parts| {
            kept = keep(parts);
            kept
        })?;
        self.platforms
            .insert(digest.to_owned(), kept.then(|| Rc::clone(&parts)));
        Ok(Some(parts))
    }

    // The platform that the config names. Always reads the blob and checks its size and digest, and
    // parses it unless `platform` kept its platform. A `keep` that says yes keeps the diff IDs.
    pub(super) fn checked_platform(
        &mut self,
        digest: &str,
        keep: impl FnOnce(&Parts) -> bool,
    ) -> Result<Rc<Parts>> {
        let bytes = blob(self.blobs, digest)?;
        if let Some(Some(parts)) = self.platforms.get(digest) {
            return Ok(Rc::clone(parts));
        }
        let mut config = parse(&bytes)?;
        let field = |key: &str| config[key].as_str().map(str::to_owned);
        let parts = Rc::new(Parts {
            os: field("os"),
            architecture: field("architecture"),
            variant: field("variant"),
        });
        if keep(&parts) {
            self.kept = Some((digest.to_owned(), take_diff_ids(&mut config)));
        }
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
