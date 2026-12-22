//! The `index` report: the pushed image index and its per-arch children.

use super::{shown, TextReport};
use serde::Serialize;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// One per-arch child listed in a pushed image index.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct IndexManifest {
    /// The source reference the user supplied.
    pub source: String,
    /// The detected platform, e.g. `linux/amd64`.
    pub platform: String,
    /// The child manifest's digest (`sha256:…`).
    pub digest: String,
}

/// The outcome of assembling a multi-arch image index (`index` subcommand). Fields are
/// stable so the JSON can gate CI, like `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct IndexReport {
    /// The index reference that was pushed (the target tag).
    pub pushed: String,
    /// The per-arch children assembled into the index, in input order.
    pub manifests: Vec<IndexManifest>,
    /// The signed by-digest reference, if `--sign` signed the pushed index.
    pub signed: Option<String>,
    /// Warnings about the push, as `pack` reports them (a registry that named another digest).
    pub warnings: Vec<String>,
}

impl TextReport for IndexReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            // Builders escape what they quote; this keeps a raw one from breaking the line.
            let w = crate::display::escape_if_line_breaking(w);
            let _ = writeln!(out, "warning: {w}");
        }
        // oci-client parsed the references and checked the digests, so those hold no control
        // character, but nothing here enforces that.
        let _ = writeln!(out, "pushed index {}", shown(&self.pushed));
        for m in &self.manifests {
            // The platform comes from a registry-served config blob: escaped if it holds a
            // character that breaks a line, or it could forge one here.
            let _ = writeln!(
                out,
                "  {} {} ({})",
                shown(&m.platform),
                shown(&m.digest),
                shown(&m.source)
            );
        }
        if let Some(signed) = &self.signed {
            let _ = writeln!(out, "signed {}", shown(signed));
        }
        out.trim_end().to_string()
    }
}

#[cfg(test)]
mod tests;
