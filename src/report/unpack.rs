//! The `unpack` report: what was extracted, from where and into where.

use super::{shown, TextReport};
use serde::Serialize;

/// The outcome of extracting an OCI image archive (`unpack` subcommand): where it came
/// from, where it landed, and how much. Fields are stable so the JSON can gate CI.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct UnpackReport {
    /// The OCI archive that was extracted.
    pub source: String,
    /// The directory it was extracted into.
    pub dir: String,
    /// How many layers were applied.
    pub layers: usize,
    /// How many files and symlinks were written.
    pub files: usize,
    /// Image paths that carried a setuid or setgid bit, which `unpack` cleared on disk.
    pub stripped_setid: Vec<String>,
    /// Lines for stderr, such as an index with more than one manifest. Not in the JSON.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

impl TextReport for UnpackReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        // Both paths come from the command line, but a script can take the archive's name from
        // a download or a glob, so neither is trusted to hold no line break.
        format!(
            "unpacked {} layer{} ({} files) from {} into {}",
            self.layers,
            if self.layers == 1 { "" } else { "s" },
            self.files,
            shown(&self.source),
            shown(&self.dir)
        )
    }
}

#[cfg(test)]
mod tests;
