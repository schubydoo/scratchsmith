//! The `unpack` report: what was extracted, from where and into where.

use super::{shown, TextReport};
use serde::{Serialize, Serializer};
use std::path::{Path, PathBuf};

/// A path in the final image that carries a setuid or setgid bit, as the image's tar entry gives
/// it, not as it is on disk after `unpack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PrivilegedPath {
    /// The image path. In the JSON, a backslash shows as `\\`, and a name that is not UTF-8 is
    /// escaped whole, as in the `diff` report. So no two names read the same.
    #[serde(serialize_with = "escaped_path")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub path: PathBuf,
    /// The mode. In the JSON, four octal digits (`4755`).
    #[serde(serialize_with = "octal_mode")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub mode: u32,
    /// The user ID of the owner that Docker gives the file, or `None` when `unpack` cannot tell
    /// it from the entry.
    pub uid: Option<u32>,
    /// The owner's group ID, or `None` as for `uid`.
    pub gid: Option<u32>,
}

fn escaped_path<S: Serializer>(path: &Path, s: S) -> Result<S::Ok, S::Error> {
    match path.to_str() {
        Some(text) => s.serialize_str(&text.replace('\\', r"\\")),
        None => s.serialize_str(&crate::diff::report_path(path.as_os_str())),
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn octal_mode<S: Serializer>(mode: &u32, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&format_args!("{mode:04o}"))
}

impl PrivilegedPath {
    /// The warning that `unpack` cleared the bit, with the path escaped.
    pub(crate) fn warning(&self) -> String {
        let id = |id: Option<u32>| id.map_or_else(|| "unknown".to_owned(), |n| n.to_string());
        format!(
            "cleared the setuid/setgid bit on {} (mode {:04o}, owner {}:{})",
            crate::unpack::shown_archive_text(&self.path.to_string_lossy()),
            self.mode,
            id(self.uid),
            id(self.gid)
        )
    }
}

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
    /// How many layer entries were extracted, whiteouts left out: files, directories, links, devices
    /// and FIFOs. A path that two layers hold counts twice.
    pub files: usize,
    /// Image paths that carried a setuid or setgid bit, which `unpack` cleared on disk.
    pub stripped_setid: Vec<String>,
    /// The same paths but for symlinks, which have no mode of their own, with the mode and the
    /// owner that the image gives them. The name leaves room for file capabilities, which `unpack`
    /// does not report yet.
    pub privileged_paths: Vec<PrivilegedPath>,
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
            "unpacked {} layer{} ({} {}) from {} into {}",
            self.layers,
            if self.layers == 1 { "" } else { "s" },
            self.files,
            if self.files == 1 { "entry" } else { "entries" },
            shown(&self.source),
            shown(&self.dir)
        )
    }
}

#[cfg(test)]
mod tests;
