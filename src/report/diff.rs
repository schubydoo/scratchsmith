//! The `diff` report: what changed between two rootfs directories.

use super::size::human_size;
use super::TextReport;
use serde::Serialize;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// One file in a directory diff (`diff` subcommand): its path relative to the rootfs root
/// and its size in bytes.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffFile {
    pub path: String,
    pub size: u64,
}

/// A path in both trees whose permission bits differ, as four octal digits (`0755`).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffMode {
    pub path: String,
    pub before: String,
    pub after: String,
}

/// The difference between two staged rootfs directories (`diff` subcommand): the files
/// added, removed, and changed, the files and directories whose mode changed, the empty
/// directories in only one tree, plus each side's total file size. Fields are stable so the
/// JSON can gate CI.
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffReport {
    /// Files present in the second tree but not the first.
    pub added: Vec<DiffFile>,
    /// Files present in the first tree but not the second.
    pub removed: Vec<DiffFile>,
    /// Paths in both trees whose contents differ.
    pub changed: Vec<String>,
    /// Regular files and directories in both trees whose permission bits differ.
    pub mode_changed: Vec<DiffMode>,
    /// Empty directories present in the second tree but not the first.
    pub dirs_added: Vec<String>,
    /// Empty directories present in the first tree but not the second.
    pub dirs_removed: Vec<String>,
    /// Total regular-file bytes in the first tree.
    pub size_before: u64,
    /// Total regular-file bytes in the second tree.
    pub size_after: u64,
}

impl DiffReport {
    /// Whether the two trees differ at all — the signal for `diff --exit-code`.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.added.is_empty()
            || !self.removed.is_empty()
            || !self.changed.is_empty()
            || !self.mode_changed.is_empty()
            || !self.dirs_added.is_empty()
            || !self.dirs_removed.is_empty()
    }
}

impl TextReport for DiffReport {
    /// Human-readable rendering (the `--format text` output): `+` added, `-` removed,
    /// `~` changed or a mode change, `+ dir/` or `- dir/` an empty directory, then the size
    /// delta.
    fn to_text(&self) -> String {
        let mut out = String::new();
        if !self.has_changes() {
            out.push_str("no changes\n");
        }
        // A path is an on-disk name, chosen by whoever built the tree (an unpacked image's
        // tar headers): escaped if it holds a character that breaks a line, or it could
        // forge one here.
        for f in &self.added {
            let _ = writeln!(
                out,
                "+ {} ({})",
                crate::display::escape_if_line_breaking(&f.path),
                human_size(f.size)
            );
        }
        for f in &self.removed {
            let _ = writeln!(
                out,
                "- {} ({})",
                crate::display::escape_if_line_breaking(&f.path),
                human_size(f.size)
            );
        }
        for path in &self.changed {
            let _ = writeln!(out, "~ {}", crate::display::escape_if_line_breaking(path));
        }
        for m in &self.mode_changed {
            let _ = writeln!(
                out,
                "~ {} (mode {} -> {})",
                crate::display::escape_if_line_breaking(&m.path),
                m.before,
                m.after
            );
        }
        for path in &self.dirs_added {
            let _ = writeln!(
                out,
                "+ {}/ (empty directory)",
                crate::display::escape_if_line_breaking(path)
            );
        }
        for path in &self.dirs_removed {
            let _ = writeln!(
                out,
                "- {}/ (empty directory)",
                crate::display::escape_if_line_breaking(path)
            );
        }
        let sign = if self.size_after >= self.size_before {
            "+"
        } else {
            "-"
        };
        let _ = write!(
            out,
            "size: {} -> {} ({sign}{})",
            human_size(self.size_before),
            human_size(self.size_after),
            human_size(self.size_after.abs_diff(self.size_before))
        );
        out
    }
}

#[cfg(test)]
mod tests;
