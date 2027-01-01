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

/// The type of a file that is neither a regular file, a symlink nor a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SpecialKind {
    Fifo,
    Socket,
    CharacterDevice,
    BlockDevice,
}

/// A FIFO, a socket or a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SpecialFile {
    pub kind: SpecialKind,
    /// The number of a device, as `major:minor`. Null for a FIFO or a socket.
    pub device: Option<String>,
}

impl std::fmt::Display for SpecialFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.kind {
            SpecialKind::Fifo => "FIFO",
            SpecialKind::Socket => "socket",
            SpecialKind::CharacterDevice => "character device",
            SpecialKind::BlockDevice => "block device",
        })?;
        self.device.iter().try_for_each(|n| write!(f, " {n}"))
    }
}

/// A path that holds a special file in only one tree, or another one in each.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffSpecial {
    pub path: String,
    /// The special file of the first tree. Null if the path holds none there.
    pub before: Option<SpecialFile>,
    /// The special file of the second tree. Null if the path holds none there.
    pub after: Option<SpecialFile>,
}

/// A list of the `diff` report that holds paths, named as its JSON field is and in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DiffList {
    Added,
    Removed,
    Changed,
    ModeChanged,
    DirsAdded,
    DirsRemoved,
    SpecialFiles,
}

/// The place in the report of a path that is escaped, because its name is not UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct EscapedPath {
    /// The list that holds the path.
    pub field: DiffList,
    /// Its index in that list, from 0.
    pub index: usize,
}

/// The difference between two staged rootfs directories (`diff` subcommand): the files
/// added, removed, and changed, the files and directories whose mode changed, the empty
/// directories in only one tree, the special files that differ, plus each side's total file size.
/// Fields are stable so the JSON can gate CI.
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
    /// FIFOs, sockets and devices in only one tree, or with another type or device number.
    pub special_files: Vec<DiffSpecial>,
    /// Each path above that is escaped. Another file can have that text as its name, and only this
    /// tells the two entries apart. Not in the text output.
    pub escaped_paths: Vec<EscapedPath>,
    /// Total regular-file bytes in the first tree.
    pub size_before: u64,
    /// Total regular-file bytes in the second tree.
    pub size_after: u64,
}

impl DiffReport {
    /// Whether the two trees differ — the signal for `diff --exit-code`. Special files alone do
    /// not count until 3.0 (decision-302).
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.added.is_empty()
            || !self.removed.is_empty()
            || !self.changed.is_empty()
            || !self.mode_changed.is_empty()
            || !self.dirs_added.is_empty()
            || !self.dirs_removed.is_empty()
    }

    /// Whether 3.0 fails `diff --exit-code` for these trees and 2.x does not.
    #[must_use]
    pub fn only_special_files_differ(&self) -> bool {
        !self.special_files.is_empty() && !self.has_changes()
    }
}

impl TextReport for DiffReport {
    /// Human-readable rendering (the `--format text` output): `+` added, `-` removed,
    /// `~` changed or a mode change, `+ dir/` or `- dir/` an empty directory, then the
    /// special files with the same marks, and the size delta.
    fn to_text(&self) -> String {
        let mut out = String::new();
        if !self.has_changes() && self.special_files.is_empty() {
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
        for s in &self.special_files {
            let (mark, what) = match (&s.before, &s.after) {
                (Some(before), Some(after)) => ('~', format!("{before} -> {after}")),
                (Some(before), None) => ('-', before.to_string()),
                (None, Some(after)) => ('+', after.to_string()),
                (None, None) => continue,
            };
            let _ = writeln!(
                out,
                "{mark} {} ({what})",
                crate::display::escape_if_line_breaking(&s.path)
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
