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
    /// it from the entry, or when container runtimes can give the file those bits with different owners.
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

/// A regular file in the final image with file capabilities (the extended attribute
/// `security.capability`), which can give a program root's rights without a setuid bit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct FileCapabilities {
    /// The image path, escaped in the JSON as `PrivilegedPath::path` is.
    #[serde(serialize_with = "escaped_path")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub path: PathBuf,
    /// The permitted set, a bit for each capability. In the JSON, a list of names such as
    /// `cap_net_raw`, in the order of their numbers. A bit without a name is `cap_` and its number.
    #[serde(serialize_with = "capability_names")]
    #[cfg_attr(test, schemars(with = "Vec<String>"))]
    pub permitted: u64,
    /// The inheritable set, as `permitted`.
    #[serde(serialize_with = "capability_names")]
    #[cfg_attr(test, schemars(with = "Vec<String>"))]
    pub inheritable: u64,
    /// Whether the program starts with its capabilities in effect. The attribute has one flag for all of
    /// them, not a set.
    pub effective: bool,
    /// The user ID, on the host, of the root user of the user namespace in which the capabilities count.
    /// `None` for an attribute of version 1 or 2, which has no such ID.
    pub root_id: Option<u32>,
}

// The capabilities of linux/capability.h by their number, without the `cap_`.
const CAPABILITIES: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

fn names_of(set: u64) -> impl Iterator<Item = String> {
    (0..64)
        .filter(move |bit| set >> bit & 1 != 0)
        .map(|bit| match CAPABILITIES.get(bit) {
            Some(name) => format!("cap_{name}"),
            None => format!("cap_{bit}"),
        })
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn capability_names<S: Serializer>(set: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(names_of(*set))
}

impl FileCapabilities {
    /// The warning that `unpack` did not set the capabilities, with the path escaped.
    pub(crate) fn warning(&self) -> String {
        let names = |set| match names_of(set).collect::<Vec<_>>() {
            names if names.is_empty() => "none".to_owned(),
            names => names.join(" "),
        };
        let root = self.root_id.map(|id| format!(", root ID {id}"));
        format!(
            "did not set the file capabilities of {} (permitted {}, inheritable {}, effective {}{})",
            crate::unpack::shown_archive_text(&self.path.to_string_lossy()),
            names(self.permitted),
            names(self.inheritable),
            if self.effective { "yes" } else { "no" },
            root.unwrap_or_default()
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
    /// owner that the image gives them. File capabilities are in `file_capabilities`.
    pub privileged_paths: Vec<PrivilegedPath>,
    /// The regular files of the final image that carry file capabilities, which `unpack` does not set
    /// on disk.
    pub file_capabilities: Vec<FileCapabilities>,
    /// Whether `file_capabilities` names every such file. `false` after `unpack` left one out at its
    /// limit, if the final image has a value that it cannot decode, or if container runtimes can
    /// disagree about a file. A warning gives the cause.
    pub file_capabilities_complete: bool,
    /// Whether container runtimes can read a whiteout of the image in another way than `unpack`, which
    /// then warns with the first case. The other warnings have no part in it.
    pub whiteouts_ambiguous: bool,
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
