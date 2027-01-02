//! Apply one layer to the target directory: its whiteouts, then its entries, with the records of
//! setuid and setgid bits, file capabilities, modes, devices and links that `unpack` keeps across layers.

use super::headers::{
    device_number, file_capability, fuse_origin, go_owner, is_refused_type, Capability,
};
use super::limits::{
    escape_tar_err, shown, MAX_IMAGE_ENTRIES, MAX_MARKER_DIRS, MAX_RECORD_BYTES, SHOWN_MAX,
};
use super::scan::{
    clean_marker_path, entry_rel, global_in_use, hard_link_rel, is_marker, is_opaque,
    markers_by_path, read_paths_two_ways, scan_layer, still_absent, Entries, HeaderDir, LayerPlan,
    MarkerDir,
};
use super::sorted::{ends_above, ends_part, path_order, shared_len};
use super::tar_guard::Described;
use super::walk::{
    chmod_fd, clear_dir, dir_mode, held_root, is_empty, make_dir_in_root, make_dir_with,
    make_marker_dir, open_dir_handle, open_dir_in_root, open_dir_in_root_at, open_image_dir,
    remove_at, remove_empty_dirs, set_dir_mode, stat_nofollow, walk_in_root_at, Added, DirId,
    MarkerParts, Root, Walk, Walked, AUFS_DIRS,
};
use crate::display::printable;
use anyhow::{bail, Context, Result};
use sha2::Digest as _;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek};
use std::ops::Bound::{Included, Unbounded};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

// The mode and owner that the image gives a setuid or setgid path, before `unpack` clears the bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SetId {
    pub(super) mode: u32,
    // `None` where `go_owner` cannot tell.
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    // The path is a symlink, which has no mode of its own, so the bits have no effect.
    pub(super) symlink: bool,
}

impl SetId {
    // The rights of both, where runtimes disagree which one a file has. An owner that differs is `None`.
    fn or(self, other: Self) -> Self {
        Self {
            mode: self.mode | other.mode,
            uid: self.uid.filter(|_| self.uid == other.uid),
            gid: self.gid.filter(|_| self.gid == other.gid),
            symlink: false,
        }
    }

    // What the entry gives its path, or `None` without a setuid or setgid bit.
    fn of(header: &tar::Header, read: &RefCell<Described>) -> Option<Self> {
        if header.mode().unwrap_or(0) & 0o6000 == 0 {
            return None;
        }
        let (mode, uid, gid) = mode_and_owner(header, read);
        let symlink = header.entry_type().is_symlink();
        Some(Self {
            mode,
            uid,
            gid,
            symlink,
        })
    }
}

// A device or FIFO of the image, for which `unpack` writes an empty file.
#[derive(Clone, Copy)]
pub(super) struct Node {
    kind: &'static str,
    number: Option<(u32, u32)>,
}

impl Node {
    fn of(header: &tar::Header) -> Option<Self> {
        let kind = header.entry_type();
        let (kind, number) = if kind.is_character_special() {
            ("character device", device_number(header))
        } else if kind.is_block_special() {
            ("block device", device_number(header))
        } else if kind.is_fifo() {
            ("FIFO", None)
        } else {
            return None;
        };
        Some(Self { kind, number })
    }

    // The warning for the node at `image`.
    pub(super) fn warning(self, image: &Path) -> String {
        let number = self
            .number
            .map_or_else(String::new, |(major, minor)| format!(" {major}:{minor}"));
        format!(
            "wrote an empty file at {}, which is a {}{number} in the image",
            shown(image.display(), SHOWN_MAX),
            self.kind
        )
    }
}

// About what a header takes in `Applied::header_dirs` beside its name and directory.
const HEADER_COST: u64 = 160;

// About what a file takes in the report's `file_capabilities` beside its path, and what each capability
// of its two sets adds.
const CAPABILITY_COST: u64 = 128;
const CAPABILITY_NAME_COST: u64 = 32;

fn capability_cost(image: &Path, capability: Capability) -> u64 {
    let names = match capability {
        Capability::Sets(sets) => sets.permitted.count_ones() + sets.inheritable.count_ones(),
        Capability::Unreadable => 0,
    };
    image.as_os_str().len() as u64 + CAPABILITY_COST + CAPABILITY_NAME_COST * u64::from(names)
}

// A directory whose entry gives it another mode than 0755.
struct OddMode {
    mode: u32,
    // A later layer uses the directory without an entry for it. Overlay storage, but for that of
    // containerd, then shows the directory that it made in that layer, with the mode 0755 (TASK-1141).
    reset: bool,
}

// About what a directory takes in `Applied::odd_modes` beside its path, and the most that all may take.
const ODD_MODE_COST: usize = 128;
const MAX_ODD_MODE_BYTES: usize = 16 << 20;

// What the last entry of a hard-linked file gave it, for storage that unpacks over the layers below.
struct Linked {
    setid: Option<SetId>,
    capability: Option<Capability>,
    // The first layer that linked it.
    layer: usize,
}

// A hard-linked file as a mounted overlay has it, of which one file on disk can hold several (TASK-1062).
// A link of a later layer makes a new file of its two names there, with the mode and owner of the link's
// entry, and each other name keeps the old one.
struct Copy {
    layer: usize,
    setid: Option<SetId>,
}

// A name that a hard link entry gave or used: the file on disk that it then named, and the place of its
// `Copy` in `Applied::copies`.
#[derive(Clone, Copy)]
struct LinkedName {
    file: DirId,
    copy: usize,
}

// What extraction remembers across layers, keyed by image path.
#[allow(clippy::struct_excessive_bools)] // each bool is for a warning of its own
#[derive(Default)]
pub(super) struct Applied {
    // The paths whose setuid or setgid bit this extraction cleared, with the mode and owner the
    // final image gives them: a later layer that rewrites a path without the bit, or a whiteout
    // that deletes it, takes it off again.
    pub(super) setid: std::collections::BTreeMap<PathBuf, SetId>,
    // Directory modes without owner rwx, held back until the last layer so that a user who is
    // not root can still write into the directory. The setuid and setgid bits are masked.
    pub(super) dir_modes: std::collections::BTreeMap<PathBuf, u32>,
    // The directories of the final image with another mode than 0755, and about how many bytes they
    // take here. Past MAX_ODD_MODE_BYTES no more are added, and `odd_modes_lost` is set.
    odd_modes: std::collections::BTreeMap<PathBuf, OddMode>,
    odd_mode_bytes: usize,
    odd_modes_lost: bool,
    // The devices and FIFOs of the final image.
    nodes: std::collections::BTreeMap<PathBuf, Node>,
    // The PAX global headers for which some runtimes make a directory that a layer lacks, each with
    // that directory.
    header_dirs: std::collections::BTreeMap<PathBuf, PathBuf>,
    // The files and directories whose `user.fuseoverlayfs.origin` names another path than their own,
    // with it. The attribute belongs to the file, so `linked_origins` holds it for each hard-linked
    // one, and `settle_links` gives it to every name. `origin_bytes` counts the bytes ever added to
    // both. Past MAX_ORIGIN_BYTES no more are added, and `origins_lost` is set.
    origins: std::collections::BTreeMap<PathBuf, PathBuf>,
    linked_origins: HashMap<DirId, PathBuf>,
    origin_bytes: usize,
    origins_lost: bool,
    // The files with a `security.capability` attribute in the final image, which `linked` holds for the
    // hard-linked ones. `capability_bytes` counts about what they take in the report. An
    // image with more than MAX_RECORD_BYTES unpacked before `unpack` read the attribute, so past it no
    // more are added, and `capabilities_lost` is set. `capabilities_unsure` is the first file, as a message
    // shows it, for which runtimes can disagree.
    pub(super) capabilities: std::collections::BTreeMap<PathBuf, Capability>,
    capability_bytes: u64,
    capabilities_lost: bool,
    capabilities_unsure: Option<String>,
    // The number of the layer that is applied, from 1.
    layer: usize,
    // The entries and directories made so far, against MAX_IMAGE_ENTRIES.
    made: u64,
    // The path bytes ever added to `setid`, `dir_modes`, `nodes` and `header_dirs`, to `linked_names`
    // and to the `kept` files of a layer, and `HEADER_COST` for each header, against MAX_RECORD_BYTES.
    recorded: u64,
    // Hard links (TASK-375). Docker sets a link entry's mode and owner on the file that the link
    // and its target share, so whether that file is setuid or setgid is the last such entry's
    // word, for every name of it. So are its capabilities, as the kernel drops them when the owner is
    // set. `linked_names` holds each target and link name with the file that it last named as one,
    // and `linked` the setuid or setgid state and the capabilities that the last entry gave each file, by its
    // identity. `settle_links` puts the files that still have a name in `linked_left`.
    linked_names: std::collections::BTreeMap<PathBuf, LinkedName>,
    copies: Vec<Copy>,
    // The first name whose setuid or setgid state or owner runtimes can disagree about, as a message shows
    // it, and how many more there are.
    setid_unsure: Option<(String, usize)>,
    linked_left: HashSet<DirId>,
    linked: HashMap<DirId, Linked>,
    // The files that a layer stored in the AUFS link directory (see `Kept`), by identity. Later
    // layers count too, since they can link to another name of such a file.
    aufs_files: HashSet<DirId>,
    // Whether an entry landed in an AUFS directory (see `AUFS_DIRS`).
    aufs_dirs: bool,
    // The directories that whiteouts alone make, also those that another one deletes, against
    // MAX_MARKER_DIRS, and whether a layer passed it.
    marker_dirs: u64,
    marker_dirs_lost: bool,
    // The first such directory that the file system cannot hold, as a message shows it.
    marker_dir_refused: Option<String>,
    // Why runtimes can show different files for a layer (`LayerPlan::differs`), for the first such one.
    pub(super) differs: Option<String>,
    // The warnings about the first entry of a type that Docker and podman refuse, and about the first hard
    // link whose layer overlay storage cannot load.
    refused_type: Option<String>,
    lower_target: Option<String>,
    // The warning about the first entry for the image root that is no directory.
    root_file: Option<String>,
    // What the last entry for the image root says (`RootEntries::mode`).
    root_mode: Option<(u32, String)>,
    // The warning about the first layer that holds one path twice.
    repeated: Option<String>,
}

// The most AUFS directories that the warning about them names.
const AUFS_NAMED: usize = 3;

const MAX_ORIGIN_BYTES: usize = 4 << 20;

// The warning about `user.fuseoverlayfs.origin`, one line for the image (TASK-997). fuse-overlayfs
// takes an entry for the file or directory that its origin names in a lower layer: it hides a directory
// there, and before 1.18 it can show the content of a file there. The origin does nothing if it names
// another name of the same file, or a path that is gone, as after a rename in an image of an old Podman.
// But a file whose path is gone still counts while the image has another hard link to it.
//
// `override_stat`, which can give a file another type, needs no warning: it acts only if the root of
// the layer has it too, and runtimes set no attribute of an image there.
fn origin_warning(dest: &Path, applied: &Applied) -> Option<String> {
    let file_at = |image: &Path| {
        let parent = open_image_dir(dest, image.parent()?).ok().flatten()?;
        let stat = stat_nofollow(&parent.dir, image.file_name()?, image).ok()??;
        Some(DirId::of(&stat))
    };
    let acts = |image: &Path, origin: &Path| {
        // Not a path in the layer, so no copy-up wrote it.
        let Some(named) = safe_join(Path::new("/"), origin).filter(|p| p.file_name().is_some())
        else {
            return true;
        };
        let linked = || applied.linked_names.get(&named).map(|name| name.file);
        let file = file_at(&named).or_else(|| linked().filter(|f| applied.linked_left.contains(f)));
        file.is_some() && file != file_at(image)
    };
    let about = match applied
        .origins
        .iter()
        .find(|(image, origin)| acts(image, origin))
    {
        Some((image, origin)) => format!(
            "the attribute user.fuseoverlayfs.origin of {} names {}",
            shown(image.display(), SHOWN_MAX),
            shown(origin.display(), SHOWN_MAX)
        ),
        None if applied.origins_lost => "the image has more user.fuseoverlayfs.origin attributes \
                                         than unpack can check"
            .into(),
        None => return None,
    };
    Some(differ_line(&about))
}

fn differ_line(about: &str) -> String {
    format!("some container runtimes can show other files than the unpacked tree holds: {about}")
}

// The warning about the AUFS directories in the final tree at `dest` (TASK-893). One line, however
// many files and directories there are.
fn aufs_warning(dest: &Path) -> Option<String> {
    let mut first = BTreeSet::new();
    let mut more = 0;
    // The user can write to `dest` and yet not be able to list it.
    let Ok(root) = std::fs::read_dir(dest) else {
        return Some(aufs_line("\".wh..wh.*\""));
    };
    for entry in root.flatten() {
        let name = entry.file_name();
        if name.as_bytes().starts_with(AUFS_DIRS) && entry.file_type().is_ok_and(|t| t.is_dir()) {
            first.insert(name);
            if first.len() > AUFS_NAMED {
                first.pop_last();
                more += 1;
            }
        }
    }
    if first.is_empty() {
        return None;
    }
    let names: Vec<String> = first
        .iter()
        .map(|name| shown(Path::new(name).display(), SHOWN_MAX))
        .collect();
    let mut names = names.join(", ");
    if more > 0 {
        names = format!("{names} and {more} more");
    }
    Some(aufs_line(&names))
}

// The warning about a layer that holds `path` twice (TASK-1141). Podman, and Docker without the
// containerd image store, keep a list of a layer's paths, which takes each once. `.wh.a` and `/.wh.a` are
// two paths there, but overlay storage cannot make the same whiteout twice.
fn repeated_line(path: &Path) -> String {
    let root = path.as_os_str().is_empty();
    let path = if root { Path::new("./") } else { path };
    format!(
        "some container runtimes cannot use a layer of the image: it holds {} more than once",
        shown(path.display(), SHOWN_MAX)
    )
}

fn aufs_line(names: &str) -> String {
    format!(
        "some container runtimes leave out whatever lies under these directories of the old AUFS \
         storage: {names}"
    )
}

impl Applied {
    // Refuse `n` more files, directories or links than the image may make, counting nothing.
    fn check_room(&self, n: u64) -> Result<()> {
        if self.made + n > MAX_IMAGE_ENTRIES {
            bail!(
                "the image's layers make more than {MAX_IMAGE_ENTRIES} files, directories and \
                 links in all; refusing"
            );
        }
        Ok(())
    }

    // Count `n` more files, directories or links made in the image.
    fn make(&mut self, n: u64) -> Result<()> {
        self.check_room(n)?;
        self.made += n;
        Ok(())
    }

    // Record the setuid or setgid state of `image`.
    fn mark_setid(&mut self, image: &Path, setid: Option<SetId>) -> Result<()> {
        let Some(setid) = setid else {
            self.setid.remove(image);
            return Ok(());
        };
        if self.setid.insert(image.to_path_buf(), setid).is_none() {
            self.record(image)?;
        }
        Ok(())
    }

    // Record the mode that an entry gives the directory at `image`.
    fn mark_mode(&mut self, image: &Path, mode: u32) {
        if self.odd_modes.remove(image).is_some() {
            self.odd_mode_bytes -= image.as_os_str().len() + ODD_MODE_COST;
        }
        if mode == 0o755 {
            return;
        }
        let bytes = self.odd_mode_bytes + image.as_os_str().len() + ODD_MODE_COST;
        if bytes > MAX_ODD_MODE_BYTES {
            self.odd_modes_lost = true;
            return;
        }
        self.odd_mode_bytes = bytes;
        let reset = false;
        self.odd_modes
            .insert(image.to_path_buf(), OddMode { mode, reset });
    }

    // Note the directories that a layer of these `entries` and `markers` uses. An entry for one of them
    // comes to `mark_mode` later, or replaces it, and either takes the note away.
    fn reset_modes(&mut self, entries: &Entries, markers: &[(&Path, usize)]) {
        for (image, odd) in &mut self.odd_modes {
            odd.reset |= entries.beneath(&image.as_os_str().as_bytes()[1..], markers);
        }
    }

    // One line, however many directories there are.
    fn mode_warning(&self) -> Option<String> {
        let mut reset = self.odd_modes.iter().filter(|(_, odd)| odd.reset);
        let Some((image, odd)) = reset.next() else {
            return self.odd_modes_lost.then(|| {
                "some container runtimes reset the mode of a directory to 0755 if a later layer uses \
                 it and has no entry for it, and the image has more directories of another mode than \
                 unpack can check"
                    .to_owned()
            });
        };
        let least = if self.odd_modes_lost { "at least " } else { "" };
        let more = match reset.count() {
            0 if self.odd_modes_lost => {
                ". The same can go for directories that unpack did not check".to_owned()
            }
            0 => String::new(),
            1 => format!(". The same goes for {least}1 more directory"),
            more => format!(". The same goes for {least}{more} more directories"),
        };
        Some(format!(
            "some container runtimes reset the mode of the directory {} from {:04o} to 0755, \
             because a later layer uses it and has no entry for it{more}",
            shown(image.display(), SHOWN_MAX),
            odd.mode
        ))
    }

    // Record whether `image` is a device or FIFO.
    fn mark_node(&mut self, image: &Path, node: Option<Node>) -> Result<()> {
        let Some(node) = node else {
            self.nodes.remove(image);
            return Ok(());
        };
        if self.nodes.insert(image.to_path_buf(), node).is_none() {
            self.record(image)?;
        }
        Ok(())
    }

    // Record the `capability` attribute of the file at `image`.
    fn mark_capability(&mut self, image: &Path, capability: Option<Capability>) {
        if self.capabilities.get(image) == capability.as_ref() {
            return;
        }
        if let Some(old) = self.capabilities.remove(image) {
            self.capability_bytes -= capability_cost(image, old);
        }
        let Some(capability) = capability else {
            return;
        };
        let bytes = capability_cost(image, capability);
        if self.capability_bytes + bytes > MAX_RECORD_BYTES {
            self.capabilities_lost = true;
            return;
        }
        self.capability_bytes += bytes;
        self.capabilities.insert(image.to_path_buf(), capability);
    }

    // Note that runtimes can give the file at `image`, or another name of it, other capabilities.
    fn doubt_capability(&mut self, image: &Path) {
        self.capabilities_unsure
            .get_or_insert_with(|| shown(image.display(), SHOWN_MAX));
    }

    // Whether the report names every file of the final image that has file capabilities.
    pub(super) fn capabilities_complete(&self) -> bool {
        let mut held = self.capabilities.values();
        !self.capabilities_lost
            && self.capabilities_unsure.is_none()
            && held.all(|held| *held != Capability::Unreadable)
    }

    // The warnings about file capabilities that the report lacks or can lack, at most one line for each cause.
    fn capability_warnings(&self) -> impl Iterator<Item = String> {
        let mut unread = self
            .capabilities
            .iter()
            .filter(|(_, capability)| **capability == Capability::Unreadable);
        let first = unread.next().map(|(image, _)| {
            let more = match unread.count() {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            format!(
                "unpack cannot decode the file capabilities (security.capability) of {}{more}, so \
                 the report lacks them",
                shown(image.display(), SHOWN_MAX)
            )
        });
        let lost = self.capabilities_lost.then(|| {
            "the image has more file capabilities than unpack can record, so the report lacks some"
                .to_owned()
        });
        let unsure = self.capabilities_unsure.as_deref().map(|file| {
            format!(
                "container runtimes can disagree about the file capabilities of {file} or of another \
                 name of that file, so the report can be wrong about them"
            )
        });
        first.into_iter().chain(lost).chain(unsure)
    }

    fn setid_warning(&self) -> Option<String> {
        let (file, more) = self.setid_unsure.as_ref()?;
        let more = match more {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        Some(format!(
            "container runtimes can disagree about the mode or owner of {file}{more}, as a later layer \
             changes them through another name of the file, so the report lists each setuid or setgid bit \
             that one of them can give"
        ))
    }

    // Record the hard link `image` to `target`, which both name `file` now, and that its entry gave `setid`.
    fn link_names(
        &mut self,
        file: DirId,
        target: &Path,
        image: &Path,
        setid: Option<SetId>,
    ) -> Result<()> {
        let had = self.linked_names.get(target);
        // Without a `linked` record, the name is of an older file whose inode number this one took.
        let had = had.filter(|had| had.file == file && self.linked.contains_key(&file));
        let layer = self.layer;
        let copy = match had.map(|had| had.copy) {
            Some(copy) if self.copies[copy].layer == layer => {
                self.copies[copy].setid = setid;
                copy
            }
            _ => {
                self.copies.push(Copy { layer, setid });
                self.copies.len() - 1
            }
        };
        for path in [target, image] {
            let name = LinkedName { file, copy };
            if self.linked_names.insert(path.to_path_buf(), name).is_none() {
                self.record(path)?;
            }
        }
        Ok(())
    }

    // The setuid or setgid state for the report of a name whose file on disk has `last`, and on a mounted
    // overlay `own`.
    fn settle_setid(
        &mut self,
        image: &Path,
        own: Option<SetId>,
        last: Option<SetId>,
    ) -> Option<SetId> {
        if own == last {
            return last;
        }
        match &mut self.setid_unsure {
            Some((_, more)) => *more += 1,
            none => *none = Some((shown(image.display(), SHOWN_MAX), 0)),
        }
        match (own, last) {
            (Some(own), Some(last)) => Some(own.or(last)),
            _ => own.or(last),
        }
    }

    // Record the `origin` of the entry at `image`, if it names another path. An entry that names
    // its own leads on to the same path in a lower layer, so that one's record stays. Below an entry
    // without an origin, that one's does nothing.
    fn mark_origin(&mut self, image: &Path, origin: Option<PathBuf>) {
        if origin
            .as_deref()
            .and_then(|origin| safe_join(Path::new("/"), origin))
            .is_some_and(|origin| origin == image)
        {
            return;
        }
        self.origins.remove(image);
        let Some(origin) = origin else {
            return;
        };
        if self.origin_fits(image.as_os_str().len() + origin.as_os_str().len()) {
            self.origins.insert(image.to_path_buf(), origin);
        }
    }

    // Record the `origin` of a hard link entry for its `file`, which `target` names too. Without one,
    // the file keeps what it had.
    fn link_origin(&mut self, file: DirId, target: &Path, origin: Option<PathBuf>) {
        let had = || self.origins.get(target).cloned();
        let had = || {
            (!self.linked_origins.contains_key(&file))
                .then(had)
                .flatten()
        };
        let Some(origin) = origin.or_else(had) else {
            return;
        };
        if self.origin_fits(origin.as_os_str().len() + size_of::<DirId>()) {
            self.linked_origins.insert(file, origin);
        }
    }

    // Charge `bytes` to the records of origins, if they have room.
    fn origin_fits(&mut self, bytes: usize) -> bool {
        let fits = self.origin_bytes + bytes <= MAX_ORIGIN_BYTES;
        if fits {
            self.origin_bytes += bytes;
        } else {
            self.origins_lost = true;
        }
        fits
    }

    // Record a PAX global header that `read_paths_two_ways` lets pass with a warning.
    fn mark_header(&mut self, header: &HeaderDir<'_>) -> Result<()> {
        let HeaderDir { name, dir } = *header;
        // A later directory for the same name is bounded by the name already charged.
        if self
            .header_dirs
            .insert(name.to_path_buf(), dir.to_path_buf())
            .is_none()
        {
            // No other limit keeps their number small.
            self.recorded += HEADER_COST;
            self.record(name)?;
            self.record(dir)?;
        }
        Ok(())
    }

    // TASK-1194. Podman gives the root that mode, with root as the owner and group whatever the entry says.
    // So the group bits are for a user of group 0, such as `USER 1001` with no passwd entry. Docker 29 and
    // containerd ignore the entry.
    fn root_mode_warning(&self) -> Option<String> {
        let (mode, entry) = self.root_mode.as_ref()?;
        (mode & 0o011 != 0o011).then(|| {
            format!(
                "some container runtimes, such as podman 5.8.9 and 6.2, give the root directory of a \
                 container the mode {mode:04o} of the layer entry {entry}, so a user who is not root can \
                 get \"Permission denied\" for every file"
            )
        })
    }

    // The warnings for what the image holds and its final tree at `dest` does not.
    pub(super) fn warnings(&self, dest: &Path) -> Result<impl Iterator<Item = String> + '_> {
        let nodes = self.nodes.iter().map(|(path, node)| node.warning(path));
        let headers = still_absent(dest, &self.header_dirs)?.into_iter();
        let headers = headers.map(|HeaderDir { name, dir }| {
            format!(
                "some container runtimes make the directory {} for PAX global header {} in a \
                 layer; unpack does not",
                shown(dir.display(), SHOWN_MAX),
                shown(name.display(), SHOWN_MAX)
            )
        });
        let aufs = self.aufs_dirs.then(|| aufs_warning(dest)).flatten();
        let origin = origin_warning(dest, self);
        let differs = self.differs.as_deref().map(differ_line);
        let lost = self.marker_dirs_lost.then(|| {
            format!(
                "unpack left out directories that container runtimes make: the whiteouts of the \
                 image's layers lie in more than {MAX_MARKER_DIRS} directories that nothing else makes"
            )
        });
        let refused = self.marker_dir_refused.as_deref().map(|dir| {
            format!(
                "unpack left out directories of whiteouts that the file system cannot hold, such as {dir}"
            )
        });
        Ok(nodes
            .chain(headers)
            .chain(aufs)
            .chain(origin)
            .chain(differs)
            .chain(lost)
            .chain(refused)
            .chain(self.refused_type.clone())
            .chain(self.root_file.clone())
            .chain(self.root_mode_warning())
            .chain(self.lower_target.clone())
            .chain(self.repeated.clone())
            .chain(self.mode_warning())
            .chain(self.setid_warning())
            .chain(self.capability_warnings()))
    }

    // Charge a path newly added to the setid, dir_modes, nodes, header_dirs or linked_names record,
    // or to `kept`.
    fn record(&mut self, image: &Path) -> Result<()> {
        self.recorded += image.as_os_str().len() as u64;
        if self.recorded > MAX_RECORD_BYTES {
            bail!(
                "the records of the image's setuid, setgid, restricted directory, device, FIFO, hard \
                 link and AUFS file paths and PAX global header names take more than \
                 {MAX_RECORD_BYTES} bytes in all; refusing"
            );
        }
        Ok(())
    }
}

// The directory that the layers go into: its canonical path, which walks start from, and the path
// as the user gave it, for messages.
#[derive(Clone, Copy)]
struct Dest<'a> {
    canon: &'a Path,
    given: &'a Path,
}

// Where an entry goes: its parent, opened, its name there, and its path in the image.
#[derive(Clone, Copy)]
struct Place<'a> {
    parent: &'a OwnedFd,
    name: &'a OsStr,
    image: &'a Path,
}

// Drop everything under `path` from the records by path that `Applied` keeps of the final image, and `path`
// itself unless `keep_self`: a whiteout removed them. `Path` orders by component, so the descendants sit
// right after `path`, and a range walk touches only them. A `retain` over the whole record per
// whiteout would let a hostile layer make this quadratic.
fn forget_under(applied: &mut Applied, path: &Path, keep_self: bool) {
    fn drop_under<V>(
        record: &mut std::collections::BTreeMap<PathBuf, V>,
        path: &Path,
        keep_self: bool,
    ) -> Vec<(PathBuf, V)> {
        let gone: Vec<PathBuf> = record
            .range(path.to_path_buf()..)
            .map(|(p, _)| p)
            .take_while(|p| p.starts_with(path))
            .filter(|p| !(keep_self && p.as_path() == path))
            .cloned()
            .collect();
        gone.iter().filter_map(|p| record.remove_entry(p)).collect()
    }
    drop_under(&mut applied.setid, path, keep_self);
    drop_under(&mut applied.dir_modes, path, keep_self);
    drop_under(&mut applied.nodes, path, keep_self);
    drop_under(&mut applied.origins, path, keep_self);
    for (path, _) in drop_under(&mut applied.odd_modes, path, keep_self) {
        applied.odd_mode_bytes -= path.as_os_str().len() + ODD_MODE_COST;
    }
    for (path, capability) in drop_under(&mut applied.capabilities, path, keep_self) {
        applied.capability_bytes -= capability_cost(&path, capability);
    }
}

// Apply one layer's tar into `dest`: first honor its whiteouts (deletions of lower layers) and make
// their directories, then extract its real files. All paths refuse anything that escapes `dest`.
pub(super) fn apply_layer<R: Read + Seek>(
    mut tar: R,
    dest: &Path,
    applied: &mut Applied,
) -> Result<usize> {
    let dest_canon =
        std::fs::canonicalize(dest).with_context(|| format!("resolving {}", printable(dest)))?;
    let dest = Dest {
        canon: &dest_canon,
        given: dest,
    };

    // Pass 1: read the whole layer before changing anything, so a layer that it refuses leaves `dest`
    // as it was. Pass 2 refuses some only as it writes, such as those of `Dropped`. Then honor the
    // layer's whiteouts: `.wh.<name>` deletes `<name>`; `.wh..wh..opq` clears the directory. The opaque
    // ones come first, then the directories of whiteouts, then the rest. Every marker path is cleaned
    // before any is applied, so a refused one leaves `dest` as it was.
    let mut scan = scan_layer(&mut tar)?;
    // Refuse a layer that holds more entries than the image may make before it changes
    // anything. The walks below count the parent directories that entries make too.
    applied.check_room(scan.entries.len() as u64)?;
    // As `Entries::repeated` says, but only for an opaque one: overlay storage cannot make the
    // whiteout of `.wh.a` and that of `/.wh.a`.
    let mixed = scan
        .markers
        .windows(2)
        .any(|two| two[0].has_root() != two[1].has_root());
    let markers = std::mem::take(&mut scan.markers)
        .into_iter()
        .map(|p| clean_marker_path(&p))
        .collect::<Result<Vec<_>>>()?;
    let LayerPlan {
        headers,
        sure_to_make,
        honored,
        mut marker_dirs,
        marker_dirs_new,
        shared_dirs_new,
        differs,
    } = read_paths_two_ways(dest.canon, &scan, &markers)?;
    for header in headers {
        applied.mark_header(&header)?;
    }
    // The directories above the entries too: 20,000 paths can name 20,000,000 (TASK-844).
    applied.check_room(sure_to_make)?;
    if applied.marker_dirs + marker_dirs_new > MAX_MARKER_DIRS {
        marker_dirs.clear();
        applied.marker_dirs_lost = true;
    } else {
        // This checks the room again, still before anything changes: `sure_to_make` can leave some of
        // these out, such as one over a lower file.
        applied.make(shared_dirs_new)?;
        applied.marker_dirs += marker_dirs_new;
    }
    // The opaque markers first, since they keep a directory of this layer. A plain one deletes it.
    let (opaque, plain): (Vec<_>, _) = honored.into_iter().partition(|(path, _)| is_opaque(path));
    let by_path = markers_by_path(&markers);
    let added = Added::default();
    let mut dropped = scan.entries.can_meet().then(|| Dropped::new(&added));
    // Overlay storage does not load a layer whose whiteouts clash. One that gets the warning of `differs`
    // can still load in some.
    let loads = |_: &&mut Dropped<'_>| differs.is_some() || !whiteouts_clash(&by_path);
    let mut whiteouts = dropped.as_mut().filter(loads);
    apply_whiteouts(dest, &opaque, whiteouts.as_deref_mut(), applied)?;
    make_marker_dirs(dest, &marker_dirs, &added, applied)?;
    apply_whiteouts(dest, &plain, whiteouts, applied)?;
    applied.differs = applied.differs.take().or(differs);
    applied.refused_type = applied.refused_type.take().or(scan.refused_type);
    applied.root_file = applied.root_file.take().or(scan.root.file);
    // The last layer that has such an entry wins, as in podman.
    applied.root_mode = scan.root.mode.or(applied.root_mode.take());
    if applied.repeated.is_none() {
        let same = by_path.windows(2).filter(|two| two[0].0 == two[1].0);
        let marker = same
            .map(|two| two[1])
            .filter(|(path, _)| !(mixed && is_opaque(path)))
            .min_by_key(|(_, at)| *at)
            .map(|(path, _)| path);
        applied.repeated = scan.entries.repeated().or(marker).map(repeated_line);
    }
    // After the whiteouts, which can delete a directory, and before the entries, which can make one.
    applied.reset_modes(&scan.entries, &by_path);
    applied.layer += 1;

    // Pass 2: real files (skip the whiteout markers themselves).
    tar.rewind().context("reading the layer again")?;
    let guard = super::bound_tar_meta(tar, "a layer");
    let described = guard.entry();
    let mut ar = tar::Archive::new(guard);
    ar.set_preserve_permissions(true);
    // Never apply setuid/setgid from the archive: extracted files belong to whoever runs
    // unpack, so a kept bit plants a setuid binary owned by that user (root, run as root).
    // The mask is applied after preserve, so the sticky bit and 0o777 stay as authored.
    ar.set_mask(0o6000);
    ar.set_overwrite(true);
    let mut pass = Extraction {
        dest,
        root: None,
        own_links: std::collections::HashSet::new(),
        fast: true,
        kept: HashMap::new(),
        globals: scan.globals,
        entries: &scan.entries,
        count: 0,
        moved: HashSet::new(),
        dropped,
        described,
    };
    for entry in ar.entries()? {
        let mut e = entry.map_err(escape_tar_err)?;
        // scan_layer refused every other entry that a runtime reads another way.
        if e.header().entry_type().is_pax_global_extensions() {
            continue;
        }
        let path = e.path()?.into_owned();
        if is_marker(&path) {
            continue;
        }
        pass.extract_entry(&mut e, &path, applied)?;
        pass.count += 1;
    }
    if let Some(dropped) = &pass.dropped {
        dropped.check(dest)?;
    }
    Ok(pass.count)
}

// The directories whose lower files unpack drops for a whiteout or entry of a layer, by their path in the
// image (TASK-1185, TASK-1188). Overlay storage hides those files with what the whiteout or entry leaves in
// the layer's own tree. A later entry that makes the directory again takes that away, and the files are back.
struct Dropped<'a> {
    // Those that a whiteout deletes or clears, each with how many entries come before it. One of them that
    // makes the directory brings nothing back.
    deleted: BTreeMap<PathBuf, u32>,
    // The directories in which a plain whiteout deletes something, each with how many entries come before
    // the first one.
    thinned: BTreeMap<PathBuf, u32>,
    // Those that an entry replaces, by the hash of their path: through a link, a short name can land at a
    // long one.
    replaced: HashMap<[u8; 32], Replaced>,
    // Those that an entry made again, and the bytes of their paths.
    back: BTreeMap<PathBuf, Back>,
    back_bytes: u64,
    added: &'a Added,
}

enum Replaced {
    // The path of the entry.
    ByEntry(PathBuf),
    // A whiteout deleted what the lower layers held there, after that many entries.
    Thinned(u32),
}

// The path of the entry that made a directory again, and that of the one that replaced it, if no whiteout
// deleted its files.
struct Back {
    made: PathBuf,
    by: Option<PathBuf>,
}

fn path_hash(image: &Path) -> [u8; 32] {
    sha2::Sha256::digest(image.as_os_str().as_bytes()).into()
}

impl<'a> Dropped<'a> {
    fn new(added: &'a Added) -> Self {
        Self {
            deleted: BTreeMap::new(),
            thinned: BTreeMap::new(),
            replaced: HashMap::new(),
            back: BTreeMap::new(),
            back_bytes: 0,
            added,
        }
    }

    // Record the whiteout that is about to delete `name` in `dir`, or to clear `dir`, which is at `image`.
    // `before` entries come before it.
    fn by_whiteout(&mut self, dir: &OwnedFd, image: &Path, name: &OsStr, before: u32) {
        let holds_some = |dir: &OwnedFd| !is_empty(dir).unwrap_or(false);
        let (mut path, held) = if name == ".wh..opq" {
            (image.to_path_buf(), holds_some(dir))
        } else {
            if matches!(stat_nofollow(dir, name, image), Ok(Some(_))) {
                if let Some(first) = self.thinned.get_mut(image) {
                    *first = before.min(*first);
                } else {
                    self.thinned.insert(image.to_path_buf(), before);
                }
            }
            // A symlink there is deleted itself, and not what it leads to.
            let sub = open_dir_handle(dir, name);
            (image.join(name), sub.is_ok_and(|sub| holds_some(&sub)))
        };
        if held {
            // This whiteout hides what lies beneath it too, whatever an entry makes there.
            while let Some(beneath) = first_in(&self.deleted, &path).cloned() {
                self.deleted.remove(&beneath);
            }
            // `join` can leave half of it empty.
            path.shrink_to_fit();
            self.deleted.insert(path, before);
        } else if let Some(after) = self.deleted.get_mut(&path) {
            *after = before.max(*after);
        }
    }

    // Record the entry `path`, which is about to go to `at`.
    fn by_entry(&mut self, at: Place<'_>, path: &Path, is_dir: bool) -> Result<()> {
        use rustix::fs::FileType;
        let reading = || format!("reading {}", shown(at.image.display(), SHOWN_MAX));
        let shown_dir = at.image.parent().unwrap_or(Path::new("/"));
        let Some(stat) = stat_nofollow(at.parent, at.name, shown_dir)? else {
            return self.added.add(at.parent, 1).with_context(reading);
        };
        if is_dir || FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Ok(());
        }
        let dir = open_dir_handle(at.parent, at.name).with_context(reading)?;
        let mut first = None;
        while let Some(beneath) = first_in(&self.thinned, at.image).cloned() {
            first = first.into_iter().chain(self.thinned.remove(&beneath)).min();
        }
        let by = if self.added.has_lower(&dir).with_context(reading)? {
            Replaced::ByEntry(path.to_path_buf())
        } else if let Some(after) = first {
            Replaced::Thinned(after)
        } else {
            return Ok(());
        };
        self.replaced.insert(path_hash(at.image), by);
        Ok(())
    }

    // The entry `path`, with `before` entries before it, made the directory `image`, which was not there.
    fn made_dir(&mut self, dest: Dest<'_>, path: &Path, image: &Path, before: usize) -> Result<()> {
        let replaced = (!self.replaced.is_empty())
            .then(|| self.replaced.get(&path_hash(image)))
            .flatten();
        let (by, after) = match replaced {
            Some(Replaced::ByEntry(by)) => (Some(by.clone()), 0),
            Some(Replaced::Thinned(after)) => (None, *after),
            None => match self.deleted.get(image) {
                Some(after) => (None, *after),
                None => return Ok(()),
            },
        };
        if after as usize > before {
            return Ok(());
        }
        let made = path.to_path_buf();
        if self
            .back
            .insert(image.to_path_buf(), Back { made, by })
            .is_none()
        {
            self.back_bytes += image.as_os_str().len() as u64;
        }
        // Past the limit, do not wait for an entry that replaces them: this one is back now.
        if self.back_bytes > MAX_RECORD_BYTES {
            return self.check(dest);
        }
        Ok(())
    }

    // Refuse the layer if lower files are back at its end. A later entry can replace the directory.
    fn check(&self, dest: Dest<'_>) -> Result<()> {
        for (image, Back { made, by }) in &self.back {
            let found = open_image_dir(dest.canon, image).ok().flatten();
            if found.is_some_and(|at| at.image == *image) {
                let by = by.as_ref().map_or_else(
                    || "a whiteout of the same layer deletes".to_owned(),
                    |by| {
                        let by = shown(by.display(), SHOWN_MAX);
                        format!("the entry {by} of the same layer replaces")
                    },
                );
                bail!(
                    "refusing entry {} in a layer: it makes the directory {}, whose lower files {by}, \
                     and runtimes disagree on whether they stay",
                    shown(made.display(), SHOWN_MAX),
                    shown(image.display(), SHOWN_MAX)
                );
            }
        }
        Ok(())
    }
}

// The first of the `paths` that is `dir` or lies in it. Those come right after each other.
fn first_in<'a, V>(paths: &'a BTreeMap<PathBuf, V>, dir: &Path) -> Option<&'a PathBuf> {
    let first = paths.range::<Path, _>((Included(dir), Unbounded)).next();
    first
        .map(|(path, _)| path)
        .filter(|path| path.starts_with(dir))
}

// The path that a clean `marker` deletes, or the directory that it clears.
fn deleted_path(marker: &Path) -> PathBuf {
    let dir = marker.parent().unwrap_or(Path::new(""));
    let name = marker.file_name().unwrap_or_default().as_bytes();
    match name.strip_prefix(b".wh.") {
        Some(name) if !is_opaque(marker) => dir.join(OsStr::from_bytes(name)),
        _ => dir.to_path_buf(),
    }
}

// Whether a whiteout deletes a path that another one deletes too, or has its directory at or in. Overlay
// storage cannot make the first one then, and does not load the layer. `markers` are sorted by path.
fn whiteouts_clash(markers: &[(&Path, usize)]) -> bool {
    let twice = |two: &[(&Path, usize)]| two[0].0 == two[1].0 && !is_opaque(two[0].0);
    let mut plain = markers.iter().filter(|(marker, _)| !is_opaque(marker));
    markers.windows(2).any(twice)
        || plain.any(|(marker, _)| {
            let path = deleted_path(marker);
            // What lies beneath a path comes right after it.
            let past = |marker: &Path| {
                path_order(marker.as_os_str().as_bytes(), path.as_os_str().as_bytes()).is_le()
            };
            let beneath = markers.partition_point(|(marker, _)| past(marker));
            let beneath = markers.get(beneath);
            beneath.is_some_and(|(marker, _)| marker.starts_with(&path))
        })
}

// Honor the whiteout markers that `read_paths_two_ways` gives, and record them in `dropped`.
fn apply_whiteouts(
    dest: Dest<'_>,
    markers: &[(&Path, u32)],
    mut dropped: Option<&mut Dropped<'_>>,
    applied: &mut Applied,
) -> Result<()> {
    for &(path, before) in markers {
        let Some(name) = path.file_name() else {
            continue;
        };
        if let Some(stripped) = name.as_bytes().strip_prefix(b".wh.") {
            let stripped = OsStr::from_bytes(stripped);
            let parent = path.parent().unwrap_or(Path::new(""));
            let dropped = dropped.as_deref_mut().map(|dropped| (dropped, before));
            apply_whiteout(dest, parent, stripped, dropped, applied)?;
        }
    }
    Ok(())
}

// Make the directory of each marker that `read_paths_two_ways` gives, in the order of their paths. One that
// the file system cannot hold is left out with a warning, and a lower file in its place stays, as unpack
// made none before TASK-1016.
fn make_marker_dirs(
    dest: Dest<'_>,
    marker_dirs: &[MarkerDir<'_>],
    added: &Added,
    applied: &mut Applied,
) -> Result<()> {
    let mut held = None;
    let mut unsure = Unsure::default();
    for (at, new) in marker_dirs.iter().enumerate() {
        let root = Root {
            added: Some(added),
            ..held_root(&mut held, dest.canon, new.dir)?
        };
        let made = make_one_marker_dir(root, dest, new, &mut unsure, applied)
            .with_context(|| format!("making {}", shown(new.dir.display(), SHOWN_MAX)));
        if matches!(made, Ok(true)) {
            unsure.made.first = None;
            if let Some((aside, image, _)) = unsure.aside.take() {
                remove_at(&aside.parent, &aside.kept, dest.given)?;
                forget_under(applied, &image, false);
            }
            continue;
        }
        let next = marker_dirs.get(at + 1).filter(|_| made.is_ok());
        let cleaned = unsure.clean_up(root, new.dir, next.map_or(Path::new(""), |next| next.dir));
        // The first error is the cause. The other one can name a file of the user that has another name now.
        if let (Err(first), Err(then)) = (&made, &cleaned) {
            bail!("{first:#}. The cleanup failed too: {then:#}");
        }
        made?;
        cleaned?;
        applied
            .marker_dir_refused
            .get_or_insert_with(|| shown(new.dir.display(), SHOWN_MAX));
    }
    Ok(())
}

fn make_one_marker_dir<'a>(
    root: Root<'_>,
    dest: Dest<'_>,
    new: &'a MarkerDir<'_>,
    unsure: &mut Unsure<'a>,
    applied: &mut Applied,
) -> Result<bool> {
    use rustix::fs::FileType;
    if let Some(file) = new.over() {
        let parent = file.parent().unwrap_or(Path::new(""));
        let found = open_dir_in_root_at(root, parent, Walk::Strict)?;
        if let (Some(Walked { dir, image, .. }), Some(name)) = (found, file.file_name()) {
            let image = image.join(name);
            if !new.keeps_file() {
                let at = Place {
                    parent: &dir,
                    name,
                    image: &image,
                };
                let shown_dir = dest.given.join(parent);
                let lower = stat_nofollow(&dir, name, &shown_dir)?;
                let is_dir = |mode| FileType::from_raw_mode(mode) == FileType::Directory;
                if lower.is_some_and(|stat| !is_dir(stat.st_mode)) {
                    // The directory in its place is no new name.
                    root.count(dir.as_fd(), -1)?;
                }
                replace_existing(at, &shown_dir, true, applied)?;
                forget_under(applied, &image, false);
            } else if let Some(aside) = set_aside(dir, name, &dest.given.join(parent))? {
                root.count(aside.parent.as_fd(), -1)?;
                unsure.aside = Some((aside, image, file.as_os_str().len()));
                #[cfg(test)]
                tests::step();
            }
        }
    }
    // No link is in the way, as a path through a lower one was refused.
    make_marker_dir(root, new.dir, new.from, &mut unsure.made)
}

// What only refused marker directories needed so far, on the path of the last one. The next one can share
// a part of it, so that part stays until one that does not. If each removed its own, many could make and
// remove the same directories again and again.
#[derive(Default)]
struct Unsure<'a> {
    made: MarkerParts,
    // The lower file whose place one of them takes, with its path in the image and where that ends.
    aside: Option<(Aside<'a>, PathBuf, usize)>,
}

impl Unsure<'_> {
    // Remove those on `path` that the path `next` does not go through. After an error, unpack ends, so this
    // puts the lower file back if its place is free, and else the error gives its other name.
    fn clean_up(&mut self, root: Root<'_>, path: &Path, next: &Path) -> Result<()> {
        let (bytes, next) = (path.as_os_str().as_bytes(), next.as_os_str().as_bytes());
        let shared = shared_len(bytes, next);
        let stays = |end: usize| end <= shared && ends_part(next, end);
        let MarkerParts { first, last } = self.made;
        let goes =
            |end: &usize| !stays(*end) && *end <= last && first.is_some_and(|first| *end >= first);
        let ends: Vec<usize> = ends_above(bytes)
            .chain([bytes.len()])
            .filter(goes)
            .collect();
        let removed = remove_empty_dirs(root, bytes, &ends);
        self.made.first = first.filter(|first| stays(*first));
        let failed = removed.is_err();
        let aside = self.aside.take_if(|(.., end)| failed || !stays(*end));
        let Some((aside, image, _)) = aside else {
            return removed;
        };
        let back = if failed && !aside.is_place_free() {
            Err(rustix::io::Errno::EXIST)
        } else {
            // The pair of the -1 of `make_one_marker_dir`.
            let back = aside.put_back();
            back.and_then(|()| root.count(aside.parent.as_fd(), 1))
        };
        let back = back.with_context(|| {
            let (image, kept) = (shown(image.display(), SHOWN_MAX), aside.kept.display());
            format!("keeping {image}, which is now {kept}")
        });
        if let (Err(first), Err(then)) = (&removed, &back) {
            bail!("{first:#}, and {then:#}");
        }
        removed.and(back)
    }
}

// A lower file that has another name while the directory in its place is made.
struct Aside<'a> {
    parent: OwnedFd,
    name: &'a OsStr,
    kept: OsString,
}

impl Aside<'_> {
    fn is_place_free(&self) -> bool {
        let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
        let there = rustix::fs::statat(&self.parent, self.name, flags);
        there.is_err_and(|e| e == rustix::io::Errno::NOENT)
    }

    fn put_back(&self) -> rustix::io::Result<()> {
        rustix::fs::renameat(&self.parent, &self.kept, &self.parent, self.name)
    }
}

// Give the file `name` in `parent` another name, unless a directory is there already. The name is random,
// so that no image can foresee it.
fn set_aside<'a>(parent: OwnedFd, name: &'a OsStr, shown_dir: &Path) -> Result<Option<Aside<'a>>> {
    use std::hash::{BuildHasher as _, Hasher as _};
    let Some(stat) = stat_nofollow(&parent, name, shown_dir)? else {
        return Ok(None);
    };
    if rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory {
        return Ok(None);
    }
    let random = std::hash::RandomState::new().build_hasher().finish();
    let kept = OsString::from(format!(".unpack-{random:x}"));
    rustix::fs::renameat(&parent, name, &parent, &kept)?;
    Ok(Some(Aside { parent, name, kept }))
}

// The identity of what is at `at`, a symlink itself and not its target.
fn inode_at(at: Place<'_>) -> Result<DirId> {
    rustix::fs::statat(at.parent, at.name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map(|stat| DirId::of(&stat))
        .with_context(|| format!("stat {}", shown(at.image.display(), SHOWN_MAX)))
}

// The identity of `file`, which is at `image`.
fn id_of(file: &OwnedFd, image: &Path) -> Result<DirId> {
    rustix::fs::fstat(file)
        .map(|stat| DirId::of(&stat))
        .with_context(|| format!("stat {}", shown(image.display(), SHOWN_MAX)))
}

// The start of the name of the directory in which AUFS keeps the files that have hard links. Docker
// compares no more than this.
const AUFS_LINKS: &[u8] = b".wh..wh.plnk";

// Whether a clean path starts in the AUFS link directory.
fn in_aufs_links(rel: &Path) -> bool {
    let first = rel.components().next();
    first.is_some_and(|part| part.as_os_str().as_bytes().starts_with(AUFS_LINKS))
}

// The mode, user ID and group ID that an entry gives.
type ModeAndOwner = (u32, Option<u32>, Option<u32>);

fn mode_and_owner(header: &tar::Header, read: &RefCell<Described>) -> ModeAndOwner {
    let (uid, gid) = go_owner(header, &read.borrow());
    (header.mode().unwrap_or(0) & 0o7777, uid, gid)
}

// A file that the layer stores in the AUFS link directory (TASK-862). Docker's storage drivers
// without overlay do not extract it. They look a hard link into that directory up by its last part
// alone, and make a file of its own with the kept file's bytes, mode and owner. Here all are one
// file.
struct Kept {
    // Where `unpack` wrote it.
    image: PathBuf,
    given: ModeAndOwner,
    capability: Option<Capability>,
    // Another entry wrote to the same place, or the layer keeps a second file of this name. Docker
    // writes that one over the first and does not cut it to length.
    replaced: bool,
}

// Refuse an entry that lands at `image` if a PAX global header names that path or one above it,
// or if it is no directory and lies above such a name. Pass 1 compared the paths as written, so
// this finds an entry written through one of the layer's own links.
fn check_globals(globals: &BTreeSet<PathBuf>, image: &Path, is_dir: bool) -> Result<()> {
    let landed = image.strip_prefix("/").unwrap_or(image);
    // Sorted by component, a path comes right after the name above it and right before the
    // names beneath it.
    let mut to = globals.range::<Path, _>((Unbounded, Included(landed)));
    let mut from = globals.range::<Path, _>((Included(landed), Unbounded));
    let name = to
        .next_back()
        .filter(|name| landed.starts_with(name))
        .or_else(|| {
            from.next()
                .filter(|name| !is_dir && name.starts_with(landed))
        });
    name.map_or(Ok(()), |name| Err(global_in_use(name)))
}

// The second pass over one layer, which writes its entries.
struct Extraction<'a> {
    dest: Dest<'a>,
    // The root, opened at the first entry and held for the pass, so an entry does not open it
    // again by path.
    root: Option<OwnedFd>,
    // The symlinks this layer writes, by identity. The walk to an entry's parent follows only
    // these (TASK-430): a path through one of them to a lower layer's link would otherwise get
    // past pass 1, which reads the path's text only.
    own_links: std::collections::HashSet<DirId>,
    // Whether `make_dir_in_root` still tries openat2.
    fast: bool,
    // The files in the AUFS link directory, by the last part of their name.
    kept: HashMap<OsString, Kept>,
    // The names of the layer's PAX global headers that come after an entry or whiteout. None lies
    // beneath another: pass 1 refused that.
    globals: BTreeSet<PathBuf>,
    // The paths of the layer's entries as written, how many of them it wrote so far, and the files among
    // those that landed at another path, through a link of the layer.
    entries: &'a Entries,
    count: usize,
    moved: HashSet<DirId>,
    // `None` if no entry can land where another one did.
    dropped: Option<Dropped<'a>>,
    // The bytes before the entry that tar handed out last.
    described: Rc<RefCell<Described>>,
}

impl Extraction<'_> {
    // Write the entry `e`, which is not a marker, at its `path` in the image.
    fn extract_entry<R: Read>(
        &mut self,
        e: &mut tar::Entry<'_, R>,
        path: &Path,
        applied: &mut Applied,
    ) -> Result<()> {
        let rel = entry_rel(path)?;
        // Only `/` or `.`, or no name: that is `dest` itself, which tar leaves alone.
        let Some(name) = rel.file_name().map(OsStr::to_os_string) else {
            return Ok(());
        };
        // The parent is walked inside the image, so a symlink this layer made earlier is
        // followed as the runtime follows it. tar resolved it on the host. A symlink from an
        // earlier layer was refused in pass 1 when the path names it (TASK-315), and here when
        // the walk reaches it through one of this layer's links (TASK-430).
        let parent_rel = rel.parent().unwrap_or(Path::new(""));
        let extracting = || format!("extracting {}", shown(path.display(), SHOWN_MAX));
        let held =
            held_root(&mut self.root, self.dest.canon, parent_rel).with_context(extracting)?;
        let root = Root {
            added: self.dropped.as_ref().map(|dropped| dropped.added),
            ..held
        };
        let Walked {
            dir: parent,
            image: parent_image,
            made,
        } = make_dir_in_root(root, parent_rel, &self.own_links, &mut self.fast)
            .with_context(extracting)?;
        applied.make(made as u64 + 1)?;
        let image = parent_image.join(&name);
        applied.aufs_dirs |= image.as_os_str().as_bytes()[1..].starts_with(AUFS_DIRS);
        let at = Place {
            parent: &parent,
            name: &name,
            image: &image,
        };
        let kind = e.header().entry_type();
        check_globals(&self.globals, &image, kind.is_dir())?;
        // Docker's cleaned name keeps a leading `/`, so such a name keeps no file.
        let keep = kind.is_file() && !path.has_root() && in_aufs_links(&rel);
        if let Some(kept) = self.kept.get_mut(&name) {
            kept.replaced |= kept.image == image;
        }
        if let Some(dropped) = &mut self.dropped {
            dropped.by_entry(at, path, kind.is_dir())?;
        }
        replace_existing(
            at,
            &self.dest.given.join(parent_rel),
            kind.is_dir(),
            applied,
        )?;
        // The mask clears the bits on disk; remember where, so the report can say so.
        let setid = SetId::of(e.header(), &self.described);
        applied.mark_setid(&image, setid)?;
        // On anything else, capabilities do nothing.
        let capability = (kind.is_file() || kind.is_hard_link() || is_refused_type(kind))
            .then(|| file_capability(&self.described.borrow()))
            .flatten();
        applied.mark_capability(&image, capability);
        // Linux keeps no `user.` attribute on a symlink, device or FIFO.
        let has = kind.is_file() || kind.is_dir() || kind.is_hard_link();
        let origin = has.then(|| fuse_origin(&self.described.borrow())).flatten();
        applied.mark_origin(&image, origin.clone());
        if kind.is_hard_link() {
            let (target, file) = hard_link_in_root(root, e, path, at)?;
            self.check_aufs_link(e, path, at, &target, capability, applied)?;
            if applied.lower_target.is_none() {
                applied.lower_target = self.lower_target(e, path, &target, &file)?;
            }
            let given = (setid, capability, origin);
            link_mode(e, &image, &target, &file, given, applied)?;
            applied.mark_node(&image, applied.nodes.get(&target).copied())?;
        } else if kind.is_dir() {
            let new = put_dir(at, e.header().mode().map_err(escape_tar_err)?, applied)?;
            if let Some(dropped) = self.dropped.as_mut().filter(|_| new) {
                dropped.made_dir(self.dest, path, &image, self.count)?;
            }
            self.note_inode(at, false, keep, applied)?;
            set_dir_mtime(at, e.header())?;
        } else {
            // tar writes through the parent the walk opened, as /proc/self/fd/N/<name>, so the
            // kernel starts from that directory. The path stays short however deep the entry is
            // (a full host path past PATH_MAX failed, TASK-251), and a symlink swapped into the
            // path after the walk cannot move the write. `chmod_fd` already relies on /proc.
            let target = Path::new(&format!("/proc/self/fd/{}", parent.as_raw_fd())).join(&name);
            let unpacked = e.unpack(&target).map_err(escape_tar_err).with_context(|| {
                format!(
                    "extracting {} through /proc/self/fd (is /proc mounted?)",
                    shown(image.display(), SHOWN_MAX)
                )
            })?;
            // tar leaves a file its default mode where it cannot read one. `read_two_ways` passed only a
            // mode that Go reads as 0, and Docker sets that.
            if let (tar::Unpacked::File(file), Err(_)) = (unpacked, e.header().mode()) {
                rustix::fs::fchmod(&file, rustix::fs::Mode::empty()).with_context(|| {
                    format!("setting the mode of {}", shown(image.display(), SHOWN_MAX))
                })?;
            }
            self.note_inode(at, kind.is_symlink(), keep, applied)?;
        }
        if !kind.is_hard_link() {
            applied.mark_node(&image, Node::of(e.header()))?;
        }
        // Without that warning, the target of a hard link is a file of the layer too. After it, none is needed.
        if applied.lower_target.is_none() && !kind.is_dir() && image.strip_prefix("/") != Ok(&*rel)
        {
            self.moved.insert(inode_at(at)?);
        }
        if keep {
            applied.record(&image)?;
            let kept = Kept {
                image,
                given: mode_and_owner(e.header(), &self.described),
                capability,
                replaced: self.kept.contains_key(&name),
            };
            self.kept.insert(name, kept);
        }
        Ok(())
    }

    // The warning about the hard link `e` to the `file` at `target` in the image, if overlay storage cannot
    // load its layer (TASK-1098). Docker and podman unpack each layer there into a directory of its own, so the
    // link finds only what its layer wrote before it, and follows only links of that layer. Storage that
    // unpacks over the layers below finds the file that `unpack` finds.
    fn lower_target<R: Read>(
        &self,
        e: &tar::Entry<'_, R>,
        path: &Path,
        target: &Path,
        file: &OwnedFd,
    ) -> Result<Option<String>> {
        let (src, parent, name) = hard_link_rel(e, path)?;
        let landed = target.strip_prefix("/").unwrap_or(target);
        // The walk that found the target took any link, and this one fails at a link of a lower layer.
        let through_lower = landed != parent.join(name)
            && self.root.as_ref().is_some_and(|fd| {
                let (path, fd) = (self.dest.canon, fd.as_fd());
                let own = Some(&self.own_links);
                let added = None;
                walk_in_root_at(Root { path, fd, added }, &parent, Walk::Strict, own).is_err()
            });
        let why = if through_lower {
            "reaches its target through a symlink of a lower layer"
        } else if self.entries.has_in_first(self.count, landed)
            || self.moved.contains(&id_of(file, target)?)
        {
            return Ok(None);
        } else {
            "has a file of a lower layer as its target"
        };
        Ok(Some(format!(
            "overlay storage, as Docker and podman normally use it, cannot load a layer of the image: its \
             hard link {} to {} {why}",
            shown(path.display(), SHOWN_MAX),
            shown(src.display(), SHOWN_MAX)
        )))
    }

    // Bring the records of files by identity up to date with the entry just written at `at`, which is
    // no hard link.
    fn note_inode(
        &mut self,
        at: Place<'_>,
        symlink: bool,
        keep: bool,
        applied: &mut Applied,
    ) -> Result<()> {
        if !symlink && !keep && applied.linked.is_empty() && applied.aufs_files.is_empty() {
            return Ok(());
        }
        let id = inode_at(at)?;
        // A new file can take the inode number of a linked file that is gone.
        applied.linked.remove(&id);
        applied.linked_origins.remove(&id);
        applied.aufs_files.remove(&id);
        if symlink {
            self.own_links.insert(id);
        } else if keep {
            applied.aufs_files.insert(id);
        }
        Ok(())
    }

    // Refuse the hard link `e`, made at `at` to the file at `target` in the image, where a runtime
    // makes another file of it (see `Kept`). An honest AUFS layer passes: the link and the kept file
    // are one inode there, so their entries agree, and each link names the kept file itself. Without
    // a kept file such a runtime fails, so no image runs that differs from this tree. The link's
    // `capability` can differ from the kept file's, as such an image unpacked before `unpack` read it.
    fn check_aufs_link<R: Read>(
        &self,
        e: &mut tar::Entry<'_, R>,
        path: &Path,
        at: Place<'_>,
        target: &Path,
        capability: Option<Capability>,
        applied: &mut Applied,
    ) -> Result<()> {
        let (src, parent, name) = hard_link_rel(e, path)?;
        if src.has_root() || !in_aufs_links(&parent) {
            if applied.aufs_files.is_empty() {
                return Ok(());
            }
            if applied.aufs_files.contains(&inode_at(at)?) {
                bail!(
                    "refusing hard link {} to {}: that is another name of an AUFS file, and some \
                     container runtimes make a file of its own for each name",
                    shown(path.display(), SHOWN_MAX),
                    shown(src.display(), SHOWN_MAX)
                );
            }
            return Ok(());
        }
        let Some(kept) = self.kept.get(&name) else {
            return Ok(());
        };
        if kept.image != target
            || kept.replaced
            || kept.given != mode_and_owner(e.header(), &self.described)
        {
            bail!(
                "refusing hard link {} to {}: some container runtimes give it the content, mode \
                 and owner of the AUFS file {}, which can differ from the link's",
                shown(path.display(), SHOWN_MAX),
                shown(src.display(), SHOWN_MAX),
                shown(kept.image.display(), SHOWN_MAX)
            );
        }
        if kept.capability != capability {
            applied.doubt_capability(at.image);
        }
        Ok(())
    }
}

// Honor one whiteout marker. `stripped` is the marker name minus the `.wh.` prefix, so an
// opaque marker (`.wh..wh..opq`) arrives as `.wh..opq`. The parent is opened with
// `dest` as the root, and the deletion runs relative to that open directory. A path is never
// resolved twice, so a symlink swapped in after that (a local user with write access inside
// `dest`) cannot carry the deletion outside.
// The setuid/setgid record is updated only where something is deleted, after every early
// return, so a marker that deletes nothing (one in an absent directory) cannot erase it.
fn apply_whiteout(
    dest: Dest<'_>,
    parent: &Path,
    stripped: &OsStr,
    dropped: Option<(&mut Dropped<'_>, u32)>,
    applied: &mut Applied,
) -> Result<()> {
    // `.wh.` alone, or a marker naming `.`/`..`/a path, is not a single-file deletion. Pass 1 refused
    // these already.
    if stripped.is_empty()
        || stripped == "."
        || stripped == ".."
        || stripped.as_bytes().contains(&b'/')
    {
        return Ok(());
    }
    // The joined path is for messages only; `None` is a `..` or an absolute entry path.
    let Some(shown_dir) = safe_join(dest.given, parent) else {
        return Ok(());
    };
    // `image` is where the walk landed, so a marker under `lib -> usr/lib` clears the record
    // of the file it deleted, under `/usr/lib`.
    let Some(Walked { dir, image, .. }) = open_dir_in_root(dest.canon, parent)? else {
        return Ok(()); // absent, or not a directory — nothing to delete
    };
    if let Some((dropped, before)) = dropped {
        dropped.by_whiteout(&dir, &image, stripped, before);
    }
    if stripped == ".wh..opq" {
        // An opaque marker clears the directory's contents, not the directory.
        clear_dir(&dir, &shown_dir)?;
        forget_under(applied, &image, true);
    } else {
        remove_at(&dir, stripped, &shown_dir)?;
        forget_under(applied, &image.join(stripped), false);
    }
    Ok(())
}

// The OCI rule for an entry over an existing path: a directory over a directory keeps the
// directory, and anything else replaces what is there. tar replaces only a regular file (a
// hard link, a symlink over a directory, a type change all fail), so remove the rest here,
// through the opened parent as a whiteout does, so no path is resolved twice.
// `shown_dir` names the entry's parent in messages.
fn replace_existing(
    at: Place<'_>,
    shown_dir: &Path,
    entry_is_dir: bool,
    applied: &mut Applied,
) -> Result<()> {
    use rustix::fs::FileType;
    let Place {
        parent: dir,
        name,
        image,
    } = at;
    let Some(stat) = stat_nofollow(dir, name, shown_dir)? else {
        return Ok(());
    };
    let was_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
    if was_dir && entry_is_dir {
        return Ok(());
    }
    remove_at(dir, name, shown_dir)?;
    // The caller sets the path's own setid record next, so dropping it here costs nothing.
    if was_dir {
        forget_under(applied, image, false);
    }
    Ok(())
}

// A hard link's target is walked inside the image too, and the link is made between the two
// opened parents. linkat never follows a symlink, as link(2) does not. Returns the target's path in the
// image, and a handle to the file there, opened before the link: by the link's name, `link_mode` could
// reach a file that another user put in its place.
fn hard_link_in_root<R: Read>(
    root: Root<'_>,
    e: &mut tar::Entry<'_, R>,
    path: &Path,
    at: Place<'_>,
) -> Result<(PathBuf, OwnedFd)> {
    use rustix::fs::{AtFlags, Mode, OFlags};
    let (src, src_parent, src_name) = hard_link_rel(e, path)?;
    let shown_src = || shown(src.display(), SHOWN_MAX);
    let Some(Walked {
        dir: src_dir,
        image: src_image,
        ..
    }) = open_dir_in_root_at(root, &src_parent, Walk::Strict)?
    else {
        bail!("hard link target {} does not exist", shown_src());
    };
    let linking = || {
        format!(
            "hard linking {} to {}",
            shown_src(),
            shown(path.display(), SHOWN_MAX)
        )
    };
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file =
        rustix::fs::openat(&src_dir, &src_name, flags, Mode::empty()).with_context(linking)?;
    rustix::fs::linkat(&src_dir, &src_name, at.parent, at.name, AtFlags::empty())
        .with_context(linking)?;
    #[cfg(test)]
    tests::step();
    Ok((src_image.join(src_name), file))
}

// Docker sets a hard-link entry's mode on the file that the link and its target share, unless
// that file is a symlink (TASK-375). Do the same, with the setuid and setgid bits cleared as
// for any entry, and note the bits, the capabilities and the origin for that file, which
// `settle_links` gives every name of it.
fn link_mode<R: Read>(
    e: &mut tar::Entry<'_, R>,
    image: &Path,
    target: &Path,
    file: &OwnedFd,
    (setid, capability, origin): (Option<SetId>, Option<Capability>, Option<PathBuf>),
    applied: &mut Applied,
) -> Result<()> {
    use rustix::fs::FileType;
    let stat = rustix::fs::fstat(file)
        .with_context(|| format!("stat {}", shown(target.display(), SHOWN_MAX)))?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
        if let Some(setid) = applied.setid.get_mut(image) {
            setid.symlink = true;
        }
        applied.origins.remove(image);
        applied.mark_capability(image, None);
        return Ok(());
    }
    // Where tar cannot read the mode, `read_two_ways` passed only one that Go reads as 0, and Docker sets
    // that.
    let stored = e.header().mode().unwrap_or(0);
    let mode = stored & 0o7777 & !0o6000;
    chmod_fd(file, mode, image)?;
    let id = DirId::of(&stat);
    applied.link_names(id, target, image, setid)?;
    let capability = capability.filter(|_| !applied.nodes.contains_key(target));
    let before = applied.linked.get(&id);
    let layer = before.map_or(applied.layer, |file| file.layer);
    // On a mounted overlay, the link and its target become a new file, and any other name that a lower
    // layer gave the old one keeps that.
    if layer != applied.layer && before.is_some_and(|file| file.capability != capability) {
        applied.doubt_capability(image);
    }
    let linked = Linked {
        setid,
        capability,
        layer,
    };
    applied.linked.insert(id, linked);
    applied.link_origin(id, target, origin);
    Ok(())
}

// Give every name of a hard-linked file the setuid or setgid state, the capabilities and the origin that
// the last entry set on that file. Where a mounted overlay keeps an earlier state, the name gets the rights
// of both. A name that a later entry replaced or a whiteout deleted is another file now, or
// none, and keeps what its own entry said. So does a name whose parent now resolves through a
// symlink to another directory, as it names the file only by that path, and a name that is a
// directory now: a hard-linked file never is, but a new directory can reuse its inode.
pub(super) fn settle_links(dest_canon: &Path, applied: &mut Applied) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    let names = std::mem::take(&mut applied.linked_names);
    for (image, name_of) in &names {
        let (Some(parent), Some(name)) = (image.parent(), image.file_name()) else {
            continue;
        };
        let found = match open_image_dir(dest_canon, parent) {
            // A later layer put a file in place of the directory.
            Err(e) if e.downcast_ref() == Some(&rustix::io::Errno::NOTDIR) => continue,
            found => found?,
        };
        let Some(Walked {
            dir,
            image: resolved,
            ..
        }) = found
        else {
            continue;
        };
        if resolved != parent {
            continue;
        }
        let Ok(stat) = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            continue;
        }
        let id = DirId::of(&stat);
        if let Some(file) = applied.linked.get(&id) {
            let (last, capability) = (file.setid, file.capability);
            // A name that is no longer of the file that its record says has no state of its own.
            let own = if name_of.file == id {
                applied.copies[name_of.copy].setid
            } else {
                last
            };
            let setid = applied.settle_setid(image, own, last);
            applied.mark_setid(image, setid)?;
            applied.mark_capability(image, capability);
            applied.linked_left.insert(id);
        }
        if let Some(origin) = applied.linked_origins.get(&id).cloned() {
            applied.mark_origin(image, Some(origin));
        }
    }
    applied.linked_names = names;
    Ok(())
}

// Give a directory the time that tar would (1 for a 0). In a build with a Rust below 1.99, tar opens
// the directory for that, which fails when its owner cannot read it.
fn set_dir_mtime(at: Place<'_>, header: &tar::Header) -> Result<()> {
    use rustix::fs::{AtFlags, Timespec, Timestamps, UTIME_OMIT};
    let Ok(mtime) = header.mtime() else {
        return Ok(());
    };
    let time = |tv_sec, tv_nsec| Timespec { tv_sec, tv_nsec };
    let times = Timestamps {
        last_access: time(0, UTIME_OMIT),
        last_modification: time(mtime.max(1).cast_signed(), 0),
    };
    rustix::fs::utimensat(at.parent, at.name, &times, AtFlags::SYMLINK_NOFOLLOW).with_context(
        || {
            format!(
                "setting the time of {}",
                shown(at.image.display(), SHOWN_MAX)
            )
        },
    )
}

// Make the directory of an entry, or keep the one that is there, and set its mode. tar sets the mode
// by path, and what is at that path can be a link by then. Here the mode goes to the directory that
// was opened, never through a link. Returns whether it made the directory.
//
// When the mode lacks owner rwx, a user who is not root could not write the entries that follow, so
// record it for `restore_dir_modes` and leave the directory open to its owner until then.
fn put_dir(at: Place<'_>, mode: u32, applied: &mut Applied) -> Result<bool> {
    let image = at.image;
    let shown_image = || shown(image.display(), SHOWN_MAX);
    let wanted = mode & 0o7777 & !0o6000;
    let open = wanted | 0o700;
    let new = make_dir_with(at.parent.as_fd(), at.name, open)
        .with_context(|| format!("making {}", shown_image()))?;
    #[cfg(test)]
    tests::step();
    let fd = open_dir_handle(at.parent, at.name)
        .with_context(|| format!("opening {}", shown_image()))?;
    #[cfg(test)]
    tests::step();
    set_dir_mode(at.parent, &fd, new == 1, open, image)?;
    applied.mark_mode(image, mode & 0o7777);
    if wanted & 0o700 == 0o700 {
        applied.dir_modes.remove(image);
    } else if applied
        .dir_modes
        .insert(image.to_path_buf(), wanted)
        .is_none()
    {
        applied.record(image)?;
    }
    Ok(new == 1)
}

// Set each held-back directory mode, children before parents: `Path` orders by component, so
// a directory's descendants sort right after it, and the reverse walk reaches them first, while
// every directory above is still open to its owner. A directory that a later layer removed or
// replaced is skipped. `put_dir` gave each one its mode with owner rwx, so this only takes bits away. A
// directory that another user put in its place meanwhile gains none either.
pub(super) fn restore_dir_modes(
    dest_canon: &Path,
    modes: &std::collections::BTreeMap<PathBuf, u32>,
) -> Result<()> {
    use rustix::io::Errno;
    for (image, &mode) in modes.iter().rev() {
        let Some(name) = image.file_name() else {
            continue;
        };
        let Some(Walked { dir: parent, .. }) =
            open_image_dir(dest_canon, image.parent().unwrap_or(Path::new("/")))?
        else {
            continue;
        };
        let fd = match open_dir_handle(&parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("opening {}", shown(image.display(), SHOWN_MAX)))
            }
        };
        chmod_fd(&fd, mode & dir_mode(&fd, image)?, image)?;
    }
    Ok(())
}

// Join `rel` under `dest`, refusing any component that could escape it (`..`, absolute).
fn safe_join(dest: &Path, rel: &Path) -> Option<PathBuf> {
    let mut out = dest.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => return None, // ParentDir / RootDir / Prefix would escape dest
        }
    }
    Some(out)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
