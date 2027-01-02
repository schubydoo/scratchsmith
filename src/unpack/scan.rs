//! Read a whole layer before it changes anything, and refuse one that a container runtime would
//! place another way.

use super::blobs::SPOOL_BUF;
use super::headers::{
    device_number, global_header_names, is_refused_type, is_sparse, overlay_attribute,
    read_two_ways, refuse_zero_byte,
};
use super::limits::{
    escape_tar_err, shown, MAX_DIRS_PER_ENTRY, MAX_IMAGE_PATH, MAX_LAYER_PATHS, MAX_LAYER_RECORDS,
    SHOWN_MAX,
};
#[cfg(test)]
use super::sorted::count_read;
use super::sorted::{ends_above, ends_part, longest, path_order, shared_len, Beneath};
use super::walk::{deepest_dir, open_dir_handle, open_root};
use anyhow::{anyhow, bail, Context, Result};
use rustix::fs::FileType;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

// An entry's path inside the image, read as tar reads it: leading `/` and `.` parts drop, and a
// `..` part is refused loudly, since a silently-dropped entry ships a rootfs that does not match
// the image.
pub(super) fn entry_rel(path: &Path) -> Result<PathBuf> {
    let mut rel = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(n) => rel.push(n),
            Component::ParentDir => bail!(
                "refusing to extract an entry that escapes the target: {}",
                shown(path.display(), SHOWN_MAX)
            ),
            _ => {}
        }
    }
    Ok(rel)
}

// A whiteout marker's path, cleaned inside the image root as Docker cleans it (Go's
// `filepath.Clean`): `.` parts drop, and `..` takes back the part before it, so
// `etc/../etc/.wh.keep` deletes `etc/keep` (TASK-250). A rooted path cannot climb above `/`,
// so `/../etc/.wh.keep` is `/etc/.wh.keep`, and the leading `/` then drops as an entry's does.
// A relative path whose `..` climbs above the root is refused, as Docker refuses it.
pub(super) fn clean_marker_path(path: &Path) -> Result<PathBuf> {
    let rooted = path.has_root();
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(n) => clean.push(n),
            Component::ParentDir if !clean.pop() && !rooted => bail!(
                "refusing a whiteout that leaves the image root: {}",
                shown(path.display(), SHOWN_MAX)
            ),
            _ => {}
        }
    }
    Ok(clean)
}

// What one layer holds, read before anything is written: its whiteout markers as stored, and
// every other entry's path in the image with whether it is a directory, and where it first
// comes in the tar and what it is there, since extraction goes in tar order.
pub(super) struct LayerScan {
    pub(super) markers: Vec<PathBuf>,
    // How many entries come before each marker in the tar.
    entries_before: Vec<u32>,
    pub(super) entries: Entries,
    // The names of its PAX global headers after an entry or whiteout, as `global_name` cleans them.
    pub(super) globals: BTreeSet<PathBuf>,
    // The names of those before every entry and whiteout. A runtime acts on them before it writes
    // anything of this layer, so what the layer adds does not count.
    pub(super) leading: BTreeSet<PathBuf>,
    // The warning about the first entry of a type that Docker and podman refuse.
    pub(super) refused_type: Option<String>,
    pub(super) root: RootEntries,
}

// What a layer's entries for the image root say.
#[derive(Default)]
pub(super) struct RootEntries {
    // The path of the last one without a leading `/`.
    last: Option<PathBuf>,
    // The warning about the first one that is no directory.
    pub(super) file: Option<String>,
    // The mode of the last directory, and its path as a message shows it.
    pub(super) mode: Option<(u32, String)>,
}

impl RootEntries {
    fn add(&mut self, path: &Path, header: &tar::Header) -> Result<()> {
        refuse_second_root(path, &mut self.last)?;
        let kind = header.entry_type();
        if kind.is_dir() {
            let mode = header.mode().map_err(escape_tar_err)? & 0o7777;
            self.mode = Some((mode, shown(path.display(), SHOWN_MAX)));
        } else if !is_refused_type(kind) {
            // One of a refused type has its warning already.
            self.file.get_or_insert_with(|| root_file_warning(path));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lower {
    Link,
    Dir,
    // A file of any other type.
    Other,
    Absent,
    // The lookup failed, so what is there is not known.
    Failed(rustix::io::Errno),
}

// One path that the layer adds, whose bytes `Entries` holds.
#[allow(clippy::struct_excessive_bools)] // Each is a fact of its own.
pub(super) struct LayerEntry {
    start: u32,
    len: u32,
    // Where it first comes among the layer's entries.
    first: u32,
    // A directory at every point the layer adds the path, so a later directory entry does not
    // hide an earlier file or symlink that a whiteout beneath it would act through (TASK-429).
    dir: bool,
    first_dir: bool,
    // A symlink, or a hard link, which can be one, at some point.
    link: bool,
    // Something beneath it lies in a directory that has no entry before it.
    gaps: bool,
}

// The paths that a layer adds, each once, sorted by component, so what lies beneath a path comes
// right after it. They share one buffer: 4,000,000 short names in a map of `PathBuf`s took over
// half a GiB (TASK-845).
#[derive(Default)]
pub(super) struct Entries {
    bytes: Vec<u8>,
    list: Vec<LayerEntry>,
    // The first in the tar of the entries that lie beneath a file or link of the layer, so can land
    // anywhere. This and `loose` are places in `list`.
    through_link: Option<u32>,
    // The entries in a directory that has no entry before them.
    loose: Vec<u32>,
    // The first in the tar of the entries whose path an earlier one has: its place in the tar, and
    // where `bytes` holds the path.
    repeated: Option<(u32, u32, u32)>,
    // Whether some paths have a leading `/`, and whether some have none.
    rooted: bool,
    plain: bool,
}

impl Entries {
    // Every entry in tar order, a path that repeats too. `sort` comes after the last.
    fn push(&mut self, rel: &Path, dir: bool, link: bool, rooted: bool) -> Result<()> {
        let rel = rel.as_os_str().as_bytes();
        self.rooted |= rooted;
        self.plain |= !rooted;
        self.list.push(LayerEntry {
            start: u32::try_from(self.bytes.len())?,
            len: u32::try_from(rel.len())?,
            first: u32::try_from(self.list.len())?,
            dir,
            first_dir: dir,
            link,
            gaps: false,
        });
        self.bytes.extend_from_slice(rel);
        Ok(())
    }

    fn sort(&mut self) {
        let Self {
            bytes,
            list,
            repeated,
            ..
        } = self;
        let path = |entry: &LayerEntry| path_in(bytes, entry);
        list.sort_unstable_by(|a, b| path_order(path(a), path(b)).then(a.first.cmp(&b.first)));
        list.dedup_by(|later, first| {
            let same = path(later) == path(first);
            if same {
                first.dir &= later.dir;
                first.link |= later.link;
                if repeated.is_none_or(|(known, ..)| later.first < known) {
                    *repeated = Some((later.first, later.start, later.len));
                }
            }
            same
        });
        self.find_gaps();
    }

    // Set `gaps`, `through_link` and `loose`. What lies beneath a path comes right after it, so `above`
    // holds the entries above the one at hand, each with whether what lies beneath it lies beneath a file
    // or link.
    fn find_gaps(&mut self) {
        let Self {
            bytes,
            list,
            through_link,
            loose,
            ..
        } = self;
        let mut above: Vec<(usize, bool)> = Vec::new();
        let mut last: &[u8] = b"";
        for at in 0..list.len() {
            let path = path_in(bytes, &list[at]);
            let shared = shared_len(last, path);
            last = path;
            let holds = |end: usize| end <= shared && end < path.len() && ends_part(path, end);
            while above
                .pop_if(|(up, _)| !holds(list[*up].len as usize))
                .is_some()
            {}
            let parent = path.iter().rposition(|&byte| byte == b'/');
            let through = above.last().is_some_and(|(_, through)| *through);
            let up = above.last().map(|(up, _)| &list[*up]);
            let place = u32::try_from(at).unwrap_or(u32::MAX);
            let first = list[at].first;
            if through && through_link.is_none_or(|known| first < list[known as usize].first) {
                *through_link = Some(place);
            }
            let whole = up.is_some_and(|up| parent == Some(up.len as usize) && up.first < first);
            if parent.is_some() && !whole {
                loose.push(place);
                // Above one that is set, all are.
                for (up, _) in above.iter().rev() {
                    if std::mem::replace(&mut list[*up].gaps, true) {
                        break;
                    }
                }
            }
            above.push((at, through || !list[at].dir));
        }
    }

    fn path(&self, entry: &LayerEntry) -> &[u8] {
        path_in(&self.bytes, entry)
    }

    // All of them, to follow a path down.
    fn all<'a>(&'a self) -> Beneath<'a, LayerEntry, impl Fn(&LayerEntry) -> &'a [u8]> {
        Beneath::new(&self.list, |entry: &LayerEntry| self.path(entry))
    }

    // Whether `path` is one of the first `n` entries of the tar.
    pub(super) fn has_in_first(&self, n: usize, path: &Path) -> bool {
        let path = path.as_os_str().as_bytes();
        let found = self
            .list
            .binary_search_by(|entry| path_order(self.path(entry), path));
        found.is_ok_and(|at| (self.list[at].first as usize) < n)
    }

    // The path of the first entry that repeats one. `a` and `/a` are two paths to the runtimes that
    // refuse such a layer, so `None` if the entries have paths of both forms. Whiteouts are no entries
    // here: `apply_layer` checks them on their own.
    pub(super) fn repeated(&self) -> Option<&Path> {
        let (_, start, len) = self.repeated.filter(|_| !(self.rooted && self.plain))?;
        Some(as_path(&self.bytes[start as usize..][..len as usize]))
    }

    // Whether the layer has an entry or one of its `markers`, sorted by path, beneath `dir`. With no
    // entry for `dir`, overlay storage, but for that of containerd, then shows a new directory there, with
    // the mode 0755. It can say no for a `dir` that has an entry.
    pub(super) fn beneath(&self, dir: &[u8], markers: &[(&Path, usize)]) -> bool {
        // What lies beneath a path comes right after it.
        let before = |path: &[u8]| path_order(path, dir).is_lt();
        let entry = self.list.partition_point(|e| before(self.path(e)));
        let entry = self.list.get(entry).map(|e| self.path(e));
        let marker = markers.partition_point(|m| before(m.0.as_os_str().as_bytes()));
        let marker = markers.get(marker).map(|m| m.0.as_os_str().as_bytes());
        [entry, marker].into_iter().flatten().any(|path| {
            path.len() > dir.len() && path.starts_with(dir) && ends_part(path, dir.len())
        })
    }

    // Whether one of them can land where another one of the layer did: a path repeats, or lies beneath a
    // file or link of the layer.
    pub(super) fn can_meet(&self) -> bool {
        self.repeated.is_some() || self.through_link.is_some()
    }

    // The number of paths.
    pub(super) fn len(&self) -> usize {
        self.list.len()
    }
}

fn path_in<'a>(bytes: &'a [u8], entry: &LayerEntry) -> &'a [u8] {
    &bytes[entry.start as usize..][..entry.len as usize]
}

fn as_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

// `markers` by path, each with its place in the tar, which orders those of one path.
pub(super) fn markers_by_path(markers: &[PathBuf]) -> Vec<(&Path, usize)> {
    let mut by_path: Vec<(&Path, usize)> = markers.iter().map(PathBuf::as_path).zip(0..).collect();
    by_path.sort_unstable_by(|(a, at), (b, bt)| {
        path_order(a.as_os_str().as_bytes(), b.as_os_str().as_bytes()).then(at.cmp(bt))
    });
    by_path
}

// Whether a marker is an opaque one, which clears its directory.
pub(super) fn is_opaque(marker: &Path) -> bool {
    marker
        .file_name()
        .is_some_and(|name| name == ".wh..wh..opq")
}

// A whiteout marker, matched on the name's bytes, so a name that is not UTF-8 is one too
// (TASK-311, TASK-343).
pub(super) fn is_marker(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n.as_bytes().starts_with(b".wh."))
}

// What the paths of one layer took so far.
struct Charged {
    bytes: u64,
    records: u64,
    // MAX_LAYER_RECORDS, but for a test.
    max_records: u64,
}

impl Charged {
    fn up_to(max_records: u64) -> Self {
        Self {
            bytes: 0,
            records: 0,
            max_records,
        }
    }
}

// Check one path's length and depth, and charge it to the `total` of its layer.
fn charge_path(path: &Path, total: &mut Charged) -> Result<()> {
    if path.as_os_str().len() > MAX_IMAGE_PATH {
        bail!(
            "refusing entry or PAX global header {} in a layer: its path runs past \
             {MAX_IMAGE_PATH} bytes",
            shown(path.display(), SHOWN_MAX)
        );
    }
    total.records += 1;
    if total.records > total.max_records {
        bail!(
            "refusing a layer with more than {} entries, whiteouts and names of PAX global headers",
            total.max_records
        );
    }
    total.bytes += path.as_os_str().len() as u64;
    if total.bytes > MAX_LAYER_PATHS {
        bail!(
            "refusing a layer whose paths take more than {} MiB in all",
            MAX_LAYER_PATHS >> 20
        );
    }
    // `read_paths_two_ways` looks up each directory above a path.
    let parts = path
        .components()
        .filter(|part| matches!(part, Component::Normal(_)));
    if parts.count() > MAX_DIRS_PER_ENTRY + 1 {
        bail!(
            "refusing entry or PAX global header {} in a layer: its path names more than \
             {MAX_DIRS_PER_ENTRY} parent directories",
            shown(path.display(), SHOWN_MAX)
        );
    }
    Ok(())
}

// The name of a PAX global header, which carries no file, with its leading `/` and its `.` parts
// dropped. A runtime that applies a layer file by file still makes the directories above that name,
// honors it as a whiteout marker, and deletes what is there, before it looks at the type. So a name
// passes only if none of that changes the image: `read_paths_two_ways` and `Extraction` check
// the rest.
fn global_name(path: &Path) -> Result<PathBuf> {
    let refuse = |why: &str| {
        let name = shown(path.display(), SHOWN_MAX);
        bail!("refusing PAX global header {name} in a layer: {why}, which some container runtimes act on")
    };
    let mut rel = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(n) => rel.push(n),
            Component::ParentDir => return refuse("its name has a `..` part"),
            _ => {}
        }
    }
    if rel.as_os_str().is_empty() {
        return refuse("its name is the image root");
    }
    if is_marker(&rel) {
        return refuse("its name is a whiteout marker");
    }
    Ok(rel)
}

// The refusal of a PAX global header whose cleaned name is in use, also for `Extraction`.
pub(super) fn global_in_use(name: &Path) -> anyhow::Error {
    anyhow!(
        "refusing PAX global header {} in a layer: the image has a file or directory of that name, \
         or another file above it, and some container runtimes delete by that name",
        shown(name.display(), SHOWN_MAX)
    )
}

// Read one layer's tar end to end, refusing what the extraction would get wrong, and return
// a `LayerScan` of it. A truncated entry fails as tar reads past it. tar stops at the
// first zero block, but a reader that goes on (GNU tar `--ignore-zeros`) would find whatever
// follows, so the rest must be zeros too. An entry with a `..` part, or a hard link whose name
// climbs above the root, fails here too, before a whiteout deletes anything (TASK-255). A
// sparse entry fails here, before any file is written: tar expands its holes, so a few header
// bytes can claim any size on disk, and no layer writer emits one (Go's archive/tar, which
// Docker and BuildKit use, cannot).
pub(super) fn scan_layer<R: Read>(tar: R) -> Result<LayerScan> {
    scan_within(tar, Charged::up_to(MAX_LAYER_RECORDS))
}

// As `scan_layer`, with the limit on records that `charged` has, so a test can reach it.
fn scan_within<R: Read>(tar: R, mut charged: Charged) -> Result<LayerScan> {
    let mut tar = super::bound_tar_meta(tar, "a layer");
    let described = tar.entry();
    let mut whiteouts = Vec::new();
    let mut entries_before = Vec::new();
    let mut entries = Entries::default();
    let mut globals = BTreeSet::new();
    let mut leading = BTreeSet::new();
    let mut refused_type = None;
    let mut root = RootEntries::default();
    for entry in tar::Archive::new(&mut tar).entries()? {
        let mut e = entry.map_err(escape_tar_err).context("reading layer")?;
        if read_two_ways(&mut e, &described.borrow(), "a layer")? {
            for name in global_header_names(&mut e, "a layer")? {
                charge_path(&name, &mut charged)?;
                let first = entries.len() == 0 && whiteouts.is_empty();
                let names = if first { &mut leading } else { &mut globals };
                // Podman, and Docker without the containerd image store, refuse a layer with two of one
                // name. No warning (TASK-1141): it is no path of the image, and an ordinary layer has no
                // two. One joined from several tars can, such as by `tar -A` from two of `git archive`.
                names.insert(global_name(&name)?);
            }
            continue;
        }
        refuse_zero_byte(&e, "a layer")?;
        let path = e.path()?.into_owned();
        charge_path(&path, &mut charged)?;
        if is_sparse(&mut e)? {
            bail!(
                "refusing sparse entry {} in a layer",
                shown(path.display(), SHOWN_MAX)
            );
        }
        if is_marker(&path) {
            whiteouts.push(path);
            entries_before.push(u32::try_from(entries.len())?);
        } else {
            let rel = entry_rel(&path)?;
            if rel.as_os_str().is_empty() {
                root.add(&path, e.header())?;
            }
            // TASK-863: overlay storage takes this device for the deletion of the file below it.
            if e.header().entry_type().is_character_special()
                && device_number(e.header()) == Some((0, 0))
            {
                bail!(
                    "refusing entry {} in a layer: a character device with the number 0:0, which \
                     hides the file of a lower layer in some container runtimes",
                    shown(path.display(), SHOWN_MAX)
                );
            }
            // TASK-894. A marker makes no file, so runtimes set no attribute for one.
            if let Some(attribute) = overlay_attribute(&described.borrow()) {
                bail!(
                    "refusing entry {} in a layer: its extended attribute `{attribute}` makes some \
                     container runtimes hide, replace or delete files",
                    shown(path.display(), SHOWN_MAX)
                );
            }
            let kind = e.header().entry_type();
            if kind.is_hard_link() {
                hard_link_rel(&e, &path)?;
            }
            // Runtimes look at the type of a marker only after its name, so one of these is no such entry.
            if is_refused_type(kind) {
                refused_type.get_or_insert_with(|| refused_type_warning(&path, kind));
            }
            // tar fails on it in the second pass, but `extract_entry` skips one that names the root.
            if e.header().entry_type().is_symlink()
                && e.link_name_bytes().is_none()
                && !rel.as_os_str().is_empty()
            {
                bail!(
                    "refusing entry {} in a layer: a symlink with no target",
                    shown(path.display(), SHOWN_MAX)
                );
            }
            // The legacy form of a directory, as tar unpacks it (TASK-324).
            let dir = e.header().entry_type().is_dir() || e.path_bytes().ends_with(b"/");
            let link = kind.is_symlink() || kind.is_hard_link();
            entries.push(&rel, dir, link, path.has_root())?;
        }
    }
    // `tar` now stands where tar stopped reading.
    let mut rest = vec![0u8; SPOOL_BUF];
    loop {
        let n = match tar.read(&mut rest) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(anyhow::Error::from(e).context("reading layer")),
        };
        if rest[..n].iter().any(|&b| b != 0) {
            bail!("layer has data after the end of its tar archive; refusing");
        }
    }
    entries.sort();
    Ok(LayerScan {
        markers: whiteouts,
        entries_before,
        entries,
        globals,
        leading,
        refused_type,
        root,
    })
}

// Refuse a layer with two entries for the image root, `./` or no name, if at least one has no name
// (TASK-1184). Podman, and Docker with the classic image store, cannot load it. Two named `./`
// only get the warning of `repeated_line`, as they always unpacked. `/` is another path there. `last` is
// the path of the entry for the root before this one.
fn refuse_second_root(path: &Path, last: &mut Option<PathBuf>) -> Result<()> {
    if path.has_root() {
        return Ok(());
    }
    let is_unnamed = |path: &Path| path.as_os_str().is_empty();
    if last
        .as_deref()
        .is_some_and(|last| is_unnamed(last) || is_unnamed(path))
    {
        bail!(
            "refusing a layer with two entries for the image root, of which one has an empty name: \
             some container runtimes cannot load it"
        );
    }
    *last = Some(path.to_path_buf());
    Ok(())
}

fn refused_type_warning(path: &Path, kind: tar::EntryType) -> String {
    format!(
        "Docker and podman refuse a layer of the image: its entry {} has the tar type \"{}\", which \
         they do not unpack. This is deprecated, and 3.0 will refuse the layer. Build the image again \
         without that entry",
        shown(path.display(), SHOWN_MAX),
        kind.as_byte().escape_ascii()
    )
}

// TASK-1187. Docker 29 and containerd load the layer with the files that unpack shows, so 3.0 does not
// refuse it. Podman does since containers/storage 1.62.1 and 1.64.1: 5.8.7, 6.1.2 and 6.2.0.
fn root_file_warning(path: &Path) -> String {
    format!(
        "some container runtimes, such as podman 5.8.7 and 6.2, refuse a layer of the image: its entry {} \
         stands for the root of the image, but is not a directory. unpack leaves it out",
        shown(path.display(), SHOWN_MAX)
    )
}

// What the paths above one path in the image were before this layer, shortest first. The next
// path usually shares most of them, so it reads only the rest. A record of every path above
// every entry could take far more memory than the layer that names them (TASK-807).
struct LowerAbove<'a> {
    dest: &'a Path,
    path: &'a [u8],
    // Each with the length of its path.
    chain: Vec<(usize, Lower)>,
}

impl<'a> LowerAbove<'a> {
    fn new(dest: &'a Path) -> Self {
        Self {
            dest,
            path: b"",
            chain: Vec::new(),
        }
    }

    // Go on with `path`, and keep what is known of the parts that it shares with the last one.
    fn follow(&mut self, path: &'a [u8]) {
        let shared = shared_len(self.path, path);
        let kept = |end: usize| end <= shared && ends_part(path, end);
        while self.chain.pop_if(|(end, _)| !kept(*end)).is_some() {}
        self.path = path;
        if !matches!(self.chain.last(), None | Some((_, Lower::Dir))) {
            return;
        }
        // Find in a few steps how far down the rest are directories. `at` alone would have the
        // kernel read the path again for each of them (TASK-844).
        let ends: Vec<usize> = ends_above(path).skip(self.chain.len()).collect();
        if let Some((last, ())) = longest(&ends, |_, end| self.all_dirs(end).then_some(())) {
            let dirs = ends.into_iter().take_while(|end| *end <= last);
            self.chain.extend(dirs.map(|end| (end, Lower::Dir)));
        }
    }

    // Whether each part in the first `end` bytes of the path was a directory, and no link. `false`
    // also where openat2 does not work, and then `at` looks at each part.
    fn all_dirs(&self, end: usize) -> bool {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
        #[cfg(test)]
        count_read(end);
        let path = self.dest.join(as_path(&self.path[..end]));
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        openat2(CWD, path, flags, Mode::empty(), resolve).is_ok()
    }

    // What the first `end` bytes of the path were, which are its part at `depth`. Asked for each
    // shorter part first, and only after those have passed, so the read never follows a lower link.
    fn at(&mut self, depth: usize, end: usize) -> Lower {
        if let Some(&(known, lower)) = self.chain.get(depth) {
            debug_assert_eq!(known, end);
            return lower;
        }
        let lower = match self.chain.last() {
            // Nothing lies beneath a path that is no directory.
            Some((_, Lower::Other | Lower::Absent)) => Lower::Absent,
            Some((_, failed @ Lower::Failed(_))) => *failed,
            _ => {
                #[cfg(test)]
                count_read(end);
                match rustix::fs::lstat(self.dest.join(as_path(&self.path[..end]))) {
                    Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                        FileType::Symlink => Lower::Link,
                        FileType::Directory => Lower::Dir,
                        _ => Lower::Other,
                    },
                    Err(rustix::io::Errno::NOENT) => Lower::Absent,
                    Err(e) => Lower::Failed(e),
                }
            }
        };
        self.chain.push((end, lower));
        lower
    }
}

// A PAX global header for whose name some runtimes make the directory `dir`, which the image lacks.
#[derive(Debug)]
pub(super) struct HeaderDir<'a> {
    pub(super) name: &'a Path,
    pub(super) dir: &'a Path,
}

// Of `headers`, each PAX global header with the directory that its layer lacked, those whose directory
// the final tree at `dest` lacks, each with the first directory that is absent there. That can be too
// many: a header can stay although a later layer removed or replaced that directory, or one above it,
// in a runtime's tree too. A header is left out if a directory above the one that its layer lacked is
// gone, since a runtime's directory then went with it. `deepest_dir` skips the directories that are
// there. The rest opens each part from the one before it, since the host path of a directory can pass
// PATH_MAX. Neither follows a link.
pub(super) fn still_absent<'a>(
    dest: &Path,
    headers: &'a BTreeMap<PathBuf, PathBuf>,
) -> Result<Vec<HeaderDir<'a>>> {
    let mut absent = Vec::new();
    if headers.is_empty() {
        return Ok(absent);
    }
    let root =
        open_root(dest).with_context(|| format!("opening {}", shown(dest.display(), SHOWN_MAX)))?;
    for (name, dir) in headers {
        let bytes = name.as_os_str().as_bytes();
        let ends: Vec<usize> = ends_above(bytes).collect();
        let deepest = deepest_dir(root.as_fd(), bytes, &ends);
        let (from, mut deepest) = deepest.map_or((0, None), |(end, fd)| (end + 1, Some(fd)));
        for &end in &ends[ends.partition_point(|end| *end < from)..] {
            #[cfg(test)]
            super::walk::WALKED.with(|n| n.set(n.get() + 1));
            let part = as_path(&bytes[..end]);
            let last = part.file_name().unwrap_or_default();
            match open_dir_handle(deepest.as_ref().unwrap_or(&root), last) {
                Ok(fd) => deepest = Some(fd),
                Err(rustix::io::Errno::NOENT) => {
                    if part.starts_with(dir) {
                        absent.push(HeaderDir { name, dir: part });
                    }
                    break;
                }
                // A file or link is in its place, or it cannot be opened and so is not known to be
                // absent. Neither gets a warning.
                Err(_) => break,
            }
        }
    }
    Ok(absent)
}

// The part of `read_paths_two_ways` for the names of PAX global headers (TASK-862). It refuses one
// that is a path of the layer (`held`) or of the layers below, since some runtimes delete what is
// there. Some also make each directory above it, so it refuses one with a directory above it that is
// - covered by a whiteout of this layer, with no entry of its own,
// - a symlink in a layer below, or a file there that this layer does not replace with a directory,
// - a file or link of this layer, or
// - absent, and the name of another such header, which some runtimes delete again.
// For a `leading` header, a file, directory or link that this layer adds refuses nothing, since a
// runtime writes it later, over what it made for the header.
// Any other absent directory only gets a warning, since all that differs is that directory. Each
// such name comes back with the first directory that is absent. An entry beneath a directory makes
// it in the same way, so it is then not absent. Where a header that is not `leading` stands in the tar
// does not matter.
fn global_names_two_ways<'a>(
    LayerScan {
        entries,
        globals,
        leading,
        ..
    }: &'a LayerScan,
    markers: &[&'a [u8]],
    lower: &mut LowerAbove<'a>,
) -> Result<Vec<HeaderDir<'a>>> {
    let mut made = Vec::new();
    let path = |name: &'a PathBuf| name.as_os_str().as_bytes();
    let mut headers: Vec<&[u8]> = globals.iter().chain(leading).map(path).collect();
    headers.sort_unstable_by(|a, b| path_order(a, b));
    let names = globals.iter().map(|name| (name, false));
    for (name, leads) in names.chain(leading.iter().map(|name| (name, true))) {
        // Whether a whiteout of this layer deletes what the layers below hold here.
        let mut deleted = false;
        let mut absent = None;
        let failed = |e: rustix::io::Errno, path: &Path| {
            Err(e).with_context(|| {
                format!(
                    "refusing PAX global header {} in a layer: cannot look up {} in the layers below",
                    shown(name.display(), SHOWN_MAX),
                    shown(path.display(), SHOWN_MAX)
                )
            })
        };
        let bytes = path(name);
        lower.follow(bytes);
        let mut held = entries.all();
        let mut marked = Beneath::new(markers, |marker| *marker);
        let mut headers = Beneath::new(&headers, |header| *header);
        let mut depth_of_name = 0;
        for (depth, end) in ends_above(bytes).enumerate() {
            depth_of_name = depth + 1;
            let part = as_path(&bytes[..end]);
            deleted |= marked.holds(&[b".wh.", part.file_name().unwrap_or_default().as_bytes()]);
            held.enter(&bytes[..end]);
            marked.enter(&bytes[..end]);
            headers.enter(&bytes[..end]);
            let below = lower.at(depth, end);
            if let Lower::Failed(e) = below {
                return failed(e, part);
            }
            let is_header = headers.here().is_some();
            let passes = match held.here() {
                _ if below == Lower::Link || (below == Lower::Absent && is_header) => false,
                Some(entry) if entry.dir => true,
                Some(_) => leads && !deleted && below != Lower::Other,
                None => !deleted && (below != Lower::Other || !held.is_empty()),
            };
            if !passes {
                bail!(
                    "refusing PAX global header {} in a layer: some container runtimes make the \
                     directory {} for it, or follow a link there, and unpack cannot tell that this \
                     changes nothing",
                    shown(name.display(), SHOWN_MAX),
                    shown(part.display(), SHOWN_MAX)
                );
            }
            if below == Lower::Absent && held.is_empty() {
                absent.get_or_insert(part);
            }
            deleted |= marked.holds(&[b".wh..wh..opq"]);
        }
        held.enter(bytes);
        match lower.at(depth_of_name, bytes.len()) {
            Lower::Failed(e) => return failed(e, name),
            Lower::Absent if leads || held.is_empty() => {}
            _ => return Err(global_in_use(name)),
        }
        made.extend(absent.map(|dir| HeaderDir { name, dir }));
    }
    Ok(made)
}

// Refuse a layer whose whiteouts or entries a runtime places another way, before it changes
// anything. Runtimes disagree here among themselves, so unpack shows no tree for it.
// - A marker that names no file, `.wh.`, `.wh..` or `.wh...` (TASK-817): one runtime refuses it, and
//   another deletes a whole directory.
// - An opaque marker at the image root (TASK-321): unpack cleared every lower layer, which an
//   overlay runtime keeps.
// - A marker and an entry for the same path, or beneath it (TASK-330): one runtime deletes the
//   lower files and another merges them back. A directory that gets there through a link of the layer is
//   refused later, by `Dropped` (TASK-1185).
// - A marker beneath a symlink or file that this layer adds (TASK-347): unpack applied the
//   marker before the layer's own entries existed.
// - A marker or entry beneath a symlink that an earlier layer made (TASK-315), unless this layer
//   replaces the link before it: unpack followed it, where a runtime that extracts each layer on its
//   own does not. This reads the path's text only, so an entry that reaches that link through the
//   layer's own link is refused later, by the walk that makes its parent (TASK-430).
// - A PAX global header whose name a runtime acts on (`global_names_two_ways`). Returned are those
//   that only get a warning.
// The markers in `honored` can delete something. The others lie beneath a path that is absent in the
// layers below, or a file there, or beneath a link or file that this layer replaces before them. That
// link is still there when the markers are honored, so to honor one would delete what the link leads to.
// A marker beneath such a link is refused if its directory, or one beneath it, has no entry before what
// lies in it, or an entry goes through a file or link of the layer: one runtime can then delete a file
// of this layer that another keeps. Elsewhere that only gets a warning (`runtimes_differ`). We know of
// no tool that leaves out a directory when it writes a tree as a layer.
pub(super) fn read_paths_two_ways<'a>(
    dest: &'a Path,
    scan: &'a LayerScan,
    markers: &'a [PathBuf],
) -> Result<LayerPlan<'a>> {
    let marker_bytes = |marker: &'a PathBuf| marker.as_os_str().as_bytes();
    // The markers by path, so that each shares the most with the one before it.
    let mut by_path: Vec<usize> = (0..markers.len()).collect();
    by_path.sort_unstable_by(|&a, &b| {
        path_order(marker_bytes(&markers[a]), marker_bytes(&markers[b]))
    });
    let mut lower = LowerAbove::new(dest);
    let made = if scan.globals.is_empty() && scan.leading.is_empty() {
        Vec::new()
    } else {
        let sorted: Vec<_> = by_path
            .iter()
            .map(|&at| marker_bytes(&markers[at]))
            .collect();
        global_names_two_ways(scan, &sorted, &mut lower)?
    };
    // The error names the marker that comes first in the tar.
    let mut refused: Option<(usize, anyhow::Error)> = None;
    let mut honored = vec![false; markers.len()];
    let mut marker_dirs: Vec<MarkerDir> = Vec::new();
    // The marker of each of them.
    let mut made_for = Vec::new();
    let (mut marker_dirs_new, mut shared_dirs_new) = (0, 0);
    let opaque = opaque_dirs(markers);
    let mut differs = runtimes_differ(scan, markers, &opaque);
    for &at in &by_path {
        if refused.as_ref().is_none_or(|(first, _)| at < *first) {
            let before = scan.entries_before[at];
            let last = marker_dirs.last().map_or(Path::new(""), |last| last.dir);
            let entries = &scan.entries;
            let found = marker_two_ways(&markers[at], before, entries, &mut lower, &opaque, last);
            let new = match found {
                Ok((deletes, new)) => {
                    honored[at] = deletes;
                    new
                }
                Err(err) => {
                    refused = Some((at, err));
                    None
                }
            };
            let Some(new) = new else { continue };
            differs = differs.or_else(|| new.differs(at, markers));
            marker_dirs_new += new.alone;
            shared_dirs_new += new.shared;
            if last != new.dir {
                marker_dirs.push(new);
                made_for.push(at);
            }
        }
    }
    if let Some((_, err)) = refused {
        return Err(err);
    }
    let (deleted, left_behind) = in_deleted_dir(markers, &by_path);
    let mut made_for = made_for.into_iter();
    marker_dirs.retain(|_| made_for.next().is_none_or(|at| !deleted[at]));
    differs = differs.or(left_behind);
    let sure_to_make = entries_two_ways(&scan.entries, &mut lower)?;
    let honored = markers.iter().zip(&scan.entries_before).zip(honored);
    let honored = honored.filter_map(|((path, before), honor)| honor.then_some((&**path, *before)));
    Ok(LayerPlan {
        headers: made,
        sure_to_make,
        honored: honored.collect(),
        marker_dirs,
        marker_dirs_new,
        shared_dirs_new,
        differs,
    })
}

// What `read_paths_two_ways` found in a layer that it does not refuse.
#[derive(Debug)]
pub(super) struct LayerPlan<'a> {
    // The PAX global headers that only get a warning.
    pub(super) headers: Vec<HeaderDir<'a>>,
    // The count of `entries_two_ways`.
    pub(super) sure_to_make: u64,
    // The markers that can delete something, in the order of the tar, each with how many entries come
    // before it.
    pub(super) honored: Vec<(&'a Path, u32)>,
    // Without those that another marker deletes.
    pub(super) marker_dirs: Vec<MarkerDir<'a>>,
    // How many directories only markers make, each counted once, also one that another marker deletes.
    pub(super) marker_dirs_new: u64,
    // How many they make that entries of the layer lie in, but that have no entry of their own, each
    // counted once. The entries then find them, so do not count them.
    pub(super) shared_dirs_new: u64,
    // Why runtimes can show different files for the layer.
    pub(super) differs: Option<String>,
}

// A marker's directory that this layer has no entry in or for, and that the layers below lack or have as
// a file, or an opaque marker clears. Runtimes make it (TASK-1016).
#[derive(Debug)]
pub(super) struct MarkerDir<'a> {
    pub(super) dir: &'a Path,
    // Where its first part ends that nothing else makes.
    pub(super) from: usize,
    // Where the part ends that is a file in the layers below, if one is. A directory replaces it, as in
    // overlay storage.
    file: Option<usize>,
    // The last opaque marker of a directory above it, by its place among the markers.
    cleared_by: Option<usize>,
    // What `LayerPlan::marker_dirs_new` and `shared_dirs_new` count of its parts, without those that the
    // directory before it in the list has too.
    alone: u64,
    shared: u64,
}

impl MarkerDir<'_> {
    // Whether that file stays if this directory cannot be made: no entry of the layer is there.
    pub(super) fn keeps_file(&self) -> bool {
        self.file == Some(self.from)
    }

    // The path of that file.
    pub(super) fn over(&self) -> Option<&Path> {
        self.file
            .map(|end| as_path(&self.dir.as_os_str().as_bytes()[..end]))
    }

    // Why a runtime that applies a layer file by file can lack this directory, if it can. `at` is the
    // place of its marker.
    fn differs(&self, at: usize, markers: &[PathBuf]) -> Option<String> {
        let marker = shown(markers[at].display(), SHOWN_MAX);
        if let Some(opaque) = self.cleared_by.filter(|opaque| *opaque > at) {
            let opaque = shown(markers[opaque].display(), SHOWN_MAX);
            return Some(format!(
                "the whiteout {opaque} comes after {marker}, whose directory has no entry"
            ));
        }
        (self.file == Some(self.from) && is_opaque(&markers[at]))
            .then(|| format!("the opaque whiteout {marker} lies beneath a file of a lower layer"))
    }
}

// Whether each marker lies in a directory that another marker of the layer deletes, or beneath it. unpack
// does not make its directory, wherever the two stand in the tar: overlay storage shows none, or cannot load
// the layer (TASK-1081). The other marker makes the directory above, if that is absent. `by_path` has the
// places of the markers, sorted by path.
//
// Also why runtimes can show different files, if they can (TASK-1083). A runtime that applies a layer file by
// file makes the directory of a marker again after an earlier one deleted it, and keeps it, empty, unless a
// later marker deletes it too. If a later opaque one clears a directory above it, `MarkerDir::differs` has
// given a reason already.
fn in_deleted_dir(markers: &[PathBuf], by_path: &[usize]) -> (Vec<bool>, Option<String>) {
    // Each deleted directory with markers beneath it: the first of them by path, how many there are, and the
    // marker that deletes it.
    let mut dirs = Vec::new();
    for (by, marker) in markers.iter().enumerate() {
        if is_opaque(marker) {
            continue;
        }
        let Ok(name) = named_by(marker) else { continue };
        let target = marker.with_file_name(OsStr::from_bytes(name));
        let mut inside = Beneath::new(by_path, |at| markers[*at].as_os_str().as_bytes());
        inside.enter(target.as_os_str().as_bytes());
        // A marker can have the path of the target itself, as `.wh.x` has for `.wh..wh.x`. Its directory
        // is the one above.
        if let [first, ..] = inside.below() {
            dirs.push((*first, inside.below().len(), by));
        }
    }
    let mut deleted = vec![false; markers.len()];
    let mut differs = None;
    if dirs.is_empty() {
        return (deleted, differs);
    }
    let mut place = vec![0; markers.len()];
    for (at, &marker) in by_path.iter().enumerate() {
        place[marker] = at;
    }
    // Two such directories lie apart, or one holds the other and comes first.
    dirs.sort_unstable_by_key(|&(first, count, _)| (place[first], std::cmp::Reverse(count)));
    let mut dirs = dirs.into_iter().peekable();
    // The directories that hold the marker at hand: where each ends, and the last marker in the tar that
    // deletes it or one above it.
    let mut above: Vec<(usize, usize)> = Vec::new();
    for (at, &marker) in by_path.iter().enumerate() {
        while above.pop_if(|(end, _)| *end <= at).is_some() {}
        while let Some((_, count, by)) = dirs.next_if(|(first, ..)| *first == marker) {
            let last = above.last().map_or(by, |(_, last)| by.max(*last));
            above.push((at + count, last));
        }
        let Some(&(_, last)) = above.last() else {
            continue;
        };
        deleted[marker] = true;
        if differs.is_none() && last < marker {
            differs = Some(format!(
                "the whiteout {} comes after {}, which deletes its directory",
                shown(markers[marker].display(), SHOWN_MAX),
                shown(markers[last].display(), SHOWN_MAX)
            ));
        }
    }
    (deleted, differs)
}

// The directory of each opaque marker, with the place of that marker, sorted. The last marker of a
// directory comes first.
fn opaque_dirs(markers: &[PathBuf]) -> Vec<(&[u8], usize)> {
    let dir = |marker: &Path| marker.parent().map_or(0, |dir| dir.as_os_str().len());
    let mut opaque: Vec<(&[u8], usize)> = markers
        .iter()
        .enumerate()
        .filter(|(_, marker)| is_opaque(marker))
        .map(|(at, marker)| (&marker.as_os_str().as_bytes()[..dir(marker)], at))
        .collect();
    opaque.sort_unstable_by(|a, b| path_order(a.0, b.0).then(b.1.cmp(&a.1)));
    opaque
}

// Why runtimes can show different files for a layer whose markers come after some entries, or `None`
// (TASK-1016). A runtime that applies a layer file by file knows an entry only by its path as written.
// So its opaque marker deletes a directory beneath its own that has no entry before the file in it, with
// all in it, and any marker can delete what an earlier entry wrote through a link of the layer. Overlay
// storage keeps both, as unpack does.
fn runtimes_differ(
    scan: &LayerScan,
    markers: &[PathBuf],
    opaque: &[(&[u8], usize)],
) -> Option<String> {
    let entries = &scan.entries;
    let about = |marker: &Path, entry: &LayerEntry, why: &str| {
        let marker = shown(marker.display(), SHOWN_MAX);
        let entry = shown(as_path(entries.path(entry)).display(), SHOWN_MAX);
        Some(format!("the whiteout {marker} comes after {entry}, {why}"))
    };
    if let Some(entry) = entries.through_link.map(|at| &entries.list[at as usize]) {
        // The count before each marker only grows.
        let at = scan.entries_before.partition_point(|n| *n <= entry.first);
        if let Some(marker) = markers.get(at) {
            return about(
                marker,
                entry,
                "which lies beneath a file or link of the same layer",
            );
        }
    }
    if opaque.is_empty() {
        return None;
    }
    for entry in entries.loose.iter().map(|at| &entries.list[*at as usize]) {
        let path = entries.path(entry);
        let mut marked = Beneath::new(opaque, |marker| marker.0);
        // The marker in the entry's own directory keeps the entry.
        let parent = path.iter().rposition(|&byte| byte == b'/').unwrap_or(0);
        for end in ends_above(&path[..parent]) {
            marked.enter(&path[..end]);
            if marked.is_empty() {
                break;
            }
            if let Some((_, at)) = marked.here() {
                if scan.entries_before[*at] > entry.first {
                    return about(
                        &markers[*at],
                        entry,
                        "whose directory has no entry before it",
                    );
                }
            }
        }
    }
    None
}

// What a marker's name says after its `.wh.`. Refused is a marker that runtimes do not all read as one.
fn named_by(marker: &Path) -> Result<&[u8]> {
    let shown_marker = || shown(marker.display(), SHOWN_MAX);
    let parent = marker.parent().unwrap_or(Path::new(""));
    let name = marker.file_name().map_or(&b""[..], |n| n.as_bytes());
    if name == b".wh..wh..opq" && parent.as_os_str().is_empty() {
        bail!(
            "refusing a layer with an opaque whiteout at the image root ({}): runtimes \
             disagree on whether it clears the layers below",
            shown_marker()
        );
    }
    let stripped = &name[b".wh.".len().min(name.len())..];
    if matches!(stripped, b"" | b"." | b"..") {
        bail!(
            "refusing whiteout {}: it names no file, and some container runtimes delete a whole \
             directory for it",
            shown_marker()
        );
    }
    Ok(stripped)
}

// The part of `read_paths_two_ways` for one marker, with `before` entries before it in the tar. It
// returns whether the marker can delete anything, and its directory if unpack has to make it. `last` is the
// directory that it returned last.
fn marker_two_ways<'a>(
    marker: &'a Path,
    before: u32,
    entries: &'a Entries,
    lower: &mut LowerAbove<'a>,
    opaque: &[(&'a [u8], usize)],
    last: &Path,
) -> Result<(bool, Option<MarkerDir<'a>>)> {
    let shown_marker = || shown(marker.display(), SHOWN_MAX);
    let parent = marker.parent().unwrap_or(Path::new(""));
    let stripped = named_by(marker)?;
    if !is_opaque(marker) {
        let target = parent.join(OsStr::from_bytes(stripped));
        let mut held = entries.all();
        held.enter(target.as_os_str().as_bytes());
        if !held.is_empty() {
            bail!(
                "refusing a layer that both deletes {} and holds an entry there: runtimes \
                 disagree on whether the lower files stay",
                shown(target.display(), SHOWN_MAX)
            );
        }
    }
    let bytes = marker.as_os_str().as_bytes();
    lower.follow(bytes);
    let mut held = entries.all();
    let mut replaced = None;
    // Whether the last part so far is a directory in the layers below.
    let mut lower_dir = true;
    let (mut file, mut new_from, mut cleared_by) = (None, None, None);
    let mut cleared = Beneath::new(opaque, |dir| dir.0);
    let (mut alone, mut shared) = (0, 0);
    let last = last.as_os_str().as_bytes();
    let counted = shared_len(last, bytes);
    for (depth, end) in ends_above(bytes).enumerate() {
        let part = as_path(&bytes[..end]);
        held.enter(&bytes[..end]);
        if held.here().is_some_and(|e| !e.dir) {
            bail!(
                "refusing whiteout {}: it lies beneath {}, which the same layer adds as a \
                 file or symlink",
                shown_marker(),
                shown(part.display(), SHOWN_MAX)
            );
        }
        // Beneath what the layer replaced with a directory lies nothing of the layers below.
        let below = replaced.map_or_else(|| lower.at(depth, end), |_| Lower::Absent);
        lower_dir = !matches!(below, Lower::Other | Lower::Absent);
        if below == Lower::Other {
            file = Some(end);
        }
        if !lower_dir || cleared_by.is_some() {
            let new = u64::from(end > counted || !ends_part(last, end));
            if held.is_empty() {
                new_from.get_or_insert(end);
                alone += new;
            } else if held.here().is_none() {
                shared += new;
            }
        }
        cleared.enter(&bytes[..end]);
        // Only of a directory above the marker's own.
        if end < parent.as_os_str().len() {
            cleared_by = cleared_by.max(cleared.here().map(|(_, at)| *at));
        }
        if matches!(below, Lower::Link | Lower::Other)
            && held.here().is_some_and(|e| e.first < before)
        {
            // By a directory, since any other entry was refused above.
            replaced = Some((part, below));
        } else if below == Lower::Link {
            bail!(
                "refusing whiteout {}: it lies beneath {}, a symlink from a lower layer, \
                 which runtimes do not all follow",
                shown_marker(),
                shown(part.display(), SHOWN_MAX)
            );
        }
    }
    if let Some((part, Lower::Link)) = replaced {
        // `held` is now at the marker's own directory.
        let whole = held.here().is_some_and(|e| e.first < before && !e.gaps);
        if !whole || entries.through_link.is_some() {
            bail!(
                "refusing whiteout {}: the same layer replaces {} with a directory, but has no \
                 earlier entry for each directory there, or has an entry beneath a file or link of \
                 its own, so container runtimes can place it another way",
                shown_marker(),
                shown(part.display(), SHOWN_MAX)
            );
        }
        return Ok((false, None));
    }
    let new = new_from.map(|from| MarkerDir {
        dir: parent,
        from,
        file,
        cleared_by,
        alone,
        shared,
    });
    Ok((lower_dir, new))
}

// The part of `read_paths_two_ways` for the entries. It returns a number of files and directories
// that the layer is sure to make, so that `apply_layer` can refuse too many before it makes any: each
// directory above an entry that is absent below, and all beneath it on the way to the entry, the
// entry too. Each path counts once. One beneath a file or link of the layer does not count, as it can
// be another place. If such an entry is a link itself, it can turn a path that counts into a link, so
// the function then returns 0. On a file system that ignores case, `a` and `A` are one place but count
// twice.
fn entries_two_ways<'a>(entries: &'a Entries, lower: &mut LowerAbove<'a>) -> Result<u64> {
    let mut sure = 0;
    let mut link_through_link = false;
    let mut last: &[u8] = b"";
    let mut last_file: Option<&[u8]> = None;
    for entry in &entries.list {
        let bytes = entries.path(entry);
        // What lies beneath a path comes right after it.
        let beneath_file = last_file.is_some_and(|file| {
            bytes.len() > file.len() && bytes.starts_with(file) && ends_part(bytes, file.len())
        });
        link_through_link |= beneath_file && entry.link;
        if !entry.dir && !beneath_file {
            last_file = Some(bytes);
        }
        let before = std::mem::replace(&mut last, bytes);
        let shared = shared_len(before, bytes);
        lower.follow(bytes);
        let mut held = entries.all();
        for (depth, end) in ends_above(bytes).enumerate() {
            held.enter(&bytes[..end]);
            let below = lower.at(depth, end);
            // This layer replaces that path itself before the entry, so what lies beneath is
            // its own. Made after it, the lower link is still there when the entry is written.
            // A directory over a lower directory merges with it and keeps what lies beneath,
            // so the deeper parts are checked as if the layer had not made it.
            let replaced = held
                .here()
                .is_some_and(|e| e.first < entry.first && (!e.first_dir || below != Lower::Dir));
            if below == Lower::Link && !replaced {
                let part = as_path(&bytes[..end]);
                bail!(
                    "refusing entry {}: it lies beneath {}, a symlink from a lower layer, which \
                     runtimes do not all follow",
                    shown(as_path(bytes).display(), SHOWN_MAX),
                    shown(part.display(), SHOWN_MAX)
                );
            }
            if below == Lower::Absent && !beneath_file {
                // The entry before this one counted the parts that both have.
                let new = |to: &usize| *to >= end && !(*to <= shared && ends_part(before, *to));
                sure += ends_above(bytes).chain([bytes.len()]).filter(new).count() as u64;
            }
            // Nothing lies beneath a path that is no directory.
            if replaced || below != Lower::Dir {
                break;
            }
        }
    }
    Ok(if link_through_link { 0 } else { sure })
}

// A hard link entry's link name and its path inside the image. tar refused a target outside
// `dest`. A `..` that pops past the image root still fails, as it does for an entry. These
// checks read only the name, so `scan_layer` runs them before the layer changes anything
// (TASK-255). A symlink on the way is caught later, in pass 2.
pub(super) fn hard_link_rel<R: Read>(
    e: &tar::Entry<'_, R>,
    path: &Path,
) -> Result<(PathBuf, PathBuf, OsString)> {
    let Some(src) = e.link_name().map_err(escape_tar_err)? else {
        bail!(
            "hard link {} has no target",
            shown(path.display(), SHOWN_MAX)
        );
    };
    let shown_src = || shown(src.display(), SHOWN_MAX);
    let mut rel = PathBuf::new();
    for part in src.components() {
        match part {
            Component::Normal(n) => rel.push(n),
            Component::ParentDir if !rel.pop() => {
                bail!("refusing a hard link to {} outside the target", shown_src())
            }
            _ => {}
        }
    }
    let Some(name) = rel.file_name().map(OsStr::to_os_string) else {
        bail!("refusing a hard link to {}, the target itself", shown_src());
    };
    rel.pop();
    Ok((src.into_owned(), rel, name))
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
