//! Read a whole layer before it changes anything, and refuse one that a container runtime would
//! place another way.

use super::blobs::SPOOL_BUF;
use super::headers::{
    device_number, global_header_names, is_sparse, read_two_ways, refuse_zero_byte,
};
use super::limits::{
    escape_tar_err, shown, MAX_DIRS_PER_ENTRY, MAX_IMAGE_PATH, MAX_LAYER_PATHS, SHOWN_MAX,
};
use super::walk::{open_dir_handle, open_root};
use anyhow::{anyhow, bail, Context, Result};
use rustix::fs::FileType;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::Read;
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
    pub(super) entries: HashMap<PathBuf, LayerEntry>,
    // The names of its PAX global headers after an entry or whiteout, as `global_name` cleans them.
    pub(super) globals: BTreeSet<PathBuf>,
    // The names of those before every entry and whiteout. A runtime acts on them before it writes
    // anything of this layer, so what the layer adds does not count.
    pub(super) leading: BTreeSet<PathBuf>,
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

pub(super) struct LayerEntry {
    // A directory at every point the layer adds the path, so a later directory entry does not
    // hide an earlier file or symlink that a whiteout beneath it would act through (TASK-429).
    dir: bool,
    first: usize,
    first_dir: bool,
}

// A whiteout marker, matched on the name's bytes, so a name that is not UTF-8 is one too
// (TASK-311, TASK-343).
pub(super) fn is_marker(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| n.as_bytes().starts_with(b".wh."))
}

// Check one path's length and depth, and charge it to the `total` of its layer.
fn charge_path(path: &Path, total: &mut u64) -> Result<()> {
    if path.as_os_str().len() > MAX_IMAGE_PATH {
        bail!(
            "refusing entry or PAX global header {} in a layer: its path runs past \
             {MAX_IMAGE_PATH} bytes",
            shown(path.display(), SHOWN_MAX)
        );
    }
    *total += path.as_os_str().len() as u64;
    if *total > MAX_LAYER_PATHS {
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
    let mut tar = super::bound_tar_meta(tar, "a layer");
    let mut whiteouts = Vec::new();
    let mut path_bytes = 0;
    let mut entries: HashMap<PathBuf, LayerEntry> = HashMap::new();
    let mut globals = BTreeSet::new();
    let mut leading = BTreeSet::new();
    for entry in tar::Archive::new(&mut tar).entries()? {
        let mut e = entry.map_err(escape_tar_err).context("reading layer")?;
        if read_two_ways(&mut e, "a layer")? {
            for name in global_header_names(&mut e, "a layer")? {
                charge_path(&name, &mut path_bytes)?;
                let first = entries.is_empty() && whiteouts.is_empty();
                let names = if first { &mut leading } else { &mut globals };
                names.insert(global_name(&name)?);
            }
            continue;
        }
        refuse_zero_byte(&e, "a layer")?;
        let path = e.path()?.into_owned();
        charge_path(&path, &mut path_bytes)?;
        let sparse = is_sparse(&mut e).with_context(|| {
            format!(
                "refusing a malformed PAX record on entry {} in a layer",
                shown(path.display(), SHOWN_MAX)
            )
        })?;
        if sparse {
            bail!(
                "refusing sparse entry {} in a layer",
                shown(path.display(), SHOWN_MAX)
            );
        }
        if is_marker(&path) {
            whiteouts.push(path);
        } else {
            let rel = entry_rel(&path)?;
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
            if e.header().entry_type().is_hard_link() {
                hard_link_rel(&e, &path)?;
            }
            // The legacy form of a directory, as tar unpacks it (TASK-324).
            let dir = e.header().entry_type().is_dir() || e.path_bytes().ends_with(b"/");
            let first = entries.len();
            entries
                .entry(rel)
                .and_modify(|seen| seen.dir &= dir)
                .or_insert(LayerEntry {
                    dir,
                    first,
                    first_dir: dir,
                });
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
    Ok(LayerScan {
        markers: whiteouts,
        entries,
        globals,
        leading,
    })
}

// The parts above `rel`, shortest first: `a`, `a/b` for `a/b/c`.
fn above(rel: &Path) -> Vec<&Path> {
    let mut parts: Vec<&Path> = rel
        .ancestors()
        .skip(1)
        .filter(|a| !a.as_os_str().is_empty())
        .collect();
    parts.reverse();
    parts
}

// What the paths above one path in the image were before this layer, shortest first. The next
// path usually shares most of them, so it reads only the rest. A record of every path above
// every entry could take far more memory than the layer that names them (TASK-807).
struct LowerAbove<'a> {
    dest: &'a Path,
    chain: Vec<(&'a Path, Lower)>,
}

impl<'a> LowerAbove<'a> {
    // What `part` was, the one at `depth` among the parts above a path. Asked for each shorter
    // part first, and only after those have passed, so the read never follows a lower link.
    fn at(&mut self, depth: usize, part: &'a Path) -> Lower {
        match self.chain.get(depth) {
            Some((known, lower)) if known.as_os_str() == part.as_os_str() => return *lower,
            _ => self.chain.truncate(depth),
        }
        let lower = match self.chain.last() {
            // Nothing lies beneath a path that is no directory.
            Some((_, Lower::Other | Lower::Absent)) => Lower::Absent,
            Some((_, failed @ Lower::Failed(_))) => *failed,
            _ => match rustix::fs::lstat(self.dest.join(part)) {
                Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Symlink => Lower::Link,
                    FileType::Directory => Lower::Dir,
                    _ => Lower::Other,
                },
                Err(rustix::io::Errno::NOENT) => Lower::Absent,
                Err(e) => Lower::Failed(e),
            },
        };
        self.chain.push((part, lower));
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
// gone, since a runtime's directory then went with it. It opens each part from the one before it, since the host path of a
// directory can pass PATH_MAX, and follows no link.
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
        let mut deepest = None;
        for part in above(name) {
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
    markers: &[PathBuf],
    held: impl Fn(&Path) -> bool,
    lower: &mut LowerAbove<'a>,
) -> Result<Vec<HeaderDir<'a>>> {
    let mut made = Vec::new();
    let marked: HashSet<&Path> = markers.iter().map(PathBuf::as_path).collect();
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
        let parts = above(name);
        let depth_of_name = parts.len();
        for (depth, part) in parts.into_iter().enumerate() {
            let mut whiteout = OsString::from(".wh.");
            whiteout.push(part.file_name().unwrap_or_default());
            deleted |= marked.contains(part.with_file_name(whiteout).as_path());
            let below = lower.at(depth, part);
            if let Lower::Failed(e) = below {
                return failed(e, part);
            }
            let is_header = globals.contains(part) || leading.contains(part);
            let passes = match entries.get(part) {
                _ if below == Lower::Link || (below == Lower::Absent && is_header) => false,
                Some(entry) if entry.dir => true,
                Some(_) => leads && !deleted && below != Lower::Other,
                None => !deleted && (below != Lower::Other || held(part)),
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
            if below == Lower::Absent && !held(part) {
                absent.get_or_insert(part);
            }
            deleted |= marked.contains(part.join(".wh..wh..opq").as_path());
        }
        match lower.at(depth_of_name, name) {
            Lower::Failed(e) => return failed(e, name),
            Lower::Absent if leads || !held(name) => {}
            _ => return Err(global_in_use(name)),
        }
        made.extend(absent.map(|dir| HeaderDir { name, dir }));
    }
    Ok(made)
}

// Refuse a layer whose whiteouts or entries a runtime places another way, before it changes
// anything. Runtimes disagree here among themselves, so unpack shows no tree for it.
// - An opaque marker at the image root (TASK-321): unpack cleared every lower layer, which an
//   overlay runtime keeps.
// - A marker and an entry for the same path, or beneath it (TASK-330): one runtime deletes the
//   lower files and another merges them back.
// - A marker beneath a symlink or file that this layer adds (TASK-347): unpack applied the
//   marker before the layer's own entries existed.
// - A marker or entry beneath a symlink that an earlier layer made (TASK-315): unpack followed
//   it, where a runtime that extracts each layer on its own does not. This reads the path's text
//   only, so an entry that reaches that link through the layer's own link is refused later, by
//   the walk that makes its parent (TASK-430).
// - A PAX global header whose name a runtime acts on (`global_names_two_ways`). Returned are those
//   that only get a warning.
pub(super) fn read_paths_two_ways<'a>(
    dest: &'a Path,
    scan: &'a LayerScan,
    markers: &'a [PathBuf],
) -> Result<Vec<HeaderDir<'a>>> {
    let entries = &scan.entries;
    // Sorted by component, so what lies beneath a path comes right after it.
    let mut sorted: Vec<&Path> = entries.keys().map(PathBuf::as_path).collect();
    sorted.sort_unstable();
    // Whether the layer holds an entry at `target` or beneath it.
    let held = |target: &Path| {
        let at = sorted.partition_point(|path| *path < target);
        sorted.get(at).is_some_and(|path| path.starts_with(target))
    };
    let mut lower = LowerAbove {
        dest,
        chain: Vec::new(),
    };
    let made = if scan.globals.is_empty() && scan.leading.is_empty() {
        Vec::new()
    } else {
        global_names_two_ways(scan, markers, held, &mut lower)?
    };
    for marker in markers {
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
        if !stripped.is_empty() && stripped != b"." && stripped != b".." && name != b".wh..wh..opq"
        {
            let target = parent.join(OsStr::from_bytes(stripped));
            if held(&target) {
                bail!(
                    "refusing a layer that both deletes {} and holds an entry there: runtimes \
                     disagree on whether the lower files stay",
                    shown(target.display(), SHOWN_MAX)
                );
            }
        }
        for (depth, part) in above(marker).into_iter().enumerate() {
            if entries.get(part).is_some_and(|e| !e.dir) {
                bail!(
                    "refusing whiteout {}: it lies beneath {}, which the same layer adds as a \
                     file or symlink",
                    shown_marker(),
                    shown(part.display(), SHOWN_MAX)
                );
            }
            if lower.at(depth, part) == Lower::Link {
                bail!(
                    "refusing whiteout {}: it lies beneath {}, a symlink from a lower layer, \
                     which runtimes do not all follow",
                    shown_marker(),
                    shown(part.display(), SHOWN_MAX)
                );
            }
        }
    }
    for path in &sorted {
        let entry = &entries[*path];
        for (depth, part) in above(path).into_iter().enumerate() {
            // This layer replaces that path itself before the entry, so what lies beneath is
            // its own. Made after it, the lower link is still there when the entry is written.
            // A directory over a lower directory merges with it and keeps what lies beneath,
            // so the deeper parts are checked as if the layer had not made it.
            let replaced = entries.get(part).is_some_and(|e| {
                e.first < entry.first && (!e.first_dir || lower.at(depth, part) != Lower::Dir)
            });
            if replaced {
                break;
            }
            if lower.at(depth, part) == Lower::Link {
                bail!(
                    "refusing entry {}: it lies beneath {}, a symlink from a lower layer, which \
                     runtimes do not all follow",
                    shown(path.display(), SHOWN_MAX),
                    shown(part.display(), SHOWN_MAX)
                );
            }
        }
    }
    Ok(made)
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
