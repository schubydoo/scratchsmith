//! Walk, make and remove directories inside the target by file descriptor, with the target as
//! the root, so no symlink leads outside it.

use super::limits::{shown, MAX_DIRS_PER_ENTRY, MAX_IMAGE_PATH, SHOWN_MAX};
#[cfg(test)]
use super::sorted::count_read;
use super::sorted::{ends_above, longest};
use anyhow::{bail, Context, Result};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

// The directory `name` in `parent`, as an O_PATH handle that never follows a symlink.
pub(super) fn open_dir_handle(parent: impl AsFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// Set the mode of the directory behind `fd`. fchmod refuses an O_PATH handle, and Linux has no
// chmod at a handle that skips symlinks, so go through /proc/self/fd/N, which names the inode
// itself whatever its path is now (glibc's fchmodat does the same). `shown_path` is for errors.
pub(super) fn chmod_fd(fd: &OwnedFd, mode: u32, shown_path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        std::fs::Permissions::from_mode(mode),
    )
    .with_context(|| {
        format!(
            "setting the mode of {} through /proc/self/fd (is /proc mounted?)",
            shown(shown_path.display(), SHOWN_MAX)
        )
    })
}

// Give the directory behind `fd`, which is at `image` and in `parent`, the mode `mode`. `new` says that
// unpack just made it. A user who can write in the parent can put another directory there before the open. A
// new directory holds nothing, so where this finds something in one, unpack stops.
pub(super) fn set_dir_mode(
    parent: impl AsFd,
    fd: &OwnedFd,
    new: bool,
    mode: u32,
    image: &Path,
) -> Result<()> {
    if dir_mode(fd, image)? == mode {
        return Ok(());
    }
    let shown_image = || shown(image.display(), SHOWN_MAX);
    let empty = || match is_empty(fd) {
        // Under some umasks and default ACLs, a new directory cannot be listed yet.
        Err(rustix::io::Errno::ACCESS) if closes_new_dirs(parent) => Ok(true),
        read => read.with_context(|| format!("reading {}", shown_image())),
    };
    if new && !empty()? {
        bail!(
            "another directory took the place of {} while unpacking, so unpack stopped",
            shown_image()
        );
    }
    chmod_fd(fd, mode, image)
}

// Whether the owner cannot list a new directory in `parent` until it has its mode. As in the kernel, a
// default ACL of `parent` decides, and only without one the umask. `false` if this cannot tell.
fn closes_new_dirs(parent: impl AsFd) -> bool {
    use rustix::io::Errno;
    static UMASK: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    // The umask call can only read it by changing it, for every thread.
    let umask = || {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let umask = status.lines().find_map(|l| l.strip_prefix("Umask:"))?;
        u32::from_str_radix(umask.trim(), 8).ok()
    };
    // As large as an attribute can be. `parent` is an O_PATH handle, which fgetxattr refuses.
    let mut acl = vec![0; 1 << 16];
    let path = format!("/proc/self/fd/{}", parent.as_fd().as_raw_fd());
    let owner = match rustix::fs::getxattr(path, c"system.posix_acl_default", &mut acl[..]) {
        // After a header of 4 bytes, each entry has a tag, 1 for the owner, the permissions and an ID.
        Ok(len) => acl[..len].get(4..).and_then(|entries| {
            let owner = entries.as_chunks::<8>().0.iter().find(|e| e[0] == 1)?;
            Some(u32::from(owner[2]))
        }),
        Err(Errno::NODATA | Errno::NOTSUP) => UMASK.get_or_init(umask).map(|mask| !mask >> 6),
        Err(_) => None,
    };
    owner.is_some_and(|may| may & 0o5 != 0o5)
}

// The mode of the directory behind `fd`.
pub(super) fn dir_mode(fd: &OwnedFd, image: &Path) -> Result<u32> {
    let stat = rustix::fs::fstat(fd)
        .with_context(|| format!("stat {}", shown(image.display(), SHOWN_MAX)))?;
    #[allow(clippy::useless_conversion)] // the field type differs between targets
    Ok(u32::from(stat.st_mode) & 0o7777)
}

// Open `rel` under `root` as if `root` were `/`. It gives what the walk gives: a symlink is followed
// by its text (an absolute one restarts at `root`, and `..` stops there), as the image sees it.
// `open_dir_in_root_at` tries `open_at_once` first, and the walk opens each part relative to the
// directory before it, with O_NOFOLLOW. O_PATH needs only search permission, as `canonicalize` did.
// Returns the directory and its path in the image; `None` means absent, not a directory, or a
// symlink loop.
pub(super) fn open_dir_in_root(root: &Path, rel: &Path) -> Result<Option<Walked>> {
    let fd = open_root(root).with_context(|| opening_in(root, rel))?;
    let root = Root {
        path: root,
        fd: fd.as_fd(),
        added: None,
    };
    open_dir_in_root_at(root, rel, Walk::Lookup)
}

// `open_dir_in_root` for the path in the image that a walk gave, with its leading `/`. Errors name that
// path.
pub(super) fn open_image_dir(root: &Path, image: &Path) -> Result<Option<Walked>> {
    let fd = open_root(root).with_context(|| opening_in(root, image))?;
    let root = Root {
        path: root,
        fd: fd.as_fd(),
        added: None,
    };
    let plain = image.strip_prefix("/").unwrap_or(image);
    open_or_walk(root, plain, image, Walk::Lookup)
}

// The directory that `walk_in_root_at` finds with `mode`, which makes nothing: `Lookup` or `Strict`.
pub(super) fn open_dir_in_root_at(
    root: Root<'_>,
    rel: &Path,
    mode: Walk,
) -> Result<Option<Walked>> {
    open_or_walk(root, rel, rel, mode)
}

// `open_dir_in_root_at` with the path given twice: `plain` for `open_at_once`, and `rel`, which names
// the same place, for the walk and its errors.
// For a path of plain names, `open_at_once` answers first where every part is a directory. It reads
// the parts in order, so if it finds one missing, no symlink came before that part, and the walk would
// stop there too. Any other error is left to the walk, so every refusal stays the walk's.
fn open_or_walk(root: Root<'_>, plain: &Path, rel: &Path, mode: Walk) -> Result<Option<Walked>> {
    debug_assert!(mode != Walk::Make);
    if plain_parts(plain) {
        match open_at_once(root, plain) {
            Ok(walked) => return Ok(Some(walked)),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => {}
        }
    }
    walk_in_root_at(root, rel, mode, None)
}

// The same walk for extraction, with `Walk::Make`: a missing directory is made, as tar made it, and
// what the whiteout walk answers with `None` fails instead. A symlink whose `..` would climb above
// the image root fails too, so a link that leaves the image is refused as tar refused it. The walk
// follows only the symlinks in `own`, the ones this layer wrote (TASK-430). A link in an AUFS
// directory (`AUFS_DIRS`) may lead only into such a directory, the same one or another.
//
// It first resolves the whole path with `open_at_once`, which follows no symlink and stays beneath
// the root. That answers what the walk answers when every part is a directory already. If the
// first part that is no directory is missing, `make_missing` makes the rest. Any other case (a
// symlink, a file, an old kernel) falls back to the walk, so every refusal stays the walk's
// (TASK-466). After ENOSYS or EPERM, `fast` is cleared, and the parents of the layer's other entries take
// the walk. The parent of a whiteout and the target of a hard link try openat2 each time.
pub(super) fn make_dir_in_root(
    root: Root<'_>,
    rel: &Path,
    own: &std::collections::HashSet<DirId>,
    fast: &mut bool,
) -> Result<Walked> {
    if *fast && plain_parts(rel) {
        use rustix::io::Errno;
        match open_at_once(root, rel) {
            Ok(walked) => return Ok(walked),
            // No openat2 before Linux 5.6, and an older seccomp profile answers EPERM.
            Err(Errno::NOSYS | Errno::PERM) => *fast = false,
            Err(Errno::NOENT) => {
                if let Some(made) = make_missing(root, rel)? {
                    return Ok(made);
                }
            }
            Err(_) => {}
        }
    }
    walk_in_root_at(root, rel, Walk::Make, Some(own))?.with_context(|| {
        format!(
            "{} is not a directory in the image",
            shown(rel.display(), SHOWN_MAX)
        )
    })
}

// Open `rel`, for which `plain_parts` holds, without a walk. An error leaves it to the caller.
fn open_at_once(root: Root<'_>, rel: &Path) -> rustix::io::Result<Walked> {
    // From the parts, as the walk builds it, so `a/./b` gives `/a/b` here too.
    let rel: PathBuf = rel.components().collect();
    #[cfg(test)]
    OPENAT2_TRIES.with(|n| n.set(n.get() + 1));
    let dir = match openat2_fails() {
        Some(errno) => Err(errno),
        None => open_beneath(root.fd, &rel),
    }?;
    #[cfg(test)]
    OPENAT2_HITS.with(|n| n.set(n.get() + 1));
    Ok(Walked {
        dir,
        image: Path::new("/").join(rel),
        made: 0,
    })
}

// The longest path that openat2 takes, with its NUL (PATH_MAX on Linux).
const PATH_MAX: usize = 4096;

// Open the directory `rel`, a clean path of plain names, with openat2, which follows no symlink and
// stays beneath `at`. A path too long for one call takes one for each piece of whole names, from the
// directory that the piece before it opened, so the same holds for every part.
fn open_beneath(at: BorrowedFd<'_>, rel: &Path) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let mut rest = rel.as_os_str().as_bytes();
    let mut held: Option<OwnedFd> = None;
    loop {
        let at = held.as_ref().map_or(at, |fd| fd.as_fd());
        if rest.len() < PATH_MAX {
            return openat2(at, rest, flags, Mode::empty(), resolve);
        }
        let cut = rest[..PATH_MAX].iter().rposition(|&byte| byte == b'/');
        let cut = cut.ok_or(rustix::io::Errno::NAMETOOLONG)?;
        held = Some(openat2(at, &rest[..cut], flags, Mode::empty(), resolve)?);
        rest = &rest[cut + 1..];
    }
}

// The deepest directory on the way down the clean path `path` that `open_beneath` reaches, with where
// its path ends, one of `ends`. A few calls find it, each from the deepest so far, so all of them read
// the path about once.
pub(super) fn deepest_dir(
    root: BorrowedFd<'_>,
    path: &[u8],
    ends: &[usize],
) -> Option<(usize, OwnedFd)> {
    longest(ends, |deepest: Option<&(usize, OwnedFd)>, end| {
        let (at, from) = deepest.map_or((root, 0), |(end, fd)| (fd.as_fd(), end + 1));
        #[cfg(test)]
        count_read(end - from);
        match openat2_fails() {
            Some(_) => None,
            None => open_beneath(at, Path::new(OsStr::from_bytes(&path[from..end]))).ok(),
        }
    })
}

// `make_dir_in_root` for a path in which openat2 found a part missing, and so no symlink before it.
// `deepest_dir` finds the deepest directory that exists, where the walk opens each part: that took
// half a minute for 20,000 paths with 1,000 parts each (TASK-844). The rest is made from there as the
// walk makes it. `None` leaves the path to the walk, with nothing made yet.
fn make_missing(root: Root<'_>, rel: &Path) -> Result<Option<Walked>> {
    let opening = || opening_in(root.path, rel);
    // From the parts, so that a `.` part drops out.
    let rel: PathBuf = rel.components().collect();
    let bytes = rel.as_os_str().as_bytes();
    let part = |from: usize, to: usize| Path::new(OsStr::from_bytes(&bytes[from..to]));
    let ends: Vec<usize> = ends_above(bytes).chain([bytes.len()]).collect();
    let deepest = deepest_dir(root.fd, bytes, &ends);
    let (mut from, mut dir) = deepest.map_or((0, None), |(end, fd)| (end + 1, Some(fd)));
    let missing = &ends[ends.partition_point(|end| *end < from)..];
    if missing.len() > MAX_DIRS_PER_ENTRY {
        return Ok(None);
    }
    let mut made = 0;
    for &end in missing {
        let at = dir.as_ref().map_or(root.fd, |fd| fd.as_fd());
        let name = part(from, end).as_os_str();
        let new = make_dir(at, name);
        if made == 0 && !matches!(new, Ok(1)) {
            return Ok(None);
        }
        let new = new.with_context(opening)?;
        if new == 1 {
            root.count(at, 1).with_context(opening)?;
        }
        made += new;
        let fd = open_dir_handle(at, name).with_context(opening)?;
        if new == 1 {
            set_dir_mode(at, &fd, true, UNLISTED_DIR, part(0, end))?;
        }
        dir = Some(fd);
        from = end + 1;
    }
    Ok(dir.filter(|_| made > 0).map(|dir| Walked {
        dir,
        image: Path::new("/").join(&rel),
        made,
    }))
}

// Make the directory `rel`, a clean path of plain names, for a whiteout. It follows no link, and gives
// `false` if the file system takes no such name, path or number of directories. Another error, such as for
// a full disk or a missing permission, stays an error. `made` gets what it made, also if it then fails, and
// the caller removes that.
pub(super) fn make_marker_dir(
    root: Root<'_>,
    rel: &Path,
    alone: usize,
    made: &mut MarkerParts,
) -> Result<bool> {
    use rustix::io::Errno;
    debug_assert!(plain_parts(rel));
    let bytes = rel.as_os_str().as_bytes();
    let ends: Vec<usize> = ends_above(bytes).chain([bytes.len()]).collect();
    let deepest = deepest_dir(root.fd, bytes, &ends);
    made.last = deepest.as_ref().map_or(0, |(end, _)| *end);
    let (mut from, mut dir) = deepest.map_or((0, None), |(end, fd)| (end + 1, Some(fd)));
    for &end in &ends[ends.partition_point(|end| *end < from)..] {
        let at = dir.as_ref().map_or(root.fd, |fd| fd.as_fd());
        let name = OsStr::from_bytes(&bytes[from..end]);
        let next = make_dir(at, name).and_then(|new| {
            if new > 0 && end >= alone {
                made.first.get_or_insert(end);
            }
            made.last = end;
            if new == 1 {
                root.count(at, 1)?;
            }
            #[cfg(test)]
            MARKER_DIRS_MADE.with(|n| n.set(n.get() + new));
            Ok((new, open_dir_handle(at, name)?))
        });
        dir = match next {
            Ok((new, fd)) => {
                if new == 1 {
                    let part = Path::new(OsStr::from_bytes(&bytes[..end]));
                    set_dir_mode(at, &fd, true, UNLISTED_DIR, part)?;
                }
                Some(fd)
            }
            Err(Errno::NAMETOOLONG | Errno::INVAL | Errno::ILSEQ | Errno::MLINK) => {
                return Ok(false)
            }
            Err(e) => return Err(e).with_context(|| opening_in(root.path, rel)),
        };
        from = end + 1;
    }
    Ok(true)
}

// Which parts of a path `make_marker_dir` made, each by where it ends.
#[derive(Default)]
pub(super) struct MarkerParts {
    // The first one from `alone` on that it made.
    pub(super) first: Option<usize>,
    // The last one that is there, 0 for the root.
    pub(super) last: usize,
}

// Counts the directories that `make_marker_dir` makes.
#[cfg(test)]
thread_local!(pub(super) static MARKER_DIRS_MADE: std::cell::Cell<usize> =
    const { std::cell::Cell::new(0) });

// The extraction root that a walk starts from, already open. `path` names it in messages.
#[derive(Clone, Copy, Debug)]
pub(super) struct Root<'a> {
    pub(super) path: &'a Path,
    pub(super) fd: BorrowedFd<'a>,
    // Where a walk counts the directories that it makes or removes, if the caller needs that.
    pub(super) added: Option<&'a Added>,
}

impl Root<'_> {
    pub(super) fn count(&self, parent: BorrowedFd<'_>, by: isize) -> rustix::io::Result<()> {
        self.added.map_or(Ok(()), |added| added.add(parent, by))
    }
}

// How many names a layer added to each directory, where none was before. A new directory can get the number
// of a removed one, but then all its names are the layer's.
#[derive(Debug, Default)]
pub(super) struct Added(RefCell<HashMap<DirId, isize>>);

impl Added {
    pub(super) fn add(&self, parent: impl AsFd, by: isize) -> rustix::io::Result<()> {
        let id = DirId::of(&rustix::fs::fstat(parent)?);
        *self.0.borrow_mut().entry(id).or_default() += by;
        Ok(())
    }

    // The counts that are not 0.
    #[cfg(test)]
    pub(super) fn counts(&self) -> Vec<isize> {
        let counts = self.0.borrow();
        counts.values().copied().filter(|n| *n != 0).collect()
    }

    // Whether `dir` holds more names than that, so one of a lower layer.
    pub(super) fn has_lower(&self, dir: &OwnedFd) -> rustix::io::Result<bool> {
        let id = DirId::of(&rustix::fs::fstat(dir)?);
        let mut own = self.0.borrow().get(&id).copied().unwrap_or(0);
        for entry in rustix::fs::Dir::new(open_dir(dir, OsStr::new("."))?)? {
            if matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                continue;
            }
            if own <= 0 {
                return Ok(true);
            }
            own -= 1;
        }
        Ok(false)
    }
}

// Where a walk landed: the directory, its path in the image, and how many directories the walk
// made on the way.
#[derive(Debug)]
pub(super) struct Walked {
    pub(super) dir: OwnedFd,
    pub(super) image: PathBuf,
    pub(super) made: usize,
}

// The root that `apply_layer` holds for a pass, opened at the first entry with the walk's
// message for a root it cannot open.
pub(super) fn held_root<'a>(
    held: &'a mut Option<OwnedFd>,
    path: &'a Path,
    rel: &Path,
) -> Result<Root<'a>> {
    let fd: &OwnedFd = match held {
        Some(fd) => fd,
        None => held.insert(open_root(path).with_context(|| opening_in(path, rel))?),
    };
    Ok(Root {
        path,
        fd: fd.as_fd(),
        added: None,
    })
}

// Whether the fast path may try `rel`: a path of plain names only that stays within MAX_IMAGE_PATH
// with its leading `/`, so the walk stays the guard of TASK-351 and TASK-352, and gives their errors.
fn plain_parts(rel: &Path) -> bool {
    let len = rel.as_os_str().len();
    len > 0
        && len < MAX_IMAGE_PATH
        && rel
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

// Set by SCRATCHSMITH_TEST_FORCE_WALK=1 for a whole test run, so the walk keeps its coverage
// of the paths that openat2 answers and of those that `make_missing` makes. The tests of the fast
// path itself clear it.
#[cfg(test)]
thread_local!(static UNPACK_FORCE_WALK: std::cell::Cell<bool> = std::cell::Cell::new(
    std::env::var_os("SCRATCHSMITH_TEST_FORCE_WALK").is_some_and(|v| v == "1")
));

// Set by a test to have openat2 fail with this errno.
#[cfg(test)]
thread_local!(static OPENAT2_ERRNO: std::cell::Cell<Option<rustix::io::Errno>> =
    const { std::cell::Cell::new(None) });

// Counts the openat2 answers that the fast path used.
#[cfg(test)]
thread_local!(static OPENAT2_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Counts the parts that a walk opens, and those that `still_absent` opens one by one.
#[cfg(test)]
thread_local!(pub(super) static WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Counts the paths that `open_at_once` tried, so a test can show which path an entry took.
#[cfg(test)]
thread_local!(static OPENAT2_TRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

#[cfg(test)]
fn openat2_fails() -> Option<rustix::io::Errno> {
    if UNPACK_FORCE_WALK.with(std::cell::Cell::get) {
        // Not ENOENT, which `make_missing` answers.
        return Some(rustix::io::Errno::LOOP);
    }
    OPENAT2_ERRNO.with(std::cell::Cell::get)
}

#[cfg(not(test))]
fn openat2_fails() -> Option<rustix::io::Errno> {
    None
}

// How the names of AUFS's own directories at the image root start, such as `.wh..wh.plnk` and
// `.wh..wh.orph`. Docker's storage drivers without overlay leave out each entry whose name starts
// like this, and compare no more.
pub(super) const AUFS_DIRS: &[u8] = b".wh..wh.";

// How `walk_in_root_at` treats what it meets. `Lookup` answers `None` for an absent part, a part
// above the last that is not a directory or a symlink loop, and keeps a `..` above the root at the
// root, as a whiteout is read. `Strict` refuses that `..` and a loop instead, for an extracted path.
// `Make` is `Strict` that also makes a missing directory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Walk {
    Lookup,
    Strict,
    Make,
}

// `walk_in_root_at` from the path of the root.
#[cfg(test)]
fn walk_in_root(
    root: &Path,
    rel: &Path,
    mode: Walk,
    own: Option<&std::collections::HashSet<DirId>>,
) -> Result<Option<Walked>> {
    let fd = open_root(root).with_context(|| opening_in(root, rel))?;
    let root = Root {
        path: root,
        fd: fd.as_fd(),
        added: None,
    };
    walk_in_root_at(root, rel, mode, own)
}

// Open the extraction root as the walk starts from it: O_PATH, never through a final symlink.
pub(super) fn open_root(root: &Path) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        rustix::fs::CWD,
        root.as_os_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// The walk's message for a part it cannot open, the root included.
fn opening_in(root: &Path, rel: &Path) -> String {
    format!("opening {}", shown(root.join(rel).display(), SHOWN_MAX))
}

// Walk `rel` from the root, one part at a time. `Walk::Make` refuses to make more than
// MAX_DIRS_PER_ENTRY directories, and every walk refuses a resolved image path past MAX_IMAGE_PATH
// (TASK-351, 352). With `own`, the walk refuses to follow a symlink not in it (TASK-430).
pub(super) fn walk_in_root_at(
    root: Root<'_>,
    rel: &Path,
    mode: Walk,
    own: Option<&std::collections::HashSet<DirId>>,
) -> Result<Option<Walked>> {
    use rustix::fs::FileType;
    use rustix::io::Errno;
    // The loader's limit on symlinks in one path (MAXSYMLINKS).
    const MAX_LINKS: usize = 40;
    let make = mode == Walk::Make;
    let strict = mode != Walk::Lookup;
    let opening = || opening_in(root.path, rel);
    let mut chain = Chain::default();
    // `rel` is read one part at a time, so a hostile entry name costs nothing past the first
    // part that is absent. Only the parts a symlink's text adds are queued.
    let mut rest = rel.iter();
    let mut pending: VecDeque<OsString> = VecDeque::new();
    let mut links = 0;
    let mut new_dirs = 0;
    while let Some(name) = pending
        .pop_front()
        .or_else(|| rest.next().map(OsStr::to_os_string))
    {
        if name == "." || name == "/" {
            continue;
        }
        if name == ".." {
            if !chain.step_up(opening)? && strict {
                bail!(
                    "refusing to extract through a symlink that leaves the target: {}",
                    shown(rel.display(), SHOWN_MAX)
                );
            }
            continue;
        }
        chain.check_aufs(rel, Some(&name))?;
        let last = pending.is_empty() && rest.as_path().as_os_str().is_empty();
        let at = chain.cur.as_ref().map_or(root.fd, |fd| fd.as_fd());
        let fd = match open_path(at, &name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if make => {
                if new_dirs >= MAX_DIRS_PER_ENTRY {
                    bail!(
                        "refusing {}: extracting it makes more than {MAX_DIRS_PER_ENTRY} \
                         directories",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                let (new, fd) = make_and_open(root, at, &name, opening)?;
                new_dirs += new;
                fd
            }
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e).with_context(opening),
        };
        let stat = rustix::fs::fstat(&fd).with_context(opening)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                if chain.len + name.len() + 1 > MAX_IMAGE_PATH {
                    bail!(
                        "refusing {}: its path in the image, with its symlinks resolved, runs \
                         past {MAX_IMAGE_PATH} bytes",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                chain.step_down((name, DirId::of(&stat)), fd);
            }
            FileType::Symlink => {
                if own.is_some_and(|own| !own.contains(&DirId::of(&stat))) {
                    let mut link = image_of(&chain.dirs);
                    link.push(&name);
                    bail!(
                        "refusing {}: the path to it follows {}, a symlink from a lower layer or \
                         a hard link to one, which runtimes do not all follow",
                        shown(rel.display(), SHOWN_MAX),
                        shown(link.display(), SHOWN_MAX)
                    );
                }
                links += 1;
                if links > MAX_LINKS && strict {
                    bail!(
                        "too many levels of symlinks in the image resolving {}",
                        shown(rel.display(), SHOWN_MAX)
                    );
                }
                if links > MAX_LINKS {
                    return Ok(None);
                }
                let target = link_target(&fd).with_context(opening)?;
                chain.follow(&name, &target, strict);
                for part in target.iter().rev() {
                    pending.push_front(part.to_os_string());
                }
            }
            // The path itself is no directory, whatever the mode. If an entry, a whiteout or the target
            // of a hard link is right beneath it, the layer is broken, so say so. `remove_empty_dirs`
            // passes this error on too, and `settle_links` takes it for a name that is gone.
            _ if last => return Err(Errno::NOTDIR).with_context(opening),
            _ => return Ok(None),
        }
    }
    chain.check_aufs(rel, None)?;
    let dir = match chain.cur {
        Some(fd) => fd,
        None => rustix::io::fcntl_dupfd_cloexec(root.fd, 0).with_context(opening)?,
    };
    Ok(Some(Walked {
        dir,
        image: image_of(&chain.dirs),
        made: new_dirs,
    }))
}

// The directories a walk went through below the root.
#[derive(Default)]
struct Chain {
    // Each by its name and identity.
    dirs: Vec<(OsString, DirId)>,
    // The bytes of the image path `dirs` spells, each part with its `/`.
    len: usize,
    // The deepest of `dirs`, or `None` at the root. Only it is held open, so a deep tree does not
    // run out of file descriptors: `..` opens the parent through the current directory and checks
    // that it is the one walked through.
    cur: Option<OwnedFd>,
    // The first link that an extracted path followed in an AUFS directory.
    aufs_link: Option<PathBuf>,
}

impl Chain {
    // Follow the link `name` to `target`: an absolute one starts at the root again.
    fn follow(&mut self, name: &OsStr, target: &Path, strict: bool) {
        if strict && self.aufs_link.is_none() && self.in_aufs_dir(None) {
            self.aufs_link = Some(image_of(&self.dirs).join(name));
        }
        if target.is_absolute() {
            *self = Self {
                aufs_link: self.aufs_link.take(),
                ..Self::default()
            };
        }
    }

    // Whether the walk is in an AUFS directory, or at the root and goes on into one, `next`.
    fn in_aufs_dir(&self, next: Option<&OsStr>) -> bool {
        let first = self.dirs.first().map(|(name, _)| name.as_os_str());
        first
            .or(next)
            .is_some_and(|name| name.as_bytes().starts_with(AUFS_DIRS))
    }

    // Refuse the path `rel` if a link in an AUFS directory led to a place outside, also one that the
    // path only passes, before the walk opens or makes `next` there. A runtime that leaves the link
    // out puts nothing where it leads (TASK-893).
    fn check_aufs(&self, rel: &Path, next: Option<&OsStr>) -> Result<()> {
        let outside = |_: &&PathBuf| !self.in_aufs_dir(next);
        if let Some(link) = self.aufs_link.as_ref().filter(outside) {
            bail!(
                "refusing {}: the path to it leaves an AUFS directory through the link {}, which \
                 some container runtimes leave out",
                shown(rel.display(), SHOWN_MAX),
                shown(link.display(), SHOWN_MAX)
            );
        }
        Ok(())
    }

    // Go down into a directory, opened as `fd`.
    fn step_down(&mut self, dir: (OsString, DirId), fd: OwnedFd) {
        self.len += dir.0.len() + 1;
        self.dirs.push(dir);
        self.cur = Some(fd);
    }

    // Go up one directory, for a `..`. `false` means the walk is at the root and stays there.
    fn step_up(&mut self, opening: impl Fn() -> String) -> Result<bool> {
        let Some((gone, _)) = self.dirs.pop() else {
            return Ok(false);
        };
        self.len -= gone.len() + 1;
        if let (Some(below), Some((_, want))) = (self.cur.take(), self.dirs.last()) {
            let up = open_path(below.as_fd(), OsStr::new("..")).with_context(opening)?;
            check_id(&up, *want, &image_of(&self.dirs))?;
            self.cur = Some(up);
        }
        Ok(true)
    }
}

// Make the part `name` of a walked path in `at` and open it. Returns also what `make_dir` does.
fn make_and_open(
    root: Root<'_>,
    at: BorrowedFd<'_>,
    name: &OsStr,
    opening: impl Fn() -> String,
) -> Result<(usize, OwnedFd)> {
    let new = make_dir(at, name).with_context(&opening)?;
    let fd = open_path(at, name).with_context(&opening)?;
    if new == 1 {
        root.count(at, 1).with_context(&opening)?;
        set_dir_mode(at, &fd, true, UNLISTED_DIR, Path::new(name)).with_context(opening)?;
    }
    Ok((new, fd))
}

// One part of a walked path: O_PATH, never through a symlink.
fn open_path(at: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    #[cfg(test)]
    WALKED.with(|n| n.set(n.get() + 1));
    rustix::fs::openat(
        at,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// The mode that container runtimes give a directory that a layer needs but does not list, whatever their
// umask.
const UNLISTED_DIR: u32 = 0o755;

// Make the directory `name` in `at`. Returns how many directories that made: none if something has
// that name by now, which can be a link, so open the result with O_NOFOLLOW. The umask can take bits
// off, so `set_dir_mode` comes next for one that this made.
pub(super) fn make_dir(at: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<usize> {
    make_dir_with(at, name, UNLISTED_DIR)
}

// `make_dir` with a mode, from which the kernel takes the umask off.
pub(super) fn make_dir_with(
    at: BorrowedFd<'_>,
    name: &OsStr,
    mode: u32,
) -> rustix::io::Result<usize> {
    match rustix::fs::mkdirat(at, name, rustix::fs::Mode::from_raw_mode(mode)) {
        Ok(()) => Ok(1),
        Err(rustix::io::Errno::EXIST) => Ok(0),
        Err(e) => Err(e),
    }
}

// The text of the symlink that `fd` holds, read through its own handle, so it is the one just
// opened.
fn link_target(fd: &OwnedFd) -> rustix::io::Result<PathBuf> {
    let target = rustix::fs::readlinkat(fd, "", Vec::new())?;
    Ok(PathBuf::from(OsString::from_vec(target.into_bytes())))
}

// The image path of a walked chain of directories.
fn image_of(chain: &[(OsString, DirId)]) -> PathBuf {
    std::iter::once(OsStr::new("/"))
        .chain(chain.iter().map(|(name, _)| name.as_os_str()))
        .collect()
}

// A directory's identity, so a step back up through `..` can check where it landed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct DirId(u64, u64);

impl DirId {
    pub(super) fn of(stat: &rustix::fs::Stat) -> Self {
        #[allow(clippy::useless_conversion)] // the field types differ between targets
        DirId(u64::from(stat.st_dev), u64::from(stat.st_ino))
    }
}

// `..` reached a directory other than the one walked through: something moved a directory of
// the target while unpack ran. Stop rather than act on a place nobody chose.
fn check_id(fd: &OwnedFd, want: DirId, shown_path: &Path) -> Result<()> {
    let stat = rustix::fs::fstat(fd)
        .with_context(|| format!("stat {}", shown(shown_path.display(), SHOWN_MAX)))?;
    if DirId::of(&stat) != want {
        bail!(
            "{} moved while unpacking, so unpack stopped",
            shown(shown_path.display(), SHOWN_MAX)
        );
    }
    Ok(())
}

fn open_dir(at: impl AsFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

// Stat `name` in `dir` itself, never through a symlink. `None` when it is absent. `shown_dir`
// names `dir` in messages.
pub(super) fn stat_nofollow(
    dir: &OwnedFd,
    name: &OsStr,
    shown_dir: &Path,
) -> Result<Option<rustix::fs::Stat>> {
    match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e)
            .with_context(|| format!("stat {}", shown(shown_dir.join(name).display(), SHOWN_MAX))),
    }
}

// Remove `name` in `dir`: a file, a symlink (never followed), or a directory tree. A missing
// target is not an error. `shown_dir` names `dir` in messages.
pub(super) fn remove_at(dir: &OwnedFd, name: &OsStr, shown_dir: &Path) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    let shown_path = shown_dir.join(name);
    let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
    let Some(stat) = stat_nofollow(dir, name, shown_dir)? else {
        return Ok(());
    };
    if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        // O_NOFOLLOW: a directory swapped for a symlink since the stat fails here.
        let sub = open_dir(dir, name).with_context(removing)?;
        clear_dir(&sub, &shown_path)?;
        rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR).with_context(removing)
    } else {
        rustix::fs::unlinkat(dir, name, AtFlags::empty()).with_context(removing)
    }
}

/// Remove the directory `path` and all in it, as `remove_at` does, for a tree with more levels than the
/// process may hold directories open. The links in the path to it count, as for the caller.
pub(crate) fn remove_deep(path: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        bail!("{} names no directory", shown(path.display(), SHOWN_MAX));
    };
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(parent, flags, Mode::empty())
        .with_context(|| format!("opening {}", shown(parent.display(), SHOWN_MAX)))?;
    remove_at(&dir, name, parent)
}

// Remove everything inside `dir`, but not `dir` itself. `dir` may be an O_PATH handle, so each
// listing reopens its directory for reading, relative to the handle.
//
// Depth first, without recursion, holding one directory below `dir` open at a time: a step
// back up opens `..` and checks that it is the directory it left. A deep tree so runs out of
// neither file descriptors nor stack.
pub(super) fn clear_dir(dir: &OwnedFd, shown_dir: &Path) -> Result<()> {
    use rustix::fs::AtFlags;
    // A directory being cleared: its name in its parent, its identity, and the directories in
    // it still to clear.
    struct Level {
        name: OsString,
        id: DirId,
        subdirs: Vec<OsString>,
    }
    let mut shown_path = shown_dir.to_path_buf();
    let mut top = remove_files_in(dir, &shown_path)?;
    let mut levels: Vec<Level> = Vec::new();
    let mut cur: Option<OwnedFd> = None;
    loop {
        let next = match levels.last_mut() {
            Some(level) => level.subdirs.pop(),
            None => top.pop(),
        };
        let at = cur.as_ref().unwrap_or(dir);
        if let Some(name) = next {
            shown_path.push(&name);
            let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
            let fd = match open_dir(at, &name) {
                Ok(fd) => fd,
                // Gone already, as `remove_at` allows.
                Err(rustix::io::Errno::NOENT) => {
                    shown_path.pop();
                    continue;
                }
                Err(e) => return Err(e).with_context(removing),
            };
            let id = DirId::of(&rustix::fs::fstat(&fd).with_context(removing)?);
            let subdirs = remove_files_in(&fd, &shown_path)?;
            levels.push(Level { name, id, subdirs });
            cur = Some(fd);
            continue;
        }
        // Everything in the deepest directory is gone: step up and remove it.
        let Some(done) = levels.pop() else {
            return Ok(());
        };
        let removing = || format!("removing {}", shown(shown_path.display(), SHOWN_MAX));
        // Back at `dir`, which is held, there is nothing to open or check.
        cur = match (cur.take(), levels.last()) {
            (Some(below), Some(parent)) => {
                let up = open_dir(&below, OsStr::new("..")).with_context(removing)?;
                check_id(&up, parent.id, shown_path.parent().unwrap_or(shown_dir))?;
                Some(up)
            }
            _ => None,
        };
        let at = cur.as_ref().unwrap_or(dir);
        rustix::fs::unlinkat(at, &done.name, AtFlags::REMOVEDIR).with_context(removing)?;
        shown_path.pop();
    }
}

// Remove the directories of `path` that end at `ends`, each in the one before it, from the deepest up. It
// stops at one that is not empty, or that has another place by now: `unpack` did not put that there.
pub(super) fn remove_empty_dirs(root: Root<'_>, path: &[u8], ends: &[usize]) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;
    let part = |to: usize| Path::new(OsStr::from_bytes(&path[..to]));
    let mut below: Option<OwnedFd> = None;
    for &end in ends.iter().rev() {
        let gone = part(end);
        let removing = || format!("removing {}", shown(gone.display(), SHOWN_MAX));
        let dir = match below.take() {
            Some(dir) => dir,
            None => match open_dir_in_root_at(root, gone, Walk::Strict)? {
                Some(walked) => walked.dir,
                None => continue,
            },
        };
        let Some(name) = gone.file_name() else { break };
        let up = open_path(dir.as_fd(), OsStr::new("..")).with_context(removing)?;
        let id = DirId::of(&rustix::fs::fstat(&dir).with_context(removing)?);
        match stat_nofollow(&up, name, root.path)? {
            Some(stat)
                if FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                    && DirId::of(&stat) == id => {}
            _ => break,
        }
        match rustix::fs::unlinkat(&up, name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                root.count(up.as_fd(), -1).with_context(removing)?;
                below = Some(up);
            }
            Err(Errno::NOENT) => below = Some(up),
            Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR) => break,
            Err(e) => return Err(e).with_context(removing),
        }
    }
    Ok(())
}

// Whether the directory `dir` holds nothing. `dir` may be an O_PATH handle.
pub(super) fn is_empty(dir: &OwnedFd) -> rustix::io::Result<bool> {
    for entry in rustix::fs::Dir::new(open_dir(dir, OsStr::new("."))?)? {
        if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
            return Ok(false);
        }
    }
    Ok(true)
}

// Remove every entry in `dir` that is not a directory, and return the names of those that are.
// The listing is read whole before anything is removed, so the removals cannot disturb it.
fn remove_files_in(dir: &OwnedFd, shown_dir: &Path) -> Result<Vec<OsString>> {
    use rustix::fs::{AtFlags, FileType};
    let reading = || format!("reading {}", shown(shown_dir.display(), SHOWN_MAX));
    let mut names = Vec::new();
    let readable = open_dir(dir, OsStr::new(".")).with_context(reading)?;
    for entry in rustix::fs::Dir::new(readable).with_context(reading)? {
        let entry = entry.with_context(reading)?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    let mut subdirs = Vec::new();
    for name in names {
        let shown_path = shown_dir.join(&name);
        let Some(stat) = stat_nofollow(dir, &name, shown_dir)? else {
            continue;
        };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            subdirs.push(name);
        } else {
            rustix::fs::unlinkat(dir, &name, AtFlags::empty())
                .with_context(|| format!("removing {}", shown(shown_path.display(), SHOWN_MAX)))?;
        }
    }
    Ok(subdirs)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
