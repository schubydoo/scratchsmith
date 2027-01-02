//! The opens and the path walks that stay inside a `--sysroot` root. Its links are untrusted, so none
//! in the root may lead to a host file. `open_in` and `lstat_in` hold that at the open itself, through
//! openat2 or `walk_in_root`, also when an entry was swapped after a check. `canonical_in` and
//! `locate` give a real path by name, which a swap can change, so a read of it needs `open_in`.
//! With `root` at `/`, all of them read the host. For an absolute path outside the root, `open_in`
//! and `lstat_in` read the host too. `canonical_in` and `locate` can still walk such a path in the
//! root, by the rules in the docs of `canonical_in` and `under_root`.

#[cfg(test)]
use super::tests;
use super::{cut_for_display, is_host, starts_elf, Held, ReadStamp, PATH_MAX};
use crate::display::printable;
use anyhow::{bail, Context, Result};
use rustix::io::Errno;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

// The most read from a device or a FIFO. No real library is one, but `/dev/zero` never ends,
// and neither does a FIFO that `yes` feeds.
pub(super) const DEVICE_READ_CAP: u64 = 256 << 20;

// Read a whole file, as `std::fs::read` does, with the stop chosen by fstat on the open handle.
// A device or a FIFO stops one byte past `device_cap` and fails. A regular file may read past
// the length it reported, because a procfs file reports 0 and still has content, but not past
// `device_cap` too: a tracefs pipe is a regular file of length 0 that never ends. A FIFO ends
// when its writer closes, so an operator can still pipe a real library into `graph`
// (`--include <(cat lib.so)`); `pack`'s stager then refuses it. Only the operator names one:
// every walk (`resolve_with`'s and the musl library walk) refuses a FIFO that a name out of an
// ELF resolves to, and PT_INTERP must be a regular file.
// Returns the file too, still open, when it is a regular file, with the stamp of the read.
// With `regular_only`, any other file reads as no bytes, and a FIFO is opened without waiting
// for a writer. With `elf_only`, a file that does not start an ELF reads as its first bytes,
// whatever its size, and the stamp counts only those. The errors call the file `shown`.
pub(super) fn read_bounded_open(
    root: &Path,
    path: &Path,
    shown: &Path,
    regular_only: bool,
    device_cap: u64,
    elf_only: bool,
) -> Result<(Vec<u8>, Option<Held>)> {
    use std::io::Read;

    let reading = || format!("reading {}", printable(shown));
    // A blocking open otherwise, as before: a FIFO's open waits for a writer that starts late.
    let file = open_in(root, path, regular_only).with_context(reading)?;
    let meta = file.metadata().with_context(reading)?;
    let mut bytes = Vec::new();
    if regular_only && !meta.is_file() {
        return Ok((bytes, None));
    }
    if elf_only && !starts_elf(&file, &mut bytes).with_context(reading)? {
        let read = ReadStamp::new(bytes.len() as u64, &meta);
        return Ok((bytes, meta.is_file().then_some((file, read))));
    }
    if meta.is_file() {
        let len = meta.len();
        bytes
            .try_reserve_exact(usize::try_from(len).unwrap_or(usize::MAX))
            .map_err(std::io::Error::from)
            .with_context(reading)?;
        let cap = len.max(device_cap);
        (&file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(reading)?;
        if bytes.len() as u64 > cap {
            bail!(
                "{} yields more than {cap} bytes, more than its own length, so it is not \
                 read as an ELF",
                printable(shown)
            );
        }
        // The mtime from before the read, so a write during it shows too.
        let read = ReadStamp::new(bytes.len() as u64, &meta);
        return Ok((bytes, Some((file, read))));
    }
    // A device or a FIFO: its size is no length to reserve, so grow as bytes arrive.
    file.take(device_cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(reading)?;
    if bytes.len() as u64 > device_cap {
        bail!(
            "{} is a device or a FIFO that yields more than {device_cap} bytes, so it is \
             not read as an ELF",
            printable(shown)
        );
    }
    Ok((bytes, None))
}

// The open for a read. Under a `--sysroot` root other than `/`, a path in it opens through
// openat2 with RESOLVE_IN_ROOT, so a link swapped in after the in-root walk (`canonical_in`)
// still resolves inside the root, never to a host file (TASK-558). Without openat2, the
// same walk runs in userspace (`walk_in_root`), never a host open.
// `nonblock` opens a FIFO without waiting for a writer, for a caller that refuses one.
pub(crate) fn open_in(root: &Path, path: &Path, nonblock: bool) -> std::io::Result<std::fs::File> {
    use rustix::fs::OFlags;
    // NOCTTY: a terminal opened here never becomes scratchsmith's controlling one.
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY;
    flags.set(OFlags::NONBLOCK, nonblock);
    if nonblock {
        open_flags_in(root, path, flags, |p| {
            Ok(rustix::fs::open(p, flags, rustix::fs::Mode::empty())?.into())
        })
    } else {
        open_flags_in(root, path, flags, |p| std::fs::File::open(p))
    }
}

// `open_in` with `flags`. `host` opens a path outside the root.
pub(super) fn open_flags_in(
    root: &Path,
    path: &Path,
    flags: rustix::fs::OFlags,
    host: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, ResolveFlags};
    refuse_relative_root(root)?;
    // A path outside the root is a host path by design: a binary outside `--sysroot`, and the
    // `$ORIGIN` libraries beside it.
    let rel = path.strip_prefix(root).ok().filter(|_| !is_host(root));
    let Some(rel) = rel else {
        return host(path);
    };
    let known = known_end(root, rel).transpose()?;
    let rel = known.as_deref().unwrap_or(rel);
    let dir = root_dir(root)?;
    // NO_MAGICLINKS: a /proc mounted in the root has links that jump out of any root.
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    let opened = match openat2_fails() {
        Some(errno) => Err(errno),
        None => rustix::fs::openat2(&dir, rel, flags, Mode::empty(), resolve),
    };
    match opened {
        // No openat2 before Linux 5.6, and an older seccomp profile (Docker's) answers EPERM.
        // EAGAIN: a rename anywhere raced a `..` step; the walk keeps `..` on its own fds.
        Err(Errno::NOSYS | Errno::PERM | Errno::AGAIN) => Ok(walk_in_root(dir, rel, flags)?.into()),
        other => Ok(other?.into()),
    }
}

// Where `rel` ends in a root with `RememberedLinks`, or the error of its open, so that the kernel does not
// walk long links again. `None` if only the open tells. It still opens the end inside the root.
fn known_end(root: &Path, rel: &Path) -> Option<std::io::Result<PathBuf>> {
    if rel.as_os_str().is_empty() || rel.as_os_str().len() >= PATH_MAX {
        return None;
    }
    let mut way = Way::default();
    let walked = LINKS.with_borrow_mut(|held| {
        let held = held.as_mut().filter(|held| held.root == root)?;
        Some(walk_by(&mut held.inside, root, rel, None, &mut way))
    });
    let end = match walked? {
        _ if way.refused.is_some() => Err(way.refused?),
        Ok(Some(end)) => match end.strip_prefix(root).ok()? {
            inside if inside.as_os_str().is_empty() => Ok(PathBuf::from(".")),
            inside => Ok(inside.to_path_buf()),
        },
        Ok(None) => Err(Errno::LOOP),
        Err(e) => match Errno::from_io_error(&e)? {
            errno @ (Errno::NOENT | Errno::NOTDIR | Errno::ACCESS) => Err(errno),
            _ => return None,
        },
    };
    Some(end.map_err(Into::into))
}

// `--sysroot` is canonical, so a relative root is a caller's bug: refuse, never read from the
// working directory.
fn refuse_relative_root(root: &Path) -> std::io::Result<()> {
    if root.is_absolute() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the root {} is not an absolute path", printable(root)),
        ))
    }
}

/// What `path` itself is, not followed, and a link's value: read from its directory, opened
/// inside `root` as [`open_in`] opens a file. So a directory swapped for a host link after the
/// in-root walk cannot show a host entry (TASK-563). A path outside the root is the host's.
pub(crate) fn lstat_in(
    root: &Path,
    path: &Path,
) -> std::io::Result<(rustix::fs::FileType, Option<PathBuf>)> {
    use rustix::fs::{AtFlags, FileType, OFlags};
    use std::os::unix::ffi::OsStrExt;
    refuse_relative_root(root)?;
    if !path.starts_with(root) || is_host(root) {
        let md = std::fs::symlink_metadata(path)?;
        let kind = FileType::from_raw_mode(std::os::unix::fs::MetadataExt::mode(&md));
        let value = md
            .is_symlink()
            .then(|| std::fs::read_link(path))
            .transpose()?;
        return Ok((kind, value));
    }
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let in_root = |dir: &Path| {
        if dir == root {
            // The root itself: the walk takes no part, so the held fd is the directory.
            root_dir(root).map(std::fs::File::from)
        } else {
            open_flags_in(root, dir, flags, |_| {
                Err(std::io::ErrorKind::InvalidInput.into())
            })
        }
    };
    // The root, or a path that ends in `..`, names a directory with no entry of its own to ask.
    let (Some(parent), Some(name)) = (path.parent().filter(|_| path != root), path.file_name())
    else {
        let dir = in_root(path)?;
        return Ok((
            FileType::from_raw_mode(rustix::fs::fstat(&dir)?.st_mode),
            None,
        ));
    };
    let dir = in_root(parent)?;
    let kind =
        FileType::from_raw_mode(rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
    if kind != FileType::Symlink {
        return Ok((kind, None));
    }
    let value = rustix::fs::readlinkat(&dir, name, Vec::new())?;
    let value = PathBuf::from(std::ffi::OsStr::from_bytes(value.as_bytes()));
    Ok((kind, Some(value)))
}

thread_local! {
    // The root `hold_root` opened for this `pack` or `graph`.
    static HELD_ROOT: std::cell::RefCell<Option<OpenRoot>> = const { std::cell::RefCell::new(None) };
    // The last root that `--sysroot-image` unpacked, and its image. It outlives the hold, because an
    // error is printed after it, and another root can be held meanwhile.
    static IMAGE_ROOT: std::cell::RefCell<Option<(PathBuf, String)>> =
        const { std::cell::RefCell::new(None) };
}

// The path of a held root and its directory.
type OpenRoot = (PathBuf, rustix::fd::OwnedFd);

/// Holds the `--sysroot` root open while it lives, so each [`open_in`] and [`lstat_in`] in the
/// root during one `pack` or `graph` starts from this directory, not a second lookup of the path
/// (TASK-563).
/// The walks of `canonical_in` still read the root by path. The hold is per thread and matches
/// the root by its exact path, so an open on another thread, or under another spelling of the
/// root, opens the path again. Dropping it ends the hold.
// The raw-pointer marker keeps it on the thread whose slot it fills, as its drop restores it.
pub(crate) struct HeldRoot(Option<OpenRoot>, std::marker::PhantomData<*const ()>);

impl Drop for HeldRoot {
    fn drop(&mut self) {
        HELD_ROOT.with(|held| *held.borrow_mut() = self.0.take());
    }
}

/// Hold `root` open for the opens in it on this thread. A root that does not open is not held:
/// each open then tries it again and fails there, with its own error. `image` is what
/// `--sysroot-image` unpacked there, for the messages.
pub(crate) fn hold_root(root: &Path, image: Option<&str>) -> HeldRoot {
    use rustix::fs::{Mode, OFlags};
    let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let opened = if root.is_absolute() && !is_host(root) {
        rustix::fs::open(root, at, Mode::empty()).ok()
    } else {
        None
    };
    if let Some(image) = image {
        IMAGE_ROOT.set(Some((root.to_path_buf(), image.to_owned())));
    }
    let held = opened.map(|fd| (root.to_path_buf(), fd));
    HeldRoot(
        HELD_ROOT.with(|cell| cell.replace(held)),
        std::marker::PhantomData,
    )
}

/// The image that `--sysroot-image` unpacked into `root`, once `hold_root` was told.
pub(crate) fn held_image(root: &Path) -> Option<String> {
    IMAGE_ROOT.with_borrow(|held| {
        let (path, image) = held.as_ref()?;
        (path == root).then(|| image.clone())
    })
}

/// The path that `path` has in the image of `--sysroot-image`, and the option that names the image.
/// `None` for a path that is not in such a root.
pub(crate) fn path_in_image(path: &Path) -> Option<(PathBuf, String)> {
    let root = IMAGE_ROOT.with_borrow(|held| Some(held.as_ref()?.0.clone()))?;
    let inside = Path::new("/").join(path.strip_prefix(&root).ok()?);
    Some((inside, root_option(&root)))
}

/// `text`, a `--verbose` line, with each path in the image as `IMAGE:/path`.
pub(crate) fn with_image_paths(text: String) -> String {
    IMAGE_ROOT.with_borrow(|held| match held {
        Some((root, image)) => text.replace(&*root.to_string_lossy(), &format!("{image}:")),
        None => text,
    })
}

pub(super) const UNPACK_ONCE: &str =
    "To change or add a file of an image, unpack it once and name that root with --sysroot";

/// `text`, which ends with advice on `path`. If that is in the root of an image, the user cannot
/// follow the advice there.
pub(crate) fn advice_on(path: &Path, text: String) -> String {
    if path_in_image(path).is_none() {
        return text;
    }
    format!("{}. {UNPACK_ONCE}", text.trim_end_matches('.'))
}

/// `root`, which is not the host's, by its option alone, without the path or the image.
pub(crate) fn the_root(root: &Path) -> &'static str {
    match held_image(root) {
        Some(_) => "the --sysroot-image root",
        None => "the --sysroot root",
    }
}

/// The option that gave `root`, for a message: the temporary directory of an image says nothing to
/// the user.
pub(crate) fn root_option(root: &Path) -> String {
    match held_image(root) {
        Some(image) => format!(
            "--sysroot-image {}",
            crate::display::escape_if_line_breaking(&image)
        ),
        None => format!("--sysroot {}", crate::display::printable(root)),
    }
}

// The fd of `root`: a copy of the held one, or a new open when another root, or none, is held.
fn root_dir(root: &Path) -> std::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let held = HELD_ROOT.with(|held| match &*held.borrow() {
        Some((path, fd)) if path == root => Some(fd.try_clone()),
        _ => None,
    });
    if let Some(fd) = held {
        return fd;
    }
    #[cfg(test)]
    ROOT_OPENS.with(|n| n.set(n.get() + 1));
    let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::open(root, at, Mode::empty())?)
}

// Counts the opens of a root by path, so a test can show the held one is used. Per thread: an
// open on another thread is not counted.
#[cfg(test)]
thread_local!(pub(crate) static ROOT_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// Set by a test to take `walk_in_root` where openat2 works.
#[cfg(test)]
thread_local!(pub(crate) static FORCE_WALK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });

// Set by a test to have openat2 fail with this errno.
#[cfg(test)]
thread_local!(pub(super) static OPENAT2_ERRNO: std::cell::Cell<Option<Errno>> =
    const { std::cell::Cell::new(None) });

// Set by a test to have the walk of `canonical_in`, or `is_there`, `meta_of` or `own_meta_of`, fail with
// EIO at this path.
#[cfg(test)]
thread_local!(pub(crate) static WALK_FAILS_AT: std::cell::RefCell<Option<PathBuf>> =
    const { std::cell::RefCell::new(None) });

// The same for `meta_of` and `own_meta_of` only, so the walk before one of them works.
#[cfg(test)]
thread_local!(pub(crate) static META_FAILS_AT: std::cell::RefCell<Option<PathBuf>> =
    const { std::cell::RefCell::new(None) });

fn openat2_fails() -> Option<Errno> {
    #[cfg(test)]
    return if FORCE_WALK.with(std::cell::Cell::get) {
        Some(Errno::NOSYS)
    } else {
        OPENAT2_ERRNO.with(std::cell::Cell::get)
    };
    #[cfg(not(test))]
    None
}

// RESOLVE_IN_ROOT done in userspace, for a kernel without openat2. Each part opens by name from
// its parent's fd with O_NOFOLLOW, and a link's value is walked again from the root's fd
// (absolute) or the parent's (relative), so no host path is opened by name. `..` never climbs
// above the root, and past 40 links the walk fails with ELOOP, as the kernel's does.
fn walk_in_root(
    root: rustix::fd::OwnedFd,
    rel: &Path,
    flags: rustix::fs::OFlags,
) -> rustix::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;
    const MAX_LINKS: usize = 40;
    // The parts of `path`, last first, so `pop` takes them in order. A `.` part and a trailing
    // `/` (kept as a `.`) stay, as in the kernel: the part before one must be a directory.
    let parts = |path: &[u8]| -> Vec<std::ffi::OsString> {
        let mut parts: Vec<_> = path
            .split(|&b| b == b'/')
            .filter(|p| !p.is_empty())
            .map(|p| std::ffi::OsStr::from_bytes(p).to_os_string())
            .collect();
        if path.ends_with(b"/") && !parts.is_empty() {
            parts.push(".".into());
        }
        parts.reverse();
        parts
    };
    // As in the kernel, only an empty path fails here. `/` names the root.
    if rel.as_os_str().is_empty() {
        return Err(Errno::NOENT);
    }
    let mut todo = parts(rel.as_os_str().as_bytes());
    let mut dirs = vec![root];
    let mut links = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            // The kernel refuses it from a folder that the user has no right to search.
            let dir = dirs.last().expect("the root is never popped");
            rustix::fs::statat(dir, ".", rustix::fs::AtFlags::empty())?;
            if dirs.len() > 1 {
                dirs.pop();
            }
            continue;
        }
        if part == "." {
            continue;
        }
        let parent = dirs.last().expect("the root is never popped");
        if todo.is_empty() {
            // ELOOP: the last part is a link, walked below; ENOTDIR for a link too when `flags`
            // ask for a directory, and below a file that is no directory refuses the same way.
            // Anything else is the answer.
            match rustix::fs::openat(parent, &part, flags | OFlags::NOFOLLOW, Mode::empty()) {
                Err(Errno::LOOP | Errno::NOTDIR) => {}
                other => return other,
            }
        }
        let at = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        #[cfg(test)]
        tests::OPENED.set(tests::OPENED.get() + 1);
        let fd = rustix::fs::openat(parent, &part, at, Mode::empty())?;
        match FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) {
            FileType::Directory => dirs.push(fd),
            FileType::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Errno::LOOP);
                }
                // The link the fd holds, not a second lookup by name.
                let target = rustix::fs::readlinkat(&fd, "", Vec::new())?;
                let target = target.as_bytes();
                if target.starts_with(b"/") {
                    dirs.truncate(1);
                }
                todo.extend(parts(target));
            }
            _ => return Err(Errno::NOTDIR),
        }
    }
    // The path ended in `..`, `.` or `/`: the directory reached.
    rustix::fs::openat(
        dirs.last().expect("the root is never popped"),
        ".",
        flags,
        Mode::empty(),
    )
}

// What `walk_in_root` and openat2 with RESOLVE_IN_ROOT give at `rel` under `root`, in that
// order, each passed through `opened`. `None` where openat2 is missing or blocked.
pub(super) fn both_ways<T>(
    root: &Path,
    rel: &Path,
    flags: rustix::fs::OFlags,
    opened: impl Fn(rustix::fd::OwnedFd) -> T,
) -> std::io::Result<Option<[rustix::io::Result<T>; 2]>> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let dir = || {
        let at = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        rustix::fs::open(root, at, Mode::empty())
    };
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    if let Err(Errno::NOSYS | Errno::PERM) =
        rustix::fs::openat2(dir()?, ".", flags, Mode::empty(), resolve)
    {
        return Ok(None);
    }
    let walked = walk_in_root(dir()?, rel, flags).map(&opened);
    // The kernel's `..` step fails with EAGAIN when any rename races it: try again.
    let kernel = loop {
        match rustix::fs::openat2(dir()?, rel, flags, Mode::empty(), resolve) {
            Err(Errno::AGAIN) => {}
            other => break other.map(&opened),
        }
    };
    Ok(Some([walked, kernel]))
}

/// The device and inode of an opened file, or the errno of a failed open.
#[doc(hidden)]
pub type OpenedAt = Result<(u64, u64), i32>;

/// For the `walk_in_root` fuzz target, not a stable API: the device and inode of what the
/// userspace walk and openat2 with RESOLVE_IN_ROOT open read-only at `rel` under `root`, in
/// that order, or the errno each fails with. `directory` adds O_DIRECTORY. `None` where
/// openat2 is missing or blocked.
#[doc(hidden)]
pub fn open_both_ways(
    root: &Path,
    rel: &Path,
    directory: bool,
) -> std::io::Result<Option<[OpenedAt; 2]>> {
    use rustix::fs::OFlags;
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
    flags.set(OFlags::DIRECTORY, directory);
    let id = |fd: rustix::fd::OwnedFd| rustix::fs::fstat(&fd).map(|st| (st.st_dev, st.st_ino));
    let both = both_ways(root, rel, flags, id)?;
    Ok(both.map(|ends| ends.map(|end| end.flatten().map_err(Errno::raw_os_error))))
}

#[cfg(test)]
pub(super) fn read_bounded(path: &Path, device_cap: u64) -> Result<Vec<u8>> {
    Ok(read_bounded_open(Path::new("/"), path, path, false, device_cap, false)?.0)
}

// Best-effort real path; falls back to the input if canonicalization fails so a
// transient error never silently drops a dependency.
pub(super) fn canonical(path: &Path) -> PathBuf {
    let real = std::fs::canonicalize(path).inspect_err(|e| tell_unread(path, e));
    real.unwrap_or_else(|_| path.to_path_buf())
}

/// The real path of `path` on this host, or `None`, with `tell_unread`.
pub(crate) fn real_of(path: &Path) -> Option<PathBuf> {
    #[cfg(test)]
    if fails_at(path) {
        tell_unread(path, &Errno::IO.into());
        return None;
    }
    std::fs::canonicalize(path)
        .inspect_err(|e| tell_unread(path, e))
        .ok()
}

// `Path::exists`, with `tell_unread`.
pub(super) fn is_there(path: &Path) -> bool {
    meta_of(path).is_some()
}

/// What `path` leads to, or `None` if that is missing or cannot be read, with `tell_unread`.
pub(crate) fn meta_of(path: &Path) -> Option<std::fs::Metadata> {
    told(path, std::fs::metadata(path))
}

/// [`meta_of`] for `path` itself, also if it is a link.
pub(crate) fn own_meta_of(path: &Path) -> Option<std::fs::Metadata> {
    told(path, std::fs::symlink_metadata(path))
}

fn told(path: &Path, meta: std::io::Result<std::fs::Metadata>) -> Option<std::fs::Metadata> {
    #[cfg(test)]
    let meta = if fails_at(path) || META_FAILS_AT.with_borrow(|at| at.as_deref() == Some(path)) {
        Err(Errno::IO.into())
    } else {
        meta
    };
    meta.inspect_err(|e| tell_unread(path, e)).ok()
}

/// A path that could not be read, with the error.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unread {
    pub(crate) path: PathBuf,
    pub(crate) error: String,
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let shown = printable(Path::new(&cut_for_display(&self.path)));
        write!(f, "{shown} cannot be read ({})", self.error)
    }
}

// The first path of `tell_unread` since `note_unread` began.
thread_local!(static UNREAD: std::cell::RefCell<Option<Unread>> =
    const { std::cell::RefCell::new(None) });

/// What `read` returns, and the first path that it could not read.
/// Only an error that gets a warning of `tell_unread` counts.
pub(crate) fn note_unread<T>(read: impl FnOnce() -> T) -> (T, Option<Unread>) {
    UNREAD.take();
    let found = read();
    (found, UNREAD.take())
}

// The walks take each error for a missing path, but `canonical` keeps the path as given. Some errors do
// not say that it is missing, such as one of the disk, so the first one of a kind gets a warning. A path
// that is closed to this user, too long or a loop is an ordinary find in a search.
pub(crate) fn tell_unread(path: &Path, error: &std::io::Error) {
    let Some(errno) = hiding_errno(error) else {
        return;
    };
    let shown = printable(Path::new(&cut_for_display(path)));
    UNREAD.with_borrow_mut(|unread| {
        unread.get_or_insert_with(|| Unread {
            path: path.to_path_buf(),
            error: error.to_string(),
        });
    });
    crate::stderr::first_of(
        &format!("unread {}", errno.raw_os_error()),
        format_args!(
            "warning: cannot read {shown} ({error}), so the result can lack a file or hold another copy. \
             Scratchsmith gives no warning for other paths with this error"
        ),
    );
}

/// Drop the path of `note_unread` if it is `path`: the caller takes that file after all.
pub(crate) fn forget_unread(path: &Path) {
    UNREAD.with_borrow_mut(|unread| {
        unread.take_if(|unread| unread.path == path);
    });
}

// The code of an error that does not say that the path is missing (see `tell_unread`).
fn hiding_errno(error: &std::io::Error) -> Option<Errno> {
    Errno::from_io_error(error).filter(|errno| {
        !matches!(
            *errno,
            Errno::NOENT
                | Errno::NOTDIR
                | Errno::ACCESS
                | Errno::PERM
                | Errno::NAMETOOLONG
                | Errno::LOOP
        )
    })
}

#[cfg(test)]
fn fails_at(path: &Path) -> bool {
    WALK_FAILS_AT.with_borrow(|at| at.as_deref() == Some(path))
}

/// The real path of `path` with `root` taken as `/`, the way a `chroot` into `root` sees it:
/// an absolute link target restarts at `root`, and `..` stops there. A sysroot is a tree the
/// user supplied, so its link values are untrusted: none may lead the walk to a host file.
///
/// One thing differs. The kernel follows no `..`, `.` or trailing `/` after a regular file, and this
/// walk reads `file/..` as the directory that holds the file. A library that only such a path leads to
/// is staged at its real path, where the image's loader finds it through ld.so.cache, so a stricter
/// walk would fail a pack whose image works. The glibc walk searches such an entry only if the program's
/// libraries cannot all be found without it (`GapKind::ThroughFile`).
///
/// With `root` at `/`, or an absolute `path` outside `root`, this gives what `canonical` gives, the host's
/// own walk. But if that walk meets a link in `root` and ends outside it, `path` is walked in `root` from
/// the first such link, also when a `..` of `path` and not the link leads out.
/// Under another root it is `None` for a relative `path`, and when a part is missing or
/// the links loop (40 links, the kernel's own limit). The caller takes that as missing: `path` itself may still lead to a
/// host file through a link, so it is never a fallback.
#[must_use]
pub fn canonical_in(root: &Path, path: &Path) -> Option<PathBuf> {
    canonical_by(root, path, &mut Way::default())
}

// `canonical_in`. `way` is for the walk of a `path` under a `--sysroot` root.
pub(super) fn canonical_by(root: &Path, path: &Path, way: &mut Way) -> Option<PathBuf> {
    if is_host(root) {
        return Some(canonical(path));
    }
    let Ok(rel) = path.strip_prefix(root) else {
        // A relative path names no place in the root, and the host's walk would read it from
        // the working directory (TASK-355). Only an absolute path outside the root is a host
        // file the caller meant.
        if !path.is_absolute() {
            return None;
        }
        // The host's walk stands if it ends in the root, or met no link there. After such a link, the
        // rest is walked as in a chroot, so the link leads to no host file (TASK-955).
        let real = canonical_outside(root, path);
        if real.starts_with(root) {
            return Some(real);
        }
        return match link_in(root, path) {
            Some(link) => walk_links(
                root,
                link.strip_prefix(root).ok()?,
                None,
                &mut Way::default(),
            ),
            None => Some(real),
        };
    };
    walk_links(root, rel, None, way)
}

// `canonical` for a path outside `root`, which can lead into it, with the links that `RememberedLinks` has.
fn canonical_outside(root: &Path, path: &Path) -> PathBuf {
    let remembers = LINKS.with_borrow(|held| held.as_ref().is_some_and(|held| held.root == root));
    if !remembers || path.as_os_str().len() >= PATH_MAX {
        // It can walk as many, and nothing counts them.
        #[cfg(test)]
        tests::OPENED.set(tests::OPENED.get() + PATH_MAX);
        return canonical(path);
    }
    let mut way = Way {
        // musl's `realpath`, that of a release, refuses the 40th link, and the kernel the 41st.
        links: usize::from(cfg!(target_env = "musl")),
        ..Way::default()
    };
    match try_walk_links(Path::new("/"), path, None, &mut way) {
        Ok(Some(real)) if way.refused.is_none() => real,
        Err(e) if hiding_errno(&e).is_some() => canonical(path),
        _ => path.to_path_buf(),
    }
}

// The links and directories that the walks in one root met: the entries of a search path often share them.
struct Links(Vec<Met>);

// A file on the way, by its real path: its name below that of the directory `above`.
struct Met {
    above: usize,
    name: Rc<OsStr>,
    kind: Kind,
    below: HashMap<Rc<OsStr>, usize>,
}

enum Kind {
    // With what `refuses` said of it.
    Dir(OnceCell<Option<Errno>>),
    File,
    Link(Link),
}

struct Link {
    value: Rc<[u8]>,
    // Where it leads, once a walk got there.
    end: Option<End>,
    // The first link that its value leads to.
    step: Option<FirstLink>,
}

// A walk of the value of a link just before the first link on its way.
#[derive(Clone, Copy)]
struct FirstLink {
    // How much of the value is done, and the directory there.
    done: usize,
    at: usize,
    through_file: bool,
    refused: Option<Errno>,
}

#[derive(Clone, Copy)]
struct End {
    to: To,
    // How many links it takes, itself included.
    links: usize,
    // As in `Way`.
    through_file: bool,
    refused: Option<Errno>,
}

#[derive(Clone, Copy)]
enum To {
    At(usize),
    Fails(Errno),
}

// A link whose value is being walked, with what the walk had met before it.
struct OpenLink {
    link: usize,
    links: usize,
    through_file: bool,
    refused: Option<Errno>,
}

impl Default for Links {
    fn default() -> Self {
        let mut links = Self(Vec::new());
        links.add(0, OsStr::new(""), Kind::Dir(OnceCell::new()));
        links
    }
}

impl Links {
    fn add(&mut self, above: usize, name: &OsStr, kind: Kind) -> usize {
        let (name, new) = (Rc::<OsStr>::from(name), self.0.len());
        if let Some(above) = self.0.get_mut(above) {
            above.below.insert(name.clone(), new);
        }
        self.0.push(Met {
            above,
            name,
            kind,
            below: HashMap::new(),
        });
        new
    }

    // Whether `next`, at `at`, is as it was. Only a link is read again: one in a root can change, and the
    // end of a path shows only that for a path that leads somewhere.
    fn is_same(&self, next: usize, at: &Path) -> bool {
        let Kind::Link(link) = &self.0[next].kind else {
            return true;
        };
        #[cfg(test)]
        tests::PARTS.set(tests::PARTS.get() + 1);
        std::fs::read_link(at).is_ok_and(|now| now.as_os_str().as_bytes() == &*link.value)
    }

    // Why the kernel does not go on with a `..` from `dir`, at `at`: the user can have no right to search it.
    // Nothing tells of a `.` there, which the kernel refuses too: what is in the folder cannot be read anyway.
    fn refuses(&self, dir: usize, at: &Path) -> Option<Errno> {
        let Kind::Dir(refused) = &self.0[dir].kind else {
            return None;
        };
        *refused.get_or_init(|| {
            #[cfg(test)]
            tests::PARTS.set(tests::PARTS.get() + 1);
            let error = std::fs::symlink_metadata(at.join(".")).err()?;
            Errno::from_io_error(&error).filter(|&errno| errno == Errno::ACCESS)
        })
    }

    fn path(&self, at: usize) -> PathBuf {
        let parts = std::iter::successors(Some(at), |&at| Some(self.0[at].above));
        let parts: Vec<_> = parts.take_while(|&at| at != 0).collect();
        parts.iter().rev().map(|&at| &*self.0[at].name).collect()
    }

    fn is_file(&self, at: usize) -> bool {
        matches!(self.0[at].kind, Kind::File)
    }

    fn is_link(&self, at: usize) -> bool {
        matches!(self.0[at].kind, Kind::Link(..))
    }
}

// The root of `RememberedLinks`, with what its walks met in it and, for a path outside it, on the host.
struct Remembered {
    root: PathBuf,
    inside: Links,
    host: Links,
}

thread_local!(static LINKS: RefCell<Option<Remembered>> = const { RefCell::new(None) });

/// While it lives, each walk of links in the root on this thread uses what the ones before it met. It lives
/// no longer than one search for libraries. The root can change meanwhile, so `Links::is_same` reads each
/// link again that a walk meets. But a walk that goes on at the remembered end of a link meets none of the
/// links behind it, so it does not see a change of those while the old end is there. For a path
/// in the root, `try_walk_links` still checks with `is_real` that the end is in the root. A path outside it
/// gets no such check, and the open in the root confines what it leads to.
// The marker is as in `HeldRoot`.
pub(super) struct RememberedLinks(Option<Remembered>, std::marker::PhantomData<*const ()>);

pub(super) fn remember_links(root: &Path) -> RememberedLinks {
    let before = LINKS.replace(Some(Remembered {
        root: root.to_path_buf(),
        inside: Links::default(),
        host: Links::default(),
    }));
    RememberedLinks(before, std::marker::PhantomData)
}

impl Drop for RememberedLinks {
    fn drop(&mut self) {
        LINKS.set(self.0.take());
    }
}

// What `walk_links` met. One value can serve many walks in one root, one after the other. A walk does not
// ask again for `dirs` or a directory above it.
#[derive(Clone, Default)]
pub(super) struct Way {
    // Whether a `..` followed a file.
    pub(super) through_file: bool,
    // Why the kernel does not go on where this walk does: a `/` followed a file, or `Links::refuses` (not
    // for a host walk in a glibc build).
    refused: Option<Errno>,
    // How many links count as met before the walk.
    links: usize,
    // The last directory met, less the root. No part of it is a link. Only one, so it is never longer than
    // PATH_MAX.
    dirs: PathBuf,
    // Whether to keep `dead_end`: the place, less the root, where a walk through an absolute link ends if
    // nothing is there.
    keeps_end: bool,
    dead_end: Option<PathBuf>,
    // What all walks may still cost, or `None` for no limit: the bytes of each path and link value, and for
    // each lookup `LOOKUP` and the bytes of what it looks up. At 0, a walk ends with no result.
    left: Option<usize>,
}

impl Way {
    /// For walks that cost at most `limit` in all.
    pub(super) fn with_limit(limit: usize) -> Self {
        Self {
            left: Some(limit),
            ..Self::default()
        }
    }

    /// Forget the last directory, so the next walk costs as much as one on its own.
    pub(super) fn restart(&mut self) {
        self.dirs = PathBuf::new();
    }

    // Whether the limit allows `cost` more.
    pub(super) fn pays(&mut self, cost: usize) -> bool {
        let Some(left) = &mut self.left else {
            return true;
        };
        *left = left.saturating_sub(cost);
        *left > 0
    }

    /// Whether the limit ended a walk.
    pub(super) fn is_spent(&self) -> bool {
        self.left == Some(0)
    }

    // Whether `dir` is `dirs` or above it. By bytes, because `Path` compares part by part.
    fn is_known(&self, dir: &Path) -> bool {
        let rest = self.dirs.as_os_str().as_bytes();
        let rest = rest.strip_prefix(dir.as_os_str().as_bytes());
        rest.is_some_and(|rest| matches!(rest.first(), None | Some(b'/')))
    }
}

/// `canonical_in` for a `path` in `root`, with the error that ended the walk. That one takes each error
/// for a missing path. `None` if the links loop.
pub(crate) fn try_canonical_in(root: &Path, path: &Path) -> std::io::Result<Option<PathBuf>> {
    match path.strip_prefix(root) {
        Ok(rel) if !is_host(root) => try_walk_links(root, rel, None, &mut Way::default()),
        _ => Ok(canonical_in(root, path)),
    }
}

// `try_walk_links`, with `None` for an error too.
pub(super) fn walk_links(
    root: &Path,
    rel: &Path,
    stop_in: Option<&Path>,
    way: &mut Way,
) -> Option<PathBuf> {
    let walked = try_walk_links(root, rel, stop_in, way);
    let walked = walked.inspect_err(|e| tell_unread(&root.join(rel), e));
    walked.ok().flatten()
}

// The walk of `canonical_in`. With `stop_in`, it returns the first link that it meets inside that
// directory, with the rest of the path joined on, and `None` if it meets none.
fn try_walk_links(
    root: &Path,
    rel: &Path,
    stop_in: Option<&Path>,
    way: &mut Way,
) -> std::io::Result<Option<PathBuf>> {
    LINKS.with_borrow_mut(|held| {
        let inside = match held {
            Some(held) if held.root == root => &mut held.inside,
            Some(held) if is_host(root) => {
                return walk_by(&mut held.host, root, rel, stop_in, way);
            }
            _ => return walk_by(&mut Links::default(), root, rel, stop_in, way),
        };
        let through_file = way.through_file;
        let walked = walk_by(inside, root, rel, stop_in, way);
        if is_host(root) || !matches!(&walked, Ok(Some(end)) if !is_real(root, end)) {
            return walked;
        }
        // The root changed.
        *inside = Links::default();
        (way.dirs, way.through_file) = (PathBuf::new(), through_file);
        walk_by(inside, root, rel, stop_in, way)
    })
}

// Whether `end`, which a walk in `root` remembers, still leads there, and not out of the root.
fn is_real(root: &Path, end: &Path) -> bool {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let (Ok(rel), Ok(dir)) = (end.strip_prefix(root), root_dir(root)) else {
        return false;
    };
    if rel.as_os_str().is_empty() {
        return true;
    }
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS;
    let opened = match openat2_fails() {
        Some(errno) => Err(errno),
        None => rustix::fs::openat2(&dir, rel, flags, Mode::empty(), resolve),
    };
    match opened {
        Err(Errno::NOSYS | Errno::PERM | Errno::AGAIN) => has_no_link(dir, rel),
        opened => opened.is_ok(),
    }
}

// NO_SYMLINKS done in userspace: whether `rel`, a path of names only, leads from `dir` to a file through no
// link. `walk_in_root` follows those.
fn has_no_link(mut dir: rustix::fd::OwnedFd, rel: &Path) -> bool {
    use rustix::fs::{FileType, Mode, OFlags};
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for part in rel {
        let Ok(next) = rustix::fs::openat(&dir, part, flags, Mode::empty()) else {
            return false;
        };
        let is_link = |st: rustix::fs::Stat| FileType::from_raw_mode(st.st_mode).is_symlink();
        if rustix::fs::fstat(&next).map_or(true, is_link) {
            return false;
        }
        dir = next;
    }
    true
}

fn walk_by(
    links: &mut Links,
    root: &Path,
    rel: &Path,
    stop_in: Option<&Path>,
    way: &mut Way,
) -> std::io::Result<Option<PathBuf>> {
    const LOOKUP: usize = 64;
    if !way.pays(rel.as_os_str().len()) {
        return Ok(None);
    }
    // Whether the end of a link is all that counts. A limit counts what the kernel walks at the open.
    let jumps = stop_in.is_none() && !way.keeps_end && way.left.is_none();
    let mut walk = Walk {
        count: way.links,
        links,
        way,
        todo: vec![Text {
            path: rel.as_os_str().as_bytes().into(),
            at: 0,
            link: None,
        }],
        done: PathBuf::new(),
        at: 0,
        absolute: false,
    };
    while let Some(step) = next_step(&mut walk.todo) {
        let part = match step {
            Step::Part(part) => part,
            Step::End(None) => continue,
            Step::End(Some(open)) => {
                walk.close(&open, To::At(walk.at));
                walk.arrive(walk.at, root);
                continue;
            }
        };
        if part == ".." {
            walk.way.through_file |= walk.links.is_file(walk.at);
            walk.at = walk.links.0[walk.at].above;
            walk.done.pop();
            continue;
        }
        walk.done.push(&part);
        let is_known = walk.way.is_known(&walk.done);
        if !is_known && !walk.way.pays(LOOKUP + walk.done.as_os_str().len()) {
            walk.restore();
            return Ok(None);
        }
        #[cfg(test)]
        tests::WALKED.set(tests::WALKED.get() + usize::from(!is_known));
        let known = walk.links.0[walk.at].below.get(&*part).copied();
        let next = match known {
            Some(next) if walk.links.is_same(next, &root.join(&walk.done)) => next,
            None if is_known => walk.links.add(walk.at, &part, Kind::Dir(OnceCell::new())),
            _ => match ask(&root.join(&walk.done)) {
                Ok(kind) => walk.links.add(walk.at, &part, kind),
                Err(e) => {
                    walk.links.0[walk.at].below.remove(&*part);
                    walk.fail(&e);
                    return Err(e);
                }
            },
        };
        if !walk.links.is_link(next) {
            walk.arrive(next, root);
            if !is_known && !walk.links.is_file(next) {
                walk.way.dirs.clone_from(&walk.done);
            }
            continue;
        }
        if stop_in.is_some_and(|dir| root.join(&walk.done).starts_with(dir)) {
            walk.restore();
            let mut link = root.join(&walk.done);
            link.extend(std::iter::from_fn(|| next_part(&mut walk.todo)));
            return Ok(Some(link));
        }
        walk.keep_step(part.len());
        if !walk.follow(next, jumps, root)? {
            return Ok(None);
        }
    }
    Ok(stop_in.is_none().then(|| root.join(walk.done)))
}

// A walk of `walk_by`.
struct Walk<'a> {
    links: &'a mut Links,
    way: &'a mut Way,
    // The paths left to walk, the next one last. A part is taken only when the walk gets to it: a crafted
    // search path can make a path of megabytes.
    todo: Vec<Text>,
    // The path so far, and its place in `links`.
    done: PathBuf,
    at: usize,
    // The links met, and whether one was absolute.
    count: usize,
    absolute: bool,
}

impl Walk<'_> {
    fn arrive(&mut self, at: usize, root: &Path) {
        self.at = at;
        let why = match self.links.0[at].kind {
            Kind::File if slash_follows(&self.todo) => Some(Errno::NOTDIR),
            // The `realpath` of glibc passes a folder that this user has no right to search, and
            // `canonical_outside` gives what that gives.
            Kind::Dir(_) if is_host(root) && cfg!(not(target_env = "musl")) => None,
            Kind::Dir(_) if self.way.refused.is_none() && up_follows(&self.todo) => {
                self.links.refuses(at, &root.join(&self.done))
            }
            _ => None,
        };
        self.way.refused = self.way.refused.or(why);
    }

    // What the walk had met before `open` counts again.
    fn add_back(&mut self, open: &OpenLink) {
        self.way.through_file |= open.through_file;
        self.way.refused = open.refused.or(self.way.refused);
    }

    // The same for all links of `todo`, at the end of a walk that does not close them.
    fn restore(&mut self) {
        let links: Vec<_> = self
            .todo
            .iter_mut()
            .rev()
            .filter_map(|text| text.link.take())
            .collect();
        for open in &links {
            self.add_back(open);
        }
    }

    // The walk of the value of `open` is over.
    fn close(&mut self, open: &OpenLink, to: To) {
        if let Kind::Link(link) = &mut self.links.0[open.link].kind {
            link.end = Some(End {
                to,
                links: self.count - open.links,
                through_file: self.way.through_file,
                refused: self.way.refused,
            });
        }
        self.add_back(open);
    }

    // The walk is at a link, with a name of `name` bytes. Keep that place for the link whose value it walks,
    // if this is the first link there.
    fn keep_step(&mut self, name: usize) {
        let Some(Text {
            path,
            at,
            link: Some(open),
        }) = self.todo.last()
        else {
            return;
        };
        let done = *at - name - usize::from(path[..*at].ends_with(b"/"));
        if self.count != open.links + 1 {
            return;
        }
        if let Kind::Link(link) = &mut self.links.0[open.link].kind {
            link.step = Some(FirstLink {
                done,
                at: self.at,
                through_file: self.way.through_file,
                refused: self.way.refused,
            });
        }
    }

    // `close` for all links of `todo`.
    fn close_all(&mut self, to: To) {
        while let Some(text) = self.todo.pop() {
            if let Some(open) = text.link {
                self.close(&open, to);
            }
        }
    }

    // The walk ends at `done` with `error`.
    fn fail(&mut self, error: &std::io::Error) {
        if self.way.keeps_end && self.absolute && error.kind() == std::io::ErrorKind::NotFound {
            self.restore();
            let rest = std::iter::from_fn(|| next_part(&mut self.todo));
            self.done.extend(rest);
            self.way.dead_end = Some(std::mem::take(&mut self.done));
        } else if let Some(errno) = Errno::from_io_error(error) {
            self.close_all(To::Fails(errno));
        }
    }

    // Go on at the value of `link`, the end of `done`, or with `jumps` at its end, if that is known. False
    // if that is past a limit.
    fn follow(&mut self, link: usize, jumps: bool, root: &Path) -> std::io::Result<bool> {
        const MAX_LINKS: usize = 40;
        let Kind::Link(Link { value, end, step }) = &self.links.0[link].kind else {
            return Ok(true);
        };
        let (value, step) = (value.clone(), step.filter(|_| jumps));
        self.done.pop();
        // Past the limit, only the walk tells what it meets before that.
        let end = end.filter(|end| jumps && self.count + end.links <= MAX_LINKS);
        let before = self.count;
        self.count += end.map_or(1, |end| end.links);
        if self.count > MAX_LINKS {
            self.restore();
            return Ok(false);
        }
        if let Some(end) = end {
            self.way.through_file |= end.through_file;
            self.way.refused = self.way.refused.or(end.refused);
            if let To::At(at) = end.to {
                self.done = self.links.path(at);
                self.arrive(at, root);
            }
            if let To::Fails(errno) = end.to {
                self.close_all(end.to);
                return Err(errno.into());
            }
            return Ok(true);
        }
        if !self.way.pays(value.len()) {
            self.restore();
            return Ok(false);
        }
        if value.starts_with(b"/") {
            (self.done, self.at) = (PathBuf::new(), 0);
            self.absolute = true;
        }
        self.todo.push(Text {
            path: value,
            at: step.map_or(0, |step| step.done),
            link: Some(OpenLink {
                link,
                links: before,
                through_file: std::mem::take(&mut self.way.through_file),
                refused: self.way.refused.take(),
            }),
        });
        if let Some(step) = step {
            (self.at, self.done) = (step.at, self.links.path(step.at));
            (self.way.through_file, self.way.refused) = (step.through_file, step.refused);
        }
        Ok(true)
    }
}

// What is at `at`, whose folder is a real path.
fn ask(at: &Path) -> std::io::Result<Kind> {
    #[cfg(test)]
    tests::PARTS.set(tests::PARTS.get() + 1);
    #[cfg(test)]
    if fails_at(at) {
        return Err(Errno::IO.into());
    }
    let meta = std::fs::symlink_metadata(at)?;
    Ok(if meta.is_symlink() {
        let value = std::fs::read_link(at)?.into_os_string().into_vec();
        Kind::Link(Link {
            value: value.into(),
            end: None,
            step: None,
        })
    } else if meta.is_dir() {
        Kind::Dir(OnceCell::new())
    } else {
        Kind::File
    })
}

/// What a link on the way of `path`, a path under a `--sysroot` root, leads to on this host, if it leads
/// to nothing in the root. Both walks start at the last directory of `path` that the root has, so a link
/// before it does not count: the host can have more in its own directory there than the root. A relative
/// link with no absolute one before it counts only if this host's own walk finds something: a root
/// without its rpm database can keep the link `var/lib/rpm` to another directory of the root. If the root
/// can have `path`, but an error hides it, that is `None` too.
#[doc(hidden)]
#[must_use]
pub fn only_on_host(root: &Path, path: &Path) -> Option<PathBuf> {
    if is_host(root) {
        return None;
    }
    let mut parts = path.strip_prefix(root).ok()?.components();
    let mut at = root.to_path_buf();
    loop {
        at.push(parts.next()?);
        match try_canonical_in(root, &at) {
            Ok(Some(real)) => at = real,
            Err(e) if hiding_errno(&e).is_some() => {
                tell_unread(&at, &e);
                return None;
            }
            Ok(None) | Err(_) => break,
        }
    }
    at.extend(parts);
    let mut way = Way {
        keeps_end: true,
        ..Way::default()
    };
    walk_links(root, at.strip_prefix(root).ok()?, None, &mut way);
    std::fs::canonicalize(&at).ok().or_else(|| {
        let end = Path::new("/").join(way.dead_end?);
        end.exists().then_some(end)
    })
}

// Whether `canonical_in` goes on with a `..` from a file on the way of `path` through `root`, which the
// kernel does not.
pub(super) fn goes_through_file(root: &Path, path: &Path) -> bool {
    if is_host(root) {
        return false;
    }
    let mut way = Way::default();
    let link;
    let inside = if path.starts_with(root) {
        path
    } else {
        link = walk_links(Path::new("/"), path, Some(root), &mut way);
        link.as_deref().unwrap_or(root)
    };
    let rel = inside.strip_prefix(root).unwrap_or(Path::new(""));
    // Not the directories of the walk from `/`.
    way.dirs = PathBuf::new();
    walk_links(root, rel, None, &mut way);
    way.through_file
}

// The directory `dir`, to list, opened as a file in the root is.
pub(crate) fn open_dir(root: &Path, dir: &Path) -> rustix::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let host = |path: &Path| Ok(rustix::fs::open(path, flags, Mode::empty())?.into());
    let opened = open_flags_in(root, dir, flags, host);
    opened.map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
}

// A path of `walk_by`, how much of it is done, and the link that it is the value of.
struct Text {
    path: Rc<[u8]>,
    at: usize,
    link: Option<OpenLink>,
}

enum Step {
    Part(OsString),
    // The last path is done.
    End(Option<OpenLink>),
}

// The next part of the paths in `todo`, without `.` and an empty one.
fn next_step(todo: &mut Vec<Text>) -> Option<Step> {
    loop {
        let Text { path, at, .. } = todo.last_mut()?;
        let rest = &path[*at..];
        if rest.is_empty() {
            return Some(Step::End(todo.pop()?.link));
        }
        let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        let part = &rest[..end];
        *at = path.len().min(*at + end + 1);
        if !matches!(part, b"" | b".") {
            return Some(Step::Part(OsStr::from_bytes(part).to_os_string()));
        }
    }
}

fn next_part(todo: &mut Vec<Text>) -> Option<OsString> {
    loop {
        if let Step::Part(part) = next_step(todo)? {
            return Some(part);
        }
    }
}

// Whether a `/` comes after the last part of `next_step`.
fn slash_follows(todo: &[Text]) -> bool {
    todo.last()
        .is_some_and(|text| text.path[..text.at].ends_with(b"/"))
}

// Whether the next part but for a `.` is a `..`.
fn up_follows(todo: &[Text]) -> bool {
    let rest = todo.last().map_or(&[][..], |text| &text.path[text.at..]);
    let mut parts = rest
        .split(|&b| b == b'/')
        .filter(|part| !matches!(*part, b"" | b"."));
    parts.next() == Some(b"..")
}

/// Where a file named on the command line really is, when it may lie under the `--sysroot`
/// root (TASK-331, TASK-339). A path under `root`, or one that a link in `root` leads out again, is
/// walked as [`canonical_in`] walks it, so a link in the root cannot lead to a host file. Any other
/// path, and every path with `root` at `/` (the host), is the host's walk. `None` when it is
/// missing.
#[must_use]
pub fn locate_in(root: &Path, path: &Path) -> Option<PathBuf> {
    match under_root(root, path) {
        Some(abs) => canonical_in(root, &abs),
        None => std::fs::canonicalize(path).ok(),
    }
}

/// Why a path under `root` names no file, for an error.
pub(crate) fn not_in_root(root: &Path) -> String {
    let root = the_root(root);
    format!("it is not in {root}, or a link in the root leads outside it")
}

/// [`locate_in`] for a file that must exist, with the error that names it.
///
/// # Errors
///
/// Fails when `path` is missing. Under a `--sysroot` root, [`canonical_in`] follows the links inside
/// the root, so a link whose target is not there, or a link loop, counts as missing.
pub fn locate(root: &Path, path: &Path) -> Result<PathBuf> {
    match under_root(root, path) {
        Some(abs) => canonical_in(root, &abs).ok_or_else(|| {
            anyhow::anyhow!(
                "locating {}: {}. If it is a link, give the path of the file itself",
                printable(path),
                not_in_root(root)
            )
        }),
        None => {
            std::fs::canonicalize(path).with_context(|| format!("locating {}", printable(path)))
        }
    }
}

/// The path the user named for a file under the `--sysroot` root, with its directory walked in
/// the root and its own name kept, for the link back to the binary at the name the user typed.
/// `None` when the path is not under the root and no link in the root leads its directory out again,
/// or when its directory is not in the root.
#[must_use]
pub fn named_in(root: &Path, path: &Path) -> Option<PathBuf> {
    let abs = entry_under_root(root, path)?;
    let name = abs.file_name()?;
    Some(canonical_in(root, abs.parent()?)?.join(name))
}

// `path` made absolute and spelled from `root`, when it lies under a `--sysroot` root other
// than `/`. `root` is canonical, but the path the user typed need not be: a host link on the
// way to the root (`/srv` to `/data`) spells it another way, and that spelling must not take
// the host's walk either. The shortest ancestor whose host walk lands in the root is where
// the root starts, and the rest is walked in the root. If none lands there, a link in the root can
// have led the host's walk out again, so the path is spelled from the first such link.
pub(crate) fn under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    spelled_from(root, path, |abs| link_in(root, abs))
}

/// [`under_root`] for a caller that can keep the link `path` itself: a link outside the root whose
/// target the root leads out again is the user's own, so it is `None` here.
pub(crate) fn entry_under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    spelled_from(root, path, |abs| {
        Some(link_in(root, abs.parent()?)?.join(abs.file_name()?))
    })
}

// The first link inside `root` that the host's walk of `path` meets, with the rest of the path.
fn link_in(root: &Path, path: &Path) -> Option<PathBuf> {
    walk_links(Path::new("/"), path, Some(root), &mut Way::default())
}

// The walk of `under_root`. `led_out` spells the path when no ancestor lands in the root.
fn spelled_from(
    root: &Path,
    path: &Path,
    led_out: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    // A root that is not absolute (empty, say) holds no absolute path.
    if is_host(root) || !root.is_absolute() {
        return None;
    }
    let abs = std::path::absolute(path).ok()?;
    if abs.starts_with(root) {
        return Some(abs);
    }
    let mut ancestors: Vec<&Path> = abs.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        // A missing ancestor has no deeper one that exists.
        let Ok(real) = std::fs::canonicalize(ancestor) else {
            break;
        };
        if real.starts_with(root) {
            return Some(real.join(abs.strip_prefix(ancestor).ok()?));
        }
    }
    led_out(&abs)
}
