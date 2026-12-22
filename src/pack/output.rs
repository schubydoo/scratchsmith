//! The private folder that `--no-build --output DIR` stages in, and the move into DIR (TASK-396,
//! decision-139). Another user who can write to DIR could swap an entry of a tree staged there,
//! and lead a later write out of it.
//!
//! The folder is inside DIR. So it is on DIR's file system, each finished entry is renamed and
//! not copied, and the tree inherits a setgid bit or a default ACL from DIR as before.

use crate::display::printable;
use anyhow::{bail, Context, Result};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use std::ffi::CStr;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

const ROOTFS: &str = "rootfs";

pub(super) struct PrivateStage<'a> {
    /// The path to stage at.
    pub(super) dest: PathBuf,
    // Before `out`: its removal goes through that descriptor, by `base`.
    work: tempfile::TempDir,
    base: PathBuf,
    // `dest` goes through this descriptor.
    _held: OwnedFd,
    rootfs: OwnedFd,
    out: File,
    out_dir: &'a Path,
}

impl<'a> PrivateStage<'a> {
    /// Make the folder in `out`, the open and empty `out_dir`.
    pub(super) fn new(out_dir: &'a Path, out: File) -> Result<Self> {
        let failed = || {
            format!(
                "cannot stage in the output directory {}",
                printable(out_dir)
            )
        };
        let base = held_path(&out).unwrap_or_else(|| {
            crate::stderr::line(format_args!(
                "warning: /proc is not usable, so a user who can write to {} can change the \
                 rootfs while the pack stages it",
                printable(out_dir)
            ));
            out_dir.to_path_buf()
        });
        let work = crate::tempdir::private_tempdir_in(&base, ".scratchsmith-").map_err(|e| {
            anyhow::anyhow!(
                "{}: {}",
                failed(),
                in_output(&e.to_string(), &base, out_dir)
            )
        })?;
        #[cfg(test)]
        tests::AFTER_MKDIR.with(|hook| hook.get().map(|run| run(work.path())));
        let name = work.path().file_name().context("a folder has a name")?;
        let held = open_dir(&out, name).with_context(failed)?;
        rustix::fs::mkdirat(&held, ROOTFS, Mode::RWXU).with_context(failed)?;
        let rootfs = open_dir(&held, ROOTFS).with_context(failed)?;
        // A folder that another user put at the name differs from one made here in its owner or
        // its mode. Compared with a new one, because a mount can show any owner and mode.
        if owner_and_mode(&held)? != owner_and_mode(&rootfs)? {
            bail!(
                "{}: another user replaced the private folder in it",
                failed()
            );
        }
        let dest = held_path(&held).unwrap_or_else(|| work.path().to_path_buf());
        Ok(Self {
            dest: dest.join(ROOTFS),
            work,
            base,
            _held: held,
            rootfs,
            out,
            out_dir,
        })
    }

    /// An error that names a staged file names it in the output directory, where it will be.
    pub(super) fn named(&self, err: anyhow::Error) -> anyhow::Error {
        let said = format!("{err:#}");
        let named = in_output(&said, &self.dest, self.out_dir);
        if crate::error::is_usage(&err) || named == said {
            return err;
        }
        anyhow::anyhow!(named)
    }

    /// Move each entry of the staged tree into the output directory, and remove the folder.
    /// Nothing is replaced and no link is followed.
    pub(super) fn deliver(self) -> Result<()> {
        let shown = printable(self.out_dir);
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.rootfs)? {
            let name = entry?.file_name().to_owned();
            if ![&b"."[..], b".."].contains(&name.to_bytes()) {
                names.push(name);
            }
        }
        names.sort();
        for name in &names {
            let entry = || crate::display::escape_for_display(&name.to_string_lossy());
            match move_new(&self.rootfs, &self.out, name) {
                Ok(()) => {}
                Err(Errno::EXIST) => bail!(
                    "the output directory {shown} got an entry `{}` while the pack ran. Choose a \
                     directory that nothing else writes to",
                    entry()
                ),
                Err(e) => {
                    return Err(std::io::Error::from(e))
                        .with_context(|| format!("cannot move `{}` into {shown}", entry()))
                }
            }
        }
        match self.work.close() {
            // Another user can move the empty folder away.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                let said = in_output(&e.to_string(), &self.base, self.out_dir);
                bail!("cannot remove the private folder in {shown}: {said}")
            }
            _ => Ok(()),
        }
    }
}

// `said` with the path `private` shown as the output directory.
fn in_output(said: &str, private: &Path, out_dir: &Path) -> String {
    said.replace(&*private.to_string_lossy(), &printable(out_dir))
}

/// Where to write `file` when it is inside the output directory: in the staged tree, because its
/// directory there would stop the move of the staged one.
pub(super) fn staged_at(file: &Path, out_dir: &Path, rootfs: &Path) -> Option<PathBuf> {
    let (file, out) = (std::path::absolute(file), std::path::absolute(out_dir));
    let file = file.ok()?;
    let inside = file.strip_prefix(out.ok()?).ok()?;
    let climbs = inside
        .components()
        .any(|c| c == std::path::Component::ParentDir);
    (!climbs).then(|| rootfs.join(inside))
}

/// syft can name a file in the SBOM by its real path. Name it there in the output directory.
pub(super) fn name_in_sbom(sbom: &Path, rootfs: &Path) -> Result<()> {
    let real = std::fs::canonicalize(rootfs)?;
    let out = real.ancestors().nth(2).unwrap_or(&real);
    let private = format!("/{}", real.strip_prefix(out)?.display());
    // A pipe or a device cannot be read again.
    if !std::fs::metadata(sbom).is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    let naming = || format!("cannot update the SBOM {}", printable(sbom));
    let text = std::fs::read_to_string(sbom).with_context(naming)?;
    if text.contains(&private) {
        std::fs::write(sbom, text.replace(&private, "")).with_context(naming)?;
    }
    Ok(())
}

// The open directory by a path that no rename redirects. It names this process and not `self`,
// because ldconfig, strip and syft open it too. `None` without a /proc that shows this process.
fn held_path(dir: &impl AsFd) -> Option<PathBuf> {
    #[cfg(test)]
    if tests::NO_PROC.with(std::cell::Cell::get) {
        return None;
    }
    let fd = dir.as_fd();
    let path = format!("/proc/{}/fd/{}", std::process::id(), fd.as_raw_fd());
    let (at, held) = (rustix::fs::stat(&path).ok()?, rustix::fs::fstat(fd).ok()?);
    ((at.st_dev, at.st_ino) == (held.st_dev, held.st_ino)).then(|| path.into())
}

fn open_dir(at: &impl AsFd, name: impl rustix::path::Arg) -> std::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(at, name, flags, Mode::empty())?)
}

fn owner_and_mode(dir: &OwnedFd) -> Result<(u32, u32)> {
    let stat = rustix::fs::fstat(dir)?;
    Ok((stat.st_uid, stat.st_mode))
}

fn move_new(from: &OwnedFd, to: &File, name: &CStr) -> rustix::io::Result<()> {
    match rustix::fs::renameat_with(from, name, to, name, RenameFlags::NOREPLACE) {
        // NFS and some FUSE file systems do not know the flag.
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => move_checked(from, to, name),
        moved => moved,
    }
}

// A plain rename. An entry that appears after the check is never written through: the rename
// replaces a file, a link or an empty directory, or it fails.
fn move_checked(from: &OwnedFd, to: &File, name: &CStr) -> rustix::io::Result<()> {
    match rustix::fs::statat(to, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Err(Errno::EXIST),
        Err(Errno::NOENT) => rustix::fs::renameat(from, name, to, name),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
pub(super) mod tests {
    use super::super::tests::{glibc_id, AFTER_COPY, AFTER_READ, NO_GLIBC_ID};
    use super::super::{pack, PackOptions, Sink};
    use super::*;
    use crate::test_support::required;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::{symlink, PermissionsExt};

    thread_local! {
        /// Runs on the private folder right after it is made, before it is opened.
        pub(super) static AFTER_MKDIR: Cell<Option<Change>> = const { Cell::new(None) };
        /// Act as a host without a usable /proc.
        pub(super) static NO_PROC: Cell<bool> = const { Cell::new(false) };
        /// The directory that holds `out` and `victim`, for a hook.
        static BASE: RefCell<PathBuf> = const { RefCell::new(PathBuf::new()) };
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    type Change = fn(&Path);

    // Another user swaps the new folder for a link, or for a directory that they can enter.
    #[test]
    fn a_private_folder_swapped_before_its_open_is_refused() {
        fn away(work: &Path) {
            std::fs::rename(work, work.with_file_name("moved")).unwrap();
        }
        let swaps: [(Change, &str); 2] = [
            (
                |work| {
                    away(work);
                    symlink("moved", work).unwrap();
                },
                "cannot stage in the output directory",
            ),
            (
                |work| {
                    away(work);
                    std::fs::create_dir(work).unwrap();
                    let open = std::fs::Permissions::from_mode(0o777);
                    std::fs::set_permissions(work, open).unwrap();
                },
                "another user replaced the private folder",
            ),
        ];
        for (swap, said) in swaps {
            let tmp = tempfile::tempdir().unwrap();
            AFTER_MKDIR.with(|hook| hook.set(Some(swap)));
            let result = PrivateStage::new(tmp.path(), File::open(tmp.path()).unwrap());
            AFTER_MKDIR.with(|hook| hook.set(None));
            let err = format!("{:#}", result.err().expect("a swapped folder"));
            assert!(err.contains(said), "{err}");
        }
    }

    #[test]
    fn only_a_file_inside_the_output_directory_is_written_in_the_staged_tree() {
        let at = |file: &str| staged_at(Path::new(file), Path::new("./out/"), Path::new("/r"));
        assert_eq!(at("out/etc/sbom.json"), Some("/r/etc/sbom.json".into()));
        for outside in ["sbom.json", "out2/sbom.json", "out/../sbom.json"] {
            assert_eq!(at(outside), None, "{outside}");
        }
    }

    // What a file system without RENAME_NOREPLACE gets.
    #[test]
    fn a_plain_rename_refuses_an_entry_that_is_there() {
        let tmp = tempfile::tempdir().unwrap();
        let (from, to) = (tmp.path().join("from"), tmp.path().join("to"));
        std::fs::create_dir_all(from.join("etc")).unwrap();
        std::fs::create_dir(&to).unwrap();
        symlink(tmp.path(), to.join("etc")).unwrap();
        let from_fd = OwnedFd::from(File::open(&from).unwrap());
        let to_fd = File::open(&to).unwrap();
        assert_eq!(move_checked(&from_fd, &to_fd, c"etc"), Err(Errno::EXIST));
        std::fs::remove_file(to.join("etc")).unwrap();
        move_checked(&from_fd, &to_fd, c"etc").unwrap();
        assert_eq!((names(&from).len(), names(&to)), (0, vec!["etc".into()]));
    }

    // Each path of the tree with its mode and its link target or bytes.
    fn listing(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
        let mut all: Vec<_> = crate::walk(dir)
            .min_depth(1)
            .into_iter()
            .map(|entry| {
                use std::os::unix::ffi::OsStrExt;
                let entry = entry.unwrap();
                let (path, kind) = (entry.path(), entry.file_type());
                let holds = if kind.is_symlink() {
                    std::fs::read_link(path)
                        .unwrap()
                        .as_os_str()
                        .as_bytes()
                        .to_vec()
                } else if kind.is_file() {
                    std::fs::read(path).unwrap()
                } else {
                    Vec::new()
                };
                let mode = path.symlink_metadata().unwrap().permissions().mode();
                (path.strip_prefix(dir).unwrap().to_path_buf(), mode, holds)
            })
            .collect();
        all.sort();
        all
    }

    // A fresh `BASE` with an empty `out` and an empty `victim`.
    fn base() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let (out, victim) = (tmp.path().join("out"), tmp.path().join("victim"));
        std::fs::create_dir(&out).unwrap();
        std::fs::create_dir(&victim).unwrap();
        BASE.with(|base| *base.borrow_mut() = tmp.path().to_path_buf());
        (tmp, out, victim)
    }

    fn pack_into(id: &Path, out: &Path) -> Result<crate::report::PackReport> {
        pack(id, &PackOptions::default(), Sink::Rootfs(out.to_path_buf()))
    }

    // TASK-396. A user who can write to the output directory moves each entry away during the
    // pack, and puts a link to another directory there.
    #[test]
    fn entries_swapped_during_the_pack_do_not_change_the_tree() {
        fn swap_all(_: &Path) {
            let base = BASE.with(|base| base.borrow().clone());
            for name in names(&base.join("out")) {
                let at = base.join("out").join(&name);
                std::fs::rename(&at, base.join(&name)).unwrap();
                symlink(base.join("victim"), &at).unwrap();
            }
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_quiet, undisturbed, _) = base();
        pack_into(id, &undisturbed).unwrap();
        let (_tmp, out, victim) = base();
        AFTER_COPY.with(|hook| hook.set(Some(swap_all)));
        let result = pack_into(id, &out);
        AFTER_COPY.with(|hook| hook.set(None));
        assert_eq!(result.unwrap().staged_dir, Some(out.display().to_string()));
        let all = listing(&out);
        assert!(all.iter().any(|(path, ..)| path == Path::new("etc/passwd")));
        assert!(all == listing(&undisturbed), "{:?}", names(&out));
        assert!(names(&victim).is_empty(), "{:?}", names(&victim));
    }

    // TASK-396. The same user puts a link in the empty directory before the first file is staged.
    #[test]
    fn a_link_planted_during_the_pack_is_refused_and_not_followed() {
        fn plant(_: &Path) {
            let base = BASE.with(|base| base.borrow().clone());
            symlink(base.join("victim"), base.join("out/etc")).unwrap();
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, victim) = base();
        AFTER_READ.with(|hook| hook.set(Some(plant)));
        let result = pack_into(id, &out);
        AFTER_READ.with(|hook| hook.set(None));
        let err = format!("{:#}", result.expect_err("a planted link"));
        assert!(
            err.contains("got an entry `etc` while the pack ran"),
            "{err}"
        );
        assert_eq!(std::fs::read_link(out.join("etc")).unwrap(), victim);
        assert_eq!(names(&out), ["etc"]);
        assert!(names(&victim).is_empty(), "{:?}", names(&victim));
    }

    // The tree inherits from the output directory as if it was staged there, and a host without
    // a usable /proc gets the same tree.
    #[test]
    fn the_tree_inherits_a_setgid_bit_and_needs_no_proc() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let pack_setgid = || {
            let (tmp, out, _) = base();
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o2775)).unwrap();
            pack_into(id, &out).unwrap();
            (tmp, listing(&out))
        };
        let (_tmp, all) = pack_setgid();
        let dirs = all
            .iter()
            .filter(|(_, mode, _)| mode & 0o170_000 == 0o040_000);
        let plain: Vec<_> = dirs.filter(|(_, mode, _)| mode & 0o2000 == 0).collect();
        assert!(plain.is_empty(), "{plain:?}");
        NO_PROC.with(|off| off.set(true));
        let (_tmp, without) = pack_setgid();
        NO_PROC.with(|off| off.set(false));
        assert!(all.iter().eq(&without), "the trees differ");
    }

    // docs/usage.md: a pack that fails after it starts to stage leaves the partial tree.
    #[test]
    fn a_failed_pack_leaves_the_partial_tree_and_no_private_folder() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, _) = base();
        let opts = PackOptions {
            deny: vec!["libc.so.6".into()],
            ..PackOptions::default()
        };
        let err = pack(id, &opts, Sink::Rootfs(out.clone())).unwrap_err();
        assert!(err.to_string().contains("denied library"), "{err:#}");
        assert!(out.join("etc/passwd").is_file());
        assert!(
            names(&out).iter().all(|n| !n.starts_with('.')),
            "{:?}",
            names(&out)
        );
    }
}
