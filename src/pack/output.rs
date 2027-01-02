//! `--no-build --output DIR`: the check of DIR, the copy of the staged tree into it and the paths
//! in the SBOM (TASK-396, decision-139). The pack stages in a private folder, because another user
//! who can write to DIR could swap an entry there and lead a later write out of it. The copy goes
//! from descriptor to descriptor, follows no link and replaces nothing.

use super::view::{self, View};
use super::SbomRequest;
use crate::display::printable;
use crate::error::ToolFailed;
use crate::fetch::PackedSource;
use crate::{stager, supplychain};
use anyhow::{bail, Context, Result};
use rustix::fs::{
    Access, AtFlags, FallocateFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags,
};
use rustix::io::Errno;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// The output directory, held open, so a path swapped later leads the copy nowhere else.
pub(super) struct Output<'a> {
    pub(super) path: &'a Path,
    dir: OwnedFd,
    copied: RefCell<Copied>,
    /// The SBOM for a pipe, and its path. The scan can still send the pack to a stage in place,
    /// which writes one more, and what a pipe got cannot be taken back.
    pending: RefCell<Option<Pending>>,
}

struct Pending {
    path: PathBuf,
    sbom: String,
    follow: bool,
}

/// What the pack made in the output directory so far.
#[derive(Default)]
struct Copied {
    /// Each entry, by its path in the directory.
    made: HashMap<PathBuf, FileId>,
    /// The owner of the files that the copy makes. A network file system can show another one than
    /// the user of this process.
    owner: Option<u32>,
    /// The first copy of each staged file that has more than one name, with its own id.
    linked: HashMap<Inode, (PathBuf, FileId)>,
}

// Device and inode number. They name a file only while it exists: ext4 gives the number of a removed
// one to the next.
type Inode = (u64, u64);

/// An entry that the copy made. Its inode number can come back only with a new entry, which has the
/// owner who made it, so the owner tells the entry of another user. The birth time tells one of the
/// same user. It has the resolution of a kernel tick (up to 10 ms), and a file system or a seccomp
/// filter can hide it. So a new entry in that tick, or with no birth time, passes as the old one if
/// its owner is this user, or shows as this user.
#[derive(Clone, Copy, Debug)]
pub(super) struct FileId {
    inode: Inode,
    pub(super) kind: FileType,
    owner: u32,
    /// Neither chmod, a hard link nor a write changes it, unlike the change time.
    born: Option<(i64, u32)>,
}

impl FileId {
    /// The entry `name` in `dir`, or `dir` itself when `name` is empty. Follows no link.
    pub(super) fn of(
        dir: impl std::os::fd::AsFd,
        name: impl rustix::path::Arg + Copy,
    ) -> rustix::io::Result<Self> {
        let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::EMPTY_PATH;
        let mask = StatxFlags::BASIC_STATS | StatxFlags::BTIME;
        // One call, so an entry that is swapped meanwhile gives no mix of two.
        if let Ok(stat) = rustix::fs::statx(&dir, name, flags, mask) {
            let device = rustix::fs::makedev(stat.stx_dev_major, stat.stx_dev_minor);
            let born = stat.stx_mask & StatxFlags::BTIME.bits() != 0;
            return Ok(Self {
                inode: (device, stat.stx_ino),
                kind: FileType::from_raw_mode(stat.stx_mode.into()),
                owner: stat.stx_uid,
                born: born.then_some((stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec)),
            });
        }
        // An old seccomp profile refuses statx.
        let stat = rustix::fs::statat(&dir, name, flags)?;
        Ok(Self {
            inode: inode(&stat),
            kind: FileType::from_raw_mode(stat.st_mode),
            owner: stat.st_uid,
            born: None,
        })
    }

    pub(super) fn is(&self, other: &Self) -> bool {
        let born = self.born.zip(other.born);
        (self.inode, self.kind, self.owner) == (other.inode, other.kind, other.owner)
            && born.is_none_or(|(mine, theirs)| mine == theirs)
    }
}

impl<'a> Output<'a> {
    /// Refuse an output directory that is not new or empty, before anything is staged. The copy
    /// replaces nothing, and a file from an earlier pack would stay in the tree. A symlink is
    /// followed, as 1.x did, so a link to an empty directory packs. A path that exists but is not
    /// a directory is refused too. An absent directory is created here, so the pack owns it before
    /// any file is staged.
    pub(super) fn open(path: &'a Path) -> Result<Self> {
        let shown = printable(path);
        let dir = match open_dir(rustix::fs::CWD, path, OFlags::empty()) {
            Err(Errno::NOENT) => {
                claim(path)?;
                open_dir(rustix::fs::CWD, path, OFlags::empty())
            }
            opened => opened,
        };
        let unread = |e: Errno| {
            let e = std::io::Error::from(e);
            anyhow::anyhow!("cannot read the output directory {shown}: {e}")
        };
        let dir = dir.map_err(|e| match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => unread(e),
            Ok(_) => anyhow::anyhow!(
                "the output path {shown} exists and is not a directory. Choose another path"
            ),
            Err(e) => anyhow::anyhow!("cannot inspect the output directory {shown}: {e}"),
        })?;
        if !is_empty(&dir).map_err(unread)? {
            bail!("the output directory {shown} is not empty. Empty or remove it, or choose another directory");
        }
        // The copy comes after the stage, so say now that it cannot work.
        let writable = Access::WRITE_OK | Access::EXEC_OK;
        unwritable(rustix::fs::accessat(&dir, c".", writable, AtFlags::EACCESS))
            .map_err(std::io::Error::from)
            .with_context(|| format!("cannot write to the output directory {shown}"))?;
        Ok(Self {
            path,
            dir,
            copied: RefCell::default(),
            pending: RefCell::default(),
        })
    }

    /// The private directory for the stage. An error when it would be in the output directory, as
    /// with `TMPDIR=out -o out`: `fill` would warn about it as an entry that the pack did not stage.
    pub(super) fn private_dir(&self) -> Result<crate::tempdir::PrivateDir> {
        // The `.` keeps an empty `$TMPDIR`, which is the current directory, a path.
        let temp = rustix::fs::stat(std::env::temp_dir().join("."));
        let held = rustix::fs::fstat(&self.dir).map_err(std::io::Error::from)?;
        if temp.is_ok_and(|temp| inode(&temp) == inode(&held)) {
            bail!(StageInPlace::Same);
        }
        Ok(crate::tempdir::private_tempdir(".tmp")?)
    }

    /// Copy the finished tree at `rootfs` into the directory before syft and grype run. With
    /// `HOME=DIR/etc` a tool then finds what it found when the pack staged in place, and takes
    /// no name or room of the tree. `tools` says whether one of them runs.
    pub(super) fn copy(
        &self,
        rootfs: &Path,
        tools: bool,
        sbom: Option<&SbomRequest>,
    ) -> Result<()> {
        // syft writes this file later. Its directories are there before a tool takes the name.
        let sbom = sbom.and_then(|req| self.image_path(&req.path));
        let mut narrow = Vec::new();
        let sbom = sbom.map(|image| {
            let missing = |dir: &&Path| dir.symlink_metadata().is_err();
            if let Ok(file) = stager::staged_path(rootfs, &image, false) {
                let dirs = file.ancestors().skip(1).take_while(missing);
                narrow.extend(dirs.map(Path::to_path_buf));
            }
            stager::staged_path(rootfs, &image, true)
        });
        let sbom = sbom.transpose()?;
        let tree = tree_size(rootfs);
        if lacks_room(&self.dir, tree) {
            bail!(StageInPlace::Copy);
        }
        let id = |dir: &OwnedFd| rustix::fs::fstat(dir).map(|stat| stat.st_dev);
        let staged =
            open_dir(rustix::fs::CWD, rootfs, OFlags::empty()).map_err(std::io::Error::from)?;
        // On one file system the copy takes from the room of the tools.
        if tools
            && id(&staged) == id(&self.dir)
            && lacks_room(&self.dir, tools_need(tree).saturating_add(tree))
        {
            bail!(StageInPlace::Tools);
        }
        let mut copied = self.copied.borrow_mut();
        let mut copy = TreeCopy::new(self, &mut copied);
        copy.later = sbom
            .as_deref()
            .and_then(|file| file.strip_prefix(rootfs).ok());
        let narrow = narrow
            .iter()
            .filter_map(|dir| dir.strip_prefix(rootfs).ok());
        copy.narrow = narrow.collect();
        copy.tree(rootfs)?;
        match copy.taken.first() {
            None => Ok(()),
            // Another user could rename an entry of this user to such a name, so never go on in
            // place where one can write.
            Some(_) if !self.is_shared() => Err(StageInPlace::Taken.into()),
            Some(taken) => Err(self.changed(taken)),
        }
    }

    /// Remove what `copy` made, for a stage in the directory itself. A directory that holds a
    /// cache stays. Returns whether there was a copy.
    pub(super) fn clear(&self) -> Result<bool> {
        let made = self.copied.take().made;
        let copied = !made.is_empty();
        self.remove(made)
            .map_err(std::io::Error::from)
            .with_context(|| format!("clearing {}", printable(self.path)))?;
        Ok(copied)
    }

    fn remove(&self, mut made: HashMap<PathBuf, FileId>) -> rustix::io::Result<()> {
        made.insert(PathBuf::new(), FileId::of(&self.dir, c"")?);
        let mut paths: Vec<_> = made.keys().collect();
        // Each entry before its directory.
        paths.sort_by(|a, b| b.cmp(a));
        for at in paths {
            let (Some(up), Some(name)) = (at.parent(), at.file_name()) else {
                continue;
            };
            let Some(dir) = self.reopen(up, made[up])? else {
                continue;
            };
            let there = FileId::of(&dir, name);
            if !there.is_ok_and(|there| there.is(&made[at])) {
                continue;
            }
            let flags = match made[at].kind {
                FileType::Directory => AtFlags::REMOVEDIR,
                _ => AtFlags::empty(),
            };
            match rustix::fs::unlinkat(&dir, name, flags) {
                Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOENT) => {}
                removed => removed?,
            }
        }
        Ok(())
    }

    /// Write the SBOM for a pipe. It can wait for a reader or fail, so it comes last.
    pub(super) fn write_pending(&self) -> Result<()> {
        let pending = self.pending.take();
        pending.map_or(Ok(()), |to| {
            write_within(to.path, to.sbom.into(), to.follow, SBOM_LIMIT)
        })
    }

    /// Copy what is not yet there of the staged tree at `rootfs`, and look at the directory. An
    /// entry of another user is an error, and so is another entry at a name of the tree, if
    /// another user could have put it there. Any other entry stays, as through 2.6.5, and comes
    /// back in a warning. `tools` says whether syft or grype ran.
    pub(super) fn fill(&self, rootfs: &Path, tools: bool) -> Result<Vec<String>> {
        let mut copied = self.copied.borrow_mut();
        let mut copy = TreeCopy::new(self, &mut copied);
        let dirs = copy.tree(rootfs)?;
        let mut taken = copy.taken;
        let (mut own, mut clash) = self.unstaged(rootfs, &dirs, copied.owner)?;
        if clash.is_none() {
            let theirs = replaced_at_once(&copied);
            if let Some(at) = theirs.or(taken.first()).filter(|_| self.is_shared()) {
                clash = Some(at.clone());
            }
        }
        // `--tmp` sets the mode of /tmp itself, which lets each user write there, so it comes last.
        for (at, id, mode) in dirs {
            if mode.contains(Mode::SVTX) {
                let dir = self.reopen(&at, id).map_err(std::io::Error::from)?;
                let set = dir.map_or(Ok(()), |dir| rustix::fs::fchmod(dir, mode));
                set.map_err(std::io::Error::from)
                    .with_context(|| format!("writing {}", printable(&self.path.join(at))))?;
            }
        }
        if let Some(clash) = clash {
            bail!(self.changed(&clash));
        }
        let mut warnings = Vec::new();
        let mut warn = |said: &str, paths: &mut Vec<PathBuf>, then: &str| {
            paths.sort();
            let more = match paths.len() {
                0 => return,
                1 => String::new(),
                n => format!(" and {} more", n - 1),
            };
            let first = printable(&self.path.join(&paths[0]));
            let then = if tools { then } else { "" };
            warnings.push(format!("{said} {first}{more}{then}"));
        };
        let then = ", so the SBOM and the scan do not match the output directory";
        warn("something removed or replaced", &mut taken, then);
        let then = format!(
            ", so the SBOM and the scan do not cover it. The likely cause is a cache of syft or \
             grype, because HOME, XDG_CACHE_HOME or another cache setting points into {}. Set it \
             to another directory",
            printable(self.path)
        );
        warn("the pack did not stage", &mut own, &then);
        Ok(warnings)
    }

    fn changed(&self, clash: &Path) -> anyhow::Error {
        anyhow::anyhow!(
            "something else changed {} while the pack ran. Choose an output directory that \
             nothing else writes to",
            printable(&self.path.join(clash))
        )
    }

    // The entries in the directories `dirs` of the copy that are not in `rootfs`: those of this
    // user, such as the cache of a tool that the pack ran, and the first of another user. The copy
    // goes by neither, so one that is swapped after this look changes only the message. `owner` is
    // this user, as the file system shows it.
    fn unstaged(
        &self,
        rootfs: &Path,
        dirs: &[(PathBuf, FileId, Mode)],
        owner: Option<u32>,
    ) -> Result<(Vec<PathBuf>, Option<PathBuf>)> {
        let io = std::io::Error::from;
        let (mut own, mut foreign) = (Vec::new(), None);
        for (at, id, _) in dirs {
            let (staged, shown) = (rootfs.join(at), self.path.join(at));
            let reading = |dir: &Path| format!("reading {}", printable(dir));
            let known = open_dir(rustix::fs::CWD, &staged, OFlags::NOFOLLOW);
            let known = known.and_then(|dir| names_in(&dir)).map_err(io);
            let known = known.with_context(|| reading(&staged))?;
            let dir = self.reopen(at, *id).map_err(io);
            let Some(dir) = dir.with_context(|| reading(&shown))? else {
                foreign.get_or_insert_with(|| at.clone());
                continue;
            };
            let there = names_in(&dir).map_err(io);
            for name in there.with_context(|| reading(&shown))? {
                if known.binary_search(&name).is_ok() {
                    continue;
                }
                let at = at.join(OsStr::from_bytes(name.to_bytes()));
                match is_own(&dir, &name, owner) {
                    Ok(true) => own.push(at),
                    // Gone again.
                    Err(Errno::NOENT) => {}
                    Ok(false) | Err(_) => {
                        foreign.get_or_insert(at);
                    }
                }
            }
        }
        Ok((own, foreign))
    }

    // The directory at `at` in the output directory, through no link. `None` when something else
    // took its place since the copy made it.
    fn reopen(&self, at: &Path, id: FileId) -> rustix::io::Result<Option<OwnedFd>> {
        let dir = match self.open_at_once(at) {
            // No openat2 before Linux 5.6, and an older seccomp profile answers EPERM. The walk has its
            // own answer to any error but these three.
            Err(e) if !matches!(e, Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => self.walk_to(at),
            opened => opened,
        };
        match dir {
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
            dir => {
                let dir = dir?;
                Ok(FileId::of(&dir, c"")?.is(&id).then_some(dir))
            }
        }
    }

    // One call for the whole path, as a call for each part takes the square of the depth of a tree.
    fn open_at_once(&self, at: &Path) -> rustix::io::Result<OwnedFd> {
        #[cfg(test)]
        if tests::NO_OPENAT2.with(std::cell::Cell::get) {
            return Err(Errno::NOSYS);
        }
        #[cfg(test)]
        tests::OPENS.with(|n| n.set(n.get() + 1));
        let at = if at.as_os_str().is_empty() {
            Path::new(".")
        } else {
            at
        };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        rustix::fs::openat2(&self.dir, at, flags, Mode::empty(), resolve)
    }

    fn walk_to(&self, at: &Path) -> rustix::io::Result<OwnedFd> {
        let mut dir = open_dir(&self.dir, c".", OFlags::empty())?;
        for part in at {
            dir = open_dir(&dir, part, OFlags::NOFOLLOW)?;
        }
        Ok(dir)
    }

    /// `err` with a file of `rootfs` named in the output directory, where the partial tree goes.
    pub(super) fn named(&self, err: anyhow::Error, rootfs: &Path) -> anyhow::Error {
        // What a tool said stays as it is.
        if crate::error::is_usage(&err) || tool_failure(&err).is_some() {
            return err;
        }
        let (staged, shown) = (rootfs.to_string_lossy(), printable(self.path));
        let mut causes = err
            .chain()
            .map(|e| e.to_string().replace(&*staged, &shown))
            .rev();
        let root = anyhow::Error::msg(causes.next().unwrap_or_default());
        causes.fold(root, anyhow::Error::context)
    }

    /// Why the pack stages in the output directory itself, as through 2.6.5 (decision-150).
    /// `tools` says whether it asks for `room_for_tools`.
    pub(super) fn in_place_warning(
        &self,
        why: &anyhow::Error,
        tools: bool,
        source: Option<&PackedSource>,
    ) -> String {
        let temp = shown_temp_dir();
        let shown = printable(self.path);
        let io = why.chain().find_map(<dyn std::error::Error>::downcast_ref);
        let failed = tool_failure(why);
        let tool = failed.and_then(|failed| failed.retry.as_deref());
        let reason = match (failed, io) {
            (Some(failed), _) => tool_reason(&failed.to_string()),
            (_, Some(e)) => std::io::Error::kind(e).to_string(),
            _ => why.to_string(),
        };
        let need = enough_room(tools, source);
        let cause = why.downcast_ref();
        let warning = if let Some(StageInPlace::Taken) = cause {
            format!(
                "cannot copy the rootfs into {shown} ({reason}), so the pack stages it in {shown} \
                 itself. Choose an output directory that nothing else writes to"
            )
        } else if let Some(StageInPlace::Copy) = cause {
            format!(
                "cannot copy the rootfs into {shown} beside the private directory in {temp} \
                 ({reason}), so the pack stages it in {shown} itself. Free room on the file \
                 system of {shown}, or, if both are on one file system, set TMPDIR to a writable \
                 directory on another one with room for {need}"
            )
        } else {
            let other = match cause {
                Some(StageInPlace::Same) => "another",
                _ => "a",
            };
            // A broken database or network ends here too, and another directory does not help it.
            let (set, seen) = match tool {
                Some(tool) => (
                    format!("If {tool} cannot read {temp}, or has too little room there, set"),
                    " that it can read,",
                ),
                None => ("Set".into(), ""),
            };
            // `run_traced` puts its note at the start of a line, where no quoted output can be.
            let said = failed.map(ToString::to_string).unwrap_or_default();
            let start = tool.map(|tool| format!("{tool} did not start in "));
            let start = start.and_then(|start| said.lines().find(|line| line.starts_with(&start)));
            let start = start.map(|note| format!("{note}. ")).unwrap_or_default();
            format!(
                "cannot stage the rootfs in a private directory in {temp} ({reason}), so the pack \
                 stages it in {shown} itself. {start}{set} TMPDIR to {other} writable directory{seen} \
                 with room for {need}"
            )
        };
        if !self.others_change(is_kept_private) {
            return warning;
        }
        format!(
            "{warning}. Another user may be able to change {shown} during the pack, so this is \
             deprecated, and 3.0 will refuse it"
        )
    }

    // Whether another user can change an entry in the directory, or put another directory in its
    // place. When this cannot tell, it says so too. The checks of the copy go by this, so they count a
    // directory that only `is_kept_private` leaves out.
    fn is_shared(&self) -> bool {
        self.others_change(|_, _| false)
    }

    // `is_shared` without the directories that `leave_out` names by their real path and this user.
    fn others_change(&self, leave_out: fn(&Path, u32) -> bool) -> bool {
        const DEFAULT_ACL: &CStr = c"system.posix_acl_default";
        // Entries of 8 bytes after a header of 4, each with a tag and the permissions. The owner is
        // tag 1. Tag 16 is the mask, which gives nothing by itself.
        let gives_write = |entry: &[u8; 4]| ![1, 16].contains(&entry[0]) && entry[2] & 2 != 0;
        let mut acl = [0; 1024];
        let inherited = match rustix::fs::fgetxattr(&self.dir, DEFAULT_ACL, &mut acl[..]) {
            Ok(len) => acl[..len]
                .as_chunks::<4>()
                .0
                .iter()
                .skip(1)
                .step_by(2)
                .any(gives_write),
            Err(e) => ![Errno::NODATA, Errno::NOTSUP].contains(&e),
        };
        let me = rustix::process::geteuid().as_raw();
        let Ok(real) = std::fs::canonicalize(self.path) else {
            return true;
        };
        let others_write = |(up, dir): (usize, &Path)| {
            let write = if up > 0 {
                others_rename_in(dir, me)
            } else {
                std::fs::metadata(dir).map_or(true, |m| m.uid() != me || m.mode() & 0o022 != 0)
            };
            write && !leave_out(dir, me)
        };
        inherited
            || real.ancestors().enumerate().any(others_write)
            || self.has_foreign_link(leave_out)
    }

    // Whether another user can change a link on the way to the directory, which the pack goes by
    // when it stages there.
    fn has_foreign_link(&self, leave_out: fn(&Path, u32) -> bool) -> bool {
        let me = rustix::process::geteuid().as_raw();
        let Ok(mut path) = std::path::absolute(self.path) else {
            return true;
        };
        // The kernel follows no more links than this.
        for _ in 0..=40 {
            let mut ways: Vec<_> = path.ancestors().collect();
            ways.reverse();
            let Some(link) = ways.into_iter().find(|way| way.is_symlink()) else {
                return false;
            };
            let dir = link.parent().unwrap_or(Path::new("/"));
            // Its owner can replace it, also below a sticky bit.
            let owner = link.symlink_metadata().map(|m| m.uid());
            let theirs = owner.map_or(true, |uid| ![0, me].contains(&uid));
            let real = std::fs::canonicalize(dir);
            let real = real.as_deref().unwrap_or(dir);
            let others_write = |dir: &Path| others_rename_in(dir, me) && !leave_out(dir, me);
            if theirs || real.ancestors().any(others_write) {
                return true;
            }
            let (Ok(to), Ok(rest)) = (std::fs::read_link(link), path.strip_prefix(link)) else {
                return true;
            };
            // No `/` at the end: `is_symlink` would look behind the link.
            path = dir.join(to).join(rest).components().collect();
        }
        true
    }

    /// The image path of `file` when it lies in the output directory by any spelling, else `None`.
    /// Below the directory only a link of the tree back to it is followed, to the same file.
    pub(super) fn image_path(&self, file: &Path) -> Option<PathBuf> {
        let file = std::path::absolute(file).ok()?;
        let out = std::path::absolute(self.path).ok()?;
        let held = inode(&rustix::fs::fstat(&self.dir).ok()?);
        let is_out = |dir: &&Path| {
            **dir == *out || rustix::fs::stat(*dir).is_ok_and(|stat| inode(&stat) == held)
        };
        let below = file
            .strip_prefix(file.ancestors().skip(1).find(is_out)?)
            .ok()?;
        let mut image = PathBuf::from("/");
        for part in below.components() {
            match part {
                Component::ParentDir if image.parent().is_none() => return None,
                Component::ParentDir => drop(image.pop()),
                part => image.push(part),
            }
        }
        image.file_name().is_some().then_some(image)
    }

    /// Write the SBOM of `rootfs`, read from `view` if there is one. Returns what syft could not write or
    /// read.
    pub(super) fn sbom(
        &self,
        rootfs: &Path,
        view: Option<&View>,
        req: &SbomRequest,
        subject: Subject,
    ) -> Result<Option<supplychain::Loss>> {
        let image_path = self.image_path(&req.path);
        let meta = if req.default_path {
            // What a link leads to does not count, as the SBOM replaces the link.
            let meta = std::fs::symlink_metadata(&req.path).ok();
            meta.filter(|meta| !meta.is_symlink())
        } else {
            std::fs::metadata(&req.path).ok()
        };
        // `/dev/stdout` is another stream for syft, whose output scratchsmith captures.
        if !req.default_path && meta.as_ref().is_some_and(is_own_stream) {
            return Ok(view::generate_sbom(
                rootfs, view, req.format, &req.path, None, subject, false,
            )?
            .0);
        }
        // What a pipe gets cannot be changed after it.
        let private = image_path.is_some() || meta.is_some_and(|m| !m.is_file());
        let file = if private || req.default_path {
            private_sbom(rootfs)
        } else {
            req.path.clone()
        };
        let run =
            |subject| view::generate_sbom(rootfs, view, req.format, &file, None, subject, false);
        let (mut loss, sbom) = run(subject)?;
        let mut sbom = sbom?;
        if let (Subject::Program(name), Err(_)) = (subject, without_private_name(&sbom, rootfs)) {
            // syft can write the path in a form that `name_program` does not know. With the flag, which
            // 2.11.0 always passed here, the subject does not name the private folder.
            let (again, named) = run(Subject::Source(name, None))?;
            (loss, sbom) = (again, named?);
        }
        without_private_name(&sbom, rootfs)?;
        let Some(image) = image_path else {
            if private {
                self.pending.replace(Some(Pending {
                    path: req.path.clone(),
                    sbom,
                    follow: !req.default_path,
                }));
                return Ok(loss);
            }
            if req.default_path {
                write_default(&req.path, sbom.into())?;
                return Ok(loss);
            }
            return Ok(loss);
        };
        stager::write_into(rootfs, &image, sbom.as_bytes())?;
        // syft made its file with the umask.
        let mode = std::fs::metadata(&file)?.permissions();
        let staged = stager::staged_path(rootfs, &image, false)?;
        std::fs::set_permissions(&staged, mode)
            .with_context(|| format!("writing {}", printable(&staged)))?;
        Ok(loss)
    }
}

/// What the SBOM is about.
#[derive(Clone, Copy)]
pub(super) enum Subject<'a> {
    /// The name and version of the program's source, which syft gets as flags.
    Source(&'a str, Option<&'a str>),
    /// The file name of a program packed by path. A flag would win over a name that the user set for
    /// syft, so `name_program` puts it in the SBOM.
    Program(&'a str),
}

impl<'a> Subject<'a> {
    pub(super) fn flags(self) -> Option<(&'a str, Option<&'a str>)> {
        match self {
            Self::Source(name, version) => Some((name, version)),
            Self::Program(_) => None,
        }
    }
}

fn without_private_name(sbom: &str, rootfs: &Path) -> Result<()> {
    let private = rootfs.parent().and_then(Path::file_name);
    if private.is_some_and(|name| sbom.contains(&*name.to_string_lossy())) {
        bail!(
            "the SBOM names the private directory of this pack, {}. The setting `source.base-path` of \
             syft (SYFT_SOURCE_BASE_PATH) can cause this. If you set it, remove it for this pack",
            printable(rootfs)
        );
    }
    Ok(())
}

/// `sbom` with `program` as its subject, if syft named that after the path of the tree at `root`, and not
/// as the user set it. In SPDX, the name is also in the namespace and in the id of the root package.
/// `private`: no one but this pack uses the path. What has another form than syft 1.51.0 and 1.57.2 give
/// it stays as it is.
pub(super) fn name_program(sbom: String, root: &Path, private: bool, program: &str) -> String {
    let json: serde_json::Value = serde_json::from_str(&sbom).unwrap_or_default();
    let spdx = json["spdxVersion"].is_string();
    let subject = if spdx {
        &json["name"]
    } else {
        &json["metadata"]["component"]["name"]
    };
    let Some(path) = subject.as_str() else {
        return sbom;
    };
    let is_root = if private {
        // With a `source.base-path` of the user, the name starts below that.
        let mut up = root.iter().rev();
        let (rootfs, folder) = (up.next(), up.next());
        let mut named = Path::new(path).iter().rev();
        rootfs.is_some() && (named.next(), named.next()) == (rootfs, folder)
    } else {
        let real = std::fs::canonicalize(root).ok();
        let mut ways = real.into_iter().chain(std::path::absolute(root).ok());
        ways.any(|root| root.to_string_lossy() == path)
    };
    if !is_root {
        return sbom;
    }
    if !spdx {
        // The subject comes before the files, and one of those can have the same path in the image.
        return with_value(&sbom, "name", path, program, 1);
    }
    let mut said = with_value(&sbom, "name", path, program, usize::MAX);
    if let Some(old) = json["documentNamespace"].as_str() {
        // `https://anchore.com/syft/dir/<path>-<UUID>`
        let parts = old.split_once("/dir/").and_then(|(start, rest)| {
            let end = rest.len().checked_sub("-".len() + 36)?;
            Some((start, rest.get(end..)?))
        });
        if let Some((start, id)) = parts {
            let new = format!("{start}/dir/{}{id}", url_part(program));
            said = with_value(&said, "documentNamespace", old, &new, 1);
        }
    }
    let packages = json["packages"].as_array().into_iter().flatten();
    let mut ids = packages
        .filter(|package| package["name"] == path)
        .filter_map(|package| package["SPDXID"].as_str());
    if let Some(old) = ids.next() {
        let plain = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
        let new = program.replace(|c| !plain(c), "-");
        let new = format!("\"SPDXRef-DocumentRoot-Directory-{new}\"");
        said = said.replace(&serde_json::Value::from(old).to_string(), &new);
    }
    said
}

// `text`, a JSON document, with `new` in place of the first `most` values `old` of `key`. It reads each
// value, as Go and serde escape some characters in another way.
fn with_value(text: &str, key: &str, old: &str, new: &str, most: usize) -> String {
    let key = format!("\"{key}\":");
    let (mut said, mut rest, mut left) = (String::with_capacity(text.len()), text, most);
    while let Some(at) = rest.find(&key).filter(|_| left > 0) {
        let (before, value) = rest.split_at(at + key.len());
        said.push_str(before);
        rest = value;
        let mut values = serde_json::Deserializer::from_str(value).into_iter::<String>();
        if values
            .next()
            .is_some_and(|value| value.is_ok_and(|value| value == old))
        {
            said.push_str(&serde_json::Value::from(new).to_string());
            rest = &value[values.byte_offset()..];
            left -= 1;
        }
    }
    said + rest
}

// `text` as a part of the path of a URL, escaped as Go does it.
fn url_part(text: &str) -> String {
    use std::fmt::Write as _;
    let mut part = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~$&+,:;=@".contains(&byte) {
            part.push(byte.into());
        } else {
            let _ = write!(part, "%{byte:02X}");
        }
    }
    part
}

/// `sbom` of the tree at `root` without the path of that tree: in `CycloneDX`, syft 1.51.0 puts it in
/// front of the name of each file, and 1.57.2 does not. The id of the subject, which syft makes from that
/// path, becomes one that each pack gives again. `private`: no one but this pack uses the path.
pub(super) fn named_in_image(sbom: String, root: &Path, private: bool) -> String {
    use sha2::Digest;
    let mut said = sbom;
    let real = std::fs::canonicalize(root).ok();
    for root in real.into_iter().chain(std::path::absolute(root).ok()) {
        // The text inside a JSON string.
        let json = serde_json::Value::from(root.to_string_lossy()).to_string();
        let path = &json[1..json.len() - 1];
        if private {
            said = said.replace(&format!("{path}/"), "/").replace(path, "/");
        // An output directory such as /app can have the path of a directory of the image, and then the
        // text does not tell which one it means.
        } else if !root.join(root.strip_prefix("/").unwrap_or(&root)).exists() {
            said = said.replace(&format!("\"{path}/"), "\"/");
        }
    }
    let json: serde_json::Value = serde_json::from_str(&said).unwrap_or_default();
    let subject = &json["metadata"]["component"];
    if let Some(id) = subject["bom-ref"].as_str() {
        let named = format!("{}@{}", subject["name"], subject["version"]);
        let stable = crate::image::hex(sha2::Sha256::digest(named));
        for key in ["\"bom-ref\":", "\"bom-ref\": ", "\"ref\":", "\"ref\": "] {
            let to = format!("{key}\"{}\"", &stable[..16]);
            said = said.replace(&format!("{key}\"{id}\""), &to);
        }
    }
    said
}

/// A file that only this pack uses, for syft to write to.
pub(super) enum PrivateFile {
    Beside(PathBuf),
    In(crate::tempdir::PrivateDir),
    Memory(OwnedFd),
}

impl PrivateFile {
    /// Beside the private `stage`, so it goes with that. Without one, in a new directory near `path`, as
    /// `$TMPDIR` may be why the pack is in place, or if none can be made, in memory.
    pub(super) fn new(stage: Option<&Path>, path: &Path) -> std::io::Result<Self> {
        if let Some(stage) = stage {
            return Ok(Self::Beside(private_sbom(stage)));
        }
        private_near(path).map(Self::In).or_else(|_| {
            let flags = rustix::fs::MemfdFlags::CLOEXEC;
            Ok(Self::Memory(rustix::fs::memfd_create("sbom.json", flags)?))
        })
    }

    pub(super) fn path(&self) -> PathBuf {
        match self {
            Self::Beside(path) => path.clone(),
            Self::In(dir) => dir.path().join("sbom.json"),
            Self::Memory(file) => {
                let fd = file.as_raw_fd();
                PathBuf::from(format!("/proc/{}/fd/{fd}", std::process::id()))
            }
        }
    }
}

/// Write the SBOM of `rootfs`, read from `view` if there is one, to the default path. Returns what
/// syft could not write or read. syft follows a link at the path that it gets, so it writes to a private
/// file. With `in_place`, `rootfs` is the output directory. `docker` is for [`docker_sbom`].
pub(super) fn default_sbom(
    rootfs: &Path,
    view: Option<&View>,
    req: &SbomRequest,
    docker: Option<&Path>,
    subject: Subject,
    in_place: bool,
) -> Result<Option<supplychain::Loss>> {
    let writing = || SbomFile(printable(&req.path));
    let file = PrivateFile::new((!in_place).then_some(rootfs), &req.path).with_context(writing)?;
    let (loss, sbom) = view::generate_sbom(
        rootfs,
        view,
        req.format,
        &file.path(),
        docker,
        subject,
        in_place,
    )?;
    write_default(&req.path, sbom?.into())?;
    Ok(loss)
}

/// Where syft writes the SBOM of the private stage at `rootfs`: beside it, so it goes with the stage.
pub(super) fn private_sbom(rootfs: &Path) -> PathBuf {
    rootfs.with_file_name("sbom.json")
}

/// Write the SBOM of `rootfs`, read from `view` if there is one, to `private_sbom`, for cosign, and
/// from there to the path that the user named, as syft would. Returns what syft could not write or read.
/// `docker` is for [`docker_sbom`].
pub(super) fn signed_sbom(
    rootfs: &Path,
    view: Option<&View>,
    req: &SbomRequest,
    docker: Option<&Path>,
    subject: Subject,
) -> Result<Option<supplychain::Loss>> {
    let file = private_sbom(rootfs);
    let (loss, sbom) =
        view::generate_sbom(rootfs, view, req.format, &file, docker, subject, false)?;
    let path = view::at_home(&req.path);
    let writing = || SbomFile(printable(&path));
    // scratchsmith captures this stream of syft, so nobody reads the SBOM there.
    if std::fs::metadata(&path).is_ok_and(|meta| is_own_stream(&meta)) {
        return Ok(loss);
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(folder(&path))
        .with_context(writing)?;
    write_within(path, sbom?.into(), true, SBOM_LIMIT)?;
    Ok(loss)
}

/// Where syft writes the SPDX document for `--push-docker-sbom`, beside the private stage at `rootfs`.
pub(super) fn docker_sbom_file(rootfs: &Path) -> PathBuf {
    rootfs.with_file_name("docker-sbom.json")
}

/// The SPDX document that syft wrote to `docker_sbom_file`, with the same subject as the SBOM of the user
/// and no path of this host, because the push makes it public. Also returns what syft could not write or
/// read, if this ran it again.
pub(super) fn docker_sbom(
    rootfs: &Path,
    view: Option<&View>,
    subject: Subject,
) -> Result<(String, Option<supplychain::Loss>)> {
    let file = docker_sbom_file(rootfs);
    let root = view.map_or(rootfs, View::root);
    let sbom = std::fs::read_to_string(&file)
        .with_context(|| format!("reading the SBOM for Docker, {}", printable(&file)))?;
    let (mut sbom, mut loss) = (sbom, None);
    if let Subject::Program(name) = subject {
        sbom = named_in_image(name_program(sbom, root, true, name), root, true);
        if without_private_name(&sbom, root).is_err() {
            // As in `Output::sbom`.
            let (format, subject) = (
                supplychain::SbomFormat::SpdxJson,
                Subject::Source(name, None),
            );
            let (again, named) =
                view::generate_sbom(rootfs, view, format, &file, None, subject, false)?;
            (loss, sbom) = (again, named?);
        }
    } else {
        sbom = named_in_image(sbom, root, true);
    }
    without_private_name(&sbom, root)?;
    Ok((sbom, loss))
}

// A private directory beside `path`, as `$TMPDIR` may be why the pack is in place, or else in a
// temporary directory. Not where another user could put a directory of their own in its place.
fn private_near(path: &Path) -> std::io::Result<crate::tempdir::PrivateDir> {
    let me = rustix::process::geteuid().as_raw();
    let beside = std::fs::canonicalize(folder(path))?;
    let made = if beside.ancestors().any(|dir| others_rename_in(dir, me)) {
        crate::tempdir::private_tempdir(".tmp")
    } else {
        crate::tempdir::private_tempdir_in(&beside, ".tmp")
            .or_else(|_| crate::tempdir::private_tempdir(".tmp"))
    };
    spare_dirs(None).iter().fold(made, |made, dir| {
        made.or_else(|_| crate::tempdir::private_tempdir_in(dir, ".tmp"))
    })
}

// Write `sbom` to the default path. The user did not name it, so the SBOM takes the place of a link
// there. Anything else stays and gets the SBOM, as when syft wrote it. The open follows no link, so
// one that comes later leads nowhere else.
fn write_default(path: &Path, sbom: Vec<u8>) -> Result<()> {
    let writing = || SbomFile(printable(path));
    let put = |mut file: File| {
        file.set_len(0)?;
        file.write_all(&sbom)
    };
    match open_sbom(path, false) {
        Ok(file) if file.metadata().is_ok_and(|meta| meta.is_file()) => {
            put(file).with_context(writing)
        }
        Ok(_) => write_within(path.to_path_buf(), sbom, false, SBOM_LIMIT),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            let shown = printable(path);
            replace(path, &sbom).with_context(|| {
                SbomFile(format!(
                    "{shown} in place of the link there (to write through it, pass --sbom-file {shown})"
                ))
            })
        }
        Err(e) => Err(e).with_context(writing),
    }
}

// As syft opens it, but without `follow` it follows no link and leaves the old text. The `create`
// matters for an entry that is there too: with it, the kernel refuses the file or pipe of another
// user in a shared directory (`fs.protected_regular`, `fs.protected_fifos`). To write only, the open
// of a pipe would wait for a reader.
fn open_sbom(path: &Path, follow: bool) -> std::io::Result<File> {
    let mut open = File::options();
    open.read(true).write(true).create(true).mode(0o644);
    if follow {
        open.truncate(true);
    } else {
        open.truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY);
    }
    open.open(path)
}

// Put a new file with `text` at `path`, in place of what is there. A rename follows no link. The
// umask applies to its mode, as for a file that syft makes.
fn replace(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let mode = std::fs::Permissions::from_mode(0o644);
    let mut new = tempfile::Builder::new()
        .permissions(mode)
        .tempfile_in(folder(path))?;
    new.write_all(text)?;
    new.persist(path)?;
    Ok(())
}

// The directory of the file `path`.
fn folder(path: &Path) -> &Path {
    let up = path.parent().filter(|up| !up.as_os_str().is_empty());
    up.unwrap_or(Path::new("."))
}

/// Where a private directory can go when `$TMPDIR` cannot take it, the first choice first: the
/// output directory, then the shared directories of the system. Each only if no other user can put a
/// directory of their own in its place there.
pub(super) fn spare_dirs(output: Option<&Output>) -> Vec<PathBuf> {
    let own = output.filter(|output| !output.is_shared());
    let me = rustix::process::geteuid().as_raw();
    let shared = ["/var/tmp", "/tmp", "/dev/shm"].map(PathBuf::from);
    own.map(|output| output.path.to_path_buf())
        .into_iter()
        .chain(shared.into_iter().filter(|dir| keeps_entries(dir, me)))
        .collect()
}

// Whether an entry of mine stays mine in `dir`, a directory that only root can replace. A link can
// lead to one below a directory of another user, so it does not count.
fn keeps_entries(dir: &Path, me: u32) -> bool {
    !dir.is_symlink() && !others_rename_in(dir, me)
}

// Whether another user can rename an entry of mine or of root in `dir`. root is trusted, and a
// sticky bit keeps others from it.
pub(super) fn others_rename_in(dir: &Path, me: u32) -> bool {
    std::fs::metadata(dir).map_or(true, |m| {
        ![0, me].contains(&m.uid()) || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
    })
}

// Whether only the group of `dir`, a directory of mine by its real path, can write there, and a
// directory above it keeps all others out, as a home directory of mode 0700 does with umask 002
// (TASK-789). The walk still looks at the directories above that one: who can rename it can put
// another in its place. Each doubt counts as no:
// - A directory that every user can write to is often mounted in a container, which goes by no
//   directory above it.
// - A directory of another user or of root is not mine to close.
// - The mode does not show each entry of an NFSv4 ACL.
// Two cases stay, and nothing here shows them: a member of the group who comes in by another mount, or
// with a descriptor from before the directory above was closed, and an ACL that only the server of a
// network file system knows.
fn is_kept_private(dir: &Path, me: u32) -> bool {
    let mine_without = |dir: &Path, bits: u32| {
        std::fs::metadata(dir).is_ok_and(|m| m.uid() == me && m.mode() & bits == 0) && !has_acl(dir)
    };
    // The group bits of a mode hold the mask of a POSIX ACL.
    mine_without(dir, 0o002) && dir.ancestors().skip(1).any(|up| mine_without(up, 0o011))
}

// Whether `dir` has an ACL of any kind, or may have one.
fn has_acl(dir: &Path) -> bool {
    let mut names = [0; 4096];
    match rustix::fs::listxattr(dir, &mut names[..]) {
        Ok(len) => names[..len].windows(3).any(|part| part == b"acl"),
        Err(e) => e != Errno::NOTSUP,
    }
}

// The first entry that got another owner than the copied files between its creation and the look at
// it, which only a directory or a link can: a file is known by the descriptor that made it.
fn replaced_at_once(copied: &Copied) -> Option<&PathBuf> {
    let owner = copied.owner?;
    let theirs = copied.made.iter().filter(|(_, id)| id.owner != owner);
    theirs.map(|(at, _)| at).min()
}

// The context of a failed write to the user's SBOM file, which is not in the private directory.
#[derive(Debug)]
pub(super) struct SbomFile(pub(super) String);

impl std::fmt::Display for SbomFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "writing the SBOM {}", self.0)
    }
}

/// Why the pack does not stage in a private directory, although no write failed there.
#[derive(Debug)]
enum StageInPlace {
    Same,
    Taken,
    Copy,
    Tools,
}

impl std::fmt::Display for StageInPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Same => "it is the output directory",
            Self::Taken => {
                "something that you ran made an entry there with a name that the rootfs has"
            }
            Self::Copy => "no room for the copy",
            Self::Tools => "too little room for the tools that work there",
        })
    }
}

impl std::error::Error for StageInPlace {}

/// Whether a stage in the output directory itself can work after `err`, from one in the private
/// directory: no room or no place there, or a tool that failed on the tree. Never after a gate.
pub(super) fn helps_in_place(err: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    err.is::<StageInPlace>()
        || tool_failure(err).is_some_and(|failed| failed.retry.is_some())
        || err.downcast_ref::<SbomFile>().is_none()
            && err
                .chain()
                .filter_map(<dyn std::error::Error>::downcast_ref::<std::io::Error>)
                .any(|e| [StorageFull, QuotaExceeded].contains(&e.kind()))
}

// The error of a failed tool in one line, with the first of the tool's lines that says "error", or
// else the first. grype can print a warning before it. `quote_output` escaped each line and put
// several below the first.
fn tool_reason(said: &str) -> String {
    let (head, quoted) = said.split_once('\n').unwrap_or((said, ""));
    let lines = || quoted.lines().filter_map(|line| line.strip_prefix("  | "));
    let error = lines().find(|line| line.to_ascii_lowercase().contains("error"));
    let line = error.or_else(|| lines().find(|line| !line.starts_with("…(")));
    line.map_or_else(|| head.to_string(), |line| format!("{head} {line}"))
}

/// Whether an entry with a name of the rootfs was there before the copy.
pub(super) fn is_taken(err: &anyhow::Error) -> bool {
    matches!(err.downcast_ref(), Some(StageInPlace::Taken))
}

fn tool_failure(err: &anyhow::Error) -> Option<&ToolFailed> {
    err.chain().find_map(<dyn std::error::Error>::downcast_ref)
}

// Room in `$TMPDIR` that is enough for each check of the next run. `tools` says whether tools work
// there. That run puts a program from a source there again.
fn enough_room(tools: bool, source: Option<&PackedSource>) -> String {
    // The second tree is the copy on the same file system, or what strip or upx writes.
    let trees = if tools {
        "six times the rootfs and 16 MiB"
    } else {
        "twice the rootfs"
    };
    let program = source.map(|source| {
        let size = source.size.div_ceil(1_000_000);
        format!(", and {size} MB more for the program (its build or download can need more)")
    });
    let program = program.unwrap_or_default();
    format!("{trees}, with the rootfs at its size before --strip or --upx{program}")
}

/// `$TMPDIR` for a message.
pub(super) fn shown_temp_dir() -> String {
    printable(&temp_dir())
}

/// Refuse `$TMPDIR` as the output directory `dir`: the root of `image` in it would be in the way of
/// the copy.
pub(super) fn refuse_temp_dir(dir: &Path, image: &str) -> Result<()> {
    let real = |dir: &Path| std::fs::canonicalize(dir).ok();
    if real(dir).is_some_and(|dir| real(&temp_dir()) == Some(dir)) {
        bail!(
            "the output directory {} is also TMPDIR, where --sysroot-image {} is unpacked, so it \
             would not be empty. Set TMPDIR to another directory",
            printable(dir),
            crate::display::escape_if_line_breaking(image)
        );
    }
    Ok(())
}

fn temp_dir() -> PathBuf {
    let temp = std::env::temp_dir();
    // An empty `$TMPDIR` is the current directory.
    if temp.as_os_str().is_empty() {
        return std::env::current_dir().unwrap_or_else(|_| ".".into());
    }
    temp
}

/// The directory to name for the staged `tree`: the one that holds its private directory, which is gone
/// after the pack, or the tree itself without one.
pub(super) fn shown_place(tree: &Path) -> String {
    let absolute = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let (tree, temp) = (absolute(tree), absolute(&temp_dir()));
    let holds_private = |dir: &&Path| {
        let mut below = tree.strip_prefix(dir).into_iter().flatten();
        below
            .next()
            .is_some_and(|name| name.as_bytes().starts_with(b".tmp"))
    };
    let above = tree.ancestors().filter(holds_private).last();
    let place = Some(&*temp).filter(holds_private).or(above);
    printable(place.unwrap_or(&tree))
}

/// Whether `why`, from a stage that was given up, says that `$TMPDIR` is unusable or too small. The
/// failure of a tool does not.
pub(super) fn is_about_temp_dir(why: &anyhow::Error) -> bool {
    use StageInPlace::{Copy, Same, Taken};
    tool_failure(why).is_none() && !matches!(why.downcast_ref(), Some(Same | Taken | Copy))
}

/// The warning when `$TMPDIR` has too little room for syft and grype, which read `rootfs`.
pub(super) fn room_warning(rootfs: &Path, source: Option<&PackedSource>) -> Option<String> {
    let temp = std::env::temp_dir().join(".");
    let temp = open_dir(rustix::fs::CWD, &temp, OFlags::empty()).ok()?;
    lacks_room(&temp, tools_need(tree_size(rootfs))).then(|| {
        format!(
            "{} has too little room for syft and grype, which unpack archives and copy files of \
             the image there, and leave out what does not fit. Set TMPDIR to a writable directory \
             with room for {}",
            shown_temp_dir(),
            enough_room(true, source)
        )
    })
}

/// Fail when little room is left beside the private tree at `rootfs` for the tools that work in
/// `$TMPDIR`: rpmdb, syft and grype. syft and grype unpack archives and copy files of the image
/// there, and what does not fit is left out. The factor is a reserve and no guarantee: a file that
/// needs more is still left out. `supplychain` finds that in their log, except for a Nix database
/// (TASK-781, TASK-790).
pub(super) fn room_for_tools(rootfs: &Path) -> Result<()> {
    if lacks_room(&File::open(rootfs)?, tools_need(tree_size(rootfs))) {
        bail!(StageInPlace::Tools);
    }
    Ok(())
}

// syft holds an archive inside another one three times. An rpm database can be larger than a small
// tree.
fn tools_need(tree: u64) -> u64 {
    tree.saturating_mul(4).saturating_add(16 << 20)
}

// The room that a copy of `tree` takes, in blocks of 4 KiB.
fn tree_size(tree: &Path) -> u64 {
    let entries = crate::walk(tree).into_iter().filter_map(Result::ok);
    let files = entries.filter_map(|entry| Some(entry.metadata().ok()?.len()));
    files.map(|len| len.max(1).next_multiple_of(4096)).sum()
}

// Whether the file system of `dir` has less room than `need`. One that gives no size and takes no
// reservation counts as having room, so there nothing protects the tools of `room_for_tools`.
fn lacks_room(dir: impl std::os::fd::AsFd, need: u64) -> bool {
    const TMPFS: rustix::fs::FsWord = 0x0102_1994;
    // One without a limit has 0 blocks.
    let stat = rustix::fs::fstatvfs(&dir).ok().filter(|s| s.f_blocks > 0);
    if stat.is_some_and(|s| s.f_bavail.saturating_mul(s.f_frsize) < need) {
        return true;
    }
    // Only a reservation sees a quota. In a tmpfs it would take that much memory.
    if rustix::fs::fstatfs(&dir).is_ok_and(|s| s.f_type == TMPFS) {
        return false;
    }
    // A file with no name, so its room is free again at once. It keeps its size: one past
    // `ulimit -f` would end the pack by SIGXFSZ.
    let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
    let probe = rustix::fs::openat(&dir, c".", flags, Mode::RUSR | Mode::WUSR);
    let reserved =
        probe.and_then(|probe| rustix::fs::fallocate(&probe, FallocateFlags::KEEP_SIZE, 0, need));
    matches!(reserved, Err(Errno::NOSPC | Errno::DQUOT))
}

/// Create the absent output directory. `create_dir` on the last name fails when something
/// made it after the check, or when it is a dangling link, so neither slips a used tree in.
pub(super) fn claim(out_dir: &Path) -> Result<()> {
    let shown = printable(out_dir);
    if let Some(parent) = out_dir.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create the parent of {shown}: {e}"))?;
    }
    match std::fs::create_dir(out_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("the output path {shown} already exists. Choose another directory")
        }
        Err(e) => bail!("cannot create the output directory {shown}: {e}"),
    }
}

struct TreeCopy<'a> {
    out: &'a Output<'a>,
    copied: &'a mut Copied,
    /// A file of the tree that a later copy brings.
    later: Option<&'a Path>,
    /// The directories that only that file needs. They get mode 0755, as from syft through 2.6.5.
    narrow: Vec<&'a Path>,
    /// The names of the tree at which something else is.
    taken: Vec<PathBuf>,
}

impl<'a> TreeCopy<'a> {
    fn new(out: &'a Output<'a>, copied: &'a mut Copied) -> Self {
        Self {
            out,
            copied,
            later: None,
            narrow: Vec::new(),
            taken: Vec::new(),
        }
    }

    // Each directory is opened again when its turn comes, so a deep tree holds few descriptors.
    // Returns the directories that it copied into, with their staged modes.
    fn tree(&mut self, rootfs: &Path) -> Result<Vec<(PathBuf, FileId, Mode)>> {
        let writing = |at: &Path| format!("writing {}", printable(&self.out.path.join(at)));
        let io = std::io::Error::from;
        let root = FileId::of(&self.out.dir, c"").map_err(io);
        let root = root.with_context(|| writing(Path::new("")))?;
        let mut todo = vec![(PathBuf::new(), root, Mode::empty())];
        let mut done = Vec::new();
        while let Some((at, id, mode)) = todo.pop() {
            let staged = rootfs.join(&at);
            let reading = || format!("reading {}", printable(&staged));
            let from = open_dir(rustix::fs::CWD, &staged, OFlags::NOFOLLOW)
                .map_err(io)
                .with_context(reading)?;
            let names = names_in(&from).map_err(io).with_context(reading)?;
            let to = self.out.reopen(&at, id).map_err(io);
            let Some(to) = to.with_context(|| writing(&at))? else {
                self.taken.push(at);
                continue;
            };
            for name in names {
                let at = at.join(OsStr::from_bytes(name.to_bytes()));
                if self.later == Some(&at) {
                    continue;
                }
                match self.entry(&from, &to, &name, &at) {
                    Ok(made) => todo.extend(made.map(|(id, mode)| (at, id, mode))),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => self.taken.push(at),
                    Err(e) => return Err(e).with_context(|| writing(&at)),
                }
            }
            done.push((at, id, mode));
        }
        Ok(done)
    }

    // Copy one entry. A directory is only made, and its id comes back with the staged mode. A new
    // entry gets what staging in place gave it: a directory its mode from the umask, and both
    // the setgid bit or the default ACL.
    fn entry(
        &mut self,
        from: &OwnedFd,
        to: &OwnedFd,
        name: &CStr,
        at: &Path,
    ) -> std::io::Result<Option<(FileId, Mode)>> {
        #[cfg(test)]
        if let Some(run) = tests::BEFORE_ENTRY.with(std::cell::Cell::get) {
            run(at);
        }
        let stat = rustix::fs::statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let mode = Mode::from_raw_mode(stat.st_mode);
        let kind = FileType::from_raw_mode(stat.st_mode);
        if let Some(id) = self.copied.made.get(at) {
            // `tree` looks at a directory itself.
            if kind == FileType::Directory {
                return Ok(Some((*id, mode)));
            }
            if !FileId::of(to, name).is_ok_and(|there| there.is(id)) {
                self.taken.push(at.to_path_buf());
            }
            return Ok(None);
        }
        match kind {
            FileType::Directory => {
                let narrow = self.narrow.contains(&at);
                let new = Mode::from_raw_mode(if narrow { 0o755 } else { 0o777 });
                rustix::fs::mkdirat(to, name, new)?;
                let new = open_dir(to, name, OFlags::NOFOLLOW)?;
                let id = FileId::of(&new, c"")?;
                self.copied.made.insert(at.to_path_buf(), id);
                return Ok(Some((id, mode)));
            }
            FileType::Symlink => {
                let value = rustix::fs::readlinkat(from, name, Vec::new())?;
                rustix::fs::symlinkat(&value, to, name)?;
                let id = FileId::of(to, name)?;
                self.copied.made.insert(at.to_path_buf(), id);
            }
            FileType::RegularFile => {
                let first = (stat.st_nlink > 1).then_some(inode(&stat));
                if let Some(id) = first
                    .map(|staged| self.link(staged, to, name))
                    .transpose()?
                    .flatten()
                {
                    self.copied.made.insert(at.to_path_buf(), id);
                    return Ok(None);
                }
                let from = File::from(open_staged(from, name, mode)?);
                // EXCL also refuses a link at the name.
                let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                let new = rustix::fs::openat(to, name, flags, Mode::RUSR | Mode::WUSR)?;
                let mut new = File::from(new);
                let id = FileId::of(&new, c"")?;
                self.copied.made.insert(at.to_path_buf(), id);
                self.copied.owner.get_or_insert(id.owner);
                std::io::copy(&mut &from, &mut new)?;
                // The stager keeps no other bits. A tool that ran on the tree could have set one.
                let rwx = Mode::RWXU | Mode::RWXG | Mode::RWXO;
                rustix::fs::fchmod(&new, mode & rwx)?;
                if let Some(staged) = first {
                    let first = (at.to_path_buf(), id);
                    self.copied.linked.insert(staged, first);
                }
            }
            // The stager makes none, and the open of a FIFO would block.
            _ => {
                return Err(std::io::Error::other(
                    "it is not a file, a directory or a link",
                ))
            }
        }
        Ok(None)
    }

    // Hard-link `name` to the first copy of the same file. The link goes to the inode that this
    // copy made, whatever is at its path now. `None` when there is none, or it cannot be linked:
    // then the entry is one more copy.
    fn link(&self, staged: Inode, to: &OwnedFd, name: &CStr) -> std::io::Result<Option<FileId>> {
        let Some((first, id)) = self.copied.linked.get(&staged) else {
            return Ok(None);
        };
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let Ok(held) = rustix::fs::openat(&self.out.dir, first, flags, Mode::empty()) else {
            return Ok(None);
        };
        if !FileId::of(&held, c"").is_ok_and(|held| held.is(id)) {
            return Ok(None);
        }
        let path = format!("/proc/self/fd/{}", held.as_raw_fd());
        let follow = AtFlags::SYMLINK_FOLLOW;
        match rustix::fs::linkat(rustix::fs::CWD, &path, to, name, follow) {
            Err(Errno::EXIST) => Err(Errno::EXIST.into()),
            linked => Ok(linked.is_ok().then_some(*id)),
        }
    }
}

// Standard output or standard error of this process.
pub(super) fn is_own_stream(meta: &std::fs::Metadata) -> bool {
    let is = |fd: rustix::io::Result<rustix::fs::Stat>| {
        fd.is_ok_and(|stat| inode(&stat) == (meta.dev(), meta.ino()))
    };
    is(rustix::fs::fstat(rustix::stdio::stdout())) || is(rustix::fs::fstat(rustix::stdio::stderr()))
}

fn inode(stat: &rustix::fs::Stat) -> Inode {
    (stat.st_dev, stat.st_ino)
}

pub(super) fn open_dir(
    at: impl std::os::fd::AsFd,
    name: impl rustix::path::Arg,
    more: OFlags,
) -> rustix::io::Result<OwnedFd> {
    #[cfg(test)]
    tests::OPENS.with(|n| n.set(n.get() + 1));
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | more;
    rustix::fs::openat(at, name, flags, Mode::empty())
}

// How long a pipe can take the SBOM, as long as syft may run.
pub(super) const SBOM_LIMIT: Duration = Duration::from_mins(15);

// Write the SBOM `text` to `path`, which can be a pipe. One that does not fit in the pipe waits for a
// reader, so a thread does it, which ends with the process.
pub(super) fn write_within(
    path: PathBuf,
    text: Vec<u8>,
    follow: bool,
    limit: Duration,
) -> Result<()> {
    let shown = printable(&path);
    let (done, written) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let file = open_sbom(&path, follow);
        done.send(file.and_then(|mut file| file.write_all(&text)))
    });
    match written.recv_timeout(limit) {
        Ok(written) => written.context(SbomFile(shown)),
        Err(_) => bail!(
            "the whole SBOM could not be written to {shown} within {}",
            crate::proc::limit_text(limit)
        ),
    }
}

// What `access` says of the directory. Any other error says nothing: a seccomp filter can refuse the
// call itself, with EPERM.
fn unwritable(access: rustix::io::Result<()>) -> rustix::io::Result<()> {
    access.or_else(|e| match e {
        Errno::ACCESS | Errno::ROFS => Err(e),
        _ => Ok(()),
    })
}

// Open the staged file `name` for the copy. A staged file keeps the rwx bits of its source, and they
// can give the owner no read, as in 0044. The tree is ours, so the file gets it for the open.
fn open_staged(dir: &OwnedFd, name: &CStr, mode: Mode) -> rustix::io::Result<OwnedFd> {
    let open = || {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        rustix::fs::openat(dir, name, flags, Mode::empty())
    };
    if mode.contains(Mode::RUSR) {
        return open();
    }
    rustix::fs::chmodat(dir, name, mode | Mode::RUSR, AtFlags::empty())?;
    let opened = open();
    rustix::fs::chmodat(dir, name, mode, AtFlags::empty())?;
    opened
}

fn is_empty(dir: &OwnedFd) -> rustix::io::Result<bool> {
    for entry in rustix::fs::Dir::read_from(dir)? {
        if ![c".", c".."].contains(&entry?.file_name()) {
            return Ok(false);
        }
    }
    Ok(true)
}

// Whether the entry `name` of `dir` belongs to `owner`, this user. No link is followed.
fn is_own(dir: &OwnedFd, name: &CStr, owner: Option<u32>) -> rustix::io::Result<bool> {
    let stat = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if Some(stat.st_uid) != owner {
        return Ok(false);
    }
    // In a user namespace, each user without a mapping shows as `nobody`.
    if rustix::process::geteuid().as_raw() != 65534 || maps_every_user() {
        return Ok(true);
    }
    // Only the real owner may set the times. These are the ones that the entry has.
    let time = |tv_sec, tv_nsec: u64| rustix::fs::Timespec {
        tv_sec,
        tv_nsec: tv_nsec.try_into().unwrap_or_default(),
    };
    let times = rustix::fs::Timestamps {
        last_access: time(stat.st_atime, stat.st_atime_nsec),
        last_modification: time(stat.st_mtime, stat.st_mtime_nsec),
    };
    Ok(rustix::fs::utimensat(dir, name, &times, AtFlags::SYMLINK_NOFOLLOW).is_ok())
}

// Whether this is no user namespace, or one that leaves out no user. Without `/proc`, no.
fn maps_every_user() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| map.split_whitespace().eq(["0", "0", "4294967295"]))
}

// The names in `dir`, sorted.
pub(super) fn names_in(dir: &OwnedFd) -> rustix::io::Result<Vec<std::ffi::CString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        if ![c".", c".."].contains(&entry.file_name()) {
            names.push(entry.file_name().to_owned());
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::super::tests::{
        fetched_by, glibc_id, unshared_tempdir, AFTER_COPY, AFTER_READ, NO_GLIBC_ID,
    };
    use super::super::{pack, PackOptions, Sink};
    use super::*;
    use crate::test_support::required;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::{symlink, PermissionsExt};

    thread_local! {
        /// The directory that holds `out` and `victim`, for a hook.
        static BASE: RefCell<PathBuf> = const { RefCell::new(PathBuf::new()) };
        /// Runs with the path of each entry in the tree before it is copied.
        pub(super) static BEFORE_ENTRY: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
        /// Has `open_at_once` fail as without openat2.
        pub(super) static NO_OPENAT2: Cell<bool> = const { Cell::new(false) };
        /// Counts the calls that open a directory.
        pub(super) static OPENS: Cell<usize> = const { Cell::new(0) };
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    // The child packs with a `TMPDIR` that does not exist. A program from a source goes there too in
    // the next run.
    #[test]
    fn the_in_place_warning_counts_the_program_of_a_source() {
        const CHILD: &str = "SCRATCHSMITH_TEST_IN_PLACE_PROGRAM";
        let id = required!(glibc_id(), NO_GLIBC_ID);
        if let Some(base) = std::env::var_os(CHILD) {
            for source in [None, Some(fetched_by(crate::fetch::Ecosystem::Github))] {
                let out = Path::new(&base).join(if source.is_some() { "source" } else { "path" });
                let opts = PackOptions {
                    source,
                    ..PackOptions::default()
                };
                pack(id, &opts, Sink::Rootfs(out)).unwrap();
            }
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let child = crate::test_support::rerun(
            "pack::output::tests::the_in_place_warning_counts_the_program_of_a_source",
            [
                (CHILD, tmp.path().to_path_buf()),
                ("TMPDIR", tmp.path().join("missing")),
            ],
        );
        let said = String::from_utf8(child.unwrap().stderr).unwrap();
        let ends: Vec<_> = said
            .lines()
            .filter_map(|line| line.split_once("before --strip or --upx"))
            .map(|(_, end)| end.split(". Another user").next().unwrap())
            .collect();
        // Rounded up, so that who takes it literally has enough.
        let program = ", and 3 MB more for the program (its build or download can need more)";
        assert_eq!(ends, ["", program], "{said}");
    }

    // The private copy of a package database goes to the output directory only if no other user can
    // put a directory of their own in its place.
    #[test]
    fn only_a_directory_of_this_user_alone_is_a_spare_place() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = unshared_tempdir();
        let out = std::fs::canonicalize(tmp.path()).unwrap().join("out");
        let output = Output::open(&out).unwrap();
        let chmod = |at: &Path, mode| {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // Whatever the umask.
        chmod(tmp.path(), 0o700);
        chmod(&out, 0o755);
        assert_eq!(spare_dirs(Some(&output))[0], out);
        chmod(&out, 0o777);
        assert!(!spare_dirs(Some(&output)).contains(&out));
        assert!(!spare_dirs(None).contains(&out));
    }

    // The owner of a directory can rename each entry in it, also below a sticky bit.
    #[test]
    fn a_shared_directory_of_another_user_is_no_spare_place() {
        use std::os::unix::fs::{chown, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("shared");
        std::fs::create_dir(&dir).unwrap();
        let mut owner = rustix::process::geteuid().as_raw();
        if owner == 0 {
            // Everyone trusts root.
            owner = 1;
            chown(&dir, Some(owner), None).unwrap();
        }
        for (mode, mine) in [(0o755, true), (0o1777, true), (0o777, false)] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(keeps_entries(&dir, owner), mine, "{mode:o}");
            assert!(!keeps_entries(&dir, owner + 1), "{mode:o}");
            assert!(!keeps_entries(&dir, 0), "{mode:o}");
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("link");
        symlink(&dir, &link).unwrap();
        assert!(!keeps_entries(&link, owner));
    }

    // An SBOM path in the output directory by each spelling that the system reads as such.
    #[test]
    fn a_file_in_the_output_directory_is_known_by_any_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        std::fs::create_dir(base.join("out")).unwrap();
        symlink("out", base.join("link")).unwrap();
        symlink(base, base.join("self")).unwrap();
        let out = base.join("out");
        let output = Output::open(&out).unwrap();
        let at = |file: &str| output.image_path(&base.join(file));
        for inside in ["out", "link", "self/out", "out/../out", "self/link/../out"] {
            let image = Some(PathBuf::from("/etc/s.json"));
            assert_eq!(at(&format!("{inside}/etc/s.json")), image, "{inside}");
            assert_eq!(
                at(&format!("{inside}/usr/../etc/s.json")),
                image,
                "{inside}"
            );
        }
        for outside in ["s.json", "out", "out2/s.json", "out/../s.json"] {
            assert_eq!(at(outside), None, "{outside}");
        }
    }

    // What a default pack does not make: a second name of one file, an empty directory and a
    // dangling link.
    #[test]
    fn the_copy_keeps_links_and_empty_directories() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let (staged, out) = (tmp.path().join("staged"), tmp.path().join("out"));
        std::fs::create_dir_all(staged.join("a/empty")).unwrap();
        std::fs::write(staged.join("a/one"), "x").unwrap();
        std::fs::hard_link(staged.join("a/one"), staged.join("two")).unwrap();
        symlink("/nowhere", staged.join("a/link")).unwrap();
        // As `--tmp` makes it, whatever the umask.
        let tmp_mode = std::fs::Permissions::from_mode(0o1777);
        std::fs::create_dir(staged.join("tmp")).unwrap();
        std::fs::set_permissions(staged.join("tmp"), tmp_mode).unwrap();
        Output::open(&out).unwrap().fill(&staged, false).unwrap();
        assert!(
            listing(&out).iter().eq(&listing(&staged)),
            "{:?}",
            names(&out)
        );
        let ino = |at: &str| std::fs::metadata(out.join(at)).unwrap().ino();
        assert_eq!(ino("a/one"), ino("two"));
    }

    // syft makes the subject's id from the path that it reads, which is new in each pack.
    #[test]
    fn the_sbom_of_each_run_gives_the_subject_one_id() {
        let root = Path::new("/tmp/.x/rootfs");
        let sbom = |id: &str| {
            let json = format!(
                r#"{{"metadata":{{"component":{{"bom-ref":"{id}","name":"app"}}}},"dependencies":[{{"ref":"{id}"}}],"version":"{id}"}}"#
            );
            named_in_image(json, root, true)
        };
        assert_eq!(sbom("0a1b"), sbom("2c3d").replace("2c3d", "0a1b"));
        // The same text in another field stays.
        assert_eq!(sbom("0a1b").matches("0a1b").count(), 1, "{}", sbom("0a1b"));
        // Only a path that names the private folder in another way is left after the change.
        let left = named_in_image("x/.x/rootfs/y".into(), root, true);
        let left = without_private_name(&left, root).unwrap_err().to_string();
        assert!(left.contains("private directory"), "{left}");
    }

    #[test]
    fn the_program_takes_the_place_of_the_path_only_as_the_subject() {
        let root = Path::new("/srv/.tmpa/rootfs");
        // An output directory with the path of a file in the image, and names that only end like it.
        let app = Path::new("/app");
        let bom = |name: &str| {
            format!(
                r#"{{"metadata":{{"component":{{"name": "{name}"}}}},"components":[{{"name":"{name}"}}]}}"#
            )
        };
        let named = name_program(bom("/app"), app, false, "a\"b");
        let want = r#"{"metadata":{"component":{"name":"a\"b"}},"components":[{"name":"/app"}]}"#;
        assert_eq!(named, want);
        for (name, root, private) in [
            ("mine", root, true),
            ("rootfs", root, true),
            ("x/.tmpb/rootfs", root, true),
            ("app", app, false),
            ("/x/app", app, false),
        ] {
            assert_eq!(name_program(bom(name), root, private, "p"), bom(name));
        }
        // Go can escape a character that serde leaves as it is.
        let sbom = bom(r"/a\u2028\u003c/.tmpa/rootfs");
        let named = name_program(sbom, root, true, "p");
        let start = r#"{"metadata":{"component":{"name":"p"}}"#;
        assert!(named.starts_with(start), "{named}");
        // A form that syft does not have today stays, and is no error.
        for other in [
            "",
            "no JSON",
            r#"{"spdxVersion":1,"name":"/srv/.tmpa/rootfs"}"#,
            r#"{"spdxVersion":"2","name":["/srv/.tmpa/rootfs"]}"#,
        ] {
            assert_eq!(name_program(other.into(), root, true, "p"), other);
        }
        for space in ["", "/dir/", "x/dir/é", "ééééééééééééééééééééé/dir/"] {
            let sbom = |name| {
                format!(r#"{{"spdxVersion":"2","name":"{name}","documentNamespace":"{space}"}}"#)
            };
            let named = name_program(sbom("/srv/.tmpa/rootfs"), root, true, "p");
            assert_eq!(named, sbom("p"));
        }
    }

    #[test]
    fn the_sbom_names_each_file_by_its_path_in_the_image() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        // A character that JSON escapes, and a link on the way.
        let root = base.join("a\"b/rootfs");
        std::fs::create_dir_all(&root).unwrap();
        symlink(&base, base.join("link")).unwrap();
        let through = base.join("link/a\"b/rootfs");
        let text = |path: &Path| {
            let inside = serde_json::json!({ "name": path.join("etc/app") });
            format!(
                "{inside}, {}",
                serde_json::json!(format!("in {}", path.display()))
            )
        };
        for from in [&root, &through] {
            let said = named_in_image(text(from), &through, true);
            assert_eq!(said, r#"{"name":"/etc/app"}, "in /""#);
            // Not a private path: it can stand in another text by chance.
            let said = named_in_image(text(from), &through, false);
            let (name, other) = said.split_once(", ").unwrap();
            assert_eq!(name, r#"{"name":"/etc/app"}"#);
            assert!(text(from).ends_with(other), "{said}");
        }
        // As for the output directory /app and an image with an /app of its own.
        std::fs::create_dir_all(root.join(root.strip_prefix("/").unwrap())).unwrap();
        assert_eq!(named_in_image(text(&root), &root, false), text(&root));
    }

    #[test]
    fn a_stage_in_place_follows_a_lack_of_room_or_a_failed_tool() {
        let err = |kind| anyhow::Error::from(std::io::Error::from(kind));
        for full in [Errno::NOSPC, Errno::DQUOT] {
            assert!(helps_in_place(
                &err(full).context("writing /tmp/.x/rootfs/etc")
            ));
            let sbom = err(full).context(SbomFile("/elsewhere/sbom.json".into()));
            assert!(!helps_in_place(&sbom.context("more")));
        }
        assert!(!helps_in_place(&err(Errno::ACCESS)));
        // Words alone do not say so.
        let said = || anyhow::anyhow!("No space left on device");
        assert!(!helps_in_place(&said()));
        let tool = |retry| crate::error::tool_failed(retry, said()).context("more");
        assert!(helps_in_place(&tool(Some("strip"))));
        assert!(!helps_in_place(&tool(None)));
    }

    #[test]
    fn only_a_plain_refusal_says_that_a_directory_is_unwritable() {
        for (errno, refused) in [
            (Errno::ACCESS, true),
            (Errno::ROFS, true),
            (Errno::PERM, false),
            (Errno::NOSYS, false),
        ] {
            assert_eq!(unwritable(Err(errno)).is_err(), refused, "{errno}");
        }
    }

    #[test]
    fn a_pipe_with_no_reader_does_not_block_the_pack_forever() {
        let tmp = tempfile::tempdir().unwrap();
        let pipe = tmp.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let large = "x".repeat(1 << 20);
        let write = |text: &str, secs| {
            write_within(pipe.clone(), text.into(), true, Duration::from_secs(secs))
        };
        // A small one fits in the pipe, as through 2.6.5.
        write("x", 60).unwrap();
        let err = write(&large, 1).unwrap_err().to_string();
        let shown = printable(&pipe);
        assert_eq!(
            err,
            format!("the whole SBOM could not be written to {shown} within 1 second")
        );
        let file = tmp.path().join("file");
        write_within(
            file.clone(),
            large.clone().into(),
            true,
            Duration::from_mins(1),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(file).unwrap(), large);
    }

    // The reason of a failed first run is only here, and the words are the tool's.
    #[test]
    fn the_warning_quotes_one_line_of_a_failed_tool_that_forges_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let output = Output::open(tmp.path()).unwrap();
        for (said, reason) in [
            ("no luck", "(grype failed: no luck)"),
            ("", "(grype failed: (no messages))"),
            (
                "WARN no name\nERROR \u{1b}[31mbroken\u{202e} db\nmore",
                "(grype failed: ERROR \\u{1b}[31mbroken\\u{202e} db)",
            ),
            ("one\n::error::two", "(grype failed: ::error::two)"),
            ("one\ntwo", "(grype failed: one)"),
            (&"line\n".repeat(30), "(grype failed: line)"),
        ] {
            let said = crate::proc::quote_output(said.as_bytes(), crate::proc::QUOTED_LINES);
            let err = anyhow::anyhow!("grype failed:{said}");
            let err = crate::error::tool_failed(Some("grype"), err);
            let warning = output.in_place_warning(&err, true, None);
            assert!(warning.contains(reason), "{warning}");
            assert!(
                !warning.contains(crate::display::breaks_a_line),
                "{warning}"
            );
        }
    }

    // TASK-924: the second run can work, and then no error says it.
    #[test]
    fn the_warning_says_that_a_tool_started_in_another_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let output = Output::open(tmp.path()).unwrap();
        let note = "syft did not start in /proj, because it holds .syft.yaml. Set SYFT_CONFIG";
        // A quoted line is no note of the pack.
        for (said, want) in [
            (format!("syft failed: no version\n{note}"), true),
            (format!("syft failed:\n  | {note}\n  | b"), false),
        ] {
            let err = crate::error::tool_failed(Some("syft"), anyhow::Error::msg(said));
            let warning = output.in_place_warning(&err, true, None);
            let noted = warning.contains(&format!("itself. {note}. If syft cannot read "));
            assert_eq!(noted, want, "{warning}");
        }
    }

    // syft leaves such a file out, and 2.6.5 staged it.
    #[test]
    fn a_staged_file_that_its_owner_cannot_read_is_copied_with_its_mode() {
        let (_tmp, out, work) = base();
        let rootfs = work.join("rootfs");
        std::fs::create_dir(&rootfs).unwrap();
        let file = rootfs.join("k");
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o044)).unwrap();
        Output::open(&out).unwrap().fill(&rootfs, false).unwrap();
        for file in [file, out.join("k")] {
            let meta = std::fs::metadata(&file).unwrap();
            assert_eq!((meta.len(), meta.mode() & 0o7777), (1, 0o044), "{file:?}");
        }
    }

    #[test]
    fn a_copied_file_gets_only_the_rwx_bits() {
        let (_tmp, out, work) = base();
        let rootfs = work.join("rootfs");
        std::fs::create_dir(&rootfs).unwrap();
        for (name, mode) in [("u", 0o4755), ("g", 0o2711), ("t", 0o1640)] {
            let file = rootfs.join(name);
            std::fs::write(&file, "x").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o7777, mode);
        }
        Output::open(&out).unwrap().fill(&rootfs, false).unwrap();
        for (name, mode) in [("u", 0o755), ("g", 0o711), ("t", 0o640)] {
            let meta = std::fs::metadata(out.join(name)).unwrap();
            assert_eq!(meta.mode() & 0o7777, mode, "{name}");
        }
    }

    #[test]
    fn an_entry_is_judged_by_the_owner_of_the_copied_files() {
        let (_tmp, out, _) = base();
        symlink("/none", out.join("link")).unwrap();
        let dir = open_dir(rustix::fs::CWD, &out, OFlags::empty()).unwrap();
        let me = rustix::process::geteuid().as_raw();
        assert_eq!(is_own(&dir, c"link", Some(me)), Ok(true));
        assert_eq!(is_own(&dir, c"link", Some(me + 1)), Ok(false));
        assert_eq!(is_own(&dir, c"link", None), Ok(false));
        assert_eq!(is_own(&dir, c"gone", Some(me)), Err(Errno::NOENT));
    }

    #[test]
    fn a_file_system_lacks_only_room_that_it_does_not_have() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("file"), "x").unwrap();
        let dir = File::open(tmp.path()).unwrap();
        assert!(!lacks_room(&dir, tree_size(tmp.path())));
        assert!(lacks_room(&dir, 1 << 60));
        // Neither gives a size or takes a file without a name.
        assert!(!lacks_room(File::open("/proc").unwrap(), 1 << 60));
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_copy_counts_as_staging() {
        fn wait(at: &Path) {
            if at == Path::new("etc") {
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, _) = base();
        BEFORE_ENTRY.with(|hook| hook.set(Some(wait)));
        let report = pack_into(id, &out);
        BEFORE_ENTRY.with(|hook| hook.set(None));
        let timings = report.unwrap().timings;
        assert!(timings.stage_ms >= 300, "{timings:?}");
        assert!(timings.total_ms >= timings.stage_ms, "{timings:?}");
    }

    #[test]
    fn a_message_names_the_output_directory_and_keeps_each_cause() {
        let tmp = tempfile::tempdir().unwrap();
        let output = Output::open(tmp.path()).unwrap();
        let err = anyhow::anyhow!("reading /tmp/.x/rootfs/a").context("writing /tmp/.x/rootfs/b");
        let err = output.named(err, Path::new("/tmp/.x/rootfs"));
        let out = tmp.path().display();
        let causes: Vec<_> = err.chain().map(ToString::to_string).collect();
        assert_eq!(
            causes,
            [format!("writing {out}/b"), format!("reading {out}/a")]
        );
        // The text of a tool is its own.
        let said = "grype failed: no such directory: /tmp/.x/rootfs";
        let err = crate::error::tool_failed(None, anyhow::anyhow!(said));
        let err = output.named(err, Path::new("/tmp/.x/rootfs"));
        assert_eq!(err.to_string(), said);
    }

    // decision-150: who can change the output directory decides if staging in it is deprecated.
    #[test]
    fn an_output_directory_that_others_can_change_is_shared() {
        let tmp = unshared_tempdir();
        let shared = |out: &Path| Output::open(out).unwrap().is_shared();
        let chmod = |at: &Path, mode| {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let (up, out) = (tmp.path().join("up"), tmp.path().join("up/out"));
        std::fs::create_dir_all(&out).unwrap();
        chmod(tmp.path(), 0o700);
        for (up_mode, mode, want) in [
            (0o755, 0o755, false),
            (0o755, 0o775, true),
            (0o755, 0o757, true),
            // The sticky bit of the directory itself does not keep a new entry out.
            (0o755, 0o1777, true),
            // Another user can move it away, unless the parent is sticky.
            (0o777, 0o755, true),
            (0o1777, 0o755, false),
        ] {
            chmod(&up, up_mode);
            chmod(&out, mode);
            assert_eq!(shared(&out), want, "{up_mode:o} {mode:o}");
        }
        // The pack goes by the path as given, so a link that another user can replace counts too.
        chmod(&out, 0o755);
        let (link, second) = (up.join("link"), tmp.path().join("second"));
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        std::os::unix::fs::symlink("../home", &link).unwrap();
        std::os::unix::fs::symlink("up/link", &second).unwrap();
        for (up_mode, want) in [(0o755, false), (0o777, true), (0o1777, false)] {
            chmod(&up, up_mode);
            chmod(&home, 0o755);
            assert!(!shared(&home));
            for way in [&link, &second, &up.join("../second")] {
                assert_eq!(shared(way), want, "{up_mode:o} {}", way.display());
            }
        }
        chmod(&up, 0o755);
        // Entries of a default ACL: the owner, user 1002, the group, the mask and the others.
        chmod(&out, 0o755);
        for (named, want) in [(5u8, false), (7, true)] {
            let mut acl = vec![2, 0, 0, 0];
            for (tag, perm, id) in [
                (1, 7, -1),
                (2, named, 1002),
                (4, 5, -1),
                (16, 7, -1),
                (32, 5, -1i32),
            ] {
                acl.extend([tag, 0, perm, 0]);
                acl.extend(id.to_le_bytes());
            }
            let flags = rustix::fs::XattrFlags::empty();
            match rustix::fs::setxattr(&out, "system.posix_acl_default", &acl, flags) {
                Err(Errno::NOTSUP) => return crate::test_support::skip_optional("no ACLs here"),
                set => set.unwrap(),
            }
            assert_eq!(shared(&out), want, "{named}");
        }
    }

    // TASK-789: with umask 002 a new directory has mode 0775, also in a home directory of mode 0700.
    #[test]
    fn a_group_that_a_closed_parent_keeps_out_gives_no_deprecation() {
        let tmp = unshared_tempdir();
        let chmod = |at: &Path, mode| {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let top = std::fs::canonicalize(tmp.path()).unwrap();
        let [up, home, work, out] =
            ["up", "up/home", "up/home/work", "up/home/work/out"].map(|at| top.join(at));
        std::fs::create_dir_all(&out).unwrap();
        let link = work.join("link");
        symlink("out", &link).unwrap();
        // The closed directory must be the one of the test.
        chmod(&top, 0o755);
        let closed = |up: &Path| std::fs::metadata(up).unwrap().mode() & 0o011 == 0;
        if top.ancestors().any(closed) {
            return crate::test_support::skip_optional("the temporary directory is a private one");
        }
        let deprecated = |out: &Path| {
            let why = anyhow::Error::from(StageInPlace::Tools);
            let warning = Output::open(out)
                .unwrap()
                .in_place_warning(&why, false, None);
            assert!(warning.contains("stages it in"), "{warning}");
            warning.contains("deprecated")
        };
        for (up_mode, home_mode, work_mode, out_mode, want) in [
            (0o755, 0o700, 0o775, 0o775, false),
            (0o755, 0o700, 0o2775, 0o755, false),
            // The group or all others can enter.
            (0o755, 0o710, 0o775, 0o775, true),
            (0o755, 0o701, 0o775, 0o775, true),
            (0o755, 0o755, 0o775, 0o755, true),
            // Every user can write below.
            (0o755, 0o700, 0o775, 0o777, true),
            (0o755, 0o700, 0o777, 0o755, true),
            // Others can put another directory in the place of the closed one.
            (0o775, 0o700, 0o755, 0o755, true),
            (0o777, 0o700, 0o755, 0o755, true),
            // The sticky bit keeps them from it.
            (0o1777, 0o700, 0o775, 0o775, false),
        ] {
            for (dir, mode) in [
                (&up, up_mode),
                (&home, home_mode),
                (&work, work_mode),
                (&out, out_mode),
            ] {
                chmod(dir, mode);
            }
            for way in [&out, &link] {
                let modes = format!("{up_mode:o} {home_mode:o} {work_mode:o} {out_mode:o}");
                assert_eq!(deprecated(way), want, "{modes} {}", way.display());
            }
            // The checks of the copy stay strict.
            if (work_mode | out_mode) & 0o020 != 0 {
                assert!(Output::open(&out).unwrap().is_shared());
            }
        }
        assert!(!deprecated(&out));
        // A directory of another user is no closed one.
        let me = rustix::process::geteuid().as_raw();
        assert!(is_kept_private(&out, me));
        assert!(!is_kept_private(&out, me + 1));
        // The owner, user 1002, the group, the mask and the others.
        let mut acl = vec![2, 0, 0, 0];
        for (tag, perm, id) in [
            (1, 7, -1),
            (2, 7, 1002),
            (4, 5, -1),
            (16, 7, -1),
            (32, 5, -1i32),
        ] {
            acl.extend([tag, 0, perm, 0]);
            acl.extend(id.to_le_bytes());
        }
        let flags = rustix::fs::XattrFlags::empty();
        match rustix::fs::setxattr(&work, "system.posix_acl_access", &acl, flags) {
            Err(Errno::NOTSUP) => return crate::test_support::skip_optional("no ACLs here"),
            set => set.unwrap(),
        }
        assert!(deprecated(&out), "an ACL");
    }

    // TASK-823: the owner of the copied files stands for this user, so with another one there each
    // directory and link of the copy is as if someone had replaced it at once.
    #[test]
    fn a_new_directory_or_link_with_another_owner_is_a_clash() {
        let tmp = unshared_tempdir();
        for (mode, dir, link, want) in [
            (0o777, true, false, true),
            (0o777, false, true, true),
            (0o777, false, false, false),
            // Nobody else can have done it, so the file system shows it that way.
            (0o755, true, false, false),
        ] {
            let case = tempfile::tempdir_in(tmp.path()).unwrap();
            let up = std::fs::canonicalize(case.path()).unwrap();
            let (rootfs, out) = (up.join("rootfs"), up.join("out"));
            for made in [&rootfs, &out] {
                std::fs::create_dir(made).unwrap();
            }
            // Whatever the umask.
            for (at, mode) in [(tmp.path(), 0o755), (&up, 0o755), (&out, mode)] {
                std::fs::set_permissions(at, PermissionsExt::from_mode(mode)).unwrap();
            }
            std::fs::write(rootfs.join("file"), "x").unwrap();
            if dir {
                std::fs::create_dir(rootfs.join("a")).unwrap();
            }
            if link {
                symlink("file", rootfs.join("a")).unwrap();
            }
            let output = Output::open(&out).unwrap();
            output.copy(&rootfs, false, None).unwrap();
            if dir || link {
                *output.copied.borrow_mut().owner.as_mut().unwrap() += 1;
            }
            let filled = output.fill(&rootfs, false);
            if want {
                let err = filled.unwrap_err().to_string();
                assert!(err.contains("something else changed"), "{err}");
                assert!(err.contains("out/a while"), "{err}");
            } else {
                assert_eq!(filled.unwrap(), [""; 0]);
            }
        }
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
        let tmp = unshared_tempdir();
        let (out, victim) = (tmp.path().join("out"), tmp.path().join("victim"));
        std::fs::create_dir(&out).unwrap();
        std::fs::create_dir(&victim).unwrap();
        // Another user can change it, whatever the umask of the tests is.
        std::fs::set_permissions(&out, PermissionsExt::from_mode(0o777)).unwrap();
        BASE.with(|base| *base.borrow_mut() = tmp.path().to_path_buf());
        (tmp, out, victim)
    }

    fn pack_into(id: &Path, out: &Path) -> Result<crate::report::PackReport> {
        pack(id, &PackOptions::default(), Sink::Rootfs(out.to_path_buf()))
    }

    // `id` is staged at its real path, which is not `/usr/bin/id` where that is a link.
    fn staged_at(id: &Path) -> PathBuf {
        let real = id.canonicalize().unwrap();
        real.strip_prefix("/").unwrap().to_path_buf()
    }

    // TASK-396. Before the copy there is nothing in the output directory for another user to swap.
    #[test]
    fn the_output_directory_stays_empty_until_the_tree_is_finished() {
        fn is_empty(staged: &Path) {
            assert!(staged.join("etc/passwd").is_file(), "not staged yet");
            let out = BASE.with(|base| base.borrow().join("out"));
            assert_eq!(names(&out), [""; 0]);
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, _) = base();
        AFTER_COPY.with(|hook| hook.set(Some(is_empty)));
        let result = pack_into(id, &out);
        AFTER_COPY.with(|hook| hook.set(None));
        assert_eq!(result.unwrap().staged_dir, Some(out.display().to_string()));
        assert!(out.join("etc/passwd").is_file());
    }

    #[test]
    fn an_entry_with_a_used_inode_number_is_another() {
        let file = tempfile::tempfile().unwrap();
        let id = FileId::of(&file, c"").unwrap();
        let born = |born| FileId { born, ..id };
        assert!(id.is(&id));
        assert!(born(Some((1, 2))).is(&born(Some((1, 2)))));
        assert!(!born(Some((1, 2))).is(&born(Some((1, 3)))));
        // With no birth time the rest decides, so that no pack fails for it.
        assert!(born(None).is(&born(Some((1, 2)))));
        let owner = id.owner + 1;
        assert!(!id.is(&FileId { owner, ..id }));
        let kind = FileType::Directory;
        assert!(!id.is(&FileId { kind, ..id }));
    }

    // ext4 gives the new file the number of the old one at once. A tmpfs never does, so there this
    // test passes without the birth time too.
    #[test]
    fn what_took_the_place_of_a_copied_entry_is_not_cleared() {
        let (_tmp, out, work) = base();
        let rootfs = work.join("rootfs");
        std::fs::create_dir(&rootfs).unwrap();
        for name in ["replaced", "same"] {
            std::fs::write(rootfs.join(name), "x").unwrap();
        }
        let output = Output::open(&out).unwrap();
        output.copy(&rootfs, false, None).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        std::fs::remove_file(out.join("replaced")).unwrap();
        std::fs::write(out.join("replaced"), "own").unwrap();
        // This is still the entry of the copy.
        std::fs::write(out.join("same"), "more").unwrap();
        std::fs::set_permissions(out.join("same"), PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::hard_link(out.join("same"), work.join("link")).unwrap();
        assert!(output.clear().unwrap());
        assert_eq!(names(&out), ["replaced"]);
    }

    // TASK-396. Such a user puts a link in the empty directory before the first file is staged.
    #[test]
    fn a_link_planted_during_the_pack_is_refused_and_not_followed() {
        fn plant(_: &Path) {
            let base = BASE.with(|base| base.borrow().clone());
            // It is there already when the pack stages again, in place.
            let _ = symlink(base.join("victim"), base.join("out/etc"));
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        for (mode, shared) in [(0o777, true), (0o755, false)] {
            let (_tmp, out, victim) = base();
            let parent = out.parent().unwrap();
            std::fs::set_permissions(parent, PermissionsExt::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&out, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(Output::open(&out).unwrap().is_shared(), shared);
            AFTER_READ.with(|hook| hook.set(Some(plant)));
            let result = pack_into(id, &out);
            AFTER_READ.with(|hook| hook.set(None));
            assert_eq!(std::fs::read_link(out.join("etc")).unwrap(), victim);
            assert!(names(&victim).is_empty(), "{:?}", names(&victim));
            assert!(out.join(staged_at(id)).is_file(), "the rest is not there");
            if shared {
                let err = format!("{:#}", result.expect_err("a planted link"));
                assert!(err.contains("something else changed"), "{err}");
                assert!(err.contains("out/etc while"), "{err}");
                assert_eq!(names(&out), ["etc", "lib64", "usr"]);
            } else {
                // No other user can have made it, so the pack stages in place, as 2.6.5 did.
                result.unwrap();
            }
        }
    }

    // A pack that fails after the stage has no report, and one that stages again names each file only
    // for the tree that stays.
    #[test]
    fn a_cleared_bit_is_named_once_after_a_failed_fill_or_a_second_stage() {
        const CHILD: &str = "SCRATCHSMITH_TEST_CLEARED_BITS";
        // The second time is `fill`, after the copy in the stage.
        fn replace_late(at: &Path) {
            if at == Path::new("usr") {
                let base = BASE.with(|base| base.borrow().clone());
                if base.join("seen").exists() {
                    std::fs::rename(base.join("out/etc"), base.join("old")).unwrap();
                }
                std::fs::write(base.join("seen"), "").unwrap();
            }
        }
        fn plant(_: &Path) {
            let base = BASE.with(|base| base.borrow().clone());
            let _ = symlink(base.join("victim"), base.join("out/etc"));
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let named = |said: &str, name: &str| {
            let of =
                |line: &&str| line.contains("cleared the setuid bit of") && line.contains(name);
            said.lines().filter(of).count()
        };
        if std::env::var_os(CHILD).is_some() {
            let setup = |name: &str, mode| {
                let (tmp, out, _) = base();
                std::fs::set_permissions(tmp.path(), PermissionsExt::from_mode(0o755)).unwrap();
                std::fs::set_permissions(&out, PermissionsExt::from_mode(mode)).unwrap();
                let program = tmp.path().join(name);
                std::fs::copy(id, &program).unwrap();
                std::fs::set_permissions(&program, PermissionsExt::from_mode(0o4755)).unwrap();
                (tmp, out, program)
            };
            let (_tmp, out, program) = setup("late-fill", 0o777);
            BEFORE_ENTRY.with(|hook| hook.set(Some(replace_late)));
            let result = pack_into(&program, &out);
            BEFORE_ENTRY.with(|hook| hook.set(None));
            let err = result.unwrap_err().to_string();
            assert!(err.contains("something else changed"), "{err}");

            let (_tmp, out, program) = setup("second-stage", 0o755);
            AFTER_READ.with(|hook| hook.set(Some(plant)));
            let result = pack_into(&program, &out);
            AFTER_READ.with(|hook| hook.set(None));
            let warnings = result.unwrap().warnings.join("\n");
            assert_eq!(named(&warnings, "second-stage"), 1, "{warnings}");
            return;
        }
        let test = "pack::output::tests::a_cleared_bit_is_named_once_after_a_failed_fill_or_a_second_stage";
        let child = crate::test_support::rerun(test, [(CHILD, "1")]).unwrap();
        let said = String::from_utf8(child.stderr).unwrap();
        assert!(said.contains("the pack stages it in"), "{said}");
        assert_eq!(named(&said, "late-fill"), 1, "{said}");
        // The report has it.
        assert_eq!(named(&said, "second-stage"), 0, "{said}");
    }

    // Another user replaces a directory that the copy made, before its files are there.
    #[test]
    fn a_directory_changed_during_the_copy_is_not_filled() {
        // `usr` is the last entry of the root, so `etc` is there and still empty. The pack comes
        // here again after syft and grype.
        fn at_usr(at: &Path, change: fn(&Path, &Path)) {
            if at == Path::new("usr") {
                let base = BASE.with(|base| base.borrow().clone());
                if base.join("seen").exists() == base.join("late").exists() {
                    change(&base.join("out/etc"), &base);
                }
                std::fs::write(base.join("seen"), "").unwrap();
            }
        }
        fn link(at: &Path) {
            at_usr(at, |etc, base| {
                std::fs::rename(etc, base.join("old")).unwrap();
                symlink(base.join("victim"), etc).unwrap();
            });
        }
        // The same directory, but through a link.
        fn moved(at: &Path) {
            at_usr(at, |etc, base| {
                std::fs::rename(etc, base.join("old")).unwrap();
                symlink(base.join("old"), etc).unwrap();
            });
        }
        // The same, but the link does not leave the output directory.
        fn moved_within(at: &Path) {
            at_usr(at, |etc, _| {
                std::fs::rename(etc, etc.with_file_name("old")).unwrap();
                symlink("old", etc).unwrap();
            });
        }
        fn folder(at: &Path) {
            at_usr(at, |etc, base| {
                std::fs::rename(etc, base.join("old")).unwrap();
                std::fs::rename(base.join("victim"), etc).unwrap();
            });
        }
        fn gone(at: &Path) {
            at_usr(at, |etc, _| std::fs::remove_dir_all(etc).unwrap());
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let changes = [link as fn(&Path), moved, moved_within, folder, gone];
        let cases = changes.iter().flat_map(|c| [(*c, false), (*c, true)]);
        for ((change, late), walks) in cases.flat_map(|case| [(case, false), (case, true)]) {
            NO_OPENAT2.with(|no| no.set(walks));
            let (tmp, out, victim) = base();
            if late {
                std::fs::write(tmp.path().join("late"), "").unwrap();
            }
            BEFORE_ENTRY.with(|hook| hook.set(Some(change)));
            let result = pack_into(id, &out);
            BEFORE_ENTRY.with(|hook| hook.set(None));
            // `old` holds the files if they were there before the change.
            for dir in [victim, tmp.path().join("old"), out.join("etc")] {
                let is_old = dir.canonicalize().is_ok_and(|dir| dir.ends_with("old"));
                if dir.exists() && !(late && is_old) {
                    assert!(names(&dir).is_empty(), "{} was filled", dir.display());
                }
            }
            let err = format!("{:#}", result.expect_err("a changed directory"));
            assert!(err.contains("something else changed"), "{err}");
            assert!(out.join(staged_at(id)).is_file(), "the rest is not there");
        }
        NO_OPENAT2.with(|no| no.set(false));
    }

    #[test]
    fn the_place_of_a_tree_is_no_private_directory() {
        let temp = std::path::absolute(temp_dir()).unwrap();
        let in_temp = |at: &str| temp.join(at).display().to_string();
        for (tree, place) in [
            (in_temp(".tmpAb/rootfs"), in_temp("")),
            (in_temp(".tmpAb/.tmpCd/rootfs"), in_temp("")),
            ("/srv/out/.tmpAb/.tmpCd/rootfs".into(), "/srv/out".into()),
            ("/srv/out".into(), "/srv/out".into()),
        ] {
            let shown = shown_place(Path::new(&tree));
            assert_eq!(Path::new(&shown), Path::new(&place), "{tree}");
        }
    }

    // TASK-1119: the calls grow with the depth of a tree, not with its square.
    #[test]
    fn a_deep_tree_takes_a_few_opens_for_each_directory() {
        const DEPTH: usize = 200;
        let deep = PathBuf::from("d/".repeat(DEPTH));
        for walks in [false, true] {
            let (tmp, out, _) = base();
            let staged = tmp.path().join("staged");
            std::fs::create_dir_all(staged.join(&deep)).unwrap();
            symlink("gone", staged.join(&deep).join("link")).unwrap();
            let output = Output::open(&out).unwrap();
            if !walks {
                let answers = output.open_at_once(Path::new("")).ok();
                required!(answers, "openat2 is missing or blocked");
            }
            NO_OPENAT2.with(|no| no.set(walks));
            OPENS.with(|n| n.set(0));
            output.copy(&staged, false, None).unwrap();
            assert_eq!(output.fill(&staged, false).unwrap(), [""; 0]);
            let link = std::fs::read_link(out.join(&deep).join("link"));
            assert_eq!(link.unwrap(), Path::new("gone"));
            assert!(output.clear().unwrap());
            NO_OPENAT2.with(|no| no.set(false));
            assert_eq!(names(&out), [""; 0]);
            let opens = OPENS.with(Cell::get);
            assert_eq!(opens < 10 * DEPTH, !walks, "{opens} opens");
        }
    }

    // The time between the two is that of syft and grype.
    #[test]
    fn what_the_pack_made_before_the_copy_is_known_again() {
        let (tmp, out, victim) = base();
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(staged.join("dir/sub")).unwrap();
        std::fs::write(staged.join("dir/file"), "ours").unwrap();
        symlink("dir", staged.join("link")).unwrap();
        let output = Output::open(&out).unwrap();

        output.copy(&staged, false, None).unwrap();
        assert_eq!(names(&out), ["dir", "link"]);
        std::fs::write(out.join("link/cache"), "").unwrap();
        assert!(output.clear().unwrap());
        assert_eq!(names(&out), ["dir"]);
        assert_eq!(names(&out.join("dir")), ["cache"]);

        std::fs::remove_dir_all(out.join("dir")).unwrap();
        output.copy(&staged, false, None).unwrap();
        std::fs::rename(out.join("link"), tmp.path().join("old")).unwrap();
        symlink(&victim, out.join("link")).unwrap();
        let err = output.fill(&staged, false).unwrap_err().to_string();
        assert!(err.contains("out/link while"), "{err}");
        assert_eq!(std::fs::read(out.join("dir/file")).unwrap(), b"ours");

        // Only what the pack made goes away.
        let (tmp, out, victim) = base();
        let output = Output::open(&out).unwrap();
        output.copy(&staged, false, None).unwrap();
        std::fs::rename(out.join("link"), tmp.path().join("old")).unwrap();
        symlink(&victim, out.join("link")).unwrap();
        assert!(output.clear().unwrap());
        assert_eq!(names(&out), ["link"]);
    }

    // A link at the name of a file, planted just before the copy opens it.
    #[test]
    fn a_link_at_the_name_of_a_file_is_not_written_through() {
        fn plant(at: &Path) {
            if at == Path::new("top") || at == Path::new("sub/file") {
                let base = BASE.with(|base| base.borrow().clone());
                let target = base.join("victim").join(at.file_name().unwrap());
                symlink(target, base.join("out").join(at)).unwrap();
            }
        }
        let (tmp, out, victim) = base();
        let staged = tmp.path().join("staged");
        std::fs::create_dir_all(staged.join("sub")).unwrap();
        for file in ["top", "sub/file"] {
            std::fs::write(staged.join(file), "ours").unwrap();
        }
        BEFORE_ENTRY.with(|hook| hook.set(Some(plant)));
        let result = Output::open(&out).unwrap().fill(&staged, false);
        BEFORE_ENTRY.with(|hook| hook.set(None));
        assert!(names(&victim).is_empty(), "{:?}", names(&victim));
        let err = result.unwrap_err().to_string();
        assert!(err.contains("out/top while"), "{err}");
        assert!(out.join("sub/file").is_symlink());
    }

    // A hard link goes only to the file that the copy made, not to one that took its place.
    #[test]
    fn a_second_name_is_not_linked_to_a_file_of_another_user() {
        fn replace(at: &Path) {
            if at == Path::new("two") {
                let base = BASE.with(|base| base.borrow().clone());
                std::fs::rename(base.join("out/one"), base.join("old")).unwrap();
                std::fs::write(base.join("out/one"), "theirs").unwrap();
            }
        }
        let (tmp, out, _) = base();
        let staged = tmp.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("one"), "ours").unwrap();
        std::fs::hard_link(staged.join("one"), staged.join("two")).unwrap();
        BEFORE_ENTRY.with(|hook| hook.set(Some(replace)));
        let result = Output::open(&out).unwrap().fill(&staged, false);
        BEFORE_ENTRY.with(|hook| hook.set(None));
        result.unwrap();
        assert_eq!(std::fs::read(out.join("two")).unwrap(), b"ours");
    }

    #[test]
    fn a_fifo_in_the_tree_is_an_error_and_no_wait() {
        let (tmp, out, _) = base();
        let staged = tmp.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        let mode = Mode::RUSR | Mode::WUSR;
        rustix::fs::mknodat(
            rustix::fs::CWD,
            staged.join("pipe"),
            FileType::Fifo,
            mode,
            0,
        )
        .unwrap();
        let err = Output::open(&out)
            .unwrap()
            .fill(&staged, false)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("out/pipe: it is not"),
            "{err:#}"
        );
    }

    // The tree inherits from the output directory as if it was staged there.
    #[test]
    fn the_tree_inherits_a_setgid_bit() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, _) = base();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o2775)).unwrap();
        pack_into(id, &out).unwrap();
        let all = listing(&out);
        let dirs = all
            .iter()
            .filter(|(_, mode, _)| mode & 0o170_000 == 0o040_000);
        let plain: Vec<_> = dirs.filter(|(_, mode, _)| mode & 0o2000 == 0).collect();
        assert!(all.len() > 5 && plain.is_empty(), "{plain:?}");
    }

    // docs/usage.md: a pack that fails after it starts to stage leaves the partial tree.
    #[test]
    fn a_failed_pack_leaves_the_partial_tree() {
        let id = required!(glibc_id(), NO_GLIBC_ID);
        let (_tmp, out, _) = base();
        let opts = PackOptions {
            deny: vec!["libc.so.6".into()],
            ..PackOptions::default()
        };
        let err = pack(id, &opts, Sink::Rootfs(out.clone())).unwrap_err();
        assert!(err.to_string().contains("denied library"), "{err:#}");
        assert!(out.join("etc/passwd").is_file());
    }
}
