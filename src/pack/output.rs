//! `--no-build --output DIR`: the check of DIR, the copy of the staged tree into it and the paths
//! in the SBOM (TASK-396, decision-139). The pack stages in a private folder, because another user
//! who can write to DIR could swap an entry there and lead a later write out of it. The copy goes
//! from descriptor to descriptor, follows no link and replaces nothing.

use super::SbomRequest;
use crate::display::printable;
use crate::{stager, supplychain};
use anyhow::{bail, Context, Result};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use std::collections::HashMap;
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// The output directory, held open, so a path swapped later leads the copy nowhere else.
pub(super) struct Output<'a> {
    pub(super) path: &'a Path,
    dir: OwnedFd,
}

// Device and inode number.
type FileId = (u64, u64);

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
        if !names_in(&dir).map_err(unread)?.is_empty() {
            bail!("the output directory {shown} is not empty. Empty or remove it, or choose another directory");
        }
        Ok(Self { path, dir })
    }

    /// Copy the staged tree at `rootfs` into the directory. An entry that is there already is an
    /// error, after the rest is copied.
    pub(super) fn fill(&self, rootfs: &Path) -> Result<()> {
        let mut copy = Copy {
            out: self,
            clash: None,
            linked: HashMap::new(),
        };
        copy.tree(rootfs)?;
        if let Some(clash) = copy.clash {
            bail!(
                "something else changed {} while the pack ran. Choose an output directory that \
                 nothing else writes to",
                printable(&self.path.join(clash))
            );
        }
        Ok(())
    }

    /// `err` with a file of `rootfs` named in the output directory, where the partial tree goes.
    pub(super) fn named(&self, err: anyhow::Error, rootfs: &Path) -> anyhow::Error {
        let said = format!("{err:#}");
        // From an error of our own or a tool's text.
        let full = ["No space left on device", "Disk quota exceeded"];
        let staged = rootfs.to_string_lossy();
        if said.contains(&*staged) && full.iter().any(|text| said.contains(text)) {
            let temp = std::env::temp_dir();
            return err.context(format!(
                "cannot stage the rootfs, which needs room in {} (set TMPDIR to use another \
                 directory)",
                printable(&temp)
            ));
        }
        let named = said.replace(&*staged, &printable(self.path));
        if crate::error::is_usage(&err) || named == said {
            return err;
        }
        anyhow::anyhow!(named)
    }

    /// The image path of `file` when it lies in the output directory by any spelling, else `None`.
    /// The directory is still empty when this runs, so below it there is no link to follow.
    pub(super) fn image_path(&self, file: &Path) -> Option<PathBuf> {
        let file = std::path::absolute(file).ok()?;
        let out = std::path::absolute(self.path).ok()?;
        let held = file_id(&rustix::fs::fstat(&self.dir).ok()?);
        let is_out = |dir: &&Path| {
            **dir == *out || rustix::fs::stat(*dir).is_ok_and(|stat| file_id(&stat) == held)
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

    /// Write the SBOM of `rootfs` with the names that it has in the output directory.
    pub(super) fn sbom(
        &self,
        rootfs: &Path,
        req: &SbomRequest,
        source: Option<(&str, Option<&str>)>,
    ) -> Result<()> {
        let name = self.path.to_string_lossy();
        let source = source.or(Some((&name, None)));
        let image_path = self.image_path(&req.path);
        let meta = std::fs::metadata(&req.path);
        // `/dev/stdout` is another stream for syft, whose output scratchsmith captures.
        if meta.as_ref().is_ok_and(is_own_stream) {
            return supplychain::generate_sbom(rootfs, req.format, &req.path, source);
        }
        // What a pipe gets cannot be changed after it.
        let private = image_path.is_some() || meta.is_ok_and(|m| !m.is_file());
        let file = if private {
            rootfs.with_file_name("sbom.json")
        } else {
            req.path.clone()
        };
        supplychain::generate_sbom(rootfs, req.format, &file, source)?;
        let writing = || format!("writing the SBOM {}", printable(&req.path));
        let sbom = std::fs::read_to_string(&file).with_context(writing)?;
        let sbom = self.named_in_sbom(sbom, rootfs);
        match image_path {
            Some(image) => stager::write_into(rootfs, &image, sbom.as_bytes()),
            None => std::fs::write(&req.path, sbom).with_context(writing),
        }
    }

    // `sbom` with the file paths in the output directory. The id of its subject, which syft makes
    // from the path of the private folder, becomes one that each run gives again.
    fn named_in_sbom(&self, sbom: String, rootfs: &Path) -> String {
        use sha2::Digest;
        // The text inside a JSON string.
        let quoted = |path: &Path| {
            let json = serde_json::Value::from(path.to_string_lossy()).to_string();
            json[1..json.len() - 1].to_string()
        };
        let mut said = sbom;
        if let (Ok(from), Ok(to)) = (
            std::fs::canonicalize(rootfs),
            std::fs::canonicalize(self.path),
        ) {
            said = said.replace(&quoted(&from), &quoted(&to));
        }
        let json: serde_json::Value = serde_json::from_str(&said).unwrap_or_default();
        match json["metadata"]["component"]["bom-ref"].as_str() {
            Some(id) if !id.is_empty() => {
                let name = self.path.as_os_str().as_bytes();
                let stable = crate::image::hex(sha2::Sha256::digest(name));
                said.replace(&format!("\"{id}\""), &format!("\"{}\"", &stable[..16]))
            }
            _ => said,
        }
    }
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

struct Copy<'a> {
    out: &'a Output<'a>,
    /// The first path that something else made or replaced.
    clash: Option<PathBuf>,
    /// The first copy of each staged file that has more than one name, with its own id.
    linked: HashMap<FileId, (PathBuf, FileId)>,
}

impl Copy<'_> {
    // Each directory is opened again when its turn comes, so a deep tree holds few descriptors.
    fn tree(&mut self, rootfs: &Path) -> Result<()> {
        let writing = |at: &Path| format!("writing {}", printable(&self.out.path.join(at)));
        let root = file_id(&rustix::fs::fstat(&self.out.dir)?);
        let mut todo = vec![(PathBuf::new(), root, Mode::empty())];
        while let Some((at, id, mode)) = todo.pop() {
            let staged = rootfs.join(&at);
            let from = open_dir(rustix::fs::CWD, &staged, OFlags::NOFOLLOW)
                .map_err(std::io::Error::from)
                .with_context(|| format!("reading {}", printable(&staged)))?;
            #[cfg(test)]
            if let Some(run) = tests::BEFORE_FILL.with(std::cell::Cell::get) {
                run(&at);
            }
            // `None` when a link or another directory took its place since it was made.
            let to = self.reopen(&at).ok();
            let to = to.filter(|to| rustix::fs::fstat(to).is_ok_and(|stat| file_id(&stat) == id));
            let Some(to) = to else {
                self.clash.get_or_insert(at);
                continue;
            };
            // It can also take its place before the copy knows the id. One that is empty does no
            // harm, and one that holds something is not from this pack.
            if at.parent().is_some() && !names_in(&to)?.is_empty() {
                self.clash.get_or_insert(at);
                continue;
            }
            for name in names_in(&from)? {
                let at = at.join(OsStr::from_bytes(name.to_bytes()));
                match self.entry(&from, &to, &name, &at) {
                    Ok(made) => todo.extend(made.map(|(id, mode)| (at, id, mode))),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        self.clash.get_or_insert(at);
                    }
                    Err(e) => return Err(e).with_context(|| writing(&at)),
                }
            }
            // `--tmp` sets the mode of /tmp itself.
            if mode.contains(Mode::SVTX) {
                rustix::fs::fchmod(&to, mode)
                    .map_err(std::io::Error::from)
                    .with_context(|| writing(&at))?;
            }
        }
        Ok(())
    }

    // The directory at `at` in the output directory, through no link.
    fn reopen(&self, at: &Path) -> std::io::Result<OwnedFd> {
        let mut dir = open_dir(&self.out.dir, c".", OFlags::empty())?;
        for part in at {
            dir = open_dir(&dir, part, OFlags::NOFOLLOW)?;
        }
        Ok(dir)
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
        let stat = rustix::fs::statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let mode = Mode::from_raw_mode(stat.st_mode);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                rustix::fs::mkdirat(to, name, Mode::RWXU | Mode::RWXG | Mode::RWXO)?;
                let new = open_dir(to, name, OFlags::NOFOLLOW)?;
                return Ok(Some((file_id(&rustix::fs::fstat(&new)?), mode)));
            }
            FileType::Symlink => {
                let value = rustix::fs::readlinkat(from, name, Vec::new())?;
                rustix::fs::symlinkat(&value, to, name)?;
            }
            _ => {
                if stat.st_nlink > 1 && self.link(file_id(&stat), to, name)? {
                    return Ok(None);
                }
                let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let from = File::from(rustix::fs::openat(from, name, flags, Mode::empty())?);
                // EXCL also refuses a link at the name.
                let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                let new = rustix::fs::openat(to, name, flags, Mode::RUSR | Mode::WUSR)?;
                let mut new = File::from(new);
                std::io::copy(&mut &from, &mut new)?;
                rustix::fs::fchmod(&new, mode)?;
                if stat.st_nlink > 1 {
                    let id = file_id(&rustix::fs::fstat(&new)?);
                    self.linked.insert(file_id(&stat), (at.to_path_buf(), id));
                }
            }
        }
        Ok(None)
    }

    // Hard-link `name` to the first copy of the same file. The link goes to the inode that this
    // copy made, whatever is at its path now. `false` when there is none, or it cannot be linked:
    // then the entry is one more copy.
    fn link(&self, staged: FileId, to: &OwnedFd, name: &CStr) -> std::io::Result<bool> {
        let Some((first, id)) = self.linked.get(&staged) else {
            return Ok(false);
        };
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let Ok(held) = rustix::fs::openat(&self.out.dir, first, flags, Mode::empty()) else {
            return Ok(false);
        };
        if rustix::fs::fstat(&held).map(|stat| file_id(&stat)) != Ok(*id) {
            return Ok(false);
        }
        let path = format!("/proc/self/fd/{}", held.as_raw_fd());
        let follow = AtFlags::SYMLINK_FOLLOW;
        match rustix::fs::linkat(rustix::fs::CWD, &path, to, name, follow) {
            Err(Errno::EXIST) => Err(Errno::EXIST.into()),
            linked => Ok(linked.is_ok()),
        }
    }
}

// Standard output or standard error of this process.
fn is_own_stream(meta: &std::fs::Metadata) -> bool {
    let is = |fd: rustix::io::Result<rustix::fs::Stat>| {
        fd.is_ok_and(|stat| file_id(&stat) == (meta.dev(), meta.ino()))
    };
    is(rustix::fs::fstat(rustix::stdio::stdout())) || is(rustix::fs::fstat(rustix::stdio::stderr()))
}

fn file_id(stat: &rustix::fs::Stat) -> FileId {
    (stat.st_dev, stat.st_ino)
}

fn open_dir(
    at: impl std::os::fd::AsFd,
    name: impl rustix::path::Arg,
    more: OFlags,
) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | more;
    rustix::fs::openat(at, name, flags, Mode::empty())
}

// The names in `dir`, sorted.
fn names_in(dir: &OwnedFd) -> rustix::io::Result<Vec<std::ffi::CString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let name = entry?.file_name().to_owned();
        if ![&b"."[..], b".."].contains(&name.to_bytes()) {
            names.push(name);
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
    use super::super::tests::{glibc_id, AFTER_COPY, AFTER_READ, NO_GLIBC_ID};
    use super::super::{pack, PackOptions, Sink};
    use super::*;
    use crate::test_support::required;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::{symlink, PermissionsExt};

    thread_local! {
        /// The directory that holds `out` and `victim`, for a hook.
        static BASE: RefCell<PathBuf> = const { RefCell::new(PathBuf::new()) };
        /// Runs with the path of each directory in the tree before it is filled.
        pub(super) static BEFORE_FILL: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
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

    // What the pack does not make itself: a second name of one file, an empty directory and a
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
        Output::open(&out).unwrap().fill(&staged).unwrap();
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
        let tmp = tempfile::tempdir().unwrap();
        let output = Output::open(tmp.path()).unwrap();
        let sbom = |id: &str| {
            let json = format!(
                r#"{{"metadata":{{"component":{{"bom-ref":"{id}"}}}},"dependencies":[{{"ref":"{id}"}}]}}"#
            );
            output.named_in_sbom(json, Path::new("/tmp/.x/rootfs"))
        };
        assert_eq!(sbom("0a1b"), sbom("2c3d"));
        assert!(!sbom("0a1b").contains("0a1b"), "{}", sbom("0a1b"));
        assert_eq!(output.named_in_sbom("SPDX".into(), Path::new("/x")), "SPDX");
    }

    #[test]
    fn a_full_temporary_directory_is_named_with_the_way_out() {
        let tmp = tempfile::tempdir().unwrap();
        let output = Output::open(tmp.path()).unwrap();
        let full = |at: &str| {
            let err = std::io::Error::from(Errno::NOSPC);
            let err = anyhow::Error::from(err).context(format!("writing {at}"));
            format!("{:#}", output.named(err, Path::new("/tmp/.x/rootfs")))
        };
        assert!(full("/tmp/.x/rootfs/etc").contains("set TMPDIR"));
        assert!(!full("/elsewhere/sbom.json").contains("set TMPDIR"));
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
            err.contains("something else changed") && err.contains("out/etc while"),
            "{err}"
        );
        assert_eq!(std::fs::read_link(out.join("etc")).unwrap(), victim);
        // The rest of the tree is there to look at.
        assert_eq!(names(&out), ["etc", "lib64", "usr"]);
        assert!(names(&victim).is_empty(), "{:?}", names(&victim));
    }

    // The other user replaces a directory that the copy made, before its files are there.
    #[test]
    fn a_directory_replaced_during_the_copy_is_not_filled() {
        fn replace_etc(at: &Path, put: fn(&Path, &Path)) {
            if at == Path::new("etc") {
                let base = BASE.with(|base| base.borrow().clone());
                let etc = base.join("out/etc");
                std::fs::rename(&etc, base.join("old")).unwrap();
                put(&base.join("victim"), &etc);
            }
        }
        fn link(at: &Path) {
            replace_etc(at, |victim, etc| symlink(victim, etc).unwrap());
        }
        fn folder(at: &Path) {
            replace_etc(at, |victim, etc| std::fs::rename(victim, etc).unwrap());
        }
        // As a full folder that came before the copy knew the id.
        fn fill(at: &Path) {
            if at == Path::new("etc") {
                let etc = BASE.with(|base| base.borrow().join("out/etc"));
                std::fs::write(etc.join("theirs"), "").unwrap();
            }
        }
        let id = required!(glibc_id(), NO_GLIBC_ID);
        for (change, etc) in [
            (link as fn(&Path), &[][..]),
            (folder, &[]),
            (fill, &["theirs"]),
        ] {
            let (_tmp, out, _) = base();
            BEFORE_FILL.with(|hook| hook.set(Some(change)));
            let result = pack_into(id, &out);
            BEFORE_FILL.with(|hook| hook.set(None));
            assert_eq!(names(&out.join("etc")), etc, "it was filled");
            let err = format!("{:#}", result.expect_err("a replaced directory"));
            assert!(err.contains("something else changed"), "{err}");
            assert!(out.join("usr/bin/id").is_file(), "the rest is not there");
        }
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
