//! `private_tempdir`, the owner-only temporary directory (the fix for TASK-327, 359 and 377).
//! Its own module so the fix is in one place to audit, and so `rpm`, `fetch`, `pack`, `packages`,
//! `image`, `registry` and `supplychain` need not depend on `stager` for it. The removal of a deep
//! tree is `remove_deep` in `src/unpack/walk.rs`.

use std::path::{Path, PathBuf};

/// A temporary directory that a drop removes, however deep the tree in it is. `tempfile::TempDir`
/// removes with `std::fs::remove_dir_all`, which holds a directory open per level. So under the usual
/// limit of 1024 open files, a tree with more levels stayed behind.
#[derive(Debug)]
pub(crate) struct PrivateDir(PathBuf);

impl PrivateDir {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// Remove the directory now, for the error that a drop would not give.
    pub(crate) fn close(mut self) -> std::io::Result<()> {
        let dir = std::mem::take(&mut self.0);
        remove(&dir)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // `close` leaves an empty path.
        if !self.0.as_os_str().is_empty() {
            let _ = remove(&self.0);
        }
    }
}

/// Remove `dir` and all in it, as a drop of its [`PrivateDir`] does.
pub(crate) fn remove(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error()) => {
            crate::unpack::remove_deep(dir).map_err(|e| std::io::Error::other(format!("{e:#}")))
        }
        done => done,
    }
}

/// A temporary directory only its owner can enter, whatever the umask. `tempfile` gives a
/// directory no mode of its own, so under the usual 022 umask it is 0755, and every local user
/// could read what is staged there (or, under 000, replace it) until the pack finishes.
pub(crate) fn private_tempdir(prefix: &str) -> std::io::Result<PrivateDir> {
    private_tempdir_in(&std::env::temp_dir(), prefix)
}

/// As [`private_tempdir`], in `dir`. Another user who can rename entries in `dir` can put a
/// directory of their own in its place, so that is for the caller to rule out.
// The one sanctioned tempdir call: it sets 0700 itself.
#[allow(clippy::disallowed_methods)]
pub(crate) fn private_tempdir_in(dir: &Path, prefix: &str) -> std::io::Result<PrivateDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix(prefix)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)
        .map(|dir| PrivateDir(dir.keep()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn private_tempdir_is_owner_only_whatever_the_umask() {
        // TASK-327, 359, 377: a bare `tempfile::tempdir()` takes the umask, 0755 under 022.
        use std::os::unix::fs::PermissionsExt;
        let dir = private_tempdir("scratchsmith-test-").unwrap();
        let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("scratchsmith-test-"), "{name}");
    }

    // TASK-992: `remove_dir_all` needs an open directory per level. What a link in the tree leads to
    // stays.
    #[test]
    fn a_tree_deeper_than_the_limit_of_open_files_is_removed() {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        const NAME: &str = "tempdir::tests::a_tree_deeper_than_the_limit_of_open_files_is_removed";
        // The limit is for the whole process, so in one of its own.
        if std::env::var_os("SCRATCHSMITH_TEST_FEW_FILES").is_none() {
            crate::test_support::rerun(NAME, [("SCRATCHSMITH_TEST_FEW_FILES", "1")])
                .unwrap_or_else(|out| panic!("{out:?}"));
            return;
        }
        let outside = private_tempdir(".tmp").unwrap();
        fs::write(outside.path().join("keep"), "x").unwrap();
        let limit = getrlimit(Resource::Nofile);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(64),
                ..limit
            },
        )
        .unwrap();
        for how in ["drop", "close", "drop at signal"] {
            let make = || private_tempdir_in(outside.path(), ".tmp");
            let (mut dir, mut at_signal) = (None, None);
            let path = if how == "drop at signal" {
                let held = at_signal.insert(crate::proc::DirAtSignal::new(make).unwrap());
                held.path().to_path_buf()
            } else {
                dir.insert(make().unwrap()).path().to_path_buf()
            };
            let deep = path.join("d/".repeat(200));
            fs::create_dir_all(&deep).unwrap();
            fs::write(deep.join("f"), "x").unwrap();
            std::os::unix::fs::symlink(outside.path(), deep.join("link")).unwrap();
            let e = fs::remove_dir_all(&path).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(24), "the tree is not too deep: {e}");
            match dir {
                Some(dir) if how == "close" => dir.close().unwrap(),
                dir => drop((dir, at_signal)),
            }
            assert!(!path.exists(), "{how}");
            assert!(outside.path().join("keep").exists());
        }
    }
}
