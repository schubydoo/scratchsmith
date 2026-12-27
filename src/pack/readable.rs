//! Read access to the whole staged tree while syft and grype run (TASK-859). A staged file keeps the
//! rwx bits of its source, and they can give its owner no read, as in 0055. Both tools then leave the
//! file out and exit 0. The tree is ours, so its owner gets the missing bits for that time.

use super::output::{names_in, open_dir, FileId};
use crate::display::printable;
use anyhow::{Context, Result};
use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// The entries that have another mode for now. A drop sets the modes back too, as after a failed tool.
pub(super) struct Readable {
    root: OwnedFd,
    /// Each by its path below `root`, a directory before what is in it, with its own mode.
    changed: Vec<(PathBuf, FileId, Mode)>,
    /// What stays unreadable, by its path in the image, with the reason.
    unread: Vec<(PathBuf, Errno)>,
}

impl Readable {
    /// Give the owner read access to each file and directory below `rootfs` that this process cannot
    /// read. The mode alone does not tell which: root reads them all.
    pub(super) fn make(rootfs: &Path) -> Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = rustix::fs::openat(rustix::fs::CWD, rootfs, flags, Mode::empty())
            .map_err(std::io::Error::from)
            .with_context(|| format!("reading {}", printable(rootfs)))?;
        let mut tree = Self {
            root,
            changed: Vec::new(),
            unread: Vec::new(),
        };
        let mut todo = vec![PathBuf::new()];
        while let Some(at) = todo.pop() {
            match tree.look(&at) {
                Ok(dirs) => todo.extend(dirs),
                // Gone or replaced since, which can happen only in the output directory itself.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
                Err(e) => tree.unread.push((Path::new("/").join(at), e)),
            }
        }
        Ok(tree)
    }

    // Make the directory `at` and the files in it readable. Returns the directories in it.
    fn look(&mut self, at: &Path) -> rustix::io::Result<Vec<PathBuf>> {
        let (up, name) = self.above(at)?;
        let open = || {
            let dir = open_dir(&up, &*name, OFlags::NOFOLLOW)?;
            // Refused without search access, which the list of names does not need.
            hold(&dir, c".").map(|_| dir)
        };
        let dir = self.readable(&up, &name, at, Mode::RUSR | Mode::XUSR, open)?;
        let mut dirs = Vec::new();
        for name in names_in(&dir)? {
            let at = at.join(OsStr::from_bytes(name.to_bytes()));
            let read = FileId::of(&dir, &*name).and_then(|id| match id.kind {
                FileType::Directory => {
                    dirs.push(at.clone());
                    Ok(())
                }
                FileType::RegularFile => {
                    // NONBLOCK: a FIFO that takes the name now does not hang the open.
                    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
                    let flags = flags | OFlags::NOCTTY | OFlags::CLOEXEC;
                    let open = || rustix::fs::openat(&dir, &*name, flags, Mode::empty());
                    self.readable(&dir, &name, &at, Mode::RUSR, open).map(drop)
                }
                _ => Ok(()),
            });
            match read {
                Ok(()) | Err(Errno::NOENT | Errno::LOOP) => {}
                Err(e) => self.unread.push((Path::new("/").join(at), e)),
            }
        }
        Ok(dirs)
    }

    // `open` for the entry `name` of `up`, again with `more` in its mode if it is refused.
    fn readable(
        &mut self,
        up: &OwnedFd,
        name: &CStr,
        at: &Path,
        more: Mode,
        open: impl Fn() -> rustix::io::Result<OwnedFd>,
    ) -> rustix::io::Result<OwnedFd> {
        match open() {
            Err(Errno::ACCESS | Errno::PERM) => {}
            opened => return opened,
        }
        let held = hold(up, name)?;
        let id = FileId::of(&held, c"")?;
        let own = Mode::from_raw_mode(rustix::fs::fstat(&held)?.st_mode);
        set_mode(&held, own | more)?;
        self.changed.push((at.to_path_buf(), id, own));
        open()
    }

    // The directory of `at`, through no link, and the name of `at` in it. The root is `.` in itself.
    fn above(&self, at: &Path) -> rustix::io::Result<(OwnedFd, CString)> {
        let mut dir = hold(&self.root, c".")?;
        let Some(name) = at.file_name() else {
            return Ok((dir, c".".into()));
        };
        for part in at.parent().into_iter().flatten() {
            let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            dir = rustix::fs::openat(&dir, part, flags, Mode::empty())?;
        }
        let name = CString::new(name.to_os_string().into_vec()).map_err(|_| Errno::INVAL)?;
        Ok((dir, name))
    }

    /// Set each mode back. An entry that something else replaced or removed stays as it is.
    pub(super) fn restore(mut self) -> Result<()> {
        self.set_back()
    }

    fn set_back(&mut self) -> Result<()> {
        let mut result = Ok(());
        // Each entry before its directory, which may give no access again.
        while let Some((at, id, mode)) = self.changed.pop() {
            let set = self.above(&at).and_then(|(up, name)| {
                let held = hold(&up, &name)?;
                if FileId::of(&held, c"")?.is(&id) {
                    set_mode(&held, mode)?;
                }
                Ok(())
            });
            match set {
                Ok(()) | Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
                Err(e) if result.is_ok() => {
                    let shown = printable(&Path::new("/").join(at));
                    result = Err(std::io::Error::from(e))
                        .with_context(|| format!("setting the mode of {shown} back"));
                }
                Err(_) => {}
            }
        }
        result
    }

    /// What the tools leave out, for a warning or the error of a gate.
    pub(super) fn warning(&self, sbom: bool, scan: bool) -> Option<String> {
        let (first, why) = self.unread.first()?;
        let more = match self.unread.len() {
            1 => String::new(),
            n => format!(" and {} more", n - 1),
        };
        let (tools, so) = match (sbom, scan) {
            (true, true) => ("syft and grype", "the SBOM and the scan do"),
            (true, false) => ("syft", "the SBOM does"),
            _ => ("grype", "the scan does"),
        };
        Some(format!(
            "cannot make {}{more} readable for {tools} ({}), so {so} not cover all files",
            printable(first),
            std::io::Error::from(*why)
        ))
    }
}

impl Drop for Readable {
    fn drop(&mut self) {
        let _ = self.set_back();
    }
}

// The entry itself, also with no access to it. Follows no link.
fn hold(dir: &OwnedFd, name: &CStr) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(dir, name, flags, Mode::empty())
}

// By the descriptor, because a chmod by name follows a link that takes the name. fchmod refuses an
// `O_PATH` descriptor. Without `/proc` the path is missing, which must not read as a file that is gone.
fn set_mode(held: &OwnedFd, mode: Mode) -> rustix::io::Result<()> {
    let path = format!("/proc/self/fd/{}", held.as_raw_fd());
    rustix::fs::chmod(path, mode).map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP => Errno::OPNOTSUPP,
        e => e,
    })
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::super::tests::{glibc_id, AFTER_COPY, NO_GLIBC_ID};
    use super::super::{pack, PackOptions, Sink};
    use super::*;
    use crate::report::PackReport;
    use crate::stager::AddFile;
    use crate::supplychain::{SbomFormat, SbomRequest, ScanRequest, Severity};
    use crate::test_support::{optional, required, rerun};
    use std::fs::{metadata, set_permissions, Permissions};
    use std::os::unix::fs::{symlink, PermissionsExt};

    const LOCK: &str = "app/package-lock.json";

    fn chmod(path: &Path, mode: u32) {
        set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn runs(tool: &str) -> Option<()> {
        let out = std::process::Command::new(tool).arg("version").output();
        out.is_ok_and(|out| out.status.success()).then_some(())
    }

    #[test]
    fn each_entry_is_readable_until_the_modes_are_set_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("rootfs");
        std::fs::create_dir_all(root.join("dir/sub")).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(root.join("listed")).unwrap();
        for file in ["dir/sub/file", "listed/file", "one", "plain"] {
            std::fs::write(root.join(file), "x").unwrap();
        }
        std::fs::write(&outside, "x").unwrap();
        std::fs::hard_link(root.join("one"), root.join("two")).unwrap();
        symlink(&outside, root.join("link")).unwrap();
        chmod(&outside, 0o055);
        chmod(&root.join("one"), 0o055);
        chmod(&root.join("plain"), 0o640);
        chmod(&root.join("dir/sub/file"), 0);
        chmod(&root.join("dir/sub"), 0o1300);
        chmod(&root.join("dir"), 0o055);
        // Its names can be read, but no file in it.
        chmod(&root.join("listed"), 0o644);
        let refused = std::fs::read(root.join("one")).is_err().then_some(());
        required!(refused, "cannot make a file unreadable (running as root?)");
        // The last way is a panic or an early return, which only drops it.
        for by_drop in [false, true] {
            let tree = Readable::make(&root).unwrap();
            assert_eq!(tree.warning(true, true), None);
            for file in ["dir/sub/file", "listed/file", "one", "two", "plain"] {
                assert_eq!(std::fs::read(root.join(file)).unwrap(), b"x", "{file}");
            }
            assert_eq!(std::fs::read_dir(root.join("dir/sub")).unwrap().count(), 1);
            assert_eq!(mode(&root.join("one")), 0o455);
            assert_eq!(mode(&root.join("plain")), 0o640);
            assert_eq!(mode(&outside), 0o055, "a link was followed");
            if by_drop {
                drop(tree);
            } else {
                tree.restore().unwrap();
            }
            assert_eq!(mode(&root.join("one")), 0o055);
            assert_eq!(mode(&root.join("dir")), 0o055);
            assert_eq!(mode(&root.join("listed")), 0o644);
            chmod(&root.join("dir"), 0o755);
            assert_eq!(mode(&root.join("dir/sub")), 0o1300);
            assert_eq!(mode(&root.join("dir/sub/file")), 0);
            chmod(&root.join("dir"), 0o055);
        }
        // For the removal of the directory.
        chmod(&root.join("listed"), 0o755);
        chmod(&root.join("dir"), 0o755);
        chmod(&root.join("dir/sub"), 0o755);
    }

    // In the output directory itself, something else can take a name while the tools run.
    #[test]
    fn a_mode_is_not_set_on_what_took_the_place_of_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, victim) = (tmp.path().join("rootfs"), tmp.path().join("victim"));
        std::fs::create_dir(&root).unwrap();
        for file in ["link", "new", "gone"] {
            std::fs::write(root.join(file), "x").unwrap();
            chmod(&root.join(file), 0o055);
        }
        std::fs::write(&victim, "x").unwrap();
        chmod(&victim, 0o600);
        let refused = std::fs::read(root.join("new")).is_err().then_some(());
        required!(refused, "cannot make a file unreadable (running as root?)");
        let tree = Readable::make(&root).unwrap();
        for file in ["link", "new"] {
            std::fs::rename(root.join(file), tmp.path().join(file)).unwrap();
        }
        std::fs::remove_file(root.join("gone")).unwrap();
        symlink(&victim, root.join("link")).unwrap();
        std::fs::write(root.join("new"), "x").unwrap();
        chmod(&root.join("new"), 0o600);
        tree.restore().unwrap();
        assert_eq!(mode(&victim), 0o600);
        assert_eq!(mode(&root.join("new")), 0o600);
    }

    // A source with this mode belongs to another user, whom a test cannot be. So the staged copy gets
    // it, by fchmod, which the filter below lets through.
    fn hide(dest: &Path) {
        let file = std::fs::File::open(dest.join(LOCK));
        let mode = Permissions::from_mode(0o055);
        file.unwrap().set_permissions(mode).unwrap();
    }

    // Pack `id` and a lock file that names one package with known vulnerabilities into `base/name`.
    fn packed(
        base: &Path,
        name: &str,
        hidden: bool,
        sbom: bool,
        scan: Option<ScanRequest>,
    ) -> Result<PackReport> {
        let lock = base.join("package-lock.json");
        let text = r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
            "node_modules/lodash":{"version":"4.17.4"}}}"#;
        std::fs::write(&lock, text).unwrap();
        // By fchmod too: chmod is fchmodat on aarch64.
        let open = std::fs::File::open(&lock).unwrap();
        open.set_permissions(Permissions::from_mode(0o755)).unwrap();
        let sbom = sbom.then(|| SbomRequest {
            path: base.join(format!("{name}.json")),
            default_path: false,
            format: SbomFormat::CyclonedxJson,
        });
        let opts = PackOptions {
            sbom,
            scan,
            add_files: vec![AddFile {
                src: lock,
                dst: Path::new("/").join(LOCK),
                bare: false,
            }],
            ..PackOptions::default()
        };
        AFTER_COPY.with(|hook| hook.set(hidden.then_some(hide as fn(&Path))));
        let result = pack(glibc_id().unwrap(), &opts, Sink::Rootfs(base.join(name)));
        AFTER_COPY.with(|hook| hook.set(None));
        result
    }

    // The names and versions in the SBOM `name`, without the paths of its files.
    fn components(base: &Path, name: &str) -> Vec<String> {
        let text = std::fs::read(base.join(format!("{name}.json"))).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&text).unwrap();
        let all = json["components"].as_array().unwrap().iter();
        let mut all: Vec<_> = all
            .map(|c| format!("{} {}", c["name"], c["version"]).replace(name, ""))
            .collect();
        all.sort();
        all
    }

    // Once in a private folder, and once in the output directory itself.
    fn in_both_places(test: &str, variable: &'static str, check: fn(&Path)) {
        if let Some(base) = std::env::var_os(variable) {
            return check(Path::new(&base));
        }
        for temp in [std::env::temp_dir(), "/no/such/directory".into()] {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().to_path_buf();
            let in_place = !temp.exists();
            let child = rerun(test, [(variable, base), ("TMPDIR", temp)]);
            let said = String::from_utf8(child.expect("the child failed").stderr).unwrap();
            let warned = said.contains("so the pack stages it in");
            assert_eq!(warned, in_place, "{said}");
            assert!(!said.contains("readable for"), "{said}");
        }
    }

    #[test]
    fn a_file_without_owner_read_is_in_the_sbom_and_keeps_its_mode() {
        required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        in_both_places(
            "pack::readable::tests::a_file_without_owner_read_is_in_the_sbom_and_keeps_its_mode",
            "SCRATCHSMITH_TEST_UNREAD_SBOM",
            |base| {
                packed(base, "open", false, true, None).unwrap();
                let report = packed(base, "hidden", true, true, None).unwrap();
                let open = components(base, "open");
                assert!(open.iter().any(|c| c.contains("lodash")), "{open:?}");
                assert_eq!(components(base, "hidden"), open);
                assert_eq!(mode(&base.join("open").join(LOCK)), 0o755);
                assert_eq!(mode(&base.join("hidden").join(LOCK)), 0o055);
                let said = report.warnings.join("\n");
                assert!(!said.contains("readable"), "{said}");
            },
        );
    }

    #[test]
    fn a_file_without_owner_read_counts_for_the_scan_gate() {
        required!(glibc_id(), NO_GLIBC_ID);
        optional!(runs("grype"), "no grype");
        in_both_places(
            "pack::readable::tests::a_file_without_owner_read_counts_for_the_scan_gate",
            "SCRATCHSMITH_TEST_UNREAD_SCAN",
            |base| {
                let scan = |name, hidden, fail_on| {
                    packed(
                        base,
                        name,
                        hidden,
                        false,
                        Some(ScanRequest {
                            fail_on,
                            ..ScanRequest::default()
                        }),
                    )
                };
                let open = scan("open", false, None).unwrap().scan.unwrap();
                assert!(open.high > 0, "{open:?}");
                assert_eq!(scan("hidden", true, None).unwrap().scan, Some(open));
                let err = scan("gated", true, Some(Severity::High)).unwrap_err();
                let err = err.to_string();
                assert!(err.contains("vulnerability scan failed"), "{err}");
                assert_eq!(mode(&base.join("gated").join(LOCK)), 0o055);
            },
        );
    }

    // Fails fchmodat, which `set_mode` calls, with `errno` in this thread and its children. fchmod, by
    // which the stage sets a mode, still works.
    fn refuse_fchmodat(errno: i32) {
        let filter = |code, jf, k| libc::sock_filter { code, jt: 0, jf, k };
        let call = u32::try_from(libc::SYS_fchmodat).unwrap();
        let errno = errno.cast_unsigned();
        let mut filter = [
            filter(0x20, 0, 0),
            filter(0x15, 1, call),
            filter(0x06, 0, libc::SECCOMP_RET_ERRNO | errno),
            filter(0x06, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog {
            len: 4,
            filter: filter.as_mut_ptr(),
        };
        let (set, mode) = (libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER);
        // SAFETY: two system calls on a filter that outlives them.
        let failed = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(set, mode, &raw const program) != 0
        };
        assert!(!failed, "{}", std::io::Error::last_os_error());
    }

    // In place, because the copy from a private folder needs that mode too and fails without it.
    #[test]
    fn a_file_that_stays_unreadable_fails_the_gate_and_else_warns() {
        const CHILD: &str = "SCRATCHSMITH_TEST_STAYS_UNREAD";
        const ERRNO: &str = "SCRATCHSMITH_TEST_STAYS_UNREAD_ERRNO";
        const LEFT_OUT: &str = "cannot make /app/package-lock.json readable for";
        required!(glibc_id(), NO_GLIBC_ID);
        required!(runs("syft"), "no syft");
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            // Without `/proc` it is ENOENT.
            let errno = std::env::var(ERRNO).unwrap().parse().unwrap();
            refuse_fchmodat(errno);
            let why = match errno {
                libc::ENOENT => "Operation not supported (os error 95)",
                _ => "Operation not permitted (os error 1)",
            };
            let report = packed(base, "sbom", true, true, None).unwrap();
            let said = report.warnings.join("\n");
            let so = "so the SBOM does not cover all files";
            let left_out = format!("{LEFT_OUT} syft ({why}), {so}");
            assert!(said.contains(&left_out), "{said}");
            let fail_on = Some(Severity::Critical);
            let err = packed(
                base,
                "gate",
                true,
                false,
                Some(ScanRequest {
                    fail_on,
                    ..ScanRequest::default()
                }),
            );
            let err = err.unwrap_err().to_string();
            let gate = "--scan-fail-on cannot pass this pack: ";
            assert!(err.starts_with(&format!("{gate}{LEFT_OUT} grype")), "{err}");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let refused = {
            let file = tmp.path().join("file");
            std::fs::write(&file, "x").unwrap();
            chmod(&file, 0o055);
            std::fs::read(&file).is_err().then_some(())
        };
        required!(refused, "cannot make a file unreadable (running as root?)");
        for errno in [libc::EPERM, libc::ENOENT] {
            let base = tmp.path().join(errno.to_string());
            std::fs::create_dir(&base).unwrap();
            let child = rerun(
                "pack::readable::tests::a_file_that_stays_unreadable_fails_the_gate_and_else_warns",
                [
                    (CHILD, base),
                    (ERRNO, errno.to_string().into()),
                    ("TMPDIR", "/no/such/directory".into()),
                ],
            );
            // TASK-905: the pack that goes on names 3.0, and only on standard error.
            let child = child.unwrap();
            let [out, err] = [child.stdout, child.stderr].map(|b| String::from_utf8(b).unwrap());
            let start = format!("warning: {LEFT_OUT} syft (");
            let named: Vec<_> = err.lines().filter(|l| l.contains(LEFT_OUT)).collect();
            assert!(named.len() == 1 && named[0].starts_with(&start), "{err}");
            let notice =
                "This is deprecated, and 3.0 will fail the pack. Give the owner read access";
            assert!(named[0].contains(notice), "{err}");
            assert!(!out.contains("3.0"), "{out}");
        }
    }

    #[test]
    fn a_failed_tool_leaves_the_mode_as_it_was() {
        const CHILD: &str = "SCRATCHSMITH_TEST_UNREAD_FAILED_TOOL";
        required!(glibc_id(), NO_GLIBC_ID);
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            let err = packed(base, "out", true, true, None).unwrap_err();
            assert!(err.to_string().contains("syft failed"), "{err}");
            assert_eq!(std::fs::read(base.join("seen")).unwrap(), b"read\n");
            assert_eq!(mode(&base.join("out").join(LOCK)), 0o055);
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let script = format!(
            "#!/bin/sh\ncat '{0}/out/{LOCK}' > /dev/null && echo read > '{0}/seen'\nexit 1\n",
            base.display()
        );
        crate::test_support::write_program(&base.join("syft"), script);
        let mut path = base.as_os_str().to_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        rerun(
            "pack::readable::tests::a_failed_tool_leaves_the_mode_as_it_was",
            [
                (CHILD, base.as_os_str().to_os_string()),
                ("PATH", path),
                ("TMPDIR", "/no/such/directory".into()),
            ],
        )
        .unwrap();
    }
}
