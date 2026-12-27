//! Landlock confinement of a child process: which files it can read, which it can write, and no
//! connection out over plain TCP. Landlock version 4, which this uses, has no rule for `listen`,
//! Multipath TCP, UDP or Unix sockets, and a kernel without "landlock: Fix TCP Fast Open
//! connection bypass" lets `MSG_FASTOPEN` connect. For `pack go --cgo-confine`, whose C compiler
//! runs on code from other people's modules, and for `pack --packages-confine`, whose package tools
//! read the database of a `--sysroot` root (`packages::tool`). `libc` has the numbers of these system
//! calls but no wrappers for them.

use crate::error::UsageError;
use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

// From linux/landlock.h.
const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

const READ: u64 = FS_READ_FILE | FS_READ_DIR;
const WRITE: u64 = READ
    | FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;
// No rule grants the four that only `HANDLED` names, so they are denied everywhere: root could
// make a device file and read the disk through it. Execution is not handled, because it needs
// the right to read the file too.
const HANDLED: u64 = WRITE | FS_MAKE_CHAR | FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_BLOCK;
// The rights that a rule on a file, not a directory, can hold.
const ON_A_FILE: u64 = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE;

// The first Landlock version with every right above: TCP came last, in Linux 6.7.
pub(crate) const NEEDED_VERSION: u8 = 4;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A folder of `--cgo-confine-read`. It stays open from its check to its rule, so a swap of the
/// path in between cannot widen the access.
#[derive(Debug)]
pub struct Folder {
    dir: File,
    path: PathBuf,
}

impl Folder {
    /// Open the folder at `path`, unless it would give the build almost every file. `home` is the
    /// value of `HOME`.
    pub(crate) fn open(path: &Path, home: Option<&OsStr>) -> Result<Self> {
        const OPTION: &str = "--cgo-confine-read (or `cgo-confine-read` in [fetch])";
        let shown = crate::display::printable(path);
        let dir = open(path, libc::O_DIRECTORY)
            .map_err(|e| UsageError(format!("{OPTION} cannot open the folder {shown}: {e}")))?;
        if let Some(why) = refused(&dir, home)? {
            bail!(UsageError(format!(
                "{OPTION} cannot allow {shown}: {why}. Name the smallest folder that holds the \
                 compiler, header or library. The option repeats"
            )));
        }
        let path = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .with_context(|| format!("reading where {shown} leads (is /proc mounted?)"))?;
        Ok(Self { dir, path })
    }

    /// Its real path when it was opened.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

// Why a confined build may not read `dir`, or `None`. A folder is told by its inode, because a rule
// on it allows the same files by every path, also through a link or a bind mount.
fn refused(dir: &File, home: Option<&OsStr>) -> Result<Option<String>> {
    let meta = dir.metadata()?;
    let is = |other: &std::fs::Metadata| (other.dev(), other.ino()) == (meta.dev(), meta.ino());
    let is_at = |path: &Path| std::fs::metadata(path).is_ok_and(|other| is(&other));
    let why = if is(&std::fs::metadata("/")?) {
        "it is the root folder, so the build could read every file"
    } else if rustix::fs::fstatfs(dir)?.f_type == rustix::fs::PROC_SUPER_MAGIC {
        "it is in /proc, where the build could read about your other processes"
    } else if is_at(Path::new("/dev")) {
        "it is /dev, where the build could read disks and terminals"
    } else if meta.nlink() == 0 {
        "it is deleted"
    } else {
        // No usable HOME, no check: a guess could refuse a folder that is no home.
        let home = home.map(Path::new).filter(|home| home.is_absolute());
        let real = home.and_then(|home| home.canonicalize().ok());
        let real = real.filter(|real| real.is_dir());
        return Ok(home.zip(real).and_then(|(home, real)| {
            real.ancestors().any(is_at).then(|| {
                format!(
                    "it is your home folder or one above it (HOME is {}), and you can only name a \
                     folder below your home",
                    crate::display::printable(home)
                )
            })
        }));
    };
    Ok(Some(why.into()))
}

/// Fail unless this kernel can give the whole confinement.
pub(crate) fn check() -> Result<()> {
    check_version(version())
}

fn version() -> std::io::Result<libc::c_long> {
    // SAFETY: with a null attribute, a size of 0 and this flag, the call only returns a number.
    checked(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0_usize,
            CREATE_RULESET_VERSION,
        )
    })
}

fn check_version(version: std::io::Result<libc::c_long>) -> Result<()> {
    let Some(found) = too_old(version) else {
        return Ok(());
    };
    bail!(
        "--cgo-confine (or `cgo-confine = true` in [fetch]) needs Landlock version \
         {NEEDED_VERSION}, from Linux 6.7, and {found}. Nothing was built. Without that option, \
         build only code you trust, or build where no secrets are"
    )
}

// What this kernel has in place of `NEEDED_VERSION`, or `None` if it has that.
fn too_old(version: std::io::Result<libc::c_long>) -> Option<String> {
    match version {
        Ok(version) if version >= NEEDED_VERSION.into() => None,
        Ok(version) => Some(format!("this kernel has version {version}")),
        Err(e) => Some(format!("this kernel or container offers none: {e}")),
    }
}

/// Fail with the reason if [`confine`] cannot work here. A thread that then ends takes the whole
/// confinement on itself, because a container can refuse any one of its system calls.
pub(crate) fn probe() -> Result<()> {
    if let Some(found) = too_old(version()) {
        bail!("it needs Landlock version {NEEDED_VERSION}, from Linux 6.7, and {found}");
    }
    let ruleset = rules(&[Path::new("/")], &[], &[Path::new("/dev/null")])?;
    // The open files belong to every thread, so this names none of them.
    let confined = std::thread::Builder::new()
        .spawn(move || restrict(&ruleset, libc::c_uint::MAX))
        .context("starting a thread")?
        .join();
    confined
        .unwrap_or_else(|_| Err(std::io::Error::other("the check panicked")))
        .context("this kernel or container refuses the Landlock rules")
}

/// Confine `command`'s child, and all that it starts, to these paths and what is under them: it
/// can read `read` and `folders`, and read and write `write`. It cannot connect out over plain
/// TCP, and gets no open file but its standard streams. It can read what a pipe or a memfd there
/// holds, so give it streams of its own (`proc::Output::Step`). A path that does not exist gets no
/// rule.
pub(crate) fn confine(
    command: &mut Command,
    read: &[&Path],
    folders: &[Folder],
    write: &[&Path],
) -> Result<()> {
    let ruleset = rules(read, folders, write)?;
    // SAFETY: the closure runs in the child between fork and exec, and `restrict` makes only system
    // calls, which allocate nothing and take no lock.
    unsafe { command.pre_exec(move || restrict(&ruleset, 3)) };
    Ok(())
}

fn rules(read: &[&Path], folders: &[Folder], write: &[&Path]) -> Result<OwnedFd> {
    let attr = RulesetAttr {
        handled_access_fs: HANDLED,
        handled_access_net: NET_BIND_TCP | NET_CONNECT_TCP,
    };
    // SAFETY: `attr` is a valid landlock_ruleset_attr of the size given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0 as libc::c_uint,
        )
    };
    let fd = i32::try_from(checked(fd).context("creating the Landlock rules")?)?;
    // SAFETY: the kernel just returned this descriptor (close-on-exec), and nothing else owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    let allowing = |path: &Path| format!("allowing {}", crate::display::printable(path));
    let rules = read.iter().map(|path| (path, READ));
    for (path, access) in rules.chain(write.iter().map(|path| (path, WRITE))) {
        let file = match open(path, 0) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            opened => opened.with_context(|| allowing(path))?,
        };
        add_rule(&ruleset, &file, access).with_context(|| allowing(path))?;
    }
    for Folder { dir, path } in folders {
        add_rule(&ruleset, dir, READ).with_context(|| allowing(path))?;
    }
    Ok(ruleset)
}

// Put this thread under `ruleset`: the only one of a child before its exec, or that of `probe`. An
// exec then closes the open files from `first` on.
fn restrict(ruleset: &OwnedFd, first: libc::c_uint) -> std::io::Result<()> {
    // SAFETY: three system calls with integer arguments only.
    unsafe {
        // Landlock asks for this from a process without CAP_SYS_ADMIN.
        checked(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
        // Landlock lets a child read an inherited pipe through /proc/self/fd, so the exec
        // closes all but the standard streams.
        checked(libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ))?;
        checked(libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset.as_raw_fd(),
            0 as libc::c_uint,
        ))?;
    }
    Ok(())
}

// A handle that only names the file.
fn open(path: &Path, flags: libc::c_int) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | flags)
        .open(path)
}

fn add_rule(ruleset: &OwnedFd, file: &File, access: u64) -> Result<()> {
    let is_dir = file.metadata()?.is_dir();
    let attr = PathBeneathAttr {
        allowed_access: if is_dir { access } else { access & ON_A_FILE },
        parent_fd: file.as_raw_fd(),
    };
    // SAFETY: `attr` is a valid landlock_path_beneath_attr, and both descriptors are open.
    let added = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &raw const attr,
            0 as libc::c_uint,
        )
    };
    checked(added)?;
    Ok(())
}

fn checked(returned: libc::c_long) -> std::io::Result<libc::c_long> {
    if returned < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(returned)
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::test_support::required;
    use std::io::Write as _;

    #[test]
    fn only_a_kernel_with_every_right_passes() {
        assert!(check_version(Ok(4)).is_ok());
        assert!(check_version(Ok(7)).is_ok());
        let old = check_version(Ok(3)).unwrap_err().to_string();
        assert!(old.contains("this kernel has version 3"), "{old}");
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM] {
            let none = check_version(Err(std::io::Error::from_raw_os_error(errno)));
            let none = none.unwrap_err().to_string();
            assert!(none.contains("offers none: "), "{none}");
        }
    }

    // The check confines only its own thread.
    #[test]
    fn the_probe_leaves_this_process_free() {
        required!(check().ok(), "no Landlock with TCP rules");
        probe().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("f"), "text").unwrap();
    }

    // The exit code of a shell script run under rules that let it read the system and `ro`, and
    // write `rw`.
    fn run(script: &str, dir: &Path) -> Option<i32> {
        run_with(script, dir, &[])
    }

    fn run_with(script: &str, dir: &Path, folders: &[Folder]) -> Option<i32> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).current_dir(dir);
        let system = ["/usr", "/bin", "/lib", "/lib64", "/no/such/path"].map(Path::new);
        let (ro, rw) = (dir.join("ro"), dir.join("rw"));
        let read: Vec<&Path> = system.into_iter().chain([ro.as_path()]).collect();
        confine(&mut command, &read, folders, &[&rw, Path::new("/dev/null")]).unwrap();
        command.output().unwrap().status.code()
    }

    #[test]
    fn a_confined_child_reads_and_writes_only_what_the_rules_allow() {
        required!(check().ok(), "no Landlock with TCP rules");
        let tmp = tempfile::tempdir().unwrap();
        for dir in ["ro", "rw", "other"] {
            std::fs::create_dir(tmp.path().join(dir)).unwrap();
            std::fs::write(tmp.path().join(dir).join("f"), "text").unwrap();
        }
        for allowed in [
            "read x <ro/f; test \"$x\" = text",
            "ls ro",
            "echo new >rw/f",
            "mkdir rw/a rw/b && echo x >rw/a/f && mv rw/a/f rw/b/ && rm -r rw/a rw/b",
            "ln -s f rw/link",
            "echo x >/dev/null",
        ] {
            assert_eq!(run(allowed, tmp.path()), Some(0), "{allowed}");
        }
        for denied in [
            "cat other/f",
            "ls other",
            // The link is allowed, and the file behind it is not.
            "ln -sf ../other/f rw/out && cat rw/out",
            "cat /proc/self/environ",
            "echo new >ro/f",
            "echo new >other/f",
            "rm other/f",
            "mv other/f rw/",
            "mkdir other/a",
            "mkfifo rw/fifo",
        ] {
            assert_ne!(run(denied, tmp.path()), Some(0), "{denied}");
        }
        let kept = std::fs::read_to_string(tmp.path().join("other/f")).unwrap();
        assert_eq!(kept, "text");
    }

    // TASK-761. The rule is for the folder that was checked, not for what its path leads to later.
    #[test]
    fn an_extra_folder_can_be_read_and_run_but_not_written_even_after_a_swap() {
        required!(check().ok(), "no Landlock with TCP rules");
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for name in ["ro", "rw", "cc", "secret"] {
            std::fs::create_dir(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("f"), "text").unwrap();
        }
        crate::test_support::write_program(&dir.join("cc/tool"), "#!/bin/sh\nexit 7\n");
        std::os::unix::fs::symlink("cc", dir.join("link")).unwrap();
        let folders = [Folder::open(&dir.join("link/../link"), None).unwrap()];
        assert_eq!(folders[0].path(), dir.canonicalize().unwrap().join("cc"));
        assert_ne!(run("cat cc/f", dir), Some(0));
        assert_eq!(run_with("cat cc/f && ls cc", dir, &folders), Some(0));
        assert_eq!(run_with("cc/tool", dir, &folders), Some(7));
        for write in [
            "echo x > cc/f",
            "echo x > cc/new",
            "rm cc/f",
            "mkdir cc/d",
            "mv cc/f rw/g",
        ] {
            assert_ne!(run_with(write, dir, &folders), Some(0), "{write}");
        }

        std::fs::rename(dir.join("cc"), dir.join("moved")).unwrap();
        std::fs::rename(dir.join("secret"), dir.join("cc")).unwrap();
        assert_ne!(run_with("cat cc/f", dir, &folders), Some(0));
        assert_eq!(run_with("cat moved/f", dir, &folders), Some(0));
    }

    #[test]
    fn a_deleted_folder_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let held = File::open(&dir).unwrap();
        let path = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        assert!(Folder::open(&path, None).is_ok());
        std::fs::remove_dir(&dir).unwrap();
        let said = Folder::open(&path, None).unwrap_err();
        assert!(crate::error::is_usage(&said));
        assert!(said.to_string().contains("it is deleted"), "{said}");
    }

    #[test]
    fn a_confined_child_gets_no_inherited_pipe() {
        required!(check().ok(), "no Landlock with TCP rules");
        let read_pipe = |confined: bool| {
            let (pipe, mut writer) = std::io::pipe().unwrap();
            writer.write_all(b"text").unwrap();
            drop(writer);
            let fd = pipe.as_raw_fd();
            let mut command = Command::new("/bin/cat");
            command.arg(format!("/proc/self/fd/{fd}"));
            // SAFETY: the closure makes one system call, which clears close-on-exec in the child.
            unsafe {
                command.pre_exec(move || {
                    checked(libc::fcntl(fd, libc::F_SETFD, 0).into())?;
                    Ok(())
                });
            }
            if confined {
                let read = ["/usr", "/bin", "/lib", "/lib64"].map(Path::new);
                confine(&mut command, &read, &[], &[]).unwrap();
            }
            command.output().unwrap()
        };
        assert_eq!(read_pipe(false).stdout, b"text");
        let confined = read_pipe(true);
        assert!(!confined.status.success(), "{confined:?}");
        assert_eq!(confined.stdout, b"");
    }

    // The child half of `a_confined_child_cannot_connect_over_tcp`.
    #[test]
    fn a_connection_to_the_port_in_the_environment() {
        if let Some(port) = std::env::var_os(PORT) {
            let port = port.to_str().unwrap().parse().unwrap();
            std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        }
    }

    const PORT: &str = "SCRATCHSMITH_TEST_CONFINED_PORT";

    #[test]
    fn a_confined_child_cannot_connect_over_tcp() {
        required!(check().ok(), "no Landlock with TCP rules");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let connect = |confined: bool| {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["a_connection_to_the_port_in_the_environment", "--nocapture"])
                .env(PORT, &port);
            if confined {
                confine(&mut command, &[Path::new("/")], &[], &[]).unwrap();
            }
            command.output().unwrap()
        };
        let free = connect(false);
        assert!(free.status.success(), "{free:?}");
        let confined = connect(true);
        let said = String::from_utf8_lossy(&confined.stderr);
        assert!(!confined.status.success(), "{said}");
        assert!(said.contains("PermissionDenied"), "{said}");
    }
}
