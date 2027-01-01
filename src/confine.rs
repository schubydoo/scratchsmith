//! Landlock confinement of a child process: which files it can read, which it can write, and no
//! connection out over plain TCP. Some later Landlock versions stop more: device ioctls,
//! signals and Unix sockets to other processes, UDP, and namespaces (`RIGHTS`). No version has a
//! rule for `listen` or Multipath TCP, and a kernel without "landlock: Fix TCP Fast Open connection
//! bypass" lets `MSG_FASTOPEN` connect. For `pack go --cgo-confine`, whose C compiler runs on code from other
//! people's modules, and for `pack --packages-confine`, whose package tools read the database of a
//! `--sysroot` root (`packages::tool`). `libc` has the numbers of these system calls but no wrappers
//! for them.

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
const FS_IOCTL_DEV: u64 = 1 << 15;
const FS_RESOLVE_UNIX: u64 = 1 << 16;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const NET_BIND_UDP: u64 = 1 << 2;
const NET_CONNECT_SEND_UDP: u64 = 1 << 3;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;
const PERMISSION_NAMESPACE_USE: u64 = 1 << 0;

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

// The first Landlock version with every right in `HANDLED`, and with TCP, in Linux 6.7.
const NEEDED_VERSION: u32 = 4;

// Each Landlock version whose rights this uses, and what it adds to those before it. No rule grants
// what the later ones add, except device ioctls on an allowed device. The versions in between add
// no right, only flags for logs, threads and new privileges. Version 12 can also refuse capabilities,
// which is not used: a build as root can need them.
const RIGHTS: [(u32, RulesetAttr); 6] = [
    (
        NEEDED_VERSION,
        RulesetAttr::new(HANDLED, NET_BIND_TCP | NET_CONNECT_TCP, 0, 0),
    ),
    // Linux 6.10. A device opened with the access mode 3 needs no right to read or write it, and
    // takes ioctls.
    (5, RulesetAttr::new(FS_IOCTL_DEV, 0, 0, 0)),
    // Linux 6.12.
    (
        6,
        RulesetAttr::new(0, 0, SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL, 0),
    ),
    // Linux 7.1. Like the scopes, it leaves out a socket that the confined processes made.
    (9, RulesetAttr::new(FS_RESOLVE_UNIX, 0, 0, 0)),
    // Linux 7.2.
    (
        10,
        RulesetAttr::new(0, NET_BIND_UDP | NET_CONNECT_SEND_UDP, 0, 0),
    ),
    // Linux 7.4. Also refuses to join a namespace, and holds for root too.
    (12, RulesetAttr::new(0, 0, 0, PERMISSION_NAMESPACE_USE)),
];

// An older kernel does not know the last fields, and takes the longer struct if they are 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
    // quiet_access_fs, quiet_access_net and quiet_scoped: what not to log.
    quiet: [u64; 3],
    handled_permissions: u64,
}

impl RulesetAttr {
    const fn new(
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
        handled_permissions: u64,
    ) -> Self {
        Self {
            handled_access_fs,
            handled_access_net,
            scoped,
            quiet: [0; 3],
            handled_permissions,
        }
    }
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
    /// Open the folder at `path`, unless `refused` says why not. `home` is the value of `HOME`.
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

/// The Landlock version whose rules [`confine`] uses on this kernel, which can have a later one.
/// Fail if the kernel has none that is new enough.
pub(crate) fn check() -> Result<u32> {
    check_version(version())
}

// The newest version in `RIGHTS` that a kernel with version `kernel` has, and all rights up to it.
fn rights(kernel: u32) -> (u32, RulesetAttr) {
    let known = RIGHTS.into_iter().filter(|(version, _)| *version <= kernel);
    known.fold(
        (0, RulesetAttr::new(0, 0, 0, 0)),
        |(_, all), (version, new)| {
            let all = RulesetAttr {
                handled_access_fs: all.handled_access_fs | new.handled_access_fs,
                handled_access_net: all.handled_access_net | new.handled_access_net,
                scoped: all.scoped | new.scoped,
                quiet: [0; 3],
                handled_permissions: all.handled_permissions | new.handled_permissions,
            };
            (version, all)
        },
    )
}

fn version() -> std::io::Result<u32> {
    // SAFETY: with a null attribute, a size of 0 and this flag, the call only returns a number.
    let version = checked(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0_usize,
            CREATE_RULESET_VERSION,
        )
    })?;
    u32::try_from(version).map_err(std::io::Error::other)
}

fn check_version(version: std::io::Result<u32>) -> Result<u32> {
    let found = match new_enough(version) {
        Ok(version) => return Ok(rights(version).0),
        Err(found) => found,
    };
    bail!(
        "--cgo-confine (or `cgo-confine = true` in [fetch]) needs Landlock version \
         {NEEDED_VERSION}, from Linux 6.7, and {found}. Nothing was built. Without that option, \
         build only code you trust, or build where no secrets are"
    )
}

// The version, or what this kernel has in place of `NEEDED_VERSION`.
fn new_enough(version: std::io::Result<u32>) -> Result<u32, String> {
    match version {
        Ok(version) if version >= NEEDED_VERSION => Ok(version),
        Ok(version) => Err(format!("this kernel has version {version}")),
        Err(e) => Err(format!("this kernel or container offers none: {e}")),
    }
}

/// Fail with the reason if [`confine`] cannot work here. A thread that then ends takes the whole
/// confinement on itself, because a container can refuse any one of its system calls.
pub(crate) fn probe() -> Result<()> {
    if let Err(found) = new_enough(version()) {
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
/// TCP, or do what a later Landlock version of this kernel can stop (`RIGHTS`), and gets no open file
/// but its standard streams. It can read what a pipe or a memfd there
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
    let kernel = version().context("asking for the Landlock version")?;
    let (_, attr) = rights(kernel);
    let ioctl = attr.handled_access_fs & FS_IOCTL_DEV;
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
        add_rule(&ruleset, &file, access, ioctl).with_context(|| allowing(path))?;
    }
    for Folder { dir, path } in folders {
        add_rule(&ruleset, dir, READ, ioctl).with_context(|| allowing(path))?;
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

// `ioctl` is the right to device ioctls, or 0 on a kernel without it. Only a file gets it: a program
// can ask /dev/null if it is a terminal.
fn add_rule(ruleset: &OwnedFd, file: &File, access: u64, ioctl: u64) -> Result<()> {
    let is_dir = file.metadata()?.is_dir();
    let attr = PathBeneathAttr {
        allowed_access: if is_dir {
            access
        } else {
            (access & ON_A_FILE) | ioctl
        },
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
    use crate::test_support::{required, skip_required};
    use std::io::Write as _;

    #[test]
    fn only_a_kernel_with_every_needed_right_passes() {
        assert_eq!(check_version(Ok(4)).unwrap(), 4);
        let old = check_version(Ok(3)).unwrap_err().to_string();
        assert!(old.contains("this kernel has version 3"), "{old}");
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EPERM] {
            let none = check_version(Err(std::io::Error::from_raw_os_error(errno)));
            let none = none.unwrap_err().to_string();
            assert!(none.contains("offers none: "), "{none}");
        }
    }

    // The numbers are those of linux/landlock.h, in Linux 7.4. A kernel refuses rules with a right
    // that it does not know.
    #[test]
    fn each_kernel_gets_the_rights_that_it_knows() {
        assert_eq!(size_of::<RulesetAttr>(), 56);
        assert_eq!(std::mem::offset_of!(RulesetAttr, handled_permissions), 48);
        let (fs, tcp) = (0x7ffe, 0b11);
        for (kernel, used, fs, net, scoped, permissions) in [
            (4, 4, fs, tcp, 0, 0),
            (5, 5, fs | 1 << 15, tcp, 0, 0),
            (6, 6, fs | 1 << 15, tcp, 0b11, 0),
            (8, 6, fs | 1 << 15, tcp, 0b11, 0),
            (9, 9, fs | 0b11 << 15, tcp, 0b11, 0),
            (10, 10, fs | 0b11 << 15, 0b1111, 0b11, 0),
            (11, 10, fs | 0b11 << 15, 0b1111, 0b11, 0),
            (12, 12, fs | 0b11 << 15, 0b1111, 0b11, 1),
            (13, 12, fs | 0b11 << 15, 0b1111, 0b11, 1),
        ] {
            let expected = (used, RulesetAttr::new(fs, net, scoped, permissions));
            assert_eq!(rights(kernel), expected, "{kernel}");
            assert_eq!(check_version(Ok(kernel)).unwrap(), used, "{kernel}");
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

    // The child half of `a_confined_child_reaches_only_what_no_right_stops`. Exits 0 if it could do
    // what the variable names, 13 if that was refused, and 28 if a limit on namespaces refused it.
    #[test]
    fn what_the_environment_names() {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
        let Ok(what) = std::env::var(WHAT) else {
            return;
        };
        let (what, value) = what.split_once(' ').unwrap();
        let port = || ("127.0.0.1", value.parse::<u16>().unwrap());
        let connect_abstract = |name: &str| {
            let address = SocketAddr::from_abstract_name(name)?;
            UnixStream::connect_addr(&address).map(drop)
        };
        let done = match what {
            "tcp" => std::net::TcpStream::connect(port()).map(drop),
            "udp-bind" => std::net::UdpSocket::bind("127.0.0.1:0").map(drop),
            // The kernel gives this socket a port when it connects.
            "udp-connect" => {
                // SAFETY: the call takes integers only, and nothing else owns the new socket.
                let socket = unsafe {
                    let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
                    std::net::UdpSocket::from_raw_fd(fd)
                };
                socket.connect(port())
            }
            "path" => UnixStream::connect(value).map(drop),
            "path-datagram" => UnixDatagram::unbound()
                .and_then(|socket| socket.send_to(b"x", value))
                .map(drop),
            "abstract" => connect_abstract(value),
            "own-abstract" => {
                let name = format!("{value}-{}", std::process::id());
                let address = SocketAddr::from_abstract_name(&name).unwrap();
                let _listener = UnixListener::bind_addr(&address).unwrap();
                connect_abstract(&name)
            }
            // Signal 0 only asks if a signal may be sent.
            "signal" => {
                let pid = rustix::process::Pid::from_raw(value.parse().unwrap()).unwrap();
                rustix::process::test_kill_process(pid).map_err(Into::into)
            }
            "own-signal" => {
                let mut child = Command::new("/bin/sleep").arg(value).spawn().unwrap();
                let killed = child.kill();
                child.wait().unwrap();
                killed
            }
            // The access mode 3 needs no right to read or write. No device here is a terminal.
            "ioctl" => {
                let mode = rustix::fs::OFlags::from_bits_retain(3);
                let device = rustix::fs::open(value, mode, rustix::fs::Mode::empty()).unwrap();
                // SAFETY: the descriptor is open, and the kernel writes one termios.
                let asked = unsafe {
                    let mut termios = std::mem::zeroed::<libc::termios>();
                    libc::ioctl(device.as_raw_fd(), libc::TCGETS, &raw mut termios)
                };
                match checked(asked.into()) {
                    Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => Ok(()),
                    other => other.map(drop),
                }
            }
            // In a child, because unshare(2) makes a user namespace only in a process with one
            // thread.
            "namespace" => {
                let mut child = Command::new("/bin/true");
                let types = value.parse().unwrap();
                // SAFETY: the closure makes one system call, which takes an integer only.
                unsafe {
                    child.pre_exec(move || {
                        checked(libc::unshare(types).into())?;
                        Ok(())
                    });
                }
                child.status().map(drop)
            }
            _ => unreachable!("{what}"),
        };
        std::process::exit(match done.map_err(|e| (e.kind(), e)) {
            Ok(()) => 0,
            Err((ErrorKind::PermissionDenied, _)) => 13,
            // ENOSPC, such as with user.max_user_namespaces = 0.
            Err((ErrorKind::StorageFull, _)) if what == "namespace" => 28,
            Err((_, e)) => panic!("{what}: {e}"),
        });
    }

    const WHAT: &str = "SCRATCHSMITH_TEST_CONFINED";

    #[test]
    fn a_confined_child_reaches_only_what_no_right_stops() {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
        let used = required!(check().ok(), "no Landlock with TCP rules");
        // In a folder that the child can write.
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).to_str().unwrap().to_owned();
        let (path, datagram) = (at("stream"), at("datagram"));
        let name = format!("scratchsmith-test-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(&name).unwrap();
        let _unix = (
            UnixListener::bind(&path).unwrap(),
            UnixDatagram::bind(&datagram).unwrap(),
            UnixListener::bind_addr(&address).unwrap(),
        );
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let udp_port = udp.local_addr().unwrap().port();
        // Each with the Landlock version that stops it.
        for (what, stopped_by) in [
            (format!("tcp {tcp_port}"), 4),
            ("ioctl /dev/full".into(), 5),
            (format!("signal {}", std::process::id()), 6),
            (format!("abstract {name}"), 6),
            (format!("path {path}"), 9),
            (format!("path-datagram {datagram}"), 9),
            (format!("udp-connect {udp_port}"), 10),
            ("udp-bind 0".into(), 10),
            (format!("namespace {}", libc::CLONE_NEWUSER), 12),
            ("ioctl /dev/null".into(), u32::MAX),
            ("own-signal 60".into(), u32::MAX),
            (format!("own-abstract {name}"), u32::MAX),
        ] {
            for confined in [false, true] {
                let mut command = Command::new(std::env::current_exe().unwrap());
                command
                    .args(["what_the_environment_names", "--nocapture"])
                    .env(WHAT, &what);
                if confined {
                    let write = [tmp.path(), Path::new("/dev/null")];
                    confine(&mut command, &[Path::new("/")], &[], &write).unwrap();
                }
                let out = command.output().unwrap();
                let limited = matches!(out.status.code(), Some(13 | 28));
                if !confined && what.starts_with("namespace") && limited {
                    skip_required("no unprivileged user namespace");
                    break;
                }
                let refused = confined && used >= stopped_by;
                let expected = if refused { 13 } else { 0 };
                assert_eq!(
                    out.status.code(),
                    Some(expected),
                    "{what}, {confined}: {out:?}"
                );
            }
        }
    }
}
