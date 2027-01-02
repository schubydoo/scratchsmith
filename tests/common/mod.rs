//! Helpers shared by the integration tests.
//!
//! Each file under `tests/` compiles as its OWN crate, so anything they share has to live in a
//! module they each declare with `mod common;`. `tests/fixtures.rs` is a test file despite its
//! name, not a shared module, which is why these helpers had drifted into one copy per crate:
//! `walk_contains` twice byte-for-byte, `cc_available` twice, `small_fixture` twice with two
//! different return types.
//!
//! Not every helper is used by every crate, so `#![allow(dead_code)]` is load-bearing here: a
//! helper no crate calls is dead code in that crate, and `-D warnings` would otherwise fail the
//! build.
#![allow(dead_code)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt::Debug;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

pub mod differential;

/// A dynamic binary of the host to pack in tests that exercise delivery or config rather than the
/// binary itself.
///
/// `/usr/bin/id` packs much faster than the debug binary of scratchsmith, which is over 100 MB.
/// `id` is 11.8 MB on Ubuntu 26.04 and far smaller on Debian, so a test that packs often or
/// compresses uses [`small_program`]. On the usual hosts it is linked against glibc, exercises the
/// NSS staging, and prints a checkable `uid=`. On a musl host such as Alpine it is busybox, so a
/// test that needs glibc uses [`glibc_fixture`].
///
/// `None` when absent, so a caller skips rather than panicking on a minimal host. The one
/// dogfood test still packs scratchsmith itself, to prove the real binary works.
pub fn small_fixture() -> Option<&'static Path> {
    ["/usr/bin/id", "/bin/id"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.exists())
}

/// `small_fixture` as a `&str`, for building argv.
///
/// A second accessor rather than a second fixture: the candidate paths stay defined once, so
/// the two crates that want different types cannot drift apart on WHICH binary they pack.
/// `to_str` cannot return `None` here, because the candidates are ASCII literals.
pub fn small_fixture_str() -> Option<&'static str> {
    small_fixture().and_then(Path::to_str)
}

/// A small dynamic program, built once in `dir`, for a test that packs a program often or
/// compresses one.
///
/// `small_fixture` is not small everywhere: on Ubuntu 26.04 `id` is the Rust coreutils program of
/// 11.8 MB, which `upx --best` takes about 30 s to compress. This one looks a user up as `id` does,
/// and holds data that upx can compress. With no C compiler it is `small_fixture`, so a test needs
/// no more than before.
pub fn small_program(dir: &Path) -> Option<PathBuf> {
    if !cc_available() {
        return small_fixture().map(Path::to_path_buf);
    }
    let bin = dir.join("small-program");
    if !bin.exists() {
        let src = dir.join("small-program.c");
        std::fs::write(
            &src,
            "#include <pwd.h>\n#include <stdio.h>\n#include <unistd.h>\n\
             static const char pad[1 << 16] = {1};\n\
             int main(int argc, char **argv) {\n\
                 (void)argv;\n\
                 struct passwd *user = getpwuid(getuid());\n\
                 printf(\"uid=%d(%s) %d\\n\", (int)getuid(), user ? user->pw_name : \"?\", pad[argc]);\n\
             }\n",
        )
        .unwrap();
        cc(&["-o".as_ref(), bin.as_os_str(), src.as_os_str()]);
    }
    Some(bin)
}

/// A minimal static x86-64 ELF: an ELF header and nothing else, so no `PT_INTERP` and no
/// `DT_NEEDED`.
pub fn tiny_static_elf() -> Vec<u8> {
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    b.extend(2u16.to_le_bytes()); // ET_EXEC
    b.extend(62u16.to_le_bytes()); // EM_X86_64
    b.extend(1u32.to_le_bytes());
    for _ in 0..3 {
        b.extend(0u64.to_le_bytes()); // e_entry, e_phoff, e_shoff
    }
    b.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 0, 64, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    b
}

/// `small_fixture_str` and its loader (`PT_INTERP`), when it is a dynamic glibc program.
///
/// On a musl host such as Alpine the fixture is musl busybox, so a test that needs a glibc pack
/// (the `libc` field, an `ldconfig` run, the glibc loader) asks for this one instead.
pub fn glibc_fixture() -> Option<(&'static str, String)> {
    let bin = small_fixture_str()?;
    let info = scratchsmith::resolver::read_elf_info(Path::new(bin)).ok()?;
    match info.uses_libc() {
        Some(scratchsmith::resolver::Libc::Glibc) => Some((bin, info.interpreter?)),
        _ => None,
    }
}

/// Is a C compiler on PATH? The fixture builders need one to compile real ELFs at test time.
pub fn cc_available() -> bool {
    tool_available("cc")
}

/// Can `cc` link a static program? That needs a static libc (`libc.a`), which some hosts lack.
pub fn static_cc_available() -> bool {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("main.c");
    std::fs::write(&source, "int main(void){return 0;}").unwrap();
    let mut cc = Command::new("cc");
    cc.args(["-static", "-o"])
        .args([dir.path().join("main"), source]);
    cc.output().is_ok_and(|out| out.status.success())
}

/// Is `strip` on PATH? `stage`'s strip pass needs it.
pub fn strip_available() -> bool {
    tool_available("strip")
}

/// Is `upx` on PATH? The compression tests need it.
pub fn upx_available() -> bool {
    tool_available("upx")
}

/// Is `syft` on PATH? `syft` answers a bare `version` subcommand, not `--version`.
pub fn syft_available() -> bool {
    tool_runs("syft", &["version"])
}

/// Is `grype` on PATH? Same bare `version` subcommand as `syft`.
pub fn grype_available() -> bool {
    tool_runs("grype", &["version"])
}

/// Is a usable Docker daemon reachable? `docker info` rather than `docker --version`, because
/// the client can be installed with no daemon behind it.
pub fn docker_available() -> bool {
    tool_runs("docker", &["info"])
}

/// The stub `syft` for `fake_tools`: it writes `{}` to the path after `=` in its `-o` argument.
pub const FAKE_SYFT: &str = r#"for a; do case "$a" in *=*) echo '{}' > "${a#*=}";; esac; done"#;

/// The directory, made under `dir`, that holds one executable script per `(name, body)`. As a
/// `PATH` on its own it hides every host tool.
pub fn fake_tools_dir(dir: &Path, tools: &[(&str, &str)]) -> std::path::PathBuf {
    let bin = dir.join("tools");
    std::fs::create_dir_all(&bin).unwrap();
    for (name, body) in tools {
        write_program(&bin.join(name), format!("#!/bin/sh\n{body}\n"));
    }
    bin
}

/// Run the shell line `script` in `dir`, where `small` is a tmpfs of `size` and `$TMPDIR`. The
/// tmpfs is mounted in a namespace of its own, and goes with it. `$0` is scratchsmith and `$1` is
/// `bin`. `None` when the host lets no user do that.
pub fn with_small_tmpdir(
    dir: &Path,
    size: &str,
    path: &std::ffi::OsStr,
    script: &str,
    bin: &str,
) -> Option<Output> {
    std::fs::create_dir_all(dir.join("small")).unwrap();
    let mounted = |script: &str| {
        Command::new("unshare")
            .args(["-rm", "sh", "-c"])
            .arg(format!(
                "mount -t tmpfs -o size={size} tmpfs small && {script}"
            ))
            .current_dir(dir)
            .args([env!("CARGO_BIN_EXE_scratchsmith"), bin])
            .env("TMPDIR", dir.join("small"))
            .env("PATH", path)
            .output()
    };
    let can = mounted("true").is_ok_and(|out| out.status.success());
    can.then(|| mounted(script).unwrap())
}

/// The room that a tree takes, in blocks of 4 KiB. `id` has 11.8 MB on Ubuntu 26.04.
pub fn room_of(tree: &Path) -> u64 {
    let files = walkdir::WalkDir::new(tree).into_iter();
    let files = files.map(|entry| entry.unwrap().metadata().unwrap());
    files.map(|m| m.len().next_multiple_of(4096)).sum()
}

/// A `PATH` whose first directory is `fake_tools_dir`. The host `PATH` follows, so a fake
/// shadows the real tool and everything else stays.
pub fn fake_tools(dir: &Path, tools: &[(&str, &str)]) -> std::ffi::OsString {
    let mut path = fake_tools_dir(dir, tools).into_os_string();
    if let Some(host) = std::env::var_os("PATH") {
        path.push(":");
        path.push(host);
    }
    path
}

/// A dpkg-query that is there, and fails each lookup with the exit code of dpkg's own "no owner".
pub const LOCKED_DPKG_QUERY: &str =
    "[ \"$1\" = --version ] && exit 0\necho 'dpkg-query: error: the database is locked' >&2\nexit 1";

/// Pack `bin` in `dir` with [`LOCKED_DPKG_QUERY`] and the arguments `base`, and check that each
/// `--packages` value takes it as a failed lookup.
pub fn check_locked_dpkg_lookup(dir: &Path, base: &[&OsStr], bin: &Path) {
    let tools = fake_tools(
        dir,
        &[("dpkg-query", LOCKED_DPKG_QUERY), ("syft", FAKE_SYFT)],
    );
    let failed = "dpkg-query -S failed (exit status: 1";
    let locked = "the database is locked";
    for (i, (packages, code)) in [
        (Some("sbom"), 1),
        (Some("image"), 1),
        (Some("sbom,report,image"), 1),
        (Some("report"), 0),
        (None, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--format", "json", "--sbom", "-o"])
            .arg(dir.join(format!("out{i}")))
            .arg("--sbom-file")
            .arg(dir.join(format!("{i}.sbom.json")))
            .args(packages.iter().flat_map(|p| ["--packages", p]))
            .args(base)
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{packages:?}: {stderr}");
        if code == 1 {
            assert!(
                stderr.contains("the package lookup failed")
                    && stderr.contains(failed)
                    && stderr.contains(locked),
                "{packages:?}: {stderr}"
            );
            continue;
        }
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(report["packages"].is_null(), "{packages:?}: {report}");
        let warnings = report["warnings"].to_string();
        assert!(
            warnings.contains("package lookup failed")
                && warnings.contains(failed)
                && warnings.contains(locked),
            "{packages:?}: {warnings}"
        );
    }
}

/// The start of a fake cosign that lists the names of its settings in `$ASKED.<command>`. A shell can
/// drop a variable with a dash in its name, so it reads what the process was started with.
pub const LOG_SETTINGS: &str = r#"tr '\0' '\n' < /proc/$$/environ | sed -n 's/^\(COSIGN_[^=]*\|SIGSTORE_[^=]*\)=.*/\1/p' | LC_ALL=C sort > "$ASKED.$1""#;

/// `command` without the cosign settings of the shell that runs the tests.
pub fn without_settings(command: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b"COSIGN_") || bytes.starts_with(b"SIGSTORE_") {
            command.env_remove(name);
        }
    }
    command
}

/// The `--qf` format scratchsmith passes to `rpm -qf` and `rpm -q`, as rpm sees it.
pub const RPM_ROW: &str = r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n";

/// Whether this kernel has the Landlock version that scratchsmith needs to confine a child.
pub fn landlock_available() -> bool {
    landlock_version() >= 4
}

/// The Landlock version that the report of a confined build names on this kernel.
pub fn landlock_in_use() -> libc::c_long {
    let kernel = landlock_version();
    let used = [12, 10, 9, 6, 5, 4]
        .into_iter()
        .find(|used| *used <= kernel);
    used.unwrap()
}

fn landlock_version() -> libc::c_long {
    // SAFETY: with a null attribute, a size of 0 and flag 1, the call only returns the version.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            1 as libc::c_uint,
        )
    }
}

/// A seccomp filter for `command` that fails one system call.
pub fn refuse_system_call(command: &mut Command, call: libc::c_long, errno: libc::c_int) {
    let filter = |code, jf, k| libc::sock_filter { code, jt: 0, jf, k };
    // Load the system call's number, and answer `errno` to `call`.
    let mut filter = [
        filter(0x20, 0, 0),
        filter(0x15, 1, u32::try_from(call).unwrap()),
        filter(0x06, 0, libc::SECCOMP_RET_ERRNO | errno.cast_unsigned()),
        filter(0x06, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let load = move || {
        let program = libc::sock_fprog {
            len: 4,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: two system calls on a filter that outlives them.
        let failed = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program,
                ) != 0
        };
        if failed {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the closure makes only system calls between fork and exec.
    unsafe { std::os::unix::process::CommandExt::pre_exec(command, load) };
}

/// A fake rpm host under `dir`: `rpm` and `rpmdb` scripts whose database knows one package,
/// `a`, owning every file, with no other package installed. Each call is logged, so a test can
/// count the spawns and check their argv and locale.
pub struct FakeRpm {
    pub tools: std::path::PathBuf,
    pub db: std::path::PathBuf,
    pub headers: std::path::PathBuf,
    pub log: std::path::PathBuf,
}

// One `<field>` per value, so a merged or split argument logs a different line. The line is
// appended in one write: rpm queries run side by side, and two writes could interleave.
const LOG: &str = r#"line=$(printf '<%s>' "$LC_ALL" "${0##*/}" "$@")
printf '%s\n' "$line" >> "$FAKE_LOG""#;

// The fake `rpm`, with `arms` (shell `case` arms on "$*") tried before its own.
fn rpm_script(arms: &str) -> String {
    format!(
        r#"{LOG}
case "$*" in
{arms}
  "--eval %{{_dbpath}}") echo "$FAKE_DB" ;;
  *"--whatprovides rpm") echo rpm ;;
  "-qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
  *) echo "package $* is not installed"; exit 1 ;;
esac"#
    )
}

// The fake `rpmdb`, with `export` as the body of its `--exportdb` arm.
fn rpmdb_script(export: &str) -> String {
    format!(
        r#"{LOG}
case "$1" in
  --exportdb) {export} ;;
  --importdb) /bin/cat > /dev/null; d="$3$FAKE_DB"; /bin/mkdir -p "$d"; echo data > "$d/rpmdb.sqlite" ;;
esac"#
    )
}

pub fn fake_rpm(dir: &Path) -> FakeRpm {
    let tools = fake_tools_dir(
        dir,
        &[
            ("rpm", &rpm_script("")),
            ("rpmdb", &rpmdb_script(r#"/bin/cat "$FAKE_HEADERS""#)),
        ],
    );
    // One header: the magic, 4 index entries, 8 data bytes, then NAME 1000, VERSION 1001,
    // RELEASE 1002 and ARCH 1022 as STRING (type 6) entries over the data "a", "1", "1", "x".
    let mut header = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 8];
    for (tag, offset) in [(1000u32, 0u32), (1001, 2), (1002, 4), (1022, 6)] {
        for field in [tag, 6, offset, 1] {
            header.extend(field.to_be_bytes());
        }
    }
    header.extend(b"a\x001\x001\x00x\x00");
    let fake = FakeRpm {
        tools,
        db: dir.join("db"),
        headers: dir.join("headers"),
        log: dir.join("rpm.log"),
    };
    std::fs::create_dir_all(&fake.db).unwrap();
    std::fs::write(&fake.headers, header).unwrap();
    std::fs::write(&fake.log, "").unwrap();
    fake
}

impl FakeRpm {
    /// `scratchsmith` with only the fakes on PATH, so no dpkg-query answers first.
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        cmd.env("PATH", &self.tools)
            .env("FAKE_DB", &self.db)
            .env("FAKE_HEADERS", &self.headers)
            .env("FAKE_LOG", &self.log);
        cmd
    }

    /// Turn this host into one whose `rpmdb` has no `--exportdb` (rpm 4.11). Calls still log.
    pub fn without_exportdb(&self) {
        let body = format!("{LOG}\necho \"rpmdb: $1: unknown option\" >&2; exit 1");
        self.rewrite("rpmdb", &body);
    }

    /// Run `export` (shell) for `rpmdb --exportdb`. `$FAKE_HEADERS` holds the one good header.
    pub fn exportdb(&self, export: &str) {
        self.rewrite("rpmdb", &rpmdb_script(export));
    }

    /// Answer some rpm questions differently: `arms` are shell `case` arms on "$*", tried
    /// before the fake's own. `$5` is the path of an `rpm -qf --qf ROW -- <path>`.
    pub fn answer(&self, arms: &str) {
        self.rewrite("rpm", &rpm_script(arms));
    }

    // `tools` is `<dir>/tools`.
    fn rewrite(&self, name: &str, body: &str) {
        fake_tools_dir(self.tools.parent().unwrap(), &[(name, body)]);
    }

    /// Every rpm and rpmdb call so far, each as `[LC_ALL value, program, args...]`.
    pub fn calls(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .map(|line| {
                let inner = line.strip_prefix('<').and_then(|l| l.strip_suffix('>'));
                let inner = inner.unwrap_or_else(|| panic!("not a logged call: {line}"));
                inner.split("><").map(str::to_string).collect()
            })
            .collect()
    }
}

/// `scratchsmith pack -n --packages none --format json -o <rootfs> <args>`, for a test that runs a
/// program of the rootfs: a child writes the files, as with [`write_program`]. The JSON report, or the
/// text of the error.
pub fn pack_rootfs(rootfs: &Path, args: &[&std::ffi::OsStr]) -> Result<serde_json::Value, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "--packages", "none", "--format", "json", "-o"])
        .arg(rootfs)
        .args(args)
        .output()
        .unwrap();
    if out.status.success() {
        return Ok(serde_json::from_slice(&out.stdout).unwrap());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (_, error) = stderr.split_once("error: ").expect("an error");
    Err(error.trim_end().to_owned())
}

/// Does `root` contain a file named `name`, at any depth?
///
/// An unreadable directory reads as "not here" rather than an error: callers use this to assert
/// a file IS present, so the false answer already fails them with a useful message.
pub fn walk_contains(root: &Path, name: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if walk_contains(&path, name) {
                return true;
            }
        } else if path.file_name().is_some_and(|n| n == name) {
            return true;
        }
    }
    false
}

/// Compile with `cc`, and panic with its stderr when it fails.
pub fn cc<S: AsRef<OsStr> + Debug>(args: &[S]) {
    let out = Command::new("cc").args(args).output().expect("run cc");
    compiled("cc", args, &out);
}

/// Compile with `musl-gcc`, and panic with its stderr when it fails.
pub fn musl_gcc<S: AsRef<OsStr> + Debug>(args: &[S]) {
    let out = Command::new("musl-gcc")
        .args(args)
        .output()
        .expect("run musl-gcc");
    compiled("musl-gcc", args, &out);
}

fn compiled<S: Debug>(compiler: &str, args: &[S], out: &Output) {
    assert!(
        out.status.success(),
        "{compiler} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    use std::fmt::Write as _;
    let mut hex = String::new();
    for b in sha2::Sha256::digest(bytes) {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

/// An OCI archive's files by path, and the manifest of its first image.
pub fn read_oci_archive(archive: &Path) -> (HashMap<String, Vec<u8>>, serde_json::Value) {
    let mut blobs = HashMap::new();
    let mut ar = tar::Archive::new(std::fs::File::open(archive).unwrap());
    for entry in ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
        blobs.insert(path.trim_start_matches("./").to_owned(), bytes);
    }
    let index = oci_json(&blobs, "index.json");
    let manifest = oci_blob(&blobs, &index["manifests"][0]["digest"]);
    (blobs, manifest)
}

/// The JSON blob that `digest` names, from `read_oci_archive`'s files.
pub fn oci_blob(blobs: &HashMap<String, Vec<u8>>, digest: &serde_json::Value) -> serde_json::Value {
    let name = format!("blobs/{}", digest.as_str().unwrap().replacen(':', "/", 1));
    oci_json(blobs, &name)
}

fn oci_json(blobs: &HashMap<String, Vec<u8>>, name: &str) -> serde_json::Value {
    serde_json::from_slice(blobs.get(name).unwrap_or_else(|| panic!("no {name}"))).unwrap()
}

// The fields after `(comm)` of a /proc/<pid>/stat line: the state (field 3) at index 0, the
// start time (field 22) at index 19. comm may hold ") ", so split at the last one.
fn stat_fields(stat: &str) -> Vec<&str> {
    stat.rsplit_once(") ")
        .map_or(Vec::new(), |(_, f)| f.split(' ').collect())
}

/// The start time of the process that `stat` (a /proc/<pid>/stat line) describes. A pid is
/// reused, but a pid and its start time name one process.
pub fn start_time(stat: &str) -> Option<String> {
    stat_fields(stat).get(19).map(ToString::to_string)
}

/// Is the process that started at `start` gone, given the stat line of its pid (`None` when
/// the pid is free)? A zombie or a dead task (state X, which the reaper shows between Z and
/// freeing the pid) counts as gone, and so does a later process on the same pid.
pub fn gone_since(line: Option<&str>, start: &str) -> bool {
    let Some(f) = line.map(stat_fields) else {
        return true;
    };
    f.first().is_some_and(|s| s.starts_with(['Z', 'X', 'x'])) || f.get(19) != Some(&start)
}

/// Call `read_stat` every 50 ms until `gone_since` holds or `limit` passes, and return the last
/// answer, taken from the same read the loop judged, so no later read can contradict it.
/// Either cause of the old flake, a reused pid or a task in the dead state (X), counts as gone.
pub fn waits_gone(read_stat: impl Fn() -> Option<String>, start: &str, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        let gone = gone_since(read_stat().as_deref(), start);
        if gone || Instant::now() >= until {
            return gone;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait up to 20 s for the `label` process to write its pid to `pidfile`, kill `scratchsmith`
/// and reap it within 10 s, then assert that process is gone within 10 s (`waits_gone`).
pub fn killing_scratchsmith_stops(mut scratchsmith: Child, pidfile: &Path, label: &str) {
    let until = Instant::now() + Duration::from_secs(20);
    while !pidfile.exists() {
        assert!(Instant::now() < until, "the {label} never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid: i32 = std::fs::read_to_string(pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let read_stat = || std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
    // Read before the kill, while the pid is surely still the `label` process's own.
    let start = read_stat()
        .as_deref()
        .and_then(start_time)
        .unwrap_or_else(|| panic!("the {label} {pid} ended before the kill"));
    scratchsmith.kill().unwrap();
    // Bounded, so a kill that never lands fails here instead of waiting out the child.
    let until = Instant::now() + Duration::from_secs(10);
    while scratchsmith.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < until,
            "{label}: scratchsmith did not exit within 10 s after the kill"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        waits_gone(read_stat, &start, Duration::from_secs(10)),
        "the {label} {pid} still runs after scratchsmith was killed"
    );
}

/// A current-thread runtime and a `MockServer` started on it; mount routes with `block_on`.
/// wiremock serves from a thread of its own, so a CLI child process reaches it while this
/// runtime sits idle.
pub fn mock_server() -> (tokio::runtime::Runtime, wiremock::MockServer) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(wiremock::MockServer::start());
    (rt, server)
}

/// A mock registry for repository `app` that accepts any blob and manifest, so a push
/// succeeds with no Docker daemon. A manifest PUT answers with its own digest.
pub fn mock_registry() -> (tokio::runtime::Runtime, wiremock::MockServer) {
    mock_registry_with(true)
}

/// As `mock_registry`, but with `location: false` a manifest PUT answers 201 with no
/// `Location`, as AWS ECR does.
pub fn mock_registry_with(location: bool) -> (tokio::runtime::Runtime, wiremock::MockServer) {
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, ResponseTemplate};
    let (rt, server) = mock_server();
    rt.block_on(async {
        let upload = |status| ResponseTemplate::new(status).insert_header("Location", "/upload");
        for (verb, at, status) in [
            ("POST", "/v2/app/blobs/uploads/", 202),
            ("PATCH", "/upload", 202),
            ("PUT", "/upload", 201),
        ] {
            Mock::given(method(verb))
                .and(path(at))
                .respond_with(upload(status))
                .mount(&server)
                .await;
        }
        Mock::given(method("PUT"))
            .and(path_regex("^/v2/app/manifests/"))
            .respond_with(move |req: &wiremock::Request| {
                let digest = format!("sha256:{}", sha256_hex(&req.body));
                let created = ResponseTemplate::new(201);
                if location {
                    created
                        .insert_header("Location", format!("/v2/app/manifests/{digest}").as_str())
                } else {
                    created
                }
            })
            .mount(&server)
            .await;
    });
    (rt, server)
}

/// A fake cosign that copies the record of `attest --predicate` to `$SEEN/record`, and logs each call in
/// `$SEEN/asked`. An attestation of type `$FAILS` fails. With `FAILS=old`, it says that it is cosign
/// 2.2.0.
pub const KEEP_RECORD: &str = r#"echo "$*" >> "$SEEN/asked"
[ "$FAILS" != old ] || echo '{"gitVersion":"v2.2.0"}'
[ "$1" = attest ] || exit 0
while [ $# -gt 1 ]; do
    case $1 in --type) type=$2 ;; --predicate) record=$2 ;; esac
    shift
done
[ "$type" = "$FAILS" ] && exit 1
[ "$type" != slsaprovenance1 ] || cp "$record" "$SEEN/record""#;

/// A fake `go` that gives `bin` as the program of `a.com/b@v1.0.0`, with its build information and the
/// module hash `hash`, so that no module is downloaded.
pub fn fake_go(bin: &Path, hash: &str) -> String {
    format!(
        r#"case "$1 $2" in
env*) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"{arch}","GOMODCACHE":"/m","GOSUMDB":"sum.golang.org","GOPATH":"/p","GOROOT":"/r"}}' ;;
'install -n') ;;
install*) cp '{bin}' "$GOBIN/b" ;;
version*) printf 'x: go1.24.7\n\tpath\ta.com/b\n\tmod\ta.com/b\tv1.0.0\t{hash}\n' ;;
esac"#,
        arch = if cfg!(target_arch = "x86_64") {
            "amd64"
        } else {
            "arm64"
        },
        bin = bin.display(),
    )
}

/// `name` with a random end. A pid is no replacement: two containers that share a Docker daemon can
/// have the same one.
pub fn unique_name(name: &str) -> String {
    use std::hash::BuildHasher;
    let random = std::hash::RandomState::new().hash_one(0);
    format!("{name}-{random:016x}")
}

/// A link to `bin` with a [`unique_name`], and a guard that removes the link's directory and the
/// image that a pack of the link loads into Docker.
///
/// The image tag comes from the name of the packed file. A Docker test that packs `/usr/bin/id`
/// by its own name shares its tag with every checkout that runs on the same daemon, and the
/// cleanup of one run removes the image that another run is about to start. By default a pack
/// stages the target of a link at its real path, so the image is the same with the link.
/// The pack report is not: with no entrypoint set, it has the TASK-564 link warning, because the
/// link's name differs from the target's.
pub fn own_name(bin: &Path) -> ((DockerCleanup, tempfile::TempDir), PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let name = unique_name(bin.file_name().unwrap().to_str().unwrap());
    let link = dir.path().join(&name);
    std::os::unix::fs::symlink(bin, &link).unwrap();
    let image = DockerCleanup::image(&format!("scratchsmith/{name}:packed"));
    ((image, dir), link)
}

/// Runs shell commands on drop, so a failed assertion (a panic) still removes the images and
/// containers a test made. A child process runs them at the end of its standard input, so they
/// also run when the test is killed. In a test that holds its file's Docker lock, declare it
/// after the lock guard, so it runs before the lock is released.
pub struct DockerCleanup(Child);

impl DockerCleanup {
    fn new(commands: &str) -> Self {
        use std::os::unix::process::CommandExt;
        // A drop adds an `exit`. With none, the test was killed, and an engine can still be
        // loading its image, so the commands run a second time.
        let script = "todo=$(cat); eval \"$todo\"; sleep 30; eval \"$todo\"";
        let child = Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // nextest kills the test's whole process group.
            .process_group(0)
            .spawn()
            .unwrap();
        let mut cleanup = Self(child);
        cleanup.add(commands);
        cleanup
    }

    /// Runs `commands` too, after the ones before.
    pub fn add(&mut self, commands: &str) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{commands}").unwrap();
    }

    /// Removes the image `tag` on drop, and first its containers: one that still runs keeps
    /// `rmi -f` from removing the image.
    pub fn image(tag: &str) -> Self {
        Self::new(&format!(
            "docker ps -a --format '{{{{.Image}}}} {{{{.ID}}}}' | while read -r image id; do
                 [ \"$image\" != '{tag}' ] || docker rm -f -v \"$id\"
             done
             docker rmi -f '{tag}'"
        ))
    }

    /// Removes the container `name` on drop, with its anonymous volumes: an image that
    /// declares a `VOLUME`, such as registry:2, leaves one behind on a plain `rm -f`.
    pub fn container(name: &str) -> Self {
        Self::new(&format!("docker rm -f -v '{name}'"))
    }
}

impl Drop for DockerCleanup {
    fn drop(&mut self) {
        if let Some(mut stdin) = self.0.stdin.take() {
            let _ = stdin.write_all(b"exit\n");
        }
        let _ = self.0.wait();
    }
}

/// Does `tool` answer `--version`? The generic probe, for a tool with no named helper here.
pub fn tool_available(tool: &str) -> bool {
    tool_runs(tool, &["--version"])
}

// Shared by the tool probes above: a tool counts as present only when it RUNS successfully,
// not merely when the binary exists.
fn tool_runs(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

// The skip helpers live in `src/` so that the library's own unit tests can use them too. A path
// include rather than a crate dependency: `src/` keeps the module behind `cfg(test)`, and each
// integration test crate gets its own copy, as with every other helper here.
#[path = "../../src/test_support.rs"]
mod test_support;
// Not every crate calls both, and `dead_code` does not cover an unused re-export.
#[allow(unused_imports)]
pub use test_support::{
    big_endian, dso32_bytes, dso_bytes, ended, https_front, one_page_pipe, refusing_address, rerun,
    skip_optional, skip_required, write_program, HttpsFront,
};
