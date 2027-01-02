//! The two ways a test may skip, shared by the library's unit tests and the integration tests.
//!
//! `src/lib.rs` declares this module under `cfg(test)`, and `tests/common` includes the same
//! file by path, so both kinds of test skip the same way. CI rejects a bare
//! `eprintln!("skipping …")` anywhere in `src/` or `tests/`, which leaves these two as the only
//! ways to skip (or the `required!`/`optional!` macros that call them). It also holds `ended`,
//! the check that a stopped process is gone, `dso_bytes` and `dso32_bytes`, the ELF builders,
//! `check_schema_goldens`, the check of the JSON Schema goldens of the contract,
//! `blessing`, which every golden check asks before it rewrites its golden, `rerun`, which
//! runs one test again in a process of its own, `write_program`, which writes a file that the
//! test then runs, `tcp_limits`, which reads the limits of an open connection, `refusing_address`,
//! an address where no one answers, and `https_front`, which puts TLS in front of a mock server.
#![allow(dead_code)]

/// Report that a test cannot run, for a thing the CI workflow guarantees. Panics under `CI`, and if
/// `SCRATCHSMITH_TEST_NO_SKIP` is set.
///
/// nextest records an early `return` as a **pass**, so a runner that loses Docker or `cc`
/// reports a green suite having run nothing. Measured against CI run 35544425984, the workflow
/// guarantees the first seven below. The rest came later:
///
/// - `cc`, `strip` and `/usr/bin/id` ship on `ubuntu-latest`.
/// - `getent` ships in `libc-bin`, which is `Essential: yes` — the same package as `ldconfig`,
///   which `CONTRIBUTING.md` names as a tool that the suite fails without.
/// - `docker info` answers on the runner.
/// - `ci.yml` installs `upx-ucl`, `syft` and `skopeo` for the test and coverage jobs, the two
///   jobs that run the suite on a PR.
/// - `ci.yml` allows unprivileged user namespaces in those two jobs, so `unshare -r` works for
///   `tests/differential.rs`, `tests/differential_musl.rs` and `src/confine.rs`, and a pid
///   namespace inside one (`unshare -Urpf --mount-proc`) for the PID 1 signal tests in
///   `src/proc.rs`. Under `unshare -rm`, the kernel lets it mount a `ramfs`, which has no ACLs,
///   for a test in `tests/pack.rs`.
/// - `ci.yml` installs `musl-tools` in those two jobs, which gives `musl-gcc`, musl's loader
///   at `/lib/ld-musl-x86_64.so.1` and its `libc.so`.
/// - A dpkg database (`dpkg-query` and `/var/lib/dpkg/status`) ships on `ubuntu-latest`, which
///   both suite jobs use. The `--packages` tests read it.
/// - `localedef` ships in `libc-bin`, the same package as `getent`.
/// - `mkfifo` ships in `coreutils`, which is `Essential: yes`. So does an `env` that knows
///   `--default-signal` (8.31), which the interrupt tests in `src/proc.rs` and
///   `tests/cli.rs` need.
/// - `setsid` ships in `util-linux`, which is `Essential: yes`.
/// - `ci.yml` installs `gcc-aarch64-linux-gnu` and `qemu-user` in both suite jobs, for
///   `tests/cross_arch.rs`.
/// - `distro-image.yml` installs `skopeo` and `gcc-aarch64-linux-gnu` for the ignored tests that
///   it runs from `tests/pack.rs`.
/// - `ci.yml` installs Go with `actions/setup-go` in both suite jobs, for `tests/pack_go.rs`
///   and the comparisons with Go in `src/fetch.rs`, which read Go's source.
/// - `ci.yml` installs `cosign` in both suite jobs, for the test in `tests/pack.rs` that signs a
///   pushed image with a local key.
/// - Both suite jobs and `msrv` run as the runner's non-root user, so a directory with mode `000`
///   is unreadable. That user is in more groups than its own, as the Docker tests run without
///   `sudo`, so a test can give a file another group.
/// - The temporary directory of `ubuntu-latest` is on ext4, which has POSIX ACLs.
/// - `/dev/shm` is a tmpfs on `ubuntu-latest`, so it holds a sparse file of any length.
/// - `openssl` ships on `ubuntu-latest`, for the test server in `src/registry/session/tests.rs`
///   whose certificate is not trusted, and for the certificate of `https_front`.
/// - `jq` ships on `ubuntu-latest`, for the documented comparison of two `unpack` reports in
///   `tests/cli.rs`.
/// - `ubuntu-latest` ships the CA bundle at `/etc/ssl/certs/ca-certificates.crt`, and
///   `libnss_files.so.2` beside its libc.
/// - Docker on `ubuntu-latest` comes with the `buildx` plugin.
/// - `ubuntu-latest` ships `/etc/debian_version` in `base-files`, and a timezone at
///   `/etc/localtime`.
/// - Both suite jobs and `msrv` run on the `ubuntu-latest` runner itself, not in a container, with
///   a kernel past 5.6 and no seccomp filter, so `openat2` answers (the `unpack` fast-path tests,
///   the resolver tests that compare `walk_in_root` with it, and the test of a deep tree in
///   `src/pack/output.rs`). No `AppArmor` profile, such as a
///   Docker container has, refuses a directory whose full path is past 8192 bytes (the deep-path
///   tests of `unpack`). That kernel (7.0 in CI run 51131136514) has Landlock with TCP rules, for
///   the `--cgo-confine` and `--packages-confine` tests.
/// - `/proc/<pid>/wchan` on `ubuntu-latest` names what a process of the same user waits on, which
///   two tests in `tests/actions.rs` read. In CI run 50881673872 the first of them took 8.5 s,
///   and a skip there takes 2 s.
/// - `/usr/bin/id` on `ubuntu-latest` is a 64-bit little-endian glibc ELF with a `PT_NOTE`, a
///   `PT_GNU_STACK` and a `.gnu.version_r` section, which the strict `/usr/bin/id` probes in
///   `src/lint.rs` and `src/resolver/tests.rs` rely on.
/// - The runner's user has few pipes, below `pipe-user-pages-soft`, so a new pipe has the default
///   16 pages, which the slow-reader tests in `src/actions.rs` need.
///
/// A miss is therefore a broken runner rather than a host to tolerate.
///
/// `reason` is the text that follows `skipping: `, so each call site keeps its own wording.
// libtest captures the print macros only, not a write to std::io::stderr().
#[allow(clippy::disallowed_macros)]
#[track_caller]
pub fn skip_required(reason: &str) {
    assert!(
        !in_ci(),
        "{reason} — and CI is set. The workflow guarantees this, so a missing one is a broken \
         runner, not a host to tolerate. nextest would otherwise record this test as passed."
    );
    refuse_no_skip(reason);
    eprintln!("skipping: {reason}");
}

/// Report that a test cannot run, for a thing CI does not guarantee. Panics only if
/// `SCRATCHSMITH_TEST_NO_SKIP` is set, as in a CI step that has the tool.
///
/// Six shapes:
///
/// - **In one CI job only.** `grype` needs a database of over 4 GB, so the suite jobs do not
///   install it. The `pack real tools` job of `ci.yml` has both and runs its tests.
/// - **Absent on the runner.** `tini` is absent on `ubuntu-latest`, proven by CI run
///   35544425984: its gated test returned in 0.05s or less while its neighbors took seconds.
///   The host locale sources are the same, at 0.029s. Since then the coverage job installs
///   tini and the test job does not, so each job runs only its half of the tini tests. (`musl-gcc`
///   was absent too, until both suite jobs began installing `musl-tools`.)
/// - **Needs the network or the host's own data at test time.** The `registry:2` pull. A miss
///   there is an outage, not a broken runner.
/// - **The inverse gate.** `init_without_tini_fails_clearly` skips because tini IS present. The
///   test proves the failure path, so it runs only where the tool is missing.
/// - **Not proven for the runner.** `unshare --map-auto`, which gives a test a second user, needs
///   `newuidmap` and a range in `/etc/subuid`. An overlay mount in a user namespace needs a kernel
///   that allows it and a file system that can be a lower layer.
/// - **A host too busy to answer.** Docker did not end a smoke run in its time limit, three times.
// libtest captures the print macros only, not a write to std::io::stderr().
#[allow(clippy::disallowed_macros)]
#[track_caller]
pub fn skip_optional(reason: &str) {
    refuse_no_skip(reason);
    eprintln!("skipping: {reason}");
}

#[track_caller]
fn refuse_no_skip(reason: &str) {
    assert!(
        !env_truthy("SCRATCHSMITH_TEST_NO_SKIP"),
        "{reason} — and SCRATCHSMITH_TEST_NO_SKIP is set, so no test here may skip."
    );
}

// Each skip runs in a child, since the variables belong to the whole process. The test crates that
// include this file have the test too, so its name comes from the module path.
#[test]
fn no_skip_refuses_each_skip() {
    const CHILD: &str = "SCRATCHSMITH_TEST_SKIP_CHILD";
    match std::env::var(CHILD).as_deref() {
        Ok("required") => return skip_required("no such tool"),
        Ok(_) => return skip_optional("no such tool"),
        Err(_) => {}
    }
    let (_, module) = module_path!().split_once("::").unwrap();
    let name = format!("{module}::no_skip_refuses_each_skip");
    for skip in ["required", "optional"] {
        // Empty counts as unset.
        let child = |no_skip| {
            let envs = [
                (CHILD, skip),
                ("CI", ""),
                ("SCRATCHSMITH_TEST_NO_SKIP", no_skip),
            ];
            rerun(&name, envs)
        };
        child("").unwrap();
        let refused = child("1").unwrap_err();
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("SCRATCHSMITH_TEST_NO_SKIP is set"),
            "{stderr}"
        );
    }
}

/// A pipe of the smallest size, one page, and that size, which depends on the host: 4 KiB on
/// `x86_64`, up to 64 KiB on arm64. A test that needs a full pipe writes 8 times as much. That fits
/// in a pipe of the default size, 16 pages. Start the reader before that write: a user over
/// `pipe-user-pages-soft` gets smaller pipes, and the write then blocks until something reads.
pub fn one_page_pipe() -> (std::io::PipeReader, std::io::PipeWriter, usize) {
    let (reader, writer) = std::io::pipe().unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&writer);
    // SAFETY: fcntl on a pipe made here, with integer arguments only.
    let size = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, 1) };
    assert!(size > 0, "{}", std::io::Error::last_os_error());
    (reader, writer, usize::try_from(size).unwrap())
}

/// The value inside a probe's `Option`, or a [`skip_required`] report and a `return` from the
/// test. `reason` is evaluated only on a skip.
///
/// One expression, so the skip arm, which never runs in CI by design, is no line of its own
/// that the patch coverage counts as missed. The unit tests only: the path below does not
/// resolve in `tests/common`.
#[allow(unused_macros)]
macro_rules! required {
    ($probe:expr, $reason:expr) => {
        match $probe {
            Some(value) => value,
            None => return crate::test_support::skip_required($reason),
        }
    };
}

/// [`required!`] for a thing CI does not guarantee: the skip goes through [`skip_optional`].
#[allow(unused_macros)]
macro_rules! optional {
    ($probe:expr, $reason:expr) => {
        match $probe {
            Some(value) => value,
            None => return crate::test_support::skip_optional($reason),
        }
    };
}

// The macros and this re-export go unused in `tests/common`, which includes this file too.
#[allow(unused_imports)]
pub(crate) use {optional, required};

// GitHub Actions sets CI=true. `SCRATCHSMITH_NO_CI_GATE` is the documented escape hatch
// (`CONTRIBUTING.md`), for a machine that has CI set for an unrelated reason.
//
// Both go through one value test, because presence is wrong in BOTH directions. `CI=false` is a
// deliberate opt-out in several toolchains, so presence would hand someone the strict gate they
// were avoiding. An empty `SCRATCHSMITH_NO_CI_GATE`, which is what a workflow writes for an
// unset input, would turn the gate off with no signal at all, quietly re-opening the hole this
// module exists to close.
fn in_ci() -> bool {
    env_truthy("CI") && !env_truthy("SCRATCHSMITH_NO_CI_GATE")
}

/// Is `name` set to something other than an opt-out word? Unset, empty, `0`, `false`, `no` and
/// `off` are all false, in any case and ignoring surrounding space.
fn env_truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        ),
        Err(_) => false,
    }
}

/// A minimal little-endian ELF64 `ET_DYN` for `machine`: one `PT_LOAD` over the file, then a
/// `PT_DYNAMIC` of `DT_STRTAB`, `DT_STRSZ`, `entries` (tag, offset into `strtab`) and `DT_NULL`,
/// then `strtab` to the end of the file. Tests patch these offsets, so the layout is fixed.
pub fn dso_bytes(
    machine: u16,
    entries: impl IntoIterator<Item = (u64, u64)>,
    strtab: Vec<u8>,
) -> Vec<u8> {
    let mut dynamic: Vec<(u64, u64)> = vec![(5, 0), (10, 0)]; // DT_STRTAB, DT_STRSZ
    dynamic.extend(entries);
    dynamic.push((0, 0));
    let dyn_off = 64 + 2 * 56;
    let str_off = dyn_off + dynamic.len() * 16;
    dynamic[0].1 = str_off as u64;
    dynamic[1].1 = strtab.len() as u64;
    let total = (str_off + strtab.len()) as u64;

    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    b.extend(3u16.to_le_bytes()); // ET_DYN
    b.extend(machine.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b.extend(0u64.to_le_bytes()); // e_entry
    b.extend(64u64.to_le_bytes()); // e_phoff
    b.extend(0u64.to_le_bytes()); // e_shoff
    b.extend(0u32.to_le_bytes());
    for half in [64u16, 56, 2, 64, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    b.extend(1u32.to_le_bytes()); // PT_LOAD
    b.extend(5u32.to_le_bytes());
    for word in [0, 0, 0, total, total, 0x1000] {
        b.extend(word.to_le_bytes());
    }
    let dyn_len = (dynamic.len() * 16) as u64;
    let d = dyn_off as u64;
    b.extend(2u32.to_le_bytes()); // PT_DYNAMIC
    b.extend(6u32.to_le_bytes());
    for word in [d, d, d, dyn_len, dyn_len, 8] {
        b.extend(word.to_le_bytes());
    }
    for (tag, val) in dynamic {
        b.extend(tag.to_le_bytes());
        b.extend(val.to_le_bytes());
    }
    b.extend(strtab);
    b
}

/// The big-endian form of the file that `dso_bytes` made.
pub fn big_endian(mut dso: Vec<u8>) -> Vec<u8> {
    const DYNAMIC: usize = 64 + 2 * 56;
    let words = |count: usize| std::iter::repeat_n(8, count);
    // The DT_STRTAB, the first entry, gives the end of the dynamic table.
    let end = u64::from_le_bytes(dso[DYNAMIC + 8..DYNAMIC + 16].try_into().unwrap());
    let end = usize::try_from(end).unwrap();
    // The fields of the header from e_type on, then two program headers and the dynamic table.
    let mut sizes = vec![2, 2, 4, 8, 8, 8, 4, 2, 2, 2, 2, 2, 2];
    for _ in 0..2 {
        sizes.extend([4, 4]);
        sizes.extend(words(6));
    }
    sizes.extend(words((end - DYNAMIC) / 8));
    let mut at = 16;
    for size in sizes {
        dso[at..at + size].reverse();
        at += size;
    }
    assert_eq!(at, end);
    dso[5] = 2;
    dso
}

/// The same as a 32-bit library: an ELF32 `ET_DYN` for `machine` with `soname`.
pub fn dso32_bytes(machine: u16, soname: &str) -> Vec<u8> {
    let dyn_off = 52 + 2 * 32;
    let str_off = dyn_off + 4 * 8;
    let str_len = u32::try_from(soname.len()).unwrap() + 2;
    let total = str_off + str_len;
    let mut b = b"\x7fELF\x01\x01\x01".to_vec();
    b.resize(16, 0);
    for half in [3, machine] {
        b.extend(half.to_le_bytes()); // ET_DYN
    }
    // e_version, e_entry, e_phoff, e_shoff, e_flags
    for word in [1u32, 0, 52, 0, 0] {
        b.extend(word.to_le_bytes());
    }
    for half in [52u16, 32, 2, 40, 0, 0] {
        b.extend(half.to_le_bytes());
    }
    for word in [
        [1, 0, 0, 0, total, total, 5, 0x1000],        // PT_LOAD
        [2, dyn_off, dyn_off, dyn_off, 32, 32, 6, 4], // PT_DYNAMIC
        // DT_STRTAB, DT_STRSZ, DT_SONAME, DT_NULL
        [5, str_off, 10, str_len, 14, 1, 0, 0],
    ]
    .concat()
    {
        b.extend(word.to_le_bytes());
    }
    b.push(0);
    b.extend(soname.as_bytes());
    b.push(0);
    b
}

/// Whether process `pid` ends within 10 seconds. A killed process may linger as a zombie of
/// init for a moment, so this polls its state.
pub fn ended(pid: i32) -> bool {
    settles(
        || stat_gone(std::fs::read(format!("/proc/{pid}/stat"))),
        std::time::Duration::from_secs(10),
    )
}

/// Whether a read of `/proc/<pid>/stat` shows the task gone. Only a missing entry or ESRCH (a
/// task mid-release) counts: another error, such as running out of file descriptors, says
/// nothing about the task, so it panics rather than pass a live one. Bytes, as a name need
/// not be UTF-8.
pub fn stat_gone(read: std::io::Result<Vec<u8>>) -> bool {
    match read {
        Ok(stat) => dead(&String::from_utf8_lossy(&stat)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => true,
        Err(e) => panic!("cannot read a process's state: {e}"),
    }
}

/// Whether `gone` turns true within `within`, polled every 50 ms. Returns the last poll's own
/// answer: a fresh look after it can see a reaped zombie as `X`, or its pid reused.
pub fn settles(mut gone: impl FnMut() -> bool, within: std::time::Duration) -> bool {
    let until = std::time::Instant::now() + within;
    loop {
        let gone = gone();
        if gone || std::time::Instant::now() >= until {
            return gone;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Whether a `/proc/<pid>/stat` line shows a dead task: `Z` (zombie) or `X` (being reaped,
/// seen for a moment between `Z` and the pid's release; `x` on Linux 2.6.33 to 3.13). The
/// name in parentheses may hold `") "` itself, so the state follows the last one.
pub fn dead(stat: &str) -> bool {
    stat.rsplit_once(") ")
        .is_some_and(|(_, fields)| fields.starts_with(['Z', 'X', 'x']))
}

/// Run the test `test` of this binary, given by its full path, alone in a child process with
/// `envs` set: for a test that changes what belongs to the whole process. Returns the child's
/// output, as `Ok` when the test passed and as `Err` when it failed. Panics when no test ran:
/// libtest exits 0 when a name matches nothing, so a rename would otherwise pass.
#[track_caller]
pub fn rerun<V: AsRef<std::ffi::OsStr>>(
    test: &str,
    envs: impl IntoIterator<Item = (&'static str, V)>,
) -> Result<std::process::Output, std::process::Output> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .envs(envs)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.contains("test result: ok. 1 passed;") {
        return Ok(out);
    }
    assert!(
        !out.status.success() && stdout.contains("test result: FAILED. 0 passed; 1 failed;"),
        "the child did not run the test {test} to its end: {out:?}"
    );
    Err(out)
}

/// Write `bytes` to `path` as an executable file: for a program, a script or a loader that the test
/// then runs.
///
/// A child writes it, so this process never holds a write fd to it. Another test thread that forks
/// while such an fd is open keeps a copy until its exec, and an exec of the file in that window
/// fails with ETXTBSY (Text file busy).
#[track_caller]
pub fn write_program(path: &std::path::Path, bytes: impl AsRef<[u8]>) {
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::io::Write::write_all(&mut stdin, bytes.as_ref()).unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "writing {}: {status}", path.display());
}

/// An address on `127.0.0.1` that refuses each connection while the socket is held. The socket is bound
/// and never listens, so no parallel test gets its port, as it can get the port of a closed listener.
/// A listener of std can still bind this very address, and after it the address refuses again.
pub fn refusing_address() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    // As std does for a listener. Linux lets the two share an address only if both set it.
    socket.set_reuseaddr(true).unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

/// An https address in front of a plain server.
pub struct HttpsFront {
    pub address: std::net::SocketAddr,
    /// The certificate, which signs itself: the value for `SSL_CERT_FILE`.
    pub cert: std::path::PathBuf,
}

/// Serve https on `127.0.0.2` for each of the servers `to`, with one certificate in `dir`. scratchsmith
/// takes only `localhost`, `127.0.0.1` and `::1` for a local registry, so it speaks https here.
/// The certificate also names `api.github.com`, for a test proxy that leads there.
/// `None` without an `openssl` that makes the certificate. The servers run until the process ends.
pub fn https_front<const N: usize>(
    dir: &std::path::Path,
    to: [std::net::SocketAddr; N],
) -> Option<[HttpsFront; N]> {
    use tokio_rustls::rustls::{self, pki_types, pki_types::pem::PemObject};
    // Not a CA: a server's own certificate must not be one.
    let config =
        "[req]\nprompt=no\ndistinguished_name=name\nx509_extensions=ext\n[name]\nCN=front\n\
                  [ext]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.2,DNS:api.github.com\n";
    std::fs::write(dir.join("front.cnf"), config).unwrap();
    let made = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        ])
        .args([
            "-config",
            "front.cnf",
            "-keyout",
            "front.key",
            "-out",
            "front.pem",
        ])
        .current_dir(dir)
        .output();
    if !made.is_ok_and(|out| out.status.success()) {
        return None;
    }
    let cert = dir.join("front.pem");
    let chain = vec![pki_types::CertificateDer::from_pem_file(&cert).unwrap()];
    let key = pki_types::PrivateKeyDer::from_pem_file(dir.join("front.key")).unwrap();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    Some(to.map(|to| {
        let listener = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let tls = tls.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((from, _)) = listener.accept().await {
                    let tls = tls.clone();
                    // A client that goes away ends only its own connection.
                    tokio::spawn(async move {
                        let mut from = tls.accept(from).await.ok()?;
                        let mut to = tokio::net::TcpStream::connect(to).await.ok()?;
                        tokio::io::copy_bidirectional(&mut from, &mut to).await.ok()
                    });
                }
            });
        });
        HttpsFront {
            address,
            cert: cert.clone(),
        }
    }))
}

/// What Linux uses to give up on a TCP connection.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpLimits {
    /// `TCP_USER_TIMEOUT` in milliseconds. 0 is the default of Linux, where a peer that answers can
    /// keep its window closed for any time.
    pub user_timeout: i32,
    /// Whether keepalive is on, its idle time and its interval in seconds, and its probes.
    pub keepalive: [i32; 4],
}

/// The limits on the connection that `get` opens to the address that it gets, for one request. They
/// are read from the open socket, so a new default of an HTTP library shows here too.
pub fn tcp_limits(get: impl FnOnce(&str)) -> TcpLimits {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, BorrowedFd};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        assert!(conn.read(&mut [0; 4096]).unwrap() > 0, "no request");
        // The client's end is in this process too: the socket whose peer is the listener.
        let client = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let link = std::fs::read_link(&path).ok()?;
                let fd = path.file_name()?.to_str()?.parse().ok()?;
                link.to_str()?.starts_with("socket:").then_some(fd)
            })
            .filter_map(|fd| {
                // SAFETY: only duplicated. If another thread has closed it, that fails with EBADF.
                let fd = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned();
                fd.ok().map(std::net::TcpStream::from)
            })
            .find(|socket| socket.peer_addr().is_ok_and(|peer| peer == address))
            .expect("the client's socket");
        let read = |level, name| {
            let (mut value, mut len) = (-1_i32, 4);
            // SAFETY: `value` and `len` outlive the call, and `len` is the size of `value`.
            let done = unsafe {
                libc::getsockopt(
                    client.as_raw_fd(),
                    level,
                    name,
                    (&raw mut value).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
            value
        };
        let limits = TcpLimits {
            user_timeout: read(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
            keepalive: [
                read(libc::SOL_SOCKET, libc::SO_KEEPALIVE),
                read(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
                read(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
                read(libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
            ],
        };
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        limits
    });
    get(&address.to_string());
    server.join().unwrap()
}

/// Whether `BLESS` asks a golden check to rewrite its golden. Panics under `CI`: a rewrite
/// skips the compare, so a CI job that exported `BLESS` would pass any contract break.
#[track_caller]
pub fn blessing() -> bool {
    let bless = std::env::var_os("BLESS").is_some();
    assert!(
        !(bless && in_ci()),
        "BLESS and CI are both set. BLESS rewrites a golden and skips the compare, so the check \
         would pass any break. Unset BLESS in the CI job."
    );
    bless
}

/// Compare the JSON Schema of each contract surface (a `--format json` report or
/// `scratchsmith.toml`), or of the record of `pack --provenance`, with its golden `tests/<golden>`, and fail once with every change.
/// `BLESS=1` rewrites the goldens. `normalize` first drops what is not part of the contract
/// (doc comments, field order, the Rust type names in `title`), so such an edit needs no
/// regen. A renamed type still changes its `$defs` key and needs one.
pub fn check_schema_goldens(schemas: Vec<(&str, serde_json::Value)>) {
    let bless = blessing();
    let mut changes = Vec::new();
    for (golden, mut schema) in schemas {
        normalize(&mut schema);
        let path = format!("{}/tests/{golden}", env!("CARGO_MANIFEST_DIR"));
        if bless {
            let text = serde_json::to_string_pretty(&schema).unwrap() + "\n";
            std::fs::write(&path, text).expect("writing the schema golden");
            continue;
        }
        let expected: serde_json::Value = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).expect("parsing the schema golden"),
            Err(e) => panic!("reading tests/{golden}: {e}. Write it with BLESS=1."),
        };
        let mut found = Vec::new();
        schema_changes("", Some(&expected), Some(&schema), &mut found);
        if !found.is_empty() {
            changes.push(format!("tests/{golden}:\n{}", found.join("\n")));
        }
    }
    assert!(
        changes.is_empty(),
        "\n\nThe JSON Schema changed:\n{}\n\
         If this is an INTENTIONAL, reviewed change:\n  \
         1. A removed or renamed field or key, a changed type, a field that is no longer\n     \
            optional, a report field that may now be left out (it leaves `required`), a\n     \
            removed enum value or a changed default is a MAJOR change and needs the\n     \
            deprecation cycle in COMPATIBILITY.md. In tests/provenance.schema.json, it needs a\n     \
            new `buildType` instead.\n  \
         2. An added field, key or enum value is additive. Check that it is, then regenerate\n     \
            the goldens: BLESS=1 cargo test --lib schema_golden\n  \
         3. A changed `$defs` name alone comes from a renamed Rust type and is not a contract\n     \
            change. Regenerate the goldens.\n",
        changes.join("\n")
    );
}

/// The schema without what is not part of the contract: `description`s (doc comments),
/// `title`s (Rust type names) and the order of `required` and `enum`. A unit enum is always
/// one sorted `enum`: schemars writes it as a `oneOf` when a variant has a doc comment, with
/// a `const` for each documented variant and one `enum` of the rest.
pub fn normalize(v: &mut serde_json::Value) {
    use serde_json::{json, Value};
    match v {
        Value::Object(map) => {
            // Only a string: an object here is a property with that name.
            for key in ["description", "title"] {
                if map.get(key).is_some_and(Value::is_string) {
                    map.remove(key);
                }
            }
            map.values_mut().for_each(normalize);
            let values: Option<Vec<Value>> = match map.get("oneOf") {
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| match item.as_object() {
                        Some(o) if o.len() == 2 && o.get("type") == Some(&json!("string")) => {
                            match (o.get("const"), o.get("enum")) {
                                (Some(one), None) => Some(vec![one.clone()]),
                                (None, Some(Value::Array(some))) => Some(some.clone()),
                                _ => None,
                            }
                        }
                        _ => None,
                    })
                    .collect::<Option<Vec<Vec<Value>>>>()
                    .map(|lists| lists.concat()),
                _ => None,
            };
            if let Some(values) = values {
                map.remove("oneOf");
                map.insert("enum".into(), Value::Array(values));
                map.insert("type".into(), json!("string"));
            }
            for key in ["required", "enum"] {
                if let Some(Value::Array(list)) = map.get_mut(key) {
                    list.sort_by_key(Value::to_string);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

// Each difference by its path in the schema, at the highest level that differs, so a removed
// field is one line and not one per keyword under it.
fn schema_changes(
    path: &str,
    golden: Option<&serde_json::Value>,
    now: Option<&serde_json::Value>,
    out: &mut Vec<String>,
) {
    let at = if path.is_empty() { "(root)" } else { path };
    match (golden, now) {
        (Some(serde_json::Value::Object(a)), Some(serde_json::Value::Object(b))) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                schema_changes(&path, a.get(key), b.get(key), out);
            }
        }
        (Some(a), Some(b)) if a != b => out.push(format!("  changed {at}: {a} -> {b}")),
        (Some(a), None) => out.push(format!("  removed {at} (was {a})")),
        (None, Some(b)) => out.push(format!("  added {at}: {b}")),
        _ => {}
    }
}
