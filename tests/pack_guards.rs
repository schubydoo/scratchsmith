//! Security checks of `pack`, run through the command. The unit tests in `src/` call most of these
//! checks directly. These show that the command reaches the checks of TASK-442 on their routes.
//! Every program and library is an ELF built here, and every packaging tool is a fake, so no test
//! needs Docker, a compiler, or a package manager.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;
use common::{dso32_bytes, fake_rpm, fake_tools_dir, skip_required};

const X86_64: u16 = 62;
const AARCH64: u16 = 183;

// The glibc loader of a machine, as PT_INTERP names it.
fn loader(machine: u16) -> &'static str {
    match machine {
        X86_64 => "/lib64/ld-linux-x86-64.so.2",
        _ => "/lib/ld-linux-aarch64.so.1",
    }
}

// This host's machine and the other one, for which `ldconfig` cannot write the cache.
fn machines() -> (u16, u16) {
    if cfg!(target_arch = "x86_64") {
        (X86_64, AARCH64)
    } else {
        (AARCH64, X86_64)
    }
}

// The parts of a 64-bit ET_DYN ELF that the resolver and the stager read.
#[derive(Clone, Copy, Default)]
struct Elf<'a> {
    machine: u16,
    interp: Option<&'a str>,
    needed: Option<&'a str>,
    soname: Option<&'a [u8]>,
    runpath: Option<&'a str>,
}

// An ELF for `machine` that names nothing: a library, a loader or a static program.
fn plain(machine: u16) -> Elf<'static> {
    Elf {
        machine,
        ..Elf::default()
    }
}

impl Elf<'_> {
    fn bytes(self) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut dynamic: Vec<(u64, u64)> = Vec::new();
        for (tag, text) in [
            (1, self.needed.map(str::as_bytes)),
            (14, self.soname),
            (29, self.runpath.map(str::as_bytes)),
        ] {
            if let Some(text) = text {
                dynamic.push((tag, strings.len() as u64));
                strings.extend(text);
                strings.push(0);
            }
        }
        let interp = self.interp.map(|i| [i.as_bytes(), b"\0"].concat());
        let interp = interp.unwrap_or_default();
        let phnum: u16 = if interp.is_empty() { 2 } else { 3 };
        let interp_at = 64 + usize::from(phnum) * 56;
        let dyn_at = (interp_at + interp.len()).next_multiple_of(8);
        // DT_STRTAB, DT_STRSZ and DT_NULL follow the entries above.
        let dyn_len = (dynamic.len() + 3) * 16;
        let str_at = dyn_at + dyn_len;
        dynamic.extend([(5, str_at as u64), (10, strings.len() as u64), (0, 0)]);
        let total = (str_at + strings.len()) as u64;

        let mut b = b"\x7fELF\x02\x01\x01".to_vec();
        b.resize(16, 0);
        b.extend(3u16.to_le_bytes()); // ET_DYN
        b.extend(self.machine.to_le_bytes());
        b.extend(1u32.to_le_bytes());
        for word in [0u64, 64, 0] {
            b.extend(word.to_le_bytes()); // e_entry, e_phoff, e_shoff
        }
        b.extend(0u32.to_le_bytes());
        for half in [64, 56, phnum, 64, 0, 0] {
            b.extend(half.to_le_bytes());
        }
        let (i, il) = (interp_at as u64, interp.len() as u64);
        let (d, dl) = (dyn_at as u64, dyn_len as u64);
        for (p_type, p_flags, words) in [
            (3u32, 4u32, [i, i, i, il, il, 1]),      // PT_INTERP
            (1, 5, [0, 0, 0, total, total, 0x1000]), // PT_LOAD
            (2, 6, [d, d, d, dl, dl, 8]),            // PT_DYNAMIC
        ] {
            if p_type == 3 && interp.is_empty() {
                continue;
            }
            b.extend(p_type.to_le_bytes());
            b.extend(p_flags.to_le_bytes());
            for word in words {
                b.extend(word.to_le_bytes());
            }
        }
        b.extend(interp);
        b.resize(dyn_at, 0);
        for (tag, val) in dynamic {
            b.extend(tag.to_le_bytes());
            b.extend(val.to_le_bytes());
        }
        b.extend(strings);
        b
    }
}

fn put(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

// `path`, an absolute path of the image or the host, under `root`.
fn under(root: &Path, path: impl AsRef<Path>) -> PathBuf {
    root.join(path.as_ref().strip_prefix("/").unwrap())
}

fn text(out: &Output) -> String {
    [&out.stdout[..], &out.stderr]
        .map(String::from_utf8_lossy)
        .concat()
}

// TASK-327, 359, 377: the directory the image is staged in, the one that holds the archive for
// the engine, the rpm database's and the Go build's are owner-only when the umask masks nothing.
#[test]
fn every_temporary_directory_is_owner_only_whatever_the_umask() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, scratch, modes) = (base.join("root"), base.join("scratch"), base.join("modes"));
    std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
    put(&root.join("etc/os-release"), "ID=x\n");
    std::fs::create_dir(&scratch).unwrap();
    let app = root.join("app");
    put(&app, plain(machines().0).bytes());
    let rpm = fake_rpm(&base);
    // The fake answers `-qf` as a first argument, and `--root` comes before it here.
    rpm.answer(r#"*" -qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;"#);
    // Each tool runs while the directory it logs is in use.
    let log = r#"mode() { echo "$1 $(/bin/ls -ld "$2")" >> "$MODES"; }"#;
    let docker = format!(
        r#"{log}
mode archive "$3"; mode engine "${{3%/*}}"; mode stage "$TMPDIR"/.tmp*/rootfs/.."#
    );
    let rpmdb = format!(
        r#"{log}
case "$*" in
  *--exportdb*) /bin/cat "$FAKE_HEADERS" ;;
  *) mode rpm "$3"; /bin/cat > /dev/null; /bin/mkdir -p "$3$FAKE_DB"; echo x > "$3$FAKE_DB/rpmdb.sqlite" ;;
esac"#
    );
    let go = format!(
        r#"{log}
case "$1" in
  env) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"amd64"}}' ;;
  install) mode go "$GOBIN/.."; exit 1 ;;
esac"#
    );
    fake_tools_dir(
        &base,
        &[("docker", &docker), ("rpmdb", &rpmdb), ("go", &go)],
    );
    let run = |args: &[&str]| {
        Command::new("/bin/sh")
            .args(["-c", r#"umask 000; exec "$0" "$@""#])
            .args([env!("CARGO_BIN_EXE_scratchsmith"), "pack"])
            .args(args)
            .env("PATH", &rpm.tools)
            .env("FAKE_DB", "/var/lib/rpm")
            .env("FAKE_HEADERS", &rpm.headers)
            .env("FAKE_LOG", &rpm.log)
            .env("MODES", &modes)
            .env("TMPDIR", &scratch)
            .output()
            .unwrap()
    };
    let packed = run(&[
        "--sysroot",
        root.to_str().unwrap(),
        "--packages",
        "image",
        "--runtime",
        "docker",
        app.to_str().unwrap(),
    ]);
    assert!(packed.status.success(), "{}", text(&packed));
    // The build fails once the fake has seen its directory.
    let built = run(&["go", "example.com/app@v1.0.0"]);
    assert_eq!(built.status.code(), Some(1), "{}", text(&built));

    let logged = std::fs::read_to_string(&modes).unwrap();
    let logged: Vec<_> = logged
        .lines()
        .map(|line| line.split_once(' ').unwrap())
        .map(|(what, ls)| (what, ls.get(..10).unwrap_or(ls)))
        .collect();
    assert_eq!(
        logged,
        [
            ("rpm", "drwx------"),
            ("archive", "-rw-------"),
            ("engine", "drwx------"),
            ("stage", "drwx------"),
            ("go", "drwx------"),
        ]
    );
}

// TASK-379: `--tmp` sets mode 1777 on a directory only. A program at `/tmp` in the root, or a
// link there that `--symlinks preserve` keeps, is refused and keeps its mode. The link leads to a
// program: no way was found to stage a link to a directory there, which `O_NOFOLLOW` would refuse.
#[test]
fn tmp_refuses_a_program_or_a_link_staged_at_tmp() {
    let elf = plain(machines().0);
    for link in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let named = root.join("tmp");
        let real = if link { "a/app" } else { "tmp" };
        put(&root.join(real), elf.bytes());
        if link {
            symlink("a/app", &named).unwrap();
        }
        let args = ["--packages", "none", "--symlinks", "preserve", "--tmp"];
        let out = pack(&base, &root, &named, &args);
        let said = text(&out);
        assert_eq!(out.status.code(), Some(1), "link {link}: {said}");
        assert!(said.contains("/tmp, and it is not a directory"), "{said}");
        let mode = std::fs::metadata(base.join("rootfs").join(real))
            .unwrap()
            .permissions();
        assert_ne!(mode.mode() & 0o7777, 0o1777, "link {link}");
    }
}

// A program for `machine` in `root` that needs `libx.so.1` and has `runpath`, with the loader it
// names. The library is the caller's.
fn program(root: &Path, machine: u16, runpath: &str) -> PathBuf {
    let app = root.join("a/app");
    let elf = Elf {
        interp: Some(loader(machine)),
        needed: Some("libx.so.1"),
        runpath: Some(runpath),
        ..plain(machine)
    };
    put(&app, elf.bytes());
    put(&under(root, loader(machine)), plain(machine).bytes());
    app
}

// `pack --rootfs` of `app` against `root`, with the fake tools in `base`.
fn pack(base: &Path, root: &Path, app: &Path, args: &[&str]) -> Output {
    let ldconfig = r#"echo run >> "$LDCONFIG_LOG"; : > "$2/etc/ld.so.cache""#;
    pack_with(base, root, app, args, &[("ldconfig", ldconfig)])
}

fn pack_with(
    base: &Path,
    root: &Path,
    app: &Path,
    args: &[&str],
    tools: &[(&str, &str)],
) -> Output {
    let tools = fake_tools_dir(base, tools);
    Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o"])
        .arg(base.join("rootfs"))
        .arg("--sysroot")
        .arg(root)
        .args(args)
        .arg(app)
        .env("PATH", tools)
        .env("LDCONFIG_LOG", base.join("ldconfig.log"))
        .output()
        .unwrap()
}

// TASK-313: `pack` makes a link named for each library's soname before it writes the cache. It
// refuses a soname with a `..` part before both. For another architecture it does not refuse it, and makes no
// link for such a name.
#[test]
fn a_soname_with_a_dotdot_part_makes_no_link_on_either_cache_route() {
    let (host, foreign) = machines();
    let climbing: &[u8] = b"../../ESCAPED.so";
    for (machine, soname, refused) in [
        (host, climbing, true),
        (foreign, climbing, false),
        (host, b"libx.so.1", false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let app = program(&root, machine, "$ORIGIN/lib");
        let lib = Elf {
            soname: Some(soname),
            ..plain(machine)
        };
        put(&root.join("a/lib/libx.so.1"), lib.bytes());
        let out = pack(&base, &root, &app, &["--packages", "none"]);
        let case = format!(
            "machine {machine}, {}: {}",
            String::from_utf8_lossy(soname),
            text(&out)
        );
        assert_eq!(out.status.code(), Some(i32::from(refused)), "{case}");
        assert_eq!(
            text(&out).contains("libx.so.1 has the soname ../../ESCAPED.so"),
            refused,
            "{case}"
        );
        assert!(!base.join("ldconfig.log").exists(), "{case}");
        let escaped = walkdir::WalkDir::new(&base)
            .into_iter()
            .any(|e| e.unwrap().file_name() == "ESCAPED.so");
        assert!(!escaped, "{case}");
    }
}

// `ldconfig` caches a 32-bit library in a 64-bit image too, so `pack` makes its link, and the cache
// that it writes itself lists it.
#[test]
fn a_32_bit_include_library_gets_its_soname_link() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    let host = machines().0;
    let app = program(&root, host, "$ORIGIN/lib");
    put(&root.join("a/lib/libx.so.1"), plain(host).bytes());
    let small = if host == X86_64 { 3 } else { 40 }; // EM_386, EM_ARM
    let lib = "/opt/small/libsmall.so.1.0";
    put(&under(&root, lib), dso32_bytes(small, "libsmall.so.1"));
    let out = pack(
        &base,
        &root,
        &app,
        &["--packages", "none", "--include", lib],
    );
    assert!(out.status.success(), "{}", text(&out));
    let link = std::fs::read_link(base.join("rootfs/opt/small/libsmall.so.1"));
    assert_eq!(link.unwrap(), Path::new("libsmall.so.1.0"));
    let cache = std::fs::read(base.join("rootfs/etc/ld.so.cache")).unwrap();
    let listed = scratchsmith::ldcache::parse(&cache).unwrap();
    let small = listed.iter().find(|e| e.soname == b"libsmall.so.1");
    let small = small.unwrap_or_else(|| panic!("{listed:?}"));
    assert_eq!(small.path, b"/opt/small/libsmall.so.1");
    assert_eq!(small.flags, 3); // FLAG_ELF_LIBC6, and no 64-bit type.
}

// TASK-1112, TASK-1204: with `--sysroot`, the image is the same whatever `ldconfig` the host has, also
// with a library for a CPU level.
#[test]
fn the_cache_of_a_sysroot_pack_depends_on_no_ldconfig() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    let host = machines().0;
    let app = program(&root, host, "$ORIGIN/lib");
    put(&root.join("a/lib/libx.so.1"), plain(host).bytes());
    let (baseline, copy) = ("/opt/liby.so.1", "/opt/glibc-hwcaps/x86-64-v3/liby.so.1");
    for lib in [baseline, copy] {
        put(&under(&root, lib), plain(host).bytes());
    }
    let caches = |more: &[&str]| {
        let args = [&["--packages", "none"], more].concat();
        let cache = |name: &str, tools: &[(&str, &str)]| {
            let base = base.join(format!("{name}{}", more.len()));
            std::fs::create_dir(&base).unwrap();
            let out = pack_with(&base, &root, &app, &args, tools);
            assert!(out.status.success(), "{name}: {}", text(&out));
            std::fs::read(base.join("rootfs/etc/ld.so.cache")).unwrap()
        };
        let one = cache("one", &[("ldconfig", r#"echo 1 > "$2/etc/ld.so.cache""#)]);
        let two = cache("two", &[("ldconfig", r#"echo 2 > "$2/etc/ld.so.cache""#)]);
        assert!(one == two);
        assert!(one == cache("fails", &[("ldconfig", "exit 1")]));
        // The host can still have one in /usr/sbin.
        assert!(one == cache("none", &[]));
        scratchsmith::ldcache::parse(&one).unwrap()
    };
    let plain = caches(&[]);
    let library = plain.iter().find(|e| e.soname == b"libx.so.1");
    assert_eq!(library.unwrap().path, b"/a/lib/libx.so.1");
    let levels = caches(&["--include", baseline, "--include", copy]);
    let listed = levels.iter().filter(|e| e.soname == b"liby.so.1");
    let listed = listed.map(|e| (&e.path[..], e.level.as_ref().map(|level| &level.name[..])));
    let want = [
        (copy.as_bytes(), Some(&b"x86-64-v3"[..])),
        (baseline.as_bytes(), None),
    ];
    assert_eq!(listed.collect::<Vec<_>>(), want);
}

// TASK-1112, TASK-1204. With `--sysroot`, a library in a `glibc-hwcaps` directory needs no `ldconfig`
// either, nor does a link there to the baseline. A pack from the host's own root runs it.
#[test]
fn ldconfig_runs_only_without_a_root() {
    let host = machines().0;
    let (level, baseline) = ("opt/glibc-hwcaps/x/liby.so.1", "opt/liby.so.1");
    for (case, own_root, files, ran) in [
        ("plain", true, &[baseline][..], false),
        ("copy", true, &[baseline, level], false),
        ("link", true, &[baseline, level], false),
        ("needed", true, &[], false),
        ("host", false, &[], true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let folder = match case {
            "needed" => "glibc-hwcaps/x",
            _ => "lib",
        };
        let app = program(&root, host, &format!("$ORIGIN/{folder}"));
        put(
            &root.join("a").join(folder).join("libx.so.1"),
            plain(host).bytes(),
        );
        for file in files {
            if case == "link" && *file == level {
                std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
                symlink("../../liby.so.1", root.join(file)).unwrap();
            } else {
                put(&root.join(file), plain(host).bytes());
            }
        }
        let includes: Vec<String> = files.iter().map(|file| format!("/{file}")).collect();
        let mut args = vec!["--packages", "none"];
        args.extend(includes.iter().flat_map(|file| ["--include", file]));
        let from = if own_root { &root } else { Path::new("/") };
        let out = pack(&base, from, &app, &args);
        assert!(out.status.success(), "{case}: {}", text(&out));
        assert_eq!(base.join("ldconfig.log").exists(), ran, "{case}");
    }
}

// A static program of this machine, class and byte order: a header and one PT_LOAD.
fn static_program(machine: u16, is_64: bool, big: bool) -> Vec<u8> {
    fn put_int(b: &mut Vec<u8>, value: u64, width: usize, big: bool) {
        let bytes = value.to_be_bytes();
        let bytes = &bytes[8 - width..];
        if big {
            b.extend(bytes);
        } else {
            b.extend(bytes.iter().rev());
        }
    }
    let (word, header, entry) = if is_64 { (8, 64, 56) } else { (4, 52, 32) };
    let mut b = b"\x7fELF".to_vec();
    b.extend([1 + u8::from(is_64), 1 + u8::from(big), 1]);
    b.resize(16, 0);
    let size = header + entry;
    // ET_EXEC, the machine, EV_CURRENT, e_entry, e_phoff, e_shoff, e_flags, the sizes and counts.
    let mut fields = vec![(2, 2), (machine.into(), 2), (1, 4)];
    fields.extend([(0x10000, word), (header, word), (0, word), (0, 4)]);
    fields.extend([header, entry, 1, 0, 0, 0].map(|v| (v, 2)));
    // PT_LOAD, whose flags come second in a 64-bit file and after the sizes in a 32-bit one.
    fields.push((1, 4));
    if is_64 {
        fields.push((5, 4));
    }
    fields.extend([0, 0x10000, 0x10000, size, size].map(|v| (v, word)));
    if !is_64 {
        fields.push((5, 4));
    }
    fields.push((0x1000, word));
    for (value, width) in fields {
        put_int(&mut b, value, width, big);
    }
    b
}

// TASK-1196: the config and the index of an archive name the program's architecture, and another
// machine keeps the host's with a warning. `--no-build` marks no image, so it does not warn.
#[test]
fn a_static_program_gives_the_image_its_own_architecture() {
    let host = if cfg!(target_arch = "x86_64") {
        "amd64"
    } else {
        "arm64"
    };
    for (machine, is_64, big, own) in [
        (3, false, false, Some("386")),
        (40, false, false, Some("arm")),
        (243, true, false, Some("riscv64")),
        (21, true, false, Some("ppc64le")),
        (22, true, true, Some("s390x")),
        (21, true, true, None), // big-endian ppc64
        (8, false, true, None), // MIPS
        // TASK-1212: big-endian aarch64, which keeps its mark and warns.
        (183, true, true, Some("arm64")),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (app, archive) = (tmp.path().join("app"), tmp.path().join("app.tar"));
        put(&app, static_program(machine, is_64, big));
        let pack = |to: &[&std::ffi::OsStr]| {
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .current_dir(tmp.path())
                .args(["pack", "--packages", "none"])
                .args(to)
                .arg(&app)
                .output()
                .unwrap();
            assert!(out.status.success(), "{machine}: {}", text(&out));
            text(&out)
        };
        let warning = format!("so the image is marked {host}");
        let said = pack(&["--oci-archive".as_ref(), archive.as_ref()]);
        assert_eq!(said.contains(&warning), own.is_none(), "{machine}: {said}");
        let misfit = "is a 64-bit, big-endian AARCH64 program, and the image is marked arm64";
        assert_eq!(said.contains(misfit), machine == 183, "{machine}: {said}");
        let (blobs, manifest) = common::read_oci_archive(&archive);
        let config = common::oci_blob(&blobs, &manifest["config"]["digest"]);
        let index: serde_json::Value = serde_json::from_slice(&blobs["index.json"]).unwrap();
        let platform = &index["manifests"][0]["platform"];
        let want = own.unwrap_or(host);
        assert_eq!(config["architecture"], want, "{machine}");
        assert_eq!(platform["architecture"], want, "{machine}");
        assert!(platform.get("variant").is_none() && config.get("variant").is_none());
        let rootfs = tmp.path().join("rootfs");
        let said = pack(&["--no-build".as_ref(), "--output".as_ref(), rootfs.as_ref()]);
        assert!(!said.contains(&warning), "{machine}: {said}");
    }
}

// TASK-1196: nerdctl leaves out an image for another platform unless `load` names it. docker and
// podman load any image, and an old docker does not know the option.
#[test]
fn only_nerdctl_gets_the_platform_at_the_load() {
    let tmp = tempfile::tempdir().unwrap();
    let script = r#"[ "$1" = load ] && echo "$@" >> "$LOG""#;
    let engines = ["docker", "podman", "nerdctl"];
    let tools = fake_tools_dir(tmp.path(), &engines.map(|engine| (engine, script)));
    let (small, own) = (tmp.path().join("small"), tmp.path().join("own"));
    put(&small, static_program(3, false, false)); // 386
    put(&own, static_program(machines().0, true, false));
    for engine in engines {
        for (app, foreign) in [(&small, true), (&own, false)] {
            let log = tmp.path().join("log");
            put(&log, "");
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--packages", "none", "--runtime", engine])
                .arg(app)
                .env("PATH", &tools)
                .env("LOG", &log)
                .output()
                .unwrap();
            assert!(out.status.success(), "{engine}: {}", text(&out));
            let args = std::fs::read_to_string(&log).unwrap();
            assert!(args.starts_with("load -i "), "{engine}: {args}");
            assert_eq!(
                args.contains(" --platform linux/386"),
                engine == "nerdctl" && foreign,
                "{engine}: {args}"
            );
            assert_eq!(args.contains("--platform"), args.contains("linux/386"));
        }
    }
}

// TASK-371: the foreign-arch cache writer names a link it cannot make with the path escaped. The
// stager's own soname link (TASK-361), made on every architecture before the cache step, has only
// the unit test `stager::tests::a_failed_soname_link_escapes_its_path`.
#[test]
fn a_soname_link_that_cannot_be_made_is_escaped_in_the_error() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    let machine = machines().1;
    let app = program(&root, machine, "$ORIGIN/lib");
    // Longer than a file name may be.
    let soname = [&b"lib\x1b[2J"[..], &[b'x'; 300]].concat();
    let lib = Elf {
        soname: Some(&soname),
        ..plain(machine)
    };
    put(&root.join("a/lib/libx.so.1"), lib.bytes());
    let out = pack(&base, &root, &app, &["--packages", "none"]);
    let said = text(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("linking") && !said.contains('\x1b'),
        "{said:?}"
    );
}

// A link in the root, and what `pack` says about the file it leads to.
#[derive(Clone, Copy)]
struct Leak<'a> {
    // The program's RUNPATH, and a copy of `libx.so.1` in the root, if any.
    runpath: &'a str,
    copy: Option<&'a str>,
    // The link, the path in the store that it names, and the file it reaches there.
    link: &'a str,
    to: &'a str,
    stored: (&'a str, Elf<'a>),
    // A file of the root at the host's path of `stored`, which an absolute link names there.
    twin: Option<Elf<'a>>,
    said: &'a str,
}

impl Leak<'_> {
    // What `pack` prints with the store inside the root, or on the host.
    fn pack(&self, inside: bool) -> String {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let app = program(&root, X86_64, self.runpath);
        if let Some(copy) = self.copy {
            put(&root.join(copy), plain(X86_64).bytes());
        }
        let store = base.join("host");
        let (file, elf) = self.stored;
        let in_root = under(&root, &store).join(file);
        if inside {
            put(&in_root, elf.bytes());
        } else {
            put(&store.join(file), elf.bytes());
            if let Some(twin) = self.twin {
                put(&in_root, twin.bytes());
            }
        }
        let link = root.join(self.link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(store.join(self.to), &link).unwrap();
        text(&pack(&base, &root, &app, &["--packages", "none"]))
    }
}

// TASK-349, 365, 366: a link in the root that leads out of it brings no hint, note or warning
// about the host file it names. The same link to the same file inside the root does bring it.
// `pack` refuses a musl program with `--sysroot`, so musl's arch warning has no route here.
#[test]
fn a_link_out_of_the_root_brings_no_hint_note_or_warning() {
    let lib = plain(X86_64);
    let hwcaps = Leak {
        runpath: "$ORIGIN/lib",
        copy: None,
        link: "a/lib/glibc-hwcaps",
        to: "hw",
        stored: ("hw/x86-64-v3/libx.so.1", lib),
        twin: None,
        said: "x86-64-v3",
    };
    let hwcaps_copy = Leak {
        link: "a/lib/glibc-hwcaps/x86-64-v3/libx.so.1",
        to: "libx.so.1",
        stored: ("libx.so.1", lib),
        ..hwcaps
    };
    let hwcaps_note = Leak {
        copy: Some("a/lib/libx.so.1"),
        ..hwcaps
    };
    let platform = Leak {
        runpath: "$ORIGIN/$PLATFORM",
        link: "a/haswell",
        to: "haswell",
        stored: ("haswell/libx.so.1", lib),
        said: "haswell",
        ..hwcaps
    };
    let platform_note = Leak {
        copy: Some("a/x86_64/libx.so.1"),
        ..platform
    };
    // `ldconfig` lists a file by its SONAME, so the hint names the one the file has.
    let renamed = Elf {
        soname: Some(b"libother.so.9"),
        ..lib
    };
    let cache = Leak {
        runpath: "$ORIGIN/x:y",
        link: "a/x:y/libx.so.1",
        to: "libx.so.1",
        stored: ("libx.so.1", renamed),
        said: "libother.so.9",
        ..hwcaps
    };
    let cache_twin = Leak {
        twin: Some(lib),
        ..cache
    };
    let arch = Leak {
        link: "a/lib/libx.so.1",
        to: "libx.so.1",
        stored: ("libx.so.1", plain(AARCH64)),
        twin: Some(lib),
        said: "64-bit AARCH64",
        ..hwcaps
    };
    for (what, leak) in [
        ("glibc-hwcaps hint", hwcaps),
        ("glibc-hwcaps hint for one copy", hwcaps_copy),
        ("glibc-hwcaps note", hwcaps_note),
        ("$PLATFORM hint", platform),
        ("$PLATFORM note", platform_note),
        ("cache hint", cache),
        ("cache hint with a file in both places", cache_twin),
        ("arch warning", arch),
    ] {
        for inside in [false, true] {
            let said = leak.pack(inside);
            assert_eq!(
                said.contains(leak.said),
                inside,
                "{what}, inside {inside}: {said}"
            );
        }
    }
}

// What a pack does with a package database.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Database {
    Read,
    Refused,
    // No refusal, but the tool cannot read it, so the lookup fails.
    Failed,
    // It holds nothing.
    Missing,
}

// Fakes of dpkg-query, or rpm and rpmdb, that name the package `a` and log the bytes of the database
// that they were given. With a file `unowned` in `base`, rpm finds no owner.
fn database_tools(base: &Path, tool: &str) -> PathBuf {
    let (log, headers) = (base.join("read"), base.join("headers"));
    let (log, headers) = (log.display(), headers.display());
    fake_rpm(base);
    let dpkg = format!(
        r#"[ "$1" = --version ] && exit
/bin/cat "${{1#--admindir=}}/status" >> '{log}' || exit 1
case " $* " in
  *" -S "*) echo "a: ${{*##* }}" ;;
  *" -W "*) printf 'a\ta\t1\tall\ta\n' ;;
  *" -s "*) printf 'Package: a\nStatus: install ok installed\nVersion: 1\n' ;;
esac"#
    );
    let rpm = format!(
        r#"case "$*" in --version) exit ;; --eval*) echo /var/lib/rpm; exit ;; esac
/bin/cat "$2/var/lib/rpm/rpmdb.sqlite" >> '{log}' || exit 1
case "$*" in
  *"--whatprovides rpm") echo rpm ;;
  *" -qf "*) [ ! -e '{unowned}' ] || {{ echo 'x is not owned by any package'; exit 1; }}
    printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
esac"#,
        unowned = base.join("unowned").display()
    );
    let rpmdb = format!(
        r#"case "$*" in
  *--exportdb) /bin/cat '{headers}' ;;
  --importdb*) /bin/mkdir -p "$3/var/lib/rpm"; /bin/cat > "$3/var/lib/rpm/rpmdb.sqlite" ;;
esac"#
    );
    let grype = r#"[ "$1" = version ] && echo "grype 0.99.0" || echo '{"matches":[]}'"#;
    // Only the one manager runs, so it is the one whose database is found.
    let broken = "exit 1";
    let is_dpkg = tool == "dpkg-query";
    fake_tools_dir(
        base,
        &[
            ("dpkg-query", if is_dpkg { &dpkg } else { broken }),
            ("rpm", if is_dpkg { broken } else { &rpm }),
            ("rpmdb", &rpmdb),
            ("grype", grype),
        ],
    )
}

// The database file `data` in the directory `admin` of `root` under `base`, behind the `link` of the
// test below. The one of the host is in `host`.
fn put_database(base: &Path, admin: &str, data: &str, link: &str) {
    let (root, host) = (base.join("root"), base.join("host"));
    put(&host.join(data), "host");
    let (admin, main) = (root.join(admin), root.join(admin).join(data));
    let to_dir = |at: &Path| {
        std::fs::create_dir_all(admin.parent().unwrap()).unwrap();
        symlink(at, &admin).unwrap();
    };
    let to_file = |at: &Path| {
        std::fs::create_dir_all(&admin).unwrap();
        symlink(at, &main).unwrap();
    };
    put(&root.join("srv/db").join(data), "root");
    let real = Path::new("/srv/db").join(data);
    match link {
        "no link" | "unlistable" => put(&main, "root"),
        "absolute" => to_file(&real),
        "relative" => to_file(&Path::new("../../../srv/db").join(data)),
        "chain" => {
            to_file(Path::new("/srv/one"));
            symlink("/srv/two", root.join("srv/one")).unwrap();
            symlink(Path::new("db").join(data), root.join("srv/two")).unwrap();
        }
        "directory" => to_dir(Path::new("/srv/db")),
        "directory on the way" => {
            std::fs::create_dir_all(root.join("var")).unwrap();
            symlink("/srv/lib", root.join("var/lib")).unwrap();
            let moved = Path::new("srv/lib").join(admin.file_name().unwrap());
            put(&root.join(moved).join(data), "root");
        }
        "also on the host" => {
            put(&under(&root, &host).join(data), "root");
            to_file(&host.join(data));
        }
        "only on the host" => to_file(&host.join(data)),
        "directory only on the host" => to_dir(&host),
        "chain to the host" => {
            to_file(Path::new("/srv/one"));
            symlink(host.join(data), root.join("srv/one")).unwrap();
        }
        "nowhere" => to_file(&base.join("none")),
        "loop" => to_file(Path::new(data)),
        "directory, then nowhere" => {
            to_dir(Path::new("/srv/other"));
            std::fs::create_dir(root.join("srv/other")).unwrap();
            symlink("/srv/none", root.join("srv/other").join(data)).unwrap();
        }
        "directory, then a chain to the host" => {
            to_dir(Path::new("/srv/other"));
            std::fs::create_dir(root.join("srv/other")).unwrap();
            symlink("/srv/one", root.join("srv/other").join(data)).unwrap();
            symlink(host.join(data), root.join("srv/one")).unwrap();
        }
        other => unreachable!("{other}"),
    }
}

// TASK-357, 358, 841: a link in the root's package database is read as inside the root, also where this
// host has another file at its target. One whose target only this host has is refused before the tool
// runs, and so is a directory that cannot be listed.
#[test]
fn a_package_database_behind_a_link_is_read_only_from_the_root() {
    use Database::{Failed, Missing, Read, Refused};
    let cases = [
        ("no link", Read, Read),
        ("absolute", Read, Read),
        ("relative", Read, Read),
        ("chain", Read, Read),
        ("directory", Read, Read),
        ("directory on the way", Read, Read),
        ("also on the host", Read, Read),
        ("only on the host", Refused, Refused),
        // rpm finds no directory to look in.
        ("directory only on the host", Refused, Missing),
        // Through 2.9.2, nothing said why these two find no packages (TASK-1063).
        ("chain to the host", Missing, Missing),
        ("nowhere", Missing, Missing),
        // rpm fails on the copy of a loop. scratchsmith finds no status for dpkg.
        ("loop", Missing, Failed),
        ("unlistable", Refused, Refused),
        // Through 2.7, the link to the directory was refused, so these keep the refusal.
        ("directory, then nowhere", Refused, Refused),
        ("directory, then a chain to the host", Refused, Refused),
    ];
    for (admin, data, tool) in [
        ("var/lib/dpkg", "status", "dpkg-query"),
        ("var/lib/rpm", "rpmdb.sqlite", "rpm"),
    ] {
        for (link, dpkg, rpm) in cases {
            let expected = if tool == "rpm" { rpm } else { dpkg };
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().canonicalize().unwrap();
            let root = base.join("root");
            let app = root.join("app");
            put(&app, plain(machines().0).bytes());
            put(&root.join("etc/os-release"), "ID=x\n");
            put_database(&base, admin, data, link);
            let admin = root.join(admin);
            let mode = |mode| {
                std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            if link == "unlistable" {
                mode(0o111);
                if std::fs::read_dir(&admin).is_ok() {
                    mode(0o755);
                    skip_required("this user lists a directory of mode 0111 (root?)");
                    continue;
                }
            }
            database_tools(&base, tool);
            let explicit = ["--packages", "report", "--packages", "image"];
            let gate = ["--scan", "--scan-fail-on", "critical"];
            for args in [&explicit[..], &gate] {
                let _ = std::fs::remove_dir_all(base.join("rootfs"));
                let _ = std::fs::remove_file(base.join("read"));
                let out = pack(&base, &root, &app, &[&["--format", "json"], args].concat());
                let said = text(&out);
                let case = format!("{tool}, {link}, {args:?}: {said}");
                let read = std::fs::read_to_string(base.join("read")).unwrap_or_default();
                assert_eq!(!read.is_empty(), expected == Read, "{read:?}: {case}");
                assert!(!read.contains("host"), "{read:?}: {case}");
                let refused = said.contains("refusing the package database under");
                assert_eq!(refused, expected == Refused, "{case}");
                let to_host = expected == Missing && link.ends_with("the host");
                let named = said.contains("which is on this host and not in the root");
                assert_eq!(named, to_host, "{case}");
                // The default lookup only warns, and with a gate it names 3.0.
                let explicit = args == explicit;
                let code = i32::from(explicit && expected != Read);
                assert_eq!(out.status.code(), Some(code), "{case}");
                let blind = !explicit && (to_host || matches!(expected, Refused | Failed));
                let warned = said.contains("the scan gate does not see the packages");
                assert_eq!(warned, blind, "{case}");
                if expected == Read {
                    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                    assert_eq!(report["packages"][0]["name"], "a", "{case}");
                }
            }
            if link == "unlistable" {
                mode(0o755);
            }
        }
    }
}

// A root with the program `app`, an os-release and the database files of `databases`.
fn root_with(base: &Path, databases: &[(&str, &str)]) -> (PathBuf, PathBuf) {
    let root = base.join("root");
    let app = root.join("app");
    put(&app, plain(machines().0).bytes());
    put(&root.join("etc/os-release"), "ID=x\n");
    for (at, bytes) in databases {
        put(&root.join(at), bytes);
    }
    (root, app)
}

// TASK-1038, 1063: a lookup that answers says which part of the root it did not read.
#[test]
fn a_lookup_names_the_database_that_it_leaves_out() {
    const RPM: &str = "var/lib/rpm/rpmdb.sqlite";
    const STATUS: &str = "var/lib/dpkg/status";
    let no_tool = "has a dpkg database beside the rpm one";
    let link = "which is on this host and not in the root";
    let spelled = "which names nothing when it is read inside the root";
    // `info` is where a chain of links leads for the `info` of dpkg.
    for (tool, databases, info, expected) in [
        ("rpm", &[(RPM, "x"), (STATUS, "x")][..], "", Some(no_tool)),
        ("rpm", &[(RPM, "x"), (STATUS, "")], "", None),
        ("rpm", &[(RPM, "x")], "", None),
        ("dpkg-query", &[(STATUS, "x")], "", None),
        // dpkg-query needs its `info` to name an owner.
        ("dpkg-query", &[(STATUS, "x")], "info", Some(link)),
        (
            "dpkg-query",
            &[(STATUS, "x")],
            "root/srv/info",
            Some(spelled),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (root, app) = root_with(&base, databases);
        if !info.is_empty() {
            std::fs::create_dir_all(root.join("srv")).unwrap();
            std::fs::create_dir(base.join(info)).unwrap();
            symlink(base.join(info), root.join("srv/one")).unwrap();
            symlink("/srv/one", root.join("var/lib/dpkg/info")).unwrap();
        }
        database_tools(&base, tool);
        for args in [&[][..], &["--packages", "image"]] {
            let _ = std::fs::remove_dir_all(base.join("rootfs"));
            let out = pack(&base, &root, &app, &[&["--format", "json"], args].concat());
            let case = format!("{tool}, {databases:?}, {info}, {args:?}: {}", text(&out));
            assert_eq!(out.status.code(), Some(0), "{case}");
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["packages"].is_null(), args.len() == 2, "{case}");
            let said = report["warnings"].to_string();
            for part in [no_tool, link, spelled] {
                let times = usize::from(expected == Some(part));
                assert_eq!(said.matches(part).count(), times, "{part}: {case}");
            }
        }
    }
}

// decision-293: with a database that is not read beside an rpm one that is, the gate is blind only if rpm
// does not even name the package of the C library.
#[test]
fn a_scan_gate_names_3_0_if_rpm_names_no_package_beside_an_unread_database() {
    const LIBC: &str = "usr/lib64/libc.so.6";
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let rpm = ("var/lib/rpm/rpmdb.sqlite", "x");
    let (root, app) = root_with(&base, &[rpm, (LIBC, "x")]);
    put(&base.join("host/status"), "x");
    database_tools(&base, "rpm");
    let status = root.join("var/lib/dpkg/status");
    std::fs::create_dir_all(status.parent().unwrap()).unwrap();
    let libc = format!("{}:/{LIBC}", root.join(LIBC).display());
    let libc = ["--add-file", &*libc];
    let gate = "--scan-fail-on=critical";
    let no_tool = format!(
        "--sysroot {} has a dpkg database beside the rpm one, but no `dpkg-query` here reads it",
        root.display()
    );
    let link = format!(
        "{} leads through a link to {}, which is on this host and not in the root",
        status.display(),
        base.join("host/status").display()
    );
    for why in [&no_tool, &link] {
        let _ = std::fs::remove_file(&status);
        if *why == no_tool {
            put(&status, "x");
        } else {
            symlink("/srv/one", &status).unwrap();
            std::fs::create_dir_all(root.join("srv")).unwrap();
            symlink(base.join("host/status"), root.join("srv/one")).unwrap();
        }
        for (owned, libc, args, announced) in [
            (false, &libc[..], &[gate][..], true),
            (false, &libc, &[gate, "--packages=sbom"], true),
            (false, &libc, &[gate, "--packages=image"], true),
            (false, &libc, &[gate, "--packages=report"], false),
            (false, &libc, &["--scan"], false),
            // A leftover database beside one that works.
            (true, &libc, &[gate], false),
            // No package has to own any of the files.
            (false, &[], &[gate], false),
        ] {
            let _ = std::fs::remove_dir_all(base.join("rootfs"));
            let _ = std::fs::remove_file(base.join("unowned"));
            if !owned {
                put(&base.join("unowned"), "");
            }
            let args = [&["--format", "json"], libc, args].concat();
            let out = pack(&base, &root, &app, &args);
            let case = format!("{owned}, {args:?}: {}", text(&out));
            assert_eq!(out.status.code(), Some(0), "{case}");
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(report["warnings"].to_string().contains(&**why), "{case}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
            let want = format!(
                "warning: the scan gate does not see the packages: {why}, and rpm names no package, not \
                 even for the C library. A pack that goes on like this is deprecated, and 3.0 will fail \
                 it. Fix the cause, or set --packages report to scan without them"
            );
            assert_eq!(named, Vec::from_iter(announced.then_some(&*want)), "{case}");
        }
    }
}

// decision-293: the only database is behind a link out of the root. An empty rpm directory beside it is no
// database, also if this host has no rpm.
#[test]
fn a_scan_gate_names_3_0_if_the_only_database_is_behind_a_link_out_of_the_root() {
    for (tool, empty) in [("rpm", false), ("dpkg-query", false), ("dpkg-query", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (root, app) = root_with(&base, &[]);
        put_database(&base, "var/lib/dpkg", "status", "chain to the host");
        if empty {
            std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
        }
        database_tools(&base, tool);
        for (args, announced) in [
            (&["--scan-fail-on=low"][..], true),
            (&["--scan-fail-on=low", "--packages=report"], false),
            (&["--scan-fail-on=low", "--packages=none"], false),
            (&["--scan"], false),
        ] {
            let _ = std::fs::remove_dir_all(base.join("rootfs"));
            let out = pack(&base, &root, &app, args);
            let case = format!("{tool}, {empty}, {args:?}: {}", text(&out));
            assert_eq!(out.status.code(), Some(0), "{case}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
            let want = format!(
                "warning: the scan gate does not see the packages: {} leads through a link to {}, which \
                 is on this host and not in the root. A pack that goes on like this is deprecated, and \
                 3.0 will fail it. Fix the cause, or set --packages report to scan without them",
                root.join("var/lib/dpkg/status").display(),
                base.join("host/status").display()
            );
            assert_eq!(named, Vec::from_iter(announced.then_some(&*want)), "{case}");
        }
    }
}

// TASK-1074: `skip-unsafe` left the link out, so nothing of the user is at the path of the record.
#[test]
fn a_skipped_link_does_not_block_the_package_records() {
    for dst in ["etc/os-release", "var/lib/dpkg/status.d/a"] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (root, app) = root_with(&base, &[("var/lib/dpkg/status", "x")]);
        database_tools(&base, "dpkg-query");
        symlink(base.join("none"), base.join("link")).unwrap();
        let add = format!("{}:/{dst}", base.join("link").display());
        let args = ["--symlinks=skip-unsafe", "--add-file", &add];
        let out = pack(
            &base,
            &root,
            &app,
            &[&args[..], &["--packages=image"]].concat(),
        );
        let case = format!("{dst}: {}", text(&out));
        assert!(out.status.success(), "{case}");
        assert!(case.contains(&format!("skipped /{dst}")), "{case}");
        let at = |path| std::fs::read_to_string(base.join("rootfs").join(path)).unwrap_or_default();
        assert_eq!(at("etc/os-release"), "ID=x\n", "{case}");
        assert!(
            at("var/lib/dpkg/status.d/a").starts_with("Package: a\n"),
            "{case}"
        );
    }
}

// TASK-383: dpkg is asked for its package records only when an output needs them.
#[test]
fn a_report_only_pack_reads_no_dpkg_records() {
    for (outputs, records) in [("report", false), ("image", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let app = root.join("app");
        put(&app, plain(machines().0).bytes());
        put(&root.join("etc/os-release"), "ID=x\n");
        put(&root.join("var/lib/dpkg/status"), "x");
        let log = base.join("asked");
        let fake = format!(
            r#"echo "$*" >> '{}'
case " $* " in
  *" -S "*) echo "a: /app" ;;
  *" -W "*) printf 'a\ta\t1\tall\ta\n' ;;
  *" -s "*) printf 'Package: a\nStatus: install ok installed\nVersion: 1\n' ;;
esac"#,
            log.display()
        );
        fake_tools_dir(&base, &[("dpkg-query", &fake)]);
        let out = pack(&base, &root, &app, &["--packages", outputs]);
        let asked = std::fs::read_to_string(&log).unwrap();
        let case = format!("{outputs}: {asked}{}", text(&out));
        assert!(out.status.success(), "{case}");
        assert!(asked.contains(" -W "), "{case}");
        assert_eq!(asked.contains(" -s "), records, "{case}");
    }
}
