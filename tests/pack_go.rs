//! `pack go <package>@<version>`: the refusals, which need no Go, and a full build from a
//! module served by a local file proxy, which needs `go` but no network.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::ffi::OsStr;
use std::io::Write as _;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;
use common::{
    cc_available, fake_tools, landlock_available, landlock_in_use, refuse_system_call, room_of,
    skip_required, small_fixture, with_small_tmpdir,
};

fn scratchsmith() -> Command {
    Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
}

fn run(args: &[&str]) -> Output {
    scratchsmith().args(args).output().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn two_positionals_parse_as_ecosystem_then_source() {
    // The golden `cli_surface.txt` sorts its entries, so it cannot see this order.
    use clap::Parser;
    use scratchsmith::cli::{Cli, Command, PackArgs};
    let cli = Cli::try_parse_from(["scratchsmith", "pack", "go", "a.com/b@v1.0.0"]).unwrap();
    match cli.command {
        Some(Command::Pack(pack)) => {
            let PackArgs { binary, source, .. } = *pack;
            assert_eq!(binary.as_deref(), Some(Path::new("go")));
            assert_eq!(source.as_deref(), Some("a.com/b@v1.0.0"));
        }
        _ => panic!("not a pack"),
    }
    let cli = Cli::try_parse_from(["scratchsmith", "pack", "./go"]).unwrap();
    match cli.command {
        Some(Command::Pack(pack)) => {
            let PackArgs { binary, source, .. } = *pack;
            assert_eq!(binary.as_deref(), Some(Path::new("./go")));
            assert_eq!(source, None);
        }
        _ => panic!("not a pack"),
    }
    assert!(Cli::try_parse_from(["scratchsmith", "pack", "go", "a.com/b@v1.0.0", "x"]).is_err());
}

#[test]
fn a_source_that_is_not_exact_exits_2_on_the_command_line_and_in_the_config() {
    let tmp = tempfile::tempdir().unwrap();
    for spec in [
        "a.com/b@latest",
        "a.com/b@main",
        "a.com/b@v1",
        "a.com/b@v1.2",
        "a.com/b@<v1.2.0",
        "a.com/b@3f2a9c1",
        "a.com/b",
        "./...@v1.0.0",
    ] {
        let out = run(&["pack", "go", spec]);
        assert_eq!(out.status.code(), Some(2), "{spec}: {}", stderr(&out));
        let cfg = tmp.path().join("c.toml");
        std::fs::write(
            &cfg,
            format!("[fetch]\necosystem = \"go\"\nsource = \"{spec}\"\n"),
        )
        .unwrap();
        let out = run(&["pack", "--config", cfg.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(2), "{spec}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("`[fetch] source` in"),
            "{}",
            stderr(&out)
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one table
fn other_refusals_exit_2_before_any_build() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = |name: &str, body: &str| {
        let path = tmp.path().join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_string()
    };
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\n";
    // An empty PATH: a refusal must come before go is ever looked for.
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec!["pack".into(), "cargo".into(), "a.com/b@v1.0.0".into()],
            "not an ecosystem",
        ),
        (
            vec!["pack".into(), "./app".into(), "extra".into()],
            "not an ecosystem",
        ),
        (
            vec![
                "pack".into(),
                "go".into(),
                "a.com/b@v1.0.0".into(),
                "--watch".into(),
            ],
            "--watch",
        ),
        (
            vec![
                "pack".into(),
                "--config".into(),
                cfg("fetch.toml", fetch),
                "--watch".into(),
            ],
            "--watch",
        ),
        (
            vec![
                "pack".into(),
                "--config".into(),
                cfg("both.toml", &format!("binary = \"./app\"\n{fetch}")),
            ],
            "sets both `binary`",
        ),
        (
            vec!["pack".into(), "./app".into(), "--cgo".into()],
            "--cgo builds a Go program",
        ),
        (
            vec!["pack".into(), "./app".into(), "--provenance".into()],
            "this pack takes a file",
        ),
        (
            vec![
                "pack".into(),
                "--config".into(),
                cfg(
                    "record.toml",
                    "binary = \"./app\"\nsign = true\nprovenance = true\npush = \"localhost:5000/x:1\"\n",
                ),
            ],
            "this pack takes a file",
        ),
        (
            vec![
                "pack".into(),
                "--config".into(),
                cfg("binary.toml", "binary = \"./app\"\n"),
                "--cgo".into(),
            ],
            "--cgo builds a Go program",
        ),
        (
            vec![
                "pack".into(),
                "go".into(),
                "a.com/b@v1.0.0".into(),
                "--cgo".into(),
                "--sysroot".into(),
                "/".into(),
            ],
            "--sysroot",
        ),
        (
            vec![
                "pack".into(),
                "--config".into(),
                cfg(
                    "cgo-sysroot.toml",
                    &format!("sysroot = \"/\"\n{fetch}cgo = true\n"),
                ),
            ],
            "--sysroot",
        ),
        (
            vec![
                "pack".into(),
                "go".into(),
                "a.com/b@v1.0.0".into(),
                "--locale".into(),
                "../x".into(),
            ],
            "not a path",
        ),
    ];
    for (args, says) in cases {
        let out = scratchsmith().args(&args).env("PATH", "").output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{args:?}: {}", stderr(&out));
    }
}

// The refusals that run last, the sink rules and the push reference, still come before the
// build. The fake `go` marks any call, and the last pack shows that it would.
#[test]
fn the_last_refusals_start_no_build() {
    let tmp = tempfile::tempdir().unwrap();
    let mark = tmp.path().join("built");
    let path = fake_tools(
        tmp.path(),
        &[("go", &format!("touch '{}'\nexit 1", mark.display()))],
    );
    let archive = tmp.path().join("x.oci.tar");
    let archive = archive.to_str().unwrap();
    let go = ["pack", "go", "a.com/b@v1.0.0"];
    let cases: [(&[&str], &str); 12] = [
        (&["--sign"], "--sign needs a push target"),
        (&["--provenance"], "it needs --push and --sign"),
        (
            &["--provenance", "--push", "localhost:5000/x:1"],
            "it needs --push and --sign",
        ),
        (&["--sign", "--oci-archive", archive], "Drop --oci-archive"),
        (&["--push-untagged"], "--push-untagged needs a push target"),
        (
            &["--push", "localhost:5000/Bad:1"],
            "invalid image reference",
        ),
        (
            &["--push", "localhost:5000/x:1", "--push-untagged"],
            "drop `:1` from localhost:5000/x:1",
        ),
        (
            &["--smoke", "--oci-archive", archive],
            "isn't supported with --oci-archive",
        ),
        (
            &["--upx", "--scan-fail-on", "high"],
            "cannot go with --scan-fail-on",
        ),
        (
            &["--locale", "C.utf8", "--locale", "C.utf8"],
            "given more than once",
        ),
        (
            &["--add-file", "./a:/etc/x", "--add-file", "./b:/etc/x"],
            "/etc/x is given more than once",
        ),
        (&["--max-size", "big"], "invalid size 'big'"),
    ];
    for (extra, says) in cases {
        let out = scratchsmith()
            .args(go)
            .args(extra)
            .env("PATH", &path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{extra:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{extra:?}: {}", stderr(&out));
        assert!(!mark.exists(), "{extra:?} started a build");
    }
    let rootfs = tmp.path().join("rootfs");
    scratchsmith()
        .args(go)
        .arg("-n")
        .arg("-o")
        .arg(&rootfs)
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(mark.exists(), "the fake go was never called");
}

#[test]
fn one_positional_go_is_still_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let out = scratchsmith()
        .args(["pack", "go"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("pack go <package>@<version>"),
        "{}",
        stderr(&out)
    );
}

// TASK-289 (decision-052): with one positional, a file named `go` is the program to pack.
#[test]
fn a_file_named_go_is_packed() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::copy(fixture, tmp.path().join("go")).unwrap();
    let out = scratchsmith()
        .args(["pack", "go", "--packages", "none", "-n", "-o", "rootfs"])
        .args(["--format", "json"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["source"].is_null(), "{report}");
    let entrypoint = report["entrypoint"].as_str().unwrap();
    assert!(entrypoint.ends_with("/go"), "{entrypoint}");
    let staged = tmp.path().join("rootfs").join(&entrypoint[1..]);
    assert_eq!(
        std::fs::read(staged).unwrap(),
        std::fs::read(fixture).unwrap()
    );
}

#[test]
fn a_missing_go_is_a_failure_with_a_hint() {
    let out = scratchsmith()
        .args(["pack", "go", "a.com/b@v1.0.0", "-n", "-o", "/nonexistent/x"])
        .env("PATH", "")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("go not found"), "{}", stderr(&out));
}

// TASK-683. The build information is text out of the built program. `go version -m` puts each
// field on a line of its own, so a carriage return or an escape is what can still forge one.
#[test]
fn a_package_path_in_the_build_information_cannot_forge_a_line() {
    let tmp = tempfile::tempdir().unwrap();
    let go = r#"case "$1" in
env) printf '{"GOHOSTOS":"linux","GOHOSTARCH":"amd64"}' ;;
install) : > "$GOBIN/b" ;;
version) printf 'x: go1.24.7\n\tpath\ta.com/c\rerror: forged\033[2J\n\tmod\ta.com/b\tv1.0.0\n' ;;
esac"#;
    let path = fake_tools(tmp.path(), &[("go", go)]);
    let out = scratchsmith()
        .args(["pack", "go", "a.com/b@v1.0.0", "-n", "-o"])
        .arg(tmp.path().join("rootfs"))
        .env("PATH", &path)
        .output()
        .unwrap();
    let stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr:?}");
    assert!(
        stderr.contains(
            "go install a.com/b@v1.0.0 built the package \
             a.com/c\\rerror: forged\\u{1b}[2J, not a.com/b"
        ),
        "{stderr:?}"
    );
}

// TASK-758: the JSON report holds a warning as it was made, so the names in it are escaped there.
#[test]
fn a_module_in_the_build_information_cannot_forge_a_line_of_a_warning() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let go = format!(
        r#"case "$1" in
env) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"amd64","GONOSUMDB":"*"}}' ;;
install) cp '{}' "$GOBIN/b" ;;
version) printf 'x: go1.24.7\n\tpath\ta.com/b\n\tmod\ta.com/b\rforged\tv1\033[2J\n\tdep\ta.com/d\rforged\n' ;;
esac"#,
        fixture.display()
    );
    let out = scratchsmith()
        .args(["pack", "go", "a.com/b@v1.0.0", "--packages", "none"])
        .args(["--format", "json", "-n", "-o"])
        .arg(tmp.path().join("rootfs"))
        .env("PATH", fake_tools(tmp.path(), &[("go", &go)]))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings: Vec<_> = report["warnings"].as_array().unwrap().iter().collect();
    for says in [
        r"did not check a.com/b\rforged@v1\u{1b}[2J (",
        r"did not check a.com/d\rforged, a module that a.com/b\rforged uses",
    ] {
        assert!(
            warnings.iter().any(|w| w.as_str().unwrap().contains(says)),
            "{says}: {warnings:?}"
        );
    }
}

// TASK-696: `go env` is a tool's output too.
#[test]
fn the_host_in_go_env_cannot_forge_a_line() {
    for (os, arch, shown) in [
        (
            r"b\nerror: forged",
            "amd64",
            r"runs on b\nerror: forged. Run",
        ),
        (
            "linux",
            r"b\nerror: forged",
            r"on this b\nerror: forged host",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("env.json"),
            format!(r#"{{"GOHOSTOS":"{os}","GOHOSTARCH":"{arch}","CC":"cc"}}"#),
        )
        .unwrap();
        let go = format!("cat '{}'", tmp.path().join("env.json").display());
        let path = fake_tools(
            tmp.path(),
            &[("go", go.as_str()), ("cc", "echo aarch64-linux-musl")],
        );
        let out = scratchsmith()
            .args(["pack", "go", "a.com/b@v1.0.0", "--cgo", "-n", "-o"])
            .arg(tmp.path().join("rootfs"))
            .env("PATH", &path)
            .output()
            .unwrap();
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{stderr:?}");
        assert!(stderr.contains(shown), "{stderr:?}");
        assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    }
}

#[test]
fn the_documented_fetch_config_reaches_the_build() {
    // The second toml block of docs/configuration.md is the one with `[fetch]`. With no Go on
    // PATH the pack stops at the build, so reaching "go not found" means the file parsed and
    // its source passed every check.
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/configuration.md"
    ))
    .unwrap();
    let block = doc
        .split("```toml\n")
        .skip(1)
        .map(|rest| rest.split("```").next().unwrap())
        .find(|block| block.contains("[fetch]"))
        .expect("docs/configuration.md has no [fetch] example");
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("scratchsmith.toml");
    std::fs::write(&config, block).unwrap();
    let out = scratchsmith()
        .args(["pack", "--config"])
        .arg(&config)
        .env("PATH", "")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("go not found"), "{}", stderr(&out));
}

// A module zip as the Go proxy protocol serves it: every file under `<module>@<version>/`.
// Stored, not deflated, which Go reads like any other zip.
fn module_zip(prefix: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    let u16le = |v: usize| u16::try_from(v).unwrap().to_le_bytes();
    let u32le = |v: u32| v.to_le_bytes();
    for (name, body) in files {
        let name = format!("{prefix}/{name}");
        let mut crc = flate2::Crc::new();
        crc.update(body.as_bytes());
        let (crc, len) = (crc.sum(), u32::try_from(body.len()).unwrap());
        let offset = u32::try_from(out.len()).unwrap();
        // version 20, no flags, stored, time 0, date 1980-01-01
        let fixed = [
            &20u16.to_le_bytes()[..],
            &[0, 0, 0, 0, 0, 0],
            &33u16.to_le_bytes(),
        ]
        .concat();
        out.extend(u32le(0x0403_4b50));
        out.extend(&fixed);
        out.extend(u32le(crc));
        out.extend(u32le(len));
        out.extend(u32le(len));
        out.extend(u16le(name.len()));
        out.extend(u16le(0));
        out.extend(name.as_bytes());
        out.extend(body.as_bytes());
        central.extend(u32le(0x0201_4b50));
        central.extend(20u16.to_le_bytes());
        central.extend(&fixed);
        central.extend(u32le(crc));
        central.extend(u32le(len));
        central.extend(u32le(len));
        central.extend(u16le(name.len()));
        central.extend([0u8; 12]); // extra, comment, disk, internal and external attributes
        central.extend(u32le(offset));
        central.extend(name.as_bytes());
    }
    let cd_offset = u32::try_from(out.len()).unwrap();
    let cd_size = u32::try_from(central.len()).unwrap();
    out.extend(central);
    out.extend(u32le(0x0605_4b50));
    out.extend([0u8; 4]);
    out.extend(u16le(files.len()));
    out.extend(u16le(files.len()));
    out.extend(u32le(cd_size));
    out.extend(u32le(cd_offset));
    out.extend([0u8; 2]);
    out
}

// Add version `version` of the module `module`, which asks for Go `go`, to the file proxy in
// `root`.
fn publish(root: &Path, module: &str, version: &str, go: &str, files: &[(&str, &str)]) {
    let dir = root.join(module).join("@v");
    std::fs::create_dir_all(&dir).unwrap();
    let gomod = &format!("module {module}\n\ngo {go}\n");
    std::fs::write(
        dir.join(format!("{version}.info")),
        format!(r#"{{"Version":"{version}","Time":"2024-01-02T03:04:05Z"}}"#),
    )
    .unwrap();
    std::fs::write(dir.join(format!("{version}.mod")), gomod).unwrap();
    let files = [&[("go.mod", gomod.as_str())], files].concat();
    std::fs::write(
        dir.join(format!("{version}.zip")),
        module_zip(&format!("{module}@{version}"), &files),
    )
    .unwrap();
}

// A full pseudo-version, as Go names a commit with no tag.
const PSEUDO_VERSION: &str = "v0.0.0-20240102030405-abcdef012345";

// A file proxy that serves `example.com/hello`: a program that prints a greeting, and in
// `hellocgo` one that calls a C function, so it builds only with cgo on. Its answer is 42, or
// what `-DANSWER` in the user's CGO_CFLAGS says. The greeting imports
// `os/user`, which links libc when cgo is on. Version v1.1.0 asks for a Go that does not exist.
fn file_proxy(root: &Path) -> String {
    let main = "package main\n\nimport (\n\t\"fmt\"\n\t\"os/user\"\n)\n\nfunc main() {\n\t_, err := user.Current()\n\tfmt.Println(\"hello from go\", err)\n}\n";
    let cgo_main = "package main\n\n// #ifndef ANSWER\n// #define ANSWER 42\n// #endif\n// int answer(void) { return ANSWER; }\nimport \"C\"\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"cgo says\", C.answer()) }\n";
    let files = [("main.go", main), ("hellocgo/main.go", cgo_main)];
    for (version, go) in [
        ("v1.0.0", "1.21"),
        ("v1.1.0", "1.999.0"),
        (PSEUDO_VERSION, "1.21"),
    ] {
        publish(root, "example.com/hello", version, go, &files);
    }
    let list = root.join("example.com/hello/@v/list");
    std::fs::write(list, "v1.0.0\nv1.1.0\n").unwrap();
    format!("file://{}", root.display())
}

#[test]
fn builds_a_module_and_packs_it_at_a_fixed_path() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let modcache = tmp.path().join("modcache");
    let out_dir = tmp.path().join("rootfs");
    let args_file = tmp.path().join("syft-args");
    let syft = format!(
        "printf '%s\\n' \"$@\" > {}; for a; do case \"$a\" in *=*) echo '{{}}' > \"${{a#*=}}\";; esac; done",
        args_file.display()
    );
    // TASK-302: an `ldconfig` that fails, as Alpine 3.21's stub does. The default build is static,
    // so the pack never runs it.
    let path = fake_tools(tmp.path(), &[("syft", &syft), ("ldconfig", "exit 1")]);
    let sbom = tmp.path().join("sbom.json");
    let foreign = if cfg!(target_arch = "x86_64") {
        "arm64"
    } else {
        "amd64"
    };
    let out = scratchsmith()
        .args(["pack", "go", "example.com/hello@v1.0.0", "-n", "-o"])
        .arg(&out_dir)
        .args(["--sbom", "--sbom-file"])
        .arg(&sbom)
        .args(["--format", "json"])
        .env("PATH", &path)
        .env("GOPROXY", &proxy)
        .env("GOSUMDB", "off")
        .env("GOMODCACHE", &modcache)
        .env("GOFLAGS", "-tags=ignored")
        .env("CGO_ENABLED", "1")
        .env("GOARCH", foreign)
        .output()
        .unwrap();
    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .env("PATH", &path)
        .status();
    assert!(out.status.success(), "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["entrypoint"], "/usr/local/bin/hello");
    let built = out_dir.join("usr/local/bin/hello");
    assert!(built.is_file());
    assert!(!out_dir.join("etc/ld.so.cache").exists());
    // TASK-289: static although `os/user` links libc with cgo on, and for this host: e_machine
    // is at offset 18, as in this test's own program.
    assert!(report["interpreter"].is_null(), "{report}");
    let machine = |path: &Path| std::fs::read(path).unwrap()[18..20].to_vec();
    assert_eq!(machine(&built), machine(&std::env::current_exe().unwrap()));
    let source = &report["source"];
    assert_eq!(source["ecosystem"], "go");
    assert_eq!(source["spec"], "example.com/hello@v1.0.0");
    assert_eq!(source["name"], "example.com/hello");
    assert_eq!(source["version"], "v1.0.0");
    assert!(source["builder"].as_str().unwrap().starts_with("host:go1."));
    // GOSUMDB=off: nothing checked the module, and the report says so.
    assert_eq!(source["verified"], serde_json::json!([]));
    assert_eq!(source["cgo"], false);
    assert!(source["confinement"].is_null(), "{source}");
    let warnings = report["warnings"].to_string();
    for said in [
        "GOFLAGS=-tags=ignored is ignored",
        "CGO_ENABLED=1 is ignored",
        &format!("GOARCH={foreign} is ignored"),
        "checksum database did not check example.com/hello@v1.0.0",
    ] {
        assert!(warnings.contains(said), "{said}: {warnings}");
    }
    assert!(report["timings"]["fetch_ms"].is_u64());
    assert!(
        report["timings"]["total_ms"].as_u64() >= report["timings"]["fetch_ms"].as_u64(),
        "{}",
        report["timings"]
    );
    // The SBOM names the module, not the staging directory.
    let syft_args = std::fs::read_to_string(&args_file).unwrap();
    assert!(
        syft_args.contains("--source-name\nexample.com/hello\n--source-version\nv1.0.0"),
        "{syft_args}"
    );
}

// Whoever can read the image can read the record. So beside the values that the test lists, it holds
// nothing of this host or of the command line.
#[test]
#[allow(clippy::too_many_lines)] // one record, whole
fn the_provenance_record_names_the_module_and_nothing_of_the_host() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let proxy = file_proxy(&dir.join("proxy"));
    let (rt, server) = common::mock_registry();
    let reference = format!("{}/app:1", server.address());
    let path = fake_tools(
        dir,
        &[("cosign", common::KEEP_RECORD), ("syft", common::FAKE_SYFT)],
    );
    let config = dir.join("c.toml");
    std::fs::write(&config, "sign = true\nprovenance = true\n").unwrap();
    let pack = |fails: &str, args: &[&str]| {
        let _ = std::fs::remove_file(dir.join("asked"));
        let out = scratchsmith()
            .args([
                "pack",
                "go",
                "example.com/hello@v1.0.0",
                "--push",
                &reference,
            ])
            .args(["--env", "SECRET=s3cret-env", "--label", "team=s3cret-label"])
            .args(["--packages", "none", "--sbom", "--sbom-file"])
            .arg(dir.join("sbom.json"))
            .args(args)
            .env("PATH", &path)
            .env("DOCKER_CONFIG", dir)
            .env("TMPDIR", dir)
            .env("GOPROXY", &proxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", dir.join("modcache"))
            .env("SEEN", dir)
            .env("FAILS", fails)
            .output()
            .unwrap();
        let asked = std::fs::read_to_string(dir.join("asked")).unwrap();
        (out, asked)
    };

    // Signed, with no record unless the user asks for one.
    let (out, asked) = pack("", &["--sign"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        asked.contains("sign --yes") && !asked.contains("slsaprovenance"),
        "{asked}"
    );

    // That needs no special cosign, and a record does.
    let puts = || {
        let all = rt.block_on(server.received_requests()).unwrap();
        all.iter().filter(|r| r.method.as_str() == "PUT").count()
    };
    let (out, _) = pack("old", &["--sign"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let before = puts();
    let (out, asked) = pack("old", &["--sign", "--provenance"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let said =
        "error: --provenance needs cosign 2.2.1 or later, so nothing was pushed. The installed \
                cosign is v2.2.0\n";
    assert!(stderr(&out).ends_with(said), "{}", stderr(&out));
    assert_eq!((asked.as_str(), puts()), ("version --json\n", before));
    assert!(before > 0);

    let (out, asked) = pack("", &["--config", config.to_str().unwrap(), "--strip"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let verbs: Vec<_> = asked.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(verbs, ["version", "sign", "attest", "attest"], "{asked}");
    let digest = |line: &str| line.rsplit('@').next().unwrap().to_string();
    let calls: Vec<_> = asked.lines().skip(1).map(digest).collect();
    assert!(
        calls
            .iter()
            .all(|d| *d == calls[0] && d.starts_with("sha256:")),
        "{asked}"
    );
    let record = std::fs::read_to_string(dir.join("record")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&record).unwrap();
    let program = &value["runDetails"]["byproducts"][0]["digest"]["sha256"];
    assert_eq!(program.as_str().unwrap().len(), 64);
    let go = value["runDetails"]["builder"]["version"]["go"]
        .as_str()
        .unwrap();
    assert!(go.starts_with("go1."), "{go}");
    let page = "https://schubydoo.github.io/scratchsmith/latest/provenance/";
    assert_eq!(
        value,
        serde_json::json!({
            "buildDefinition": {
                "buildType": format!("{page}#go-v1"),
                "externalParameters": {
                    "source": "example.com/hello@v1.0.0",
                    "platform": HOST_PLATFORM,
                    "cgo": false,
                },
                // GOSUMDB=off: nobody checked the module, so the record gives no hash.
                "resolvedDependencies": [
                    {"name": "source", "uri": "pkg:golang/example.com/hello@v1.0.0"},
                ],
            },
            "runDetails": {
                "builder": {
                    "id": format!("{page}#local-v1"),
                    "version": {"scratchsmith": env!("CARGO_PKG_VERSION"), "go": go},
                },
                "byproducts": [{"name": "/usr/local/bin/hello", "digest": {"sha256": program}}],
            },
        })
    );
    for unwanted in ["s3cret", "localhost", "127.0.0.1", dir.to_str().unwrap()] {
        assert!(!record.contains(unwanted), "{unwanted}: {record}");
    }

    let (out, _) = pack("cyclonedx", &["--sign", "--provenance"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let said = "its SBOM attestation failed, so no provenance record was attached either. cosign";
    assert!(stderr(&out).contains(said), "{}", stderr(&out));

    let (out, _) = pack("slsaprovenance1", &["--sign", "--provenance"]);
    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", dir.join("modcache"))
        .status();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let said = format!(
        "{reference} was pushed and signed, but its provenance attestation failed. cosign reads the \
         record from a private folder in $TMPDIR ({}), so a cosign in a container must see that \
         folder: ",
        dir.display()
    );
    assert!(stderr(&out).contains(&said), "{}", stderr(&out));
    // Each private folder is gone, also after the failure.
    let left = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name());
    let left: Vec<_> = left
        .filter(|name| {
            let name = name.as_bytes();
            name.starts_with(b"scratchsmith") || name.starts_with(b".tmp")
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// TASK-290: a post-pack hook runs after the delivery, so what it does to the built program does not
// reach the image.
#[test]
fn a_post_pack_hook_gets_the_built_program_and_cannot_change_the_image() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let proxy = file_proxy(&base.join("proxy"));
    let modcache = base.join("modcache");
    // The folder of the build is made here, and must be gone after the pack.
    let build = base.join("build");
    std::fs::create_dir(&build).unwrap();
    let hooks = r#"
[hooks]
post-pack = [
  ["sh", "-c", "echo $SCRATCHSMITH_BINARY > path; cp $SCRATCHSMITH_BINARY program; cp $SCRATCHSMITH_REPORT report.json"],
  ["sh", "-c", "echo changed >> $SCRATCHSMITH_BINARY"],
]
"#;
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"example.com/hello@v1.0.0\"\n";
    std::fs::write(base.join("go.toml"), hooks).unwrap();
    std::fs::write(base.join("fetch.toml"), format!("{fetch}{hooks}")).unwrap();
    let source = ["go", "example.com/hello@v1.0.0"];
    let mut archives = Vec::new();
    for (name, config, args) in [
        ("none", "fetch.toml", &["--no-hooks"][..]),
        ("go", "go.toml", &source),
        ("fetch", "fetch.toml", &[]),
    ] {
        let archive = base.join(format!("{name}.oci.tar"));
        let out = scratchsmith()
            .current_dir(&base)
            .args(["pack", "--config", config, "--oci-archive"])
            .arg(&archive)
            .args(args)
            .env("TMPDIR", &build)
            .env("GOPROXY", &proxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", &modcache)
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        archives.push(std::fs::read(&archive).unwrap());
        assert_eq!(std::fs::read_dir(&build).unwrap().count(), 0, "{name}");
        let path = base.join("path");
        if name == "none" {
            assert!(!path.exists(), "a hook ran with --no-hooks");
            continue;
        }
        let path = std::fs::read_to_string(path).unwrap();
        assert!(
            path.starts_with(&format!("{}/scratchsmith-go-", build.display()))
                && path.ends_with("/hello\n"),
            "{name}: {path}"
        );
        let said = Command::new(base.join("program")).output().unwrap();
        assert!(said.stdout.starts_with(b"hello from go"), "{name}");
        let report = std::fs::read(base.join("report.json")).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
        assert_eq!(report["source"]["spec"], source[1], "{name}");
        for file in ["path", "program", "report.json"] {
            std::fs::remove_file(base.join(file)).unwrap();
        }
    }
    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
    assert!(archives[0] == archives[1], "a hook changed the image");
    assert!(archives[0] == archives[2], "a hook changed the image");
}

// The architecture that this host is not, as Go names it, with its `e_machine`.
const FOREIGN: (&str, u8) = if cfg!(target_arch = "x86_64") {
    ("arm64", 183)
} else {
    ("amd64", 62)
};

// This host's platform, for a `--platform` that changes nothing.
const HOST_PLATFORM: &str = if cfg!(target_arch = "x86_64") {
    "linux/amd64"
} else {
    "linux/arm64"
};

// TASK-288.05: `--platform` builds for the other architecture with the user's Go settings, also those
// of the go env file, and the image names that architecture. Go refuses such a build if GOBIN is set.
#[test]
fn another_platform_is_built_and_marked() {
    if !can_confine_without_cgo() {
        return;
    }
    let (arch, machine) = FOREIGN;
    let platform = &format!("linux/{arch}");
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let proxy = file_proxy(&at("proxy"));
    let gobin = at("gobin");
    let goenv = format!("GOPROXY={proxy}\nGOSUMDB=off\nGOBIN={}\n", gobin.display());
    std::fs::write(at("goenv"), goenv).unwrap();
    std::fs::create_dir(at("build")).unwrap();
    let config = at("c.toml");
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"example.com/hello@v1.0.0\"\n";
    std::fs::write(&config, format!("{fetch}platform = \"{platform}\"\n")).unwrap();
    let with_go_settings = |command: &mut Command| {
        command
            .env("GOMODCACHE", at("modcache"))
            .env("GOCACHE", at("gocache"))
            .env_remove("GOBIN")
            .env_remove("GOPROXY")
            .env_remove("GOSUMDB");
    };
    let pack = |name: &str, args: &[&str]| {
        let archive = at(&format!("{name}.oci.tar"));
        let mut pack = scratchsmith();
        with_go_settings(&mut pack);
        pack.arg("pack").args(args).arg("--oci-archive");
        // GOBIN from the environment too.
        if name == "key" {
            pack.env("GOBIN", &gobin);
        }
        let out = pack
            .arg(&archive)
            .env("GOENV", at("goenv"))
            .env("GOPATH", at("gopath"))
            .env("TMPDIR", at("build"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        assert_eq!(std::fs::read_dir(at("build")).unwrap().count(), 0, "{name}");
        archive
    };
    let unpack = |archive: &Path, platform: &str| {
        let out_dir = at(&format!("{}-rootfs", archive.display()));
        let out = scratchsmith()
            .args(["unpack", "--platform", platform])
            .arg(archive)
            .arg(&out_dir)
            .output()
            .unwrap();
        let program = std::fs::read(out_dir.join("usr/local/bin/hello"));
        (out.status.code(), program.unwrap_or_default())
    };

    let go = ["go", "example.com/hello@v1.0.0"];
    let flag = [&go[..], &["--platform", platform]].concat();
    let confined = [&flag[..], &["--cgo-confine"]].concat();
    let key = ["--config", config.to_str().unwrap()];
    let mut plain = Command::new("go");
    with_go_settings(&mut plain);
    plain.env("GOPATH", at("plain")).env("GOPROXY", &proxy);
    install_hello(&mut plain, arch);
    let plain = std::fs::read(at(&format!("plain/bin/linux_{arch}/hello"))).unwrap();
    for (name, args) in [
        ("flag", &flag[..]),
        ("confined", &confined[..]),
        ("key", &key),
    ] {
        let archive = pack(name, args);
        let (code, program) = unpack(&archive, platform);
        assert_eq!(code, Some(0), "{name}: the image is not for {platform}");
        assert_eq!(program[18], machine, "{name}");
        assert!(program == plain, "{name}: not the program that Go builds");
    }

    // This host's platform is the build without the flag. The flag wins over the key.
    let host = HOST_PLATFORM;
    let (code, without) = unpack(&pack("without", &go), host);
    assert_eq!(code, Some(0));
    assert_ne!(without[18], machine);
    for (name, args) in [
        ("host", [&go[..], &["--platform", host]].concat()),
        ("over", [&key[..], &["--platform", host]].concat()),
    ] {
        let (code, program) = unpack(&pack(name, &args), host);
        assert_eq!(code, Some(0), "{name}");
        assert!(program == without, "{name}: the programs differ");
    }

    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", at("modcache"))
        .status();
}

// The program of another platform is where a host build has it, so a relative --include reads the same
// file and gives the image no name of the temporary directory.
#[test]
fn a_relative_include_for_another_platform_gives_the_same_image_twice() {
    if !tool_available_go() || !cc_available() {
        skip_required("no go to build a module with or no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let at = |name: &str| base.join(name);
    let proxy = file_proxy(&at("proxy"));
    std::fs::create_dir_all(at("temp/lib")).unwrap();
    std::fs::write(at("foo.c"), "int foo(void) { return 1; }\n").unwrap();
    let library = at("temp/lib/libfoo.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-nostdlib", "-o"])
        .args([&library, &at("foo.c")])
        .output()
        .unwrap();
    assert!(built.status.success(), "{built:?}");
    // No cross compiler: nothing runs it, so the machine in its header is enough.
    let mut elf = std::fs::read(&library).unwrap();
    elf[18] = FOREIGN.1;
    std::fs::write(&library, elf).unwrap();
    let pack = |include: &str| {
        let archive = at("image.oci.tar");
        let out = scratchsmith()
            .args(["pack", "go", "example.com/hello@v1.0.0", "--platform"])
            .arg(format!("linux/{}", FOREIGN.0))
            .args(["--packages", "none", "--include", include, "--oci-archive"])
            .arg(&archive)
            .env("GOPROXY", &proxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", at("modcache"))
            .env("TMPDIR", at("temp"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{include}: {}", stderr(&out));
        layer_digests(&archive)
    };
    let absolute = pack(library.to_str().unwrap());
    assert_eq!(pack("../../lib/libfoo.so"), absolute);
    let above = "../../../temp/lib/libfoo.so";
    assert_eq!(pack(above), pack(above));
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", at("modcache"))
        .status();
}

const NO_PROGRAM: &str = "left a link or another kind of file in place of the program";

// `pack go a.com/b@v1.0.0` for the other platform with a fake `go`, on PATH and in the Go root, whose
// `go install` is the shell script `install`. It has the folder for the program in `$at`, a program in
// `$program`, and a folder outside the build in `$outside`. `left` gets what is beside the program's
// folder after the build.
fn pack_foreign(tmp: &Path, program: &Path, install: &str, extra: &[&str]) -> Output {
    let platform = format!("linux/{}", FOREIGN.0);
    pack_fake(tmp, program, install, &platform, extra)
}

// The same for `platform`.
fn pack_fake(tmp: &Path, program: &Path, install: &str, platform: &str, extra: &[&str]) -> Output {
    let go = format!(
        r#"program='{}'; tmp='{}'; outside="$tmp/outside"; at="${{GOBIN:-$GOPATH/bin/linux_{arch}}}"
case "$1 $2" in
env*) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"{host}","GOMODCACHE":"/m","GOSUMDB":"off","GOPATH":"/p","GOROOT":"%s"}}' "$tmp/goroot" ;;
'install -n') ;;
install*) {install} ;;
version*) ls -A "${{3%/*}}/.." > "$tmp/left"
    if [ -L "${{3%/*}}/../link" ]; then : > "${{3%/*}}/../checked"; sleep 0.5; fi
    printf 'x: go1.24.7\n\tpath\ta.com/b\n\tmod\ta.com/b\tv1.0.0\n' ;;
esac"#,
        program.display(),
        tmp.display(),
        arch = FOREIGN.0,
        host = &HOST_PLATFORM["linux/".len()..],
    );
    let root = common::fake_tools_dir(&tmp.join("root"), &[("go", &go)]);
    std::fs::create_dir_all(tmp.join("goroot/bin")).unwrap();
    std::fs::rename(root.join("go"), tmp.join("goroot/bin/go")).unwrap();
    std::fs::create_dir_all(tmp.join("outside")).unwrap();
    scratchsmith()
        .args(["pack", "go", "a.com/b@v1.0.0", "--platform", platform])
        .args(["--packages", "none", "-n", "-o"])
        .arg(tmp.join("rootfs"))
        .args(extra)
        .env("PATH", fake_tools(tmp, &[("go", &go)]))
        .output()
        .unwrap()
}

// scratchsmith takes the program from a folder that a confined build can write in, and is not confined
// itself. So a link that the build leaves there must change nothing in the folder that it leads to.
#[test]
fn a_link_that_the_build_leaves_changes_nothing_outside() {
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    for (case, leave) in [
        ("platform", r#"mkdir "$GOPATH/bin"; ln -s "$outside" "$at""#),
        ("program", r#"mkdir -p "$at"; ln -s "$outside/b" "$at/b""#),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::copy(fixture, outside.join("b")).unwrap();
        let out = pack_foreign(tmp.path(), fixture, leave, &[]);
        assert!(out.status.success(), "{case}: {}", stderr(&out));
        let names = std::fs::read_dir(&outside).unwrap();
        let names: Vec<_> = names.map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["b"], "{case}");
        let same = |path: &Path| std::fs::read(path).unwrap() == std::fs::read(fixture).unwrap();
        assert!(same(&outside.join("b")), "{case}");
        // The build's own folder is gone, for the room.
        let left = std::fs::read_to_string(tmp.path().join("left")).unwrap();
        assert_eq!(left, "bin\n", "{case}");
    }
}

// A confined build cannot read the file outside, so the pack does not read it for the build either.
#[test]
fn a_confined_build_gets_no_file_from_outside_into_the_image() {
    if !landlock_available() {
        return skip_required("no Landlock with TCP rules (Linux 6.7)");
    }
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let other_program = "did not build one program named b";
    for (case, leave, says) in [
        (
            "program",
            r#"mkdir -p "$at"; ln -s "$outside/b" "$at/b""#,
            NO_PROGRAM,
        ),
        (
            "folder",
            r#"mkdir -p "$at"; rmdir "$at"; ln -s "$outside" "$at""#,
            NO_PROGRAM,
        ),
        (
            "folder above",
            r#"rm -rf "$GOPATH/bin" "$GOBIN"; mkdir -p "$outside/linux_arm64" "$outside/linux_amd64"
            ln -s "$outside" "${GOBIN:-$GOPATH/bin}""#,
            NO_PROGRAM,
        ),
        (
            "hard link",
            r#"mkdir -p "$at"; ln "$outside/b" "$at/b"; true"#,
            other_program,
        ),
        ("directory", r#"mkdir -p "$at/b""#, other_program),
    ] {
        for platform in [HOST_PLATFORM.to_owned(), format!("linux/{}", FOREIGN.0)] {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tmp.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            std::fs::copy(fixture, outside.join("b")).unwrap();
            let out = pack_fake(tmp.path(), fixture, leave, &platform, &["--cgo-confine"]);
            let said = stderr(&out);
            assert_eq!(out.status.code(), Some(1), "{case} {platform}: {said}");
            assert!(said.contains(says), "{case} {platform}: {said}");
            assert!(!tmp.path().join("rootfs").exists(), "{case} {platform}");
        }
    }
}

// What is checked is what is packed. If scratchsmith reads the program in the folder of the build, as
// 2.11.0 did for this platform, the fake `go version` gives the build time to change it. A program
// for another platform was copied out before that in 2.11.0 too.
#[test]
fn a_confined_build_cannot_change_the_program_after_the_check() {
    if !landlock_available() {
        return skip_required("no Landlock with TCP rules (Linux 6.7)");
    }
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let install = r#"mkdir -p "$at"; cp "$program" "$at/b"; ln -s "$outside/b" "$TMPDIR/../link"
    (i=0; while [ ! -e "$TMPDIR/../checked" ] && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
    mv -T "$TMPDIR/../link" "$at/b") </dev/null >/dev/null 2>&1 &"#;
    for platform in [HOST_PLATFORM.to_owned(), format!("linux/{}", FOREIGN.0)] {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        // Another program that a pack takes: the same one with a byte more.
        let mut other = std::fs::read(fixture).unwrap();
        other.push(0);
        std::fs::write(outside.join("b"), &other).unwrap();
        let out = pack_fake(tmp.path(), fixture, install, &platform, &["--cgo-confine"]);
        assert!(out.status.success(), "{platform}: {}", stderr(&out));
        let packed = std::fs::read(tmp.path().join("rootfs/usr/local/bin/b")).unwrap();
        assert!(packed == std::fs::read(fixture).unwrap(), "{platform}");
    }
}

// scratchsmith writes the program to a folder that the confined build cannot change: no file or link
// of the build gets there.
#[test]
fn a_confined_build_cannot_write_where_the_program_goes() {
    if !landlock_available() {
        return skip_required("no Landlock with TCP rules (Linux 6.7)");
    }
    let Some(fixture) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let install = r#"mkdir -p "$at"; cp "$program" "$at/b"; bin="$GOPATH/../bin"
    rmdir "$bin" && echo "the folder went" && mkdir "$bin"
    echo x > "$bin/planted" && echo "a file got there"
    ln -s "$outside" "$GOPATH/../link" && echo "a link got there"
    true"#;
    let out = pack_foreign(tmp.path(), fixture, install, &["--cgo-confine"]);
    let said = stderr(&out);
    assert!(out.status.success(), "{said}");
    assert!(!said.contains("got there"), "{said}");
    assert!(!said.contains("the folder went"), "{said}");
    assert!(said.matches("ermission denied").count() >= 3, "{said}");
    let outside = std::fs::read_dir(tmp.path().join("outside")).unwrap();
    assert_eq!(outside.count(), 0, "{said}");
    assert!(
        tmp.path().join("rootfs/usr/local/bin/b").is_file(),
        "{said}"
    );
}

// Go would put its read-only module cache in the GOPATH of the build, which then stays behind, and it
// splits GOPATH at a `:`.
#[test]
fn another_platform_without_a_module_cache_or_with_a_colon_in_tmpdir_builds_nothing() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let proxy = file_proxy(&at("proxy"));
    for (build, modcache, says) in [
        ("temp", None, "error: module cache not found"),
        ("te:mp", Some(at("modcache")), "error: $TMPDIR has a `:`"),
    ] {
        std::fs::create_dir(at(build)).unwrap();
        for extra in [&[][..], &["--cgo-confine"]] {
            if !extra.is_empty() && !landlock_available() {
                skip_required("no Landlock with TCP rules (Linux 6.7)");
                continue;
            }
            let mut pack = scratchsmith();
            pack.args(["pack", "go", "example.com/hello@v1.0.0", "--platform"])
                .arg(format!("linux/{}", FOREIGN.0))
                .args(extra)
                .arg("--oci-archive")
                .arg(at("image.oci.tar"))
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("GOPROXY", &proxy)
                .env("GOSUMDB", "off")
                .env("GOCACHE", at("gocache"))
                .env("TMPDIR", at(build));
            if let Some(modcache) = &modcache {
                pack.env("GOMODCACHE", modcache);
            }
            let out = pack.output().unwrap();
            let said = stderr(&out);
            let left = std::fs::read_dir(at(build)).unwrap().count();
            // Go's module cache is read-only, so clear one that is there by mistake.
            let _ = Command::new("chmod")
                .arg("-R")
                .arg("u+w")
                .arg(tmp.path())
                .status();
            assert_eq!(out.status.code(), Some(1), "{build} {extra:?}: {said}");
            assert!(said.starts_with(says), "{build} {extra:?}: {said}");
            assert_eq!(left, 0, "{build} {extra:?}: a folder stayed");
        }
    }
}

// What Go itself builds for `arch`, with the settings that `pack go` sets.
fn install_hello(go: &mut Command, arch: &str) {
    let out = go
        .args(["install", "example.com/hello@v1.0.0"])
        .envs([("GOENV", "off"), ("GOSUMDB", "off"), ("GOOS", "linux")])
        .envs([("GOARCH", arch), ("CGO_ENABLED", "0")])
        .env("GOFLAGS", "-trimpath -mod=readonly")
        .env("GOTOOLCHAIN", "local")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
}

// TASK-288.05: each wrong platform exits 2, before go is looked for (an empty PATH).
#[test]
fn a_platform_that_pack_go_cannot_build_for_exits_2() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("c.toml");
    let config_arg = config.to_str().unwrap();
    let foreign = &format!("linux/{}", FOREIGN.0);
    let host = HOST_PLATFORM;
    let go = ["go", "a.com/b@v1.0.0"];
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\n";
    let run = |keys: &str, args: &[&str]| {
        std::fs::write(&config, format!("{fetch}{keys}")).unwrap();
        let out = scratchsmith()
            .arg("pack")
            .args(args)
            .env("PATH", "")
            .output()
            .unwrap();
        (out.status.code(), stderr(&out))
    };
    for platform in [
        "linux/386",
        "linux/arm",
        "linux/arm/v7",
        "linux/arm64/v8",
        "linux/amd64/v3",
        "linux/riscv64",
        "linux/x86_64",
        "darwin/arm64",
        "arm64",
        "Linux/arm64",
        "",
    ] {
        let (code, said) = run("", &[&go[..], &["--platform", platform]].concat());
        assert_eq!(code, Some(2), "{platform}: {said}");
        let key = format!("platform = \"{platform}\"\n");
        // A right flag does not hide a wrong key.
        for args in [
            &["--config", config_arg][..],
            &["--config", config_arg, "--platform", host],
        ] {
            let (code, said) = run(&key, args);
            assert_eq!(code, Some(2), "{platform}: {said}");
            assert!(said.contains("`[fetch] platform` in"), "{said}");
        }
    }
    let foreign_key = &format!("platform = \"{foreign}\"\n");
    let key_and_cgo = &format!("{foreign_key}cgo = true\n");
    let from_config = ["--config", config_arg];
    let cgo = "builds for this host's platform only, linux/";
    let passed = (1, "go not found");
    for (keys, args, (code, says)) in [
        ("", [&go[..], &["--platform", foreign]].concat(), passed),
        (
            "",
            [&go[..], &["--platform", host, "--cgo"]].concat(),
            passed,
        ),
        (foreign_key, from_config.to_vec(), passed),
        (
            "",
            [&go[..], &["--platform", foreign, "--cgo"]].concat(),
            (2, cgo),
        ),
        (key_and_cgo, from_config.to_vec(), (2, cgo)),
        (
            foreign_key,
            [&from_config[..], &["--cgo"]].concat(),
            (2, cgo),
        ),
        (
            "cgo = true\n",
            [&from_config[..], &["--platform", foreign]].concat(),
            (2, cgo),
        ),
        (
            "",
            vec!["./app", "--platform", host],
            (2, "Drop --platform"),
        ),
    ] {
        let (got, said) = run(keys, &args);
        assert_eq!(got, Some(code), "{keys}{args:?}: {said}");
        assert!(said.contains(says), "{keys}{args:?}: {said}");
    }
}

// scratchsmith can be of another architecture than Go, as an amd64 one with a 386 Go. Then the
// first check of --cgo passes, and the one that asks Go refuses it.
#[test]
fn cgo_for_another_platform_than_that_of_go_exits_2() {
    let tmp = tempfile::tempdir().unwrap();
    let mark = tmp.path().join("built");
    let go = format!(
        r#"case "$1" in
env) printf '{{"GOHOSTOS":"linux","GOHOSTARCH":"386"}}' ;;
*) touch '{}' ;;
esac"#,
        mark.display()
    );
    let host = HOST_PLATFORM;
    let out = scratchsmith()
        .args(["pack", "go", "a.com/b@v1.0.0", "--cgo", "--platform", host])
        .env("PATH", fake_tools(tmp.path(), &[("go", &go)]))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("only, linux/386,"),
        "{}",
        stderr(&out)
    );
    assert!(!mark.exists());
}

// TASK-289: a full pseudo-version names a commit exactly, so it builds and packs.
#[test]
fn a_full_pseudo_version_is_packed() {
    let out = pack_hello(PSEUDO_VERSION, "local");
    let Some(out) = out else { return };
    assert!(out.status.success(), "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["entrypoint"], "/usr/local/bin/hello");
    assert_eq!(report["source"]["version"], PSEUDO_VERSION);
}

// TASK-289: a go.mod that asks for a newer Go fails. It downloads no toolchain, although the
// environment allows it.
#[test]
fn a_module_that_needs_a_newer_go_is_refused_by_the_local_toolchain() {
    let Some(out) = pack_hello("v1.1.0", "auto") else {
        return;
    };
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let said = stderr(&out);
    assert!(
        said.contains("requires go >= 1.999.0") && said.contains("GOTOOLCHAIN=local"),
        "{said}"
    );
}

// `pack go example.com/hello@<version>` from the file proxy, with `GOTOOLCHAIN` set to
// `toolchain`. `None` when the host has no Go, after the skip report.
fn pack_hello(version: &str, toolchain: &str) -> Option<Output> {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return None;
    }
    let tmp = tempfile::tempdir().unwrap();
    let modcache = tmp.path().join("modcache");
    let out = scratchsmith()
        .args(["pack", "go", &format!("example.com/hello@{version}")])
        .args(["--format", "json", "-n", "-o"])
        .arg(tmp.path().join("rootfs"))
        .env("GOPROXY", file_proxy(&tmp.path().join("proxy")))
        .env("GOSUMDB", "off")
        .env("GOMODCACHE", &modcache)
        .env("GOTOOLCHAIN", toolchain)
        .output()
        .unwrap();
    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
    Some(out)
}

// TASK-289: `--cgo` on a musl host that is neither amd64 nor arm64 would build a musl program
// scratchsmith cannot pack. Fake tools stand in for that host's Go and C compiler.
#[test]
fn cgo_on_a_musl_host_of_another_architecture_exits_1_before_the_build() {
    let (stderr, built) = cgo_on_a_musl_host("riscv64", "riscv64-alpine-linux-musl");
    assert!(
        stderr.contains("on this riscv64 host builds a musl program"),
        "{stderr}"
    );
    assert!(!built, "go ran past `go env`");
}

#[test]
fn cgo_on_an_arm64_musl_host_goes_on_to_the_build() {
    let (stderr, built) = cgo_on_a_musl_host("arm64", "aarch64-alpine-linux-musl");
    assert!(!stderr.contains("builds a musl program"), "{stderr}");
    assert!(built, "{stderr}");
}

// The stderr of a `pack go --cgo` that fails with exit code 1, and whether go ran past `go env`.
fn cgo_on_a_musl_host(arch: &str, triplet: &str) -> (String, bool) {
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let go = format!(
        "case \"$1\" in\n\
         env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"{arch}\",\"CC\":\"alpine-cc -O2\"}}' ;;\n\
         *) echo \"$1\" >> {} ; exit 1 ;;\n\
         esac",
        ran.display()
    );
    let path = fake_tools(
        tmp.path(),
        &[("go", &go), ("alpine-cc", &format!("echo {triplet}"))],
    );
    let out = scratchsmith()
        .args(["pack", "go", "example.com/m@v1.0.0", "--cgo"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    (stderr(&out), ran.exists())
}

#[test]
fn cgo_builds_a_dynamic_program_and_packs_its_libraries() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    if !cc_available() {
        skip_required("no C compiler for a cgo build");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let modcache = tmp.path().join("modcache");
    let out_dir = tmp.path().join("rootfs");
    let out = scratchsmith()
        .args([
            "pack",
            "go",
            "example.com/hello/hellocgo@v1.0.0",
            "--cgo",
            "-n",
            "-o",
        ])
        .arg(&out_dir)
        .args(["--format", "json"])
        .env("GOPROXY", &proxy)
        .env("GOSUMDB", "off")
        .env("GOMODCACHE", &modcache)
        .env("GOFLAGS", "")
        .env("CGO_ENABLED", "0")
        .output()
        .unwrap();
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
    assert!(out.status.success(), "{}", stderr(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["entrypoint"], "/usr/local/bin/hellocgo");
    // cgo on: a dynamic glibc program, staged with its loader and libc.
    assert!(report["interpreter"].is_string(), "{report}");
    assert_eq!(report["libc"], "glibc", "{report}");
    assert_eq!(report["source"]["cgo"], true, "{report}");
    assert!(report["source"]["confinement"].is_null(), "{report}");
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains(
            "CGO_ENABLED=0 is ignored: --cgo (or `cgo = true` in [fetch]) builds with cgo on"
        ),
        "{warnings}"
    );
    // The staged program runs with the staged loader and libc, not the host's, and its C
    // function answers.
    let loader = out_dir.join(
        report["interpreter"]
            .as_str()
            .unwrap()
            .trim_start_matches('/'),
    );
    assert!(loader.is_file(), "no staged loader at {}", loader.display());
    let libc = walkdir::WalkDir::new(&out_dir)
        .into_iter()
        .filter_map(Result::ok)
        .find(|e| e.file_name() == "libc.so.6")
        .expect("no staged libc.so.6");
    let ran = Command::new(&loader)
        .arg("--library-path")
        .arg(libc.path().parent().unwrap())
        .arg(out_dir.join("usr/local/bin/hellocgo"))
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "cgo says 42\n",
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

// Whether this host can run a confined cgo build. CI has all three.
fn can_confine() -> bool {
    if !cc_available() {
        skip_required("no C compiler for a cgo build");
        return false;
    }
    can_confine_without_cgo()
}

fn can_confine_without_cgo() -> bool {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return false;
    }
    if !landlock_available() {
        skip_required("no Landlock with TCP rules (Linux 6.7)");
        return false;
    }
    true
}

// `pack go <package>@v1.0.0 --cgo` with `extra`, from the proxy in `tmp`, with a module cache and
// a build cache in `tmp` that the packs of one test share. Returns the output and the program.
fn pack_cgo(tmp: &Path, package: &str, extra: &[&str], out_dir: &str) -> (Output, PathBuf) {
    pack_cgo_with(|_| {}, tmp, package, extra, out_dir)
}

// `pack_cgo`, with a last change to the command.
fn pack_cgo_with(
    change: impl FnOnce(&mut Command),
    tmp: &Path,
    package: &str,
    extra: &[&str],
    out_dir: &str,
) -> (Output, PathBuf) {
    let extra = [&["--cgo"], extra].concat();
    pack_module_with(change, tmp, package, &extra, out_dir)
}

// The same with cgo off, unless `extra` has `--cgo`.
fn pack_module_with(
    change: impl FnOnce(&mut Command),
    tmp: &Path,
    package: &str,
    extra: &[&str],
    out_dir: &str,
) -> (Output, PathBuf) {
    let out_dir = tmp.join(out_dir);
    let modcache = tmp.join("modcache");
    let mut pack = scratchsmith();
    pack.args(["pack", "go", &format!("{package}@v1.0.0")])
        .args(extra)
        .args(["--packages", "none", "-n", "-o"])
        .arg(&out_dir)
        // Settings of the go env file, which `go env -w` writes, must reach the build.
        .env("GOENV", tmp.join("goenv"))
        .env("GOSUMDB", "off")
        .env("GOMODCACHE", &modcache)
        .env("GOCACHE", tmp.join("gocache"))
        .env_remove("CGO_CFLAGS");
    change(&mut pack);
    let out = pack.output().unwrap();
    // Go keeps its module cache read-only; clear it so the temporary directory can go.
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
    let name = package.rsplit('/').next().unwrap();
    (out, out_dir.join("usr/local/bin").join(name))
}

// A module sets the search path of its cgo program, and `$ORIGIN/../../lib` is `$TMPDIR/lib` from
// the directory of the build, where every local user can write.
#[test]
fn a_cgo_program_takes_no_library_from_the_temporary_directory() {
    if !tool_available_go() || !cc_available() {
        skip_required("no go or no C compiler for a cgo build");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let proxy = at("proxy");
    let main = format!(
        "package main\n\n// #cgo LDFLAGS: -L{} -lfoo -Wl,-rpath,$ORIGIN -Wl,-rpath,$ORIGIN/../../lib\n\
         // int foo(void);\nimport \"C\"\n\nfunc main() {{ println(C.foo()) }}\n",
        at("link").display()
    );
    let module = "example.com/planted";
    publish(&proxy, module, "v1.0.0", "1.21", &[("main.go", &main)]);
    std::fs::write(proxy.join(module).join("@v/list"), "v1.0.0\n").unwrap();
    let goenv = format!("GOPROXY=file://{}\n", proxy.display());
    std::fs::write(at("goenv"), goenv).unwrap();
    std::fs::write(at("foo.c"), "int foo(void) { return 1; }\n").unwrap();
    // `go version -m` runs between the build and the pack. There the fake looks for the planted
    // library as the loader does, and plants another beside the program.
    let found = Command::new("sh").args(["-c", "command -v go"]).output();
    let real_go = String::from_utf8(found.unwrap().stdout).unwrap();
    let go = format!(
        "if [ \"$1\" = version ]; then\n  for program; do :; done\n  \
         dir=$(dirname \"$program\")\n  \
         [ -z \"$PLANT\" ] || cp \"$PLANT\" \"$dir\"\n  \
         ls \"$dir/libfoo.so\" \"$dir/../../lib/libfoo.so\" 2>/dev/null >\"$SEEN\"\nfi\n\
         exec {} \"$@\"",
        real_go.trim()
    );
    let path = fake_tools(tmp.path(), &[("go", &go)]);

    let mut compilers = vec!["cc"];
    if common::tool_available("musl-gcc") {
        compilers.push("musl-gcc");
    } else {
        skip_required("no musl-gcc");
    }
    for compiler in compilers {
        for dir in ["link", "temp/lib", "empty"] {
            std::fs::create_dir_all(at(dir)).unwrap();
        }
        let built = Command::new(compiler)
            .args(["-shared", "-fPIC", "-Wl,-soname,libfoo.so", "-o"])
            .args([at("link/libfoo.so"), at("foo.c")])
            .output()
            .unwrap();
        assert!(built.status.success(), "{built:?}");
        std::fs::copy(at("link/libfoo.so"), at("temp/lib/libfoo.so")).unwrap();
        for (temp, plant) in [("temp", None), ("empty", Some(at("link/libfoo.so")))] {
            let set = |pack: &mut Command| {
                pack.env("CC", compiler)
                    .env("TMPDIR", at(temp))
                    .env("PATH", &path)
                    .env("SEEN", at("seen"))
                    .env("PLANT", plant.unwrap_or_default());
            };
            let (out, _) = pack_cgo_with(set, tmp.path(), module, &[], "out");
            let said = stderr(&out);
            let seen = std::fs::read_to_string(at("seen")).unwrap();
            assert_eq!(seen.lines().count(), 1, "{compiler} {temp}: {seen}");
            assert_eq!(out.status.code(), Some(1), "{compiler} {temp}: {said}");
            assert!(
                said.contains("unresolved dependencies: \"libfoo.so\""),
                "{compiler} {temp}: {said}"
            );
            assert!(
                said.contains("only the program comes from the Go build"),
                "{said}"
            );
        }
    }
}

// A `$TMPDIR` in `base` with a library that someone put there, and an empty root.
fn plant_library(base: &Path) {
    let at = |name: &str| base.join(name);
    for dir in ["temp/lib", "root"] {
        std::fs::create_dir_all(at(dir)).unwrap();
    }
    std::fs::write(at("foo.c"), "int foo(void) { return 1; }\n").unwrap();
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .args([at("temp/lib/libfoo.so.1"), at("foo.c")])
        .output()
        .unwrap();
    assert!(built.status.success(), "{built:?}");
    std::os::unix::fs::symlink("libfoo.so.1", at("temp/lib/libfoo.so")).unwrap();
    std::os::unix::fs::symlink("lib", at("temp/liblink")).unwrap();
}

// Up to 2.6.5 a relative --include was read from the directory of the build, so `../../lib` is
// `$TMPDIR/lib`. 2.x still reads it there, with a warning that says what to write.
#[test]
fn a_relative_include_is_read_from_the_directory_of_the_build_with_a_warning() {
    if !tool_available_go() || !cc_available() {
        skip_required("no go to build a module with or no C compiler");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let at = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let proxy = file_proxy(&base.join("proxy"));
    plant_library(&base);
    std::fs::write(at("fetch.toml"), "include = [\"../../lib/libfoo.so\"]\n").unwrap();
    let modcache = at("modcache");
    let temporary = std::cell::Cell::new(OsStr::new("temp"));
    let pack = |name: &str, args: &[&str]| {
        let archive = base.join(name);
        let out = scratchsmith()
            .args(["pack", "go", "example.com/hello@v1.0.0"])
            .args(["--packages", "none"])
            .args(args)
            .arg("--oci-archive")
            .arg(&archive)
            .env("GOPROXY", &proxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", &modcache)
            .env("GOCACHE", at("gocache"))
            .env("TMPDIR", base.join(temporary.get()))
            .output()
            .unwrap();
        let said = stderr(&out);
        if name == "missing" {
            assert_eq!(out.status.code(), Some(1), "{said}");
            return (vec![], said);
        }
        assert!(out.status.success(), "{name}: {said}");
        (layer_digests(&archive), said)
    };
    let absolute = at("temp/lib/libfoo.so");
    let relative = ["--include", "../../lib/libfoo.so"];
    let warning = |fix: &str| {
        format!(
            "warning: the --include (or `include` key) path \"../../lib/libfoo.so\" is relative, so \
             it was read from the temporary directory of the Go build, as {absolute}. This is \
             deprecated, and 3.0 will read it from /usr/local/bin, the program's directory in the \
             image. {fix}\n"
        )
    };
    let (layers, said) = pack("absolute", &["--include", &absolute]);
    assert!(!said.contains("deprecated"), "{said}");
    let instead = warning("Write that absolute path instead");
    let config = at("fetch.toml");
    for args in [&relative[..], &["--config", &config]] {
        let (same, said) = pack("relative", args);
        assert_eq!(same, layers, "{args:?}");
        assert!(said.contains(&instead), "{args:?}: {said}");
    }
    let twice = [relative, relative].concat();
    let (_, said) = pack("twice", &twice);
    assert_eq!(said.matches("is relative").count(), 1, "{said}");
    // A directory link on the path stays in the image.
    let by_link = at("temp/liblink/libfoo.so");
    let (layers, _) = pack("absolute-link", &["--include", &by_link]);
    let (same, said) = pack("relative-link", &["--include", "../../liblink/libfoo.so"]);
    assert_eq!(same, layers);
    assert!(said.contains(&by_link), "{said}");
    let (_, said) = pack("missing", &["--include", "../../lib/libmiss.so"]);
    let hint =
        "note: the --include (or `include` key) path \"../../lib/libmiss.so\" is relative, so it \
                is read from the temporary directory of the Go build, and it names no file there. \
                Write an absolute path instead\n";
    assert!(said.contains(hint), "{said}");
    assert!(!said.contains("deprecated"), "{said}");
    let root = at("root");
    let (_, said) = pack("sysroot", &[&relative[..], &["--sysroot", &root]].concat());
    let copy = "Copy the file into the --sysroot root and write its absolute path instead";
    assert!(said.contains(&warning(copy)), "{said}");
    // The absolute path of a file in the root names that file.
    std::fs::copy(at("temp/lib/libfoo.so.1"), at("root/libin.so")).unwrap();
    let into = ["--include", "../../../root/libin.so", "--sysroot", &root];
    let (_, said) = pack("into-the-root", &into);
    let written = at("temp/../root/libin.so");
    assert!(said.contains(&format!("as {written}. This")), "{said}");
    assert!(said.contains("Write that absolute path instead"), "{said}");
    pack("written", &["--include", &written, "--sysroot", &root]);
    // `--include` cannot name the absolute path when it is not UTF-8.
    temporary.set(OsStr::from_bytes(b"temp-\xff"));
    std::fs::create_dir_all(base.join(temporary.get()).join("lib")).unwrap();
    let there = base.join(temporary.get()).join("lib/libfoo.so");
    std::fs::copy(at("temp/lib/libfoo.so"), there).unwrap();
    let (_, said) = pack("not-utf-8", &relative);
    assert!(
        said.contains("in the image. Write an absolute path instead\n"),
        "{said}"
    );
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
}

// The program lies in `$TMPDIR` beside the tree in the next run too, so the room that the warning names
// must hold both.
#[test]
fn the_room_that_the_warning_names_is_enough_for_the_next_run() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let grype = r#"echo '{"matches":[]}'"#;
    let path = fake_tools(tmp.path(), &[("grype", grype)]);
    let packed = |size: u64, flags: &str| {
        let pack = format!(
            r#"GOPROXY={proxy} GOSUMDB=off GOMODCACHE="$PWD/modcache" \
            GOCACHE="$PWD/gocache" "$0" pack go example.com/hello@v1.0.0 --packages none {flags}"#
        );
        let out = with_small_tmpdir(tmp.path(), &size.to_string(), &path, &pack, "")?;
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(0), "{flags}: {said}");
        Some(said)
    };
    if packed(256 << 20, "-n -o size").is_none() {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    }
    let tree = room_of(&tmp.path().join("size"));
    let said = packed(4 * tree + (16 << 20), "--scan --oci-archive a.tar").unwrap();
    let (_, hint) = said.split_once("small has too little room").expect(&said);
    let (_, hint) = hint
        .split_once("six times the rootfs and 16 MiB")
        .expect(&said);
    let (_, program) = hint.split_once(", and ").expect(&said);
    let (program, _) = program.split_once(" MB more for the program").expect(&said);
    let room = 6 * tree + (16 << 20) + program.parse::<u64>().unwrap() * 1_000_000;
    // The second needs all of it: the program, the stage, its copy and the room for grype.
    for next in ["--scan --oci-archive b.tar", "--scan -n -o small/out"] {
        let said = packed(room, next).unwrap();
        assert!(!said.contains("TMPDIR"), "{next}: {said}");
    }
    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", tmp.path().join("modcache"))
        .status();
}

// What the build leaves in `$TMPDIR` takes room from the pack.
#[test]
fn a_confined_cgo_build_leaves_only_the_program() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    std::fs::create_dir(tmp.path().join("temp")).unwrap();
    let grype = r#"(cd "$TEMP" && find scratchsmith-go-* -type f) > "$TEMP/../left"
echo '{"matches":[]}'"#;
    let change = |pack: &mut Command| {
        pack.env("GOPROXY", &proxy)
            .env("PATH", fake_tools(tmp.path(), &[("grype", grype)]))
            .env("TMPDIR", tmp.path().join("temp"))
            .env("TEMP", tmp.path().join("temp"));
    };
    let flags = ["--cgo-confine", "--scan"];
    let package = "example.com/hello/hellocgo";
    let (out, _) = pack_cgo_with(change, tmp.path(), package, &flags, "out");
    assert!(out.status.success(), "{}", stderr(&out));
    let left = std::fs::read_to_string(tmp.path().join("left")).unwrap();
    assert_eq!(left.lines().count(), 1, "{left}");
    assert!(left.ends_with("/bin/hellocgo\n"), "{left}");
}

// TASK-391. The assembler's `.incbin` copies any file that the build can read into the program.
#[test]
fn a_confined_cgo_build_cannot_copy_a_file_into_the_program() {
    const SECRET: &str = "a-fake-registry-token-for-this-test";
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("config.json");
    std::fs::write(&secret, SECRET).unwrap();
    let proxy = tmp.path().join("proxy");
    for (module, file) in [
        ("example.com/leak", secret.to_str().unwrap()),
        // The file with the build's environment, where CI often keeps a token. A confined build
        // gets no token, and cannot read this file either.
        ("example.com/environ", "/proc/self/environ"),
    ] {
        let main = format!(
            "package main\n\n// __asm__(\".data\\n.incbin \\\"{file}\\\"\\n.text\");\n\
             // int answer(void) {{ return 42; }}\nimport \"C\"\n\n\
             func main() {{ println(C.answer()) }}\n"
        );
        publish(&proxy, module, "v1.0.0", "1.21", &[("main.go", &main)]);
        std::fs::write(proxy.join(module).join("@v/list"), "v1.0.0\n").unwrap();
    }
    let goenv = format!("GOPROXY=file://{}\n", proxy.display());
    std::fs::write(tmp.path().join("goenv"), goenv).unwrap();

    let leaks = |program: &Path| {
        let program = std::fs::read(program).unwrap();
        program
            .windows(SECRET.len())
            .any(|w| w == SECRET.as_bytes())
    };
    let (out, program) = pack_cgo(tmp.path(), "example.com/leak", &[], "free");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(leaks(&program), "the attack does not work without the flag");
    let (out, _) = pack_cgo(tmp.path(), "example.com/environ", &[], "free-environ");
    assert!(out.status.success(), "{}", stderr(&out));

    // After the packs above, so the user's build cache holds the object with the secret in it.
    for (package, file) in [
        ("example.com/leak", "config.json"),
        ("example.com/environ", "/proc/self/environ"),
    ] {
        let (out, program) = pack_cgo(tmp.path(), package, &["--cgo-confine"], "confined");
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{package}: {said}");
        assert!(said.contains(file), "{package}: {said}");
        assert!(said.contains("With --cgo-confine"), "{package}: {said}");
        assert!(!program.exists(), "{package}");
    }
}

// The pack has the program of the build, or none: never a file that a link in its place leads to.
#[test]
fn a_confined_cgo_build_cannot_lead_the_pack_to_another_file() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let proxy = file_proxy(&at("proxy"));
    let package = "example.com/hello/hellocgo";
    // The same package, so its build information fits too.
    let change = |pack: &mut Command| {
        pack.env("GOPROXY", &proxy).env("CGO_CFLAGS", "-DANSWER=7");
    };
    let (out, other) = pack_cgo_with(change, tmp.path(), package, &[], "other");
    assert!(out.status.success(), "{}", stderr(&out));
    // Only in the confined build: `go env` runs the compiler too.
    let wrapper = format!(
        r#"if [ "${{TMPDIR##*/}}" = work ] && mkdir "$TMPDIR/../once" 2>/dev/null; then
    ln -s '{}' "$TMPDIR/../link"
    (i=0; while [ ! -f "$GOBIN/hellocgo" ] && [ $i -lt 3000000 ]; do i=$((i+1)); done
    mv -T "$TMPDIR/../link" "$GOBIN/hellocgo") </dev/null >/dev/null 2>&1 &
fi
exec cc "$@""#,
        other.display()
    );
    let wrappers = common::fake_tools_dir(&at("cc"), &[("wrapper", &wrapper)]);
    let change = |pack: &mut Command| {
        pack.env("GOPROXY", &proxy)
            .env("CC", wrappers.join("wrapper"));
    };
    let flags = [
        "--cgo-confine",
        "--cgo-confine-read",
        wrappers.to_str().unwrap(),
    ];
    let (out, program) = pack_cgo_with(change, tmp.path(), package, &flags, "out");
    let said = stderr(&out);
    // The process can also be too late, and the pack then has the program of the build.
    if out.status.success() {
        let ran = Command::new(&program).output().unwrap();
        assert_eq!(ran.stdout, b"cgo says 42\n", "{said}");
    } else {
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(said.contains(NO_PROGRAM), "{said}");
    }
}

// TASK-827. With cgo off, the Go assembler still reads any text file that an assembly file includes.
// The errors of a failed build then show words of it, and a `#define` in it reaches the program.
#[test]
fn a_confined_build_with_cgo_off_cannot_include_a_file() {
    const WORDS: [&str; 2] = ["fakepassword", "FAKETOKEN"];
    const VALUE: &str = "4242424242";
    if !can_confine_without_cgo() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    std::fs::write(at("words.txt"), format!("{}\n", WORDS.join(" x\n"))).unwrap();
    std::fs::write(at("define.txt"), format!("#define SECRETVALUE {VALUE}\n")).unwrap();
    let proxy = at("proxy");
    let main = "package main\n\nvar value uint64\n\nfunc main() { println(value) }\n";
    for (module, file, value) in [
        ("example.com/words", "words.txt", "1"),
        ("example.com/define", "define.txt", "SECRETVALUE"),
    ] {
        let asm = format!(
            "#include \"{}\"\nDATA \u{b7}value+0(SB)/8, ${value}\nGLOBL \u{b7}value(SB), 16, $8\n",
            at(file).display()
        );
        let files = [("main.go", main), ("value.s", &asm)];
        publish(&proxy, module, "v1.0.0", "1.21", &files);
        std::fs::write(proxy.join(module).join("@v/list"), "v1.0.0\n").unwrap();
    }
    let goenv = format!("GOPROXY=file://{}\n", proxy.display());
    std::fs::write(at("goenv"), goenv).unwrap();
    let pack = |module: &str, extra: &[&str], out_dir: &str| {
        let (out, program) = pack_module_with(|_| {}, tmp.path(), module, extra, out_dir);
        (out.status.code(), stderr(&out), program)
    };

    let (code, said, _) = pack("example.com/words", &[], "free-words");
    assert_eq!(code, Some(1), "{said}");
    for word in WORDS {
        assert!(said.contains(word), "no leak without the flag: {said}");
    }
    let (code, said, program) = pack("example.com/define", &[], "free-define");
    assert_eq!(code, Some(0), "{said}");
    let ran = Command::new(&program).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stderr), format!("{VALUE}\n"));

    for (module, file) in [
        ("example.com/words", "words.txt"),
        ("example.com/define", "define.txt"),
    ] {
        let (code, said, program) = pack(module, &["--cgo-confine"], "confined");
        assert_eq!(code, Some(1), "{module}: {said}");
        assert!(said.contains(file), "{module}: {said}");
        assert!(said.contains("With --cgo-confine"), "{module}: {said}");
        for secret in WORDS.iter().chain(&[VALUE]) {
            assert!(!said.contains(secret), "{module}: {said}");
        }
        assert!(!program.exists(), "{module}");
    }
}

// TASK-827. `os/user` links libc if cgo is on, so the same bytes also show that it is off.
#[test]
fn a_confined_build_with_cgo_off_gives_the_same_program() {
    if !can_confine_without_cgo() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    std::fs::write(tmp.path().join("goenv"), format!("GOPROXY={proxy}\n")).unwrap();
    let pack = |extra: &[&str], out_dir: &str| {
        let extra = [extra, &["--format", "json"]].concat();
        let package = "example.com/hello";
        let (out, program) = pack_module_with(|_| {}, tmp.path(), package, &extra, out_dir);
        assert!(out.status.success(), "{}", stderr(&out));
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(report["interpreter"].is_null(), "{report}");
        assert_eq!(report["source"]["cgo"], false, "{report}");
        let confinement = report["source"]["confinement"].clone();
        (confinement, std::fs::read(program).unwrap())
    };
    let (confinement, confined) = pack(&["--cgo-confine"], "confined");
    let landlock = serde_json::json!({"landlock": landlock_in_use(), "extra_read": []});
    assert_eq!(confinement, landlock);
    let (confinement, free) = pack(&[], "free");
    assert!(confinement.is_null(), "{confinement}");
    assert!(confined == free, "the programs differ");
}

// TASK-391. Landlock lets a process read a pipe that it inherits, such as that of
// `3< <(print-a-token)`, through /proc/self/fd.
#[test]
fn a_confined_cgo_build_cannot_read_an_inherited_pipe() {
    const SECRET: &str = "a-fake-piped-token-for-this-test";
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = tmp.path().join("proxy");
    let goenv = format!("GOPROXY=file://{}\n", proxy.display());
    std::fs::write(tmp.path().join("goenv"), goenv).unwrap();
    let module = "example.com/pipe";
    let main = "package main\n\n// const char *text(void);\nimport \"C\"\n\n\
                func main() { println(C.GoString(C.text())) }\n";
    let pack = |extra: &[&str], out_dir: &str| {
        let (pipe, mut writer) = std::io::pipe().unwrap();
        writeln!(writer, "\"{SECRET}\"").unwrap();
        drop(writer);
        let fd = pipe.as_raw_fd();
        let c =
            format!("const char *text(void) {{ return\n#include \"/proc/self/fd/{fd}\"\n; }}\n");
        let files = [("main.go", main), ("text.c", &c)];
        publish(&proxy, module, "v1.0.0", "1.21", &files);
        std::fs::write(proxy.join(module).join("@v/list"), "v1.0.0\n").unwrap();
        let inherit = |pack: &mut Command| {
            // SAFETY: the closure makes one system call, which clears close-on-exec in the child.
            unsafe {
                pack.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                });
            }
        };
        pack_cgo_with(inherit, tmp.path(), module, extra, out_dir)
    };
    let (out, program) = pack(&[], "free");
    assert!(out.status.success(), "{}", stderr(&out));
    let ran = Command::new(&program).output().unwrap();
    assert!(stderr(&ran).contains(SECRET), "the attack does not work");

    let (out, program) = pack(&["--cgo-confine"], "confined");
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("With --cgo-confine"), "{said}");
    assert!(!program.exists());
}

// TASK-391. The confined build runs in two steps. The first, `go install -n`, must download all
// that the second needs, since the second can read no proxy. It gets the user's CGO_CFLAGS.
// TASK-764. The report tells the two builds apart, also when a config that the source on the command
// line replaces asks to confine.
#[test]
fn a_confined_cgo_build_gives_the_same_program() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let goenv = format!("GOPROXY={proxy}\nCGO_CFLAGS=-O2 -DANSWER=7\n");
    std::fs::write(tmp.path().join("goenv"), goenv).unwrap();
    let package = "example.com/hello/hellocgo";
    let flags = ["--cgo-confine", "--format", "json"];
    let (confined, program) = pack_cgo(tmp.path(), package, &flags, "confined");
    assert!(confined.status.success(), "{}", stderr(&confined));
    let source = |out: &Output| {
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (
            report["source"]["cgo"].clone(),
            report["source"]["confinement"].clone(),
        )
    };
    let landlock = serde_json::json!({"landlock": landlock_in_use(), "extra_read": []});
    assert_eq!(source(&confined), (true.into(), landlock));
    let ran = Command::new(&program).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "cgo says 7\n");
    let config = tmp.path().join("c.toml");
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\ncgo = true\n";
    std::fs::write(&config, format!("{fetch}cgo-confine = true\n")).unwrap();
    let flags = ["--config", config.to_str().unwrap(), "--format", "json"];
    let (free, plain) = pack_cgo(tmp.path(), package, &flags, "free");
    assert!(free.status.success(), "{}", stderr(&free));
    assert_eq!(source(&free), (true.into(), serde_json::Value::Null));
    assert!(std::fs::read(&program).unwrap() == std::fs::read(&plain).unwrap());
}

// What a confined build gets beside the Go settings and PATH, each with a value that does no harm
// to the build. cgo sets LANG and LC_ALL again, so another test checks those two.
const LISTED: [(&str, &str); 23] = [
    ("HOME", "/home/listed"),
    ("GOGC", "90"),
    ("GOMAXPROCS", "3"),
    ("GOMEMLIMIT", "3GiB"),
    ("LC_CTYPE", "C.UTF-8"),
    ("LC_MESSAGES", "C.UTF-8"),
    ("COMPILER_PATH", "/usr/listed"),
    ("CPATH", "/usr/listed"),
    ("CPLUS_INCLUDE_PATH", "/usr/listed"),
    ("C_INCLUDE_PATH", "/usr/listed"),
    ("GCC_EXEC_PREFIX", "/usr/listed/"),
    ("LIBRARY_PATH", "/usr/listed"),
    ("OBJC_INCLUDE_PATH", "/usr/listed"),
    ("SOURCE_DATE_EPOCH", "1700000000"),
    ("LD_LIBRARY_PATH", "/usr/listed"),
    ("LD_RUN_PATH", "/usr/listed"),
    ("PKG_CONFIG_ALLOW_SYSTEM_CFLAGS", "1"),
    ("PKG_CONFIG_ALLOW_SYSTEM_LIBS", "1"),
    ("PKG_CONFIG_LIBDIR", "/usr/listed"),
    ("PKG_CONFIG_PATH", "/usr/listed"),
    ("PKG_CONFIG_SYSROOT_DIR", "/usr/listed"),
    ("PKG_CONFIG_SYSTEM_INCLUDE_PATH", "/usr/listed"),
    ("PKG_CONFIG_SYSTEM_LIBRARY_PATH", "/usr/listed"),
];

// Set by scratchsmith, by the go command or by the shell of the compiler script.
const ADDED: [&str; 14] = [
    "CCACHE_DISABLE",
    "GCM_INTERACTIVE",
    "GIT_SSH_COMMAND",
    "GIT_TERMINAL_PROMPT",
    "LANG",
    "LC_ALL",
    "OLDPWD",
    "PATH",
    "PWD",
    "SHLVL",
    "TERM",
    "TMPDIR",
    "TOOLEXEC_IMPORTPATH",
    "_",
];

// What it does not get.
const HELD_BACK: [(&str, &str); 7] = [
    ("GITHUB_TOKEN", "a-fake-token"),
    ("AWS_SECRET_ACCESS_KEY", "a-fake-token"),
    ("GOOGLE_APPLICATION_CREDENTIALS", "/a-fake-token"),
    ("HTTPS_PROXY", "http://user:a-fake-token@127.0.0.1:9"),
    ("NETRC", "/a-fake-token"),
    ("GOAUTH", "a-fake-token"),
    ("GOINSECURE", "a-fake-token.example"),
];

// Each with a value that the build gets another one for. A real Go is needed to see the GO ones.
const REPLACED: [(&str, &str); 6] = [
    ("CCACHE_DISABLE", "true"),
    ("GOBIN", "/listed"),
    ("GOFLAGS", "-v"),
    (
        "GOSUMDB",
        "sum.golang.org https://user:a-fake-token@127.0.0.1:9",
    ),
    ("GOTMPDIR", "/tmp"),
    ("GOTOOLCHAIN", "auto"),
];

// The names on the `--verbose` line about the environment of a confined build, if it is there.
fn names_on_the_verbose_line(said: &str) -> Option<Vec<String>> {
    let start = "verbose: the confined build does not get these environment variables, or gets \
                 them with another value: ";
    let names = said.lines().find_map(|line| line.strip_prefix(start))?;
    Some(serde_json::from_str(names).expect(names))
}

// TASK-763. The C compiler of the build shows its environment. It gets the Go settings, from the
// environment and from the go env file, and a short list beside them. The module cache is a place
// that the confined build can run the compiler from.
#[test]
fn a_confined_build_gets_only_the_listed_variables() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let goenv = format!(
        "GOPROXY={proxy}\nCGO_CFLAGS=-DFROM=file\nCGO_CXXFLAGS=-DFROM=file\nCGO_LDFLAGS_ALLOW=file\n"
    );
    std::fs::write(tmp.path().join("goenv"), goenv).unwrap();
    let script = "case \" $* \" in *' -c '*|*' -E '*) env >&2; exit 1;; esac\nexec gcc \"$@\"";
    let tools = common::fake_tools_dir(&tmp.path().join("modcache"), &[("show-env", script)]);
    let change = |pack: &mut Command| {
        pack.envs(LISTED)
            .envs(HELD_BACK)
            .envs(REPLACED)
            .env("CC", tools.join("show-env"))
            .env("CGO_CFLAGS", "-DFROM=environment")
            // The checksum database is on, and the module is private, but from the proxy.
            .env("GOPRIVATE", "example.com")
            .env("GONOPROXY", "none")
            .env_remove("GONOSUMDB");
    };
    let package = "example.com/hello/hellocgo";
    let run = |extra: &[&str]| {
        let (out, _) = pack_cgo_with(change, tmp.path(), package, extra, "out");
        let said = stderr(&out).replace("\n  | ", "\n");
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(said.contains("\nCGO_CFLAGS=-DFROM=environment\n"), "{said}");
        said
    };
    let free = run(&[]);
    for (name, value) in HELD_BACK {
        assert!(free.contains(&format!("\n{name}={value}\n")), "{free}");
    }

    // `pack_cgo_with` cleared the module cache.
    common::fake_tools_dir(&tmp.path().join("modcache"), &[("show-env", script)]);
    let said = run(&["--cgo-confine", "--verbose"]);
    assert!(!said.contains("a-fake-token"), "{said}");
    assert!(!said.contains("GOPRIVATE=example.com"), "{said}");
    for (name, value) in LISTED {
        assert!(
            said.contains(&format!("\n{name}={value}\n")),
            "{name}: {said}"
        );
    }
    for setting in [
        "CGO_CXXFLAGS=-DFROM=file",
        "CGO_LDFLAGS_ALLOW=file",
        "GOSUMDB=sum.golang.org",
        "GONOSUMDB=example.com",
        "GOTOOLCHAIN=local",
        "CCACHE_DISABLE=1",
    ] {
        assert!(
            said.contains(&format!("\n{setting}\n")),
            "{setting}: {said}"
        );
    }
    let changed = names_on_the_verbose_line(&said).unwrap();
    let is_changed = |name: &str| changed.iter().any(|changed| changed == name);
    for (name, _) in HELD_BACK.iter().chain(&REPLACED) {
        assert!(is_changed(name), "{name}: {changed:?}");
    }
    let same = ["PATH", "CC", "CGO_CFLAGS", "GOMODCACHE", "GONOPROXY"];
    for name in LISTED.iter().map(|(name, _)| *name).chain(same) {
        assert!(!is_changed(name), "{name}: {changed:?}");
    }
    // Beside those that it got, the go command sets its own defaults for the compiler.
    let is_go_setting = |name: &str| {
        ["GO", "CGO_"].iter().any(|start| name.starts_with(start))
            || ["AR", "CC", "CXX", "FC", "GCCGO", "PKG_CONFIG"].contains(&name)
    };
    let names = said
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, _)| name)
        .filter(|name| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    let others: Vec<_> = names
        .filter(|name| !is_go_setting(name) && !ADDED.contains(name))
        .filter(|name| !LISTED.iter().any(|(listed, _)| listed == name))
        .collect();
    assert_eq!(others, [""; 0], "{said}");
}

// TASK-763. The go command itself, and what a user can see of the variables that it did not get.
#[test]
fn a_failed_confined_build_says_how_to_see_what_was_held_back() {
    if !can_confine() {
        return;
    }
    let hint = "It also gets few of your environment variables: --verbose names those that it \
                does not get, or gets with another value";
    let not_utf8 = std::ffi::OsStr::from_bytes(b"Y\xff");
    for (extra, listed) in [(None, false), (Some("--verbose"), true)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut pack = pack_with_go_root(tmp.path(), "env; exit 1");
        let out = pack
            .arg("--cgo-confine")
            .args(extra)
            .env("GITHUB_TOKEN", "a-fake-token")
            // cgo sets these two again for the compiler, so only the go command shows them.
            .envs([("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8")])
            .env("X\nerror: forged", "a-fake-token")
            .env(not_utf8, "a-fake-token")
            .output()
            .unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{said}");
        for passed in ["LANG=C.UTF-8", "LC_ALL=C.UTF-8", "CCACHE_DISABLE=1"] {
            let line = format!("\n  | {passed}\n");
            assert!(said.contains(&line), "{passed}: {said}");
        }
        assert!(said.contains(hint), "{said}");
        assert!(!said.contains("a-fake-token"), "{said}");
        assert!(!said.contains("\nerror: forged"), "{said}");
        let names = names_on_the_verbose_line(&said);
        assert_eq!(names.is_some(), listed, "{said}");
        for name in ["GITHUB_TOKEN", "X\nerror: forged", "Y\u{fffd}"] {
            let there = names
                .as_ref()
                .is_none_or(|names| names.iter().any(|n| n == name));
            assert!(there, "{name:?}: {names:?}");
        }
    }
}

// TASK-391. A shim (asdf, mise) can be the `go` on PATH, and the confined build cannot read it.
// With no other `go` behind it, only the one in the Go root is left to run.
#[test]
fn a_confined_build_runs_the_go_behind_a_script_on_the_path() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    std::fs::write(tmp.path().join("goenv"), format!("GOPROXY={proxy}\n")).unwrap();
    let find = |tool: &str| {
        let dirs = std::env::var_os("PATH").unwrap();
        let found = std::env::split_paths(&dirs).map(|dir| dir.join(tool));
        found.into_iter().find(|path| path.is_file())
    };
    let shim = format!("exec '{}' \"$@\"", find("go").unwrap().display());
    let path = common::fake_tools_dir(tmp.path(), &[("go", &shim)]);
    for tool in ["gcc", "g++", "as", "ld", "ar"] {
        if let Some(found) = find(tool) {
            std::os::unix::fs::symlink(found, path.join(tool)).unwrap();
        }
    }
    let package = "example.com/hello/hellocgo";
    let on_path = |pack: &mut Command| {
        pack.env("PATH", &path);
    };
    let (out, program) =
        pack_cgo_with(on_path, tmp.path(), package, &["--cgo-confine"], "confined");
    assert!(out.status.success(), "{}", stderr(&out));
    let ran = Command::new(&program).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "cgo says 42\n");
}

// TASK-761. A compiler outside the system folders, with a program and a file of its own beside it.
#[test]
fn a_confined_build_runs_a_compiler_from_a_folder_that_the_user_names() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    std::fs::write(tmp.path().join("goenv"), format!("GOPROXY={proxy}\n")).unwrap();
    let toolchain = tmp.path().canonicalize().unwrap().join("toolchain");
    let tools = common::fake_tools_dir(
        &toolchain,
        &[
            ("cc", "exec \"${0%/*}/driver\" \"$@\""),
            ("driver", "exec gcc $(cat \"${0%/*}/../flags\") \"$@\""),
        ],
    );
    std::fs::write(toolchain.join("flags"), "-DANSWER=7\n").unwrap();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&toolchain, &link).unwrap();
    let pack = |extra: &[&str], out_dir: &str| {
        let cc = |pack: &mut Command| {
            pack.env("CC", tools.join("cc"));
        };
        let flags = [&["--cgo-confine", "--format", "json"], extra].concat();
        pack_cgo_with(
            cc,
            tmp.path(),
            "example.com/hello/hellocgo",
            &flags,
            out_dir,
        )
    };
    let (out, program) = pack(&[], "without");
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("the folders that --cgo-confine-read names"),
        "{said}"
    );
    assert!(!program.exists());

    let (out, program) = pack(&["--cgo-confine-read", link.to_str().unwrap()], "with");
    assert!(out.status.success(), "{}", stderr(&out));
    let ran = Command::new(&program).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "cgo says 7\n");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["source"]["confinement"],
        serde_json::json!({"landlock": landlock_in_use(), "extra_read": [toolchain]})
    );
}

// TASK-1217. `go env` and the download ran the compilers of CC, CXX and FC outside the confinement.
// Only such a run can write `ran`.
#[test]
fn no_compiler_runs_outside_the_confinement() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    let go = "package main\n\nimport \"C\"\n\nfunc main() {}\n";
    let proxy = at("proxy");
    let more = [("main.go", go), ("x.cc", "\n"), ("y.f90", "end\n")];
    publish(&proxy, "example.com/more", "v1.0.0", "1.21", &more);
    std::fs::write(proxy.join("example.com/more/@v/list"), "v1.0.0\n").unwrap();
    std::fs::write(at("goenv"), format!("GOPROXY={}\n", file_proxy(&proxy))).unwrap();
    std::fs::create_dir(at("tools")).unwrap();
    for name in ["cc", "cxx", "fc"] {
        let ran = at("ran");
        let script = format!(
            "#!/bin/sh\n{{ echo \"$0 $*\" >> '{}'; }} 2> /dev/null\nexec cc \"$@\"\n",
            ran.display()
        );
        common::write_program(&at("tools").join(name), script);
    }
    let pack = |package: &str| {
        let compilers = |pack: &mut Command| {
            for (key, name) in [("CC", "cc"), ("CXX", "cxx"), ("FC", "fc")] {
                pack.env(key, at("tools").join(name));
            }
        };
        let tools = at("tools");
        let extra = [
            "--cgo-confine",
            "--cgo-confine-read",
            tools.to_str().unwrap(),
        ];
        let out_dir = package.rsplit('/').next().unwrap();
        let packed = pack_cgo_with(compilers, tmp.path(), package, &extra, out_dir);
        let ran = std::fs::read_to_string(at("ran")).unwrap_or_default();
        assert_eq!(ran, "", "{}", stderr(&packed.0));
        packed
    };
    let (out, program) = pack("example.com/hello/hellocgo");
    assert!(out.status.success(), "{}", stderr(&out));
    let ran = Command::new(&program).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "cgo says 42\n");
    // The host can have no compiler for C++ or Fortran, so the build can fail.
    let (out, _) = pack("example.com/more");
    assert!(
        stderr(&out).contains("building example.com/more"),
        "{}",
        stderr(&out)
    );
}

// TASK-761. With no Go on PATH, a pack that passes the checks of the option ends with "go not
// found". The current directory holds the folder `cc`, the file `file` and the link `root` to `/`.
#[test]
fn the_folders_of_a_confined_build_are_checked_before_the_build() {
    const PASSED: (i32, &str) = (1, "go not found");
    const NOT_CONFINED: (i32, &str) = (2, "--cgo-confine is off. Add --cgo-confine, or drop it");
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("cc")).unwrap();
    std::fs::write(tmp.path().join("file"), "").unwrap();
    std::os::unix::fs::symlink("/", tmp.path().join("root")).unwrap();
    let missing = (
        2,
        "cannot open the folder missing: No such file or directory",
    );
    let no_folder = (2, "cannot open the folder file: Not a directory");
    let root = (2, "it is the root folder");
    let on = "cgo = true\ncgo-confine = true\n";
    let key = |folder: &str| format!("{on}cgo-confine-read = [\"{folder}\"]\n");
    let source = ["go", "a.com/b@v1.0.0"];
    let flag = |folder| ["--cgo-confine-read", folder];
    let confined = [&source[..], &["--cgo", "--cgo-confine"]].concat();
    let cases: Vec<(String, Vec<&str>, (i32, &str))> = vec![
        (on.into(), flag("cc").into(), PASSED),
        (on.into(), flag("missing").into(), missing),
        (on.into(), flag("file").into(), no_folder),
        (on.into(), flag("/").into(), root),
        (on.into(), flag("root").into(), root),
        (on.into(), flag("cc/../root").into(), root),
        (on.into(), flag("/usr/..").into(), root),
        // Each folder is checked.
        (on.into(), [flag("cc"), flag("missing")].concat(), missing),
        // The key, read from the current directory. A flag replaces its list.
        (key("cc"), vec![], PASSED),
        (key("missing"), vec![], missing),
        (key("missing"), flag("cc").into(), PASSED),
        (key("cc"), flag("missing").into(), missing),
        // With cgo off too.
        (
            "cgo-confine = true\ncgo-confine-read = [\"cc\"]".into(),
            vec![],
            PASSED,
        ),
        ("cgo-confine = true".into(), flag("missing").into(), missing),
        // Not confined.
        ("cgo-confine-read = [\"cc\"]".into(), vec![], NOT_CONFINED),
        ("cgo = true".into(), flag("cc").into(), NOT_CONFINED),
        ("cgo-confine-read = []".into(), vec![], PASSED),
        // A source on the command line drops the whole table.
        (key("missing"), confined.clone(), PASSED),
        (
            on.into(),
            [&source[..], &["--cgo"], &flag("cc")].concat(),
            (
                2,
                "a `cgo-confine = true` in it included. Add --cgo-confine,",
            ),
        ),
        // Nothing to build.
        (
            on.into(),
            [&["./app"][..], &flag("cc")].concat(),
            (
                2,
                "pack go <package>@<version> --cgo-confine --cgo-confine-read <DIR>",
            ),
        ),
        (
            on.into(),
            [&["./app", "--cgo", "--cgo-confine"][..], &flag("cc")].concat(),
            (2, "Drop --cgo --cgo-confine --cgo-confine-read, or"),
        ),
    ];
    for (keys, args, (code, says)) in cases {
        let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"";
        std::fs::write(tmp.path().join("c.toml"), format!("{fetch}\n{keys}\n")).unwrap();
        let out = scratchsmith()
            .args(["pack", "--config", "c.toml"])
            .args(&args)
            .current_dir(&tmp)
            .env("PATH", "")
            .env_remove("HOME")
            .output()
            .unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{keys} {args:?}: {said}");
        assert!(said.contains(says), "{keys} {args:?}: {said}");
    }
}

// TASK-761. The folders that would give a confined build almost as much as `/`. `homes` is a link to
// `real`, as `/home` can be.
#[test]
fn a_confined_build_cannot_be_given_dev_proc_or_the_home_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    std::fs::create_dir_all(at("real/me/tools")).unwrap();
    std::fs::create_dir(at("real/you")).unwrap();
    std::fs::write(at("file"), "").unwrap();
    std::os::unix::fs::symlink("real", at("homes")).unwrap();
    std::os::unix::fs::symlink("homes/me", at("link")).unwrap();
    let me = at("homes/me");
    let home = format!("(HOME is {me}), and you can only name a folder below your home");
    let (home, me) = (Some(home.as_str()), Some(me.as_str()));
    let (dev, proc) = (Some("it is /dev, "), Some("it is in /proc, "));
    let (file, missing, link) = (at("file"), at("missing"), at("link"));
    for (var, folder, refused) in [
        (None, "/dev", dev),
        (None, "/dev/shm", None),
        (None, "/proc", proc),
        (None, "/proc/self", proc),
        (None, "/proc/self/cwd", None),
        (me, "real/me", home),
        (me, "link", home),
        (me, "real", home),
        (me, "homes", home),
        (me, ".", home),
        (me, "/proc/self/cwd", home),
        // The folder above the real home, not above the link.
        (
            Some(&link),
            "real",
            Some("it is your home folder or one above it"),
        ),
        (me, "real/me/tools", None),
        (me, "real/you", None),
        // No home to check.
        (None, "real/me", None),
        (Some(""), "real/me", None),
        (Some("real/me"), "real/me", None),
        (Some(&missing), ".", None),
        (Some(&file), ".", None),
        (Some("/"), "real/me", None),
        (Some("/"), "/", Some("it is the root folder, ")),
    ] {
        let mut pack = scratchsmith();
        pack.args(["pack", "go", "a.com/b@v1.0.0", "--cgo", "--cgo-confine"])
            .args(["--cgo-confine-read", folder])
            .current_dir(&tmp)
            .env("PATH", "")
            .env_remove("HOME");
        let out = pack.envs(var.map(|var| ("HOME", var))).output().unwrap();
        let said = stderr(&out);
        let code = if refused.is_some() { 2 } else { 1 };
        assert_eq!(out.status.code(), Some(code), "{var:?} {folder}: {said}");
        let says = refused.unwrap_or("go not found");
        assert!(said.contains(says), "{var:?} {folder}: {said}");
    }
}

// A Go root with no `go` in it: no other `go` may take its place, so nothing is downloaded.
#[test]
fn a_confined_build_without_a_go_in_the_go_root_fails_before_the_download() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let go = format!(
        "case \"$1\" in\n\
         env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\",\"GOROOT\":\"/no/go\"}}' ;;\n\
         *) echo \"$1\" >> {} ; exit 1 ;;\n\
         esac",
        ran.display()
    );
    let out = scratchsmith()
        .args([
            "pack",
            "go",
            "example.com/m@v1.0.0",
            "--cgo",
            "--cgo-confine",
        ])
        .env("PATH", fake_tools(tmp.path(), &[("go", &go)]))
        .output()
        .unwrap();
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("--cgo-confine (or"), "{said}");
    assert!(said.contains("there is no /no/go/bin/go"), "{said}");
    assert!(!ran.exists(), "go ran past `go env`");
}

// TASK-391. Without Landlock the pack fails before any download, and nothing builds unconfined.
// A seccomp filter stands in for a kernel without it, and a fake `go` logs each call.
#[test]
fn a_confined_build_without_landlock_fails_before_the_download() {
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let go = format!(
        "case \"$1\" in\n\
         env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\"}}' ;;\n\
         *) echo \"$1\" >> {} ; exit 1 ;;\n\
         esac",
        ran.display()
    );
    let path = fake_tools(tmp.path(), &[("go", &go)]);
    for cgo in [Some("--cgo"), None] {
        let mut pack = scratchsmith();
        pack.args(["pack", "go", "example.com/m@v1.0.0"])
            .args(cgo)
            .env("PATH", &path);
        refuse_system_call(&mut pack, libc::SYS_landlock_create_ruleset, libc::ENOSYS);
        let out = pack.arg("--cgo-confine").output().unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{cgo:?}: {said}");
        assert!(
            said.contains("needs Landlock version 4, from Linux 6.7"),
            "{cgo:?}: {said}"
        );
        assert!(!ran.exists(), "{cgo:?}: go ran past `go env`");
    }
}

// The same for `--packages-confine on`, whose limit the pack would find missing only after the build.
#[test]
fn a_write_limit_that_is_not_possible_fails_before_the_build() {
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let go = format!("echo \"$1\" >> {}; exit 1", ran.display());
    let path = fake_tools(tmp.path(), &[("go", &go)]);
    for (mode, reaches_go) in [("on", false), ("auto", true)] {
        let mut pack = scratchsmith();
        pack.args(["pack", "go", "example.com/m@v1.0.0", "--format", "json"])
            .args(["--packages-confine", mode, "--sysroot"])
            .arg(tmp.path())
            .env("PATH", &path);
        refuse_system_call(&mut pack, libc::SYS_landlock_create_ruleset, libc::ENOSYS);
        let out = pack.output().unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{said}");
        let names_it = said.contains("--packages-confine on cannot limit");
        assert_eq!(
            (names_it, ran.exists()),
            (!reaches_go, reaches_go),
            "{said}"
        );
    }
}

// `pack go example.com/m@v1.0.0 --cgo` with a Go root whose `go` is this shell script. The `go` on
// PATH answers `go env` and the dry run, and leaves the rest to that one. Not under Actions, unless
// the test says so.
fn pack_with_go_root(tmp: &Path, script: &str) -> Command {
    let root = common::fake_tools_dir(&tmp.join("root"), &[("go", script)]);
    let bin = tmp.join("goroot/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::rename(root.join("go"), bin.join("go")).unwrap();
    let go = format!(
        "case \"$1 $2\" in\n\
         env*) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\",\
         \"GOROOT\":\"{0}/goroot\",\"GOMODCACHE\":\"{0}/mod\",\"GOPATH\":\"{0}/path\"}}' ;;\n\
         'install -n') ;;\n\
         *) exec {0}/goroot/bin/go \"$@\" ;;\n\
         esac",
        tmp.display()
    );
    let mut pack = scratchsmith();
    pack.args(["pack", "go", "example.com/m@v1.0.0", "--cgo"])
        .env("PATH", fake_tools(tmp, &[("go", &go)]))
        .env_remove("GITHUB_ACTIONS");
    pack
}

// TASK-391. scratchsmith's stderr can be a memfd that holds earlier text, and a process can open
// its own stdout and stderr again and read them from the start. So a build gets a pipe of its own,
// and all its output still arrives.
#[test]
fn a_build_cannot_read_what_scratchsmiths_stderr_holds() {
    use std::io::{Read, Seek};
    if !can_confine() {
        return;
    }
    // Both reads come before the first line: a read also takes what the script itself wrote out of
    // its pipe, if scratchsmith has not copied that yet.
    let script = "exec 3>&1 4>&2\n\
                  held() { dd if=/proc/self/fd/$1 iflag=nonblock bs=64 count=1 2>/dev/null; }\n\
                  out=$(held 3) err=$(held 4)\n\
                  echo \"fd 3: $out\"\n\
                  echo \"fd 4: $err\"\n\
                  seq 1 30000\n\
                  printf 'the last words'\n\
                  exit 1";
    for confined in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: the name is a C string, and nothing else owns the new descriptor.
        let mut memfd = unsafe {
            let fd = libc::memfd_create(c"stderr".as_ptr(), libc::MFD_CLOEXEC);
            assert!(fd >= 0, "{}", std::io::Error::last_os_error());
            std::fs::File::from_raw_fd(fd)
        };
        memfd.write_all(b"an-earlier-fake-token\n").unwrap();
        let mut pack = pack_with_go_root(tmp.path(), script);
        pack.args(confined.then_some("--cgo-confine"))
            .stderr(memfd.try_clone().unwrap());
        let status = pack.status().unwrap();
        let mut said = String::new();
        memfd.rewind().unwrap();
        memfd.read_to_string(&mut said).unwrap();
        let start: String = said.chars().take(600).collect();
        assert_eq!(status.code(), Some(1), "{start}");
        for n in [3, 4] {
            assert!(said.contains(&format!("\n  | fd {n}: ")), "{start}");
        }
        // The memfd itself holds it once, at its start.
        let reads = said.matches("an-earlier-fake-token").count();
        assert_eq!(reads, 1, "confined: {confined}: {start}");
        let end = "\n  | 29999\n  | 30000\n  | the last words\n";
        assert!(said.contains(end), "{start}");
    }
    // The same script does read it from a stderr that holds it.
    let mut memfd = tempfile::tempfile().unwrap();
    memfd.write_all(b"an-earlier-fake-token\n").unwrap();
    let mut shell = Command::new("sh");
    let shell = shell
        .args(["-c", script])
        .stdout(memfd.try_clone().unwrap());
    shell.stderr(memfd.try_clone().unwrap()).status().unwrap();
    let mut said = String::new();
    memfd.rewind().unwrap();
    memfd.read_to_string(&mut said).unwrap();
    assert!(said.contains("fd 4: an-earlier-fake-token"));
}

// A module's text reaches the build's output, as in a compiler message or a `//go:` line.
#[test]
fn the_output_of_a_build_cannot_forge_a_line_or_send_an_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let go = r#"case "$1" in
env) printf '{"GOHOSTOS":"linux","GOHOSTARCH":"amd64"}' ;;
install) printf 'go: a\rerror: forged\033[2J\n::error::x\n\tb \302\233\342\200\256c\n'
printf 'warning: forged' >&2; exit 1 ;;
esac"#;
    for confined in [false, true] {
        if confined && !can_confine() {
            continue;
        }
        let mut pack = if confined {
            let script = go.replace("env)", "none)");
            let mut pack = pack_with_go_root(tmp.path(), &script);
            pack.arg("--cgo-confine");
            pack
        } else {
            let mut pack = scratchsmith();
            pack.args(["pack", "go", "a.com/b@v1.0.0"])
                .env("PATH", fake_tools(&tmp.path().join("plain"), &[("go", go)]));
            pack
        };
        let out = pack.env_remove("GITHUB_ACTIONS").output().unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{said:?}");
        let shown =
            "with go install\n  | go: a\\rerror: forged\\u{1b}[2J\n  | ::error::x\n  | \tb \
                     \\u{9b}\\u{202e}c\n  | warning: forged\nerror: go install";
        assert!(said.contains(shown), "confined: {confined}: {said:?}");
    }
}

// How scratchsmith runs in a test with a small stderr: under Actions or not, and with a stderr that
// is non-blocking or not.
#[derive(Clone, Copy, Debug)]
struct SmallStderr {
    actions: bool,
    non_blocking: bool,
}

// A confined pack whose build runs `script`, with a stderr pipe of one page. Returns it once the
// build printed `started`, with that pipe, which nothing reads any more.
fn started_with_a_small_stderr(
    tmp: &Path,
    script: &str,
    how: SmallStderr,
) -> (std::process::Child, std::io::BufReader<std::io::PipeReader>) {
    use std::io::BufRead;
    let (reader, writer, _) = common::one_page_pipe();
    // The flag belongs to the write end alone.
    rustix::io::ioctl_fionbio(&writer, how.non_blocking).unwrap();
    let mut command = pack_with_go_root(tmp, script);
    command.env("TMPDIR", tmp);
    if how.actions {
        command.env("GITHUB_ACTIONS", "true");
    }
    let pack = command.arg("--cgo-confine").stderr(writer).spawn();
    let pack = pack.expect("starting scratchsmith");
    // It holds the pipe's write end.
    drop(command);
    let mut reader = std::io::BufReader::new(reader);
    let mut line = String::new();
    while line != "  | started\n" {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0, "it never started");
    }
    (pack, reader)
}

fn terminate(pack: &std::process::Child) {
    // SAFETY: a plain system call on the pid of a child that the test has not reaped.
    unsafe { libc::kill(i32::try_from(pack.id()).unwrap(), libc::SIGTERM) };
}

// The build's last output is still in its pipe when a signal has ended it, here behind a slow
// reader of scratchsmith's stderr. The text is more than that stderr holds, and it fits in the
// pipes on the way, so the build ends at once. It waits in a loop of its own: a `sleep` that the
// signal meets before its exec would live on until the SIGKILL.
#[test]
fn a_signal_still_copies_the_last_output_of_a_confined_build() {
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    if !can_confine() {
        return;
    }
    let script = "trap 'seq 1 2000; echo the last words; exit 1' TERM\n\
                  echo started\n\
                  while :; do :; done";
    for (actions, non_blocking) in [(false, false), (false, true), (true, false)] {
        let how = SmallStderr {
            actions,
            non_blocking,
        };
        let tmp = tempfile::tempdir().unwrap();
        let (mut pack, mut reader) = started_with_a_small_stderr(tmp.path(), script, how);
        terminate(&pack);
        std::thread::sleep(std::time::Duration::from_millis(700));
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        let status = pack.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{how:?}: {status}");
        let lines = (1..=2000).map(|n| n.to_string());
        let lines: Vec<_> = lines.chain(["the last words\n".into()]).collect();
        let whole = rest.ends_with(&format!("  | {}", lines.join("\n  | ")));
        assert!(whole, "{how:?}: {} bytes", rest.len());
    }
}

// Nobody reads scratchsmith's stderr any more, so the copy of the output can never end.
#[test]
fn a_stuck_stderr_does_not_hold_up_the_end_by_a_signal() {
    use std::os::unix::process::ExitStatusExt;
    if !can_confine() {
        return;
    }
    for (actions, non_blocking) in [(false, false), (false, true), (true, false)] {
        let how = SmallStderr {
            actions,
            non_blocking,
        };
        let tmp = tempfile::tempdir().unwrap();
        let script = "echo started\nexec yes";
        let (mut pack, _unread) = started_with_a_small_stderr(tmp.path(), script, how);
        // Until the pipes are full.
        std::thread::sleep(std::time::Duration::from_millis(300));
        let start = std::time::Instant::now();
        terminate(&pack);
        let status = loop {
            if let Some(status) = pack.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > std::time::Duration::from_secs(8) {
                pack.kill().unwrap();
                pack.wait().unwrap();
                panic!("{how:?}: scratchsmith still ran 8 s after the signal");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{how:?}: {status}");
    }
}

// A seccomp profile can refuse one of the calls that the child makes. The error must say which
// option failed.
#[test]
fn a_refused_confinement_names_the_flag() {
    if !can_confine() {
        return;
    }
    for call in [libc::SYS_close_range, libc::SYS_landlock_restrict_self] {
        let tmp = tempfile::tempdir().unwrap();
        let mut pack = pack_with_go_root(tmp.path(), "echo built");
        refuse_system_call(&mut pack, call, libc::EPERM);
        let out = pack.arg("--cgo-confine").output().unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{said}");
        let error = "error: building with --cgo-confine: running go install: Operation not \
                     permitted";
        assert!(said.contains(error), "{said}");
        assert!(!said.contains("built"), "{said}");
    }
}

// The missing program is `go`, so the message names that alone.
#[test]
fn a_go_in_the_go_root_that_cannot_run_is_named_go_install() {
    if !can_confine() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut pack = pack_with_go_root(tmp.path(), "echo built");
    let broken = Command::new("sed")
        .args(["-i", "1s|.*|#!/no/such/interpreter|"])
        .arg(tmp.path().join("goroot/bin/go"))
        .status();
    assert!(broken.unwrap().success());
    let out = pack.arg("--cgo-confine").output().unwrap();
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{said}");
    let error = "\nerror: go install not found, or its #! interpreter is missing; ";
    assert!(said.contains(error), "{said}");
}

// The flag and the key each work with cgo from either place, and with cgo off (TASK-827). With no Go
// on PATH, such a pack stops after the flag checks.
#[test]
fn the_confinement_works_with_cgo_from_either_place_and_without() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("c.toml");
    let config_arg = config.to_str().unwrap();
    let root = tmp.path().to_str().unwrap();
    let passed = (1, "go not found");
    let go = ["go", "a.com/b@v1.0.0", "--cgo-confine"];
    for (key, args, (code, says)) in [
        (
            "cgo",
            &["--config", config_arg, "--cgo-confine"][..],
            passed,
        ),
        ("cgo-confine", &["--config", config_arg, "--cgo"], passed),
        ("cgo-confine", &["--config", config_arg], passed),
        ("", &go, passed),
        // A static program takes no library of this host, so a root fits.
        ("", &[&go[..], &["--sysroot", root]].concat(), passed),
        (
            "",
            &["./app", "--cgo-confine"],
            (2, "pack go <package>@<version> --cgo-confine"),
        ),
        (
            "",
            &["./app", "--cgo", "--cgo-confine"],
            (2, "Drop --cgo --cgo-confine, or build from the module"),
        ),
    ] {
        let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"";
        std::fs::write(&config, format!("{fetch}\n{key} = true\n")).unwrap();
        let out = scratchsmith()
            .arg("pack")
            .args(args)
            .env("PATH", "")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{args:?}: {}", stderr(&out));
    }
}

// A source on the command line replaces the whole `[fetch]` table. That must not be silent if the
// build then is not confined, or if a confined one has cgo off (TASK-827).
#[test]
fn a_dropped_fetch_key_gets_a_warning() {
    const NOT_CONFINED: Option<(&str, &str)> = Some((
        "cgo-confine",
        "This build is not confined. Add --cgo-confine to confine it",
    ));
    const NO_CGO: Option<(&str, &str)> = Some((
        "cgo",
        "This confined build has cgo off. Add --cgo to build with cgo",
    ));
    let both = "cgo = true\ncgo-confine = true\n";
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("c.toml");
    let fetch = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\n";
    for (keys, flags, warns) in [
        (both, &["--cgo"][..], NOT_CONFINED),
        (both, &[], NOT_CONFINED),
        ("cgo-confine = true\n", &[], NOT_CONFINED),
        (both, &["--cgo-confine"], NO_CGO),
        ("cgo = true\n", &["--cgo-confine"], NO_CGO),
        (both, &["--cgo", "--cgo-confine"], None),
        ("cgo-confine = true\n", &["--cgo-confine"], None),
        ("cgo = true\n", &["--cgo"], None),
        ("cgo = true\n", &[], None),
    ] {
        std::fs::write(&config, format!("{fetch}{keys}")).unwrap();
        let out = scratchsmith()
            .args(["pack", "go", "a.com/b@v1.0.0", "--config"])
            .arg(&config)
            .args(flags)
            .env("PATH", "")
            .output()
            .unwrap();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{keys} {flags:?}: {said}");
        assert!(said.contains("go not found"), "{keys} {flags:?}: {said}");
        let count = said.matches("warning: ").count();
        assert_eq!(
            count,
            usize::from(warns.is_some()),
            "{keys} {flags:?}: {said}"
        );
        if let Some((key, result)) = warns {
            let start = format!("warning: `{key} = true` in ");
            assert!(said.contains(&start), "{keys} {flags:?}: {said}");
            assert!(said.contains(result), "{keys} {flags:?}: {said}");
        }
    }
}

// `go` has no `--version`, so the shared probe does not fit.
fn tool_available_go() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

// A killed scratchsmith takes `go install` with it: a SIGKILL runs no handler, so nothing
// passes it on to the build's process group, and the kernel's parent-death signal has to stop
// the build. A fake `go` stands in, so the test needs no Go.
#[test]
fn a_killed_pack_stops_the_build() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    let go = format!(
        "case \"$1\" in\n\
         env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\"}}' ;;\n\
         install) echo $$ > {pid}.tmp; mv {pid}.tmp {pid}; exec sleep 60 ;;\n\
         esac",
        pid = pidfile.display()
    );
    let path = fake_tools(dir.path(), &[("go", &go)]);
    let pack = scratchsmith()
        .args(["pack", "go", "example.com/m@v1.0.0"])
        .env("PATH", &path)
        // A SIGKILL leaves `scratchsmith-go-*` behind, so it goes with the folder of the test.
        .env("TMPDIR", dir.path())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    common::killing_scratchsmith_stops(pack, &pidfile, "build");
}

// TASK-1072. This build ignores the signal and makes its folder again and again, until the SIGKILL.
#[test]
fn a_signal_removes_the_folder_of_the_build() {
    use std::os::unix::process::ExitStatusExt;
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    std::fs::create_dir(at("tmp")).unwrap();
    let go = format!(
        "case \"$1\" in\n\
         env) echo '{{\"GOHOSTOS\":\"linux\",\"GOHOSTARCH\":\"amd64\"}}' ;;\n\
         install) trap '' TERM; echo $$ > {pid}.tmp; mv {pid}.tmp {pid}\n\
         while :; do mkdir -p \"$GOBIN/d\"; : > \"$GOBIN/d/f\"; done ;;\n\
         esac",
        pid = at("pid").display()
    );
    let mut pack = scratchsmith()
        .args(["pack", "go", "example.com/m@v1.0.0"])
        .env("PATH", fake_tools(tmp.path(), &[("go", &go)]))
        .env("TMPDIR", at("tmp"))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !at("pid").exists() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let left = || std::fs::read_dir(at("tmp")).unwrap().count();
    let before = left();
    terminate(&pack);
    let status = pack.wait().unwrap();
    assert_eq!(before, 1, "no folder to remove");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
    assert_eq!(left(), 0, "the folder of the build stayed");
}

// The layer digests of an OCI archive's first image, in order.
fn layer_digests(archive: &Path) -> Vec<String> {
    let (_, manifest) = common::read_oci_archive(archive);
    manifest["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["digest"].as_str().unwrap().to_string())
        .collect()
}

// TASK-066.01: one source packed twice, each time from a fresh build in a fresh directory,
// module cache and build cache, gives the same layer.
#[test]
fn two_packs_of_one_source_give_the_same_layer() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let mut layers = Vec::new();
    for run in ["one", "two"] {
        let modcache = tmp.path().join(format!("modcache-{run}"));
        let archive = tmp.path().join(format!("{run}.oci.tar"));
        let out = scratchsmith()
            .args(["pack", "go", "example.com/hello@v1.0.0", "--oci-archive"])
            .arg(&archive)
            .env("GOPROXY", &proxy)
            .env("GOSUMDB", "off")
            .env("GOMODCACHE", &modcache)
            .env("GOCACHE", tmp.path().join(format!("gocache-{run}")))
            .output()
            .unwrap();
        let _ = Command::new("go")
            .args(["clean", "-modcache"])
            .env("GOMODCACHE", &modcache)
            .status();
        assert!(out.status.success(), "{run}: {}", stderr(&out));
        layers.push(layer_digests(&archive));
    }
    assert!(!layers[0].is_empty(), "no layer in the archive");
    assert_eq!(layers[0], layers[1]);
}

// TASK-401 (F301, decision-084): scratchsmith tells a Go program by its build info, as syft
// does, also once `strip` or a removed section header table has taken the `.go.buildinfo`
// name away. Such a program with --upx and a scan gate is refused; a C program is not Go.
#[test]
fn a_go_program_is_told_by_its_build_info_even_stripped() {
    use scratchsmith::resolver::has_go_build_info;
    if !tool_available_go() {
        skip_required("no go to build a program with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("go.mod"), "module example.com/hello\n\ngo 1.21\n").unwrap();
    std::fs::write(
        src.join("main.go"),
        "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hi\") }\n",
    )
    .unwrap();
    let plain = tmp.path().join("plain");
    let built = Command::new("go")
        .args(["build", "-trimpath", "-ldflags=-s -w", "-o"])
        .arg(&plain)
        .arg(".")
        .current_dir(&src)
        .env("CGO_ENABLED", "0")
        .env("GOTOOLCHAIN", "local")
        .env("GOPROXY", "off")
        .env("GOFLAGS", "-mod=mod")
        .env("GOCACHE", tmp.path().join("cache"))
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", stderr(&built));
    // No section header table at all: e_shoff, e_shnum and e_shstrndx zeroed (64-bit LE).
    let mut headerless = std::fs::read(&plain).unwrap();
    assert_eq!(&headerless[..5], b"\x7fELF\x02");
    headerless[0x28..0x30].fill(0);
    headerless[0x3a..0x40].fill(0);
    let no_sections = tmp.path().join("no-sections");
    std::fs::write(&no_sections, &headerless).unwrap();
    let mut perms = std::fs::metadata(&plain).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&no_sections, perms).unwrap();

    assert!(has_go_build_info(&std::fs::read(&plain).unwrap()));
    assert!(has_go_build_info(&headerless));
    match small_fixture() {
        Some(c) => assert!(!has_go_build_info(&std::fs::read(c).unwrap())),
        None => skip_required("no id binary for the non-Go check"),
    }
    assert!(!has_go_build_info(b"\xff Go buildinf:"));

    for (i, program) in [&plain, &no_sections].into_iter().enumerate() {
        let out = scratchsmith()
            .args(["pack", "--no-build", "--packages", "none", "--upx"])
            .args(["--scan-fail-on", "high", "-o"])
            .arg(tmp.path().join(format!("rootfs-{i}")))
            .arg(program)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("for a Go program"),
            "{}",
            stderr(&out)
        );
    }
}

// Run `cmd` to its end, or kill it after a minute. The output holds its stderr if that is piped.
fn output_within_a_minute(cmd: &mut Command) -> Output {
    let mut child = cmd.spawn().unwrap();
    let reader = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut err, &mut got).unwrap();
            got
        })
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    Output {
        status,
        stdout: Vec::new(),
        stderr: reader.map(|r| r.join().unwrap()).unwrap_or_default(),
    }
}

fn go_on_the_path() -> String {
    let found = Command::new("sh").args(["-c", "command -v go"]).output();
    let found = String::from_utf8(found.unwrap().stdout).unwrap();
    found.trim().to_owned()
}

// TASK-654: a process that `go install` leaves behind holds only the pipe of the build, which
// scratchsmith no longer reads. So an archive on stderr is whole and gets no warning, also when that
// process goes on writing.
#[test]
fn a_process_the_build_leaves_does_not_touch_an_archive_on_stderr() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let proxy = file_proxy(&tmp.path().join("proxy"));
    let modcache = tmp.path().join("modcache");
    let go = go_on_the_path();
    let (pidfile, file) = (tmp.path().join("holder"), tmp.path().join("stderr"));
    // `holder` runs in the background from `go install`, with its standard output and standard
    // error. A pack that it keeps waiting is killed after a minute.
    let pack = |name: &str, holder: &str, archive: &str| {
        let wrapper = format!(
            "case \"$1\" in install) {holder} </dev/null & echo $! > '{pid}' ;; esac\nexec '{go}' \"$@\"",
            pid = pidfile.display()
        );
        let out = output_within_a_minute(
            scratchsmith()
                .args(["pack", "go", "example.com/hello@v1.0.0"])
                .args(["--oci-archive", archive])
                .current_dir(tmp.path())
                .env(
                    "PATH",
                    fake_tools(&tmp.path().join(name), &[("go", &wrapper)]),
                )
                .env("GOPROXY", &proxy)
                .env("GOSUMDB", "off")
                .env("GOMODCACHE", &modcache)
                .env("GITHUB_ACTIONS", "true")
                .stdout(std::process::Stdio::null())
                .stderr(std::fs::File::create(&file).unwrap()),
        );
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        let _ = Command::new("kill").arg(pid.trim()).status();
        let said = std::fs::read(&file).unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&said));
        said
    };
    pack("plain", ":", "ref.tar");
    let archive = std::fs::read(tmp.path().join("ref.tar")).unwrap();
    for (name, holder) in [
        ("silent", "sleep 60"),
        ("writer", "sh -c 'while :; do echo late; done'"),
    ] {
        let said = pack(name, holder, "/dev/stderr");
        let whole = said.windows(archive.len()).any(|w| w == archive);
        assert!(whole, "{name}: the archive differs");
        let warning = b"warning: before the archive";
        let warned = said.windows(warning.len()).any(|w| w == warning);
        assert!(!warned, "{name}: {}", String::from_utf8_lossy(&said));
    }

    let _ = Command::new("go")
        .args(["clean", "-modcache"])
        .env("GOMODCACHE", &modcache)
        .status();
}
