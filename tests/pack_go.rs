//! `pack go <package>@<version>`: the refusals, which need no Go, and a full build from a
//! module served by a local file proxy, which needs `go` but no network.

use std::path::Path;
use std::process::{Command, Output};

mod common;
use common::{fake_tools, skip_required};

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
    use scratchsmith::cli::{Cli, Command};
    let cli = Cli::try_parse_from(["scratchsmith", "pack", "go", "a.com/b@v1.0.0"]).unwrap();
    match cli.command {
        Some(Command::Pack { binary, source, .. }) => {
            assert_eq!(binary.as_deref(), Some(Path::new("go")));
            assert_eq!(source.as_deref(), Some("a.com/b@v1.0.0"));
        }
        _ => panic!("not a pack"),
    }
    let cli = Cli::try_parse_from(["scratchsmith", "pack", "./go"]).unwrap();
    match cli.command {
        Some(Command::Pack { binary, source, .. }) => {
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
    ];
    for (args, says) in cases {
        let out = scratchsmith().args(&args).env("PATH", "").output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{args:?}: {}", stderr(&out));
    }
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
    let u16le = |v: usize| (v as u16).to_le_bytes();
    let u32le = |v: u32| v.to_le_bytes();
    for (name, body) in files {
        let name = format!("{prefix}/{name}");
        let mut crc = flate2::Crc::new();
        crc.update(body.as_bytes());
        let (crc, len) = (crc.sum(), body.len() as u32);
        let offset = out.len() as u32;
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
    let (cd_offset, cd_size) = (out.len() as u32, central.len() as u32);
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

// A file proxy that serves `example.com/hello@v1.0.0`: a program that prints a greeting, and
// in `hellocgo` one that calls a C function, so it builds only with cgo on.
fn file_proxy(root: &Path) -> String {
    let gomod = "module example.com/hello\n\ngo 1.21\n";
    let main = "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello from go\") }\n";
    let cgo_main = "package main\n\n// int answer(void) { return 42; }\nimport \"C\"\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"cgo says\", C.answer()) }\n";
    let dir = root.join("example.com/hello/@v");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list"), "v1.0.0\n").unwrap();
    std::fs::write(
        dir.join("v1.0.0.info"),
        r#"{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    std::fs::write(dir.join("v1.0.0.mod"), gomod).unwrap();
    std::fs::write(
        dir.join("v1.0.0.zip"),
        module_zip(
            "example.com/hello@v1.0.0",
            &[
                ("go.mod", gomod),
                ("main.go", main),
                ("hellocgo/main.go", cgo_main),
            ],
        ),
    )
    .unwrap();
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
    let path = fake_tools(tmp.path(), &[("syft", &syft)]);
    let sbom = tmp.path().join("sbom.json");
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
    assert!(out_dir.join("usr/local/bin/hello").is_file());
    let source = &report["source"];
    assert_eq!(source["ecosystem"], "go");
    assert_eq!(source["spec"], "example.com/hello@v1.0.0");
    assert_eq!(source["name"], "example.com/hello");
    assert_eq!(source["version"], "v1.0.0");
    assert!(source["builder"].as_str().unwrap().starts_with("host:go1."));
    // GOSUMDB=off: nothing checked the module, and the report says so.
    assert_eq!(source["verified"], serde_json::json!([]));
    let warnings = report["warnings"].to_string();
    for said in [
        "GOFLAGS=-tags=ignored is ignored",
        "CGO_ENABLED=1 is ignored",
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

#[test]
fn cgo_builds_a_dynamic_program_and_packs_its_libraries() {
    if !tool_available_go() {
        skip_required("no go to build a module with");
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
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains("CGO_ENABLED=0 is ignored: --cgo builds with cgo on"),
        "{warnings}"
    );
    // The staged program runs, and its C function answers.
    let ran = Command::new(out_dir.join("usr/local/bin/hellocgo"))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "cgo says 42\n");
}

// `go` has no `--version`, so the shared probe does not fit.
fn tool_available_go() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}
