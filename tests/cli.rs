//! End-to-end checks against the built binary: exit codes and top-level output.
//! These pin the `COMPATIBILITY.md` surface — help lists every subcommand, `--version`
//! works, a usage error exits 2 — independent of the library's internals.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::process::{Command, Output};

mod common;
use common::small_fixture_str as small_fixture;
use common::{
    cc, cc_available, fake_rpm, fake_tools, fake_tools_dir, room_of, sha256_hex, skip_optional,
    skip_required, small_program, tiny_static_elf, walk_contains, with_small_tmpdir, FAKE_SYFT,
    RPM_ROW,
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .output()
        .expect("failed to run scratchsmith binary")
}

#[test]
fn version_prints_and_exits_zero() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("scratchsmith "), "got: {stdout}");
}

#[test]
fn help_lists_all_subcommands() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in ["pack", "lint", "doctor", "index", "graph", "diff", "unpack"] {
        assert!(stdout.contains(cmd), "help missing `{cmd}`: {stdout}");
    }
}

#[test]
fn exit_codes_follow_the_v1_contract() {
    // The exit-code contract (COMPATIBILITY.md): 0 on success, 2 on a usage error (a clap parse
    // error, or a refusal of the command line after the parse), 1 on any other failure. Pinned
    // here so a change is deliberate — a script gating on `$?` must not break on an upgrade.
    assert!(run(&["--version"]).status.success(), "0: --version");
    assert!(run(&["--help"]).status.success(), "0: --help");
    assert!(run(&["doctor"]).status.success(), "0: doctor");
    assert_eq!(run(&[]).status.code(), Some(2), "2: no subcommand");
    assert_eq!(
        run(&["bogus"]).status.code(),
        Some(2),
        "2: unknown subcommand"
    );
    assert_eq!(
        run(&["pack", "--nope"]).status.code(),
        Some(2),
        "2: unknown flag"
    );
    // A refusal made after the parse is a usage error too (2.0).
    assert_eq!(
        run(&["pack"]).status.code(),
        Some(2),
        "2: pack with no binary"
    );
    // A real runtime failure (missing binary) exits 1, and specifically not 2.
    let missing = run(&["pack", "/nonexistent/scratchsmith-xyz"])
        .status
        .code();
    assert_eq!(missing, Some(1), "1 on a runtime failure");
}

// One table: each refusal is a row, and a split would cut the table.
#[allow(clippy::too_many_lines)]
#[test]
fn post_parse_usage_refusals_exit_2() {
    // Each refusal here needs the config or another flag, so clap cannot make it, and the CLI
    // makes it after the parse, before any pack work starts. The binary need not exist.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = |name: &str, body: &str| {
        let path = tmp.path().join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_string()
    };
    let bin = "/nonexistent/scratchsmith-xyz";
    let archive = tmp.path().join("x.oci.tar");
    let archive = archive.to_str().unwrap();
    let rootfs = tmp.path().join("rootfs");
    let rootfs = rootfs.to_str().unwrap();
    let by_digest = format!("localhost:5000/x@sha256:{}", "0".repeat(64));
    let profiles = cfg("profiles.toml", "[profile.ci]\nstrip = true\n");
    let sign = cfg("sign.toml", &format!("binary = \"{bin}\"\nsign = true\n"));
    let untagged = cfg(
        "untagged.toml",
        &format!("binary = \"{bin}\"\npush-untagged = true\n"),
    );
    let docker = cfg(
        "docker.toml",
        &format!("binary = \"{bin}\"\nsbom = true\npush-docker-sbom = true\n"),
    );
    let push = cfg(
        "push.toml",
        &format!("binary = \"{bin}\"\npush = \"localhost:5000/x:1\"\n"),
    );
    let smoke = cfg("smoke.toml", &format!("binary = \"{bin}\"\nsmoke = true\n"));
    let max_size = cfg(
        "size.toml",
        &format!("binary = \"{bin}\"\nmax-size = \"9zz\"\n"),
    );
    let bare_label = cfg(
        "label.toml",
        &format!("binary = \"{bin}\"\nlabel = [\"build\"]\n"),
    );
    let dup_add_file = cfg(
        "add-file.toml",
        &format!("binary = \"{bin}\"\nadd-file = [\"./a.conf:/etc/x\", \"./b.conf:/etc/x\"]\n"),
    );
    let bad_push = cfg(
        "bad-push.toml",
        &format!("binary = \"{bin}\"\npush = \"localhost:5000/Bad:1\"\n"),
    );
    let cases: &[(&str, Vec<&str>, &str)] = &[
        (
            "completions with a subcommand",
            vec!["--completions", "bash", "doctor"],
            "--completions cannot be combined",
        ),
        ("pack with no binary", vec!["pack"], "no binary to pack"),
        (
            "unknown --profile",
            vec!["pack", "--config", &profiles, "--profile", "prod", bin],
            "unknown --profile 'prod'",
        ),
        (
            "--add-file with a relative image path",
            vec!["pack", "--add-file", "./a.conf:etc/a.conf", bin],
            "the image path must be absolute",
        ),
        (
            "--add-file with '..'",
            vec!["pack", "--add-file", "./a.conf:/etc/../x", bin],
            "must not contain '..'",
        ),
        (
            "--add-file with an empty half",
            vec!["pack", "--add-file", "./a.conf:", bin],
            "both non-empty",
        ),
        (
            "--nss none with a module",
            vec!["pack", "--nss", "none,files", bin],
            "--nss none cannot be combined",
        ),
        (
            "--max-size with a bad unit",
            vec!["pack", "--max-size", "10furlongs", bin],
            "invalid size unit",
        ),
        (
            "--max-size that is not a number",
            vec!["pack", "--max-size", "big", bin],
            "invalid size 'big'",
        ),
        (
            "max-size from the config",
            vec!["pack", "--config", &max_size],
            "invalid size unit",
        ),
        (
            "--packages none with an output",
            vec!["pack", "--packages", "none,report", bin],
            "--packages none cannot be combined",
        ),
        (
            "sign from the config with no push target",
            vec!["pack", "--config", &sign, "--oci-archive", archive],
            "--sign needs a push target",
        ),
        (
            "push-untagged from the config with no push target",
            vec!["pack", "--config", &untagged, "--oci-archive", archive],
            "--push-untagged needs a push target",
        ),
        (
            "--watch with push from the config",
            vec!["pack", "--watch", "--config", &push],
            "--watch cannot push",
        ),
        (
            "--watch --format json",
            vec!["pack", "--watch", "--format", "json", bin],
            "cannot be used with --format json",
        ),
        (
            "smoke from the config with --no-build",
            vec!["pack", "--config", &smoke, "--no-build", "-o", rootfs],
            "isn't supported with --no-build",
        ),
        (
            "--smoke --oci-archive",
            vec!["pack", "--smoke", "--oci-archive", archive, bin],
            "isn't supported with --oci-archive",
        ),
        (
            "--smoke --push",
            vec!["pack", "--smoke", "--push", "localhost:5000/x:1", bin],
            "isn't supported with --push",
        ),
        (
            "--locale given twice",
            vec!["pack", "--locale", "C.utf8", "--locale", "C.utf8", bin],
            "given more than once",
        ),
        // `/etc//x` is the same image path as `/etc/x`, so the check compares paths, not text.
        (
            "--add-file with one image path twice",
            vec![
                "pack",
                "--add-file",
                "./a.conf:/etc/x",
                "--add-file",
                "./b.conf:/etc//x",
                bin,
            ],
            "/etc/x is given more than once",
        ),
        (
            "--add-binary on an image path --add-file already takes",
            vec![
                "pack",
                "--add-file",
                "./a.conf:/bin/x",
                "--add-binary",
                "/usr/bin/bash:/bin//x",
                bin,
            ],
            "/bin/x is given more than once, or also to --add-file",
        ),
        (
            "--add-binary with a relative image path",
            vec!["pack", "--add-binary", "/usr/bin/bash:bin/bash", bin],
            "--add-binary '/usr/bin/bash:bin/bash': read",
        ),
        (
            "--push-untagged with a tag in the reference",
            vec![
                "pack",
                "--push",
                "localhost:5000/x:1",
                "--push-untagged",
                bin,
            ],
            "drop `:1` from localhost:5000/x:1",
        ),
        (
            "--push-untagged with no push target",
            vec!["pack", "--push-untagged", bin],
            "--push-untagged needs a push target. Pass --push or set `push` in the config, or \
             drop --push-untagged",
        ),
        (
            "--push-untagged and the config key with no push target",
            vec!["pack", "--config", &untagged, "--push-untagged"],
            "or drop --push-untagged and remove `push-untagged = true`",
        ),
        (
            "--sign with no push target",
            vec!["pack", "--sign", bin],
            "--sign needs a push target. Pass --push or set `push` in the config, or turn \
             signing off: drop --sign",
        ),
        (
            "--sign and the config key with no push target",
            vec!["pack", "--config", &sign, "--sign"],
            "drop --sign, and `sign = true` is set in",
        ),
        (
            "--sign --oci-archive with no push target",
            vec!["pack", "--sign", "--oci-archive", archive, bin],
            "Drop --oci-archive, and pass --push, or turn signing off: drop --sign",
        ),
        (
            "--push-untagged --oci-archive with no push target",
            vec!["pack", "--push-untagged", "--oci-archive", archive, bin],
            "Drop --oci-archive, and pass --push, or drop --push-untagged",
        ),
        (
            "push-untagged from the config with --no-build",
            vec!["pack", "--config", &untagged, "--no-build", "-o", rootfs],
            "Drop --no-build and -o, and pass --push, or remove `push-untagged = true`",
        ),
        (
            "--push-docker-sbom with no push target",
            vec!["pack", "--sbom", "--push-docker-sbom", bin],
            "--push-docker-sbom needs a push target. Pass --push or set `push` in the config, or \
             drop --push-docker-sbom\n",
        ),
        (
            "push-docker-sbom from the config with --oci-archive",
            vec!["pack", "--config", &docker, "--oci-archive", archive],
            "--push-docker-sbom needs a push target, and --oci-archive on the command line takes the \
             place of any `push` in the config. Drop --oci-archive, and pass --push, or remove \
             `push-docker-sbom = true`\n",
        ),
        (
            "--push-docker-sbom and the config key with --no-build",
            vec![
                "pack",
                "--config",
                &docker,
                "--push-docker-sbom",
                "-n",
                "-o",
                rootfs,
            ],
            "Drop --no-build and -o, and pass --push, or drop --push-docker-sbom and remove \
             `push-docker-sbom = true`\n",
        ),
        (
            "--push-docker-sbom with no SBOM",
            vec![
                "pack",
                "--push",
                "localhost:5000/x:1",
                "--push-docker-sbom",
                bin,
            ],
            "--push-docker-sbom needs --sbom. Pass --sbom or set `sbom = true`, or drop \
             --push-docker-sbom\n",
        ),
        (
            "--push-docker-sbom with a digest in the reference",
            vec![
                "pack",
                "--sbom",
                "--push-docker-sbom",
                "--push",
                &by_digest,
                bin,
            ],
            "--push-docker-sbom pushes an index with a digest of its own, so the --push reference \
             cannot name one\n",
        ),
        // A config `push` is the target for --push-untagged on the command line: its tag is
        // refused, not the flag.
        (
            "--push-untagged with a tag in the config push",
            vec!["pack", "--config", &push, "--push-untagged"],
            "drop `:1` from localhost:5000/x:1",
        ),
        // The same for --sign: the config reference is parsed, so the flag was taken.
        (
            "--sign with a bad config push",
            vec!["pack", "--config", &bad_push, "--sign"],
            "invalid image reference",
        ),
        (
            "add-file with one image path twice from the config",
            vec!["pack", "--config", &dup_add_file],
            "/etc/x is given more than once",
        ),
        (
            "label with no = from the config",
            vec!["pack", "--config", &bare_label],
            "needs the form `NAME=value`",
        ),
        // A bad reference fails before staging, so the missing binary is never reached.
        (
            "--push with a bad reference",
            vec!["pack", "--push", "localhost:5000/Bad:1", bin],
            "invalid image reference",
        ),
        (
            "push with a bad reference from the config",
            vec!["pack", "--config", &bad_push],
            "invalid image reference",
        ),
        (
            "index with a bad target reference",
            vec!["index", "localhost:5000/Bad:1", "localhost:5000/x:1"],
            "invalid target reference",
        ),
        (
            "index with a bad source reference",
            vec!["index", "localhost:5000/x:1", "localhost:5000/Bad:1"],
            "invalid source reference",
        ),
        (
            "index with a source in another repository",
            vec!["index", "localhost:5000/app:1", "localhost:5000/other:1"],
            "target's repository",
        ),
    ];
    for (name, args, needle) in cases {
        let out = run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}: {stderr}");
        assert!(stderr.contains(needle), "{name}: {stderr}");
    }
}

#[test]
fn a_config_push_is_the_target_for_sign_on_the_command_line() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    // Port 1 refuses a connection, but the pack stops at the missing cosign before any push.
    std::fs::write(
        &cfg,
        format!("binary = \"{bin}\"\npush = \"127.0.0.1:1/app:1\"\n"),
    )
    .unwrap();
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--config", cfg.to_str().unwrap(), "--sign"])
        .env("PATH", &empty)
        .env("HOME", tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Not clap's exit 2: --sign was taken, the config `push` was the target, and the pack got
    // as far as the cosign check that guards the push.
    assert_eq!(out.status.code(), Some(1), "got: {stderr}");
    assert!(
        stderr.contains("--sign needs cosign, so nothing was pushed"),
        "got: {stderr}"
    );
}

#[test]
fn a_bad_locale_name_is_a_usage_error() {
    // The locale name is checked while staging, so this one needs a binary that resolves.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // A refused pack can leave staged files behind, and `--no-build` refuses a used directory,
    // so each case gets its own.
    for (i, (locale, needle)) in [("", "must not be empty"), ("a/b", "not a path")]
        .into_iter()
        .enumerate()
    {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "-o"])
            .arg(tmp.path().join(format!("rootfs-{i}")))
            .args(["--locale", locale, bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "--locale {locale:?}: {stderr}");
        assert!(stderr.contains(needle), "--locale {locale:?}: {stderr}");
    }
}

// TASK-299: a bad `locale` value from the config file names the key and the file, not the
// flag, and still exits 2. The check runs before staging, so no binary has to resolve.
#[test]
fn a_bad_locale_in_the_config_names_the_key() {
    let tmp = tempfile::tempdir().unwrap();
    for (i, (value, want)) in [
        (
            r#"[""]"#,
            "`locale` in CFG: the locale name must not be empty",
        ),
        (
            r#"["a/b"]"#,
            r#"`locale` in CFG: "a/b": name a locale such as en_US.UTF-8, not a path"#,
        ),
        (
            r#"["C.UTF-8", "C.UTF-8"]"#,
            "`locale` in CFG: C.UTF-8 is given more than once; give each locale only once",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let cfg = tmp.path().join(format!("s{i}.toml"));
        std::fs::write(&cfg, format!("locale = {value}\n")).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "--config"])
            .arg(&cfg)
            .arg("-o")
            .arg(tmp.path().join(format!("rootfs-{i}")))
            .arg("/nonexistent-binary")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let want = want.replace("CFG", &cfg.display().to_string());
        assert_eq!(out.status.code(), Some(2), "locale = {value}: {stderr}");
        assert!(stderr.contains(&want), "locale = {value}: {stderr}");
        assert!(!stderr.contains("--locale"), "locale = {value}: {stderr}");
    }
}

// A value that would start a line of its own, printed raw.
const FORGED: &str = "a\nerror: forged";

// Run a `pack` that must be refused with `code`. `None` when the refusal is one line that shows
// `FORGED` escaped, else what it printed.
fn forged_line(config: Option<&str>, args: &[&str], code: i32) -> Option<String> {
    let tmp = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    command.args(["pack", "--no-build", "-o"]);
    command.arg(tmp.path().join("rootfs"));
    if let Some(config) = config {
        let path = tmp.path().join("s.toml");
        std::fs::write(&path, config).unwrap();
        command.arg("--config").arg(path);
    }
    let out = command.args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let clean = out.status.code() == Some(code)
        && stderr.lines().count() == 1
        && stderr.contains(r"a\nerror: forged");
    (!clean).then(|| format!("{args:?}, {config:?}: {:?} {stderr}", out.status.code()))
}

// TASK-683: a flag's value, quoted in a refusal, stays on the error's one line.
#[test]
fn a_flag_value_cannot_forge_an_error_line() {
    let path = format!("{FORGED}/");
    let no_dst = format!("{FORGED}:");
    // The last colon splits a spec, so a DST with a break of its own must hold none.
    let relative = format!("{FORGED}:b\nforged");
    let climbs = format!("{FORGED}:/../b");
    let bad: Vec<String> = [
        &["--locale", &path][..],
        &["--locale", FORGED, "--locale", FORGED],
        &["--max-size", FORGED],
        &["--add-file", &no_dst],
        &["--add-file", &relative],
        &["--add-file", &climbs],
        &["--add-binary", &relative],
    ]
    .into_iter()
    .filter_map(|flags| forged_line(None, &[flags, &["/nonexistent-binary"]].concat(), 2))
    .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n---\n"));
}

// TASK-683: the same for a config value and for the name of a profile.
#[test]
fn a_config_value_cannot_forge_an_error_line() {
    const BIN: &str = "/nonexistent-binary";
    let in_profile =
        |base: &str, body: &str| format!("{base}\n[\"profile\".\"a\\nerror: forged\"]\n{body}\n");
    let fetch = "binary = \"x\"\n[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"";
    let selected = ["--profile", FORGED, BIN];
    let strip = "strip = true";
    let nested = r#"[profile.x.profile."a\nerror: forged"]"#;
    let outer = r#"[profile."a\nerror: forged".profile.x]"#;
    let bad: Vec<String> = [
        // No such profile: the name asked for, and the names defined.
        (
            in_profile("", strip),
            &["--profile", "b\nforged", BIN][..],
            2,
        ),
        (in_profile("", strip).replace("a\\n", "b\\n"), &selected, 2),
        (format!("{nested}\n{strip}"), &[BIN], 1),
        (format!("{outer}\n{strip}"), &[BIN], 1),
        // Each message that says where a value is set.
        (in_profile(fetch, strip), &selected[..2], 2),
        (in_profile("[hooks]\ntimeout-secs = 0", strip), &selected, 2),
        (in_profile("", "label = [\"x\"]"), &selected, 2),
        (in_profile("", "locale = [\"x/y\"]"), &selected, 2),
        (in_profile("", "smoke = true"), &selected, 2),
        (in_profile("smoke = true", "smoke = true"), &selected, 2),
        (r#"label = ["a\nerror: forged"]"#.into(), &[BIN], 2),
        (r#"env = ["a\nerror: forged"]"#.into(), &[BIN], 2),
    ]
    .into_iter()
    .filter_map(|(config, args, code)| forged_line(Some(&config), args, code))
    .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n---\n"));
}

// TASK-696: clap's error and toml's have several lines on purpose, but a value starts none of them.
#[test]
fn a_value_in_a_parser_error_cannot_forge_a_line() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("s.toml");
    std::fs::write(&config, "\"a\\nerror: forged\" = 1").unwrap();
    let flag = format!("--{FORGED}");
    let strip = format!("--strip={FORGED}");
    for (args, code) in [
        (&["pack", "x", "--packages", FORGED][..], 2),
        (&["pack", "x", "--label", FORGED], 2),
        (&["pack", "x", &flag], 2),
        (&["pack", "x", &strip], 2),
        (&[FORGED], 2),
        (&["pack", "x", "--config", config.to_str().unwrap()], 1),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {stderr}");
        assert!(stderr.contains(r"a\nerror: forged"), "{args:?}: {stderr}");
        assert!(!stderr.contains(FORGED), "{args:?}: {stderr}");
    }
}

#[test]
fn a_locale_already_in_the_tree_is_not_a_usage_error() {
    // The command line names the locale once. Something else put it in the tree first, so the
    // refusal is a pack failure (1), not a usage error (2).
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let pack = |rootfs: &std::path::Path, extra: &[&str], locale: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "-o"])
            .arg(rootfs)
            .args(extra)
            .args(["--locale", locale, bin])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), stderr)
    };
    // An --add-file into the locale path is staged first.
    let src = tmp.path().join("LC_CTYPE");
    std::fs::write(&src, b"ctype").unwrap();
    let add = format!("{}:/usr/lib/locale/en_US.UTF-8/LC_CTYPE", src.display());
    let (code, stderr) = pack(
        &tmp.path().join("rootfs-add"),
        &["--add-file", &add],
        "en_US.UTF-8",
    );
    assert_eq!(code, Some(1), "--add-file into the locale: {stderr}");
    assert!(stderr.contains("already in the image"), "{stderr}");
}

#[test]
fn a_config_file_that_does_not_parse_exits_1() {
    // The rule: a config value that parses and is then refused is a usage error (2). A file
    // that cannot be read or parsed, such as a wrong-type value or an unknown key, exits 1.
    let tmp = tempfile::tempdir().unwrap();
    let bin = "/nonexistent/scratchsmith-xyz";
    for (name, body, needle) in [
        ("wrong type", "strip = \"yes\"\n", "parsing config"),
        ("unknown key", "bogus_key = 1\n", "parsing config"),
    ] {
        let path = tmp.path().join("c.toml");
        std::fs::write(&path, body).unwrap();
        let out = run(&["pack", "--config", path.to_str().unwrap(), bin]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {stderr}");
        assert!(stderr.contains(needle), "{name}: {stderr}");
    }
}

#[test]
fn doctor_exits_zero_and_reports_tools() {
    let out = run(&["doctor"]);
    // doctor exits 0 whatever tools are missing; they are informational, not failures.
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // ldconfig is present wherever the tests build, so its row must be ok. A MISS row also
    // names ldconfig, so the word alone proves nothing.
    let row = stdout
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some("ldconfig"))
        .unwrap_or_else(|| panic!("no ldconfig row: {stdout}"));
    assert_eq!(row.split_whitespace().next(), Some("ok"), "{row}");
}

#[test]
fn doctor_exits_1_on_a_full_stdout() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    // The same end with or without GITHUB_ACTIONS, so this runs as the environment has it.
    // Outside Actions, println! panicked here (101 in dev, 134 in release). The closed-pipe
    // and completions tests below pin the path outside Actions.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .stdout(full)
        .output()
        .expect("failed to run scratchsmith binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "error: writing stdout failed: No space left on device (os error 28)\n"
    );
}

#[test]
fn doctor_exits_1_on_a_closed_stdout_pipe() {
    // The read end is closed before the run, so the first write fails, as `| head` after head
    // has exited. Rust ignores SIGPIPE, so the write returns the error.
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env_remove("GITHUB_ACTIONS")
        .stdout(writer)
        .output()
        .expect("failed to run scratchsmith binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "error: writing stdout failed: Broken pipe (os error 32)\n"
    );
}

#[test]
fn completions_and_a_report_exit_1_on_a_full_stdout() {
    // clap_complete's generate panicked on a failed write, as println! did in a report.
    for args in [
        &["--completions", "bash"][..],
        &["lint", "/usr/bin/id", "--format", "json"],
    ] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .env_remove("GITHUB_ACTIONS")
            .stdout(full)
            .output()
            .expect("failed to run scratchsmith binary");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert_eq!(
            stderr, "error: writing stdout failed: No space left on device (os error 28)\n",
            "{args:?}"
        );
    }
}

#[test]
fn doctor_exits_1_on_a_full_stdout_under_actions() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    // Under Actions, stdout goes through the filter's pipe, so the write error shows when the
    // filter is done. TASK-602: it exited 0 with the output lost.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env("GITHUB_ACTIONS", "true")
        .stdout(full)
        .output()
        .expect("failed to run scratchsmith binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error: writing stdout failed: No space left on device"),
        "{stderr}"
    );
}

#[test]
fn doctor_exits_1_on_a_closed_stdout_pipe_under_actions() {
    // `| head` after head has exited: the read end is closed before the run, so every write
    // fails, whatever the output's length. A live head that takes the whole output is no failure.
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env("GITHUB_ACTIONS", "true")
        .stdout(writer)
        .output()
        .expect("failed to run scratchsmith binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error: writing stdout failed: Broken pipe"),
        "{stderr}"
    );
}

#[test]
fn doctor_exits_1_under_actions_when_stdout_and_stderr_are_full() {
    let full = || {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full")
    };
    // The error line cannot be written either, and must not panic: the exit code still tells.
    // Exit 1 here is told apart from the panic's 101. This assumes doctor writes nothing else
    // to stderr, which would fail on its own.
    // doctor_exits_1_on_a_full_stdout_under_actions pins the stderr line.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env("GITHUB_ACTIONS", "true")
        .stdout(full())
        .stderr(full())
        .status()
        .expect("failed to run scratchsmith binary");
    assert_eq!(out.code(), Some(1));
}

// TASK-668: std takes EBADF from standard output as a success, so a report to `1< file` was lost
// and the run exited 0. A closed standard output (`>&-`) still exits 0: the Rust runtime opens
// /dev/null there before main.
#[test]
fn a_report_to_a_read_only_stdout_exits_1_and_to_a_closed_one_exits_0() {
    for actions in [false, true] {
        for (redirect, code, stderr) in [
            (
                "1</dev/null",
                1,
                "error: writing stdout failed: Bad file descriptor (os error 9)\n",
            ),
            (">&-", 0, ""),
        ] {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &format!("exec \"$0\" lint \"$0\" {redirect}")])
                .arg(env!("CARGO_BIN_EXE_scratchsmith"))
                .env_remove("GITHUB_ACTIONS");
            if actions {
                cmd.env("GITHUB_ACTIONS", "true");
            }
            let out = cmd.output().unwrap();
            assert_eq!(out.status.code(), Some(code), "{redirect}: {out:?}");
            assert_eq!(String::from_utf8_lossy(&out.stderr), stderr, "{redirect}");
        }
    }
}

// TASK-667: eprintln! panicked on a failed write (101 in dev, 134 in release). A line that cannot
// be written to standard error is lost, and the exit code is the one the run earned (decision-128).
#[test]
fn a_failed_write_to_stderr_keeps_the_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap();
    // `diff` of two files warns twice and succeeds, `lint` fails, and `pack` with no binary is a
    // usage error.
    for (args, code) in [
        (&["diff", file, file][..], 0),
        (&["lint", "/nonexistent"], 1),
        (&["pack"], 2),
    ] {
        for actions in [false, true] {
            let full = std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .expect("open /dev/full");
            let (reader, closed) = std::io::pipe().expect("pipe");
            drop(reader);
            for stderr in [std::process::Stdio::from(full), closed.into()] {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
                cmd.args(args).env_remove("GITHUB_ACTIONS").stderr(stderr);
                if actions {
                    cmd.env("GITHUB_ACTIONS", "true");
                }
                let out = cmd.output().expect("failed to run scratchsmith binary");
                assert_eq!(
                    out.status.code(),
                    Some(code),
                    "{args:?}, Actions: {actions}"
                );
                assert_eq!(
                    String::from_utf8_lossy(&out.stdout).contains("no changes"),
                    code == 0,
                    "{args:?}, Actions: {actions}: {out:?}"
                );
            }
        }
    }
}

#[test]
fn doctor_asks_each_tool_its_own_version_command() {
    // Each fake answers only `version`, as cosign does, and fails on `--version`. The real
    // output shapes: syft opens with an `Application:` line, cosign with an ASCII banner.
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools_dir(
        tmp.path(),
        &[
            (
                "syft",
                "[ \"$1\" = version ] || exit 1\nprintf 'Application:   syft\\nVersion:       1.18.1\\n'",
            ),
            (
                "cosign",
                "[ \"$1\" = version ] || exit 1\necho ' ______'; echo 'cosign: A tool'; echo 'GitVersion:    v2.4.1'",
            ),
        ],
    );
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env("PATH", &tools)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor exits 0 whatever tools are missing"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for (name, version) in [("syft", "1.18.1"), ("cosign", "v2.4.1")] {
        let row = stdout
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some(name))
            .unwrap_or_else(|| panic!("no {name} row: {stdout}"));
        let words: Vec<_> = row.split_whitespace().collect();
        assert_eq!((words[0], words[2]), ("ok", version), "{row}");
    }
}

#[test]
fn doctor_says_when_an_rpm_is_too_old_for_the_package_records() {
    // Two scripts stand in for rpm, and PATH holds nothing else. `rpmdb --help` is the
    // question doctor asks: rpm 4.11 (CentOS 7) does not list `--exportdb` there.
    let doctor_with = |rpmdb_help: &str| {
        let tmp = tempfile::tempdir().unwrap();
        let tools = fake_tools_dir(
            tmp.path(),
            &[
                ("rpm", "echo 'RPM version 4.11.3'"),
                ("rpmdb", &format!("echo '{rpmdb_help}'")),
            ],
        );
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("doctor")
            .env("PATH", &tools)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "doctor exits 0 whatever tools are missing"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some("rpm"))
            .unwrap_or_else(|| panic!("no rpm row: {stdout}"))
            .to_string()
    };

    let old = doctor_with("  --rebuilddb   rebuild database");
    assert!(
        old.contains("warn") && old.contains("--exportdb") && old.contains("--packages report"),
        "an rpm with no export option must say what fails and what works: {old}"
    );
    let new = doctor_with("  --exportdb    export database to stdout header list");
    assert!(
        new.contains("ok") && !new.contains("warn"),
        "an rpm with the export option is a plain ok row: {new}"
    );
}

#[test]
fn doctor_stops_a_tool_that_does_not_answer_and_reports_every_tool() {
    // syft hangs. grype answers and exits, but leaves a background child holding stdout, so
    // the pipe stays open. rpm answers and `rpmdb --help` hangs. cosign answers, and its row
    // must not change.
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("grype-child.pid");
    let grype = format!(
        "PATH=/usr/bin:/bin\nsleep 30 &\necho $! > '{}'\necho 'Version: 0.1'",
        pid_file.display()
    );
    let tools = fake_tools_dir(
        tmp.path(),
        &[
            ("syft", "PATH=/usr/bin:/bin\nsleep 30"),
            ("grype", &grype),
            ("cosign", "PATH=/usr/bin:/bin\necho 'GitVersion:    v2.4.1'"),
            ("rpm", "PATH=/usr/bin:/bin\necho 'RPM version 4.11.3'"),
            ("rpmdb", "PATH=/usr/bin:/bin\nsleep 30"),
        ],
    );
    let started = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("doctor")
        .env("PATH", &tools)
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "doctor exits 0 whatever tools are missing: {stdout}"
    );
    // Three stuck commands at the 5 s limit each take 15 s, and with no limit 90 s. The bound
    // leaves room for a loaded or coverage runner.
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "doctor took {elapsed:?}: {stdout}"
    );
    let names: Vec<_> = stdout
        .lines()
        .map(|line| line.split_whitespace().nth(1).unwrap_or(""))
        .collect();
    assert_eq!(
        names,
        [
            "ldconfig",
            "docker",
            "podman",
            "nerdctl",
            "strip",
            "syft",
            "grype",
            "cosign",
            "upx",
            "tini",
            "localedef",
            "dpkg-query",
            "go",
            "gcc",
            "rpm",
        ],
        "one row per tool, in the TOOLS order: {stdout}"
    );
    for name in ["syft", "grype"] {
        let row = stdout
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some(name))
            .unwrap();
        assert!(
            row.starts_with("  warn  ") && row.contains("did not answer within 5 seconds"),
            "{row}"
        );
    }
    let rpm = stdout
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some("rpm"))
        .unwrap();
    assert!(
        rpm.starts_with("  warn  ") && rpm.contains("`rpmdb --help` did not answer within 5"),
        "{rpm}"
    );
    assert!(
        stdout.lines().any(|line| line
            == "  ok    cosign     v2.4.1  (--sign (sign the pushed image or index, attest any \
                SBOM or provenance record), verify and pack github --asset-bundle or --asset-attestation)"),
        "an answering tool's row is unchanged: {stdout}"
    );
    // The limit killed grype's whole process group, its background child too.
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    assert!(
        common::ended(pid.trim().parse().unwrap()),
        "grype's background child {pid} still runs"
    );
}

#[test]
fn pack_of_a_missing_binary_fails_cleanly() {
    // A nonexistent path fails at resolution with a non-zero exit and a real message,
    // without touching Docker.
    let out = run(&["pack", "/nonexistent/scratchsmith-xyz"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("scratchsmith-xyz"), "got: {stderr}");
}

// TASK-694. An error about the binary, or about an --add-binary file, calls it what you typed,
// not its real path.
#[test]
fn pack_names_a_bad_binary_as_typed() {
    let Some(good) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("notes.txt"), "no ELF").unwrap();
    std::fs::write(tmp.path().join("cut"), b"\x7fELF").unwrap();
    std::fs::create_dir(tmp.path().join("dir")).unwrap();
    for (typed, want) in [
        ("./notes.txt", "parsing ./notes.txt as ELF"),
        ("./cut", "./cut starts like an ELF and cannot be parsed"),
        ("./dir", "./dir is not a regular file"),
    ] {
        let added = format!("{typed}:/x");
        for args in [&[typed][..], &[good, "--add-binary", &added]] {
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "-o", "rootfs"])
                .args(args)
                .current_dir(tmp.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
            assert!(stderr.contains(want), "{args:?}: {stderr}");
            let real = tmp.path().canonicalize().unwrap();
            assert!(!stderr.contains(real.to_str().unwrap()), "{stderr}");
            let _ = std::fs::remove_dir_all(tmp.path().join("rootfs"));
        }
    }
}

#[test]
fn lint_reports_hardening_for_a_real_binary() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to lint");
        return;
    };
    let out = run(&["lint", bin]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for field in ["PIE:", "RELRO:", "NX:", "Canary:", "Fortify:"] {
        assert!(stdout.contains(field), "missing {field} in: {stdout}");
    }
}

#[test]
fn lint_json_prints_the_report_then_fails_on_a_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to lint");
        return;
    };
    let out = run(&["lint", "--format", "json", bin]);
    assert!(out.status.success(), "{out:?}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("lint JSON");
    assert_eq!(json["binary"], bin);
    assert!(["full", "partial", "none"].contains(&json["hardening"]["relro"].as_str().unwrap()));
    assert_eq!(json["fail_on"], serde_json::json!([]));
    // A gate the binary fails: the whole report is still on stdout, then exit 1. A shared
    // library is ET_DYN without DF_1_PIE and DT_DEBUG, so `no-pie` fails on libc wherever it lives.
    let Some(libc) = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib64/libc.so.6",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists()) else {
        skip_required("no libc.so.6 to lint");
        return;
    };
    let out = run(&[
        "lint",
        "--format",
        "json",
        "--fail-on",
        "no-pie",
        "--fail-on",
        "no-pie",
        libc,
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("lint JSON");
    assert_eq!(json["hardening"]["pie"], false);
    assert_eq!(json["fail_on"], serde_json::json!(["no-pie"]));
    assert_eq!(json["violations"], serde_json::json!(["no-pie"]));
    assert!(String::from_utf8_lossy(&out.stderr).contains("hardening gate failed: no-pie"));
}

#[test]
fn lint_text_prints_the_report_then_fails_on_a_gate() {
    // A shared library is ET_DYN without DF_1_PIE and DT_DEBUG, so `no-pie` fails on libc wherever it lives.
    let Some(libc) = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib64/libc.so.6",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists()) else {
        skip_required("no libc.so.6 to lint");
        return;
    };
    let out = run(&["lint", "--fail-on", "no-pie", libc]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("  PIE:     no\n"), "{stdout}");
    assert!(stdout.contains("  Fortify: "), "{stdout}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("hardening gate failed: no-pie"));
}

#[test]
fn graph_prints_a_dependency_tree() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to inspect");
        return;
    };
    let out = run(&["graph", bin]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The root is the binary, libc is a resolved dependency, and the loader is noted.
    assert!(stdout.contains("id "), "root missing: {stdout}");
    assert!(stdout.contains("libc.so"), "libc missing: {stdout}");
    assert!(stdout.contains("interpreter:"), "loader missing: {stdout}");
}

// The writer opens a named FIFO once, so a second read of it would wait forever.
#[test]
fn graph_reads_an_included_fifo_once() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to inspect");
        return;
    };
    let Some(lib) = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib64/libc.so.6",
    ]
    .iter()
    .find_map(|path| std::fs::read(path).ok()) else {
        skip_required("no libc.so.6 to pipe");
        return;
    };
    let damaged = lib[..100].to_vec();
    for (bytes, code) in [(lib, 0), (damaged, 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("plugin");
        assert!(Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let fifo = fifo.canonicalize().unwrap();
        let id = fifo.to_str().unwrap();
        let args = ["graph", "--format", "json", "--include", id, bin];
        let mut graph = Command::new("timeout");
        graph.args(["60", env!("CARGO_BIN_EXE_scratchsmith")]);
        let writer = fifo.clone();
        std::thread::spawn(move || std::fs::write(writer, bytes));
        let out = graph.args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{err}");
        if code == 1 {
            assert!(err.contains("cannot be parsed"), "{err}");
            continue;
        }
        // libc needs the loader, so a FIFO read as a data file has no `needs`.
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut nodes = v["nodes"].as_array().unwrap().iter();
        let node = nodes.find(|node| node["id"] == id).expect("the FIFO");
        assert!(!node["needs"].as_array().unwrap().is_empty(), "{v}");
    }
}

#[test]
fn graph_json_is_valid_and_lists_nodes() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to inspect");
        return;
    };
    let out = run(&["graph", "--format", "json", bin]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    // root is the binary's real path; the first node is the root, named by its file name.
    assert!(
        v["root"].as_str().unwrap().ends_with("id"),
        "root should be the id binary path: {v}"
    );
    assert_eq!(v["nodes"][0]["name"], "id");
    assert!(
        v["nodes"].as_array().is_some_and(|a| a.len() >= 2),
        "expected the binary plus libraries: {v}"
    );
}

#[test]
fn diff_flags_drift_with_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("f"), "one").unwrap();
    std::fs::write(b.join("f"), "two").unwrap();
    let out = run(&[
        "diff",
        "--exit-code",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "--exit-code must fail on drift");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("~ f"), "{stdout}");

    let out = run(&[
        "diff",
        "--format",
        "json",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "drift without --exit-code passes");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["changed"], serde_json::json!(["f"]), "{report}");
}

// A tree deeper than the file descriptor limit still walks: the walk keeps a bounded number
// of directories open, and reads the deeper ones by path.
#[test]
fn diff_walks_a_tree_deeper_than_the_file_descriptor_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let deep: std::path::PathBuf = std::iter::repeat_n("d", 300).collect();
    for side in [&a, &b] {
        std::fs::create_dir_all(side.join(&deep)).unwrap();
        std::fs::write(side.join(&deep).join("f"), "same").unwrap();
    }
    let out = Command::new("sh")
        .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "diff",
            "--exit-code",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
}

#[test]
fn diff_warns_on_a_file_argument_and_keeps_its_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a.tar"), tmp.path().join("b.tar"));
    std::fs::write(&a, "one").unwrap();
    std::fs::write(&b, "two").unwrap();
    let out = run(&[
        "diff",
        "--exit-code",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    // 2.x reads each file as an empty tree, so the exit code stays 0 until 3.0 refuses it.
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for name in ["a.tar", "b.tar"] {
        assert!(
            stderr.contains(&format!("{name} is not a directory")),
            "{stderr}"
        );
    }
    assert_eq!(stderr.matches("3.0 will refuse it").count(), 2, "{stderr}");
}

// TASK-1100: 3.0 makes the exit code 1 (TASK-1192).
#[test]
fn diff_names_a_lone_fifo_and_warns_but_keeps_its_exit_code() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    std::fs::create_dir(&a).unwrap();
    std::fs::create_dir(&b).unwrap();
    assert!(Command::new("mkfifo")
        .arg(b.join("pipe"))
        .status()
        .unwrap()
        .success());
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    let warning = "only FIFOs, sockets or devices differ";
    for (args, warns) in [
        (&["diff", "--exit-code", a, b][..], true),
        (&["diff", a, b], false),
        (&["diff", "--exit-code", b, b], false),
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.contains(warning), warns, "{args:?}: {stderr}");
        assert_eq!(stderr.contains("3.0 will exit with code 1"), warns);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let named = stdout.starts_with("+ pipe (FIFO)\nsize: ");
        assert_eq!(named, args.contains(&a), "{args:?}: {stdout}");
    }
    // Another difference gives exit 1 in 2.x too, so there is nothing to announce.
    std::fs::write(tmp.path().join("b/f"), "x").unwrap();
    let out = run(&["diff", "--exit-code", a, b]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(warning));
}

// Only root can make a device, so a mount namespace puts two of the host's own over empty files.
#[test]
fn diff_names_a_device_by_its_number() {
    let mut can = Command::new("unshare");
    can.args(["-rm", "true"]);
    if !can.status().is_ok_and(|status| status.success()) {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let script = r#"set -e
mkdir a b
touch a/gone a/other a/same b/other b/same
mount --bind /dev/null a/gone
mount --bind /dev/null a/other
mount --bind /dev/zero b/other
mount --bind /dev/null a/same
mount --bind /dev/null b/same
exec "$0" diff --exit-code a b"#;
    let out = Command::new("unshare")
        .args(["-rm", "sh", "-c", script])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .current_dir(tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("3.0 will exit with code 1"), "{stderr}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "- gone (character device 1:3)\n\
         ~ other (character device 1:3 -> character device 1:5)\n\
         size: 0 B -> 0 B (+0 B)\n"
    );
}

#[test]
fn diff_warns_on_a_file_argument_before_the_walk_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("a.tar");
    std::fs::write(&file, "one").unwrap();
    let missing = tmp.path().join("missing");
    let out = run(&["diff", file.to_str().unwrap(), missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warning = stderr
        .find("warning: ")
        .filter(|&i| stderr[i..].contains("a.tar is not a directory"));
    let error = stderr.find("error: walking ");
    assert!(
        matches!((warning, error), (Some(w), Some(e)) if w < e),
        "{stderr}"
    );
}

#[test]
fn diff_counts_an_added_non_utf8_name_as_drift() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    for root in [&a, &b] {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join(OsStr::from_bytes(b"x\xff")), "same").unwrap();
    }
    // Lossy keys made this the same name as x\xff, so diff saw no change.
    std::fs::write(b.join(OsStr::from_bytes(b"x\xfe")), "payload").unwrap();
    let out = run(&[
        "diff",
        "--exit-code",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "--exit-code must fail on drift");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r"+ x\xfe (7 B)"), "{stdout}");

    let out = run(&[
        "diff",
        "--format",
        "json",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["added"][0]["path"], r"x\xfe", "{report}");
}

#[test]
fn completions_print_a_script_on_stdout() {
    let out = run(&["--completions", "bash"]);
    assert!(out.status.success());
    let script = String::from_utf8_lossy(&out.stdout);
    assert!(script.contains("_scratchsmith"), "{script}");
}

#[test]
fn scan_fail_on_refuses_a_finding_at_or_above_the_threshold() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // grype reports one High finding and logs where it read the packages from. syft writes
    // an empty SBOM to the path after `=` in its `-o` argument.
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("grype-args");
    let tools = fake_tools(
        tmp.path(),
        &[
            (
                "grype",
                r#"echo "$1 $(ls "${1#dir:}/etc/passwd")" >> "$ASKED"
echo '{"matches":[{"vulnerability":{"severity":"High"}}]}'"#,
            ),
            ("syft", FAKE_SYFT),
        ],
    );
    let pack = |name: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "--scan", "-o"])
            .arg(tmp.path().join(name))
            .args(extra)
            .arg(bin)
            .env("PATH", &tools)
            .env("ASKED", &log)
            .output()
            .unwrap()
    };

    let out = pack("high", &["--scan-fail-on", "high"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a High finding must fail the pack: {stderr}"
    );
    assert!(
        stderr.contains("vulnerability scan failed: 1 finding(s) at or above High")
            && stderr.contains("high=1"),
        "{stderr}"
    );

    // Below the threshold the pack passes. With an SBOM, grype still reads the tree (TASK-301):
    // only its own scan sees which Go functions a program links.
    let sbom = tmp.path().join("sbom.json");
    let out = pack(
        "critical",
        &[
            "--scan-fail-on",
            "critical",
            "--sbom",
            "--sbom-file",
            sbom.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let asked = std::fs::read_to_string(&log).unwrap();
    let asked: Vec<&str> = asked.lines().collect();
    assert_eq!(asked.len(), 2, "{asked:?}");
    // It read the staged tree in the private folder, which nobody who can write to the output
    // directory can change (TASK-396).
    for asked in asked {
        let (tree, passwd) = asked.split_once(' ').unwrap();
        assert!(tree.starts_with('/'), "{asked}");
        assert_eq!(passwd, format!("{tree}/etc/passwd"));
        assert!(
            !std::path::Path::new(tree).starts_with(tmp.path()),
            "{asked}"
        );
    }
    assert!(sbom.exists(), "--sbom still writes the SBOM");
}

// TASK-1104: `negligible` counts the findings that grype could not rank too, so the message
// shows them.
#[test]
fn a_failed_scan_gate_names_the_unknown_findings() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let grype = r#"echo '{"matches":[{"vulnerability":{"severity":"Unknown"}}]}'"#;
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--packages", "none", "--scan"])
        .args(["--scan-fail-on", "negligible", "-o"])
        .arg(tmp.path().join("out"))
        .arg(bin)
        .env("PATH", fake_tools(tmp.path(), &[("grype", grype)]))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("1 finding(s) at or above"), "{stderr}");
    assert!(stderr.contains("negligible=0, unknown=1)"), "{stderr}");
}

#[test]
fn a_failed_image_load_names_the_engine_and_its_error() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[
            ("podman", "echo 'podman says no' >&2; exit 1"),
            ("nerdctl", "echo 'nerdctl says no' >&2; exit 1"),
        ],
    );
    for engine in ["podman", "nerdctl"] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--runtime", engine, bin])
            .env("PATH", &tools)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{engine}: {stderr}");
        assert!(
            stderr.contains(&format!("{engine} load failed: {engine} says no")),
            "{engine}: {stderr}"
        );
    }
}

#[test]
fn diff_identical_dirs_report_no_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("f"), "same").unwrap();
    std::fs::write(b.join("f"), "same").unwrap();
    let out = run(&[
        "diff",
        "--exit-code",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "identical dirs must pass even with --exit-code"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("no changes"));
}

#[test]
fn pack_deny_gate_fails_when_library_present() {
    // `id` links libc, so `--deny libc.so.6` must fail the pack (a CI policy gate). Uses the
    // daemonless -n -o sink, so no Docker is needed.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let output = run(&[
        "pack",
        "--deny",
        "libc.so.6",
        "--no-build",
        "-o",
        out.to_str().unwrap(),
        bin,
    ]);
    assert!(
        !output.status.success(),
        "deny of libc should fail the pack"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("library policy failed") && stderr.contains("libc.so.6"),
        "{stderr}"
    );
}

#[test]
fn pack_deny_gate_covers_nss_modules() {
    // `id` does DNS lookups, so `libresolv.so.2` is staged as an NSS module — outside the
    // resolved dependency graph. The gate must still catch it (regression for the split
    // between resolution.libs and the default-includes).
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let output = run(&[
        "pack",
        "--deny",
        "libresolv.so.2",
        "--no-build",
        "-o",
        out.to_str().unwrap(),
        bin,
    ]);
    assert!(
        !output.status.success(),
        "deny of a staged NSS module should fail the pack"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("library policy failed") && stderr.contains("libresolv.so.2"),
        "{stderr}"
    );
}

#[test]
fn pack_deny_and_require_see_a_library_added_with_add_binary() {
    // TASK-385 (F302): the added library ships outside the resolved dependency graph, so the
    // gate must name it by its DT_SONAME and its file name, as it names an NSS module.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !cc_available() {
        skip_required("no cc");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(dir.join("bar.c"), "void bar(void){}").unwrap();
    let source = dir.join("bar.c");
    let source = source.to_str().unwrap();
    let lib = dir.join("libbar.so.1.0");
    cc(&[
        "-shared",
        "-fPIC",
        "-Wl,-soname,libbar.so.1",
        "-o",
        lib.to_str().unwrap(),
        source,
    ]);
    // TASK-427: a library with a DT_SONAME and no `.so` in its file name, and one with a `.so`
    // name and no DT_SONAME, each count as a shared library too.
    let plugin = dir.join("barplugin");
    let unnamed = dir.join("libnosoname.so");
    for (out, soname) in [(&plugin, Some("libplug.so.1")), (&unnamed, None)] {
        let mut args = vec!["-shared".to_string(), "-fPIC".to_string()];
        if let Some(soname) = soname {
            args.push(format!("-Wl,-soname,{soname}"));
        }
        args.extend([
            "-o".to_string(),
            out.display().to_string(),
            source.to_string(),
        ]);
        cc(&args);
    }
    let pack = |lib: &std::path::Path, gate: &str, name: &str, out: &str| {
        run(&[
            "pack",
            gate,
            name,
            "--add-binary",
            lib.to_str().unwrap(),
            "--no-build",
            "-o",
            dir.join(out).to_str().unwrap(),
            bin,
        ])
    };
    for (i, (lib, name)) in [
        (&lib, "libbar.so.1"),
        (&lib, "libbar.so.1.0"),
        (&plugin, "libplug.so.1"),
        (&plugin, "barplugin"),
        (&unnamed, "libnosoname.so"),
    ]
    .into_iter()
    .enumerate()
    {
        let denied = pack(lib, "--deny", name, &format!("denied{i}"));
        let stderr = String::from_utf8_lossy(&denied.stderr);
        assert_eq!(denied.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("denied library present: {name}")),
            "{stderr}"
        );
        let required = pack(lib, "--require", name, &format!("required{i}"));
        assert!(
            required.status.success(),
            "{}",
            String::from_utf8_lossy(&required.stderr)
        );
    }
}

#[test]
fn unpack_round_trips_an_oci_archive() {
    // Pack daemonlessly to an OCI archive, then unpack it and confirm the rootfs is back.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("img.oci.tar");
    let packed = run(&["pack", "--oci-archive", archive.to_str().unwrap(), bin]);
    assert!(
        packed.status.success(),
        "pack: {}",
        String::from_utf8_lossy(&packed.stderr)
    );
    let dest = tmp.path().join("unpacked");
    let out = run(&["unpack", archive.to_str().unwrap(), dest.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "unpack: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        walk_contains(&dest, "id"),
        "packed binary missing from unpacked rootfs"
    );
    assert!(
        walk_contains(&dest, "libc.so.6"),
        "libc missing from unpacked rootfs"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("unpacked"));
    // A packed image carries no setuid/setgid bit, so nothing is reported as cleared.
    assert!(!String::from_utf8_lossy(&out.stderr).contains("setuid"));
    let json = run(&[
        "unpack",
        "--format",
        "json",
        archive.to_str().unwrap(),
        tmp.path().join("again").to_str().unwrap(),
    ]);
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["stripped_setid"], serde_json::json!([]));
}

// The config of an image of the one uncompressed `layer`.
fn config_of_layer(layer: &[u8]) -> Vec<u8> {
    let ids = [format!("sha256:{}", sha256_hex(layer))];
    serde_json::to_vec(&serde_json::json!({ "rootfs": { "type": "layers", "diff_ids": ids } }))
        .unwrap()
}

fn append_owned(
    ar: &mut tar::Builder<Vec<u8>>,
    name: &str,
    (mode, uid, gid): (u32, u64, u64),
    body: &[u8],
) {
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(mode);
    header.set_uid(uid);
    header.set_gid(gid);
    ar.append_data(&mut header, name, body).unwrap();
}

// An OCI archive of one layer, from (path, mode, uid, gid).
fn archive_of_owned(files: &[(&str, u32, u64, u64)]) -> Vec<u8> {
    let mut layer = tar::Builder::new(Vec::new());
    for &(name, mode, uid, gid) in files {
        append_owned(&mut layer, name, (mode, uid, gid), b"x");
    }
    archive_of_layer(&layer.into_inner().unwrap())
}

// An OCI archive of one uncompressed layer.
fn archive_of_layer(layer: &[u8]) -> Vec<u8> {
    let config = config_of_layer(layer);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", sha256_hex(&config)) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", sha256_hex(layer)),
        }],
    }))
    .unwrap();
    let index = serde_json::to_vec(&serde_json::json!({ "manifests": [
        { "digest": format!("sha256:{}", sha256_hex(&manifest)) },
    ]}))
    .unwrap();
    let mut archive = tar::Builder::new(Vec::new());
    let plain = (0o644, 0, 0);
    append_owned(&mut archive, "index.json", plain, &index);
    for body in [&manifest, &config, layer] {
        let name = format!("blobs/sha256/{}", sha256_hex(body));
        append_owned(&mut archive, &name, plain, body);
    }
    archive.into_inner().unwrap()
}

// TASK-1203: an image over --max-size exits 1 and the error names the flag, one of exactly that size
// unpacks, and a bad value exits 2 before anything is read.
#[test]
fn unpack_holds_an_image_to_its_max_size() {
    let mut layer = tar::Builder::new(Vec::new());
    append_owned(&mut layer, "a", (0o644, 0, 0), &[0; 5000]);
    let layer = layer.into_inner().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("image.tar");
    std::fs::write(&archive, archive_of_layer(&layer)).unwrap();
    let dest = tmp.path().join("out");
    let unpack = |size: &str| {
        let args = ["unpack", "--max-size", size];
        let paths = [&archive, &dest].map(|path| path.to_str().unwrap());
        let out = run(&[&args[..], &paths].concat());
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), stderr)
    };
    for (size, said) in [
        ("0", "the limit must be at least 1 byte"),
        ("0.5", "the limit must be at least 1 byte"),
        ("big", "invalid size 'big'"),
        ("1TiB", "invalid size unit 'tib'"),
    ] {
        let (code, stderr) = unpack(size);
        assert_eq!(code, Some(2), "{size}: {stderr}");
        assert!(stderr.contains(said), "{size}: {stderr}");
        assert!(stderr.contains("--max-size <SIZE>"), "{size}: {stderr}");
        assert!(!dest.exists(), "{size}");
    }
    let (code, stderr) = unpack(&(layer.len() - 1).to_string());
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(
        stderr,
        format!(
            "error: the image's layers decompress past {} bytes in all; refusing (possible \
             decompression bomb). If you trust the archive, set a higher --max-size\n",
            layer.len() - 1
        )
    );
    assert!(!dest.join("a").exists());
    // The last one is past `u64::MAX`, and the size in bytes saturates.
    for size in [&layer.len().to_string(), "40GiB", "99999999999GiB"] {
        let (code, stderr) = unpack(size);
        assert_eq!(code, Some(0), "{size}: {stderr}");
        assert!(dest.join("a").exists(), "{size}");
        std::fs::remove_dir_all(&dest).unwrap();
    }
}

#[test]
fn unpack_shows_file_capabilities_and_exits_0() {
    let mut layer = tar::Builder::new(Vec::new());
    // cap_net_raw in effect, and the same cut short.
    let value = b"\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    for (name, value) in [("ping", &value[..]), ("cut", &value[..8])] {
        layer
            .append_pax_extensions([("SCHILY.xattr.security.capability", value)])
            .unwrap();
        append_owned(&mut layer, name, (0o755, 0, 0), b"x");
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("image.tar");
    std::fs::write(&archive, archive_of_layer(&layer.into_inner().unwrap())).unwrap();
    let out = run(&[
        "unpack",
        "--format",
        "json",
        archive.to_str().unwrap(),
        tmp.path().join("out").to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        stderr.lines().collect::<Vec<_>>(),
        [
            "warning: unpack cannot decode the file capabilities (security.capability) of \"/cut\", so \
             the report lacks them",
            "warning: did not set the file capabilities of \"/ping\" (permitted cap_net_raw, inheritable \
             none, effective yes)"
        ]
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["file_capabilities"],
        serde_json::json!([{
            "path": "/ping",
            "permitted": ["cap_net_raw"],
            "inheritable": [],
            "effective": true,
            "root_id": null,
        }])
    );
    assert_eq!(report["file_capabilities_complete"], false);
}

#[test]
fn unpack_warns_of_a_root_mode_that_keeps_out_a_user_and_exits_0() {
    let tmp = tempfile::tempdir().unwrap();
    for (mode, want) in [
        (
            0o700,
            "warning: some container runtimes, such as podman 5.8.9 and 6.2, give the root directory of \
             a container the mode 0700 of the layer entry \"./\", so a user who is not root can get \
             \"Permission denied\" for every file\n",
        ),
        (0o755, ""),
    ] {
        let mut layer = tar::Builder::new(Vec::new());
        let mut root = tar::Header::new_gnu();
        root.set_entry_type(tar::EntryType::Directory);
        root.set_mode(mode);
        root.set_size(0);
        layer.append_data(&mut root, "./", &b""[..]).unwrap();
        append_owned(&mut layer, "app", (0o755, 0, 0), b"x");
        let archive = tmp.path().join("image.tar");
        std::fs::write(&archive, archive_of_layer(&layer.into_inner().unwrap())).unwrap();
        let out = tmp.path().join(format!("out-{mode:o}"));
        let out = run(&["unpack", archive.to_str().unwrap(), out.to_str().unwrap()]);
        assert_eq!(String::from_utf8_lossy(&out.stderr), want);
        assert_eq!(out.status.code(), Some(0));
    }
}

#[test]
fn the_documented_test_fails_for_a_whiteout_that_runtimes_read_in_different_ways() {
    // TASK-1186. Runs the jq test of docs/inspect.md.
    if Command::new("jq").arg("--version").output().is_err() {
        return skip_required("no jq");
    }
    let docs = include_str!("../docs/inspect.md");
    let (before, after) = docs.split_once(".whiteouts_ambiguous").unwrap();
    assert!(before.ends_with("`jq -e '"));
    let filter = format!(".whiteouts_ambiguous{}", after.split_once('\'').unwrap().0);
    let passes = |report: &std::path::Path| {
        let args = ["-e", &filter, report.to_str().unwrap()];
        let out = Command::new("jq").args(args).output().unwrap();
        out.status.success()
    };

    let tmp = tempfile::tempdir().unwrap();
    for (name, files, ambiguous) in [
        ("plain", ["d/.wh.q", "d/f"], false),
        ("odd", [".wh.d", "d/n/.wh.q"], true),
    ] {
        let archive = tmp.path().join(format!("{name}.tar"));
        std::fs::write(&archive, archive_of_owned(&files.map(|f| (f, 0o644, 0, 0)))).unwrap();
        let out = run(&[
            "unpack",
            "--format",
            "json",
            archive.to_str().unwrap(),
            tmp.path().join(name).to_str().unwrap(),
        ]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert_eq!(stderr.contains("the whiteout "), ambiguous, "{stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["whiteouts_ambiguous"], ambiguous);
        let path = tmp.path().join(format!("{name}.json"));
        std::fs::write(&path, &out.stdout).unwrap();
        assert_eq!(passes(&path), !ambiguous, "{name}: {filter}");
    }
    // A report of 2.10.0 or older lacks the field.
    let old = tmp.path().join("old.json");
    std::fs::write(&old, "{}").unwrap();
    assert!(!passes(&old), "{filter}");
}

#[test]
fn the_documented_comparison_shows_each_setuid_change() {
    // TASK-392. Runs the commands of docs/inspect.md and compares the output with its example.
    if Command::new("jq").arg("--version").output().is_err() {
        return skip_required("no jq");
    }
    let docs = include_str!("../docs/inspect.md");
    let (before, after) = docs.split_once("privileged_paths[]' old.json").unwrap();
    let start = before.rfind("```sh\n").unwrap() + "```sh\n".len();
    let len = docs[start..].find("```").unwrap();
    let recipe = &docs[start..start + len];
    let example = after.split_once("```text\n").unwrap().1;
    let example = example.split_once("```").unwrap().0;

    let tmp = tempfile::tempdir().unwrap();
    let old = archive_of_owned(&[
        ("usr/bin/ping", 0o755, 0, 0),
        ("usr/bin/su", 0o4755, 0, 0),
        ("usr/bin/tool", 0o4755, 1000, 1000),
        ("usr/bin/wall", 0o2755, 0, 5),
    ]);
    let new = archive_of_owned(&[
        ("usr/bin/ping", 0o4755, 0, 0),
        ("usr/bin/su", 0o4755, 0, 0),
        ("usr/bin/tool", 0o4755, 0, 0),
        ("usr/bin/wall", 0o4755, 0, 5),
    ]);
    std::fs::write(tmp.path().join("old.tar"), old).unwrap();
    std::fs::write(tmp.path().join("new.tar"), new).unwrap();
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_scratchsmith"));
    let path = format!(
        "{}:{}",
        bin.parent().unwrap().display(),
        std::env::var("PATH").unwrap()
    );
    let shell = |script: &str| {
        Command::new("bash")
            .args(["-c", script])
            .current_dir(tmp.path())
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    let out = shell(recipe);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(String::from_utf8_lossy(&out.stdout), example, "{stderr}");
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "warning: cleared the setuid/setgid bit on \"/usr/bin/tool\" (mode 4755, owner 0:0)"
        ),
        "{stderr}"
    );
    // No list to compare is a failure, not a match with another empty side: a report of 2.6.5,
    // or a failed unpack's.
    let compare = &recipe[recipe.find("diff <(").unwrap()..];
    let empty = "{\"privileged_paths\":[]}";
    let old_format = "{\"stripped_setid\":[]}";
    for (old, new, code) in [
        (empty, empty, 0),
        (old_format, old_format, 1),
        (old_format, empty, 1),
        (empty, old_format, 1),
        ("", "", 1),
        ("", empty, 1),
        (empty, "", 1),
    ] {
        std::fs::write(tmp.path().join("old.json"), old).unwrap();
        std::fs::write(tmp.path().join("new.json"), new).unwrap();
        let got = shell(compare).status.code();
        assert_eq!(got, Some(code), "{old:?} {new:?}");
    }
    // The trees alone do not show it.
    let trees = shell("scratchsmith diff --exit-code old new");
    assert_eq!(trees.status.code(), Some(0));
}

#[test]
fn unpack_warns_on_stderr_when_the_index_lists_several_manifests() {
    // TASK-240. The warning goes to stderr, so `--format json` on stdout stays as it was.
    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());
        for (name, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            ar.append_data(&mut header, name, *body).unwrap();
        }
        ar.into_inner().unwrap()
    }
    let layer = tar_of(&[("a", b"x")]);
    let config = config_of_layer(&layer);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "config": { "digest": format!("sha256:{}", sha256_hex(&config)) },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", sha256_hex(&layer)),
        }],
    }))
    .unwrap();
    let digest = sha256_hex(&manifest);
    let index = serde_json::to_vec(&serde_json::json!({ "manifests": [
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "amd64" } },
        { "digest": format!("sha256:{digest}"),
          "platform": { "os": "linux", "architecture": "arm64" } },
    ]}))
    .unwrap();
    let names = [
        format!("blobs/sha256/{digest}"),
        format!("blobs/sha256/{}", sha256_hex(&config)),
        format!("blobs/sha256/{}", sha256_hex(&layer)),
    ];
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("multi.oci.tar");
    std::fs::write(
        &archive,
        tar_of(&[
            ("index.json", &index),
            (&names[0], &manifest),
            (&names[1], &config),
            (&names[2], &layer),
        ]),
    )
    .unwrap();
    let out = run(&[
        "unpack",
        "--format",
        "json",
        archive.to_str().unwrap(),
        tmp.path().join("out").to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "warning: the archive's index lists 2 manifests; unpack applied only the first, \
             sha256:{digest} for \"linux/amd64\""
        )),
        "{stderr}"
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["layers"], 1);
    assert!(report.get("warnings").is_none(), "{report}");
}

#[test]
fn pack_oci_archive_writes_the_file() {
    // Exercises the `--oci-archive` sink through the CLI (daemonless — no Docker needed).
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("cli.oci.tar");
    let output = run(&["pack", "--oci-archive", out.to_str().unwrap(), bin]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        std::fs::metadata(&out).is_ok_and(|m| m.len() > 0),
        "archive not written"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("wrote OCI archive"), "got: {stdout}");
}

#[test]
fn pack_nss_files_only_through_the_cli() {
    // Exercises `--nss` from the command line (the CLI-supplied selection path in the option merge)
    // via the daemonless -n -o sink — no Docker needed.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("rootfs");
    let output = run(&[
        "pack",
        "--nss",
        "files",
        "--no-build",
        "-o",
        out.to_str().unwrap(),
        bin,
    ]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let nsswitch = std::fs::read_to_string(out.join("etc/nsswitch.conf")).unwrap();
    assert!(nsswitch.contains("hosts:          files\n"), "{nsswitch}");
    assert!(!nsswitch.contains("dns"), "dns must be dropped: {nsswitch}");
}

#[test]
fn a_cli_nss_list_replaces_the_config_files() {
    // A musl pack refuses any nss value, so the fixture must link glibc.
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(&cfg, "nss = [\"files\", \"dns\"]\n").unwrap();
    let cfg = cfg.to_str().unwrap();
    let hosts = |name: &str, extra: &[&str]| {
        let out = tmp.path().join(name);
        let mut args = vec!["pack", "--config", cfg, "--no-build", "-o"];
        args.push(out.to_str().unwrap());
        args.extend(extra);
        args.push(bin);
        let output = run(&args);
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let nsswitch = std::fs::read_to_string(out.join("etc/nsswitch.conf")).unwrap();
        let line = nsswitch.lines().find(|l| l.starts_with("hosts:")).unwrap();
        line.split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>()
    };
    // No --nss keeps the file's list, and a --nss list replaces it whole.
    assert_eq!(hosts("file", &[]), ["hosts:", "files", "dns"]);
    assert_eq!(hosts("cli", &["--nss", "files"]), ["hosts:", "files"]);
}

#[test]
fn a_cli_deny_require_or_packages_list_replaces_the_config_files() {
    // The deny and require rows name libc.so.6, so the fixture must link glibc.
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let pack = |name: &str, config: &str, extra: &[&str]| {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let cfg = dir.join("scratchsmith.toml");
        std::fs::write(&cfg, config).unwrap();
        let out = dir.join("rootfs");
        let mut args = vec!["pack", "--config", cfg.to_str().unwrap(), "--no-build"];
        args.extend(["--format", "json", "-o", out.to_str().unwrap()]);
        args.extend(extra);
        args.push(bin);
        let output = run(&args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        (output.status.success(), stdout, stderr)
    };
    // The file's gate alone passes, so a failure below comes from the CLI's gate.
    for (name, config, extra) in [
        (
            "deny",
            "deny = [\"libnothere.so\"]\n",
            &["--deny", "libc.so.6"],
        ),
        (
            "require",
            "require = [\"libc.so.6\"]\n",
            &["--require", "libnothere.so"],
        ),
    ] {
        let (ok, _, stderr) = pack(&format!("{name}-file"), config, &[]);
        assert!(ok, "{name} from the file alone: {stderr}");
        let (ok, _, stderr) = pack(&format!("{name}-cli"), config, extra);
        assert!(!ok, "the CLI {name} list must replace the file's");
        assert!(stderr.contains("library policy failed"), "{name}: {stderr}");
    }
    // `packages`: a lookup that ran gives a list in the JSON report, in `packages` or on an apk host in
    // `apk_packages`. On a host with no package database, it gives a report warning that starts with
    // `--packages`. `none` runs no lookup, so the report has none of them.
    let (report, none) = ("packages = [\"report\"]\n", "packages = [\"none\"]\n");
    for (case, config, extra, want) in [
        ("cli-none", report, &["--packages", "none"][..], false),
        ("cli-report", none, &["--packages", "report"][..], true),
        ("file-report", report, &[][..], true),
        ("file-none", none, &[][..], false),
    ] {
        let (ok, stdout, stderr) = pack(case, config, extra);
        assert!(ok, "{case}: {stderr}");
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let lists = [&report["packages"], &report["apk_packages"]];
        let warnings = &report["warnings"];
        let warned = warnings.as_array().is_some_and(|w| {
            w.iter()
                .any(|w| w.as_str().is_some_and(|s| s.starts_with("--packages")))
        });
        assert_eq!(
            lists.iter().any(|list| list.is_array()) || warned,
            want,
            "{case}: lists {lists:?}, warnings {warnings}"
        );
    }
}

// The image config and the layer's paths of a packed OCI archive.
fn oci_config_and_paths(archive: &std::path::Path) -> (serde_json::Value, Vec<String>) {
    let mut blobs = std::collections::HashMap::new();
    let mut ar = tar::Archive::new(std::fs::File::open(archive).unwrap());
    for entry in ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut body).unwrap();
        blobs.insert(path, body);
    }
    let blob = |digest: &serde_json::Value| {
        let hex = digest.as_str().unwrap().strip_prefix("sha256:").unwrap();
        &blobs[&format!("blobs/sha256/{hex}")]
    };
    let json = |body: &[u8]| serde_json::from_slice::<serde_json::Value>(body).unwrap();
    let manifest = json(blob(&json(&blobs["index.json"])["manifests"][0]["digest"]));
    let config = json(blob(&manifest["config"]["digest"]));
    let mut paths = Vec::new();
    for layer in manifest["layers"].as_array().unwrap() {
        let gz = flate2::read::GzDecoder::new(&blob(&layer["digest"])[..]);
        for entry in tar::Archive::new(gz).entries().unwrap() {
            let path = entry
                .unwrap()
                .path()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            paths.push(path.trim_start_matches("./").to_string());
        }
    }
    (config, paths)
}

#[test]
fn the_cli_image_and_add_lists_replace_the_config_files() {
    // The add-binary source is the fixture, so it must be a glibc program that resolves.
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let conf = dir.join("app.conf");
    std::fs::write(&conf, "x").unwrap();
    let src = conf.to_str().unwrap();
    let cfg = dir.join("scratchsmith.toml");
    std::fs::write(
        &cfg,
        format!(
            "cmd = [\"file-arg\"]\nenv = [\"FROM=file\"]\nhealthcheck = [\"/file-check\"]\n\
             label = [\"role=file\"]\n\
             add-file = [\"{src}:/etc/from-file\"]\n\
             add-binary = [\"{bin}:/usr/local/bin/from-file\"]\n"
        ),
    )
    .unwrap();
    let pack = |name: &str, extra: &[&str]| {
        let archive = dir.join(format!("{name}.oci.tar"));
        let mut args = vec![
            "pack",
            "--config",
            cfg.to_str().unwrap(),
            "--packages",
            "none",
        ];
        args.extend(["--oci-archive", archive.to_str().unwrap()]);
        args.extend(extra);
        args.push(bin);
        let out = run(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {stderr}");
        oci_config_and_paths(&archive)
    };
    let has = |paths: &[String], want: &str| paths.iter().any(|p| p == want);
    // With no flag, the file's lists reach the image.
    let (config, paths) = pack("file", &[]);
    let image = &config["config"];
    assert_eq!(image["Cmd"], serde_json::json!(["file-arg"]), "{image}");
    assert!(
        image["Env"]
            .as_array()
            .unwrap()
            .contains(&"FROM=file".into()),
        "{image}"
    );
    assert_eq!(
        image["Healthcheck"]["Test"],
        serde_json::json!(["CMD", "/file-check"])
    );
    assert_eq!(image["Labels"]["role"], "file", "{image}");
    assert!(has(&paths, "etc/from-file"), "{paths:?}");
    assert!(has(&paths, "usr/local/bin/from-file"), "{paths:?}");
    // Each flag replaces its list whole.
    let (add_file, add_binary) = (
        format!("{src}:/etc/from-cli"),
        format!("{bin}:/usr/local/bin/from-cli"),
    );
    let (config, paths) = pack(
        "cli",
        &[
            "--cmd",
            "cli-arg",
            "--env",
            "FROM=cli",
            "--healthcheck",
            "/cli-check",
            "--label",
            "role=cli",
            "--add-file",
            &add_file,
            "--add-binary",
            &add_binary,
        ],
    );
    let image = &config["config"];
    assert_eq!(image["Cmd"], serde_json::json!(["cli-arg"]), "{image}");
    let env = image["Env"].as_array().unwrap();
    assert!(env.contains(&"FROM=cli".into()), "{image}");
    assert!(!env.contains(&"FROM=file".into()), "{image}");
    assert_eq!(
        image["Healthcheck"]["Test"],
        serde_json::json!(["CMD", "/cli-check"])
    );
    assert_eq!(image["Labels"]["role"], "cli", "{image}");
    assert!(
        has(&paths, "etc/from-cli") && !has(&paths, "etc/from-file"),
        "{paths:?}"
    );
    assert!(
        has(&paths, "usr/local/bin/from-cli") && !has(&paths, "usr/local/bin/from-file"),
        "{paths:?}"
    );
}

// `locale` and `include` show in their refusals, which name the merged list's entry.
#[test]
fn the_cli_locale_and_include_lists_replace_the_config_files() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for (key, file_value, flag, cli_value) in [
        ("locale", "file/bad", "--locale", "cli/bad"),
        (
            "include",
            "libfilemissing.so.9",
            "--include",
            "libclimissing.so.9",
        ),
    ] {
        let cfg = dir.join(format!("{key}.toml"));
        std::fs::write(&cfg, format!("{key} = [\"{file_value}\"]\n")).unwrap();
        let out = dir.join(format!("{key}-rootfs"));
        let output = run(&[
            "pack",
            "--config",
            cfg.to_str().unwrap(),
            "--no-build",
            "--packages",
            "none",
            "-o",
            out.to_str().unwrap(),
            flag,
            cli_value,
            bin,
        ]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{key}: {stderr}");
        assert!(
            stderr.contains(cli_value) && !stderr.contains(file_value),
            "{key}: {stderr}"
        );
    }
}

#[test]
fn profile_selects_options_and_reports_unknown() {
    use clap::error::{ContextKind, ErrorKind};
    use clap::Parser;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(
        &cfg,
        format!("[profile.ci]\nbinary = \"{bin}\"\nstrip = true\n"),
    )
    .unwrap();

    // --profile requires --config (clap).
    let out = run(&["pack", bin, "--profile", "ci"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "profile without config should fail"
    );
    // The binary prints the parse error; colour codes, if any, wrap this span whole.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--config <FILE>"), "got: {stderr}");
    // The parser names the missing flag; clap's stderr can carry colour codes.
    let err =
        scratchsmith::cli::Cli::try_parse_from(["scratchsmith", "pack", bin, "--profile", "ci"])
            .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    let missing = err.get(ContextKind::InvalidArg).map(ToString::to_string);
    assert!(
        missing.as_deref().is_some_and(|m| m.contains("--config")),
        "got: {missing:?}"
    );

    // An undefined profile is a clear error naming the defined ones.
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "prod",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown --profile 'prod'; defined profiles: ci\n"),
        "got: {stderr}"
    );

    // The profile supplies the binary and strip; the pack succeeds via the daemonless sink.
    let archive = tmp.path().join("profile.oci.tar");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "ci",
        "--oci-archive",
        archive.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "profile pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(archive.exists(), "archive not written from profile");
}

#[test]
fn profile_sign_without_a_push_target_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    // A profile sets `sign` but no push target; delivering to a non-push sink must fail loud
    // (cosign signs a registry image by digest) rather than silently dropping the request.
    std::fs::write(
        &cfg,
        format!("[profile.p]\nbinary = \"{bin}\"\nsign = true\n"),
    )
    .unwrap();
    let archive = tmp.path().join("x.oci.tar");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "p",
        "--oci-archive",
        archive.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "sign without push should fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let want = format!(
        "--sign needs a push target, and --oci-archive on the command line takes the place of \
         any `push` in the config. Drop --oci-archive, and pass --push, or turn signing off: \
         `sign = true` is set in {} [profile.p]: remove it there",
        scratchsmith::display::printable(&cfg)
    );
    assert!(stderr.contains(&want), "got: {stderr}");
}

#[test]
fn cli_delivery_sink_beats_a_config_push_target() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    // A profile sets a push target, but an explicit --oci-archive on the CLI must win — a local
    // pack must never be turned into a registry publish by a config default.
    std::fs::write(
        &cfg,
        format!("[profile.ci]\nbinary = \"{bin}\"\npush = \"ghcr.io/nope/nope:latest\"\n"),
    )
    .unwrap();
    let archive = tmp.path().join("out.oci.tar");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "ci",
        "--oci-archive",
        archive.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "--oci-archive should win over a config push: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        archive.exists(),
        "archive not written — config push hijacked the sink"
    );
}

// A CLI sink takes the place of a config or profile `push`. That push is not a valid
// reference, so a pack that took it would refuse it (exit 2). One that took the CLI sink goes
// on to the binary, which does not exist (exit 1).
#[test]
fn a_cli_sink_beats_a_config_or_profile_push() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = "/nonexistent/scratchsmith-xyz";
    let cfg = |name: &str, body: String| {
        let path = tmp.path().join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_string()
    };
    let bad = "push = \"localhost:5000/Bad:1\"\n";
    let base = cfg("base.toml", format!("binary = \"{bin}\"\n{bad}"));
    let profile = cfg(
        "profile.toml",
        format!("binary = \"{bin}\"\n\n[profile.ci]\n{bad}"),
    );
    let archive = tmp.path().join("x.oci.tar");
    let rootfs = tmp.path().join("rootfs");
    let sinks: [&[&str]; 3] = [
        &["--push", "localhost:5000/x:1"],
        &["--oci-archive", archive.to_str().unwrap()],
        &["--no-build", "-o", rootfs.to_str().unwrap()],
    ];
    for config in [
        vec!["pack", "--config", &base],
        vec!["pack", "--config", &profile, "--profile", "ci"],
    ] {
        let out = run(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{config:?}: {stderr}");
        assert!(stderr.contains("invalid image reference"), "{stderr}");
        for sink in sinks {
            let args = [config.as_slice(), sink].concat();
            let out = run(&args);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
            assert!(
                !stderr.contains("Bad"),
                "{args:?} took the config push: {stderr}"
            );
        }
    }
}

#[test]
fn config_smoke_with_no_build_fails_loud() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    // clap blocks --smoke --no-build, but `smoke` can arrive from the config; with no image to
    // run it must fail loud, not silently skip the smoke-run.
    std::fs::write(
        &cfg,
        format!("[profile.p]\nbinary = \"{bin}\"\nsmoke = true\n"),
    )
    .unwrap();
    let rootfs = tmp.path().join("rootfs");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "p",
        "--no-build",
        "-o",
        rootfs.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "config smoke + --no-build should fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    let want = format!(
        "--smoke needs a built image, so it isn't supported with --no-build. `smoke = true` is \
         set in {} [profile.p]: remove it there, or drop --no-build and -o",
        scratchsmith::display::printable(&cfg)
    );
    assert!(stderr.contains(&want), "got: {stderr}");
}

#[test]
fn a_base_config_smoke_with_no_build_says_a_profile_cannot_turn_it_off() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    // Profiles OR booleans, so `smoke = false` in [profile.p] would not undo the base.
    std::fs::write(
        &cfg,
        format!("binary = \"{bin}\"\nsmoke = true\n\n[profile.p]\nstrip = true\n"),
    )
    .unwrap();
    let rootfs = tmp.path().join("rootfs");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "p",
        "--no-build",
        "-o",
        rootfs.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "a usage error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = format!(
        "--smoke needs a built image, so it isn't supported with --no-build. `smoke = true` is \
         set in {}, and a profile cannot turn it off: remove it there, or drop --no-build and -o",
        cfg.display()
    );
    assert!(stderr.contains(&expected), "got: {stderr}");
    assert!(!stderr.contains("smoke = false"), "got: {stderr}");
}

#[test]
fn a_config_sign_refusal_says_where_sign_is_set_and_what_helps() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    let bin = env!("CARGO_BIN_EXE_scratchsmith");
    std::fs::write(
        &cfg,
        format!("binary = \"{bin}\"\n\n[profile.p]\nsign = true\n"),
    )
    .unwrap();
    let cfg = cfg.to_str().unwrap();
    let refusal = |extra: &[&str]| {
        let mut args = vec!["pack", "--config", cfg, "--profile", "p"];
        args.extend_from_slice(extra);
        let out = run(&args);
        assert_eq!(out.status.code(), Some(2), "a usage error");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let set_in = format!("`sign = true` is set in {cfg} [profile.p]: remove it there");

    // --oci-archive on the command line beats a config `push`, so that advice would not help.
    let archive = tmp.path().join("x.oci.tar");
    let stderr = refusal(&["--oci-archive", archive.to_str().unwrap()]);
    assert!(
        stderr.contains("Drop --oci-archive, and pass --push") && stderr.contains(&set_in),
        "got: {stderr}"
    );
    assert!(!stderr.contains("set `push`"), "got: {stderr}");
    // -o needs --no-build, so the advice drops both.
    let rootfs = tmp.path().join("rootfs");
    let stderr = refusal(&["--no-build", "-o", rootfs.to_str().unwrap()]);
    assert!(
        stderr.contains("Drop --no-build and -o, and pass --push"),
        "got: {stderr}"
    );

    // With no sink on the command line, a config `push` does help.
    let stderr = refusal(&[]);
    assert!(
        stderr.contains("Pass --push or set `push` in the config") && stderr.contains(&set_in),
        "got: {stderr}"
    );
}

/// Run `pack` with a bare label or env flag and assert the usage error (clap, exit 2).
fn assert_bare_flag_refused(flag: &str, value: &str, kind: &str) {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("img.tar");
    let out = run(&[
        "pack",
        flag,
        value,
        "--oci-archive",
        archive.to_str().unwrap(),
        bin,
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "got: {stderr}");
    assert!(
        stderr.contains(&format!("{kind} needs the form `NAME=value`"))
            && stderr.contains(&format!("`{value}` has no `=`")),
        "usage error should name the NAME=value form: {stderr}"
    );
    assert!(!archive.exists(), "nothing should be packed");
}

#[test]
fn a_label_without_an_equals_sign_is_a_usage_error() {
    assert_bare_flag_refused("--label", "build", "a label");
}

#[test]
fn an_env_entry_without_an_equals_sign_is_a_usage_error() {
    assert_bare_flag_refused("--env", "LOG_LEVEL", "an env entry");
}

/// Write `toml` (after a `binary` line) to a scratchsmith.toml, run `pack --config` on it with
/// `extra` args into a fresh rootfs, and assert nothing was staged. Returns (exit code, stderr,
/// config path).
fn pack_bare_config(bin: &str, toml: &str, extra: &[&str]) -> (Option<i32>, String, String) {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(&cfg, format!("binary = \"{bin}\"\n{toml}")).unwrap();
    let rootfs = tmp.path().join("rootfs");
    let cfg = cfg.to_str().unwrap().to_string();
    let mut args = vec!["pack", "--config", cfg.as_str()];
    args.extend_from_slice(extra);
    args.extend(["--no-build", "-o", rootfs.to_str().unwrap()]);
    let out = run(&args);
    assert!(!rootfs.exists(), "nothing should be staged");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        cfg,
    )
}

#[test]
fn a_bare_label_or_env_in_the_config_file_is_refused() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (key, value, kind) in [
        ("label", "build", "a label"),
        ("env", "LOG_LEVEL", "an env entry"),
    ] {
        let (code, stderr, cfg) = pack_bare_config(bin, &format!("{key} = [\"{value}\"]\n"), &[]);
        assert_eq!(code, Some(2), "{key} should be a usage error: {stderr}");
        assert!(
            stderr.contains(&format!("{cfg}: {kind} needs the form `NAME=value`"))
                && stderr.contains(&format!("`{value}` has no `=`")),
            "config error should name the file and the NAME=value form: {stderr}"
        );
    }
}

#[test]
fn a_bare_label_in_the_selected_profile_names_the_profile() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // The profile's list replaces the base's, so the bad entry comes from the profile.
    let toml = "label = [\"role=api\"]\n\n[profile.ci]\nlabel = [\"build\"]\n";
    let (code, stderr, cfg) = pack_bare_config(bin, toml, &["--profile", "ci"]);
    assert_eq!(code, Some(2), "got: {stderr}");
    assert!(
        stderr.contains(&format!(
            "{cfg} [profile.ci]: a label needs the form `NAME=value`, but `build` has no `=`"
        )),
        "error should name the file and the profile: {stderr}"
    );
}

#[test]
fn each_bad_list_names_its_own_source_under_a_profile() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // The profile sets `label` but not `env`, so only the label comes from the profile.
    let toml = "env = [\"LOG_LEVEL\"]\n\n[profile.ci]\nlabel = [\"build\"]\n";
    let (code, stderr, cfg) = pack_bare_config(bin, toml, &["--profile", "ci"]);
    assert_eq!(code, Some(2), "got: {stderr}");
    assert!(
        stderr.contains(&format!("{cfg} [profile.ci]: a label needs the form"))
            && stderr.contains(&format!("\n  {cfg}: an env entry needs the form")),
        "each entry should name its own source: {stderr}"
    );

    // A selected profile that sets neither list: the bad entry comes from the base.
    let toml = "label = [\"build\"]\n\n[profile.ci]\nuser = \"1000\"\n";
    let (code, stderr, cfg) = pack_bare_config(bin, toml, &["--profile", "ci"]);
    assert_eq!(code, Some(2), "got: {stderr}");
    assert!(
        stderr.contains(&format!("error: {cfg}: a label needs the form"))
            && !stderr.contains("[profile."),
        "a base entry should not name the profile: {stderr}"
    );
}

#[test]
fn the_multi_entry_header_names_only_the_kinds_it_lists() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (toml, header) in [
        ("label = [\"a\", \"b\"]\n", "2 label entries need the form"),
        ("env = [\"A\", \"\"]\n", "2 env entries need the form"),
    ] {
        let (code, stderr, _) = pack_bare_config(bin, toml, &[]);
        assert_eq!(code, Some(2), "got: {stderr}");
        assert!(stderr.contains(header), "want `{header}`: {stderr}");
    }
}

#[test]
fn every_bare_label_and_env_entry_is_named_in_one_error() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let toml = "label = [\"build\", \"ok=1\"]\nenv = [\"LOG_LEVEL\"]\n";
    let (code, stderr, cfg) = pack_bare_config(bin, toml, &[]);
    assert_eq!(code, Some(2), "got: {stderr}");
    assert!(
        stderr.contains("2 label and env entries need the form `NAME=value`")
            && stderr.contains(&format!(
                "{cfg}: a label needs the form `NAME=value`, but `build`"
            ))
            && stderr.contains(&format!(
                "{cfg}: an env entry needs the form `NAME=value`, but `LOG_LEVEL`"
            )),
        "both bad entries should be named: {stderr}"
    );
}

#[test]
fn an_empty_label_or_env_entry_hint_does_not_suggest_an_empty_name() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for entry in ["", "  "] {
        let (code, stderr, _) = pack_bare_config(bin, &format!("env = [\"{entry}\"]\n"), &[]);
        assert_eq!(code, Some(2), "got: {stderr}");
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        let flag = run(&[
            "pack",
            "--label",
            entry,
            "--no-build",
            "-o",
            rootfs.to_str().unwrap(),
            bin,
        ]);
        let flag_stderr = String::from_utf8_lossy(&flag.stderr);
        assert_eq!(flag.status.code(), Some(2), "got: {flag_stderr}");
        for err in [&stderr, &*flag_stderr] {
            assert!(
                err.contains("needs the form `NAME=value`") && err.contains("has no name"),
                "the error should say the entry has no name: {err}"
            );
            assert!(
                !err.contains(&format!("`{entry}=")),
                "the hint must not suggest an empty name: {err}"
            );
        }
    }
}

#[test]
fn a_label_with_an_equals_sign_still_packs() {
    // The refusal must not fire on the shape we are steering people towards, including the
    // deliberate empty value `build=`.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("img.tar");
    let out = run(&[
        "pack",
        "--label",
        "build=ci",
        "--label",
        "empty=",
        "--env",
        "LOG_LEVEL=info",
        "--oci-archive",
        archive.to_str().unwrap(),
        bin,
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "pack should succeed: {stderr}");
    assert!(
        !stderr.contains("needs the form"),
        "a well-formed pair must not be refused: {stderr}"
    );
}

#[test]
fn a_nested_profile_fails_the_pack() {
    // [profile.a.profile.b] could never be reached by --profile. 2.0 rejects it and names the fix.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(
        &cfg,
        format!("binary = \"{bin}\"\n\n[profile.release]\nstrip = true\n\n[profile.release.profile.signed]\nstrip = false\n"),
    )
    .unwrap();
    let rootfs = tmp.path().join("rootfs");
    let out = run(&[
        "pack",
        "--config",
        cfg.to_str().unwrap(),
        "--profile",
        "release",
        "--no-build",
        "-o",
        rootfs.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "pack should fail: {stderr}");
    assert!(
        stderr.contains("[profile.release.profile.signed]")
            && stderr.contains("top-level [profile.signed]"),
        "error should name the table and the fix: {stderr}"
    );
    assert!(!rootfs.exists(), "nothing should be staged");
}

fn pack_no_build_into(bin: &str, out: &std::path::Path) -> std::process::Output {
    run(&["pack", "--no-build", "-o", out.to_str().unwrap(), bin])
}

#[test]
fn a_second_pack_into_the_same_directory_is_refused_before_any_staging() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rootfs = tmp.path().join("rootfs");

    let first = pack_no_build_into(bin, &rootfs);
    assert!(
        first.status.success(),
        "the first pack: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let count = |d: &std::path::Path| walkdir_count(d);
    let before = count(&rootfs);

    let second = pack_no_build_into(bin, &rootfs);
    let stderr = String::from_utf8_lossy(&second.stderr);
    // A pack failure (1), not a usage error (2): the command line is fine, the directory is not.
    assert_eq!(
        second.status.code(),
        Some(1),
        "the second pack must fail: {stderr}"
    );
    assert!(
        stderr.contains("is not empty") && stderr.contains("choose another directory"),
        "the error must name the problem and the fix: {stderr}"
    );
    assert_eq!(before, count(&rootfs), "a refused pack must write nothing");
}

fn walkdir_count(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            1 + if p.is_dir() && !p.is_symlink() {
                walkdir_count(&p)
            } else {
                0
            }
        })
        .sum()
}

#[test]
fn an_empty_or_absent_output_directory_still_works() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let absent = tmp.path().join("absent");
    for dir in [&empty, &absent] {
        let out = pack_no_build_into(bin, dir);
        assert!(
            out.status.success(),
            "{}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dir.join("etc").exists() || dir.read_dir().unwrap().next().is_some());
    }
}

#[test]
fn a_symlinked_output_dir_is_judged_by_its_target_and_a_file_is_refused() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // 1.x followed the link and stayed quiet when the target was empty, so that still packs.
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let to_empty = tmp.path().join("to-empty");
    std::os::unix::fs::symlink(&empty, &to_empty).unwrap();
    let out = pack_no_build_into(bin, &to_empty);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        empty.join("etc").is_dir(),
        "the pack stages into the target"
    );

    let used = tmp.path().join("used");
    std::fs::create_dir(&used).unwrap();
    std::fs::write(used.join("old"), b"x").unwrap();
    let to_used = tmp.path().join("to-used");
    std::os::unix::fs::symlink(&used, &to_used).unwrap();
    for out_dir in [
        to_used.display().to_string(),
        format!("{}/", to_used.display()),
    ] {
        let out = run(&["pack", "--no-build", "-o", &out_dir, bin]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{out_dir} must be refused");
        assert!(stderr.contains("is not empty"), "{out_dir}: {stderr}");
        assert_eq!(
            used.read_dir().unwrap().count(),
            1,
            "nothing may be staged through {out_dir}"
        );
    }

    let file = tmp.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    let out = pack_no_build_into(bin, &file);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a file must be refused");
    assert!(stderr.contains("not a directory"), "{stderr}");
}

#[test]
fn an_output_directory_that_cannot_be_listed_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("locked");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root reads any directory, so the mode proves nothing there.
    if dir.read_dir().is_ok() {
        skip_required("this user can list a mode 0300 directory (root)");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let out = pack_no_build_into(bin, &dir);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("cannot read the output directory"),
        "{stderr}"
    );
    assert_eq!(dir.read_dir().unwrap().count(), 0, "nothing may be staged");
}

#[test]
fn an_older_rpm_host_is_found_and_its_berkeley_database_warns() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // Two scripts stand in for the rpm of an older host, and PATH holds nothing else, so no
    // dpkg-query answers first. The real hosts (Rocky 8, openSUSE Leap 15) cannot run this
    // test binary: their glibc is older than the one it links.
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    std::fs::create_dir_all(&db).unwrap();
    let tools = fake_tools_dir(
        tmp.path(),
        &[
            // Like openSUSE Leap 15, where the package is `rpm-ndb`: `rpm -q rpm` finds nothing,
            // and only the question by capability has an answer.
            (
                "rpm",
                r#"case "$*" in
  "--eval %{_dbpath}") echo "$FAKE_DB" ;;
  *"--whatprovides rpm") echo rpm-ndb ;;
  "-qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
  *) echo "package rpm is not installed"; exit 1 ;;
esac"#,
            ),
            // Like a Berkeley DB host: the import leaves the data file beside a lock file and a
            // region file, and neither of those two belongs in an image.
            (
                "rpmdb",
                r#"case "$1" in
  --exportdb) /bin/cat "$FAKE_HEADERS" ;;
  --importdb) /bin/cat > /dev/null; d="$3$FAKE_DB"; /bin/mkdir -p "$d"
    : > "$d/.dbenv.lock"; echo region > "$d/__db.001"; echo data > "$d/Packages" ;;
esac"#,
            ),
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
    let headers = tmp.path().join("headers");
    std::fs::write(&headers, header).unwrap();

    let rootfs = tmp.path().join("rootfs");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--format", "json"])
        .args(["--packages", "report,image", "-o"])
        .arg(&rootfs)
        .arg(bin)
        .env("PATH", &tools)
        .env("FAKE_DB", &db)
        .env("FAKE_HEADERS", &headers)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the pack: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["packages"][0]["name"], "a", "report: {stdout}");
    assert_eq!(report["packages"][0]["type"], "rpm", "report: {stdout}");
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("not reproducible")),
        "a Berkeley DB must warn: {stdout}"
    );
    let staged = rootfs.join(db.strip_prefix("/").unwrap());
    let mut names: Vec<_> = std::fs::read_dir(&staged)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["Packages"], "only the data file is image content");
}

#[test]
fn an_rpm_pack_asks_for_the_database_path_once_and_keeps_every_argv() {
    // TASK-497. `report,image` reaches all three users of the database path: the probe, the
    // import and the staging. `--ca-certs` adds the `rpm -q` of the CA convention.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
        skip_required("no CA bundle at /etc/ssl/certs/ca-certificates.crt");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let out = rpm
        .command()
        .args(["pack", "--no-build", "--format", "json", "--ca-certs"])
        .args(["--packages", "report,image", "-o"])
        .arg(tmp.path().join("rootfs"))
        .arg(bin)
        // rpm must answer in the C locale whatever the user's is.
        .env("LC_ALL", "de_DE.UTF-8")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the pack: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["packages"][0]["name"], "a", "report: {stdout}");

    let calls = rpm.calls();
    let eval = ["C", "rpm", "--eval", "%{_dbpath}"];
    let count = calls.iter().filter(|c| c[..] == eval).count();
    assert_eq!(count, 1, "{calls:#?}");
    // The argv of every spawn, argument by argument, as it was before: a host pack passes
    // `--root` only to the import, which names its private directory.
    let mut seen = std::collections::BTreeSet::new();
    for call in &calls {
        let call: Vec<&str> = call.iter().map(String::as_str).collect();
        let ["C", argv @ ..] = &call[..] else {
            panic!("not in the C locale: {call:?}");
        };
        let kind = match argv {
            ["rpm", "--eval", "%{_dbpath}"] => "eval",
            ["rpm", "-q", "--qf", r"%{NAME}\n", "--whatprovides", "rpm"] => "whatprovides",
            ["rpmdb", "--exportdb"] => "exportdb",
            ["rpm", "-qf", "--qf", row, "--", path] if *row == RPM_ROW && path.starts_with('/') => {
                "qf"
            }
            ["rpm", "-q", "--qf", row, "--", "ca-certificates"] if *row == RPM_ROW => "q",
            ["rpmdb", "--importdb", "--root", dir] if dir.starts_with('/') => "importdb",
            _ => panic!("an argv that changed: {call:?}"),
        };
        assert!(
            !argv.contains(&"--root") || kind == "importdb",
            "a host pack passed --root: {call:?}"
        );
        seen.insert(kind);
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["eval", "exportdb", "importdb", "q", "qf", "whatprovides"],
        "{calls:#?}"
    );
}

// The warnings of `report`, without the one about the dpkg database that a Debian test host has beside the
// fake rpm one.
fn rpm_host_warnings(report: &serde_json::Value) -> Vec<&str> {
    let all = report["warnings"].as_array().unwrap().iter();
    all.map(|w| w.as_str().unwrap())
        .filter(|w| !w.contains(DPKG_BESIDE_RPM))
        .collect()
}

const DPKG_BESIDE_RPM: &str = "has a dpkg database beside the rpm one";

#[test]
fn an_rpm_without_exportdb_still_names_the_owners_for_the_default() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // rpm 4.11 (CentOS 7, Amazon Linux 2) answers every `rpm -qf`, and its `rpmdb` has no
    // `--exportdb`. PATH holds only these fakes, so no dpkg-query answers first.
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    std::fs::create_dir_all(&db).unwrap();
    let tools = fake_tools_dir(
        tmp.path(),
        &[
            (
                "rpm",
                r#"case "$*" in
  "--eval %{_dbpath}") echo "$FAKE_DB" ;;
  *"--whatprovides rpm") echo rpm ;;
  "-qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
  *) echo "package $* is not installed"; exit 1 ;;
esac"#,
            ),
            ("rpmdb", r#"echo "rpmdb: $1: unknown option" >&2; exit 1"#),
            ("syft", FAKE_SYFT),
        ],
    );
    let pack = |name: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--format", "json", "--sbom", "-o"])
            .arg(tmp.path().join(name))
            .args(["--sbom-file"])
            .arg(tmp.path().join(format!("{name}.json")))
            .args(extra)
            .arg(bin)
            .env("PATH", &tools)
            .env("FAKE_DB", &db)
            .output()
            .unwrap()
    };

    // The default `sbom` cannot get its records, so it goes without them, quietly, and the
    // report still names the owner.
    let out = pack("default", &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "the pack: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["packages"][0]["name"], "a", "report: {stdout}");
    assert!(rpm_host_warnings(&report).is_empty(), "report: {stdout}");

    // The text report has no `report`, and the retry without records keeps it quiet too.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--sbom", "-o"])
        .arg(tmp.path().join("text"))
        .args(["--sbom-file"])
        .arg(tmp.path().join("text.json"))
        .arg(bin)
        .env("PATH", &tools)
        .env("FAKE_DB", &db)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the text pack: {said}");
    assert!(!said.contains("package lookup failed"), "{said}");
    assert!(!said.contains("package records failed"), "{said}");

    // An `sbom` the user named still fails: an SBOM without the records was not asked for.
    let out = pack("named", &["--packages", "report,sbom"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a named sbom must fail here");
    assert!(stderr.contains("--exportdb"), "{stderr}");
    // rpmdb printed no header at all, so the hint names the old rpm.
    assert!(stderr.contains("rpm 4.11"), "{stderr}");
}

#[test]
fn the_default_sbom_retry_keeps_the_owners_rpm_already_named() {
    // TASK-450. On rpm 4.11 every `rpm -qf` and `rpm -q` answers, and then `rpmdb --exportdb`
    // fails. The default `sbom` goes without its records, and the owners of that one lookup
    // stand: rpm is not asked about any file or package a second time.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
        skip_required("no CA bundle at /etc/ssl/certs/ca-certificates.crt");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    fake_tools(tmp.path(), &[("syft", FAKE_SYFT)]);
    let pack = |name: &str| {
        let out = rpm
            .command()
            .args([
                "pack",
                "--no-build",
                "--format",
                "json",
                "--sbom",
                "--ca-certs",
            ])
            .arg("-o")
            .arg(tmp.path().join(name))
            .arg("--sbom-file")
            .arg(tmp.path().join(format!("{name}.json")))
            .arg(bin)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(report["packages"][0]["name"], "a", "{name}: {stdout}");
        assert!(rpm_host_warnings(&report).is_empty(), "{name}: {stdout}");
        let calls = rpm.calls();
        std::fs::write(&rpm.log, "").unwrap();
        // The owner questions: `rpm -qf -- <path>` and `rpm -q -- <package>`.
        let asked = |flag: &str| {
            let n = calls
                .iter()
                .filter(|c| c[1] == "rpm" && c[2] == flag && c.iter().any(|a| a == "--"))
                .count();
            assert!(n > 0, "{name}: no rpm {flag}: {calls:#?}");
            n
        };
        let exports = calls.iter().filter(|c| c[2] == "--exportdb").count();
        (asked("-qf"), asked("-q"), exports)
    };

    let (files, packages, exports) = pack("with");
    assert_eq!(exports, 1);
    rpm.without_exportdb();
    assert_eq!(
        pack("without"),
        (files, packages, 1),
        "one lookup, one export"
    );
}

// The table of causes is the largest part, and every part needs the same fake host and closures.
#[allow(clippy::too_many_lines)]
#[test]
fn the_default_sbom_warns_when_the_records_fail_for_another_cause() {
    // TASK-608. Only rpm 4.11 (no `--exportdb`) drops the records quietly. Any other cause
    // also turns the default `sbom` off, but says so: the SBOM and the scan see no packages.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let grype = r#"for a; do case "$a" in *=*) echo '{}' > "${a#*=}";; esac; done
echo '{"matches":[]}'"#;
    fake_tools(tmp.path(), &[("syft", FAKE_SYFT), ("grype", grype)]);
    // `readers` are the flags that read the records: `--sbom` and `--scan`.
    let pack = |name: &str, readers: &[&str], json: bool| {
        let mut cmd = rpm.command();
        cmd.args(["pack", "--no-build", "-o"])
            .arg(tmp.path().join(name));
        if json {
            cmd.args(["--format", "json"]);
        }
        if readers.contains(&"--sbom") {
            cmd.arg("--sbom-file")
                .arg(tmp.path().join(format!("{name}.json")));
        }
        let out = cmd.args(readers).arg(bin).output().unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let warning = |name: &str, readers: &[&str]| {
        let stdout = pack(name, readers, true);
        let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        // The owners stand, as on rpm 4.11.
        assert_eq!(report["packages"][0]["name"], "a", "{name}: {stdout}");
        let warnings = rpm_host_warnings(&report);
        assert_eq!(warnings.len(), 1, "{name}: {stdout}");
        warnings[0].to_string()
    };
    let said = "--packages: the package records failed, so the SBOM has no package records: ";

    for (n, (export, cause)) in [
        (
            r#"echo "not a header list at all""#,
            "rpmdb --exportdb did not print a header list",
        ),
        (
            r#"/bin/cat "$FAKE_HEADERS"; echo "rpmdb: the disk went away" >&2; exit 3"#,
            "rpmdb --exportdb failed (exit status: 3)",
        ),
        // No header, as on rpm 4.11, but rpmdb knows the option: these are no rpm 4.11.
        (
            r#"echo "rpmdb: the disk went away" >&2; exit 3"#,
            "failed (exit status: 3). Its messages: rpmdb: the disk went away",
        ),
        (
            r#"echo "error: cannot open Packages database in /var/lib/rpm" >&2; exit 1"#,
            "error: cannot open Packages database",
        ),
        // rpm 4.11's own words, but a kill by a signal: no rpm 4.11.
        (
            r#"echo "rpmdb: --exportdb: unknown option" >&2; kill -9 $$"#,
            "rpmdb --exportdb failed (signal: 9",
        ),
        // rpm 4.11's words with another exit code, or inside a longer line: no rpm 4.11.
        (
            r#"echo "rpmdb: --exportdb: unknown option" >&2; exit 2"#,
            "rpmdb --exportdb failed (exit status: 2)",
        ),
        (
            r#"echo "rpmdb: --exportdb: unknown option, it says" >&2; exit 1"#,
            "unknown option, it says",
        ),
        // "unknown option" about something else is no rpm 4.11 either.
        (
            r#"echo "error: cannot open Packages index using db5 - unknown option (22)" >&2; exit 1"#,
            "using db5 - unknown option (22)",
        ),
        // The output ends, but rpmdb does not exit: scratchsmith stops it after 5 s.
        (
            r#"/bin/cat "$FAKE_HEADERS"; exec >&-; while :; do /bin/sleep 0.1; done"#,
            "did not exit within 5 seconds",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        rpm.exportdb(export);
        let warning = warning(&format!("sbom{n}"), &["--sbom"]);
        assert!(warning.starts_with(said), "{export}: {warning}");
        assert!(warning.contains(cause), "{export}: {warning}");
        assert!(!warning.contains("rpm 4.11"), "{export}: {warning}");
        assert!(!warning.contains('\n'), "{export}: {warning}");
    }

    // Each reader that missed the packages is named, and only those.
    rpm.exportdb(r#"echo "error: cannot open Packages database in /var/lib/rpm" >&2; exit 1"#);
    let both = warning("both", &["--sbom", "--scan"]);
    assert!(
        both.starts_with(
            "--packages: the package records failed, so the SBOM has no package records, and \
             the scan did not see the packages: rpmdb --exportdb failed (exit status: 1)"
        ),
        "{both}"
    );
    let scan = warning("scan", &["--scan"]);
    assert!(
        scan.starts_with(
            "--packages: the package records failed, so the scan did not see the packages: \
             rpmdb --exportdb failed (exit status: 1)"
        ),
        "{scan}"
    );
    assert!(!scan.contains("SBOM"), "{scan}");

    // The text report: one warning line, with rpmdb's terminal escape escaped.
    rpm.exportdb(r"printf 'rpmdb: \033[2Jgone\n' >&2; exit 3");
    let text = pack("text", &["--sbom"], false);
    let lines = text.lines().filter(|l| l.starts_with("warning:"));
    let lines: Vec<&str> = lines.filter(|l| !l.contains(DPKG_BESIDE_RPM)).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].starts_with(&format!("warning: {said}")), "{text}");
    assert!(lines[0].contains(r"rpmdb: \u{1b}[2Jgone"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}

// A `--packages report` pack of `bin` with `extra` flags on the fake rpm host: its JSON report,
// or its stderr when it fails.
fn rpm_report(
    rpm: &common::FakeRpm,
    out: &std::path::Path,
    extra: &[&str],
    bin: &std::ffi::OsStr,
) -> Result<serde_json::Value, String> {
    let done = rpm
        .command()
        .args(["pack", "--no-build", "--format", "json", "-o"])
        .arg(out)
        .args(extra)
        .arg(bin)
        .output()
        .unwrap();
    if !done.status.success() {
        return Err(String::from_utf8_lossy(&done.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&done.stdout).unwrap())
}

#[test]
fn rpm_queries_run_side_by_side_one_path_each() {
    // TASK-450: one `rpm -qf` per bundled file, never a batch, with at most 8 at once. Each
    // call marks itself running, waits, and logs how many were running then.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let (running, peaks) = (tmp.path().join("running"), tmp.path().join("peaks"));
    std::fs::create_dir(&running).unwrap();
    // Twelve added files, so the pack asks about more files than the cap on any host.
    let mut extra = Vec::new();
    for n in 0..12 {
        let file = tmp.path().join(format!("extra{n}"));
        std::fs::write(&file, "x").unwrap();
        extra.push("--add-file".to_string());
        extra.push(format!("{}:/etc/extra{n}", file.display()));
    }
    rpm.answer(
        r#"  "-qf "*) : > "$FAKE_RUN/$$"; /bin/sleep 0.3; /bin/ls "$FAKE_RUN" | /usr/bin/wc -l >> "$FAKE_PEAKS"
    /bin/rm "$FAKE_RUN/$$"; printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;"#,
    );
    let done = rpm
        .command()
        .args([
            "pack",
            "--no-build",
            "--format",
            "json",
            "--packages",
            "report",
        ])
        .args(&extra)
        .arg("-o")
        .arg(tmp.path().join("out"))
        .arg(bin)
        .env("FAKE_RUN", &running)
        .env("FAKE_PEAKS", &peaks)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&done.stdout);
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let files = report["packages"][0]["files"].as_array().unwrap().len();
    let calls = rpm.calls();
    let asked: Vec<_> = calls.iter().filter(|c| c[2] == "-qf").collect();
    // One path after `--` in every call, and one call per credited file.
    assert!(
        asked.iter().all(|c| c.len() == 7 && c[5] == "--"),
        "{asked:#?}"
    );
    assert_eq!(asked.len(), files, "{asked:#?}");
    let peaks: Vec<usize> = std::fs::read_to_string(&peaks)
        .unwrap()
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect();
    let peak = peaks.iter().copied().max().unwrap();
    assert!(peak <= 8, "{peaks:?}");
    // Each call waits more than it works, so they overlap on one CPU too.
    assert!(
        asked.len() > 8,
        "too few calls to reach the cap: {}",
        asked.len()
    );
    assert!(peak > 1, "never side by side: {peaks:?}");
}

#[test]
fn a_path_that_forges_an_rpm_row_credits_no_package() {
    // TASK-450. rpm echoes an unowned path in its "not owned" line, on stdout. A path that
    // holds a line break and a tab-separated row would read as a row of package `evil`, so
    // the "no" answer's stdout must never be parsed.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let forged = tmp.path().join("x\nevil\t0\t6\t6\tx\tevil-6-6.src.rpm");
    std::fs::copy(bin, &forged).unwrap();
    // `rpm -qf` as rpm 6 answers a path no package owns: its line on stdout, and exit 1.
    rpm.answer(r#"  "-qf "*evil*) echo "file $5 is not owned by any package"; exit 1 ;;"#);
    let file = format!("{}:/forged", forged.display());
    let report = rpm_report(
        &rpm,
        &tmp.path().join("out"),
        &["--packages", "report", "--add-file", &file],
        bin.as_ref(),
    )
    .unwrap();
    // The fake did see the forged path: the test is not passing by never asking. The log is
    // read raw, since the path breaks its lines.
    let log = std::fs::read_to_string(&rpm.log).unwrap();
    assert!(log.contains("x\nevil\t0\t6"), "{log}");
    let names: Vec<_> = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a"], "{report}");
    assert!(!report["packages"][0]["files"]
        .to_string()
        .contains("forged"));
}

#[test]
fn a_database_rpm_cannot_open_fails_the_lookup_among_good_answers() {
    // TASK-450. rpm exits 1 both for "no owner" and for a database it cannot open. With the
    // queries side by side, the one that cannot open the database must still fail the lookup
    // with rpm's words, whether it is alone or among files rpm answered.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let broken = "error: cannot open Packages database in /var/lib/rpm";
    for (name, arms) in [
        (
            "one",
            format!(r#"  "-qf "*libc.so*) echo "{broken}" >&2; exit 1 ;;"#),
        ),
        (
            "all",
            format!(r#"  "-qf "*) echo "{broken}" >&2; exit 1 ;;"#),
        ),
    ] {
        rpm.answer(&arms);
        let report = rpm_report(
            &rpm,
            &tmp.path().join(name),
            &["--packages", "report"],
            bin.as_ref(),
        )
        .unwrap();
        assert_eq!(
            report["packages"],
            serde_json::Value::Null,
            "{name}: {report}"
        );
        assert_eq!(
            rpm_host_warnings(&report),
            [format!(
                "package lookup failed: rpm -qf failed (exit status: 1): {broken}"
            )],
            "{name}"
        );
        let err = rpm_report(
            &rpm,
            &tmp.path().join(format!("{name}-image")),
            &["--packages", "image"],
            bin.as_ref(),
        )
        .unwrap_err();
        assert!(
            err.contains("--packages image: the package lookup failed: rpm -qf failed")
                && err.contains(broken),
            "{name}: {err}"
        );
    }
}

#[test]
fn rpm_owners_of_shared_unowned_missing_and_repeated_files_are_as_before() {
    // TASK-450. A file with two owners credits both, an unowned file and a missing one credit
    // nobody, and one host file at two image paths is credited at both.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    for name in ["two", "none", "gone", "dup"] {
        std::fs::write(tmp.path().join(name), name).unwrap();
    }
    rpm.answer(
        r#"  "-qf "*/two) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\nb\t2\t3\t4\tx\tbsrc-3-4.src.rpm\n' ;;
  "-qf "*/none) echo "file $5 is not owned by any package"; exit 1 ;;
  "-qf "*/gone) echo "error: file $5: No such file or directory" >&2; exit 1 ;;"#,
    );
    let at = |name: &str, dst: &str| format!("{}:{dst}", tmp.path().join(name).display());
    let mut flags = vec!["--packages".to_string(), "report".to_string()];
    for (name, dst) in [
        ("two", "/x/two"),
        ("none", "/x/none"),
        ("gone", "/x/gone"),
        ("dup", "/x/dup1"),
        ("dup", "/x/dup2"),
    ] {
        flags.extend(["--add-file".to_string(), at(name, dst)]);
    }
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let report = rpm_report(&rpm, &tmp.path().join("out"), &flags, bin.as_ref()).unwrap();
    let packages = report["packages"].as_array().unwrap();
    assert_eq!(packages.len(), 2, "{report}");
    let files = |i: usize| -> Vec<&str> {
        let list = packages[i]["files"].as_array().unwrap();
        let ours = list.iter().map(|f| f.as_str().unwrap());
        ours.filter(|f| f.starts_with("/x/")).collect()
    };
    assert_eq!(packages[0]["name"], "a");
    assert_eq!(files(0), ["/x/dup1", "/x/dup2", "/x/two"]);
    assert_eq!(packages[1]["name"], "b");
    assert_eq!(packages[1]["version"], "2:3-4");
    assert_eq!(packages[1]["source"], "bsrc");
    assert_eq!(packages[1]["files"], serde_json::json!(["/x/two"]));
    assert!(rpm_host_warnings(&report).is_empty(), "{report}");
}

#[test]
fn a_default_text_pack_runs_no_package_lookup() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // Both package tools are scripts that write a line to a log and answer nothing, and PATH
    // holds nothing else. Any lookup, and even the probe for a database, leaves a line.
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("asked");
    let ask = "echo \"$0 $*\" >> \"$ASKED\"\nexit 1";
    let tools = fake_tools_dir(tmp.path(), &[("dpkg-query", ask), ("rpm", ask)]);
    let pack = |name: &str, extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "-o"])
            .arg(tmp.path().join(name))
            .args(extra)
            .arg(bin)
            .env("PATH", &tools)
            .env("ASKED", &log)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "pack {extra:?}: {stderr}");
    };

    // The text report prints no package list, so the default has no reader there.
    pack("text", &[]);
    assert!(
        !log.exists(),
        "a default text pack must not ask a package tool"
    );

    // The same pack with a reader for the list, and then with the outputs named, does ask.
    pack("json", &["--format", "json"]);
    assert!(
        log.exists(),
        "a JSON report carries the list, so it must ask"
    );
    std::fs::remove_file(&log).unwrap();
    pack("named", &["--packages", "report"]);
    assert!(log.exists(), "an explicit --packages report must still ask");
    std::fs::remove_file(&log).unwrap();

    // `sbom` with neither --sbom nor --scan has no reader, so it asks nothing and says so.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--packages", "sbom", "-o"])
        .arg(tmp.path().join("unread"))
        .arg(bin)
        .env("PATH", &tools)
        .env("ASKED", &log)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "an unread sbom output is not an error: {text}"
    );
    assert!(
        text.contains("neither --sbom nor --scan is on"),
        "an unread sbom output must warn: {text}"
    );
    assert!(
        !log.exists(),
        "an unread sbom output must not ask a package tool"
    );
}

#[test]
fn a_registry_command_with_a_broken_explicit_ca_store_fails_closed() {
    // SSL_CERT_FILE is the user's own choice of whom to trust. When it yields no roots, the
    // command must fail and name the variable. It must NOT widen trust to the bundled
    // Mozilla set, and it must not panic, which is how this failure first showed up:
    // oci-client's `Client::new` swallows the builder error and falls back to a default
    // client that panics on the same failure (101 dynamic, SIGSEGV from the musl build).
    //
    // Hermetic: the clients are built before any network call, so this needs no registry.
    // The fallback itself needs a host with no store and no variable, which a test cannot
    // fake here; tests/pack.rs runs it for real inside a packed scratch image.
    let tmp = tempfile::tempdir().unwrap();
    let empty_bundle = tmp.path().join("empty.pem");
    std::fs::write(&empty_bundle, "").unwrap();
    let empty_dir = tmp.path().join("certs");
    std::fs::create_dir(&empty_dir).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", "ghcr.io/x/y:1", "ghcr.io/x/y:1-amd64"])
        .env("SSL_CERT_FILE", &empty_bundle)
        .env("SSL_CERT_DIR", &empty_dir)
        .output()
        .expect("failed to run scratchsmith binary");

    let stderr = String::from_utf8_lossy(&out.stderr);
    // A signal death has no code at all, which is the shape of the original bug.
    let code = out.status.code().unwrap_or_else(|| {
        panic!("killed by a signal rather than exiting; stderr: {stderr}");
    });
    assert_eq!(code, 1, "expected a plain failure exit: {stderr}");
    assert!(!stderr.contains("panicked"), "must not panic: {stderr}");
    assert!(
        stderr.contains("building the registry client for ghcr.io")
            && stderr.contains("SSL_CERT_FILE is set"),
        "the error must name the cause and the fix: {stderr}"
    );
    assert!(
        !stderr.contains("warning: ") && !stderr.contains("Mozilla"),
        "an explicit store must never be widened: {stderr}"
    );
}

#[test]
fn a_registry_command_with_a_ca_store_does_not_mention_the_bundled_roots() {
    // The fallback is for a host with no store. Where the system store works, nothing about
    // whom scratchsmith trusts may change, and nothing is printed about it.
    //
    // The store is named explicitly, so the test does not depend on what the host has: a
    // host with no store, or with a broken SSL_CERT_FILE of its own, would print "bundled"
    // for reasons that have nothing to do with the code.
    let bundle = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
    if !bundle.exists() {
        skip_required("no CA bundle at /etc/ssl/certs/ca-certificates.crt");
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", "127.0.0.1:1/x/y:1", "127.0.0.1:1/x/y:1-amd64"])
        .env("SSL_CERT_FILE", bundle)
        .env_remove("SSL_CERT_DIR")
        .output()
        .expect("failed to run scratchsmith binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains("bundled"), "{stderr}");
}

// Kills and reaps a `--watch` child on every exit path. It never exits by itself, so a
// panic between spawn and kill would otherwise leave it polling a deleted tempdir forever.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn watch_packs_again_when_the_binary_changes() {
    let Some(fixture) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    std::fs::copy(fixture, &app).unwrap();
    let archive = tmp.path().join("img.tar");
    let stdout_path = tmp.path().join("stdout");
    let stderr_path = tmp.path().join("stderr");

    // Both streams go to files, not pipes: the child never exits by itself, and a file can
    // be read while it runs without a reader thread.
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args([
                "pack",
                "--oci-archive",
                archive.to_str().unwrap(),
                "--watch",
            ])
            .arg(&app)
            // Under Actions each stream has a filter of its own, so the "watching" line on stderr
            // can come before the report on stdout.
            .env_remove("GITHUB_ACTIONS")
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .expect("failed to run scratchsmith binary"),
    );
    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();

    // One "watching" line follows each pack attempt, pass or fail, so the count is the
    // number of attempts finished. Poll for it under a deadline.
    let wait_for_attempts = |n: usize| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while read(&stderr_path).matches("watching ").count() < n {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for attempt {n}; stderr so far: {}",
                read(&stderr_path)
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    // A report is printed only by a pack that succeeded.
    let reports = || read(&stdout_path).matches("wrote OCI archive").count();

    wait_for_attempts(1);
    assert_eq!(reports(), 1);
    // A rebuild: same bytes, new file, new mtime.
    let rebuilt = tmp.path().join("app.new");
    std::fs::copy(fixture, &rebuilt).unwrap();
    std::fs::rename(&rebuilt, &app).unwrap();
    wait_for_attempts(2);
    assert_eq!(
        reports(),
        2,
        "the second pack must succeed: {}",
        read(&stderr_path)
    );
    assert!(
        !read(&stderr_path).contains("error: "),
        "{}",
        read(&stderr_path)
    );

    // A broken build must be reported and must not end the watch.
    std::fs::write(&app, b"not an ELF").unwrap();
    wait_for_attempts(3);
    assert_eq!(reports(), 2, "a failed pack prints no report");
    assert!(
        read(&stderr_path).contains("error: "),
        "the failure is reported"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "a failed rebuild must not end the watch"
    );
}

#[test]
fn watch_reports_each_failed_write_of_its_report() {
    // TASK-668: one failed write muted every later report, and nothing said so while the watch
    // ran. Each round now tries again, and prints one line when its report is lost.
    let built = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(built.path()) else {
        skip_required("no program to pack");
        return;
    };
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let read_only = std::fs::File::open("/dev/null").unwrap();
    for (stdout, reason) in [
        (full, "No space left on device (os error 28)"),
        (read_only, "Bad file descriptor (os error 9)"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("app");
        std::fs::copy(&fixture, &app).unwrap();
        let stderr_path = tmp.path().join("stderr");
        let _child = KillOnDrop(
            Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--watch", "--oci-archive"])
                .args([&tmp.path().join("img.tar"), &app])
                .env_remove("GITHUB_ACTIONS")
                .stdout(stdout)
                .stderr(std::fs::File::create(&stderr_path).unwrap())
                .spawn()
                .unwrap(),
        );
        let line = format!("error: writing stdout failed: {reason}\n");
        // The "watching" line follows the round's error line.
        for round in 1..=2 {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            let stderr = loop {
                let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                if stderr.matches("press Ctrl-C to stop\n").count() >= round {
                    break stderr;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for round {round}; stderr so far: {stderr}"
                );
                std::thread::sleep(std::time::Duration::from_millis(100));
            };
            assert_eq!(stderr.matches(&line).count(), round, "{stderr}");
            let rebuilt = tmp.path().join("app.new");
            std::fs::copy(&fixture, &rebuilt).unwrap();
            std::fs::rename(&rebuilt, &app).unwrap();
        }
    }
}

#[test]
fn watch_in_actions_writes_each_exact_archive_then_its_report_to_redirected_stdout() {
    // TASK-654: in GitHub Actions an archive on stdout redirected to a file goes past the filter
    // unchanged, `##[` from the label included, and each round's report follows its archive.
    // A round's report is out long before the next archive, so this does not prove that
    // `raw_output` drains the filter first: the test stays green without that wait.
    let tmp = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let app = tmp.path().join("app");
    std::fs::copy(&fixture, &app).unwrap();
    let label = ["--label", "note=##[error]x"];
    let file = tmp.path().join("img.tar");
    let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .arg("pack")
        .args(label)
        .arg("--oci-archive")
        .args([&file, &app])
        .output()
        .unwrap();
    assert!(packed.status.success(), "{packed:?}");
    let archive = std::fs::read(&file).unwrap();

    let stdout_path = tmp.path().join("stdout");
    let stderr_path = tmp.path().join("stderr");
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("pack")
            .args(label)
            .args(["--oci-archive", "/dev/stdout", "--watch"])
            .arg(&app)
            .env("GITHUB_ACTIONS", "true")
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap(),
    );
    let reports = || {
        let out = std::fs::read(&stdout_path).unwrap_or_default();
        String::from_utf8_lossy(&out)
            .matches("wrote OCI archive")
            .count()
    };
    let wait_for_reports = |n: usize| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while reports() < n {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for report {n}; stderr so far: {}",
                std::fs::read_to_string(&stderr_path).unwrap_or_default()
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    wait_for_reports(1);
    // A failed round prints its error, and leaves nothing on stdout: no report comes between the
    // archives below but the first round's.
    std::fs::write(&app, b"not an ELF").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !std::fs::read_to_string(&stderr_path)
        .unwrap()
        .contains("error: ")
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the failed round printed no error"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // A rebuild: same bytes, new file, new mtime, so the same archive.
    let rebuilt = tmp.path().join("app.new");
    std::fs::copy(&fixture, &rebuilt).unwrap();
    std::fs::rename(&rebuilt, &app).unwrap();
    wait_for_reports(2);

    // Archive, report, archive, report: the report is text, and the second archive follows it.
    let out = std::fs::read(&stdout_path).unwrap();
    assert!(out.starts_with(&archive), "the first archive differs");
    let rest = &out[archive.len()..];
    let second = rest
        .windows(archive.len())
        .position(|w| w == archive.as_slice())
        .expect("the second archive is not on stdout whole");
    let report = std::str::from_utf8(&rest[..second]).expect("the first report is not text");
    assert_eq!(
        report.matches("wrote OCI archive /dev/stdout").count(),
        1,
        "{report}"
    );
    let last = std::str::from_utf8(&rest[second + archive.len()..]).unwrap();
    assert!(last.contains("wrote OCI archive /dev/stdout"), "{last}");
}

// TASK-659: outside GitHub Actions, `--oci-archive /dev/stdout > f.tar` opened the file again at
// offset 0, so the report on standard output then overwrote the start of the archive. A file
// opened for append (`>>`) lost what it held. Now the archive goes through standard output
// itself: what was there stays, then the archive, then the report.
#[test]
fn an_oci_archive_on_stdout_redirected_to_a_file_is_whole_outside_actions() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(fixture) = small_program(tmp.path()) else {
        return skip_required("no program to pack");
    };
    let fixture = fixture.as_path();
    let pack = |out: &std::path::Path, stdout: std::process::Stdio| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("pack")
            .arg("--oci-archive")
            .args([out, fixture])
            .env_remove("GITHUB_ACTIONS")
            .stdout(stdout)
            .output()
            .unwrap()
    };
    let file = tmp.path().join("img.tar");
    let packed = pack(&file, std::process::Stdio::null());
    assert!(packed.status.success(), "{packed:?}");
    let archive = std::fs::read(&file).unwrap();

    let redirected = tmp.path().join("redirected");
    // `>` and then `>>` over a file that holds "kept".
    for kept in [&b""[..], b"kept\n"] {
        std::fs::write(&redirected, kept).unwrap();
        let stdout = std::fs::OpenOptions::new()
            .append(!kept.is_empty())
            .write(true)
            .open(&redirected)
            .unwrap();
        let out = pack(std::path::Path::new("/dev/stdout"), stdout.into());
        assert!(out.status.success(), "{out:?}");
        let got = std::fs::read(&redirected).unwrap();
        let rest = got.strip_prefix(kept).expect("the file lost what it held");
        let report = rest
            .strip_prefix(archive.as_slice())
            .expect("the archive on stdout is not whole");
        let report = std::str::from_utf8(report).unwrap();
        assert!(report.contains("wrote OCI archive /dev/stdout"), "{report}");
    }

    // Other paths to standard output's file: a second descriptor for it, and a symbolic link.
    let alias = tmp.path().join("alias");
    std::os::unix::fs::symlink("/dev/stdout", &alias).unwrap();
    for out in [std::path::Path::new("/dev/fd/3"), &alias] {
        let run = Command::new("sh")
            .args([
                "-c",
                "exec \"$0\" pack --oci-archive \"$1\" \"$2\" > \"$3\" 3>&1",
            ])
            .arg(env!("CARGO_BIN_EXE_scratchsmith"))
            .args([out, fixture, &redirected])
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        assert!(run.status.success(), "{run:?}");
        let got = std::fs::read(&redirected).unwrap();
        let report = got
            .strip_prefix(archive.as_slice())
            .unwrap_or_else(|| panic!("the archive at {} is not whole", out.display()));
        let report = std::str::from_utf8(report).unwrap();
        assert!(report.contains("wrote OCI archive"), "{report}");
    }

    // Standard error usually carries text before the archive, here the `--verbose` lines. A path
    // to it is still opened again and truncated, as in 2.6.4, so the file holds only the archive.
    let stderr = std::fs::File::create(&redirected).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["--verbose", "pack", "--oci-archive", "/dev/stderr"])
        .arg(fixture)
        .env_remove("GITHUB_ACTIONS")
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let got = std::fs::read(&redirected).unwrap();
    assert!(got == archive, "the archive on stderr is not exact");

    // Standard output open only for reading (`1< file`) cannot carry the archive, so the path is
    // opened again for writing, as in 2.6.4. The report to it is lost, which fails the run
    // (TASK-668), but the archive is exact.
    std::fs::write(&redirected, b"").unwrap();
    let out = pack(
        std::path::Path::new("/dev/stdout"),
        std::fs::File::open(&redirected).unwrap().into(),
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "error: writing stdout failed: Bad file descriptor (os error 9)\n"
    );
    let got = std::fs::read(&redirected).unwrap();
    assert!(
        got == archive,
        "the archive on a read-only stdout is not exact"
    );
}

// TASK-671: a socket cannot be opened by its /dev path (ENXIO), so an archive to a stream that is
// one failed. Now it goes through the stream itself, as under GitHub Actions.
#[test]
fn an_oci_archive_on_a_stream_that_is_a_socket_is_whole() {
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::process::Stdio;
    let Some(fixture) = common::small_fixture() else {
        return common::skip_required("no /usr/bin/id to pack");
    };
    let tmp = tempfile::tempdir().unwrap();
    let pack = |out: &std::path::Path, stdout: Stdio, stderr: Stdio| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--oci-archive"])
            .args([out, fixture])
            .env_remove("GITHUB_ACTIONS")
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .unwrap()
    };
    let file = tmp.path().join("img.tar");
    let mut child = pack(&file, Stdio::null(), Stdio::null());
    assert!(child.wait().unwrap().success());
    let archive = std::fs::read(&file).unwrap();

    for name in ["/dev/stdout", "/dev/stderr"] {
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        // A pack that hangs fails the read, not the whole test run.
        ours.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        let theirs = Stdio::from(OwnedFd::from(theirs));
        let (stdout, stderr) = match name {
            "/dev/stdout" => (theirs, Stdio::null()),
            _ => (Stdio::null(), theirs),
        };
        let mut child = pack(std::path::Path::new(name), stdout, stderr);
        // Read to the end first: the archive does not fit in the socket's buffer.
        let mut got = Vec::new();
        ours.read_to_end(&mut got).unwrap();
        let shown = String::from_utf8_lossy(&got[..got.len().min(300)]);
        assert!(child.wait().unwrap().success(), "{name}: {shown}");
        // The report follows on standard output. Standard error can hold a warning first.
        let whole = match name {
            "/dev/stdout" => got.starts_with(&archive),
            _ => got.ends_with(&archive),
        };
        assert!(whole, "the archive on {name} is not whole: {shown}");
    }
}

#[test]
fn watch_refuses_the_sinks_and_formats_it_cannot_serve() {
    // clap owns the flag pairs, so those are usage errors.
    let out = run(&[
        "pack",
        "--watch",
        "--push",
        "localhost:5000/x:1",
        "/bin/true",
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&["pack", "--watch", "-n", "-o", "/tmp/x", "/bin/true"]);
    assert_eq!(out.status.code(), Some(2));

    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // `--format` has a default, so clap cannot own this pair; `select_sink` refuses it before
    // the first pack.
    let out = run(&["pack", "--watch", "--format", "json", bin]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("cannot be used with --format json"),
        "{stderr}"
    );

    // A `push` that arrives from the config is caught in `select_sink` too.
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(
        &cfg,
        format!("binary = \"{bin}\"\npush = \"localhost:5000/x:1\"\n"),
    )
    .unwrap();
    let out = run(&["pack", "--watch", "--config", cfg.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--watch cannot push"), "{stderr}");
}

#[test]
fn the_json_report_times_the_phases_that_ran() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let timings = |args: &[&str]| -> serde_json::Value {
        let out = run(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        report["timings"].clone()
    };

    // --no-build builds no image and asks for no SBOM, scan, smoke-run or signature, so
    // those phases are null. `null`, not 0: a skipped phase must not read as a fast one.
    let rootfs = tmp.path().join("rootfs");
    let t = timings(&[
        "pack",
        "--format",
        "json",
        "-n",
        "-o",
        rootfs.to_str().unwrap(),
        bin,
    ]);
    for ran in ["resolve_ms", "stage_ms", "total_ms"] {
        assert!(t[ran].is_u64(), "{ran} must be a number: {t}");
    }
    for skipped in ["sbom_ms", "scan_ms", "deliver_ms", "smoke_ms", "sign_ms"] {
        assert!(t[skipped].is_null(), "{skipped} did not run: {t}");
    }
    let sum = t["resolve_ms"].as_u64().unwrap() + t["stage_ms"].as_u64().unwrap();
    assert!(
        t["total_ms"].as_u64().unwrap() >= sum,
        "the phases cannot exceed the total: {t}"
    );

    // An image sink delivers, so that phase is timed.
    let archive = tmp.path().join("img.tar");
    let t = timings(&[
        "pack",
        "--format",
        "json",
        "--oci-archive",
        archive.to_str().unwrap(),
        bin,
    ]);
    assert!(
        t["deliver_ms"].is_u64(),
        "an archive write is a delivery: {t}"
    );

    // The text report is for people, and stays as it was.
    let out = run(&["pack", "--oci-archive", archive.to_str().unwrap(), bin]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!stdout.contains("_ms"), "{stdout}");
}

// True when this host can name package owners: a dpkg database and the tool that reads it.
fn dpkg_host() -> bool {
    std::path::Path::new("/var/lib/dpkg/status").exists() && common::tool_available("dpkg-query")
}

// A fake syft or grype that logs, to `$ASKED`, its name and whether the tree it was given
// holds package records at that moment. syft also writes an empty SBOM, grype finds nothing.
const FAKE_RECORD_READER: &str = r#"
if [ -n "$(ls -A "${1#dir:}/var/lib/dpkg/status.d" 2>/dev/null)" ]; then seen=records; else seen=bare; fi
echo "${0##*/} $seen" >> "$ASKED"
for a; do case "$a" in *=*) echo '{}' > "${a#*=}";; esac; done
[ "${0##*/}" = grype ] && echo '{"matches":[]}'
exit 0"#;

// Run `pack --no-build` with fake tools on PATH, and return (stdout, stdout and stderr, what
// the fakes logged). The pack must succeed. Report warnings go to stdout, notices to stderr.
fn pack_with_fakes(
    tmp: &std::path::Path,
    tools: &std::ffi::OsStr,
    name: &str,
    extra: &[&str],
) -> (String, String, String) {
    let log = tmp.join(format!("{name}.asked"));
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "-o"])
        .arg(tmp.join(name))
        // Keep any SBOM out of the working directory.
        .arg("--sbom-file")
        .arg(tmp.join(format!("{name}.sbom.json")))
        .args(extra)
        .arg(small_fixture().unwrap())
        .env("PATH", tools)
        .env("ASKED", &log)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{name} {extra:?}: {stderr}");
    let asked = std::fs::read_to_string(&log).unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let said = format!("{stdout}{stderr}");
    (stdout, said, asked)
}

#[test]
fn the_packages_default_records_the_report_and_feeds_sbom_and_scan() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    if !dpkg_host() {
        skip_required("no dpkg database on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[("syft", FAKE_RECORD_READER), ("grype", FAKE_RECORD_READER)],
    );
    let cfg = tmp.path().join("scratchsmith.toml");
    std::fs::write(&cfg, "packages = [\"report\"]\n").unwrap();
    let pack = |name: &str, extra: &[&str]| pack_with_fakes(tmp.path(), &tools, name, extra);

    // No --packages value: the report names the packages, and syft sees their records.
    let (stdout, said, asked) = pack("default", &["--format", "json", "--sbom"]);
    assert_eq!(asked, "syft records\n", "{said}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        report["packages"].as_array().is_some_and(|p| !p.is_empty()),
        "the default must record the report: {stdout}"
    );
    // The 1.x notice about this default is gone, and nothing else about --packages is said.
    assert!(!said.contains("--packages"), "{said}");
    // The records were in the tree for syft only: `image` was not asked for.
    assert!(!tmp.path().join("default/var/lib/dpkg").exists());
    // grype sees them too, with the text report as well.
    let (_, said, asked) = pack("scan", &["--scan"]);
    assert_eq!(asked, "grype records\n", "{said}");
    assert!(!said.contains("--packages"), "{said}");

    // `--packages report` keeps the 1.x result: syft and grype see a bare tree.
    let (_, _, asked) = pack("flag", &["--sbom", "--packages", "report"]);
    assert_eq!(asked, "syft bare\n");
    let (_, _, asked) = pack("flag-scan", &["--scan", "--packages", "report"]);
    assert_eq!(asked, "grype bare\n");
    let (_, _, asked) = pack("config", &["--sbom", "--config", cfg.to_str().unwrap()]);
    assert_eq!(asked, "syft bare\n");
}

// TASK-1215: syft reads the private folder that the pack stages in, and the SBOM names the program and
// the path of each file in the image.
#[test]
fn the_sbom_of_a_rootfs_names_the_program_and_no_directory_of_the_host() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let syft = r#"echo "$*" >> "$ASKED"
echo "$(readlink -f "${1#dir:}")/usr/bin/id" > "${3#*=}""#;
    let tools = fake_tools(tmp.path(), &[("syft", syft)]);
    let extra = ["--sbom", "--packages", "none"];
    let (_, said, asked) = pack_with_fakes(tmp.path(), &tools, "out", &extra);
    // The flag would win over the name that a user set for syft.
    assert!(!asked.contains("--source-name"), "{asked}{said}");
    let sbom = std::fs::read_to_string(tmp.path().join("out.sbom.json")).unwrap();
    assert_eq!(sbom, "/usr/bin/id\n");

    // A pipe gets the same names.
    let pipe = tmp.path().join("piped.sbom.json");
    assert!(Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    let reader = std::thread::spawn(move || std::fs::read_to_string(pipe).unwrap());
    pack_with_fakes(tmp.path(), &tools, "piped", &extra);
    assert_eq!(reader.join().unwrap(), "/usr/bin/id\n");
}

// The namespace of this stand-in names the private folder, in a form that no syft has today: with `$FLAG`
// set, only without the flag for the name.
#[test]
fn a_rootfs_pack_fails_on_an_sbom_that_names_the_private_folder() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let syft = r#"echo run >> "$ASKED"
folder=$(basename "$(dirname "${1#dir:}")")
case "$FLAG $*" in "set "*--source-name*) folder=none;; esac
echo "{\"spdxVersion\":\"x\",\"documentNamespace\":\"$folder\"}" > "${3#*=}""#;
    let tools = fake_tools(tmp.path(), &[("syft", syft)]);
    for (flag, deliver, code, runs, named) in [
        // The SBOM of an image was never checked.
        ("", &["--oci-archive=image.tar"][..], 0, 1, true),
        ("set", &["--no-build", "-o", "flagged"], 0, 2, false),
        ("", &["--no-build", "-o", "named"], 1, 2, true),
    ] {
        let asked = tmp.path().join("asked");
        let _ = std::fs::remove_file(&asked);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--sbom", "--sbom-file"])
            .arg("s.json")
            .args(deliver)
            .arg(bin)
            .current_dir(tmp.path())
            .env("PATH", &tools)
            .env("ASKED", &asked)
            .env("FLAG", flag)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{deliver:?}: {said}");
        let says = "error: the SBOM names the private directory of this pack";
        assert_eq!(said.contains(says), code == 1, "{deliver:?}: {said}");
        let asked = std::fs::read_to_string(&asked).unwrap();
        assert_eq!(asked.lines().count(), runs, "{deliver:?}");
        let sbom = std::fs::read_to_string(tmp.path().join("s.json")).unwrap();
        assert_eq!(sbom.contains(".tmp"), named, "{deliver:?}: {sbom}");
    }
}

// As through 2.11.0, an image pack does not need to read the file that syft wrote at a path of the user.
#[test]
fn an_sbom_file_that_cannot_be_read_back_does_not_fail_an_image_pack() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let syft = r#"printf '\377' > "${3#*=}""#;
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--oci-archive", "image.tar"])
        .args(["--sbom", "--sbom-file", "s.json"])
        .arg(bin)
        .current_dir(tmp.path())
        .env("PATH", fake_tools(tmp.path(), &[("syft", syft)]))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    let sbom = std::fs::read(tmp.path().join("s.json")).unwrap();
    assert_eq!(sbom, b"\xff");
}

// The name that the user set for syft stays the subject, and the program is it only without one.
#[allow(clippy::too_many_lines)] // One table of each setting, for each output and format.
#[test]
fn the_sbom_takes_the_subject_that_the_user_set_for_syft() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !common::syft_available() {
        skip_required("no syft to generate the SBOM");
        return;
    }
    // The path of the program is in the image, so no `.tmp` in that.
    let tmp = tempfile::Builder::new().prefix("sbom").tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    // The URL and the id of SPDX write its name in another way.
    let app = base.join("my app+é");
    std::fs::copy(bin, &app).unwrap();
    for (dir, text) in [
        ("none", ""),
        ("name", "source: {name: mine}\n"),
        ("version", "source: {version: v9}\n"),
    ] {
        std::fs::create_dir(base.join(dir)).unwrap();
        std::fs::write(base.join(dir).join(".syft.yaml"), text).unwrap();
    }
    let program = ("my app+é", "my%20app+%C3%A9", "my-app--");
    let mine = ("mine", "mine", "mine");
    let config = base.join("name/.syft.yaml").display().to_string();
    let folder = base.display().to_string();
    let (base, app) = (&base, &app);
    std::thread::scope(|scope| {
        for (case, home, var, value, subject, version) in [
            ("no setting", "none", "SYFT_CONFIG", "", program, None),
            ("home", "name", "SYFT_CONFIG", "", mine, None),
            ("named file", "none", "SYFT_CONFIG", &*config, mine, None),
            ("variable", "none", "SYFT_SOURCE_NAME", "mine", mine, None),
            ("version", "version", "SYFT_CONFIG", "", program, Some("v9")),
            (
                "base",
                "none",
                "SYFT_SOURCE_BASE_PATH",
                &*folder,
                program,
                None,
            ),
        ] {
            scope.spawn(move || {
                let work = &base.join(format!("work {case}"));
                std::fs::create_dir(work).unwrap();
                for deliver in ["--oci-archive=image.tar", "--no-build"] {
                    for format in ["cyclonedx-json", "spdx-json"] {
                        let case = format!("{case}, {deliver}, {format}");
                        let _ = std::fs::remove_dir_all(work.join("out"));
                        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                            .args(["pack", "--packages", "none", "--sbom", deliver])
                            .args(["--sbom-file", "s.json", "--sbom-format", format])
                            .args(["-o", "out"].iter().filter(|_| deliver == "--no-build"))
                            .arg(app)
                            .current_dir(work)
                            .env_remove("XDG_CONFIG_HOME")
                            .env_remove("XDG_CONFIG_DIRS")
                            .env("XDG_CACHE_HOME", base.join("none"))
                            .env("SYFT_CHECK_FOR_APP_UPDATE", "false")
                            .env("TMPDIR", base)
                            .env("HOME", base.join(home))
                            .env(var, value)
                            .output()
                            .unwrap();
                        let said = String::from_utf8_lossy(&out.stderr);
                        // With that setting, syft names the files from there, so with the private
                        // folder. `--no-build` refuses that, as 2.11.0 did. CycloneDX lists a file
                        // only for some programs, such as the `id` of Ubuntu 26.04.
                        let from_base = var == "SYFT_SOURCE_BASE_PATH";
                        let refusable = from_base && deliver == "--no-build";
                        if refusable && (format == "spdx-json" || !out.status.success()) {
                            assert_eq!(out.status.code(), Some(1), "{case}: {said}");
                            assert!(said.contains("names the private directory"), "{said}");
                            assert!(said.contains("(SYFT_SOURCE_BASE_PATH)"), "{said}");
                            continue;
                        }
                        assert_eq!(out.status.code(), Some(0), "{case}: {said}");
                        let text = std::fs::read_to_string(work.join("s.json")).unwrap();
                        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                        let (name, url, id) = subject;
                        let version = serde_json::json!(version);
                        if format == "cyclonedx-json" {
                            let root = &json["metadata"]["component"];
                            assert_eq!(root["name"], name, "{case}");
                            assert_eq!(root["version"], version, "{case}");
                        } else {
                            assert_eq!(json["name"], name, "{case}");
                            let space = json["documentNamespace"].as_str().unwrap();
                            let (space, uuid) = space.split_at(space.len() - 37);
                            assert!(uuid.starts_with('-'), "{case}: no UUID at the end");
                            assert_eq!(
                                space,
                                format!("https://anchore.com/syft/dir/{url}"),
                                "{case}"
                            );
                            let id = format!("SPDXRef-DocumentRoot-Directory-{id}");
                            let all = json["packages"].as_array().unwrap();
                            let root = all.iter().find(|package| package["SPDXID"] == *id);
                            let root = root.unwrap_or_else(|| panic!("{case}: no {id} in {text}"));
                            assert_eq!(root["name"], name, "{case}");
                            assert_eq!(root["versionInfo"], version, "{case}");
                            let all = json["relationships"].as_array().unwrap();
                            let named = all.iter().filter(|r| r["relatedSpdxElement"] == *id);
                            assert_eq!(named.count(), 1, "{case}");
                        }
                        if !from_base || refusable {
                            // syft shortens a long path in an id to `-...` and its end.
                            let text = text.replace("-...", "-");
                            assert!(!text.contains(".tmp"), "{case}: {text}");
                        }
                    }
                }
            });
        }
    });
}

// Flags for a link that `--symlinks` keeps, so syft and grype read the view. Its files are in `base`.
fn kept_link(base: &std::path::Path) -> Vec<String> {
    std::fs::write(base.join("plain"), "x").unwrap();
    std::os::unix::fs::symlink("/etc/plain", base.join("link")).unwrap();
    let mut flags = vec!["--symlinks=preserve".to_string()];
    for name in ["plain", "link"] {
        flags.push(format!("--add-file={}/{name}:/etc/{name}", base.display()));
    }
    flags
}

// For a stand-in tool. The path of the tree must be absolute, and a kept link has this value only in
// the view.
const IN_VIEW: &str = r#"case "$1" in dir:/*|/*) ;; *) echo "relative: $1" >&2; exit 9;; esac
[ ! -L "${1#dir:}/etc/link" ] || [ "$(readlink "${1#dir:}/etc/link")" = plain ] ||
    { echo "no view: $1" >&2; exit 9; }"#;

// TASK-858: a project can hold a link named `sbom.json`. The user did not name that path, so the SBOM
// takes the place of the link. Any other entry gets the SBOM in place. A path that the user names is
// followed.
#[allow(clippy::too_many_lines)] // One table of each entry, for each kind of output.
#[test]
fn the_default_sbom_replaces_only_a_link_and_a_named_one_follows_it() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let tools = fake_tools(base, &[("syft", &format!("{IN_VIEW}\n{FAKE_SYFT}"))]);
    let kept = kept_link(base);
    let sinks = [
        ("rootfs", &["-n", "-o", "out"][..], "."),
        ("archive", &["--oci-archive", "out.tar"], "."),
        ("in-place", &["-n", "-o", "out"], "missing"),
        // The default path is in the output directory then.
        ("inside", &["-n", "-o", "."], ".."),
    ];
    let views = [("", &[][..]), ("view-", &kept)];
    for ((sink, deliver, tmpdir), (view, links)) in sinks
        .iter()
        .flat_map(|sink| views.map(|view| (*sink, view)))
    {
        for kind in ["live", "dangling", "file", "hard", "pipe"] {
            let dir = base.join(format!("{view}{sink}-{kind}"));
            let mut kinds = vec![("default", &[][..], false)];
            if ["live", "dangling", "pipe"].contains(&kind) {
                kinds.push(("named", &["--sbom-file", "sbom.json"], true));
            }
            if sink == "inside" {
                // The directory must be empty, so there is nothing to replace.
                kinds.truncate(1);
            }
            for (case, flags, follows) in kinds {
                let case = format!("{view}{sink}, {kind}, {case}");
                let work = dir.join(if follows { "named" } else { "default" });
                std::fs::create_dir_all(&work).unwrap();
                // In place, syft writes beside the SBOM only where no other user can rename.
                let mode = if kind == "live" { 0o777 } else { 0o755 };
                for dir in [&dir, &work] {
                    let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
                    std::fs::set_permissions(dir, mode).unwrap();
                }
                let (sbom, target) = (work.join("sbom.json"), dir.join("target"));
                let _ = std::fs::remove_file(&target);
                if kind != "dangling" {
                    std::fs::write(&target, "mine").unwrap();
                }
                let mut reader = None;
                match kind {
                    _ if sink == "inside" => {}
                    "file" => {
                        std::fs::write(&sbom, "longer than the SBOM").unwrap();
                        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o604);
                        std::fs::set_permissions(&sbom, mode).unwrap();
                    }
                    "hard" => std::fs::hard_link(&target, &sbom).unwrap(),
                    "pipe" => {
                        let fifo = Command::new("mkfifo").arg(&sbom).status();
                        assert!(fifo.unwrap().success());
                        let pipe = sbom.clone();
                        let read = move || std::fs::read_to_string(pipe).unwrap();
                        reader = Some(std::thread::spawn(read));
                    }
                    _ => std::os::unix::fs::symlink("../target", &sbom).unwrap(),
                }
                let out = Command::new("sh")
                    .args(["-c", r#"umask 027; exec "$0" "$@""#])
                    .args([env!("CARGO_BIN_EXE_scratchsmith"), "pack", "--sbom"])
                    .args(["--packages", "none"])
                    .args(deliver)
                    .args(links)
                    .args(flags)
                    .arg(bin)
                    .current_dir(&work)
                    .env("PATH", &tools)
                    .env("TMPDIR", work.join(tmpdir))
                    .output()
                    .unwrap();
                let said = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(0), "{case}: {said}");
                let hidden = |at: &std::path::Path| {
                    let mut names = std::fs::read_dir(at).unwrap().flatten();
                    names.any(|e| e.file_name().as_encoded_bytes().starts_with(b"."))
                };
                assert!(!hidden(&work), "{case}: a temporary file is left");
                let link = ["live", "dangling"].contains(&kind) && sink != "inside";
                // In the report.
                let report = String::from_utf8_lossy(&out.stdout);
                let warned = report
                    .matches("name the path: --sbom-file sbom.json")
                    .count();
                assert_eq!(warned, usize::from(link && !follows), "{case}: {report}");
                let is_link = sbom.is_symlink();
                assert_eq!(is_link, link && follows, "{case}");
                if let Some(reader) = reader {
                    assert_eq!(reader.join().unwrap(), "{}\n", "{case}");
                    assert!(!sbom.metadata().unwrap().is_file(), "{case}");
                    continue;
                }
                assert_eq!(std::fs::read_to_string(&sbom).unwrap(), "{}\n", "{case}");
                let written = follows || (kind == "hard" && sink != "inside");
                let want = if written {
                    Some("{}\n")
                } else {
                    (kind != "dangling").then_some("mine")
                };
                let target = std::fs::read_to_string(&target).ok();
                assert_eq!(target.as_deref(), want, "{case}");
                if !written {
                    let meta = sbom.symlink_metadata().unwrap();
                    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
                    let kept = kind == "file" && sink != "inside";
                    assert_eq!(mode & 0o777, if kept { 0o604 } else { 0o640 }, "{case}");
                }
            }
        }
    }
}

// The entry at the default path is written in place, so its directory needs to take no new file, and
// it can be a mount of its own. With no temporary directory at all, syft writes to memory. A link that
// cannot be replaced fails the pack.
#[test]
fn the_default_sbom_goes_into_a_mount_in_a_read_only_directory() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // Not below `/tmp`, which the script covers.
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = tmp.path();
    let tools = fake_tools(base, &[("syft", &format!("{IN_VIEW}\n{FAKE_SYFT}"))]);
    let kept = kept_link(base);
    for dir in ["work", "linked", "t"] {
        std::fs::create_dir(base.join(dir)).unwrap();
    }
    std::os::unix::fs::symlink("../real", base.join("linked/sbom.json")).unwrap();
    std::fs::write(base.join("work/sbom.json"), "").unwrap();
    let mounted = |script: &str, args: [&str; 2], links: &[String]| {
        let mounts =
            "for d in /tmp /var/tmp /dev/shm; do mount -t tmpfs -o ro tmpfs $d || exit 9; done
for d in work linked; do mount --bind $d $d && mount -o remount,bind,ro $d || exit 9; done
mount --bind real work/sbom.json &&
cd work && ! touch new 2> /dev/null || exit 9";
        std::fs::write(base.join("real"), "longer than the SBOM").unwrap();
        Command::new("unshare")
            .args(["-rm", "sh", "-c", &format!("{mounts}\n{script}")])
            .args([env!("CARGO_BIN_EXE_scratchsmith"), bin])
            .args(args)
            .args(links)
            .current_dir(base)
            .env("PATH", &tools)
            .output()
    };
    if !mounted("true", ["", ""], &[]).is_ok_and(|out| out.status.success()) {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    }
    let pack = r#"bin=$1 to=$2 TMPDIR=$3; export TMPDIR; shift 3
exec "$0" pack --sbom --packages none $to "$@" "$bin""#;
    for args in [
        ["-n -o ../rootfs", "../t"],
        ["-n -o ../in-place", "missing"],
        ["--oci-archive ../a.tar", "../t"],
    ] {
        for links in [&[][..], &kept] {
            // In the namespace, `/` is of an unknown user, so no view goes into the output directory.
            if args[1] == "missing" && !links.is_empty() {
                continue;
            }
            let _ = std::fs::remove_dir_all(base.join("rootfs"));
            let out = mounted(pack, args, links).unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(0), "{args:?} {links:?}: {said}");
            let sbom = std::fs::read_to_string(base.join("real")).unwrap();
            assert_eq!(sbom, "{}\n", "{args:?} {links:?}: {said}");
        }
    }
    let linked = format!("cd ../linked; {pack}");
    let out = mounted(&linked, ["-n -o ../refused", "../t"], &kept).unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("pass --sbom-file sbom.json"), "{said}");
    let kept = std::fs::read_to_string(base.join("real")).unwrap();
    assert_eq!(kept, "longer than the SBOM", "{said}");
}

// TASK-396: an SBOM that the user puts in the rootfs, by any spelling, lands beside the staged files.
#[test]
fn an_sbom_can_go_into_a_directory_of_the_rootfs() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for spelling in [
        "out/etc",
        "dir/etc",
        "home/out/etc",
        "$PWD/out/etc",
        "real/../out/usr/../etc",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let tools = fake_tools(tmp.path(), &[("syft", FAKE_SYFT)]);
        std::fs::create_dir(tmp.path().join("out")).unwrap();
        std::fs::create_dir(tmp.path().join("real")).unwrap();
        std::os::unix::fs::symlink("out", tmp.path().join("dir")).unwrap();
        std::os::unix::fs::symlink(".", tmp.path().join("home")).unwrap();
        let home = tmp.path().join("home").display().to_string();
        let sbom = format!("{}/sbom.json", spelling.replace("$PWD", &home));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(tmp.path())
            .args(["pack", "--no-build", "-o", "out", "--packages", "none"])
            .args(["--sbom", "--sbom-file", &sbom])
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{spelling}: {said}");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains(&format!("sbom: {sbom}")), "{said}");
        for file in ["passwd", "sbom.json"] {
            let file = tmp.path().join("out/etc").join(file);
            assert!(file.is_file(), "{spelling}: {}", file.display());
        }
    }
}

// It keeps the mode that syft gives its file from the umask, as when syft wrote in DIR itself.
#[test]
fn an_sbom_in_the_rootfs_has_its_mode_from_the_umask() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(tmp.path(), &[("syft", FAKE_SYFT)]);
    let out = Command::new("sh")
        .current_dir(tmp.path())
        .args(["-c", r#"umask 077; exec "$@""#, "sh"])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "-o", "out", "--packages", "none"])
        .args(["--sbom", "--sbom-file", "out/etc/sbom.json", bin])
        .env("PATH", &tools)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sbom = std::fs::metadata(tmp.path().join("out/etc/sbom.json")).unwrap();
    assert_eq!(sbom.permissions().mode() & 0o777, 0o600);

    // syft makes the directories of its file for no other group to write in.
    let out = Command::new("sh")
        .current_dir(tmp.path())
        .args(["-c", r#"umask 002; exec "$@""#, "sh"])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "-o", "wide", "--packages", "none"])
        .args(["--sbom", "--sbom-file", "wide/etc/a/b/sbom.json", bin])
        .env("PATH", &tools)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    for (dir, mode) in [("etc", 0o775), ("etc/a", 0o755), ("etc/a/b", 0o755)] {
        let meta = std::fs::metadata(tmp.path().join("wide").join(dir)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, mode, "{dir}");
    }
}

// decision-150: with no usable temporary directory, the pack stages in the output directory, as
// through 2.6.5, and warns.
#[test]
fn an_unusable_tmpdir_stages_in_the_output_directory_with_a_warning() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // root writes through any mode, so the directory below would not stop it.
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        skip_required("root ignores directory permissions");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let chmod = |dir: &std::path::Path, mode| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    chmod(base, 0o700);
    let syft = format!("echo \"$*\" >> \"$ASKED\"\n{FAKE_SYFT}");
    let tools = fake_tools(base, &[("syft", &syft)]);
    let pack = |name: &str, mode: u32, tmpdir: &str| {
        let out = base.join(name);
        std::fs::create_dir(&out).unwrap();
        chmod(&out, mode);
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--strip", "--packages", "none", "-o"])
            .arg(&out)
            .args(["--sbom", "--sbom-file"])
            .arg(base.join(format!("{name}.json")))
            .arg(bin)
            .env("PATH", &tools)
            .env("TMPDIR", base.join(tmpdir))
            .env("ASKED", base.join(format!("{name}.asked")))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stderr).into_owned();
        assert!(run.status.success(), "{name}: {said}");
        let asked = std::fs::read_to_string(base.join(format!("{name}.asked"))).unwrap();
        let in_place = asked.starts_with(&format!("dir:{} ", out.display()));
        let mut tree: Vec<_> = walkdir::WalkDir::new(&out)
            .min_depth(1)
            .into_iter()
            .map(|entry| {
                let entry = entry.unwrap();
                let bytes = std::fs::read(entry.path()).unwrap_or_default();
                let mode = std::fs::symlink_metadata(entry.path()).unwrap().mode();
                (
                    entry.path().strip_prefix(&out).unwrap().to_path_buf(),
                    mode,
                    bytes,
                )
            })
            .collect();
        tree.sort();
        (said, in_place, tree)
    };
    std::fs::create_dir(base.join("usable")).unwrap();
    std::fs::create_dir(base.join("read-only")).unwrap();
    chmod(&base.join("read-only"), 0o555);

    let (said, in_place, want) = pack("copied", 0o755, "usable");
    assert!(!in_place && !said.contains("TMPDIR"), "{said}");
    for (name, mode, tmpdir, shared) in [
        ("a", 0o755, "missing", false),
        ("b", 0o755, "read-only", false),
        ("c", 0o777, "missing", true),
    ] {
        let (said, in_place, tree) = pack(name, mode, tmpdir);
        assert!(in_place, "{name}: {said}");
        assert!(tree == want, "{name}: another tree");
        let warning = format!("private directory in {}", base.join(tmpdir).display());
        assert_eq!(said.matches(&warning).count(), 1, "{name}: {said}");
        assert!(said.contains("Set TMPDIR to"), "{name}: {said}");
        assert_eq!(
            said.contains("deprecated, and 3.0 will refuse it"),
            shared,
            "{name}: {said}"
        );
    }
}

// The program is staged at its real path, which is not `/usr/bin/id` where that is a link.
fn staged_at(bin: &str) -> std::path::PathBuf {
    let real = std::fs::canonicalize(bin).unwrap();
    real.strip_prefix("/").unwrap().to_path_buf()
}

// `$TMPDIR` is a private directory in the output directory otherwise, which the pack would then
// report as an entry that it did not stage.
#[test]
fn an_output_directory_that_is_the_tmpdir_is_staged_in_place() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::os::unix::fs::symlink("out", base.join("link")).unwrap();
    let path = fake_tools(base, &[("syft", FAKE_SYFT)]);
    // Without `exists`, the pack makes the directory.
    for (tmpdir, output, exists) in [
        ("out", "out", true),
        ("out", "out", false),
        ("out/.", "out", true),
        ("link", "out", true),
        ("out", "link", true),
        ("", ".", true),
    ] {
        let out = base.join("out");
        if exists {
            std::fs::create_dir(&out).unwrap();
        }
        let tmpdir_path = if tmpdir.is_empty() {
            String::new()
        } else {
            base.join(tmpdir).display().to_string()
        };
        let run = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sbom", "-o", output])
            .args(["--sbom-file", &base.join("s.json").display().to_string()])
            .arg(bin)
            .current_dir(if output == "." { &out } else { base })
            .env("TMPDIR", tmpdir_path)
            .env("PATH", &path)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stderr);
        let case = format!("TMPDIR={tmpdir} -o {output}: {said}");
        assert_eq!(run.status.code(), Some(0), "{case}");
        assert!(said.contains("(it is the output directory)"), "{case}");
        assert!(said.contains("Set TMPDIR to another"), "{case}");
        assert!(!said.contains("directory in  ("), "{case}");
        assert!(out.join(staged_at(bin)).exists(), "{case}");
        let names = std::fs::read_dir(&out).unwrap().flatten();
        let mut hidden = names.filter(|e| e.file_name().as_encoded_bytes().starts_with(b"."));
        assert!(hidden.next().is_none(), "{case}");
        std::fs::remove_dir_all(&out).unwrap();
    }
}

// The reservation for the tools is larger than any file that the pack writes.
#[test]
fn a_file_size_limit_does_not_end_a_pack_that_stays_below_it() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // Not in `/tmp`: a tmpfs gets no reservation.
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let tools = tempfile::tempdir().unwrap();
    let out = Command::new("sh")
        // 16 MiB, in blocks of 512 bytes: more than `id`, and less than the reservation.
        .args(["-c", r#"ulimit -f 32768; exec "$0" "$@""#])
        .args([env!("CARGO_BIN_EXE_scratchsmith"), "pack", "-n", "-o"])
        .args(["out", "--packages", "none", "--sbom", "--sbom-file"])
        .args(["sbom.json", bin])
        .current_dir(tmp.path())
        .env("TMPDIR", tmp.path())
        .env("PATH", fake_tools(tools.path(), &[("syft", FAKE_SYFT)]))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        (out.status.code(), &*said),
        (Some(0), ""),
        "{:?}",
        out.status
    );
}

// decision-150: the same when the temporary directory has room for a part of the rootfs only.
#[test]
fn a_full_tmpdir_stages_in_the_output_directory_with_a_warning() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("big"), vec![1; 3 << 20]).unwrap();
    let pack = r#""$0" pack -n -o out --packages none --add-file big:/opt/big "$1" && ls -A small"#;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let Some(out) = with_small_tmpdir(tmp.path(), "2m", &path, pack, bin) else {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    };
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("Set TMPDIR to"), "{said}");
    assert_eq!(
        std::fs::metadata(tmp.path().join("out/opt/big"))
            .unwrap()
            .len(),
        3 << 20
    );
    // `ls` prints nothing after the report: the private tree is gone.
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.ends_with("staged to out\n"), "{report}");
}

// decision-150: syft, grype and rpmdb work in `$TMPDIR` too, so the pack looks for room before it
// runs them. If strip, upx, ldconfig, syft or grype fails there, the pack stages again in the output
// directory. It never does so after a gate, a missing tool or a time limit: there another user could
// hide a file from the second scan.
#[test]
fn a_pack_without_room_beside_the_private_tree_stages_in_the_output_directory() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let packed = |name: &str, size: &str, tools: &[(&str, &str)], flags: &str| {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let path = fake_tools(&dir, tools);
        let pack = format!(r#""$0" pack -n -o {flags} "$1""#);
        let out = with_small_tmpdir(&dir, size, &path, &pack, bin)?;
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        Some((out.status.code(), said, dir))
    };
    let Some((code, said, dir)) = packed("size", "64m", &[], "out --packages none") else {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    };
    assert_eq!(code, Some(0), "{said}");
    // The tree fits, in blocks of 4 KiB, but not a second copy of its libc.
    let tree = room_of(&dir.join("out"));
    let tight = format!("{}", tree + (256 << 10));
    let roomy = format!("{}", 6 * tree + (16 << 20));
    if Command::new("strip").arg("--version").output().is_ok() {
        let (code, said, dir) = packed("real", &tight, &[], "out --packages none --strip").unwrap();
        assert_eq!(code, Some(0), "{said}");
        assert!(said.contains("(strip failed on "), "{said}");
        assert!(dir.join("out").join(staged_at(bin)).exists());
    } else {
        skip_required("no strip on this host");
    }

    let sbom = "out --packages none --sbom --sbom-file sbom.json";
    let (code, said, _) = packed("syft", &tight, &[("syft", FAKE_SYFT)], sbom).unwrap();
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("too little room for the tools"), "{said}");
    // An rpm database is made in `$TMPDIR`, with or without an SBOM.
    if dpkg_host() {
        let (code, said, _) = packed("image", &tight, &[], "out --packages image").unwrap();
        assert_eq!(code, Some(0), "{said}");
        assert!(said.contains("too little room for the tools"), "{said}");
    }

    // The scan gate refuses the tree, and the private directory is full by then.
    let grype = r#"echo "$1" >> "${0%/*}/../calls"
cat /dev/zero > "$TMPDIR/../full" 2> /dev/null
echo '{"matches":[{"vulnerability":{"severity":"High"}}]}'"#;
    let gate = "out --packages none --scan --scan-fail-on high";
    let (code, said, dir) = packed("gate", &roomy, &[("grype", grype)], gate).unwrap();
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("vulnerability scan failed"), "{said}");
    assert!(!said.contains("TMPDIR"), "{said}");
    let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
    assert_eq!(calls.lines().count(), 1, "{calls}");

    // One file system with room for the tree once.
    let one = "small/out --packages none";
    let (code, said, _) = packed("one", &tight, &[], one).unwrap();
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("cannot copy the rootfs into small/out"),
        "{said}"
    );

    // The copy is there before a cache takes the room, so syft fails to write it, and not the pack.
    let greedy = format!("mkdir -p $HOME/c; cat /dev/zero > $HOME/c/x 2> /dev/null\n{FAKE_SYFT}");
    let dir = tmp.path().join("greedy");
    std::fs::create_dir_all(dir.join("t")).unwrap();
    let path = fake_tools(&dir, &[("syft", &greedy)]);
    let pack = r#"TMPDIR=$PWD/t HOME=$PWD/small/out/etc "$0" pack -n -o small/out \
        --packages none --sbom --sbom-file sbom.json "$1" && test -s "small/out$(readlink -f "$1")""#;
    let out = with_small_tmpdir(&dir, &tight, &path, pack, bin).unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("did not stage small/out/etc/c,"), "{said}");

    // No room for the SBOM in the private tree, after the copy. The pack clears the copy, because
    // a stage in place takes its link for a second file of the user.
    std::os::unix::fs::symlink("usr", tmp.path().join("lnk")).unwrap();
    let link = format!(
        "--add-file {}/lnk:/lnk --symlinks preserve",
        tmp.path().display()
    );
    let full = format!(
        r#"{FAKE_SYFT}
case "$*" in */small/*) cat /dev/zero > "$TMPDIR/../full" 2> /dev/null || :;; esac"#
    );
    let flags = format!("out --packages none --sbom --sbom-file out/sbom.json {link}");
    let (code, said, dir) = packed("cleared", &roomy, &[("syft", &full)], &flags).unwrap();
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("stages it in out itself"), "{said}");
    assert!(!said.contains("too little room"), "{said}");
    assert!(dir.join("out/sbom.json").exists());
    assert!(dir.join("out/lnk").is_symlink());

    // Each hint names enough room.
    let twice = (
        "room for twice the rootfs, with the rootfs at its size before --strip or --upx",
        2 * tree,
    );
    let six = (
        "room for six times the rootfs and 16 MiB, with the rootfs at its size before --strip or --upx",
        6 * tree + (16 << 20),
    );
    let half = tree / 2;
    let other = "out --packages none";
    let sbom = "--packages none --sbom --sbom-file sbom.json";
    let syft = [("syft", FAKE_SYFT)];
    for (name, size, flags, (hint, room), followed) in [
        ("full", half, other, twice, other),
        (
            "strip",
            tree,
            "out --packages none --strip",
            twice,
            "out --packages none --strip",
        ),
        ("copy", tree, one, twice, one),
        ("copy-other", tree, one, twice, other),
        (
            "tools",
            4 * tree,
            &*format!("out {sbom}"),
            six,
            &*format!("out {sbom}"),
        ),
        // Enough for the tools, but not beside the copy.
        (
            "one-tools",
            5 * tree + (16 << 20),
            &*format!("small/out {sbom}"),
            six,
            &*format!("small/out {sbom}"),
        ),
        (
            "full-tools",
            half,
            &*format!("out {sbom}"),
            six,
            &*format!("out {sbom}"),
        ),
        (
            "copy-tools",
            half,
            &*format!("out {sbom}"),
            six,
            &*format!("small/out {sbom}"),
        ),
    ] {
        let size = (size + (256 << 10)).to_string();
        let (code, said, _) = packed(&format!("{name}-warned"), &size, &syft, flags).unwrap();
        assert_eq!(code, Some(0), "{name}: {said}");
        assert!(said.contains(hint), "{name}: {said}");
        let room = room.to_string();
        let (code, said, _) = packed(&format!("{name}-followed"), &room, &syft, followed).unwrap();
        assert_eq!((code, &*said), (Some(0), ""), "{name}");
    }
}

// syft and grype in one: writes the output that `-o` asks for, and with `-vvv` a trace log. The tool
// `$LOST` left out a jar, with `$WHY` in its log. Go tidies the path there, as `realpath -ms` does.
// `$UPDATE` is the error of an update of the database.
const FAKE_TRACER: &str = r#"case "$*" in *-vvv) ;; *) exit 9;; esac
echo '[0000] DEBUG config:
  token: hunter2' >&2
echo "[0000] TRACE parsing file contents path=/app/x: no space left on device.jar" >&2
[ -z "$UPDATE" ] || echo "[0000]  WARN error updating db error=unable to update vulnerability \
database: unable to download db: write $(realpath -ms "$TMPDIR")/getter4000997494/archive: $UPDATE" >&2
case "$LOST" in *"${0##*/}"*)
  echo "[0000] TRACE cataloger returned errors error=unable to copy archive: write $(realpath -ms "$TMPDIR")/syft-1/a
b.jar: $WHY location=/app/a" >&2;; esac
for a; do case "$a" in *=*) echo '{}' > "${a#*=}";; esac; done
[ "${0##*/}" = grype ] && echo '{"matches":[]}'
exit 0"#;

// TASK-781, decision-155: syft and grype exit 0 after they left out an archive that they could not
// unpack. Only grype decides the gate.
#[test]
fn an_archive_that_grype_left_out_fails_the_scan_gate_and_warns_without_one() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let tools = fake_tools(&base, &[("syft", FAKE_TRACER), ("grype", FAKE_TRACER)]);
    std::fs::create_dir(base.join("t")).unwrap();
    let sbom = &["--sbom"][..];
    let scan = &["--scan"][..];
    let gate = &["--scan-fail-on", "high"][..];
    let both = &["--sbom", "--scan-fail-on", "high"][..];
    let mut run = 0;
    let full = "no space left on device";
    let more = ". Set TMPDIR to a writable directory with more room";
    let tidy = base.join("t");
    let untidy = base.join("./t//.");
    for (deliver, github, tmpdir) in [
        ("--output", "false", &tidy),
        ("--oci-archive", "true", &untidy),
    ] {
        for (flags, lost, why, code, hint) in [
            (sbom, "", full, 0, ""),
            (gate, "", full, 0, ""),
            (sbom, "syft", full, 0, more),
            (scan, "grype", full, 0, more),
            (scan, "grype", "file too large", 0, ""),
            (gate, "grype", full, 1, more),
            (gate, "grype", "too many open files", 1, ""),
            (gate, "grype", "cannot allocate memory", 1, ""),
            (scan, "grype", "cannot allocate memory", 0, ""),
            (both, "syft", "cannot allocate memory", 0, ""),
            (both, "syft", full, 0, more),
            (both, "syft grype", full, 1, more),
        ] {
            run += 1;
            let out = base.join(format!("out-{run}"));
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "--packages", "none", "--format", "json", deliver]);
            pack.arg(&out);
            if deliver == "--output" {
                pack.arg("--no-build");
            }
            let ran = pack
                .args(["--sbom-file", base.join("sbom.json").to_str().unwrap()])
                .args(flags)
                .arg(&bin)
                .env("PATH", &tools)
                .env("LOST", lost)
                .env("WHY", why)
                .env("GITHUB_ACTIONS", github)
                .env("TMPDIR", tmpdir)
                .output()
                .unwrap();
            let case = format!("{deliver} {flags:?}, lost by {lost:?}: {why}");
            let stderr = String::from_utf8_lossy(&ran.stderr);
            let stdout = String::from_utf8_lossy(&ran.stdout);
            assert_eq!(ran.status.code(), Some(code), "{case}: {stderr}");
            assert!(!format!("{stderr}{stdout}").contains("hunter2"), "{case}");
            let said = |tool: &str| {
                let what = if tool == "syft" { "SBOM" } else { "scan" };
                format!(
                    "{tool} could not unpack an archive or copy a file of the image in {} ({why}), \
                     so the {what} does not cover all files{hint}",
                    tmpdir.display()
                )
            };
            if code == 1 {
                let error = format!("--scan-fail-on cannot pass this pack: {}", said("grype"));
                assert!(stderr.contains(&error), "{case}: {stderr}");
                assert!(deliver == "--output" || !out.exists(), "{case}");
                continue;
            }
            assert_eq!(stderr, "", "{case}");
            let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            let warnings = report["warnings"].as_array().unwrap();
            let about = warnings.iter().filter_map(|w| w.as_str());
            let about: Vec<_> = about.filter(|w| w.contains("could not unpack")).collect();
            let want: Vec<_> = lost.split_whitespace().map(said).collect();
            assert_eq!(about, want, "{case}");
        }
    }
    assert_eq!(std::fs::read_dir(base.join("t")).unwrap().count(), 0);
}

// TASK-781: grype writes the update of its database to `$TMPDIR` too, and can do without it.
#[test]
fn a_database_update_that_grype_cannot_write_never_fails_the_scan_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let tools = fake_tools(&base, &[("grype", FAKE_TRACER)]);
    let full = "no space left on device";
    let gate = "--scan-fail-on=high";
    let missing = base.join("missing//");
    let cases = [
        (gate, full, &base, "", 0),
        (gate, "read-only file system", &base, "", 0),
        (gate, "no such file or directory", &missing, "", 0),
        ("--scan", full, &base, "", 0),
        (gate, full, &base, "grype", 1),
    ];
    for (run, (flag, update, tmpdir, lost, code)) in cases.into_iter().enumerate() {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--format", "json"])
            .args([flag, bin, "-o"])
            .arg(base.join(format!("out-{run}")))
            .env("PATH", &tools)
            .env("UPDATE", update)
            .env("LOST", lost)
            .env("WHY", "file too large")
            .env("TMPDIR", tmpdir)
            .output()
            .unwrap();
        let case = format!("{flag}, {update}, lost by {lost:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
        if code == 1 {
            let error = "this pack: grype could not unpack an archive or copy a file";
            assert!(stderr.contains(error), "{case}: {stderr}");
            continue;
        }
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let warnings = report["warnings"].as_array().unwrap();
        let about = warnings.iter().filter_map(|w| w.as_str());
        let about: Vec<_> = about.filter(|w| w.contains("grype")).collect();
        let more = if update == full {
            " with more room"
        } else {
            ""
        };
        let want = format!(
            "grype could not write the update of its vulnerability database in {} ({update}), so \
             it can have used an older one. Set TMPDIR to a writable directory{more}",
            tmpdir.display()
        );
        assert_eq!(about, [want], "{case}");
    }
}

// Runs the fake above, but fails the first time with each form of the arguments, as a tool that cannot
// read `$TMPDIR` does. `$SAID` is its error, in a trace log whose other entries say "error" too.
const FAILS_ONCE: &str = r#"once=${0%/*}/failed-${1%%/*}; [ -e "$once" ] || { : > "$once"; echo "[0000]  WARN slow
[0000] DEBUG config:
  error: hunter2
[0000] TRACE cataloger returned errors error=hunter2$SAID
[0001] TRACE worker error=hunter2" >&2; exit 1; }"#;

// TASK-781: the second run of a tool, in the output directory, is watched too. The warning about it
// quotes one line of the first run, and none of its trace.
#[test]
fn an_archive_that_the_second_run_left_out_fails_the_scan_gate() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let grype = format!("{FAILS_ONCE}\n{FAKE_TRACER}");
    let error = "\n[0001] ERROR no luck";
    for (lost, error, quoted, code) in [
        ("grype", error, "[0001] ERROR no luck", 1),
        ("", error, "[0001] ERROR no luck", 0),
        ("grype", "", "[0000]  WARN slow", 1),
    ] {
        let dir = tmp.path().join(format!("{lost}-{}", error.len()));
        std::fs::create_dir(&dir).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "-o", "out", "--packages", "none"])
            .args(["--scan-fail-on", "high", bin])
            .current_dir(&dir)
            .env("PATH", fake_tools(&dir, &[("grype", &grype)]))
            .env("SAID", error)
            .env("LOST", lost)
            .env("WHY", "no space left on device")
            .env("TMPDIR", &dir)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{said}");
        let quoted = format!("(grype failed: {quoted}), so the pack");
        assert!(said.contains(&quoted), "{said}");
        for trace in ["hunter2", "TRACE", "DEBUG"] {
            assert!(!said.contains(trace), "{said}");
        }
        // The failure says nothing of the archives.
        assert!(
            !said.contains("copy files of the image in TMPDIR too"),
            "{said}"
        );
        let lost = said.contains("grype could not unpack an archive or copy a file");
        assert_eq!(lost, code == 1, "{said}");
    }
}

// decision-155: no folder for the tools in `$TMPDIR` fails the gate too, but only when grype had an
// archive to unpack. However `$TMPDIR` spells the path, the log of the tool is understood.
#[test]
fn an_unusable_tmpdir_fails_the_scan_gate_only_with_an_archive() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if rustix::process::geteuid().is_root() {
        skip_required("root can write in a read-only directory");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    // As syft 1.51 does it: a folder of its own in `$TMPDIR`, only for an archive.
    let grype = r#"[ "$ARCHIVE" ] && echo "[0000] TRACE error=failed to create root temp dir: $(
if [ -e "$TMPDIR" ]; then
  mkdir "$TMPDIR/syft-cataloger-1" 2> /dev/null || echo "mkdir $TMPDIR/syft-cataloger-1: $ARCHIVE"
else echo "stat $TMPDIR: $ARCHIVE"; fi) location=/app/a" >&2
echo '{"matches":[]}'"#;
    let tools = fake_tools(&base, &[("grype", grype)]);
    std::fs::create_dir(base.join("read-only")).unwrap();
    std::fs::write(base.join("file"), "").unwrap();
    std::os::unix::fs::symlink("read-only", base.join("link")).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o555);
    std::fs::set_permissions(base.join("read-only"), mode).unwrap();
    let absolute = base.join("missing");
    let mut run = 0;
    for (tmpdir, why) in [
        (absolute.to_str().unwrap(), "no such file or directory"),
        ("missing", "no such file or directory"),
        ("read-only", "permission denied"),
        ("./link/", "permission denied"),
        ("link", "read-only file system"),
        ("file", "not a directory"),
    ] {
        for (archive, flag, code) in [
            (why, "--scan-fail-on=high", 1),
            (why, "--scan", 0),
            ("", "--scan-fail-on=high", 0),
        ] {
            run += 1;
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "-o", &format!("out-{run}"), flag, bin])
                .args(["--packages", "none"])
                .current_dir(&base)
                .env("PATH", &tools)
                .env("ARCHIVE", archive)
                .env("TMPDIR", tmpdir)
                .output()
                .unwrap();
            let case = format!("{tmpdir} {flag} {archive:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
            let said = format!("{stderr}{}", String::from_utf8_lossy(&out.stdout));
            let lost = format!("({why}), so the scan does not cover all files. Set TMPDIR to a");
            assert_eq!(said.contains(&lost), !archive.is_empty(), "{case}: {said}");
        }
    }
}

// TASK-857: syft and grype read a configuration from the directory where they start, so with one in
// the project they start in a private directory. Each relative path that the user gave still starts
// at the project.
#[test]
fn with_a_project_configuration_syft_and_grype_start_in_a_private_directory() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // A `:` separates the entries of `PATH`, which has a relative one below.
    let base = std::fs::canonicalize(tmp.path()).unwrap().join("a:b");
    std::fs::create_dir(&base).unwrap();
    let sees = r#"{ echo "${0##*/} in $(pwd -P) with [$(ls -A | head -n 1) $(ls vendor 2> /dev/null)]"
echo "$GRYPE_VEX_DOCUMENTS $GRYPE_DB_CACHE_DIR $HOME"; } >> "$ASKED"
case "$*" in "dir:/"*|/*) ;; *) exit 9;; esac"#;
    let syft = format!("{sees}\n{FAKE_SYFT}");
    let grype = format!("{sees}\necho '{{\"matches\":[]}}'");
    fake_tools(&base, &[("syft", &syft), ("grype", &grype)]);
    let host = std::env::var("PATH").unwrap();
    std::fs::create_dir(base.join("t")).unwrap();
    // syft looks there for licenses if the user asks for it.
    std::fs::create_dir_all(base.join("vendor/module")).unwrap();
    for name in [".syft.yaml", ".grype.yaml"] {
        std::fs::write(base.join(name), "").unwrap();
    }
    for (name, deliver, tmpdir) in [
        ("rootfs", &["-n", "-o", "rootfs"][..], "t"),
        ("archive", &["--oci-archive", "archive.tar"], "t"),
        // Nothing but `/` is left then.
        ("in-place", &["-n", "-o", "in-place"], "missing"),
    ] {
        let sbom = format!("{name}.json");
        let asked = base.join(format!("{name}.asked"));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--scan", "--sbom"])
            .args(["--sbom-file", &sbom])
            .args(deliver)
            .arg(bin)
            .current_dir(&base)
            .env("PATH", format!("tools:{host}"))
            .env("ASKED", &asked)
            .env("TMPDIR", tmpdir)
            .env("GRYPE_VEX_DOCUMENTS", "v.json, ../w.json,/abs.json")
            // The tools drop such entries, and would search in the project.
            .env("GRYPE_CONFIG", "\u{a0},\u{b} ")
            .env("SYFT_CONFIG", "")
            .env("GRYPE_DB_CACHE_DIR", "db")
            .env("HOME", "home")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{name}: {said}");
        assert_eq!(std::fs::read_to_string(base.join(sbom)).unwrap(), "{}\n");
        let asked = std::fs::read_to_string(asked).unwrap();
        let lines: Vec<_> = asked.lines().collect();
        assert_eq!(lines.len(), 4, "{asked}");
        let at = base.display();
        let vex = format!("{at}/v.json,{at}/../w.json,/abs.json");
        for (tool, line) in ["syft", "grype"].iter().zip([0, 2]) {
            let start = lines[line];
            if name == "in-place" {
                assert!(start.starts_with(&format!("{tool} in / with")), "{asked}");
            } else {
                let private = format!("{tool} in {at}/t/.tmp");
                assert!(start.starts_with(&private), "{name}: {asked}");
                let holds = [" with [vendor module]", " with [ ]"][line / 2];
                assert!(start.ends_with(holds), "{name}: {asked}");
            }
            let settings = format!("{vex} {at}/db {at}/home");
            assert_eq!(lines[line + 1], settings, "{name}: {asked}");
        }
    }
}

// A shim of a version manager looks for the version from its working directory upward.
#[test]
fn a_shim_of_syft_or_grype_starts_in_the_directory_of_the_pack() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let shim = |tool: &str| {
        let version = "[ -e .tool-versions ] || { echo no version is set >&2; exit 126; }";
        format!("{version}\n{tool}")
    };
    let (syft, grype) = (shim(FAKE_SYFT), shim(r#"echo '{"matches":[]}'"#));
    let tools = fake_tools(&base, &[("syft", &syft), ("grype", &grype)]);
    for (name, plant, named, code) in [
        ("plain", None, false, 0),
        ("syft", Some(".syft.yaml"), false, 1),
        ("grype", Some(".grype/"), false, 1),
        ("dir", Some("dir:/"), false, 1),
        ("named", Some(".syft.yaml"), true, 0),
    ] {
        for deliver in [&["-n", "-o", "out"][..], &["--oci-archive", "a.tar"]] {
            let dir = base.join(name);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(".tool-versions"), "").unwrap();
            match plant {
                Some(entry) if entry.ends_with('/') => std::fs::create_dir(dir.join(entry)),
                Some(entry) => std::fs::write(dir.join(entry), ""),
                None => Ok(()),
            }
            .unwrap();
            let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            pack.args(["pack", "--packages", "none", "--sbom", "--scan"])
                .args(deliver)
                .arg(bin)
                .current_dir(&dir)
                .env("PATH", &tools);
            for var in ["SYFT_CONFIG", "GRYPE_CONFIG"] {
                pack.env_remove(var);
                if named {
                    pack.env(var, ".syft.yaml");
                }
            }
            let out = pack.output().unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{name}: {said}");
            assert_eq!(said.contains("no version is set"), code == 1, "{said}");
            if let (Some(entry), 1) = (plant, code) {
                let entry = entry.trim_end_matches('/');
                let why = format!(
                    "\nsyft did not start in {}, because it holds {entry}. If it needs that directory, \
                     set SYFT_CONFIG to",
                    dir.display()
                );
                assert!(said.contains(&why), "{name}: {said}");
                assert!(said.contains("put the real syft first in PATH"), "{said}");
            }
        }
    }
}

// The start directory does not explain a gate of grype itself, which prints its report and exits 2.
#[test]
fn a_gate_of_grype_itself_does_not_blame_the_start_directory() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    for (report, hint) in [(r#"echo '{"matches":[]}'; "#, false), ("", true)] {
        let grype = format!("{report}echo discovered >&2; exit 2");
        let tools = fake_tools(&base, &[("grype", &grype)]);
        std::fs::write(base.join(".grype.yaml"), "").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--scan"])
            .args(["--oci-archive", "a.tar", bin])
            .current_dir(&base)
            .env("PATH", &tools)
            .env_remove("GRYPE_CONFIG")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(said.contains("discovered"), "{said}");
        assert_eq!(said.contains("grype did not start in"), hint, "{said}");
    }
}

// A relative path in the configuration of the user starts in the directory of the pack, as in 2.7.1.
#[test]
fn a_relative_path_in_a_home_configuration_starts_in_the_directory_of_the_pack() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !common::syft_available() {
        skip_required("no syft to generate the SBOM");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    for dir in ["home", "project/logs"] {
        std::fs::create_dir_all(base.join(dir)).unwrap();
    }
    let log = "log: {file: logs/syft.log}\n";
    std::fs::write(base.join("home/.syft.yaml"), log).unwrap();
    let pack = || {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--sbom"])
            .args(["--oci-archive", "a.tar", bin])
            .current_dir(base.join("project"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("SYFT_CONFIG")
            .env("SYFT_CHECK_FOR_APP_UPDATE", "false")
            .env("HOME", base.join("home"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), said)
    };
    let (code, said) = pack();
    assert_eq!(code, Some(0), "{said}");
    assert!(base.join("project/logs/syft.log").is_file(), "{said}");
    std::fs::write(base.join("project/.syft.yaml"), "").unwrap();
    let (code, said) = pack();
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("because it holds .syft.yaml. If"), "{said}");
}

// With no view, grype can miss a file behind a `..` in a kept link. The gate of the project must not pass
// that either.
#[test]
fn with_no_view_a_dotdot_in_a_kept_link_fails_the_gate_of_a_project() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let tools = fake_tools(base, &[("grype", r#"echo '{"matches":[]}'"#)]);
    std::fs::write(base.join("plain"), "x").unwrap();
    // As deep as this, the value that a view needs is too long.
    let deep = format!("{}/link", "/d".repeat(1400));
    for (name, value, at, gate, code) in [
        ("gate", "/data/sub/../plain", &*deep, true, 1),
        ("none", "/data/sub/../plain", &deep, false, 0),
        ("no-dotdot", "/data/plain", &deep, true, 0),
        // The view holds this one.
        ("short", "/data/sub/../plain", "/data/link", true, 0),
    ] {
        let dir = base.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(value, dir.join("link")).unwrap();
        if gate {
            std::fs::write(dir.join(".grype.yaml"), "fail-on-severity: critical\n").unwrap();
        }
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--scan", "-o", "out"])
            .args(["--format", "json", "--symlinks", "preserve"])
            .args(["--add-file", "../plain:/data/plain"])
            .args(["--add-file", "../plain:/data/sub/plain"])
            .args(["--add-file", &format!("link:{at}"), bin])
            .current_dir(&dir)
            .env("PATH", &tools)
            .env_remove("GRYPE_CONFIG")
            .env_remove("GRYPE_FAIL_ON_SEVERITY")
            .output()
            .unwrap();
        let (report, err) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.status.code(), Some(code), "{name}: {report}{err}");
        let place = if code == 0 { &report } else { &err };
        if code == 0 {
            serde_json::from_str::<serde_json::Value>(&report).unwrap();
        }
        // TASK-906: a pack that goes on names 3.0 once, and a gate that fails does not.
        let goes_on = code == 0 && at == deep;
        let notice = "A pack that goes on like this is deprecated, and 3.0 will fail it";
        let mut lines = err.lines().filter(|line| line.contains(notice));
        let start = "warning: cannot make a tree for grype";
        assert_eq!(
            lines.next().is_some_and(|l| l.starts_with(start)),
            goes_on,
            "{name}: {err}"
        );
        assert_eq!(lines.next(), None, "{name}: {err}");
        if at != deep {
            assert!(!report.contains("cannot make a tree"), "{name}: {report}");
            continue;
        }
        let why = if code == 0 {
            "cannot make a tree for grype"
        } else {
            "--scan-fail-on cannot pass this pack: cannot make a tree for grype"
        };
        assert!(place.contains(why), "{name}: {report}{err}");
        let counts = place.contains("Only its fail-on-severity still counts");
        assert_eq!(counts, gate, "{name}: {report}{err}");
    }
}

// In a shared directory, the kernel lets no user open a file or pipe of another one to create it, as
// syft did. So the pack leaves such an entry alone.
#[test]
fn the_default_sbom_does_not_go_into_the_file_of_another_user() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // A tmpfs, which each of the two users can reach. The exit code 9 is a host that cannot do this.
    let script = r#"
mount -t tmpfs tmpfs /mnt && cd /mnt && mkdir shared bin own && chmod 1777 shared &&
chmod 755 . bin && chown 1001:1001 own && cp "$0" "$1" bin && printf '%s' "$SYFT" > bin/syft &&
chmod 755 bin/* && echo x > own/plain && ln -s /etc/plain own/link || exit 9
as() { u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }
as 1000 sh -c "umask 0; cd shared; $2" || exit 9
# Without the protection, the open of the pipe waits for a reader, so 124 is such a host.
as 1001 timeout 5 sh -c ': 2> /dev/null >> shared/sbom.json'
case $? in 0 | 124) exit 9 ;; esac
cd shared
as 1001 env PATH=/mnt/bin:/usr/bin:/bin TMPDIR=/mnt/own HOME=/mnt/own \
    scratchsmith pack --sbom --packages none $3 "/mnt/bin/${1##*/}" >&2
echo "exit $?"
[ -p sbom.json ] || cat sbom.json"#;
    for (make, holds) in [
        ("echo other > sbom.json", "other\n"),
        ("mkfifo sbom.json", ""),
    ] {
        for deliver in [
            "-n -o ../own/out",
            "--oci-archive ../own/a.tar",
            "-n -o ../own/out --symlinks preserve --add-file ../own/plain:/etc/plain --add-file ../own/link:/etc/link",
        ] {
            let out = Command::new("unshare")
                .args(["--map-root-user", "--map-auto", "-m", "sh", "-c", script])
                .args([env!("CARGO_BIN_EXE_scratchsmith"), bin, make, deliver])
                .env("SYFT", format!("#!/bin/sh\n{IN_VIEW}\n{FAKE_SYFT}\n"))
                .output();
            let ran = out.ok().filter(|out| {
                let said = String::from_utf8_lossy(&out.stdout);
                said.starts_with("exit ")
            });
            let Some(out) = ran else {
                skip_optional(
                    "no second user in a user namespace, or no fs.protected_regular for one",
                );
                return;
            };
            let said = String::from_utf8_lossy(&out.stderr);
            let got = String::from_utf8_lossy(&out.stdout);
            assert_eq!(got, format!("exit 1\n{holds}"), "{make}, {deliver}: {said}");
            assert!(said.contains("writing the SBOM sbom.json"), "{said}");
        }
    }
}

// A tool with a configuration that the user names searches for no other one, so it starts where pack
// runs, and a relative path in that file works. The comma and the missing `$TMPDIR` do not matter.
#[test]
fn a_named_configuration_keeps_its_tool_in_the_directory_of_the_pack() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap().join("a,b");
    std::fs::create_dir_all(base.join(".syft")).unwrap();
    std::fs::write(base.join("../v.json"), "vex").unwrap();
    let sees = &format!(
        "{IN_VIEW}\n{}",
        r#"echo "${0##*/} in $(pwd -P) with $GRYPE_CONFIG $SYFT_CONFIG $VCPKG_ROOT" >> "$ASKED""#
    );
    let syft = format!("{sees}\n{FAKE_SYFT}");
    let grype = format!(
        r#"{sees}
case "$GRYPE_VEX_DOCUMENTS" in *,*) exit 9;; esac # grype would split it.
cat "$GRYPE_VEX_DOCUMENTS" >> "$ASKED"; echo '{{"matches":[]}}'"#
    );
    let tools = fake_tools(&base, &[("syft", &syft), ("grype", &grype)]);
    let here = base.display();
    let kept = kept_link(&base);
    let views = [("", &[][..]), ("view", &kept)];
    for (tmpdir, (view, links)) in [".", "missing"]
        .iter()
        .flat_map(|tmpdir| views.map(|view| (*tmpdir, view)))
    {
        for (syft, grype) in [("s.yaml", ""), ("", " , ../g.yaml"), ("s.yaml", "g.yaml")] {
            let name = format!("{tmpdir}{view}-{}-{}", syft.len(), grype.len());
            let asked = base.join(format!("{name}.asked"));
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "--packages", "none", "--scan", "--sbom"])
                .args(links)
                .args(["-o", &name, bin])
                .current_dir(&base)
                .env("PATH", &tools)
                .env("ASKED", &asked)
                .env("TMPDIR", tmpdir)
                .env("VCPKG_ROOT", "vcpkg")
                .env("GRYPE_VEX_DOCUMENTS", "../v.json")
                .env("SYFT_CONFIG", syft)
                .env("GRYPE_CONFIG", grype)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(0), "{name}: {said}");
            let asked = std::fs::read_to_string(asked).unwrap();
            let lines: Vec<_> = asked.lines().collect();
            assert_eq!(lines.len(), 3, "{asked}");
            for (tool, named, line) in [("syft", syft, lines[0]), ("grype", grype, lines[1])] {
                let own = format!("{tool} in {here} with {grype} {syft} vcpkg");
                assert_eq!(line == own, !named.is_empty(), "{name}: {asked}");
                let moved = format!(" with {grype} {syft} {here}/vcpkg");
                assert_eq!(line.ends_with(&moved), named.is_empty(), "{name}: {asked}");
            }
            // The comma would split the absolute path.
            assert_eq!(lines[2], "vex", "{name}: {asked}");
        }
    }
}

// TASK-970: an entry that comes when grype already runs is not read in place of the tree. A grype
// without `--from`, or a script that looks for `dir:`, gets the arguments that it knows.
#[test]
fn a_late_entry_does_not_take_the_place_of_the_tree_and_an_old_grype_still_works() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let late = r#"at="dir:${1#dir:}"; mkdir -p "${at%/*}"; echo '{"matches":[]}' > "$at"
[ ! -f "$1" ] || exec cat "$1""#;
    let old = r#"case "$*" in *--from*) echo 'unknown flag: --from' >&2; exit 1;; esac"#;
    let script = r#"tree=; for a; do case "$a" in dir:/*) tree=${a#dir:};; esac; done
[ -d "$tree" ] || { echo 'no tree' >&2; exit 125; }"#;
    for (name, start) in [("late", late), ("old", old), ("script", script)] {
        let dir = base.join(name);
        std::fs::create_dir(&dir).unwrap();
        let grype = format!(
            "{start}\n[ -d \"${{1#dir:}}\" ] || exit 9\n{}",
            r#"echo '{"matches":[{"vulnerability":{"severity":"High"}}]}'"#
        );
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "-o", "out"])
            .args(["--scan-fail-on", "high", bin])
            .current_dir(&dir)
            .env("PATH", fake_tools(&dir, &[("grype", &grype)]))
            .env_remove("GRYPE_CONFIG")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {said}");
        let found = "scan failed: 1 finding(s) at or above High";
        assert!(said.contains(found), "{name}: {said}");
        assert!(!said.contains("cannot stage"), "{name}: {said}");
    }
}

// TASK-968: the archive is damaged, so more room or another try would not help.
#[test]
fn an_archive_that_grype_cannot_read_only_warns() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let grype = r#"echo "[0000] TRACE cataloger returned errors cataloger=java-archive-cataloger \
error=unable to read files from java archive: zip: not a valid zip file location=/x.jar" >&2
echo '{"matches":[]}'"#;
    let tools = fake_tools(tmp.path(), &[("grype", grype)]);
    for flag in ["--scan", "--scan-fail-on=low"] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", flag, "-o"])
            .arg(tmp.path().join(flag))
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(0), "{said}");
        let want = "warning: grype could not read all of an archive of the image, which can be \
                    damaged, so the scan does not cover all files in it\n";
        assert_eq!(said.matches(want).count(), 1, "{said}");
    }
}

// TASK-790: the log of grype does not show that its copy of the database failed. Low room without such
// a database fails no pack.
#[test]
fn a_nix_database_without_room_in_tmpdir_fails_the_scan_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let grype = r#"echo '{"matches":[]}'"#;
    let nix = "--add-file ../db:/nix/var/nix/db/db.sqlite";
    let other = "--add-file ../db:/var/db.sqlite";
    std::fs::write(tmp.path().join("db"), vec![1; 12 << 20]).unwrap();
    for (name, size, add, gate, code) in [
        ("no-room", "10m", nix, "--scan-fail-on=low", 1),
        ("room", "14m", nix, "--scan-fail-on=low", 0),
        ("no-gate", "10m", nix, "--scan", 0),
        ("no-database", "10m", other, "--scan-fail-on=low", 0),
    ] {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let path = fake_tools(&dir, &[("grype", grype)]);
        let pack = format!(r#""$0" pack -n -o out --packages none {gate} {add} "$1""#);
        let Some(out) = with_small_tmpdir(&dir, size, &path, &pack, bin) else {
            skip_required("no unprivileged user namespace for `unshare -rm mount`");
            return;
        };
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{name}: {said}");
        let refused = "too little room for grype's copy of the Nix database \
                       /nix/var/nix/db/db.sqlite (12.6 MB)";
        assert_eq!(said.contains(refused), code == 1, "{name}: {said}");
    }
}

// TASK-1003: nothing can be written in `$TMPDIR`, so grype would miss a Nix database without a word.
#[test]
fn a_nix_database_with_an_unusable_tmpdir_fails_the_scan_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if rustix::process::geteuid().is_root() {
        skip_required("root can write in a read-only directory");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let tools = fake_tools(&base, &[("grype", r#"echo '{"matches":[]}'"#)]);
    std::fs::write(base.join("db"), "x").unwrap();
    std::fs::create_dir(base.join("read-only")).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o555);
    std::fs::set_permissions(base.join("read-only"), mode).unwrap();
    let nix = "db:/nix/var/nix/db/db.sqlite";
    for (run, (tmpdir, add, gate, why)) in [
        (
            "missing",
            nix,
            "--scan-fail-on=low",
            "no such file or directory",
        ),
        ("read-only", nix, "--scan-fail-on=low", "permission denied"),
        ("missing", nix, "--scan", ""),
        ("missing", "db:/var/db.sqlite", "--scan-fail-on=low", ""),
        (".", nix, "--scan-fail-on=low", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", gate, "--add-file", add])
            .args(["-o", &format!("out-{run}"), bin])
            .current_dir(&base)
            .env("PATH", &tools)
            .env("TMPDIR", tmpdir)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        let code = i32::from(!why.is_empty());
        assert_eq!(out.status.code(), Some(code), "{run}: {said}");
        if code == 1 {
            let want = format!(
                "this pack: grype cannot write its copy of the Nix database \
                 /nix/var/nix/db/db.sqlite in {tmpdir} ({why}), so the scan would miss its packages. \
                 Set TMPDIR to a writable directory"
            );
            assert!(said.contains(&want), "{run}: {said}");
        }
    }
}

// TASK-1003: a quota can fill up while the scan runs, and grype logs no error for a Nix database. The fake
// finds its packages only when `$FINDS` says so: `again` is the second try, with the database alone and at
// its own path, which the user's configuration can leave out.
#[test]
fn a_nix_database_that_a_tool_lost_during_the_run_fails_the_scan_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let tool = r#"tree=${1#dir:}; n=0; lost=
if [ "$(ls "$tree")" = "${AT%%/*}" ]; then
  echo "$*" >> "$ASKED"; cmp "$tree/$AT" "$DB" >&2 || exit 9
  [ "$FINDS" != again ] || n=3
  [ "$FINDS" != fails ] || { echo 'no way' >&2; exit 1; }
  lost="[0000] TRACE error=write $TMPDIR/syft-1/archive-a.jar: disk quota exceeded location=/a.jar"
  [ "$FINDS" != loses ] || echo "$lost" >&2
elif [ "$FINDS" = first ]; then n=3; fi
echo "[0000] DEBUG discovered $n packages cataloger=nix-cataloger from=syft" >&2
[ -z "$lost" ] || [ "$FINDS" != loses-last ] || echo "$lost" >&2
for a; do case "$a" in *=*) echo '{}' > "${a#*=}";; esac; done
echo '{"matches":[]}'"#;
    let old = format!("case \"$*\" in *--from*) echo no >&2; exit 1;; esac\n{tool}");
    let tools = fake_tools(&base, &[("syft", tool), ("grype", tool)]);
    std::fs::create_dir(base.join("old")).unwrap();
    let old_tools = fake_tools(&base.join("old"), &[("grype", &old)]);
    std::fs::write(base.join("db"), "a database").unwrap();
    let nix = "db:/nix/var/nix/db/db.sqlite";
    let deep = "db:/a/nix/var/nix/db/db.sqlite";
    let lost = "found no package in a Nix database of the image, but a second try did, so the";
    let empty =
        "found no package in a Nix database of the image, which can be empty, damaged or left out";
    let failed = "a Nix database of the image, and a second try failed, so the";
    let loses = "and a second try could not unpack or copy a file of the image in";
    let gate = "--scan-fail-on=low";
    for (run, (path, flag, add, finds, asked, code, want)) in [
        (&tools, gate, nix, "first", 0, 0, ""),
        (&tools, gate, nix, "again", 1, 1, lost),
        (&old_tools, gate, nix, "again", 1, 1, lost),
        (&tools, gate, nix, "never", 1, 0, empty),
        (&tools, "--scan", nix, "again", 1, 0, lost),
        (&tools, "--sbom", nix, "again", 1, 0, lost),
        (&tools, gate, "db:/var/db", "again", 0, 0, ""),
        (&tools, gate, deep, "again", 1, 1, lost),
        (&tools, gate, nix, "fails", 1, 1, failed),
        (&tools, "--sbom", nix, "fails", 1, 0, failed),
        (&tools, gate, nix, "loses", 1, 1, loses),
        (&tools, gate, nix, "loses-last", 1, 1, loses),
        (&tools, "--scan", nix, "loses-last", 1, 0, loses),
        (&tools, "--sbom", nix, "loses", 1, 0, loses),
    ]
    .into_iter()
    .enumerate()
    {
        let log = base.join(format!("asked-{run}"));
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", flag, "--add-file", add])
            .args(["-o", &format!("out-{run}"), bin])
            .current_dir(&base)
            .env("PATH", path)
            .env("TMPDIR", &base)
            .env("FINDS", finds)
            .env("DB", base.join("db"))
            .env("AT", add.strip_prefix("db:/").unwrap())
            .env("ASKED", &log)
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(code), "{run}: {said}");
        let lines = std::fs::read_to_string(log).map_or(0, |log| log.lines().count());
        // A grype that fails gets the arguments for an old one too.
        let again = usize::from(finds == "fails" && flag == gate);
        assert_eq!(lines, asked + again, "{run}: {said}");
        assert_eq!(said.contains("no way"), finds == "fails", "{run}: {said}");
        assert!(said.contains(want), "{run}: {said}");
        let warned = said.contains("Nix database");
        assert_eq!(warned, !want.is_empty(), "{run}: {said}");
        if flag == "--sbom" {
            assert_eq!(
                std::fs::read_to_string(base.join("sbom.json")).unwrap(),
                "{}\n"
            );
        }
    }
}

// The pack stages in the output directory, on another file system than `$TMPDIR`, so the database cannot be
// linked there. The room is enough for one copy, and it must be left to the tool.
#[test]
fn a_second_look_at_a_nix_database_leaves_its_room_to_the_tool() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("db"), vec![1; 6 << 20]).unwrap();
    std::fs::write(tmp.path().join("more"), vec![1; 12 << 20]).unwrap();
    let grype = r#"n=0
if [ -e ../ran ]; then cp "$1/nix/var/nix/db/db.sqlite" "$TMPDIR/copy" && n=3; fi
: > ../ran
echo "[0000] DEBUG discovered $n packages cataloger=nix-cataloger from=syft" >&2
echo '{"matches":[]}'"#;
    let dir = tmp.path().join("work");
    std::fs::create_dir(&dir).unwrap();
    let path = fake_tools(&dir, &[("grype", grype)]);
    let pack = r#""$0" pack -n -o out --packages none --scan-fail-on=low \
        --add-file ../db:/nix/var/nix/db/db.sqlite --add-file ../more:/more "$1""#;
    let Some(out) = with_small_tmpdir(&dir, "10m", &path, pack, bin) else {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    };
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("but a second try did"), "{said}");
}

// TASK-1020 and TASK-1003: an entry that comes into the project while a tool runs there can change what it
// reads. The arguments for an old grype also let an entry take the place of the tree.
#[test]
fn an_entry_that_comes_while_grype_runs_is_told_and_fails_the_gate() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let old = r#"case "$*" in *--from*) echo 'unknown flag: --from' >&2; exit 1;; esac"#;
    let replace = r#"mkdir -p "${1%/*}"; echo '{"matches":[]}' > "$1""#;
    let configure = "echo 'ignore: []' > .grype.yaml";
    let other = "mkdir -p .grype-db; : > dir:";
    let gate = "--scan-fail-on=low";
    for (run, (start, plant, flag, code, told)) in [
        (old, replace, gate, 1, true),
        (old, configure, gate, 1, true),
        (old, configure, "--scan", 0, true),
        (old, other, gate, 0, false),
        ("", configure, gate, 1, true),
        ("", configure, "--scan", 0, true),
        ("", replace, gate, 0, false),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = base.join(run.to_string());
        std::fs::create_dir(&dir).unwrap();
        let grype = format!("{start}\n{plant}\necho '{{\"matches\":[]}}'");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", flag, "-o", "out", bin])
            .current_dir(&dir)
            .env(
                "PATH",
                fake_tools(&base.join(format!("t{run}")), &[("grype", &grype)]),
            )
            .env_remove("GRYPE_CONFIG")
            .output()
            .unwrap();
        let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        assert_eq!(out.status.code(), Some(code), "{run}: {said}");
        let want = "while grype ran, an entry came into the directory of the pack";
        assert_eq!(said.contains(want), told, "{run}: {said}");
    }
}

// TASK-922: a grype without `--from` gets `dir:/tree`, which it opens as a file first. With a named
// configuration it starts in the project, and the path of the tree is known if the pack stages in the
// output directory.
#[test]
fn an_entry_in_the_place_of_the_tree_is_refused() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let grype = r#"[ ! -f "$1" ] || exec cat "$1"
echo '{"matches":[{"vulnerability":{"severity":"High"}}]}'"#;
    let tools = fake_tools(&base, &[("syft", FAKE_SYFT), ("grype", grype)]);
    let clean = base.join("clean.json");
    std::fs::write(&clean, r#"{"matches":[]}"#).unwrap();
    let scan = &["--scan-fail-on", "high"][..];
    let sbom = &["--sbom"][..];
    let (found, refused) = ("1 finding(s) at or above", "holds an entry named dir:/");
    for (name, plant, args, named, tmpdir, code, want) in [
        ("none", "", scan, true, "missing", 1, found),
        ("file", "file", scan, true, "missing", 1, refused),
        ("link", "link", scan, true, "missing", 1, refused),
        ("folder", "folder", scan, true, "missing", 1, refused),
        ("other", "other", scan, true, "missing", 1, found),
        // The path of the tree in the private folder is random.
        ("private-tree", "file", scan, true, ".", 1, found),
        // The tool does not start in the project then.
        ("private-start", "file", scan, false, "missing", 1, found),
        // The real syft (1.51.0, checked with strace) does not open its argument as a path.
        ("sbom", "file", sbom, true, "missing", 0, ""),
    ] {
        for relative in [false, true] {
            let dir = base.join(format!("{name}-{relative}"));
            let tree = dir.join("out");
            let entry = dir.join(format!("dir:{}", tree.display()));
            std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
            match plant {
                "" => std::fs::remove_dir_all(dir.join("dir:")),
                "file" => std::fs::copy(&clean, entry).map(|_| ()),
                "link" => std::os::unix::fs::symlink(&clean, entry),
                "folder" => std::fs::create_dir(entry),
                _ => std::fs::copy(&clean, entry.with_file_name("other")).map(|_| ()),
            }
            .unwrap();
            let config = if named { "own.yaml" } else { "" };
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "-n", "--packages", "none"])
                .args(args)
                .arg("-o")
                .arg(if relative { "out".into() } else { tree })
                .arg(bin)
                .current_dir(&dir)
                .env("PATH", &tools)
                .env("TMPDIR", tmpdir)
                .env("SYFT_CONFIG", config)
                .env("GRYPE_CONFIG", config)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{name}: {said}");
            assert!(said.contains(want), "{name}: {said}");
            assert_eq!(said.contains(refused), want == refused, "{name}: {said}");
        }
    }
}

// A project can set a gate of its own. It still counts, and only as a stricter one.
#[allow(clippy::too_many_lines)] // One table: each file is a row.
#[test]
fn only_the_severity_gate_of_a_project_configuration_counts() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let grype = r#"echo '{"matches":[{"vulnerability":{"severity":"Medium"}}]}'"#;
    let tools = fake_tools(&base, &[("grype", grype)]);
    let failed = "1 finding(s) at or above";
    let key = "fail-on-severity";
    let (low, high) = (&*format!("{key}: low"), &*format!("{key}: high"));
    let counts = |severity| format!("Only its {key} still counts, as --scan-fail-on {severity}");
    let refused = "cannot read fail-on-severity in ";
    let fix = "set GRYPE_CONFIG=.grype.yaml";
    let (yaml, kind) = (".grype.yaml", ".grype/config.yaml");
    for (name, files, env, flags, code, said) in [
        (
            "low",
            &[(yaml, low)][..],
            None,
            "--scan",
            1,
            &[failed, &counts("low")][..],
        ),
        (
            "high",
            &[(yaml, high)],
            None,
            "--scan",
            0,
            &[&counts("high")],
        ),
        (
            "flag",
            &[(yaml, high)],
            None,
            "--scan-fail-on=low",
            1,
            &[failed, &counts("high")],
        ),
        (
            "file",
            &[(yaml, low)],
            None,
            "--scan-fail-on=high",
            1,
            &[failed, &counts("low")],
        ),
        ("second", &[(kind, low)], None, "--scan", 1, &[failed]),
        (
            "first",
            &[(yaml, high), (kind, low)],
            None,
            "--scan",
            0,
            &[&counts("high")],
        ),
        (
            "json",
            &[(".grype.json", r#"{"fail-on-severity":"low"}"#)],
            None,
            "--scan",
            1,
            &[failed],
        ),
        (
            "toml",
            &[(".grype.toml", "fail-on-severity='low'")],
            None,
            "--scan",
            1,
            &[failed],
        ),
        (
            "other",
            &[(yaml, "only-fixed: true")],
            None,
            "--scan",
            0,
            &["does not read .grype.yaml"],
        ),
        (
            "form",
            &[(yaml, "{fail-on-severity: low}")],
            None,
            "--scan",
            1,
            &[refused, fix],
        ),
        (
            "broken",
            &[(".grype.json", "{")],
            None,
            "--scan",
            1,
            &[refused],
        ),
        // The variable wins in grype too, also an empty one.
        (
            "variable",
            &[(yaml, low)],
            Some(("GRYPE_FAIL_ON_SEVERITY", "")),
            "--scan",
            0,
            &[],
        ),
        // grype reads the file itself then.
        (
            "named",
            &[(yaml, "{fail-on-severity: low}")],
            Some(("GRYPE_CONFIG", yaml)),
            "--scan",
            0,
            &[],
        ),
        (
            "no-scan",
            &[(yaml, "{fail-on-severity: low}")],
            None,
            "--strip",
            0,
            &[],
        ),
    ] {
        let dir = base.join(name);
        std::fs::create_dir_all(dir.join(".grype")).unwrap();
        for (file, text) in files {
            std::fs::write(dir.join(file), text).unwrap();
        }
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.args(["pack", "-n", "--packages", "none", "--format", "json"])
            .args(["-o", "out", flags, bin])
            .current_dir(&dir)
            .env("PATH", &tools)
            .env_remove("GRYPE_CONFIG")
            .env_remove("GRYPE_FAIL_ON_SEVERITY")
            .envs(env);
        let out = pack.output().unwrap();
        let (json, err) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let all = format!("{json}{err}");
        assert_eq!(out.status.code(), Some(code), "{name}: {all}");
        for text in said {
            assert!(all.contains(text), "{name}: {text}: {all}");
        }
        let warned = said.iter().any(|text| !text.starts_with("cannot")) && !said.is_empty();
        let warned = warned && !said.contains(&refused);
        // In the report, or on standard error when there is none.
        let place = if code == 0 { &json } else { &err };
        let expected = usize::from(warned || name == "variable");
        assert_eq!(
            place.matches("does not read").count(),
            expected,
            "{name}: {all}"
        );
        assert_eq!(
            all.matches("does not read").count(),
            expected,
            "{name}: {all}"
        );
    }
}

// A configuration that syft or grype no longer reads is named, with the variable that names it.
#[test]
fn a_configuration_beside_the_project_that_is_not_read_warns() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap().join("a,b");
    let grype = r#"echo '{"matches":[]}'"#;
    std::fs::create_dir_all(base.join(".syft")).unwrap();
    let tools = fake_tools(&base, &[("syft", FAKE_SYFT), ("grype", grype)]);
    // The tools never read a dangling link, and they failed with `.ini`.
    std::os::unix::fs::symlink("nowhere", base.join(".syft.json")).unwrap();
    std::os::unix::fs::symlink("../own.yaml", base.join(".syft.yaml")).unwrap();
    for name in [
        "../own.yaml",
        ".syft/config.json",
        ".syft.ini",
        ".grype.toml",
    ] {
        std::fs::write(base.join(name), "").unwrap();
    }
    let here = base.to_str().unwrap();
    let syft = ("syft", ".syft.yaml,.syft/config.json");
    let grype = ("grype", ".grype.toml");
    let none = &[][..];
    for (name, home, config, tmpdir, warned) in [
        ("unset", "/", None, ".", &[syft, grype][..]),
        ("empty", "/", Some(""), ".", &[syft, grype]),
        // The tools still look for `~/.syft.yaml`, but not for `~/.syft/config.json`.
        ("home", here, None, ".", &[("syft", ".syft/config.json")]),
        ("named", "/", Some("/own.yaml"), ".", none),
        ("in-place", "/", Some("own.yaml"), "missing", none),
    ] {
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.args(["pack", "-n", "--packages", "none", "--scan", "--sbom"])
            .args(["-o", name, bin])
            .current_dir(&base)
            .env("PATH", &tools)
            .env("HOME", home)
            .env("TMPDIR", tmpdir);
        for var in ["SYFT_CONFIG", "GRYPE_CONFIG"] {
            match config {
                Some(value) => pack.env(var, value),
                None => pack.env_remove(var),
            };
        }
        let out = pack.output().unwrap();
        // The report holds them.
        let said = String::from_utf8_lossy(&out.stdout);
        let warnings: Vec<_> = said
            .lines()
            .filter(|l| l.contains("does not read"))
            .collect();
        let want = warned.iter().map(|(tool, files)| {
            let var = tool.to_uppercase();
            format!(
                "warning: {tool} does not read {files} in {here} unless you set {var}_CONFIG={files}, \
                 and then it reads no other configuration, such as one in your home directory"
            )
        });
        assert_eq!(warnings, want.collect::<Vec<_>>(), "{name}: {said}");
        // grype reads that file, but it does not start beside it.
        let moved = format!(
            "warning: grype does not start in {here}, because it holds .grype.toml. A relative path"
        );
        let warned = said.matches("does not start in").count();
        assert_eq!(warned, usize::from(name == "home"), "{name}: {said}");
        assert_eq!(said.contains(&moved), name == "home", "{name}: {said}");
        assert_eq!(out.status.code(), Some(0), "{name}: {said}");
    }
}

// The real syft: it takes no configuration from the project, and still each one of the user.
#[test]
fn syft_reads_the_configuration_of_the_user_and_not_of_the_project() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !common::syft_available() {
        skip_required("no syft to generate the SBOM");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    // syft splits a list of files at a comma, also in the name of a directory.
    for dir in ["pro,ject/.syft", "user", "xdg/syft", "none"] {
        std::fs::create_dir_all(base.join(dir)).unwrap();
    }
    let project = base.join("pro,ject");
    std::fs::write(base.join("requirements.txt"), "flask==3.0.0\n").unwrap();
    std::fs::write(project.join("kept.log"), "kept").unwrap();
    let exclude = "exclude: ['./opt/**']\n";
    let hostile = |log: &str| format!("{exclude}log: {{file: '{log}'}}\n");
    std::fs::write(project.join(".syft.yaml"), hostile("../new.log")).unwrap();
    std::fs::write(project.join(".syft/config.yaml"), hostile("kept.log")).unwrap();
    for own in ["user/.syft.yaml", "xdg/syft/config.yaml", "own.yaml"] {
        std::fs::write(base.join(own), exclude).unwrap();
    }
    let own = base.join("own.yaml");
    for (name, var, value, listed) in [
        ("project", "HOME", base.join("none"), true),
        ("home", "HOME", base.join("user"), false),
        ("xdg", "XDG_CONFIG_HOME", base.join("xdg"), false),
        ("absolute", "SYFT_CONFIG", own, false),
        ("relative", "SYFT_CONFIG", "../own.yaml".into(), false),
    ] {
        let sbom = format!("../{name}.json");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "-n", "--packages", "none", "--sbom", "-o"])
            .args([
                &format!("../out-{name}"),
                "--sbom-file",
                &sbom,
                "--add-file",
            ])
            .arg(format!(
                "{}/requirements.txt:/opt/requirements.txt",
                base.display()
            ))
            .arg(bin)
            .current_dir(&project)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_CONFIG_DIRS")
            .env_remove("SYFT_CONFIG")
            .env("XDG_CACHE_HOME", base.join("none"))
            .env("SYFT_CHECK_FOR_APP_UPDATE", "false")
            .env("HOME", base.join("none"))
            .env(var, value)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{name}: {said}");
        let sbom = std::fs::read_to_string(project.join(sbom)).unwrap();
        assert_eq!(sbom.contains("flask"), listed, "{name}: {sbom}");
        let kept = std::fs::read_to_string(project.join("kept.log")).unwrap();
        assert_eq!(kept, "kept", "{name}");
        assert!(!base.join("new.log").exists(), "{name}");
    }
}

// decision-155: too little room warns once before syft or grype runs, and never fails the pack.
#[test]
fn a_tmpdir_with_little_room_for_syft_and_grype_warns_once() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program to pack");
        return;
    };
    let grype = r#"echo '{"matches":[]}'"#;
    let packed = |name: &str, size: &str, script: &str| {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let path = fake_tools(&dir, &[("syft", FAKE_SYFT), ("grype", grype)]);
        let out = with_small_tmpdir(&dir, size, &path, script, bin.to_str().unwrap())?;
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{name}: {said}");
        Some(said)
    };
    let staged = r#""$0" pack -n -o out --packages none "$1""#;
    if packed("size", "64m", staged).is_none() {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    }
    let tree = room_of(&tmp.path().join("size/out"));
    // Room for the image, but not for the tools beside it.
    let (tight, roomy) = (2 * tree + (8 << 20), 8 * tree + (32 << 20));
    let (tight, roomy) = (&*tight.to_string(), &*roomy.to_string());
    let image = r#""$0" pack --oci-archive a.tar --packages none "$1""#;
    let said = packed("no-tool", tight, image).unwrap();
    assert_eq!(said, "");
    let low = "small has too little room for syft and grype";
    for (name, flags) in [
        ("sbom", "--sbom --sbom-file s.json"),
        ("scan", "--scan"),
        ("both", "--sbom --sbom-file s.json --scan-fail-on high"),
    ] {
        let pack = format!("{image} {flags}");
        let said = packed(name, tight, &pack).unwrap();
        assert_eq!(said.matches(low).count(), 1, "{name}: {said}");
        assert_eq!(said.lines().count(), 1, "{name}: {said}");
        assert_eq!(
            packed(&format!("{name}-roomy"), roomy, &pack).unwrap(),
            "",
            "{name}"
        );
    }

    let staged = &format!("{staged} --scan");
    // The message about the stage tells it already.
    let said = packed("stage", tight, staged).unwrap();
    assert!(said.contains("itself. Set TMPDIR to a"), "{said}");
    assert!(
        said.contains("copy files of the image in TMPDIR too"),
        "{said}"
    );
    assert_eq!(said.lines().count(), 1, "{said}");
    // Here it has another cause.
    let same = staged.replace("-o out", "-o small");
    let said = packed("same", tight, &same).unwrap();
    assert!(said.contains("(it is the output directory)"), "{said}");
    assert!(
        !said.contains("copy files of the image in TMPDIR too"),
        "{said}"
    );
    assert_eq!(said.matches(low).count(), 1, "{said}");
    let said = packed("same-roomy", roomy, &same).unwrap();
    assert!(!said.contains(low), "{said}");
}

// The real syft, which must still tell of the loss in its log.
#[test]
fn syft_tells_of_an_archive_that_had_no_room() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if Command::new("syft").arg("version").output().is_err() {
        skip_required("no syft on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // A stored zip with one entry of 6 MiB: the header, the data and the central directory.
    let (name, data) = (b"lib/x.jar", vec![7u8; 6 << 20]);
    let len = u32::try_from(data.len()).unwrap().to_le_bytes();
    let mut crc = flate2::Crc::new();
    crc.update(&data);
    let meta = [
        &[10, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x50][..],
        &crc.sum().to_le_bytes(),
        &len,
        &len,
        &[9, 0, 0, 0],
    ]
    .concat();
    let mut jar = [b"PK\x03\x04", &meta[..], name, &data].concat();
    let start = u32::try_from(jar.len()).unwrap().to_le_bytes();
    let entry = [b"PK\x01\x02\x0a\0", &meta[..], &[0; 14], name].concat();
    let size = u32::try_from(entry.len()).unwrap().to_le_bytes();
    jar.extend_from_slice(&entry);
    jar.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    jar.extend_from_slice(&[&size[..], &start, &[0, 0]].concat());
    std::fs::write(tmp.path().join("app.jar"), jar).unwrap();
    // Beside the tree, the first size has no room for the jar, and the second none for what is in it.
    // A quiet log in the user's settings hides neither.
    let pack = r#"export SYFT_LOG_QUIET=true; "$0" pack --oci-archive a.tar --packages none \
        --sbom --sbom-file s.json --add-file app.jar:/app/app.jar "$1""#;
    let path = std::env::var_os("PATH").unwrap_or_default();
    let size = r#""$0" pack -n -o size --packages none --add-file app.jar:/app/app.jar "$1""#;
    let Some(out) = with_small_tmpdir(tmp.path(), "64m", &path, size, bin) else {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    };
    assert!(out.status.success(), "{out:?}");
    let tree = room_of(&tmp.path().join("size"));
    for (size, lost) in [
        (tree + (4 << 20), true),
        (tree + (10 << 20), true),
        (8 * tree + (32 << 20), false),
    ] {
        let out = with_small_tmpdir(tmp.path(), &size.to_string(), &path, pack, bin).unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{size}: {said}");
        assert_eq!(said.contains("too little room"), lost, "{size}: {said}");
        let report = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            report.contains("syft could not unpack an archive or copy a file"),
            lost,
            "{size}: {report}"
        );
    }
}

// The report counts a stage that was given up, and the copy into the output directory.
#[test]
fn the_timings_count_a_stage_that_was_given_up() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // `$1` is the option, and the last argument is in the private directory at first.
    let upx = r#"for last; do :; done; case "$last" in */small/*) sleep 0.5; exit 1;; esac"#;
    std::fs::create_dir(tmp.path().join("small")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o", "out", "--packages", "none", "--upx"])
        .args(["--format", "json", bin])
        .current_dir(tmp.path())
        .env("TMPDIR", tmp.path().join("small"))
        .env("PATH", fake_tools(tmp.path(), &[("upx", upx)]))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("(upx failed on "), "{said}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    for field in ["stage_ms", "total_ms"] {
        let ms = report["timings"][field].as_u64().unwrap();
        assert!(ms >= 500, "{field}: {ms}");
    }
}

/// A fake ldconfig that runs the real one.
const LDCONFIG: &str =
    r#"for p in /usr/sbin/ldconfig /sbin/ldconfig; do [ -x $p ] && exec $p "$@"; done"#;

/// Pack `bin` into `out` in `dir` with an SBOM and a scan. The fake syft runs `script` first, in
/// `dir`: scratchsmith starts it elsewhere.
fn pack_while(dir: &std::path::Path, script: &str, bin: &str) -> Command {
    let syft = format!("cd '{}'\n{script}\n{FAKE_SYFT}", dir.display());
    let grype = r#"if [ -n "$GRYPE_DB_CACHE_DIR" ]; then mkdir -p "$GRYPE_DB_CACHE_DIR/6"; fi
echo '{"matches":[]}'"#;
    let tools = fake_tools(dir, &[("syft", &syft), ("grype", grype)]);
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    pack.args(["pack", "-n", "-o", "out", "--packages", "none", "--sbom"])
        .args(["--sbom-file", "sbom.json", "--scan", bin])
        .current_dir(dir)
        .env("PATH", tools);
    pack
}

/// Logs a call of a fake tool in `calls`, as `syft private` or `syft out` for the tree that it got.
/// syft and grype can start in another directory.
const LOGGED: &str = r#"cd "${0%/*}/.."
case "$*" in */private/*) at=private;; *) at=out;; esac
echo "${0##*/} $at" >> calls
"#;
/// The same for a tool that cannot read `$TMPDIR`.
const OUTSIDE: &str = r#"cd "${0%/*}/.."
case "$*" in */private/*) at=private;; *) at=out;; esac
echo "${0##*/} $at" >> calls
[ $at = out ] || { echo "no luck" >&2; exit 1; }
"#;
const FINDING: &str = r#"echo '{"matches":[{"vulnerability":{"severity":"High"}}]}'"#;

/// Pack `bin` into `out` in the new directory `dir`, with `$TMPDIR` at `private` there. Returns the
/// exit code, stderr and the calls of the tools.
fn pack_logged(
    dir: &std::path::Path,
    tools: &[(&str, &str)],
    flags: &str,
    bin: &str,
) -> (Option<i32>, String, String) {
    std::fs::create_dir_all(dir.join("private")).unwrap();
    let pack = format!(r#"umask 022; "$0" pack -n -o out --packages none {flags}"#);
    let out = Command::new("sh")
        .args(["-c", &pack, env!("CARGO_BIN_EXE_scratchsmith"), bin])
        .current_dir(dir)
        .env("TMPDIR", dir.join("private"))
        .env("PATH", fake_tools(dir, tools))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
    assert!(dir.join("out").join(staged_at(bin)).exists(), "{said}");
    (out.status.code(), said, calls.trim().replace('\n', ", "))
}

// TASK-396: a tool in a container can see only the directory of the project. 2.6.5 gave it a tree
// there, so such a pack must still work.
#[test]
fn a_tool_that_cannot_read_the_private_directory_gets_the_output_directory() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let outside = |rest: &str| format!("{OUTSIDE}{rest}");
    let cached = format!("cd \"${{0%/*}}/..\"; mkdir -p out/.cache; truncate -s 1G out/.cache/x\n{OUTSIDE}{FAKE_SYFT}");
    let sbom = r#"--sbom --sbom-file sbom.json "$1""#;
    for (name, tool, body, flags) in [
        ("strip", "strip", outside(""), r#"--strip "$1""#),
        ("upx", "upx", outside(""), r#"--upx "$1""#),
        ("ldconfig", "ldconfig", outside(LDCONFIG), r#""$1""#),
        ("syft", "syft", outside(FAKE_SYFT), sbom),
        (
            "grype",
            "grype",
            outside(r#"echo '{"matches":[]}'"#),
            r#"--scan "$1""#,
        ),
        // The cache of the failed syft is no part of the tree that `--max-size` counts.
        (
            "cache",
            "syft",
            cached,
            &*format!("--max-size 500MB {sbom}"),
        ),
    ] {
        let dir = tmp.path().join(name);
        let (code, said, calls) = pack_logged(&dir, &[(tool, &body)], flags, bin);
        assert_eq!(code, Some(0), "{name}: {said}");
        assert!(said.contains(&format!("({tool} failed")), "{said}");
        assert!(said.contains(": no luck), so the pack"), "{said}");
        assert!(said.contains(&format!("If {tool} cannot read ")), "{said}");
        assert!(said.contains("set TMPDIR to a writable directory that it can read, with room"));
        assert!(
            calls.starts_with(&format!("{tool} private")),
            "{name}: {calls}"
        );
        assert!(calls.ends_with(&format!("{tool} out")), "{name}: {calls}");
    }
}

#[test]
fn a_failed_tool_gets_a_second_run_and_a_gate_does_not() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let syft = format!("{LOGGED}{FAKE_SYFT}");
    let once = "syft private, grype private";
    // A grype that fails gets the arguments for an old version too.
    let twice = "syft private, grype private, grype private, syft out, grype out";
    for (name, grype, want, calls) in [
        (
            "broken",
            format!("{LOGGED}echo no luck >&2; exit 1"),
            "error: grype failed: no luck",
            "syft private, grype private, grype private, syft out, grype out, grype out",
        ),
        // The gate holds in the second run too.
        (
            "gate in place",
            format!("{OUTSIDE}{FINDING}"),
            "vulnerability scan failed",
            twice,
        ),
        (
            "gate",
            format!("{LOGGED}{FINDING}"),
            "vulnerability scan failed",
            once,
        ),
        // `fail-on-severity` in the config of grype.
        (
            "own gate",
            format!("{LOGGED}{FINDING}\nexit 2"),
            "error: grype failed",
            once,
        ),
    ] {
        let tools = [("syft", &*syft), ("grype", &*grype)];
        let flags = r#"--sbom --sbom-file sbom.json --scan --scan-fail-on high "$1""#;
        let (code, said, called) = pack_logged(&tmp.path().join(name), &tools, flags, bin);
        assert_eq!(code, Some(1), "{name}: {said}");
        assert!(said.contains(want), "{name}: {said}");
        assert_eq!(called, calls, "{name}: {said}");
        assert_eq!(said.contains("TMPDIR"), calls != once, "{name}: {said}");
    }
}

// Such a write comes after the rest of the pack, which a failure must not leave out.
#[test]
fn a_failed_write_of_the_sbom_to_a_device_leaves_a_finished_tree() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let syft = format!("{LOGGED}touch out/own\n{FAKE_SYFT}");
    let flags = r#"--tmp --sbom --sbom-file /dev/full "$1""#;
    let (code, said, calls) = pack_logged(tmp.path(), &[("syft", &syft)], flags, bin);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("error: writing the SBOM /dev/full: "),
        "{said}"
    );
    assert!(said.contains("did not stage out/own"), "{said}");
    assert_eq!(calls, "syft private", "{said}");
    let mode = std::fs::metadata(tmp.path().join("out/tmp")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o7777, 0o1777);
}

// What a pipe got cannot be taken back.
#[test]
fn a_pipe_gets_only_the_sbom_of_the_second_run() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let grype = format!(r#"{OUTSIDE}echo '{{"matches":[]}}'"#);
    let tools = [("syft", FAKE_SYFT), ("grype", &*grype)];
    let flags = r#"--sbom --sbom-file /dev/fd/3 --scan "$1" 3>&1 > /dev/null | cat > piped"#;
    let (_, said, calls) = pack_logged(tmp.path(), &tools, flags, bin);
    assert_eq!(calls, "grype private, grype private, grype out", "{said}");
    let piped = std::fs::read_to_string(tmp.path().join("piped")).unwrap();
    assert_eq!(piped, "{}\n", "{said}");
}

// TASK-396: ext4 gives an entry that is removed and made again its old inode number. `out/tmp` is
// empty in the tree, so only the directory itself can show the change. On a tmpfs, which repeats no
// number, this passes in any case.
#[test]
fn an_entry_that_is_removed_and_made_again_is_a_change() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (name, script) in [
        (
            "out/etc/passwd",
            "rm out/etc/passwd; echo own > out/etc/passwd",
        ),
        ("out/tmp", "rmdir out/tmp; mkdir out/tmp"),
        ("out/lnk", "rm out/lnk; ln -s /none out/lnk"),
    ] {
        // Not in `/tmp`, which can be a tmpfs.
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        std::os::unix::fs::symlink("usr", tmp.path().join("lnk")).unwrap();
        std::fs::create_dir(tmp.path().join("out")).unwrap();
        let shared = std::fs::Permissions::from_mode(0o777);
        std::fs::set_permissions(tmp.path().join("out"), shared).unwrap();
        // Later than the clock tick in which the copy made it.
        let tools = tempfile::tempdir().unwrap();
        let script = format!("sleep 0.1; cd '{}'; {script}", tmp.path().display());
        let out = pack_while(tools.path(), &script, bin)
            .current_dir(tmp.path())
            .args(["--tmp", "--symlinks", "preserve", "--add-file"])
            .arg(format!("{}/lnk:/lnk", tmp.path().display()))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{name}: {said}");
        let want = format!("something else changed {name} while");
        assert!(said.contains(&want), "{name}: {said}");
    }
}

// TASK-396: 2.6.5 left such a cache in the tree and exited 0. The staged tree is the same.
#[test]
fn a_tool_cache_in_the_output_directory_stays_with_a_warning() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let cache = r#"cache=${XDG_CACHE_HOME:-$HOME/.cache}; mkdir -p "$cache"; echo c > "$cache/x""#;
    for (name, script, var, value, there, shown) in [
        ("home", cache, "HOME", "out", "out/.cache/x", "out/.cache,"),
        (
            "below",
            cache,
            "HOME",
            "out/a/b",
            "out/a/b/.cache/x",
            "out/a,",
        ),
        (
            "staged",
            cache,
            "HOME",
            "out/etc",
            "out/etc/.cache/x",
            "out/etc/.cache,",
        ),
        ("xdg", cache, "XDG_CACHE_HOME", "out", "out/x", "out/x,"),
        (
            "db",
            "",
            "GRYPE_DB_CACHE_DIR",
            "out/db",
            "out/db/6",
            "out/db,",
        ),
        ("file", "touch out/f", "A", "", "out/f", "out/f,"),
        ("fifo", "mkfifo out/p", "A", "", "out/p", "out/p,"),
        ("link", "ln -s /none out/l", "A", "", "out/l", "out/l,"),
        (
            "two",
            "touch out/a out/b out/c",
            "A",
            "",
            "out/c",
            "out/a and 2 more,",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut pack = pack_while(tmp.path(), script, bin);
        let out = pack.env(var, tmp.path().join(value)).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{name}: {said}");
        let warning = format!("warning: the pack did not stage {shown}");
        assert!(said.starts_with(&warning), "{name}: {said}");
        assert_eq!(said.lines().count(), 1, "{name}: {said}");
        assert!(tmp.path().join(there).symlink_metadata().is_ok(), "{name}");
        assert!(
            tmp.path().join("out").join(staged_at(bin)).exists(),
            "{name}"
        );
    }
}

// TASK-396: another user could have moved a file of this user to a name of the tree. Where none
// can, the pack goes on as in 2.6.5: with the entry, or in place when it is there before the copy.
#[test]
fn an_entry_at_a_name_that_the_pack_copies_fails_the_pack_only_in_a_shared_directory() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc id binary to pack");
        return;
    };
    let own = "touch out/etc/other; rm out/etc/passwd 2> /dev/null; echo own > out/etc/passwd";
    let early = "mkdir out/etc; touch out/etc/other";
    for (name, mode, syft, ldconfig, code, want) in [
        ("shared", 0o777, own, None, 1, "changed out/etc/passwd "),
        (
            "private",
            0o755,
            own,
            None,
            0,
            "warning: something removed or replaced out/etc/passwd, so the SBOM and the scan do not \
             match the output directory\nwarning: the pack did not stage out/etc/other, so",
        ),
        (
            "shared, early",
            0o777,
            "",
            Some(early),
            1,
            "changed out/etc ",
        ),
        (
            "private, early",
            0o755,
            "",
            Some(early),
            0,
            "the pack stages it in out itself",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            tmp.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let out_dir = tmp.path().join("out");
        std::fs::create_dir(&out_dir).unwrap();
        std::fs::set_permissions(&out_dir, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .unwrap();
        let mut pack = pack_while(tmp.path(), &format!("echo >> calls; {syft}"), bin);
        if let Some(script) = ldconfig {
            // Only the first run, which is the one in the private directory.
            let body = format!("[ -e ran ] || {{ {script}; touch ran; }}\n{LDCONFIG}");
            fake_tools(tmp.path(), &[("ldconfig", &body)]);
        }
        let out = pack.output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{name}: {said}");
        assert!(said.contains(want), "{name}: {said}");
        assert!(!said.contains("deprecated"), "{name}: {said}");
        assert!(out_dir.join("etc/other").exists(), "{name}");
        assert!(out_dir.join(staged_at(bin)).exists(), "{name}");
        // One SBOM, of one tree.
        let calls = std::fs::read_to_string(tmp.path().join("calls")).unwrap_or_default();
        let once = usize::from(name != "shared, early");
        assert_eq!(calls.lines().count(), once, "{name}");
    }

    // `--max-size` counts such an early entry, as through 2.6.5.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        tmp.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let body = format!(
        "[ -e ran ] || {{ mkdir out/etc; truncate -s 1G out/etc/other; touch ran; }}\n{LDCONFIG}"
    );
    let out = Command::new("sh")
        .args(["-c", r#"umask 022; exec "$@""#, "sh"])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o", "out", "--packages", "none"])
        .args(["--max-size", "500MB", bin])
        .current_dir(tmp.path())
        .env("PATH", fake_tools(tmp.path(), &[("ldconfig", &body)]))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("the pack stages it in out itself"), "{said}");
    assert!(said.contains("--max-size"), "{said}");

    // With no SBOM and no scan, neither can be the cause.
    let tmp = tempfile::tempdir().unwrap();
    let body = format!("touch out/f\n{LDCONFIG}");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "-n", "-o", "out", "--packages", "none", bin])
        .current_dir(tmp.path())
        .env("PATH", fake_tools(tmp.path(), &[("ldconfig", &body)]))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(said, "warning: the pack did not stage out/f\n");
}

// TASK-396: no scan and no SBOM saw the entry of another user. A mount shows one without a second
// account: `/usr` belongs to the root of the host.
#[test]
fn an_entry_of_another_user_in_the_output_directory_fails_the_pack() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let mapped = r#"exec unshare -rm -- "$0" "$@""#;
    // Here the pack sees each user as 65534, and the outer namespace mounts for it.
    let unmapped = r#"exec unshare -rm sh -c '
        (for i in $(seq 99); do [ -e go ] && break; sleep 0.1; done
        mount --bind /usr out/theirs; touch done) &
        exec unshare -U -- "$0" "$@"' "$0" "$@""#;
    let no_map = r#"exec unshare -U -- "$0" "$@""#;
    let mounted = "touch go; for i in $(seq 99); do [ -e done ] && break; sleep 0.1; done";
    for (name, wrap, script, code) in [
        ("mapped", mapped, "mount --bind /usr out/theirs", 1),
        ("mapped, own", mapped, "", 0),
        ("unmapped", unmapped, mounted, 1),
        ("unmapped, own", no_map, "", 0),
        // None of these can be opened.
        (
            "unmapped, link",
            no_map,
            "rmdir out/theirs; ln -s /none out/theirs",
            0,
        ),
        (
            "unmapped, file",
            no_map,
            "rmdir out/theirs; touch out/theirs; chmod 0 out/theirs",
            0,
        ),
    ] {
        let mut can = Command::new("unshare");
        can.args(["-rm", "unshare", "-U", "true"]);
        if !can.status().is_ok_and(|status| status.success()) {
            skip_required("no unprivileged user namespace for `unshare`");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let pack = pack_while(tmp.path(), &format!("mkdir out/theirs; {script}"), bin);
        let mut run = Command::new("sh");
        run.args(["-c", wrap]).arg(pack.get_program());
        run.args(pack.get_args()).current_dir(tmp.path());
        run.envs(pack.get_envs().filter_map(|(k, v)| Some((k, v?))));
        let out = run.output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{name}: {said}");
        let want = if code == 0 {
            "did not stage out/theirs,"
        } else {
            "something else changed out/theirs "
        };
        assert!(said.contains(want), "{name}: {said}");
    }
}

// TASK-486: records that only the SBOM and the scan read stay in the tree until both are done,
// and are gone after the pack, also when one of the two fails.
#[test]
fn the_package_records_outlive_the_sbom_and_the_scan_and_no_more() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("no dpkg database on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let failing = format!("{FAKE_RECORD_READER}\n").replace("\nexit 0\n", "\nexit 3\n");
    assert!(failing.ends_with("exit 3\n"), "{failing}");
    let ok = FAKE_RECORD_READER;
    for (name, syft, grype, asked) in [
        ("both", ok, ok, "syft records\ngrype records\n"),
        // The second time in the output directory itself.
        ("no-sbom", &failing, ok, "syft records\nsyft records\n"),
        // This grype gives its report too, so its exit code is a gate.
        ("no-scan", ok, &failing, "syft records\ngrype records\n"),
    ] {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let tools = fake_tools(&dir, &[("syft", syft), ("grype", grype)]);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--sbom", "--scan", "--sbom-file"])
            .arg(dir.join("sbom.json"))
            .arg("-o")
            .arg(dir.join("out"))
            .arg(bin)
            .env("PATH", &tools)
            .env("ASKED", dir.join("asked"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), name == "both", "{name}: {stderr}");
        let log = std::fs::read_to_string(dir.join("asked")).unwrap();
        assert_eq!(log, asked, "{name}: {stderr}");
        assert!(dir.join("out/etc/passwd").exists(), "{name}: {stderr}");
        assert!(!dir.join("out/var/lib/dpkg").exists(), "{name}: {stderr}");
    }
}

// TASK-703: the records that only the SBOM reads are gone before the archive is written.
#[test]
fn an_oci_archive_holds_no_package_records_after_an_sbom() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("no dpkg database on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let archive = tmp.path().join("app.tar");
    let asked = tmp.path().join("asked");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--sbom", "--sbom-file"])
        .arg(tmp.path().join("sbom.json"))
        .arg("--oci-archive")
        .arg(&archive)
        .arg(bin)
        .env(
            "PATH",
            fake_tools(tmp.path(), &[("syft", FAKE_RECORD_READER)]),
        )
        .env("ASKED", &asked)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    // They were in the tree when syft read it.
    assert_eq!(std::fs::read_to_string(&asked).unwrap(), "syft records\n");
    let (_, paths) = oci_config_and_paths(&archive);
    assert!(paths.iter().any(|p| p == "etc/passwd"), "{paths:?}");
    let left = |p: &String| p.starts_with("var/lib") || p == "etc/os-release";
    assert!(!paths.iter().any(left), "{paths:?}");
}

// TASK-486: the --upx warning points at --smoke, unless the pack already runs it.
#[test]
fn the_upx_warning_names_smoke_only_when_it_is_off() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    // The fake engine takes the image, and its `run` exits 0.
    let tools = fake_tools(tmp.path(), &[("upx", "exit 0"), ("docker", "exit 0")]);
    for (extra, hint) in [(&[][..], true), (&["--smoke"][..], false)] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--format", "json", "--upx", "--packages", "none"])
            .args(extra)
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{extra:?}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let warnings = report["warnings"].to_string();
        assert!(warnings.contains("--upx compresses the binary"), "{report}");
        assert_eq!(warnings.contains("with --smoke"), hint, "{report}");
    }
}

// TASK-1181. A terminal sends its Ctrl-C to scratchsmith and to a tool in its process group at
// once, as `kill -INT 0` does here. The failed tool must not end scratchsmith with exit 1. Several
// rounds, because that took a race with the signal thread.
#[test]
fn a_ctrl_c_that_ends_strip_or_the_load_ends_scratchsmith_by_the_signal() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let tmp = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no id binary to pack");
        return;
    };
    let interrupt = "kill -INT 0; sleep 5";
    for (tool, extra) in [("strip", &["--strip"][..]), ("docker", &[][..])] {
        let dir = tmp.path().join(tool);
        let tools = fake_tools(&dir, &[("docker", "exit 0"), (tool, interrupt)]);
        for round in 0..20 {
            // With the default action of SIGINT, whatever this run itself started with. Every other
            // round has the output filters of GitHub Actions, whose threads can get the signal.
            let actions = ["GITHUB_ACTIONS=", "GITHUB_ACTIONS=true"][round % 2];
            let out = Command::new("env")
                .args(["--default-signal=INT", actions])
                .arg(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--packages", "none"])
                .args(extra)
                .arg(&bin)
                .env("PATH", &tools)
                // A pack that a signal ends leaves its stage behind.
                .env("TMPDIR", &dir)
                .process_group(0)
                .output()
                .unwrap();
            let signal = out.status.signal();
            assert_eq!(signal, Some(libc::SIGINT), "{tool}, round {round}: {out:?}");
        }
    }
}

// A fake engine. It logs each call to `$FAKE_LOG`, its `run` prints `$FAKE_SAYS` and exits
// `$FAKE_RUN`, and its `inspect` prints `$FAKE_STARTED`, or fails as for no container when that is
// `none`. Its `rm` prints the name, or fails with the text of `$FAKE_RM`. nerdctl's exits 0 then
// too. With `$FAKE_OLD`, its `run` refuses `--pull=never` with that text and `$FAKE_OLD_CODE`.
const FAKE_ENGINE: &str = r#"echo "$@" >> "$FAKE_LOG"
case "$1" in
run) if [ -n "$FAKE_OLD" ] && [ "$2" = --pull=never ]; then
        echo "$FAKE_OLD" >&2; exit "$FAKE_OLD_CODE"; fi
    echo "words of the run $FAKE_SAYS" >&2; exit "$FAKE_RUN" ;;
inspect) if [ "$FAKE_STARTED" = none ]; then echo "no such object" >&2; exit 1; fi
    echo "$FAKE_STARTED" ;;
rm) if [ -z "$FAKE_RM" ]; then echo "$3"; exit; fi
    echo "$FAKE_RM" >&2; case "$0" in */nerdctl) ;; *) exit 1 ;; esac ;;
esac"#;

// Run `pack --smoke` on `bin` with `FAKE_ENGINE` as `engine`: the output and the logged calls.
fn fake_smoke(bin: &std::path::Path, engine: &str, envs: &[(&str, &str)]) -> (Output, Vec<String>) {
    fake_smoke_with(bin, engine, envs, &[])
}

// `fake_smoke` with more arguments of `pack`.
fn fake_smoke_with(
    bin: &std::path::Path,
    engine: &str,
    envs: &[(&str, &str)],
    args: &[&str],
) -> (Output, Vec<String>) {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("log");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--smoke", "--packages", "none", "--runtime", engine])
        .args(args)
        .arg(bin)
        .env("PATH", fake_tools(tmp.path(), &[(engine, FAKE_ENGINE)]))
        .env("FAKE_LOG", &log)
        .envs(envs.iter().copied())
        .output()
        .unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    (out, calls.lines().map(String::from).collect())
}

// `fake_smoke` for a pack that must pass: the standard error and the logged calls.
fn smoke_with_fake(
    bin: &std::path::Path,
    engine: &str,
    code: &str,
    started: &str,
    rm: &str,
) -> (String, Vec<String>) {
    let envs = [
        ("FAKE_RUN", code),
        ("FAKE_STARTED", started),
        ("FAKE_RM", rm),
    ];
    let (out, calls) = fake_smoke(bin, engine, &envs);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{engine} {code} {started}: {stderr}");
    (stderr, calls)
}

// TASK-415: a 125 warns only when the engine does not say that the container started. The
// container is removed in every case, by the name that `run` gave it.
#[test]
fn a_smoke_run_that_exits_125_warns_only_when_the_container_never_started() {
    let built = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(built.path()) else {
        return skip_required("no program to pack");
    };
    // What each engine answered on a real host for a container that ran, and one that did not.
    for (engine, ran, never) in [
        (
            "docker",
            "2026-12-22T09:13:10.379108087Z",
            "0001-01-01T00:00:00Z",
        ),
        (
            "podman",
            "2026-12-22 01:13:17.789920954 -0800 PST",
            "0001-01-01 00:00:00 +0000 UTC",
        ),
        ("nerdctl", "exited|", "|failed to create shim task"),
    ] {
        for (code, started, warns) in [
            ("125", ran, false),
            ("125", never, true),
            ("125", "none", true),
            ("3", ran, false),
        ] {
            let case = format!("{engine} {code} {started:?}");
            let (stderr, calls) = smoke_with_fake(&bin, engine, code, started, "");
            assert_eq!(stderr.contains("exited 125"), warns, "{case}: {stderr}");
            assert_eq!(
                stderr.contains("words of the run"),
                warns,
                "{case}: {stderr}"
            );
            let run = calls.iter().find(|c| c.starts_with("run ")).unwrap();
            assert!(!run.contains("--rm"), "{case}: {run}");
            // TASK-751: `docker` can be podman, whose `rm -f` else waits 10 s.
            let no_wait = run.contains("--stop-timeout 0");
            assert_eq!(no_wait, engine != "nerdctl", "{case}: {run}");
            let name = run
                .split(' ')
                .find(|a| a.starts_with("scratchsmith-smoke-"))
                .unwrap();
            let image = run.split(' ').next_back().unwrap();
            assert_eq!(
                calls[calls.len() - 2..],
                [format!("rm -f {name}"), format!("rmi {image}")],
                "{case}: {calls:?}"
            );
            let asked = calls.iter().any(|c| c.starts_with("inspect "));
            assert!(asked, "{case}: {calls:?}");
        }
    }
}

// TASK-746, TASK-762: nerdctl exits 1 for its own failure, as a program can, and docker does so when
// its daemon is gone. Only a clear answer that the container never started fails the pack.
#[test]
fn a_smoke_run_that_exits_1_fails_only_when_the_container_never_started() {
    let built = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(built.path()) else {
        return skip_required("no program to pack");
    };
    let fatal = "level=fatal msg=\"no users found\"";
    for (engine, says, answer, code, warns) in [
        ("nerdctl", "", "exited|", 0, false),
        ("nerdctl", fatal, "none", 1, false),
        ("nerdctl", fatal, "|failed to create shim task", 1, false),
        ("nerdctl", "", "none", 0, true),
        ("nerdctl", fatal, "|", 0, true),
        ("docker", "", "2026-12-22T09:13:10.379108087Z", 0, false),
        ("docker", "", "0001-01-01T00:00:00Z", 1, false),
        ("docker", "", "none", 0, true),
        ("podman", "", "0001-01-01 00:00:00 +0000 UTC", 1, false),
        ("podman", "", "none", 0, true),
    ] {
        let envs = [
            ("FAKE_RUN", "1"),
            ("FAKE_SAYS", says),
            ("FAKE_STARTED", answer),
        ];
        let (out, calls) = fake_smoke(&bin, engine, &envs);
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let case = format!("{engine} {says:?} {answer:?}: {stdout}{stderr}");
        assert_eq!(out.status.code(), Some(code), "{case}");
        let ok = code == 0 && !warns;
        assert_eq!(stdout.contains("smoke-run ok"), ok, "{case}");
        let failed = stderr.contains(&format!("{engine} did not start the container"));
        assert_eq!(failed, code == 1, "{case}");
        assert_eq!(stderr.contains("may not have run"), warns, "{case}");
        assert!(calls.iter().any(|c| c.starts_with("rm -f ")), "{calls:?}");
    }
}

// What the podman of `FAKE_ENGINE` says if the kernel refused the program `app` under crun.
const REFUSED_BY_CRUN: [(&str, &str); 3] = [
    ("FAKE_RUN", "1"),
    (
        "FAKE_SAYS",
        "\nexec container process `/usr/bin/app`: Exec format error",
    ),
    ("FAKE_STARTED", "2026-12-22 01:13:17.789920954 -0800 PST"),
];
const PASSES_REFUSED: &str = "warning: the kernel refused the program, so it did not start. The smoke-run \
                              passes only because this pack gave a warning before the run. That is deprecated, \
                              and 3.0 will fail the pack. Its messages:";

// A static program for this host, which no engine runs.
fn static_elf_of_the_host() -> Vec<u8> {
    let mut elf = tiny_static_elf();
    if cfg!(target_arch = "aarch64") {
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    }
    elf
}

// TASK-1207: a program that the kernel refused fails the pack, also if crun names the file that it
// found for the entrypoint, or if a musl-built tini of `--init` says it. A run that had a warning
// still passes.
#[test]
fn a_program_that_the_kernel_refused_fails_the_smoke_run_under_crun_and_a_musl_tini() {
    let tmp = tempfile::tempdir().unwrap();
    let elf = static_elf_of_the_host();
    let bin = tmp.path().join("app");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::write(&bin, &elf).unwrap();
    std::fs::write(root.join("usr/bin/tini-static"), &elf).unwrap();
    let sysroot = format!("--sysroot={}", root.display());
    let crun = |path: &str| {
        format!("\n  \"msg\": \"exec container process `{path}`: Exec format error\",")
    };
    let found = crun("/usr/bin/app");
    let tini = "\n[FATAL tini (7)] exec app failed: Exec format error";
    let (ran, never) = (
        "2026-12-22 01:13:17.789920954 -0800 PST",
        "0001-01-01 00:00:00 +0000 UTC",
    );
    let with_init = ["--init", &sysroot, "--entrypoint", "app"];
    let with_init_as_root = ["--init", &sysroot, "--entrypoint", "app", "--user", "root"];
    let found_as_root = ["--entrypoint", "/usr/bin/app", "--user", "root"];
    let bare = ["--entrypoint", "app"];
    for (args, says, run, started, code) in [
        (&bare[..], &*found, "1", ran, 1),
        (
            &["--entrypoint", "./app"],
            &crun("/usr/bin/./app"),
            "1",
            ran,
            1,
        ),
        (&with_init, tini, "1", ran, 1),
        (&with_init_as_root, tini, "1", ran, 0),
        // 2.11.0 failed it too, so a warning changes nothing.
        (&found_as_root, &found, "1", ran, 1),
        // The program started: it speaks of another file, or exits 0.
        (&bare, &crun("/usr/bin/helper"), "1", ran, 0),
        (&with_init, &tini.replace("app", "/helper"), "1", ran, 0),
        (&bare, &found, "0", ran, 0),
        (&with_init, tini, "0", ran, 0),
        // `--init` added no tini.
        (&bare, tini, "1", ran, 0),
        // These had a warning.
        (&bare, &found, "125", never, 0),
        (&bare, &found, "1", "none", 0),
        (&with_init, tini, "1", "none", 0),
    ] {
        let envs = [
            ("FAKE_RUN", run),
            ("FAKE_SAYS", says),
            ("FAKE_STARTED", started),
        ];
        let (out, _) = fake_smoke_with(&bin, "podman", &envs, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let case = format!("{args:?} {says:?} {run} {started:?}: {stderr}");
        assert_eq!(out.status.code(), Some(code), "{case}");
        let failed = stderr.contains("smoke-run failed: the image could not start the binary");
        assert_eq!(failed, code == 1, "{case}");
        let passes = stderr.contains(PASSES_REFUSED);
        assert_eq!(passes, args == with_init_as_root, "{case}");
        let ok = String::from_utf8_lossy(&out.stdout).contains("smoke-run ok");
        assert!(!(ok && passes), "{case}");
    }
}

// TASK-1206: as above, but the engine's command has not ended at the time limit. Here it ends when the
// container is removed.
#[test]
fn a_program_that_crun_or_a_musl_tini_refused_fails_the_smoke_run_at_the_time_limit_too() {
    const PODMAN: &str = r#"case "$1" in
run) echo "$SAYS" >&2; echo $$ > "$PID"; exec sleep 60 ;;
inspect) [ -n "$STATE" ] || exit 1; echo "2026-12-22 01:13:17.789920954 -0800 PST|$STATE" ;;
rm) kill "$(cat "$PID")"; echo "$3" ;;
esac"#;
    let tmp = tempfile::tempdir().unwrap();
    let elf = static_elf_of_the_host();
    let bin = tmp.path().join("app");
    let root = tmp.path().join("root");
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::write(&bin, &elf).unwrap();
    std::fs::write(root.join("usr/bin/tini-static"), &elf).unwrap();
    let sysroot = format!("--sysroot={}", root.display());
    let path = fake_tools(tmp.path(), &[("podman", PODMAN)]);
    let crun = "exec container process `/usr/bin/app`: Exec format error";
    let tini = "[FATAL tini (7)] exec app failed: Exec format error";
    let failed = "error: smoke-run failed: the image could not start the binary. Its messages:";
    let unclear =
        "warning: the kernel refused the program, so it did not start, but the smoke-run did \
                   not end within its time limit. Its messages:";
    // Side by side, because each one waits for the limit.
    let mut packs = Vec::new();
    for (says, init) in [(crun, &[][..]), (tini, &["--init", &sysroot])] {
        for (user, state, code, line) in [
            ("65532", "exited|1", 1, failed),
            // The pack warns of this user.
            ("root", "exited|1", 0, PASSES_REFUSED),
            ("65532", "", 0, unclear),
            ("65532", "running|1", 0, ""),
        ] {
            let pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args([
                    "pack",
                    "--smoke",
                    "--packages",
                    "none",
                    "--runtime",
                    "podman",
                ])
                .args(["--entrypoint", "app", "--user", user])
                .args(init)
                .arg(&bin)
                .env("PATH", &path)
                .env("PID", tmp.path().join(packs.len().to_string()))
                .env("SAYS", says)
                .env("STATE", state)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            packs.push((format!("{says} {user} {state:?}"), code, line, says, pack));
        }
    }
    for (case, code, line, says, pack) in packs {
        let out = pack.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{case}: {stderr}");
        assert!(stderr.contains(line), "{case}: {stderr}");
        assert_eq!(stderr.contains(says), !line.is_empty(), "{case}: {stderr}");
        let ok = String::from_utf8_lossy(&out.stdout).contains("smoke-run ok");
        assert_eq!(ok, line.is_empty(), "{case}");
    }
}

// TASK-1207 (decision-316): in 2.x the run of a refused program passes if the pack gave any warning of its own
// before it. Only the line about the NSS modules of a static program does not count.
#[test]
fn a_refused_program_passes_the_smoke_run_only_after_a_warning_of_the_pack() {
    let Some((dynamic, _)) = common::glibc_fixture() else {
        return skip_required("no glibc host");
    };
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name).display().to_string();
    std::fs::write(at("static"), static_elf_of_the_host()).unwrap();
    std::fs::create_dir(at("set-up")).unwrap();
    std::fs::write(at("set-up/.syft.yaml"), "log: {}\n").unwrap();
    let syft = format!("echo 'warning: odd' >&2\n{FAKE_SYFT}");
    let tools = [("podman", FAKE_ENGINE), ("syft", &syft)];
    let tools = fake_tools(tmp.path(), &tools);
    let nss = "warning: no NSS modules staged";
    for (dir, app, args, warning) in [
        ("", dynamic, &[][..], None),
        ("", &at("static"), &[], None),
        // That of a tool.
        ("", &at("static"), &["--sbom"], None),
        // On standard error at once.
        (
            "",
            &at("static"),
            &["--workdir", "data"],
            Some("a relative --workdir"),
        ),
        // For the report.
        ("", dynamic, &["--user", "root"], Some("as root")),
        (
            "set-up",
            &at("static"),
            &["--sbom"],
            Some("syft does not read .syft.yaml"),
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(at(dir))
            .args(["pack", "--smoke", "--packages", "none", "--format", "json"])
            .args(["--runtime", "podman", "--entrypoint", "app", app])
            .args(args)
            .env("PATH", &tools)
            .env("FAKE_LOG", at("log"))
            .envs(REFUSED_BY_CRUN)
            .output()
            .unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        let case = format!("{app} {args:?}: {stdout}{stderr}");
        let code = i32::from(warning.is_none());
        assert_eq!(out.status.code(), Some(code), "{case}");
        assert_eq!(stderr.contains(PASSES_REFUSED), code == 0, "{case}");
        assert!(!stdout.contains("the kernel refused"), "{case}");
        if let Some(warning) = warning {
            assert!(format!("{stdout}{stderr}").contains(warning), "{case}");
            assert!(stdout.contains("\"smoke_ok\": true"), "{case}");
        } else {
            // No report has the warnings, so they come before the error.
            let (before, _) = stderr.split_once("error: smoke-run failed").unwrap();
            assert_eq!(before.contains(nss), app != dynamic, "{case}");
        }
    }
}

// TASK-1207: a warning of one round of `--watch` says nothing of the next one.
#[test]
fn a_warning_of_an_earlier_watch_round_does_not_pass_a_refused_program() {
    let Some((fixture, loader)) = common::glibc_fixture() else {
        return skip_required("no glibc host");
    };
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    let good = std::fs::read(fixture).unwrap();
    let mut bad = good.clone();
    let path = format!("{loader}\0");
    let at = bad.windows(path.len()).position(|w| w == path.as_bytes());
    // No NUL at the end of the loader path: a warning on standard error.
    bad[at.unwrap() + loader.len()] = b'x';
    std::fs::write(&app, bad).unwrap();
    let stderr_path = tmp.path().join("stderr");
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--watch", "--smoke", "--packages", "none"])
            .args(["--runtime", "podman", "--entrypoint", "app"])
            .arg(&app)
            .env("PATH", fake_tools(tmp.path(), &[("podman", FAKE_ENGINE)]))
            .env("FAKE_LOG", tmp.path().join("log"))
            .envs(REFUSED_BY_CRUN)
            .env_remove("GITHUB_ACTIONS")
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap(),
    );
    let round = |n: usize| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            if stderr.matches("press Ctrl-C to stop\n").count() >= n {
                return stderr;
            }
            assert!(std::time::Instant::now() < deadline, "round {n}: {stderr}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    let first = round(1);
    assert!(
        first.contains("so the kernel refuses to start it"),
        "{first}"
    );
    assert!(first.contains(PASSES_REFUSED), "{first}");
    let rebuilt = tmp.path().join("app.new");
    std::fs::write(&rebuilt, good).unwrap();
    std::fs::rename(&rebuilt, &app).unwrap();
    let both = round(2);
    let second = &both[first.len()..];
    assert!(second.contains("error: smoke-run failed"), "{second}");
    assert!(!second.contains("warning: "), "{second}");
}

// TASK-1179: an exit code that stands for a crash warns, and the pack passes.
#[test]
fn a_smoke_run_that_probably_crashed_warns_and_passes() {
    let built = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(built.path()) else {
        return skip_required("no program to pack");
    };
    let started = "2026-12-22T09:13:10.379108087Z";
    for (code, signal) in [
        ("132", Some("SIGILL")),
        ("133", Some("SIGTRAP")),
        ("134", Some("SIGABRT")),
        ("135", Some("SIGBUS")),
        ("136", Some("SIGFPE")),
        ("139", Some("SIGSEGV")),
        ("159", Some("SIGSYS")),
        ("1", None),
        ("129", None),
        ("130", None),
        ("137", None),
        ("141", None),
        ("143", None),
        ("255", None),
    ] {
        let envs = [("FAKE_RUN", code), ("FAKE_STARTED", started)];
        let (out, _) = fake_smoke(&bin, "docker", &envs);
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        let case = format!("{code}: {stdout}{stderr}");
        assert_eq!(out.status.code(), Some(0), "{case}");
        assert_eq!(stdout.contains("smoke-run ok"), signal.is_none(), "{case}");
        let Some(signal) = signal else {
            assert_eq!(stderr, "", "{case}");
            continue;
        };
        assert!(
            stdout.contains("may not have started or probably crashed"),
            "{case}"
        );
        let warning = format!(
            "warning: the smoke-run exited {code}, which usually means that the program crashed \
             ({signal})."
        );
        assert!(stderr.contains(&warning), "{case}");
        assert!(stderr.contains("words of the run"), "{case}");
        assert!(!stderr.contains("3.0"), "{case}");
    }
}

// TASK-816: an engine too old for `--pull=never` still runs the image, and a broken one still fails.
#[test]
fn an_engine_too_old_for_pull_never_runs_the_image_without_it() {
    let built = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(built.path()) else {
        return skip_required("no program to pack");
    };
    for (engine, old_code, old) in [
        ("docker", "125", "unknown flag: --pull"),
        (
            "podman",
            "125",
            "Error: invalid argument \"never\" for \"--pull\" flag: strconv.ParseBool",
        ),
        ("nerdctl", "1", "level=fatal msg=\"unknown flag: --pull\""),
    ] {
        for (run, code) in [("0", 0), ("127", 1)] {
            let envs = [
                ("FAKE_RUN", run),
                ("FAKE_STARTED", "none"),
                ("FAKE_OLD", old),
                ("FAKE_OLD_CODE", old_code),
            ];
            let (out, calls) = fake_smoke(&bin, engine, &envs);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{engine} {run}: {stderr}");
            assert!(!stderr.contains("--pull"), "{engine} {run}: {stderr}");
            let runs: Vec<_> = calls.iter().filter(|c| c.starts_with("run ")).collect();
            assert_eq!(runs.len(), 2, "{calls:?}");
            assert!(!runs[1].contains("--pull"), "{calls:?}");
        }
    }
}

// TASK-415: a container that stays is named, and one that was never made is no failure.
#[test]
fn a_smoke_container_that_is_not_removed_is_named() {
    let built = tempfile::tempdir().unwrap();
    let Some(bin) = small_program(built.path()) else {
        return skip_required("no program to pack");
    };
    for engine in ["docker", "nerdctl"] {
        let (stderr, _) = smoke_with_fake(&bin, engine, "0", "", "the daemon is busy");
        let fix = format!("Remove it with `{engine} rm -f scratchsmith-smoke-");
        assert!(stderr.contains(&fix), "{stderr}");
        assert!(stderr.contains("the daemon is busy"), "{stderr}");
        for gone in ["Error: No such container: scratchsmith-smoke-1-2", ""] {
            let (stderr, _) = smoke_with_fake(&bin, engine, "0", "", gone);
            assert_eq!(stderr, "", "{engine} {gone:?}");
        }
    }
}

// TASK-415: the engine owns the container, so a signal that ends the pack must also remove it.
// The CLI ignores the signal, as it does while PID 1 of the container ignores it. The container goes
// before the second name of its image: nerdctl does not remove the name of an image in use.
#[test]
fn a_signal_during_the_smoke_run_removes_the_container() {
    use std::os::unix::process::ExitStatusExt;
    let Some(bin) = small_fixture() else {
        return skip_required("no id binary to pack");
    };
    let engine = r#"echo "$@" >> "$FAKE_LOG"
case "$1" in
run) trap '' TERM INT; echo $$ > "$FAKE_PID"; exec sleep 60 ;;
rm) echo "$3" ;;
rmi) echo "$2" ;;
esac"#;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let tmp = tempfile::tempdir().unwrap();
        let (log, pid) = (tmp.path().join("log"), tmp.path().join("pid"));
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--smoke", "--packages", "none"])
            .arg(bin)
            .env("PATH", fake_tools(tmp.path(), &[("docker", engine)]))
            .env("FAKE_LOG", &log)
            .env("FAKE_PID", &pid)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let started = || std::fs::read_to_string(&pid).is_ok_and(|p| p.ends_with('\n'));
        while !started() && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = Command::new("kill")
            .args([format!("-{signal}"), pack.id().to_string()])
            .status();
        let status = pack.wait().unwrap();
        let cli = std::fs::read_to_string(&pid).expect("the fake engine did not start");
        assert_eq!(status.signal(), Some(signal), "{status}");
        assert!(
            common::ended(cli.trim().parse().unwrap()),
            "the engine's CLI still runs"
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        let name = calls
            .split([' ', '\n'])
            .find(|a| a.starts_with("scratchsmith-smoke-"))
            .unwrap();
        let calls: Vec<&str> = calls.lines().collect();
        let [.., rm, rmi] = calls[..] else {
            panic!("{calls:?}")
        };
        assert_eq!(rm, format!("rm -f {name}"), "{calls:?}");
        assert!(
            rmi.starts_with("rmi localhost/scratchsmith-smoke:"),
            "{calls:?}"
        );
    }
}

// TASK-486: the warnings about the package records come last of the package warnings.
#[test]
fn the_package_record_warnings_follow_the_lookup_warnings() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let warnings = |stdout: &[u8], expected: [&str; 2]| {
        let report: serde_json::Value = serde_json::from_slice(stdout).unwrap();
        let warnings = rpm_host_warnings(&report);
        assert_eq!(warnings.len(), 2, "{warnings:#?}");
        for (warning, part) in warnings.iter().zip(expected) {
            assert!(warning.contains(part), "no {part:?} here: {warnings:#?}");
        }
    };

    // `image`: the records stay. An rpm host with a Berkeley DB, whose main file is `Packages`.
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let rpmdb = r#"case "$1" in
  --exportdb) /bin/cat "$FAKE_HEADERS" ;;
  --importdb) /bin/cat > /dev/null; /bin/mkdir -p "$3$FAKE_DB"; echo data > "$3$FAKE_DB/Packages" ;;
esac"#;
    fake_tools_dir(tmp.path(), &[("rpmdb", rpmdb)]);
    let out = rpm
        .command()
        .args(["pack", "--no-build", "--format", "json"])
        .args(["--packages", "sbom,image", "-o"])
        .arg(tmp.path().join("out"))
        .arg(small_fixture().unwrap())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    warnings(
        &out.stdout,
        [
            "--packages sbom: neither --sbom nor --scan is on",
            "rpm database is a Berkeley DB",
        ],
    );

    // The default `sbom`: the records go, and here they cannot be made at all.
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(tmp.path(), &[("syft", FAKE_RECORD_READER)]);
    let mine = tmp.path().join("we*rd");
    std::fs::write(&mine, "mine\n").unwrap();
    let add = format!("{}:/var/lib/dpkg/status.d/libc6", mine.display());
    let args = ["--format", "json", "--sbom", "--add-file", &add];
    let (stdout, _, asked) = pack_with_fakes(tmp.path(), &tools, "default", &args);
    warnings(
        stdout.as_bytes(),
        [
            "these files were not looked up",
            "the SBOM and the scan see no package records",
        ],
    );
    // `seen` counts any file there, and this one is the user's.
    assert_eq!(asked, "syft records\n");
}

#[test]
fn the_packages_default_is_quiet_without_a_database_or_a_reader() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // No dpkg and no rpm database, whatever the real host has.
    let tools = fake_tools(
        tmp.path(),
        &[
            ("dpkg-query", "exit 1"),
            ("rpm", "exit 1"),
            ("syft", FAKE_RECORD_READER),
            ("grype", FAKE_RECORD_READER),
        ],
    );
    let pack = |name: &str, extra: &[&str]| pack_with_fakes(tmp.path(), &tools, name, extra);

    // The default `sbom` has a reader but no database: the pack works and says nothing.
    let (stdout, said, asked) = pack("no-db", &["--format", "json", "--sbom", "--scan"]);
    assert!(!said.contains("--packages"), "{said}");
    assert_eq!(asked, "syft bare\ngrype bare\n", "grype reads the tree too");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(report["packages"].is_null(), "{stdout}");
    // The default `sbom` with neither --sbom nor --scan has no reader, and does not warn.
    let (_, said, _) = pack("no-reader", &[]);
    assert!(!said.contains("--packages"), "{said}");
    let (_, said, _) = pack("no-reader-json", &["--format", "json"]);
    assert!(!said.contains("--packages"), "{said}");
}

#[test]
fn the_report_names_the_packages_that_own_the_bundled_files() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("no dpkg database on this host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let pack = |name: &str, extra: &[&str]| -> (serde_json::Value, std::path::PathBuf) {
        let rootfs = tmp.path().join(name);
        let mut args = vec![
            "pack",
            "--format",
            "json",
            "-n",
            "-o",
            rootfs.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        args.push(bin);
        let out = run(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        (serde_json::from_slice(&out.stdout).unwrap(), rootfs)
    };

    // Default: the report output is on. libc is bundled into every dynamic image, and on a
    // dpkg host exactly one package owns it.
    let (report, rootfs) = pack("default", &[]);
    let packages = report["packages"].as_array().expect("packages is a list");
    let libc = packages
        .iter()
        .find(|p| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_str().unwrap().ends_with("/libc.so.6"))
        })
        .unwrap_or_else(|| panic!("no package owns libc.so.6: {packages:?}"));
    assert_eq!(libc["type"], "deb");
    for field in ["name", "version", "arch", "source"] {
        assert!(
            libc[field].as_str().is_some_and(|s| !s.is_empty()),
            "{field} must be a non-empty string: {libc}"
        );
    }
    // `files` are image paths, so they join with the rest of the report. The loader shows
    // it: dpkg is asked about its real file, and the report names where the image has it.
    let loader = report["interpreter"].as_str().expect("id is dynamic");
    assert!(
        packages
            .iter()
            .flat_map(|p| p["files"].as_array().unwrap())
            .any(|f| f == loader),
        "the loader {loader} must appear under its image path: {packages:?}"
    );
    for file in packages.iter().flat_map(|p| p["files"].as_array().unwrap()) {
        assert!(
            rootfs
                .join(file.as_str().unwrap().trim_start_matches('/'))
                .exists(),
            "{file} is named in the report and must be in the image"
        );
    }
    // The default records nothing in the tree: the report is its only output.
    assert!(!rootfs.join("var/lib/dpkg").exists());
    assert!(!rootfs.join("etc/os-release").exists());

    // `image` alone: the records and the distribution name stay in the image, and the
    // report output is off, which reads as null and not as an empty list.
    let (report, rootfs) = pack("image", &["--packages", "image"]);
    assert!(report["packages"].is_null(), "{}", report["packages"]);
    let name = libc["name"].as_str().unwrap();
    let record = std::fs::read_to_string(rootfs.join("var/lib/dpkg/status.d").join(name))
        .unwrap_or_else(|e| panic!("no record for {name}: {e}"));
    assert!(
        record.starts_with(&format!("Package: {name}\n")),
        "{record}"
    );
    assert!(rootfs.join("etc/os-release").is_file());

    // `none`: nothing is looked up and nothing is written.
    let (report, rootfs) = pack("none", &["--packages", "none"]);
    assert!(report["packages"].is_null());
    assert!(!rootfs.join("var/lib/dpkg").exists());

    // `none` must stand alone. That is a usage error.
    let out = run(&["pack", "--packages", "none,sbom", "-n", "-o", "/tmp/x", bin]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn the_sbom_names_the_owning_packages_and_the_image_does_not_keep_the_records() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("no dpkg database on this host");
        return;
    }
    if !common::syft_available() {
        skip_required("no syft to generate the SBOM");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // Count the Debian packages an SBOM names. A component only counts with a `pkg:deb/`
    // package URL that carries a distribution: without one a scanner cannot match it.
    let deb_packages = |name: &str, extra: &[&str]| -> (usize, std::path::PathBuf) {
        let rootfs = tmp.path().join(name);
        let sbom = tmp.path().join(format!("{name}.json"));
        let mut args = vec!["pack", "-n", "-o", rootfs.to_str().unwrap(), "--sbom"];
        args.extend_from_slice(&["--sbom-file", sbom.to_str().unwrap()]);
        args.extend_from_slice(extra);
        args.push(bin);
        let out = run(&args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&sbom).unwrap()).unwrap();
        // An SBOM of a tree syft recognizes nothing in has no `components` key at all.
        let count = doc["components"].as_array().map_or(0, |components| {
            components
                .iter()
                .filter(|c| {
                    c["purl"]
                        .as_str()
                        .is_some_and(|p| p.starts_with("pkg:deb/") && p.contains("distro="))
                })
                .count()
        });
        (count, rootfs)
    };

    // Without `sbom`, syft sees a bare tree with no package database: `report` alone leaves
    // the SBOM as `none` does.
    let (without, _) = deb_packages("report", &["--packages", "report"]);
    let (off, _) = deb_packages("off", &["--packages", "none"]);
    assert_eq!(without, off, "--packages report must not change the SBOM");
    // The default includes `sbom`, so it names the same packages as `report,sbom`.
    let (default, _) = deb_packages("default", &[]);
    // With `sbom`: the records are in the tree while syft runs...
    let (with, rootfs) = deb_packages("on", &["--packages", "report,sbom"]);
    assert_eq!(default, with, "the default must give the report,sbom SBOM");
    assert!(
        with > without,
        "the SBOM must name more Debian packages with the records ({with}) than without ({without})"
    );
    // ...and gone again afterwards, because `image` was not asked for.
    assert!(
        !rootfs.join("var/lib/dpkg").exists(),
        "the records must not stay"
    );
    assert!(
        !rootfs.join("etc/os-release").exists(),
        "os-release must not stay"
    );
}

#[test]
fn the_report_names_the_owners_of_the_extra_files_too() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    // Three host files that a Debian-based system has, each from a different flag. Ubuntu
    // ships /etc/debian_version in base-files, and `runtime_extras_stage_ca_and_tz_without_docker`
    // in tests/pack.rs already needs the other two on every CI run.
    if !std::path::Path::new("/etc/debian_version").exists() {
        skip_required("needs /etc/debian_version");
        return;
    }
    if !std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
        skip_required("needs a CA bundle");
        return;
    }
    if !std::path::Path::new("/etc/localtime").exists() {
        skip_required("needs a timezone");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mine = tmp.path().join("mine.conf");
    std::fs::write(&mine, "my own file\n").unwrap();
    let rootfs = tmp.path().join("rootfs");
    let out = run(&[
        "pack",
        "--format",
        "json",
        "-n",
        "-o",
        rootfs.to_str().unwrap(),
        "--tz",
        "--ca-certs",
        "--add-file",
        "/etc/debian_version",
        "--add-file",
        &format!("{}:/etc/mine.conf", mine.display()),
        "--add-binary",
        &format!("{bin}:/opt/added"),
        bin,
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let packages = report["packages"]
        .as_array()
        .expect("a list on a dpkg host");
    let owner_of = |file: &str| {
        packages
            .iter()
            .find(|p| p["files"].as_array().unwrap().iter().any(|f| f == file))
            .map(|p| p["name"].as_str().unwrap().to_string())
    };

    // `--add-file` of a file a package owns, and `--tz`, are real ownership lookups.
    assert!(owner_of("/etc/debian_version").is_some(), "{packages:?}");
    assert!(owner_of("/etc/localtime").is_some(), "{packages:?}");
    // `--add-binary` too, by the file it was read from.
    assert!(owner_of("/opt/added").is_some(), "{packages:?}");
    // The CA bundle is generated on the host, so no package owns its path. It is credited
    // to the package it is built from, by convention.
    assert_eq!(
        owner_of("/etc/ssl/certs/ca-certificates.crt").as_deref(),
        Some("ca-certificates"),
        "{packages:?}"
    );
    // A file the user wrote has no owner, and must not be given one.
    assert_eq!(owner_of("/etc/mine.conf"), None, "{packages:?}");
    assert!(rootfs.join("etc/mine.conf").is_file(), "it is still staged");

    // A package is credited only when its bytes are in the image. Under `preserve`, a
    // symlink is staged as a link: the image then holds a name and none of the file, so
    // the package that owns the link's target must not be named for it.
    let link = tmp.path().join("version-link");
    std::os::unix::fs::symlink("/etc/debian_version", &link).unwrap();
    let linked = tmp.path().join("linked");
    let out = run(&[
        "pack",
        "--format",
        "json",
        "-n",
        "-o",
        linked.to_str().unwrap(),
        "--symlinks",
        "preserve",
        "--add-file",
        &format!("{}:/etc/version-link", link.display()),
        bin,
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        linked
            .join("etc/version-link")
            .symlink_metadata()
            .unwrap()
            .is_symlink(),
        "the fixture must stage a link, or this proves nothing"
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let credited = report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| p["files"].as_array().unwrap())
        .any(|f| f == "/etc/version-link");
    assert!(
        !credited,
        "a staged link carries no package content: {report}"
    );
}

#[test]
fn a_failed_package_lookup_warns_unless_the_records_need_it() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    // The probe needs a dpkg status file. dpkg-query answers the probe and fails every lookup.
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[(
            "dpkg-query",
            "[ \"$1\" = --version ] && exit 0\necho 'database is locked' >&2\nexit 2",
        )],
    );
    let pack = |name: &str, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--format", "json", "-o"])
            .arg(tmp.path().join(name))
            .args(extra)
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap()
    };

    // The report list is optional: a failed lookup is a warning, and the pack goes on.
    let out = pack("report", &[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains("package lookup failed: dpkg-query -S failed")
            && warnings.contains("database is locked"),
        "{warnings}"
    );

    // The image records are content the user asked for, so the same failure stops the pack.
    let out = pack("image", &["--packages", "image"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("--packages image: the package lookup failed"),
        "{stderr}"
    );
}

// TASK-1039. Exit 1 is also dpkg's "no owner", so 2.7.7 packed this with an empty list and no warning.
#[test]
fn a_dpkg_lookup_that_exits_1_with_its_own_error_is_a_failed_lookup() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    common::check_locked_dpkg_lookup(tmp.path(), &[], bin.as_ref());

    // The question about ca-certificates is one of its own, and so is its failure.
    let bundle = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
    if !bundle.exists() {
        skip_required("no CA bundle on this host");
        return;
    }
    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("dpkg-query"))
        .find(|p| p.is_file())
        .unwrap();
    let wrapper = format!(
        "case \"$*\" in *'-- ca-certificates') echo 'no answer today' >&2; exit 1;; esac\n\
         exec '{}' \"$@\"",
        real.display()
    );
    let tools = fake_tools(tmp.path(), &[("dpkg-query", &wrapper)]);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--ca-certs", "--packages", "image"])
        .arg("-o")
        .arg(tmp.path().join("certs"))
        .arg(bin)
        .env("PATH", &tools)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("dpkg-query -W failed (exit status: 1)")
            && stderr.contains("no answer today"),
        "{stderr}"
    );
}

const BLIND_GATE: &str = "warning: the scan gate does not see the packages: ";
const NO_FINDINGS: &str = r#"echo '{"matches":[]}'"#;
// Reports the limit of its own configuration as grype does: the variable, also an empty one, or else the
// file. The file is one line. `OLD_GRYPE` leaves the field out.
const GRYPE_WITH_LIMIT: &str = r#"[ -z "$OLD_GRYPE" ] || { echo '{"matches":[]}'; exit; }
limit=$GRYPE_FAIL_ON_SEVERITY
file=${GRYPE_CONFIG:-$HOME/.grype.yaml}
[ -n "${GRYPE_FAIL_ON_SEVERITY+x}" ] || [ ! -f "$file" ] || read -r _ limit < "$file"
echo "{\"matches\":[],\"descriptor\":{\"configuration\":{\"fail-on-severity\":\"$limit\"}}}""#;

// Pack with a scan in `dir`, with only the fakes of `tools` on the `PATH`, once for each way to select
// the packages. A gate, or a limit of grype's own (TASK-1061), goes on without the package records and
// names 3.0, if it is the default selection that has none (TASK-914). Each run exits 0 and prints a JSON
// report. The grype of `tools` is `GRYPE_WITH_LIMIT`. What `Readers` does with a line does not depend on
// its cause, so one cause takes `all` rows, and the others the first four.
fn check_blind_gate(
    dir: &std::path::Path,
    tools: &std::path::Path,
    extra: &[&str],
    why: &str,
    all: bool,
) {
    let project = dir.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join(".grype.yaml"), "fail-on-severity: high\n").unwrap();
    let home = project.to_str().unwrap();
    let file = &*format!("{home}/.grype.yaml");
    let variable = ("GRYPE_FAIL_ON_SEVERITY", "high");
    // An empty variable also turns off the limit of the project's grype file.
    let empty = ("GRYPE_FAIL_ON_SEVERITY", "");
    let none = ("HOME", dir.to_str().unwrap());
    for (n, (cwd, flags, own_limit, warns)) in [
        (dir, "--no-build --scan-fail-on high", none, true),
        (dir, "--no-build --scan", none, false),
        (dir, "--no-build --scan", variable, true),
        (
            dir,
            "--no-build --scan-fail-on high --packages report",
            none,
            false,
        ),
        // The gate of a project's grype file.
        (&*project, "--no-build --scan", none, true),
        (dir, "--no-build --sbom --scan", none, false),
        (
            dir,
            "--no-build --scan-fail-on high --packages none",
            none,
            false,
        ),
        (dir, "--no-build --scan", ("GRYPE_CONFIG", file), true),
        (dir, "--no-build --scan", ("HOME", home), true),
        (dir, "--no-build --sbom --scan", variable, true),
        (dir, "--scan", variable, true),
        // Both kinds of limit.
        (dir, "--no-build --scan-fail-on high", variable, true),
        (&*project, "--no-build --scan", ("GRYPE_CONFIG", file), true),
        (dir, "--no-build --scan --packages report", variable, false),
        (dir, "--no-build --scan --packages none", variable, false),
        (&*project, "--no-build --scan", empty, false),
        // A grype that does not tell.
        (dir, "--no-build --scan", ("OLD_GRYPE", "1"), false),
    ]
    .into_iter()
    .take(if all { usize::MAX } else { 4 })
    .enumerate()
    {
        let out = tempfile::tempdir_in(dir).unwrap();
        let sink = if flags.contains("--no-build") {
            "-o"
        } else {
            "--oci-archive"
        };
        let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--format", "json", sink])
            .arg(out.path().join("out"))
            .args(flags.split(' '))
            .args(extra)
            .arg(small_fixture().unwrap())
            .current_dir(cwd)
            .env("PATH", tools)
            .env("FAKE_DB", dir.join("db"))
            .env("HOME", dir)
            .env_remove("GRYPE_CONFIG")
            .env_remove("GRYPE_FAIL_ON_SEVERITY")
            .env(own_limit.0, own_limit.1)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr);
        assert_eq!(packed.status.code(), Some(0), "{n} {why}: {stderr}");
        serde_json::from_slice::<serde_json::Value>(&packed.stdout).unwrap();
        let named: Vec<_> = stderr.lines().filter(|l| l.contains("3.0")).collect();
        assert_eq!(named.len(), usize::from(warns), "{n} {why}: {stderr}");
        for line in named {
            let start = format!("{BLIND_GATE}{why}");
            let end =
                ". A pack that goes on like this is deprecated, and 3.0 will fail it. Fix the \
                       cause, or set --packages report to scan without them";
            assert!(line.starts_with(&start) && line.ends_with(end), "{line}");
        }
    }
}

#[test]
fn a_scan_gate_without_the_dpkg_records_warns_of_3_0() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let real = Command::new("sh")
        .args(["-c", "command -v dpkg-query"])
        .output()
        .unwrap();
    let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
    let works = format!("exec {real} \"$@\"");
    let no_records = format!("[ \"$1\" = -s ] && exit 2\n{works}");
    let no_tool = "this host has no working `dpkg-query` to read the dpkg database";
    let base = tempfile::tempdir().unwrap();
    let mine = base.path().join("mine");
    std::fs::write(&mine, "mine\n").unwrap();
    // The packed program links glibc, so the record of libc6 wants this path.
    let add = format!("{}:/var/lib/dpkg/status.d/libc6", mine.display());
    for (query, extra, why) in [
        (None, &[][..], no_tool),
        (Some("exit 1"), &[], no_tool),
        (
            Some("[ \"$1\" = --version ] && exit 0\nexit 2"),
            &[],
            "package lookup failed: dpkg-query -S failed",
        ),
        (
            Some("[ \"$1\" = --version ] && exit 0\necho 'no answer today' >&2\nexit 1"),
            &[],
            "package lookup failed: dpkg-query -S failed",
        ),
        (
            Some(&*no_records),
            &[],
            "the package records failed: dpkg-query -s failed",
        ),
        (Some(&*works), &["--add-file", &*add], ""),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let query = query.map(|body| ("dpkg-query", body));
        let fakes = [("grype", GRYPE_WITH_LIMIT), ("syft", FAKE_SYFT)];
        let fakes: Vec<_> = fakes.into_iter().chain(query).collect();
        let tools = fake_tools_dir(tmp.path(), &fakes);
        check_blind_gate(tmp.path(), &tools, extra, why, false);
    }
}

// rpm 4.11 has no `--exportdb`, which stays quiet without a gate and a limit of grype's own.
#[test]
fn a_scan_gate_without_the_rpm_records_warns_of_3_0() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join("db")).unwrap();
    let rpm = r#"case "$*" in
  "--eval %{_dbpath}") echo "$FAKE_DB" ;;
  *"--whatprovides rpm") echo rpm ;;
  "-qf "*) printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n' ;;
  *) echo "package $* is not installed"; exit 1 ;;
esac"#;
    let rpmdb = r#"echo "rpmdb: $1: unknown option" >&2; exit 1"#;
    let fakes = [
        ("rpm", rpm),
        ("rpmdb", rpmdb),
        ("grype", GRYPE_WITH_LIMIT),
        ("syft", FAKE_SYFT),
    ];
    let tools = fake_tools_dir(tmp.path(), &fakes);
    let why = "the package records failed: rpmdb --exportdb failed (exit status: 1)";
    check_blind_gate(tmp.path(), &tools, &[], why, true);
}

// grype fails on the private tree, so the pack stages again in the output directory. A deprecation with
// the same text in both stages is still a single line, also one that waits for grype's report.
#[test]
fn a_pack_that_stages_twice_warns_of_3_0_once() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let grype = format!(
        "case \"$*\" in *{}/out*) {GRYPE_WITH_LIMIT} ;; *) echo 'error: no' >&2; exit 1 ;; esac",
        tmp.path().display()
    );
    let tools = fake_tools_dir(tmp.path(), &[("grype", &grype), ("upx", "exit 0")]);
    for (flags, own_limit) in [(&["--scan-fail-on", "high"][..], ""), (&["--scan"], "high")] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--upx", "-o"])
            .arg(tmp.path().join(format!("out{own_limit}")))
            .args(flags)
            .arg(small_fixture().unwrap())
            .current_dir(tmp.path())
            .env("PATH", &tools)
            .env("GRYPE_FAIL_ON_SEVERITY", own_limit)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains("grype failed"), "one stage only: {stderr}");
        for line in [BLIND_GATE, "--upx with --sbom or --scan is deprecated"] {
            assert_eq!(
                stderr.matches(line).count(),
                1,
                "{flags:?} {line}: {stderr}"
            );
        }
    }
}

// The database of a root that no tool on this host reads. An empty directory is no database.
#[test]
fn a_scan_gate_names_a_root_whose_rpm_database_has_no_tool() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    let db = root.join("usr/lib/sysimage/rpm");
    std::fs::create_dir_all(&db).unwrap();
    let bin = root.join("program");
    std::fs::write(&bin, tiny_static_elf()).unwrap();
    let tools = fake_tools_dir(&base, &[("grype", NO_FINDINGS)]);
    for holds_one in [false, true] {
        if holds_one {
            std::fs::write(db.join("rpmdb.sqlite"), "x").unwrap();
        }
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--scan-fail-on", "high", "--sysroot"])
            .arg(&root)
            .arg("-o")
            .args([&base.join(format!("out-{holds_one}")), &bin])
            .current_dir(&base)
            .env("PATH", &tools)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let want = format!(
            "{BLIND_GATE}this host has no working `rpm` to read the rpm database of --sysroot {}. ",
            root.display()
        );
        assert_eq!(stderr.contains(&want), holds_one, "{stderr}");
        assert_eq!(stderr.contains("3.0"), holds_one, "{stderr}");
    }
}

// Pack `bin` with a scan and the flags of `extra`, and return stderr and the warnings of the report that
// hold `about`. The pack must exit 0.
fn scan_warnings(mut pack: Command, extra: &[&str], about: &str) -> (String, Vec<String>) {
    let out = tempfile::tempdir().unwrap();
    let packed = pack
        .args(["pack", "--no-build", "--format", "json", "-o"])
        .arg(out.path().join("out"))
        .args(extra)
        .current_dir(out.path())
        .env("HOME", out.path())
        .env_remove("GRYPE_CONFIG")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&packed.stderr).into_owned();
    assert_eq!(packed.status.code(), Some(0), "{extra:?}: {stderr}");
    let report: serde_json::Value = serde_json::from_slice(&packed.stdout).unwrap();
    let all = report["warnings"].as_array().unwrap().iter();
    let said = all.map(|w| w.as_str().unwrap().to_string());
    (stderr, said.filter(|w| w.contains(about)).collect())
}

// TASK-1049. rpm finds a package in a damaged database and cannot name it. An empty database gives no
// error either, and has no package to miss.
#[allow(clippy::too_many_lines)] // One table, for each root, database and selection.
#[test]
fn a_scan_gate_that_gets_no_package_from_a_damaged_rpm_database_warns_of_3_0() {
    let Some(id) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let unowned = "echo 'file x is not owned by any package'; exit 1";
    let owned = r"printf 'a\t0\t1\t1\tx\ta-1-1.src.rpm\n'";
    let nameless = r"printf '\t0\t1\t1\tx\ta-1-1.src.rpm\n'";
    for in_root in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let rpm = common::fake_rpm(&base);
        // For a root, the call starts with `--root`.
        let export = r#"/bin/cat "$FAKE_HEADERS""#;
        rpm.exportdb(&format!("{export} ;;\n  --root) {export}"));
        fake_tools_dir(&base, &[("grype", GRYPE_WITH_LIMIT)]);
        let root = base.join("root");
        let program = root.join("program");
        let root_db = root.join("var/lib/rpm");
        std::fs::create_dir_all(&root_db).unwrap();
        std::fs::create_dir(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/os-release"), "ID=x\n").unwrap();
        std::fs::write(&program, tiny_static_elf()).unwrap();
        let db = if in_root { &root_db } else { &rpm.db };
        std::fs::write(db.join("rpmdb.sqlite"), "x").unwrap();
        // The answers for the provider of rpm and for the owner of a file.
        for (name, provider, owner, damaged, announced) in [
            ("damaged", ":", unowned, true, true),
            ("damaged, with an owner", ":", owned, true, false),
            ("damaged, with a nameless owner", ":", nameless, true, true),
            ("empty", "exit 1", unowned, false, false),
            ("good", "echo rpm", unowned, false, false),
        ] {
            // On a dpkg host, the pack then names that database, which has no tool on this `PATH`.
            let dpkg = std::path::Path::new("/var/lib/dpkg/status").exists();
            if name == "empty" && !in_root && dpkg {
                continue;
            }
            // The export's one header: its name is at offset 0, "a", or at 1, the end of that string.
            let mut header = std::fs::read(&rpm.headers).unwrap();
            header[27] = u8::from(owner == nameless);
            std::fs::write(&rpm.headers, header).unwrap();
            rpm.answer(&format!(
                "  --version) ;;\n  *\"--whatprovides rpm\") {provider} ;;\n  *\"-qa \"*) ;;\n  *\"-qf \"*) {owner} ;;"
            ));
            let pack = |extra: &[&str], own_limit: &str| {
                let mut command = rpm.command();
                command.env("GRYPE_FAIL_ON_SEVERITY", own_limit);
                if in_root {
                    command.env("FAKE_DB", "/var/lib/rpm");
                    let of_root = [&["--sysroot", root.to_str().unwrap()], extra].concat();
                    let of_root = [&of_root[..], &[program.to_str().unwrap()]].concat();
                    return scan_warnings(command, &of_root, "names no package from");
                }
                scan_warnings(command, &[extra, &[id]].concat(), "names no package from")
            };
            let why = format!(
                "rpm names no package from the database in {}, which can be damaged",
                db.display()
            );
            let line = format!(
                "{BLIND_GATE}{why}. A pack that goes on like this is deprecated, and 3.0 will fail it. \
                 Fix the cause, or set --packages report to scan without them"
            );
            let warning = damaged.then(|| format!("--packages: {why}"));
            let gate = ["--scan-fail-on", "high"];
            for (flags, packages, own_limit, announces) in [
                (&gate[..], None, "", true),
                (&gate, Some("sbom"), "", true),
                (&gate, Some("image"), "", true),
                (&gate, Some("report"), "", false),
                (&["--scan"], None, "", false),
                (&["--scan"], Some("sbom"), "", false),
                (&["--scan"], None, "high", true),
                (&["--scan"], Some("sbom"), "high", true),
                (&["--scan"], Some("image"), "high", true),
                (&["--scan"], Some("report"), "high", false),
            ] {
                // An explicit `sbom` or `image` fails on an empty database.
                if name == "empty" && matches!(packages, Some("sbom" | "image")) {
                    continue;
                }
                let selection = packages.map(|value| ["--packages", value]);
                let extra = [flags, selection.as_ref().map_or(&[], |s| &s[..])].concat();
                let (stderr, said) = pack(&extra, own_limit);
                // On a dpkg host, that database is one more cause.
                let named = stderr.lines().filter(|l| l.contains("3.0"));
                let named: Vec<_> = named.filter(|l| !l.contains(DPKG_BESIDE_RPM)).collect();
                let want: Vec<_> = (announced && announces)
                    .then_some(&*line)
                    .into_iter()
                    .collect();
                assert_eq!(named, want, "{in_root} {name} {extra:?} {own_limit}");
                assert_eq!(
                    said,
                    Vec::from_iter(warning.clone()),
                    "{in_root} {name} {extra:?}"
                );
            }
            // The records of the nameless package have no free path either: two causes, two lines.
            if owner == nameless {
                let at = if in_root {
                    "/var/lib/rpm"
                } else {
                    rpm.db.to_str().unwrap()
                };
                let add = format!("{}:{at}/rpmdb.sqlite", program.display());
                let (stderr, _) = pack(&["--scan", "--add-file", &add], "high");
                let named = stderr.lines().filter(|l| l.contains("3.0"));
                let named: Vec<_> = named.filter(|l| !l.contains(DPKG_BESIDE_RPM)).collect();
                assert_eq!(named.len(), 2, "{in_root}: {stderr}");
                assert_eq!(named[0], line);
                let second = format!("{BLIND_GATE}cannot record packages: {at}/rpmdb.sqlite is ");
                assert!(named[1].starts_with(&second), "{}", named[1]);
            }
        }
    }
}

// decision-294: a limit of grype's own passes what fails `--scan-fail-on`, and names 3.0. What only warns
// under `--scan-fail-on` gives no notice.
#[test]
fn a_limit_of_grype_s_own_names_3_0_if_grype_missed_a_file_of_the_image() {
    let Some(id) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    // The second try has only the Nix database.
    let grype = r#"case "$LOST" in
  jar) echo "[0000] TRACE cataloger returned errors error=unable to copy archive: write \
$(realpath -ms "$TMPDIR")/syft-1/a.jar: no space left on device location=/app/a" ;;
  damaged) echo "[0000] TRACE cataloger returned errors cataloger=java-archive-cataloger \
error=unable to read files from java archive: zip: not a valid zip file location=/x.jar" ;;
  update) echo "[0000]  WARN error updating db error=unable to update vulnerability database: unable \
to download db: write $(realpath -ms "$TMPDIR")/getter1/archive: no space left on device" ;;
  nix) [ "$(ls "${1#dir:}")" != nix ] || { echo 'no way
not at all'; exit 1; }
    echo "[0000] DEBUG discovered 0 packages cataloger=nix-cataloger from=syft" ;;
  # The home is this directory, so a `.grype.yaml` would be the user's own.
  entry) mkdir -p .grype; : > .grype/config.yaml ;;
esac >&2
echo "{\"matches\":[],\"descriptor\":{\"configuration\":{$REPORTED}}}""#;
    let tools = fake_tools(&base, &[("grype", grype)]);
    let db = base.join("db");
    std::fs::write(&db, "x").unwrap();
    let nix = format!("{}:/nix/var/nix/db/db.sqlite", db.display());
    let high = r#""fail-on-severity":"high""#;
    let unset = r#""fail-on-severity":"""#;
    let usable = base.to_str().unwrap();
    let missing = base.join("missing");
    let missing = missing.to_str().unwrap();
    for (lost, tmpdir, reported, warned, announced) in [
        ("jar", usable, high, "could not unpack an archive", true),
        ("jar", usable, unset, "could not unpack an archive", false),
        // A grype that does not tell.
        ("jar", usable, "", "could not unpack an archive", false),
        ("damaged", usable, high, "can be damaged", false),
        ("update", usable, high, "the update of its", false),
        ("nix", usable, high, "and a second try failed", true),
        ("nix", usable, unset, "and a second try failed", false),
        // The scan can have read a configuration that came during the run.
        ("entry", usable, high, "an entry came into", true),
        ("entry", usable, unset, "an entry came into", false),
        ("", usable, high, "", false),
        // The log of grype says nothing of its lost copy, and neither does the report.
        ("", missing, high, "", true),
        ("", missing, unset, "", false),
    ] {
        let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        pack.env("PATH", &tools)
            .env("LOST", lost)
            .env("REPORTED", reported)
            .env("TMPDIR", tmpdir);
        let extra = ["--scan", "--packages", "none", "--add-file", &nix, id];
        let (stderr, said) = scan_warnings(pack, &extra, "grype");
        let case = format!("{lost}, {tmpdir}, {reported}: {said:?}: {stderr}");
        assert_eq!(said.len(), usize::from(!warned.is_empty()), "{case}");
        assert!(said.iter().all(|w| w.contains(warned)), "{case}");
        // A missing `TMPDIR` has a deprecation of its own.
        let named = stderr.lines().filter(|l| l.contains("3.0"));
        let named: Vec<_> = named.filter(|l| !l.contains("cannot stage")).collect();
        assert_eq!(named.len(), usize::from(announced), "{case}");
        let why = said.first().map_or_else(
            || {
                format!(
                    "grype cannot write its copy of the Nix database /nix/var/nix/db/db.sqlite in \
                     {missing} (no such file or directory), so the scan would miss its packages. Set \
                     TMPDIR to a writable directory"
                )
            },
            |why| why.replace("\n  | ", " | "),
        );
        let want = format!(
            "warning: grype's own configuration sets fail-on-severity, but the scan can miss a part of \
             the image: {why}. A pack that goes on like this is deprecated, and 3.0 will fail it"
        );
        assert!(named.iter().all(|line| **line == want), "{case}");
    }
}

// Finds one high vulnerability if the tree has an apk record of `tool`, and has no limit of its own or
// the one that the variable sets.
const GRYPE_ON_APK: &str = r#"found=
while read -r line; do
  [ "$line" != P:tool ] || found='{"vulnerability":{"id":"CVE-1","severity":"High"}}'
done < "${1#dir:}/lib/apk/db/installed"
echo "{\"matches\":[$found],\"descriptor\":{\"configuration\":{\"fail-on-severity\":\"$LIMIT\"}}}""#;

// TASK-265. `installed` is where the test writes the database, which the messages name as `shown`. `args`
// ends with the program, which the database knows as `in_db`.
#[allow(clippy::too_many_lines)] // One table for each state of the database.
fn check_apk_packages(
    shown: &str,
    installed: &std::path::Path,
    pack: impl Fn() -> Command,
    args: &[&str],
    in_db: &str,
) {
    let program = *args.last().unwrap();
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("out");
    let run = |flags: &[&str], limit: &str| {
        let _ = std::fs::remove_dir_all(&dest);
        let packed = pack()
            .args(["pack", "--no-build", "--format", "json", "-o"])
            .arg(&dest)
            .args(flags)
            .args(args)
            .current_dir(out.path())
            .env("HOME", out.path())
            .env("LIMIT", limit)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&packed.stderr).into_owned();
        // A failure to see the packages is no deprecation here.
        assert!(!stderr.contains(BLIND_GATE), "{flags:?}: {stderr}");
        assert!(!stderr.contains("3.0"), "{flags:?}: {stderr}");
        let report = serde_json::from_slice(&packed.stdout).unwrap_or(serde_json::Value::Null);
        (packed.status.code(), report, stderr)
    };
    let warnings = |report: &serde_json::Value| {
        let all = report["warnings"].as_array().unwrap().iter();
        all.map(|w| w.as_str().unwrap().to_string())
            .filter(|w| w.contains("apk"))
            .collect::<Vec<_>>()
    };
    let (dir, name) = in_db.rsplit_once('/').unwrap();
    let dir = dir.trim_start_matches('/');
    let entry = "P:tool\nV:1.2-r3\nA:x86_64\no:tool-src\nT:a tool\n";
    let good = format!("P:other\nV:9\nF:usr\nR:x\n\n{entry}F:{dir}\nR:{name}\na:0:0:755\n\n");
    let gate = ["--scan-fail-on", "high"];

    std::fs::write(installed, &good).unwrap();
    for (flags, listed, seen) in [
        (&["--scan"][..], true, 1),
        (&["--scan", "--packages", "sbom"], false, 1),
        (&["--scan", "--packages", "report"], true, 0),
        (&["--scan", "--packages", "none"], false, 0),
        (&["--packages", "report,image"], true, 0),
    ] {
        let (code, report, stderr) = run(flags, "");
        assert_eq!(code, Some(0), "{flags:?}: {stderr}");
        assert!(report["packages"].is_null(), "{flags:?}: {report}");
        let list = serde_json::json!([{
            "name": "tool", "version": "1.2-r3", "arch": "x86_64", "source": "tool-src",
            "type": "apk", "files": [report["entrypoint"]],
        }]);
        let want = if listed {
            list
        } else {
            serde_json::Value::Null
        };
        assert_eq!(report["apk_packages"], want, "{flags:?}");
        if flags.contains(&"--scan") {
            assert_eq!(report["scan"]["high"], seen, "{flags:?}: {report}");
        }
        assert_eq!(warnings(&report), [""; 0], "{flags:?}");
        let record = dest.join("lib/apk/db/installed");
        if flags.contains(&"report,image") {
            assert_eq!(
                std::fs::read_to_string(record).unwrap(),
                format!("{entry}\n")
            );
            assert!(dest.join("etc/os-release").exists());
        } else {
            assert!(!dest.join("lib/apk").exists(), "{flags:?}");
        }
    }
    // The gate now sees the package, and its way out is as for dpkg and rpm.
    let (code, _, stderr) = run(&gate, "");
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("vulnerability scan failed: 1 finding(s)"),
        "{stderr}"
    );
    let (code, _, stderr) = run(&[&gate[..], &["--packages", "report"]].concat(), "");
    assert_eq!(code, Some(0), "{stderr}");

    // Something in the way of the records.
    let taken = format!("{program}:/lib/apk/db/installed");
    let file = |at: &str| format!("{program}:{at}");
    let (lib, usr) = (file("/lib/apk"), file("/usr/lib/apk"));
    for (extra, why) in [
        (
            &["--add-file", &*taken][..],
            "/lib/apk/db/installed is a file you added with --add-file",
        ),
        (
            &["--add-file", &*lib, "--add-file", &*usr],
            "/lib/apk is a file in the image, and the package records need a directory there",
        ),
    ] {
        for (flags, limit) in [(&gate[..], ""), (&["--scan"], "high")] {
            let (code, report, stderr) = run(&[flags, extra].concat(), limit);
            assert_eq!(code, Some(0), "{extra:?}: {stderr}");
            let want = format!("--packages: the SBOM and the scan see no package records. cannot record packages: {why}");
            let said = warnings(&report);
            assert!(said.len() == 1 && said[0].starts_with(&want), "{said:?}");
        }
        for output in ["sbom", "image"] {
            let (code, _, stderr) = run(&[&["--scan", "--packages", output], extra].concat(), "");
            assert_eq!(code, Some(1), "{output}: {stderr}");
            assert!(stderr.contains(why), "{stderr}");
        }
    }

    // A database that cannot be used.
    for (db, why) in [
        ("", "it holds no package"),
        (&good[..good.len() - 3], "it ends in the middle of a line"),
    ] {
        std::fs::write(installed, db).unwrap();
        let why = format!("cannot read the apk database {shown}: {why}");
        for (flags, limit, so) in [
            (&gate[..], "", ", so the scan did not see the packages"),
            (
                &["--scan"],
                "high",
                ", so the scan did not see the packages",
            ),
            (&["--scan", "--packages", "report"], "", ""),
        ] {
            let (code, report, stderr) = run(flags, limit);
            assert_eq!(code, Some(0), "{flags:?}: {stderr}");
            assert!(report["apk_packages"].is_null() && report["packages"].is_null());
            assert_eq!(
                warnings(&report),
                [format!("package lookup failed{so}: {why}")]
            );
        }
        for output in ["sbom", "image"] {
            let (code, _, stderr) = run(&["--scan", "--packages", output], "");
            assert_eq!(code, Some(1), "{output}: {stderr}");
            let want = format!("--packages {output}: the package lookup failed: {why}");
            assert!(stderr.contains(&want), "{stderr}");
        }
    }
}

#[test]
fn the_apk_packages_of_a_root_are_named() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir_all(root.join("lib/apk/db")).unwrap();
    std::fs::create_dir(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=alpine\n").unwrap();
    let program = root.join("program");
    std::fs::write(&program, tiny_static_elf()).unwrap();
    let tools = fake_tools_dir(&base, &[("grype", GRYPE_ON_APK)]);
    let pack = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        command.env("PATH", &tools);
        command
    };
    let program = program.to_str().unwrap();
    let args = ["--sysroot", root.to_str().unwrap(), program];
    let installed = root.join("lib/apk/db/installed");
    let shown = installed.to_str().unwrap();
    check_apk_packages(shown, &installed, pack, &args, "/program");
}

// A dpkg or rpm database that is not read beside an apk one. The default and `report` go on with apk's
// packages, and an explicit `sbom` or `image` exits 1, as 2.11.0 did.
#[allow(clippy::too_many_lines)] // One table for the causes.
#[test]
fn a_database_that_is_not_read_beside_an_apk_one() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let tools = fake_tools_dir(&base, &[("grype", GRYPE_ON_APK)]);
    let host = base.join("host");
    std::fs::create_dir(&host).unwrap();
    std::fs::write(host.join("status"), "x").unwrap();
    for (case, warning, error) in [
        (
            "dpkg",
            "--sysroot ROOT has a dpkg database beside the apk one, but no `dpkg-query` here reads \
             it, so the report, the SBOM and the scan can miss its packages. With dpkg-query, \
             scratchsmith reads the dpkg database in place of the apk one",
            "--sysroot ROOT has a dpkg database beside the apk one, but no `dpkg-query` here reads \
             it. Install dpkg-query on this host, or remove OUTPUT from --packages to pack without it",
        ),
        (
            "rpm",
            "--sysroot ROOT has an rpm database beside the apk one, but no `rpm` here reads it, so \
             the report, the SBOM and the scan can miss its packages. With rpm, scratchsmith reads \
             the rpm database in place of the apk one",
            "--sysroot ROOT has an rpm database beside the apk one, but no `rpm` here reads it. \
             Install rpm on this host, or remove OUTPUT from --packages to pack without it",
        ),
        (
            "link",
            "ROOT/var/lib/dpkg leads through a link to HOST, which is on this host and \
             not in the root, so the report, the SBOM and the scan can miss packages. Put the real \
             file or directory in its place, or pack with --packages none",
            "ROOT/var/lib/dpkg leads through a link to HOST, which is on this host and \
             not in the root. Put the real file or directory in its place, or remove OUTPUT from \
             --packages to pack without it",
        ),
        // No package is in it.
        ("empty", "", ""),
    ] {
        let root = base.join(case);
        for dir in ["lib/apk/db", "etc", "var/lib"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("etc/os-release"), "ID=alpine\n").unwrap();
        let db = "P:tool\nV:1\nF:\nR:program\n\n";
        std::fs::write(root.join("lib/apk/db/installed"), db).unwrap();
        let program = root.join("program");
        std::fs::write(&program, tiny_static_elf()).unwrap();
        let (dpkg, rpm) = (root.join("var/lib/dpkg"), root.join("var/lib/rpm"));
        if case == "link" {
            std::os::unix::fs::symlink(&host, &dpkg).unwrap();
        } else {
            let dir = if case == "dpkg" { &dpkg } else { &rpm };
            std::fs::create_dir(dir).unwrap();
        }
        match case {
            "dpkg" => std::fs::write(dpkg.join("status"), "x").unwrap(),
            "rpm" => std::fs::write(rpm.join("rpmdb.sqlite"), "x").unwrap(),
            _ => {}
        }
        let filled = |text: &str| {
            text.replace("ROOT", root.to_str().unwrap())
                .replace("HOST", host.to_str().unwrap())
        };
        let run = |flags: &[&str]| {
            let out = tempfile::tempdir_in(&base).unwrap();
            let packed = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--no-build", "--format", "json", "--sysroot"])
                .args([&root, std::path::Path::new("-o"), &out.path().join("out")])
                .args(flags)
                .arg(&program)
                .current_dir(out.path())
                .env("HOME", out.path())
                .env("PATH", &tools)
                .output()
                .unwrap();
            let report: serde_json::Value =
                serde_json::from_slice(&packed.stdout).unwrap_or_default();
            let stderr = String::from_utf8_lossy(&packed.stderr).into_owned();
            (packed.status.code(), report, stderr)
        };
        for flags in [
            &["--scan-fail-on", "critical"][..],
            &["--packages", "report"],
        ] {
            let (code, report, stderr) = run(flags);
            assert_eq!(code, Some(0), "{case} {flags:?}: {stderr}");
            assert_eq!(report["apk_packages"][0]["name"], "tool", "{case}");
            let said: Vec<&str> = report["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|w| w.as_str().filter(|w| w.starts_with("--packages")))
                .collect();
            let want = format!("--packages: {}", filled(warning));
            let want = (!warning.is_empty()).then_some(&*want);
            assert_eq!(said, want.into_iter().collect::<Vec<_>>(), "{case}");
            assert!(!stderr.contains("3.0"), "{case}: {stderr}");
        }
        for output in ["sbom", "image"] {
            let (code, _, stderr) = run(&["--scan", "--packages", output]);
            if error.is_empty() {
                assert_eq!(code, Some(0), "{case} {output}: {stderr}");
                continue;
            }
            assert_eq!(code, Some(1), "{case} {output}: {stderr}");
            let error = filled(error).replace("OUTPUT", output);
            let want = format!("error: --packages {output}: {error}\n");
            assert!(stderr.ends_with(&want), "{case}: {stderr}");
        }
    }
}

// The host's own `/lib`, with an apk database laid over it in a mount namespace. What the host has of
// another package manager is hidden there.
#[test]
fn the_apk_packages_of_a_host_are_named() {
    let mut can = Command::new("unshare");
    if !can
        .args(["-rm", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        skip_required("no unprivileged user namespace for `unshare -rm mount`");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let over = base.join("over");
    std::fs::create_dir_all(over.join("apk/db")).unwrap();
    let program = base.join("program");
    std::fs::write(&program, tiny_static_elf()).unwrap();
    let tools = fake_tools_dir(&base, &[("grype", GRYPE_ON_APK)]);
    let lib = std::fs::canonicalize("/lib").unwrap();
    let script = format!(
        "mount -t overlay overlay -o 'lowerdir={}:{lib}' '{lib}' || exit
         for db in /var/lib/dpkg /var/lib/rpm /usr/lib/sysimage/rpm; do
           [ ! -d $db ] || mount -t tmpfs none $db || exit
         done
         PATH='{}' && exec \"$0\" \"$@\"",
        over.display(),
        tools.display(),
        lib = lib.display(),
    );
    let mounted = |program: &str| {
        let mut command = Command::new("unshare");
        command.args(["-rm", "sh", "-c", &script, program]);
        command
    };
    let can = mounted("/bin/true").output();
    if !can.is_ok_and(|out| out.status.success()) {
        skip_optional("cannot mount an overlay in a user namespace");
        return;
    }
    let pack = || mounted(env!("CARGO_BIN_EXE_scratchsmith"));
    let program = program.to_str().unwrap();
    let installed = over.join("apk/db/installed");
    let shown = "/lib/apk/db/installed";
    check_apk_packages(shown, &installed, pack, &[program], program);
}

#[test]
fn the_default_sbom_retry_on_dpkg_asks_again_and_warns() {
    // TASK-450 keeps the rpm owners when only their records fail. dpkg's half is unchanged: a
    // failed `dpkg-query -s` runs the whole lookup again without records, and the report
    // names the same packages as a lookup that never asked for them. TASK-721: it warns, as the
    // SBOM and the scan see no packages.
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let real = Command::new("sh")
        .args(["-c", "command -v dpkg-query"])
        .output()
        .unwrap();
    let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let wrapper = format!(
        "echo \"$1\" >> \"$ASKED\"\n[ \"$1\" = -s ] && {{ echo 'status unreadable' >&2; exit 2; }}\nexec {real} \"$@\""
    );
    let tools = fake_tools(
        tmp.path(),
        &[
            ("dpkg-query", &wrapper),
            ("syft", FAKE_SYFT),
            ("grype", FAKE_RECORD_READER),
        ],
    );
    let packages = |stdout: &str, warnings: &[&str]| {
        let report: serde_json::Value = serde_json::from_str(stdout).unwrap();
        assert_eq!(report["warnings"], serde_json::json!(warnings), "{stdout}");
        assert!(report["packages"].as_array().is_some_and(|p| !p.is_empty()));
        report["packages"].clone()
    };
    let json = ["--format", "json"];
    let (stdout, _, asked) = pack_with_fakes(
        tmp.path(),
        &tools,
        "report",
        &[&json[..], &["--sbom", "--packages", "report"]].concat(),
    );
    let expected = packages(&stdout, &[]);
    assert_eq!(asked.lines().filter(|l| *l == "-S").count(), 1, "{asked}");
    let (stdout, _, asked) = pack_with_fakes(
        tmp.path(),
        &tools,
        "default",
        &[&json[..], &["--sbom"]].concat(),
    );
    let warning = "--packages: the package records failed, so the SBOM has no package records: \
                   dpkg-query -s failed (exit status: 2): status unreadable";
    assert_eq!(packages(&stdout, &[warning]), expected);
    assert_eq!(asked.lines().filter(|l| *l == "-s").count(), 1, "{asked}");
    assert_eq!(asked.lines().filter(|l| *l == "-S").count(), 2, "{asked}");
    let (stdout, _, _) = pack_with_fakes(
        tmp.path(),
        &tools,
        "scan",
        &[&json[..], &["--sbom", "--scan"]].concat(),
    );
    let warning = "--packages: the package records failed, so the SBOM has no package records, and the \
                   scan did not see the packages: dpkg-query -s failed (exit status: 2): status unreadable";
    assert_eq!(packages(&stdout, &[warning]), expected);
    let (stdout, _, _) = pack_with_fakes(
        tmp.path(),
        &tools,
        "scan-alone",
        &[&json[..], &["--scan"]].concat(),
    );
    let warning = "--packages: the package records failed, so the scan did not see the packages: \
                   dpkg-query -s failed (exit status: 2): status unreadable";
    // The helper's --sbom-file has a warning of its own without --sbom.
    let unread = "--sbom-file is set, but --sbom is not on, so no SBOM is written and it does \
                  nothing. Add --sbom, or remove --sbom-file";
    assert_eq!(packages(&stdout, &[unread, warning]), expected);
}

#[test]
fn a_failed_package_lookup_warns_on_the_text_report_too() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    // The text report drops the default `report`, so only the default `sbom` asks here. A
    // failed lookup must warn as it does on the JSON report, not leave a quietly empty SBOM.
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[
            (
                "dpkg-query",
                "[ \"$1\" = --version ] && exit 0\necho 'database is locked' >&2\nexit 2",
            ),
            ("syft", FAKE_RECORD_READER),
        ],
    );
    let (_, said, _) = pack_with_fakes(tmp.path(), &tools, "text", &["--sbom"]);
    let lookup = "package lookup failed, so the SBOM has no package records: dpkg-query -S failed";
    assert!(
        said.contains(lookup) && said.contains("database is locked"),
        "{said}"
    );
    // One warning: the retry failed too, so the one about the records does not come as well.
    assert!(!said.contains("the package records failed"), "{said}");
}

#[test]
fn an_added_file_on_a_record_path_wins_over_the_default_records() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    // The packed binary links glibc, so libc6's record wants this path.
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(tmp.path(), &[("syft", FAKE_RECORD_READER)]);
    let mine = tmp.path().join("mine");
    std::fs::write(&mine, "mine\n").unwrap();
    let add = format!("{}:/var/lib/dpkg/status.d/libc6", mine.display());

    // The default selection: 1.9 packed this, so the pack goes on without the records.
    let (_, said, _) = pack_with_fakes(
        tmp.path(),
        &tools,
        "default",
        &["--sbom", "--add-file", &add],
    );
    assert!(
        said.contains("warning: --packages: the SBOM and the scan see no package records")
            && said.contains("is a file you added with --add-file"),
        "{said}"
    );
    let kept = tmp.path().join("default/var/lib/dpkg/status.d/libc6");
    assert_eq!(std::fs::read_to_string(kept).unwrap(), "mine\n");

    // An explicit `sbom` or `image` asked for the records, so the same collision stops the
    // pack, and the error names the way out.
    for (packages, asked) in [("report,sbom", "sbom"), ("report,image", "image")] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--sbom", "--packages", packages, "-o"])
            .arg(tmp.path().join(asked))
            .arg("--sbom-file")
            .arg(tmp.path().join(format!("{asked}.sbom.json")))
            .args(["--add-file", &add])
            .arg(bin)
            .env("PATH", &tools)
            .env("ASKED", tmp.path().join(format!("{asked}.asked")))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{packages}: {stderr}");
        assert!(
            stderr.contains("is a file you added with --add-file")
                && stderr.contains(&format!(
                    "Remove {asked} from --packages to pack without the records"
                )),
            "{packages}: {stderr}"
        );
    }
}

#[test]
fn a_write_error_while_staging_the_default_records_fails_the_pack() {
    use std::os::unix::fs::MetadataExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    // root writes through any mode, so the directory below would not stop it.
    if std::fs::metadata("/proc/self").unwrap().uid() == 0 {
        skip_required("root ignores directory permissions");
        return;
    }
    // The record directory that takes no new file is made mid-pack, in the private folder that
    // the pack stages in, under $TMPDIR: a dpkg-query wrapper creates it read-only during the
    // owner lookup, after the tree is staged and before the records are.
    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("dpkg-query"))
        .find(|p| p.is_file())
        .unwrap();
    let wrapper = format!(
        r#"for a; do [ "$a" = -S ] && d=$(echo "$TMPDIR"/.tmp*/rootfs)/var/lib/dpkg/status.d && mkdir -p "$d" && chmod 555 "$d" && stat -c %a "$d" > "$TMPDIR/mode"; done
exec '{}' "$@""#,
        real.display()
    );
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(
        tmp.path(),
        &[("syft", FAKE_RECORD_READER), ("dpkg-query", &wrapper)],
    );
    let status_d = tmp.path().join("out/var/lib/dpkg/status.d");
    let private = tmp.path().join("temp");
    std::fs::create_dir(&private).unwrap();

    // A broken output tree is not a record the default can skip: the pack fails.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--sbom", "-o"])
        .arg(tmp.path().join("out"))
        .arg("--sbom-file")
        .arg(tmp.path().join("out.sbom.json"))
        .arg(bin)
        .env("PATH", &tools)
        .env("ASKED", tmp.path().join("out.asked"))
        .env("TMPDIR", &private)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("writing {}", status_d.display())),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(private.join("mode")).unwrap(),
        "555\n",
        "the wrapper must have made the record directory read-only"
    );
    assert!(
        status_d.is_dir(),
        "the partial tree is in the output directory"
    );
}

#[test]
fn a_file_dpkg_would_read_as_a_pattern_is_named_as_not_looked_up() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let odd = tmp.path().join("we*rd.conf");
    std::fs::write(&odd, "x\n").unwrap();
    let out = run(&[
        "pack",
        "--format",
        "json",
        "-n",
        "-o",
        tmp.path().join("rootfs").to_str().unwrap(),
        "--add-file",
        &format!("{}:/etc/weird.conf", odd.display()),
        bin,
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains("these files were not looked up") && warnings.contains("we*rd.conf"),
        "{warnings}"
    );
}

#[test]
fn a_file_dpkg_would_read_as_a_pattern_never_reaches_dpkg_query() {
    // TASK-561. The answer for a pattern is dropped later anyway (only asked paths keep an
    // owner), so an empty answer cannot show the pattern was never asked. A wrapper on PATH
    // logs every `-S` argument before the real dpkg-query runs.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    if !dpkg_host() {
        skip_required("needs a dpkg host");
        return;
    }
    let real = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("dpkg-query"))
        .find(|p| p.is_file())
        .unwrap();
    let wrapper = format!(
        r#"[ "$1" = -S ] && printf '%s\n' "$@" >> "$ASKED"
exec '{}' "$@""#,
        real.display()
    );
    let tmp = tempfile::tempdir().unwrap();
    let tools = fake_tools(tmp.path(), &[("dpkg-query", &wrapper)]);
    let odd = tmp.path().join("we*rd.conf");
    let plain = tmp.path().join("plain.conf");
    std::fs::write(&odd, "x\n").unwrap();
    std::fs::write(&plain, "x\n").unwrap();
    let log = tmp.path().join("asked");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "report", "-n", "-o"])
        .arg(tmp.path().join("rootfs"))
        .arg("--add-file")
        .arg(format!("{}:/etc/weird.conf", odd.display()))
        .arg("--add-file")
        .arg(format!("{}:/etc/plain.conf", plain.display()))
        .arg(bin)
        .env("PATH", &tools)
        .env("ASKED", &log)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let asked = std::fs::read_to_string(&log).unwrap();
    // The plain sibling is asked, so the log does see what the pack asks dpkg about.
    assert!(
        asked.lines().any(|a| std::path::Path::new(a) == plain),
        "{asked}"
    );
    assert!(
        !asked.lines().any(|a| a.contains(['*', '?', '[', '\\'])),
        "{asked}"
    );
}

#[test]
fn the_documented_full_config_passes_every_sink_check() {
    // The first toml block in docs/configuration.md is the "full config file" readers copy. Run
    // both documented commands on it from an empty directory: with no binary there, the pack
    // stops at locating it, which comes after the parse, every sink check and the CLI usage
    // checks. Checks made while staging, such as a locale name, are out of scope here.
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/configuration.md"
    ))
    .expect("reading docs/configuration.md");
    let block: String = doc
        .split("```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("docs/configuration.md has no toml block")
        .to_owned();
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("scratchsmith.toml"), block).unwrap();
    let pack = |extra: &[&str], binary: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .current_dir(tmp.path())
            .args(["pack", "--config", "scratchsmith.toml"])
            .args(extra)
            .output()
            .expect("failed to run scratchsmith binary");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "got: {stderr}");
        assert!(
            stderr.contains(&format!("locating {binary}")),
            "got: {stderr}"
        );
    };
    pack(&[], "/opt/app/bin/app");
    pack(&["--push", "ghcr.io/you/app:dev", "./other"], "./other");
}

#[test]
fn an_sbom_path_or_format_without_sbom_is_named_in_the_report() {
    // TASK-218. Both are dropped with --sbom off, and a pack that asked for one must say so.
    // A warning, not a refusal, and the exit code stays 0.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("scratchsmith.toml");
    std::fs::write(&config, "sbom-format = \"spdx-json\"\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "pack",
            "--no-build",
            "--packages",
            "none",
            "--format",
            "json",
        ])
        .arg("--config")
        .arg(&config)
        .arg("--sbom-file")
        .arg(tmp.path().join("s.json"))
        .arg("-o")
        .arg(tmp.path().join("rootfs"))
        .arg(bin)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let warnings: Vec<&str> = report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .collect();
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with("--sbom-file is set, but --sbom is not on")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.starts_with(&format!("`sbom-format` in {} is set", config.display()))),
        "{warnings:?}"
    );
    assert!(!tmp.path().join("s.json").exists());

    // A key that the selected profile sets is named with the profile.
    std::fs::write(
        &config,
        "sbom-format = \"spdx-json\"\n[profile.ci]\nsbom-format = \"cyclonedx-json\"\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "pack",
            "--no-build",
            "--packages",
            "none",
            "--format",
            "json",
            "--profile",
            "ci",
        ])
        .arg("--config")
        .arg(&config)
        .arg("-o")
        .arg(tmp.path().join("rootfs-profile"))
        .arg(bin)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let want = format!("`sbom-format` in {} [profile.ci] is set", config.display());
    assert!(report["warnings"].to_string().contains(&want), "{report}");

    // A pack that sets neither says nothing about them.
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "pack",
            "--no-build",
            "--packages",
            "none",
            "--format",
            "json",
            "-o",
        ])
        .arg(tmp.path().join("rootfs-2"))
        .arg(bin)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        !report["warnings"].to_string().contains("--sbom is not on"),
        "{report}"
    );
}

#[test]
fn an_sbom_and_scan_into_a_non_utf8_directory_use_the_exact_path() {
    // TASK-221. The tool arguments were built with `display()`, which turns a byte that is not
    // UTF-8 into U+FFFD, so syft wrote the SBOM to another file and grype read nothing.
    use std::os::unix::ffi::OsStrExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(std::ffi::OsStr::from_bytes(b"out-\xff"));
    std::fs::create_dir(&dir).unwrap();
    // grype fails unless the rootfs it is given is there, under the name it was given.
    let tools = fake_tools(
        tmp.path(),
        &[
            ("syft", FAKE_SYFT),
            (
                "grype",
                r#"case "$1" in dir:*) test -d "${1#dir:}" || exit 3;; *) exit 3;; esac
echo '{"matches":[]}'"#,
            ),
        ],
    );
    let sbom = dir.join("sbom.json");
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "pack",
            "--no-build",
            "--packages",
            "none",
            "--sbom",
            "--scan",
        ])
        .arg("--sbom-file")
        .arg(&sbom)
        .arg("-o")
        .arg(dir.join("rootfs"))
        .arg(bin)
        .env("PATH", &tools)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        sbom.is_file(),
        "the SBOM must be at the path given: {stderr}"
    );
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "nothing else is written: {names:?}");
}

#[test]
fn a_docker_hub_reference_asks_the_credential_store_for_the_docker_login_key() {
    // TASK-249 (spike: TASK-202): the server key a credential store receives first for a
    // Docker Hub reference. `docker login` stores the Hub login under
    // https://index.docker.io/v1/, and the pass, secretservice, osxkeychain and wincred
    // helpers match on that string or its host, so a lookup under `docker.io` missed it.
    //
    // Hermetic: the fake helper fails with a message that is not "not found", so the command
    // stops at the lookup, before any network call.
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("docker");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("config.json"), r#"{"credsStore":"rec"}"#).unwrap();
    let seen = tmp.path().join("seen");
    let helper = format!(
        r#"[ "$1" = get ] && cat >> "{}" && echo >> "{}"; echo "spike: stop here" >&2; exit 1"#,
        seen.display(),
        seen.display()
    );
    let path = fake_tools(tmp.path(), &[("docker-credential-rec", &helper)]);

    for target in [
        "app:1",
        "docker.io/library/app:1",
        "index.docker.io/library/app:1",
    ] {
        std::fs::write(&seen, "").unwrap();
        let source = format!("{target}-amd64");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["index", target, &source])
            .env("DOCKER_CONFIG", &config)
            .env("PATH", &path)
            .output()
            .expect("failed to run scratchsmith binary");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{target}: {stderr}");
        assert!(
            stderr.contains("looking up the credential for docker.io"),
            "{target}: {stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap().trim(),
            "https://index.docker.io/v1/",
            "{target}: the key the helper received"
        );
    }
}

#[test]
fn index_reports_a_usage_error_before_it_looks_up_a_credential() {
    // TASK-492: a bad reference or a source in another repository is a usage error (exit 2),
    // even where the credential lookup would fail. The fake helper records every call and
    // fails with a message that is not "not found", so a lookup would turn this into exit 1.
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("docker");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("config.json"), r#"{"credsStore":"rec"}"#).unwrap();
    let seen = tmp.path().join("seen");
    let helper = format!(
        r#"echo "$1" >> "{}"; echo "broken helper" >&2; exit 1"#,
        seen.display()
    );
    let path = fake_tools(tmp.path(), &[("docker-credential-rec", &helper)]);
    for (args, needle) in [
        (
            ["localhost:5000/app:1", "localhost:5000/other:1"],
            "target's repository",
        ),
        (
            ["localhost:5000/app:1", "localhost:5000/Bad:1"],
            "invalid source reference",
        ),
    ] {
        std::fs::write(&seen, "").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .arg("index")
            .args(args)
            .env("DOCKER_CONFIG", &config)
            .env("PATH", &path)
            .output()
            .expect("failed to run scratchsmith binary");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(needle), "{args:?}: {stderr}");
        assert_eq!(
            std::fs::read_to_string(&seen).unwrap(),
            "",
            "{args:?}: the helper must not be asked"
        );
    }
}

#[test]
fn verbose_prints_each_decision_on_stderr_and_changes_nothing_else() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_owned();
    let pack = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    let quiet = pack(&["pack", "--no-build", "-o", &out_dir("quiet"), bin]);
    let quiet_err = String::from_utf8_lossy(&quiet.stderr);
    assert!(!quiet_err.contains("verbose:"), "{quiet_err}");

    // The flag is global, so it works before or after the subcommand.
    let before = out_dir("before");
    let after = out_dir("after");
    for (dir, args) in [
        (
            &before,
            ["--verbose", "pack", "--no-build", "-o", &before, bin],
        ),
        (
            &after,
            ["pack", "--verbose", "--no-build", "-o", &after, bin],
        ),
    ] {
        let out = pack(&args);
        let err = String::from_utf8_lossy(&out.stderr);
        let (lines, rest): (Vec<_>, Vec<_>) = err.lines().partition(|l| l.starts_with("verbose: "));
        for want in [
            "needs `libc.so.6`",
            "searches",
            "staged the binary",
            "/etc/ld.so.cache",
        ] {
            assert!(lines.iter().any(|l| l.contains(want)), "{want}: {err}");
        }
        // Everything else on stderr, and stdout, is what a run without the flag prints.
        assert_eq!(rest, quiet_err.lines().collect::<Vec<_>>());
        // The last line names the output dir, which differs.
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).replace(dir.as_str(), &out_dir("quiet")),
            String::from_utf8_lossy(&quiet.stdout)
        );
    }
}

// Plan 025, AC 3: the glibc path did not move with the musl backend. A glibc pack still
// reports `libc: "glibc"` and builds the same archive bytes twice, so a musl branch that ran
// for it would show here as a drifting digest or a wrong libc.
#[test]
fn a_glibc_pack_is_unchanged_by_the_musl_backend() {
    let Some((bin, _)) = common::glibc_fixture() else {
        skip_required("no dynamic glibc fixture to pack");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let pack = |name: &str| {
        let archive = tmp.path().join(name);
        let out = run(&[
            "pack",
            "--format",
            "json",
            "--oci-archive",
            archive.to_str().unwrap(),
            bin,
        ]);
        assert!(out.status.success(), "{out:?}");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (json, std::fs::read(&archive).unwrap())
    };
    let (first, a) = pack("a.tar");
    let (second, b) = pack("b.tar");
    assert_eq!(first["libc"], "glibc");
    assert_eq!(first["libc"], second["libc"]);
    assert!(a == b, "two packs of {bin} built different archives");
}

// TASK-302: Alpine's `ldconfig` is a stub that writes no cache. It exits 1 up to Alpine 3.22, and
// 0 from 3.23. A static binary has no loader to read a cache, so it packs with either stub first
// on PATH and gets no ld.so.conf or ld.so.cache. A dynamic glibc binary still runs `ldconfig`, so
// either stub fails it.
#[test]
fn a_static_binary_packs_where_ldconfig_is_a_stub_that_writes_no_cache() {
    for (stub, refusal) in [
        ("exit 1", "ldconfig failed"),
        ("exit 0", "ldconfig produced no cache"),
    ] {
        packs_only_a_static_binary_with_ldconfig(stub, refusal);
    }
}

fn packs_only_a_static_binary_with_ldconfig(stub: &str, refusal: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    std::fs::write(&app, tiny_static_elf()).unwrap();
    let tools = fake_tools(tmp.path(), &[("ldconfig", stub)]);
    let pack = |name: &str, bin: &std::path::Path| {
        let out_dir = tmp.path().join(name);
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none", "-o"])
            .arg(&out_dir)
            .arg(bin)
            .env("PATH", &tools)
            .output()
            .unwrap();
        (out, out_dir)
    };

    let (out, rootfs) = pack("static", &app);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for absent in ["etc/ld.so.conf", "etc/ld.so.cache"] {
        assert!(!rootfs.join(absent).exists(), "{absent} was written");
    }

    let Some(dynamic) = small_fixture() else {
        skip_required("no small dynamic fixture");
        return;
    };
    let (out, _) = pack("dynamic", std::path::Path::new(dynamic));
    assert_eq!(out.status.code(), Some(1), "{stub}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(refusal),
        "{stub}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// TASK-401 (F301, decision-084): a grype gate on a UPX-compressed Go program could pass the
// modules UPX hides. `pack go` always builds a Go program, so the pair is a usage error before
// the build, from the flags or the config file. A C program is not refused: its gate still
// counts the uncompressed libraries, so it only warns until 3.0.
#[test]
fn upx_with_a_scan_gate_is_refused_for_a_go_program_and_warns_for_c() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("s.toml");
    std::fs::write(&cfg, "upx = true\nscan-fail-on = \"high\"\n").unwrap();
    let cases: [&[&str]; 3] = [
        &["--upx", "--scan-fail-on", "high"],
        &["--upx", "--config", cfg.to_str().unwrap()],
        &["--config", cfg.to_str().unwrap()],
    ];
    for (i, flags) in cases.into_iter().enumerate() {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--no-build", "--packages", "none"])
            .args(flags)
            .arg("-o")
            .arg(tmp.path().join(format!("rootfs-{i}")))
            .args(["go", "example.com/m@v1.0.0"])
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{flags:?}: {stderr}");
        assert!(
            stderr.contains("cannot go with --scan-fail-on (or `scan-fail-on`) for a Go program"),
            "{flags:?}: {stderr}"
        );
    }
    let Some(bin) = small_program(tmp.path()) else {
        skip_required("no program for the C case");
        return;
    };
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--no-build", "--packages", "none"])
        .args(["--upx", "--scan-fail-on", "high", "-o"])
        .arg(tmp.path().join("rootfs-c"))
        .arg(&bin)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("cannot go with"), "{stderr}");
    assert!(stderr.contains("3.0 will refuse it"), "{stderr}");
}

// TASK-453: `rpmdb --exportdb` is read from its pipe. `--packages image` needs the records, so
// each case below reaches the export and fails or passes on it.
fn pack_image_with_export(export: &str) -> (Output, std::time::Duration) {
    let bin = small_fixture().expect("checked by the caller");
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    rpm.exportdb(export);
    let started = std::time::Instant::now();
    let pack = rpm
        .command()
        .args(["pack", "--no-build", "--packages", "image", "-o"])
        .arg(tmp.path().join("out"))
        .arg(bin)
        .env("FAKE_PIDFILE", tmp.path().join("rpmdb.pid"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // A stalled export is a failure here, not a hung test: nextest sets no limit of its own.
    let pid = pack.id();
    let (done, output) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(pack.wait_with_output()));
    let Ok(out) = output.recv_timeout(std::time::Duration::from_secs(60)) else {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
        // The fake rpmdb may loop for ever: leave no orphan behind.
        if let Ok(rpmdb) = std::fs::read_to_string(tmp.path().join("rpmdb.pid")) {
            let _ = Command::new("kill").args(["-KILL", rpmdb.trim()]).status();
        }
        panic!("the pack still ran after 60 s");
    };
    let out = out.unwrap();
    let took = started.elapsed();
    // A case may start a process outside rpmdb's group on purpose, which no kill of that group
    // reaches: stop it here, after the pack, so it is not left behind.
    if let Ok(pid) = std::fs::read_to_string(tmp.path().join("rpmdb.pid.left")) {
        let _ = Command::new("kill").args(["-KILL", pid.trim()]).status();
    }
    // The pid file is in `tmp`, which this function drops: read it now. A case that writes `$$`
    // names rpmdb, which the pack reaps. A case that writes `$!` names rpmdb's background child,
    // which the pack kills but cannot reap. The pack returns on the end of file of the child's
    // pipe, and the kernel closes a dying process's files before it makes it a zombie: wait for
    // it within a bound, not one look (TASK-656).
    if let Ok(pid) = std::fs::read_to_string(tmp.path().join("rpmdb.pid")) {
        let number = pid.trim().parse();
        let number = number.unwrap_or_else(|e| panic!("rpmdb.pid holds {pid:?}, not a pid: {e}"));
        assert!(
            common::ended(number),
            "rpmdb {number} still runs after the pack ended"
        );
    }
    (out, took)
}

#[test]
fn an_export_that_is_not_a_header_list_stops_rpmdb() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // rpmdb prints something that is not a header list and then keeps its pipe open. The pack
    // fails on the bytes it has, stops rpmdb, and does not wait for it.
    let (out, took) = pack_image_with_export(
        r#"echo $$ > "$FAKE_PIDFILE"; echo "not a header list at all"; exec /bin/sleep 60"#,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("did not print a header list"), "{stderr}");
    assert!(took.as_secs() < 30, "the pack waited {took:?} for rpmdb");
}

#[test]
fn a_stopped_rpmdb_that_exits_with_a_code_still_reports_the_bad_export() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // rpm 4.14 and 4.16 catch SIGTERM and exit 143. That status comes from the stop, so the
    // error is still the bad export, with rpmdb's words, and not "an rpm with no --exportdb".
    let (out, took) = pack_image_with_export(
        r#"echo $$ > "$FAKE_PIDFILE"; trap 'echo "warning: exiting on signal 15" >&2; exit 143' TERM; echo "not a header list at all"; while :; do /bin/sleep 0.1; done"#,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("did not print a header list"), "{stderr}");
    assert!(stderr.contains("exiting on signal 15"), "{stderr}");
    assert!(stderr.contains("exit status: 143"), "{stderr}");
    assert!(!stderr.contains("rpm 4.11"), "{stderr}");
    assert!(took.as_secs() < 30, "the pack waited {took:?} for rpmdb");
}

#[test]
fn an_export_rpmdb_fails_part_way_reports_rpmdb() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // A good header, part of the next (inside its lead or its body) or none, then rpmdb's own
    // failure: its status and words are the error, not the cut-short header that they explain.
    // rpmdb printed a header, so it has --exportdb, and the rpm 4.11 hint does not fit.
    for rest in [
        r#"/usr/bin/head -c 5 "$FAKE_HEADERS""#,
        r#"/usr/bin/head -c 20 "$FAKE_HEADERS""#,
        ":",
    ] {
        let (out, _) = pack_image_with_export(&format!(
            r#"/bin/cat "$FAKE_HEADERS"; {rest}; echo "rpmdb: the disk went away" >&2; exit 3"#
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{rest}: {stderr}");
        assert!(stderr.contains("exit status: 3"), "{rest}: {stderr}");
        assert!(stderr.contains("the disk went away"), "{rest}: {stderr}");
        assert!(!stderr.contains("runs past the end"), "{rest}: {stderr}");
        assert!(
            !stderr.contains("did not print a header list"),
            "{rest}: {stderr}"
        );
        assert!(!stderr.contains("rpm 4.11"), "{rest}: {stderr}");
    }
}

#[test]
fn an_rpmdb_that_exited_by_itself_is_not_reported_as_stopped() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-580. rpmdb prints bad bytes and fails: at once, a moment later (while scratchsmith
    // may be stopping it), or before a child it left prints them on the still open pipe.
    // rpmdb ended by itself, so its own status and words are the error. It ignores SIGTERM, as
    // an rpm already on its way out by itself does not end by the signal.
    let bad = r#"trap '' TERM; echo "not a header list at all""#;
    let fail = r#"echo "rpmdb: the disk went away" >&2; exit 3"#;
    for export in [
        format!("{bad}; {fail}"),
        format!("{bad}; /bin/sleep 0.05; {fail}"),
        format!("(/bin/sleep 1; {bad}) 2>/dev/null & {fail}"),
    ] {
        let (out, _) = pack_image_with_export(&export);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{export}: {stderr}");
        assert!(
            stderr.contains("failed (exit status: 3)"),
            "{export}: {stderr}"
        );
        assert!(stderr.contains("the disk went away"), "{export}: {stderr}");
        assert!(
            !stderr.contains("scratchsmith stopped"),
            "{export}: {stderr}"
        );
        // The bad bytes are a cause of their own, and rpmdb has --exportdb.
        assert!(
            stderr.contains("did not print a header list, and rpmdb --exportdb failed ("),
            "{export}: {stderr}"
        );
        assert!(!stderr.contains("rpm 4.11"), "{export}: {stderr}");
    }
}

#[test]
fn an_rpmdb_that_the_closed_pipe_ends_counts_as_stopped() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-580. rpmdb writes on after its bad bytes, so the closed pipe ends it by SIGPIPE: that
    // is scratchsmith's doing, and the bad export stays the error. It ignores SIGTERM, so only
    // the pipe ends it.
    let (out, _) = pack_image_with_export(
        r#"trap '' TERM; echo "not a header list at all"; exec /usr/bin/yes"#,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("did not print a header list"), "{stderr}");
    assert!(stderr.contains("scratchsmith stopped"), "{stderr}");
}

#[test]
fn an_rpmdb_that_ends_its_output_but_not_itself_is_stopped() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-580. rpmdb closes its stdout, after half a header or after a whole export, and runs
    // on. The pack waits for it a few seconds, not for ever, then stops it.
    let linger = r"exec >&-; while :; do /bin/sleep 0.1; done";
    for (export, cause) in [
        (
            r#"/usr/bin/head -c 20 "$FAKE_HEADERS""#,
            "runs past the end",
        ),
        (
            r#"/bin/cat "$FAKE_HEADERS""#,
            "did not exit within 5 seconds",
        ),
    ] {
        let (out, took) = pack_image_with_export(&format!(
            r#"echo $$ > "$FAKE_PIDFILE"; trap 'exit 143' TERM; {export}; {linger}"#
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains(cause), "{stderr}");
        assert!(
            stderr.contains(", so scratchsmith stopped rpmdb --exportdb ("),
            "{stderr}"
        );
        assert!(took.as_secs() < 30, "the pack waited {took:?} for rpmdb");
    }
}

#[test]
fn an_rpmdb_that_fails_on_the_stop_after_its_output_is_stopped() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // rpmdb ends its output, whole or empty, runs on, and exits 1 on the SIGTERM. That exit is
    // scratchsmith's doing, so the wait stays the cause, and an empty export is no rpm 4.11.
    let linger = r"exec >&-; while :; do /bin/sleep 0.1; done";
    for export in [r#"/bin/cat "$FAKE_HEADERS""#, ":"] {
        let (out, took) = pack_image_with_export(&format!(
            r#"echo $$ > "$FAKE_PIDFILE"; trap 'exit 1' TERM; {export}; {linger}"#
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{export}: {stderr}");
        assert!(
            stderr.contains("did not exit within 5 seconds"),
            "{export}: {stderr}"
        );
        assert!(
            stderr.contains(", so scratchsmith stopped rpmdb --exportdb ("),
            "{export}: {stderr}"
        );
        assert!(!stderr.contains("rpm 4.11"), "{export}: {stderr}");
        assert!(took.as_secs() < 30, "the pack waited {took:?} for rpmdb");
    }
}

#[test]
fn an_rpmdb_that_exits_with_its_own_code_on_the_stop_names_the_bad_export() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-618. rpmdb prints bytes that are no header list and runs on, so scratchsmith sends
    // it SIGTERM. It catches the signal and exits 1, a code of its own, not 143. The bad export
    // stays the cause, the error says that the SIGTERM came first, and it is no rpm 4.11.
    let (out, took) = pack_image_with_export(
        r#"echo $$ > "$FAKE_PIDFILE"; trap 'exit 1' TERM; echo "not a header list at all"; while :; do /bin/sleep 0.1; done"#,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("did not print a header list"), "{stderr}");
    assert!(
        stderr.contains("failed (exit status: 1) after scratchsmith had sent it SIGTERM"),
        "{stderr}"
    );
    assert!(!stderr.contains("rpm 4.11"), "{stderr}");
    assert!(took.as_secs() < 30, "the pack waited {took:?} for rpmdb");
}

#[test]
fn an_rpmdb_without_exportdb_gets_the_rpm_4_11_hint() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-618. What rpm 4.11.3 (centos:7) prints and returns for `rpmdb --exportdb`: no
    // output, this one line, exit 1. scratchsmith sent no signal, so the hint names the old rpm.
    let (out, _) =
        pack_image_with_export(r#"echo "rpmdb: --exportdb: unknown option" >&2; exit 1"#);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("which rpm 4.11 does not"), "{stderr}");
    assert!(!stderr.contains("SIGTERM"), "{stderr}");
}

#[test]
fn a_child_that_rpmdb_leaves_holding_a_pipe_does_not_hold_the_pack() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-617. rpmdb prints its export and its words, then exits, but a child it started keeps
    // its stderr or its stdout open for 30 s. The pack waits a moment for the pipe, then kills
    // rpmdb's process group, which ends the child, and goes on with all that rpmdb printed.
    let words = r#"echo "rpmdb: kept words" >&2"#;
    for (hold, code) in [
        (">/dev/null", 0),
        (">/dev/null", 1),
        ("2>/dev/null", 0),
        ("2>/dev/null", 1),
    ] {
        let case = format!("{hold}, exit {code}");
        let (out, took) = pack_image_with_export(&format!(
            r#"/bin/cat "$FAKE_HEADERS"; {words}; /bin/sleep 30 {hold} & echo $! > "$FAKE_PIDFILE"; exit {code}"#
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            took.as_secs() < 20,
            "{case}: the pack waited {took:?} for the child"
        );
        if code == 0 {
            assert!(out.status.success(), "{case}: {stderr}");
        } else {
            assert!(!out.status.success(), "{case}: {stderr}");
            assert!(
                stderr.contains("failed (exit status: 1)"),
                "{case}: {stderr}"
            );
            assert!(
                stderr.contains("Its messages: rpmdb: kept words"),
                "{case}: {stderr}"
            );
        }
    }
}

#[test]
fn a_pipe_held_outside_rpmdbs_group_is_waited_for_a_fixed_time() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    if !std::path::Path::new("/usr/bin/setsid").exists() {
        return skip_required("no /usr/bin/setsid");
    }
    // TASK-617. The child that holds the pipe left rpmdb's group (setsid), so the kill of the
    // group misses it. The pack still stops waiting at a fixed limit. Cut stderr keeps the
    // words read so far and says it was cut; held stdout is an error of its own.
    let words = r#"echo "rpmdb: kept words" >&2"#;
    let escape = r#"echo $! > "$FAKE_PIDFILE.left""#;
    let (out, took) = pack_image_with_export(&format!(
        r#"/bin/cat "$FAKE_HEADERS"; {words}; /usr/bin/setsid /bin/sleep 30 >/dev/null & {escape}; exit 1"#
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(took.as_secs() < 20, "the pack waited {took:?} for stderr");
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("failed (exit status: 1)"), "{stderr}");
    assert!(stderr.contains("cut short"), "{stderr}");
    assert!(stderr.contains("rpmdb: kept words"), "{stderr}");

    let (out, took) = pack_image_with_export(&format!(
        r#"/bin/cat "$FAKE_HEADERS"; /usr/bin/setsid /bin/sleep 30 2>/dev/null & {escape}; exit 0"#
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(took.as_secs() < 20, "the pack waited {took:?} for stdout");
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("still held its output open"), "{stderr}");
}

#[test]
fn a_sigterm_to_the_pack_reaches_rpmdbs_group() {
    use std::os::unix::process::ExitStatusExt;
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // TASK-617. rpmdb runs in a group of its own, which a terminal's signal does not reach, so
    // scratchsmith passes a SIGTERM on to that group: rpmdb and the child it started both end.
    let bin = small_fixture().expect("checked above");
    let tmp = tempfile::tempdir().unwrap();
    let rpm = fake_rpm(tmp.path());
    let (rpmdb_file, child_file) = (tmp.path().join("rpmdb.pid"), tmp.path().join("child.pid"));
    rpm.exportdb(r#"echo $$ > "$FAKE_PIDFILE"; /bin/sleep 30 & echo $! > "$FAKE_CHILDFILE"; wait"#);
    let mut pack = rpm
        .command()
        .args(["pack", "--no-build", "--packages", "image", "-o"])
        .arg(tmp.path().join("out"))
        .arg(bin)
        .env("FAKE_PIDFILE", &rpmdb_file)
        .env("FAKE_CHILDFILE", &child_file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let read_pid = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .ok()
            .filter(|p| p.ends_with('\n'))
            .map(|p| p.trim().to_string())
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let pids = loop {
        if let (Some(r), Some(c)) = (read_pid(&rpmdb_file), read_pid(&child_file)) {
            break Some((r, c));
        }
        if std::time::Instant::now() >= until {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let kill = |signal: &str, pid: &str| {
        let _ = Command::new("kill").args([signal, pid]).status();
    };
    kill("-TERM", &pack.id().to_string());
    let status = pack.wait().unwrap();
    let Some((rpmdb, child)) = pids else {
        panic!("the fake rpmdb did not start within 30 s");
    };
    let ended = |pid: &str| common::ended(pid.parse().unwrap());
    let (rpmdb_gone, child_gone) = (ended(&rpmdb), ended(&child));
    // Leave nothing behind, whatever the asserts say.
    for (pid, gone) in [(&rpmdb, rpmdb_gone), (&child, child_gone)] {
        if !gone {
            kill("-KILL", pid);
        }
    }
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
    assert!(rpmdb_gone, "rpmdb {rpmdb} still runs after the pack ended");
    assert!(
        child_gone,
        "rpmdb's child {child} still runs after the pack ended"
    );
}

#[test]
fn a_chatty_rpmdb_does_not_stall_the_export() {
    if small_fixture().is_none() {
        return skip_required("no id binary to pack");
    }
    // 1 MiB on stderr before the headers is many times a default Linux pipe (64 KiB): rpmdb
    // blocks on it unless it is read meanwhile.
    let (out, took) = pack_image_with_export(
        r#"/usr/bin/head -c 1048576 /dev/zero | /usr/bin/tr '\0' x >&2; /bin/cat "$FAKE_HEADERS""#,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(took.as_secs() < 30, "the pack took {took:?}");
}
