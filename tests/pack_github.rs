//! `pack github <owner>/<repo>@<tag>` on the command line and in the config: the refusals, which
//! come before any request, the one path to the network, and a whole pack with a hook. The
//! downloads themselves are tested in `src/fetch/github/tests.rs`, against a local server.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Output};
use wiremock::ResponseTemplate;

mod common;
use common::skip_required;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn scratchsmith() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    // A request that a refusal should have prevented fails here, and never leaves the host.
    command
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env_remove("https_proxy")
        .env_remove("http_proxy")
        .env("NO_PROXY", "")
        .env_remove("no_proxy");
    command
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
#[allow(clippy::too_many_lines)] // one table
fn refusals_exit_2_before_any_request() {
    let hash = ["--sha256", HASH];
    let tool = ["--asset", "tool"];
    let github = ["github", "o/r@v1"];
    let signer = ["--asset-certificate-identity", "me@example.com"];
    let issuer = ["--asset-certificate-oidc-issuer", "https://i.example"];
    let bundle = ["--asset-bundle", "tool.sigstore.json"];
    let pattern = |pattern| ["--asset-certificate-identity-regexp", pattern];
    let attestation = ["--asset-attestation"];
    let repository = |name| ["--asset-certificate-github-workflow-repository", name];
    let cases: [(&[&[&str]], &str); 35] = [
        (&[&github], "--asset <NAME>"),
        (&[&github, &hash], "--asset <NAME>"),
        (&[&github, &tool], "--sha256 <HEX>"),
        (
            &[&github, &tool, &["--sha256", "00"]],
            "takes 64 hex digits",
        ),
        (&[&["github", "o/r"], &tool, &hash], "has no tag"),
        (&[&["github", "o/r@latest"], &tool, &hash], "`latest` moves"),
        (
            &[&["github", "r@v1"], &tool, &hash],
            "does not name a repository",
        ),
        (
            &[&["GitHub", "o/r@v1"], &tool, &hash],
            "is not an ecosystem",
        ),
        (
            &[&github, &tool, &hash, &["--cgo"]],
            "this is pack github. Drop --cgo, or",
        ),
        (
            &[&github, &tool, &hash, &["--cgo-confine"]],
            "confines the build of a Go program, and this is pack github. Drop --cgo-confine,",
        ),
        (
            &[&github, &tool, &hash, &["--cgo", "--cgo-confine"]],
            "this is pack github. Drop --cgo --cgo-confine, or",
        ),
        (
            &[&github, &tool, &hash, &["--platform", "linux/arm64"]],
            "this is pack github. Drop --platform",
        ),
        (
            &[&["go", "a.com/b@v1.0.0"], &hash],
            "this is pack go. Drop them",
        ),
        (
            &[&["./app"], &tool],
            "\"./app\" is a file to pack, not a source. Drop them",
        ),
        (&[&github, &tool, &hash, &["--watch"]], "--watch"),
        (
            &[&github, &tool, &hash, &["--sign"]],
            "--sign needs a push target",
        ),
        (
            &[&github, &tool, &hash, &["--asset-member", "t"]],
            "is neither",
        ),
        (
            &[&github, &tool, &hash, &signer, &issuer],
            "also needs the name of the release file that holds the signature, or \
             --asset-attestation for the file's attestation on GitHub. Pass --asset-bundle",
        ),
        (
            &[&github, &tool, &hash, &signer, &bundle, &attestation],
            "--asset-attestation and --asset-bundle both name the proof of the signer. Keep one",
        ),
        (
            &[&github, &tool, &hash, &attestation],
            "the check of the release file's attestation also needs the signer's identity",
        ),
        (
            &[&github, &tool, &hash, &pattern("me@"), &attestation],
            "the pattern me@ does not start with ^",
        ),
        (
            &[&["go", "a.com/b@v1.0.0"], &attestation],
            "this is pack go. Drop them",
        ),
        (
            &[&["./app"], &attestation],
            "is a file to pack, not a source",
        ),
        (
            &[&github, &tool, &hash, &signer, &bundle],
            "Pass --asset-certificate-oidc-issuer",
        ),
        (
            &[&github, &tool, &hash, &issuer, &bundle],
            "Pass --asset-certificate-identity",
        ),
        (
            &[
                &github,
                &tool,
                &hash,
                &signer,
                &pattern("^me"),
                &issuer,
                &bundle,
            ],
            "both name the signer",
        ),
        (
            &[&github, &tool, &hash, &pattern("me@"), &issuer, &bundle],
            "the pattern me@ does not start with ^",
        ),
        (
            &[&github, &tool, &hash, &pattern("^me)|(a"), &issuer, &bundle],
            "the pattern ^me)|(a is not a valid regular expression",
        ),
        (
            &[&github, &tool, &hash, &pattern("^(me"), &issuer, &bundle],
            "does not take the pattern ^(me: unclosed group",
        ),
        (
            &[&github, &tool, &signer, &issuer, &bundle],
            "--sha256 <HEX>",
        ),
        (
            &[&["go", "a.com/b@v1.0.0"], &signer, &issuer, &bundle],
            "this is pack go. Drop them",
        ),
        (&[&["./app"], &bundle], "is a file to pack, not a source"),
        (
            &[
                &github,
                &tool,
                &hash,
                &signer,
                &issuer,
                &bundle,
                &repository("o"),
            ],
            "error: --asset-certificate-github-workflow-repository takes a GitHub repository as \
             OWNER/REPO, such as cli/cli, not \"o\"",
        ),
        (
            &[
                &github,
                &tool,
                &hash,
                &signer,
                &attestation,
                &repository("o/r"),
            ],
            "error: --asset-certificate-github-workflow-repository is for --asset-bundle.",
        ),
        (
            &[&["go", "a.com/b@v1.0.0"], &repository("o/r")],
            "this is pack go. Drop them",
        ),
    ];
    for (args, says) in cases {
        let args = args.concat();
        let out = scratchsmith().arg("pack").args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{args:?}: {}", stderr(&out));
    }
}

// Go before 1.26 can misread `[Bb]` in this pattern.
const MISREAD: &str = "^([Bb]c|B)$";

// `pack github` with `pattern` for the signer, with only the fake `cosign` in `PATH`. The flag is true
// if that cosign ran.
fn with_cosign(cosign: Option<&str>, pattern: &str, more: &[&str]) -> (Output, bool) {
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let cosign = cosign.map(|body| format!("echo \"$*\" >> \"$RAN\"\n{body}"));
    let tools: Vec<_> = cosign
        .iter()
        .map(|body| ("cosign", body.as_str()))
        .collect();
    let out = scratchsmith()
        .env("PATH", common::fake_tools_dir(tmp.path(), &tools))
        .env("RAN", &ran)
        .args(["pack", "github", "o/r@v1", "--asset", "tool"])
        .args(["--asset-bundle", "tool.sigstore.json"])
        .args(["--asset-certificate-oidc-issuer", "https://i.example"])
        .args(["--asset-certificate-identity-regexp", pattern])
        .args(more)
        .output()
        .unwrap();
    (out, ran.exists())
}

#[test]
fn a_pattern_that_an_older_go_misreads_needs_a_cosign_with_a_newer_one() {
    let hash = ["--sha256", HASH];
    let go = |version: &str| format!(r#"echo '{{"goVersion":"{version}"}}'"#);
    let only =
        "error: --asset-certificate-identity-regexp takes the pattern ^([Bb]c|B)$ only with a \
                cosign built with a release of Go from 1.26.0 on, because an older Go may match \
                something else with [Bb] there. ";
    for (cosign, says) in [
        (
            Some(go("go1.25.7")),
            "The installed cosign was built with \"go1.25.7\"\n",
        ),
        (
            Some(go("go1.27-devel_ab12")),
            "The installed cosign was built with \"go1.27-devel_ab12\"\n",
        ),
        (
            Some("echo '{}'".into()),
            "`cosign version --json` names no Go version that scratchsmith can read\n",
        ),
        (
            Some("echo 'GoVersion: go1.27.3'".into()),
            "`cosign version --json` names no Go version that scratchsmith can read\n",
        ),
        (
            Some("echo 'unknown flag: --json' >&2; exit 1".into()),
            "`cosign version --json` gave no usable answer: cosign failed: unknown flag: --json\n",
        ),
        (
            Some("while :; do echo x; done".into()),
            "`cosign version --json` gave no usable answer: cosign ",
        ),
        (
            None,
            "`cosign version --json` gave no usable answer: cosign not found; install cosign: ",
        ),
    ] {
        let (out, _) = with_cosign(cosign.as_deref(), MISREAD, &hash);
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(2), "{cosign:?}: {stderr}");
        assert!(
            stderr.starts_with(&format!("{only}{says}")),
            "{cosign:?}: {stderr}"
        );
    }
    for version in ["go1.26.0", "go1.27.3"] {
        let (out, _) = with_cosign(Some(&go(version)), MISREAD, &hash);
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{version}: {stderr}");
        assert!(stderr.contains("connecting to api.github.com"), "{stderr}");
    }

    // With another fault, cosign is not asked.
    let new = go("go1.27.3");
    for (pattern, more, says) in [
        (r"^([Bb]c|B)\pL", &hash[..], r"cosign may refuse \pL there"),
        (MISREAD, &[], "--sha256 <HEX>"),
        (
            MISREAD,
            &["--sha256", HASH, "--sign"],
            "--sign needs a push target",
        ),
    ] {
        let (out, ran) = with_cosign(Some(&new), pattern, more);
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(2), "{pattern}: {stderr}");
        assert!(stderr.contains(says) && !ran, "{pattern}: {stderr}");
    }
    // This refusal comes before one that exits 1. The preload makes the confinement impossible.
    let confined = ["--sysroot", "/usr", "--packages-confine", "on"];
    let confined = [&hash[..], &confined, &["--format", "json"]].concat();
    for (pattern, code) in [(MISREAD, 2), ("^me@", 1)] {
        let tmp = tempfile::tempdir().unwrap();
        let out = scratchsmith()
            .env("PATH", tmp.path())
            .env("LD_PRELOAD", " ")
            .args(["pack", "github", "o/r@v1", "--asset", "tool"])
            .args(["--asset-bundle", "b", "--asset-certificate-oidc-issuer"])
            .args(["i", "--asset-certificate-identity-regexp", pattern])
            .args(&confined)
            .output()
            .unwrap();
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{stderr}");
        assert_eq!(
            stderr.contains("--packages-confine on"),
            code == 1,
            "{stderr}"
        );
    }
}

#[test]
fn a_refused_pattern_from_the_config_names_the_file_and_the_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("c.toml");
    let table = format!(
        "[profile.p.fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\nasset = \"t\"\n\
         sha256 = \"{HASH}\"\nasset-bundle = \"b\"\nasset-certificate-oidc-issuer = \"i\"\n\
         asset-certificate-identity-regexp = \"{MISREAD}\"\n"
    );
    std::fs::write(&config, table).unwrap();
    let out = scratchsmith()
        .env("PATH", tmp.path())
        .args(["pack", "--profile", "p", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    let start = format!(
        "error: `[fetch]` in {} with [profile.p]: --asset-certificate-identity-regexp (or \
         `asset-certificate-identity-regexp` in [fetch]) takes the pattern ",
        config.display()
    );
    assert!(said.starts_with(&start), "{said}");
}

#[test]
#[allow(clippy::too_many_lines)] // one table
fn the_config_names_the_same_file_and_a_flag_wins() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("c.toml");
    let github = "[fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\n";
    let file = "asset = \"t.tgz\"\nasset-member = \"t\"\n";
    let pinned = format!("{github}{file}sha256 = \"{HASH}\"\n");
    let go = "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\n";
    let connects = "connecting to api.github.com";
    let signer =
        "asset-certificate-identity-regexp = \"^me@\"\nasset-certificate-oidc-issuer = \"i\"\n";
    let attested = format!(
        "{pinned}asset-certificate-identity-regexp = \"^https://github\"\nasset-attestation = true\n"
    );
    let no_cosign = "needs cosign, so nothing was downloaded: cosign not found";
    let bound = format!(
        "{pinned}{signer}asset-bundle = \"b\"\nasset-certificate-github-workflow-repository = \"o\"\n"
    );
    let cases: [(String, &[&str], i32, &str); 28] = [
        (pinned.clone(), &[], 1, connects),
        (format!("{github}{file}"), &["--sha256", HASH], 1, connects),
        (format!("{github}{file}"), &[], 2, "`[fetch]` in "),
        (
            github.into(),
            &[],
            2,
            "Pass --asset <NAME>, or set `asset` in [fetch]",
        ),
        (
            pinned.clone(),
            &["--sha256", "00"],
            2,
            "takes 64 hex digits",
        ),
        // A plain file has no member, so the config's does not count, but one from a flag does.
        (pinned.clone(), &["--asset", "t"], 1, connects),
        (
            pinned.clone(),
            &["--asset", "t", "--asset-member", "t"],
            2,
            "\"t\" is neither",
        ),
        (pinned.replace("t.tgz", "t"), &[], 2, "\"t\" is neither"),
        (pinned.replace("@v1", "@latest"), &[], 2, "`latest` moves"),
        (format!("{pinned}cgo = true\n"), &[], 2, "are for `go`"),
        (
            format!("{pinned}cgo-confine = true\n"),
            &[],
            2,
            "has `ecosystem = \"github\"`, and `platform`, `cgo`, `cgo-confine` and \
             `cgo-confine-read` are for `go`. Remove them",
        ),
        (
            format!("{pinned}cgo-confine-read = [\"/usr\"]\n"),
            &[],
            2,
            "`cgo-confine-read` are for `go`",
        ),
        (
            format!("{pinned}platform = \"linux/arm64\"\n"),
            &[],
            2,
            "are for `go`",
        ),
        (
            pinned.clone(),
            &["--platform", "linux/arm64"],
            2,
            "has `ecosystem = \"github\"`. Drop --platform",
        ),
        (
            pinned.clone(),
            &["--cgo"],
            2,
            "has `ecosystem = \"github\"`. Drop --cgo, or",
        ),
        (
            pinned.clone(),
            &["--cgo-confine"],
            2,
            "has `ecosystem = \"github\"`. Drop --cgo-confine, or",
        ),
        (format!("{go}{file}"), &[], 2, "are for `github`"),
        (
            go.into(),
            &["--asset", "t"],
            2,
            "has `ecosystem = \"go\"`. Drop them",
        ),
        (
            format!("{pinned}{signer}"),
            &[],
            2,
            "Pass --asset-bundle, or set `asset-bundle` in [fetch]",
        ),
        // The check for cosign comes before the request.
        (
            format!("{pinned}{signer}asset-bundle = \"t.json\"\n"),
            &["--asset-certificate-identity", "me@example.com"],
            1,
            "needs cosign, so nothing was downloaded: cosign not found",
        ),
        (
            format!("{go}asset-bundle = \"t.json\"\n"),
            &[],
            2,
            "are for `github`",
        ),
        (
            format!("{go}asset-attestation = true\n"),
            &[],
            2,
            "are for `github`",
        ),
        // A bad key exits 2, its flag replaces it, and `--asset-attestation` drops it.
        (
            bound.clone(),
            &[],
            2,
            "(or `asset-certificate-github-workflow-repository` in [fetch]) takes a GitHub \
             repository as OWNER/REPO",
        ),
        (
            bound.clone(),
            &["--asset-certificate-github-workflow-repository", "o/r"],
            1,
            no_cosign,
        ),
        (bound, &["--asset-attestation"], 1, no_cosign),
        // The issuer has a default only with an attestation, and either flag replaces both keys.
        (attested.clone(), &[], 1, no_cosign),
        (
            attested,
            &["--asset-bundle", "b"],
            2,
            "Pass --asset-certificate-oidc-issuer",
        ),
        (
            format!("{pinned}{signer}asset-bundle = \"t.json\"\n"),
            &["--asset-attestation"],
            1,
            no_cosign,
        ),
    ];
    for (body, args, code, says) in cases {
        std::fs::write(&config, &body).unwrap();
        let out = scratchsmith()
            .env("PATH", tmp.path())
            .args(["pack", "--config"])
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{body}{args:?}: {stderr}");
        assert!(stderr.contains(says), "{body}{args:?}: {stderr}");
    }
    // A source on the command line replaces the whole table.
    std::fs::write(&config, &pinned).unwrap();
    let out = scratchsmith()
        .args(["pack", "github", "o/r@v2", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("--asset <NAME>"), "{}", stderr(&out));
    // So a key set there would not help.
    assert!(!stderr(&out).contains("[fetch]"), "{}", stderr(&out));
    // Also a `cgo-confine` key. No Go build runs here, so there is nothing to warn about.
    std::fs::write(&config, format!("{go}cgo = true\ncgo-confine = true\n")).unwrap();
    let out = scratchsmith()
        .args(["pack", "github", "o/r@v2", "--asset", "t"])
        .args(["--sha256", HASH, "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains(connects), "{}", stderr(&out));
    assert!(!stderr(&out).contains("cgo"), "{}", stderr(&out));
}

#[test]
fn one_positional_github_is_still_a_file() {
    let tmp = tempfile::tempdir().unwrap();
    let out = scratchsmith()
        .args(["pack", "github"])
        .current_dir(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("pack github <owner>/<repo>@<tag>"),
        "{}",
        stderr(&out)
    );
}

// The real address, seen by a proxy that refuses it: the first request goes to the API over TLS,
// so a token is inside the tunnel and not in the request for it. The second run holds the token
// back, because it is for another server.
#[test]
fn the_request_goes_to_the_github_api_and_a_failure_exits_1() {
    const KEPT: &str =
        "warning: GITHUB_TOKEN was not used, because GITHUB_SERVER_URL names another";
    for server in [None, Some("https://ghe.example")] {
        let tmp = tempfile::tempdir().unwrap();
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", proxy.local_addr().unwrap());
        let seen = std::thread::spawn(move || {
            let (stream, _) = proxy.accept().unwrap();
            BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
                .take_while(|line| !line.is_empty())
                .collect::<Vec<_>>()
        });
        let mut command = scratchsmith();
        command
            .args(["pack", "github", "o/r@v1", "--asset", "tool"])
            .args(["--sha256", HASH, "--oci-archive"])
            .arg(tmp.path().join("x.tar"))
            // An address with no TLS would show the token to the proxy.
            .env("HTTP_PROXY", &address)
            .env("HTTPS_PROXY", &address)
            .env("TMPDIR", tmp.path())
            .env("GITHUB_TOKEN", "t0ken")
            .env_remove("GITHUB_API_URL")
            .env_remove("GITHUB_SERVER_URL");
        if let Some(server) = server {
            command.env("GITHUB_SERVER_URL", server);
        }
        let out = command.output().unwrap();
        let stderr = stderr(&out);
        let seen = seen.join().unwrap();
        assert!(!seen.concat().contains("t0ken"), "{seen:?}");
        assert!(!stderr.contains("t0ken"), "{stderr}");
        assert_eq!(seen[0], "CONNECT api.github.com:443 HTTP/1.1");
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("connecting to api.github.com"), "{stderr}");
        // With no warning in the first run, the token was in play there.
        assert_eq!(stderr.contains(KEPT), server.is_some(), "{stderr}");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}

// A proxy that leads each `CONNECT` to `to`, whatever host it names. It runs until the process ends.
fn proxy_to(to: SocketAddr) -> String {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    std::thread::spawn(move || {
        for client in proxy.incoming() {
            let mut client = client.unwrap();
            // By the byte, so that nothing of the tunnel is read with the head.
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                client.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let mut server = TcpStream::connect(to).unwrap();
            client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            let (mut from, mut back) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from, &mut back));
            std::thread::spawn(move || std::io::copy(&mut server, &mut client));
        }
    });
    address
}

// TASK-290: a post-pack hook gets the downloaded program and the report with its source. If it
// fails, the pack exits 1 after the delivery, as with a path.
#[test]
fn a_post_pack_hook_gets_the_downloaded_program() {
    let Some(fixture) = common::small_fixture() else {
        skip_required("no /usr/bin/id to pack");
        return;
    };
    let program = std::fs::read(fixture).unwrap();
    let hash = common::sha256_hex(&program);
    let (rt, api) = common::mock_server();
    let release = serde_json::json!({
        "tag_name": "v1",
        "assets": [{ "id": 7, "name": "tool", "size": program.len() }],
    });
    for (at, answer) in [
        ("tags/v1", ResponseTemplate::new(200).set_body_json(release)),
        (
            "assets/7",
            ResponseTemplate::new(200).set_body_bytes(program.clone()),
        ),
    ] {
        let at = wiremock::matchers::path(format!("/repos/o/r/releases/{at}"));
        rt.block_on(wiremock::Mock::given(at).respond_with(answer).mount(&api));
    }
    let tmp = tempfile::tempdir().unwrap();
    let Some([front]) = common::https_front(tmp.path(), [*api.address()]) else {
        skip_required("no openssl that makes a certificate");
        return;
    };
    let proxy = proxy_to(front.address);
    let download = tmp.path().join("download");
    std::fs::create_dir(&download).unwrap();
    for (last, code) in [("true", 0), ("false", 1)] {
        let hooks = format!(
            "[hooks]\npost-pack = [[\"sh\", \"-c\", \"cp $SCRATCHSMITH_BINARY program-{last}; \
             cp $SCRATCHSMITH_REPORT report-{last}\"], [\"{last}\"]]\n"
        );
        std::fs::write(tmp.path().join("c.toml"), hooks).unwrap();
        let out = scratchsmith()
            .current_dir(tmp.path())
            .args(["pack", "--config", "c.toml", "github", "o/r@v1"])
            .args(["--asset", "tool", "--sha256", &hash, "-n", "-o", last])
            .env("HTTPS_PROXY", &proxy)
            .env("SSL_CERT_FILE", &front.cert)
            .env_remove("SSL_CERT_DIR")
            .env_remove("GITHUB_TOKEN")
            .env("TMPDIR", &download)
            .output()
            .unwrap();
        let stderr = stderr(&out);
        assert_eq!(out.status.code(), Some(code), "{stderr}");
        let failed = format!("after the rootfs was staged in {last}: the post-pack hook");
        assert_eq!(stderr.contains(&failed), code == 1, "{stderr}");
        let read = |name: &str| std::fs::read(tmp.path().join(format!("{name}-{last}"))).unwrap();
        assert!(read("program") == program, "another program");
        let report: serde_json::Value = serde_json::from_slice(&read("report")).unwrap();
        assert_eq!(report["source"]["spec"], "o/r@v1");
        assert_eq!(report["source"]["digest"], format!("sha256:{hash}"));
        assert_eq!(std::fs::read_dir(&download).unwrap().count(), 0);
    }
}

#[test]
fn the_provenance_record_names_the_release_file() {
    let Some(fixture) = common::small_fixture() else {
        skip_required("no /usr/bin/id to pack");
        return;
    };
    let program = std::fs::read(fixture).unwrap();
    let hash = common::sha256_hex(&program);
    let (rt, api) = common::mock_server();
    let release = serde_json::json!({
        "tag_name": "v1",
        "assets": [{ "id": 7, "name": "tool", "size": program.len() }],
    });
    for (at, answer) in [
        ("tags/v1", ResponseTemplate::new(200).set_body_json(release)),
        (
            "assets/7",
            ResponseTemplate::new(200).set_body_bytes(program),
        ),
    ] {
        let at = wiremock::matchers::path(format!("/repos/o/r/releases/{at}"));
        rt.block_on(wiremock::Mock::given(at).respond_with(answer).mount(&api));
    }
    let tmp = tempfile::tempdir().unwrap();
    let Some([front]) = common::https_front(tmp.path(), [*api.address()]) else {
        skip_required("no openssl that makes a certificate");
        return;
    };
    let (_rt, registry) = common::mock_registry();
    let reference = format!("{}/app:1", registry.address());
    let out = scratchsmith()
        .args([
            "pack", "github", "o/r@v1", "--asset", "tool", "--sha256", &hash,
        ])
        .args([
            "--packages",
            "none",
            "--push",
            &reference,
            "--sign",
            "--provenance",
        ])
        .env(
            "PATH",
            common::fake_tools(tmp.path(), &[("cosign", common::KEEP_RECORD)]),
        )
        .env("HOME", tmp.path())
        .env("SEEN", tmp.path())
        .env("FAILS", "")
        .env("HTTPS_PROXY", proxy_to(front.address))
        .env("SSL_CERT_FILE", &front.cert)
        .env_remove("SSL_CERT_DIR")
        .env_remove("GITHUB_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let record = std::fs::read(tmp.path().join("record")).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let build = &record["buildDefinition"];
    assert_eq!(
        build["externalParameters"],
        serde_json::json!({"source": "o/r@v1", "asset": "tool"})
    );
    assert_eq!(
        build["resolvedDependencies"],
        serde_json::json!([{
            "name": "source",
            "uri": "https://github.com/o/r/releases/download/v1/tool",
            "digest": {"sha256": hash},
        }])
    );
    assert_eq!(
        record["runDetails"]["byproducts"],
        serde_json::json!([{"name": "/usr/local/bin/tool", "digest": {"sha256": hash}}])
    );
}

#[test]
fn a_ca_file_that_cannot_be_read_is_not_replaced_by_the_bundled_roots() {
    let out = scratchsmith()
        .args(["pack", "github", "o/r@v1", "--asset", "tool"])
        .args(["--sha256", HASH])
        .env("SSL_CERT_FILE", "/nonexistent-ca-file")
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    let stderr = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("SSL_CERT_FILE is set, so"), "{stderr}");
}

// The attestation of scratchsmith 2.10.0 as GitHub stores it, and the public roots of Sigstore, so the
// real cosign checks it with no network.
#[test]
fn cosign_takes_an_attestation_only_for_its_file_repository_and_signer() {
    use common::{rerun, skip_required};
    use scratchsmith::supplychain::{cosign_verify_blob_attestation, CertificateIdentity};
    const CHILD: &str = "SCRATCHSMITH_TEST_REAL_ATTESTATION";
    const DIGEST: &str = "e902315b3c60e74b98b63a378a6d6b89a026ed4bfd754a22feccbddc666e1b58";
    const REPOSITORY: &str = "schubydoo/scratchsmith";
    const IDENTITY: &str = "https://github.com/schubydoo/scratchsmith/.github/workflows/\
                            release-binaries.yml@refs/heads/main";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";
    let help = Command::new("cosign")
        .args(["verify-blob-attestation", "--help"])
        .output()
        .map_or_else(|_| Vec::new(), |out| out.stdout);
    if !String::from_utf8_lossy(&help).contains("--digest=") {
        skip_required("no cosign that takes the digest of a file");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    if std::env::var_os(CHILD).is_none() {
        let root = tmp.path().join("root.json");
        std::fs::write(
            &root,
            include_bytes!("github_attestation/trusted_root.json"),
        )
        .unwrap();
        rerun(
            "cosign_takes_an_attestation_only_for_its_file_repository_and_signer",
            [
                (CHILD, "1".into()),
                ("COSIGN_TRUSTED_ROOT", root.into_os_string()),
                // With it, cosign takes an attestation of any other file.
                ("COSIGN_CHECK_CLAIMS", "false".into()),
                ("HTTPS_PROXY", "http://127.0.0.1:1".into()),
            ],
        )
        .unwrap();
        return;
    }
    let stored = include_bytes!("github_attestation/bundle.json");
    let packed = snap::raw::Encoder::new().compress_vec(stored).unwrap();
    let bundle = tmp.path().join("bundle.json");
    let json = scratchsmith::fetch::github::provenance_bundle(&packed).unwrap();
    std::fs::write(&bundle, json).unwrap();
    let check = |digest: &str, repository: &str, identity: &str, issuer: &str| {
        cosign_verify_blob_attestation(
            digest,
            &bundle,
            "https://slsa.dev/provenance/v1",
            repository,
            &CertificateIdentity::Exact(identity.into()),
            issuer,
            std::time::Duration::from_mins(1),
        )
        .map_err(|e| format!("{e:#}"))
    };
    check(DIGEST, REPOSITORY, IDENTITY, ISSUER).unwrap();
    let other = IDENTITY.replace("/main", "/other");
    for (digest, repository, identity, issuer, says) in [
        (HASH, REPOSITORY, IDENTITY, ISSUER, "digest"),
        (
            DIGEST,
            "evil/scratchsmith",
            IDENTITY,
            ISSUER,
            "evil/scratchsmith",
        ),
        (DIGEST, REPOSITORY, &*other, ISSUER, "refs/heads/other"),
        (
            DIGEST,
            REPOSITORY,
            IDENTITY,
            "https://i.example",
            "https://i.example",
        ),
    ] {
        let err = check(digest, repository, identity, issuer).unwrap_err();
        assert!(err.starts_with("cosign failed:"), "{err}");
        assert!(err.contains(says), "{says}: {err}");
    }
}
