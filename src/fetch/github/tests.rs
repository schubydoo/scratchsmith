use super::*;
use crate::error::is_usage;
use crate::image::hex;
use crate::test_support::{required, tcp_limits, TcpLimits};
use sha2::Sha256;
use tar::EntryType;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PROGRAM: &[u8] = b"\x7fELF and the rest of a program";
const RELEASE: &str = "/repos/o/r/releases/tags/v1.0.0";
const FILE: &str = "/repos/o/r/releases/assets/7";
const STORED: &str = "/stored/file";

// A tar of (path, kind, content or link target).
fn tar_of(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (path, kind, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_mode(if data.starts_with(b"\x7fELF") {
            0o4755
        } else {
            0o4644
        });
        // By hand: `set_path` refuses the paths that these tests need.
        header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
        let mut body: &[u8] = data;
        if kind.is_symlink() || kind.is_hard_link() {
            header.as_old_mut().linkname[..data.len()].copy_from_slice(data);
            body = b"";
        }
        header.set_size(body.len() as u64);
        if kind.is_gnu_sparse() {
            header.as_gnu_mut().unwrap().realsize = *b"00000000000\0";
        }
        header.set_cksum();
        tar.append(&header, body).unwrap();
    }
    tar.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

fn sha256(data: &[u8]) -> String {
    hex(Sha256::digest(data))
}

fn request(asset: &str, member: Option<&str>, sha256: String) -> Request {
    let options = Options {
        asset: Some(asset.into()),
        member: member.map(Into::into),
        sha256: Some(sha256),
        ..Options::default()
    };
    Request::new("o/r@v1.0.0", options, NamedIn::CommandLine).unwrap()
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

// The API and the host it sends downloads on to. Each mock server runs on a thread of its own.
struct Fake {
    api: MockServer,
    files: MockServer,
}

impl Fake {
    fn new() -> Self {
        block_on(async {
            Self {
                api: MockServer::start().await,
                files: MockServer::start().await,
            }
        })
    }

    // The release `v1.0.0` with the one file `asset`, served by way of a redirect.
    fn serving(asset: &str, body: &[u8]) -> Self {
        let fake = Self::new();
        fake.release(&serde_json::json!({
            "tag_name": "v1.0.0",
            "assets": [{ "id": 7, "name": asset, "size": body.len() }],
        }));
        fake.redirect(&format!("{}{STORED}?sig=secret", fake.files.uri()));
        fake.stored(ResponseTemplate::new(200).set_body_bytes(body));
        fake
    }

    fn release(&self, json: &serde_json::Value) {
        self.on_api(RELEASE, ResponseTemplate::new(200).set_body_json(json));
    }

    fn redirect(&self, to: &str) {
        self.on_api(
            FILE,
            ResponseTemplate::new(302).insert_header("location", to),
        );
    }

    fn on_api(&self, at: &str, answer: ResponseTemplate) {
        let mock = Mock::given(method("GET"))
            .and(path(at))
            .respond_with(answer);
        block_on(mock.mount(&self.api));
    }

    fn stored(&self, answer: ResponseTemplate) {
        let mock = Mock::given(method("GET"))
            .and(path(STORED))
            .respond_with(answer);
        block_on(mock.mount(&self.files));
    }

    fn server(&self) -> Server {
        Server {
            api: Url::parse(&self.api.uri()).unwrap(),
            may_follow: |url| url.host_str() == Some("127.0.0.1"),
            may_read_bundle: |url| url.host_str() == Some("127.0.0.1"),
            ..Server::github()
        }
    }

    fn fetch(&self, request: &Request) -> Result<Fetched> {
        fetch_from(&self.server(), request, |_| None)
    }

    // The error of a fetch, which is a failure (exit 1) and never a usage error (exit 2).
    fn refusal(&self, request: &Request) -> String {
        refused(self.fetch(request))
    }
}

fn refused<T: std::fmt::Debug>(result: Result<T>) -> String {
    let err = result.unwrap_err();
    assert!(!is_usage(&err), "{err:#}");
    let text = format!("{err:#}");
    assert!(!text.chars().any(crate::display::breaks_a_line), "{text:?}");
    text
}

fn sent(server: &MockServer) -> Vec<wiremock::Request> {
    block_on(server.received_requests()).unwrap()
}

#[test]
fn a_spec_is_a_repository_and_an_exact_tag() {
    let api = Url::parse("https://api.github.com").unwrap();
    for (spec, tag, url_tag) in [
        ("cli/cli@v2.80.0", "v2.80.0", "v2.80.0"),
        (
            "o/r.x-y_z@kustomize/v5.6.0",
            "kustomize/v5.6.0",
            "kustomize%2Fv5.6.0",
        ),
        ("o/r@pkg@1.2.3", "pkg@1.2.3", "pkg@1.2.3"),
        ("o/r@a#b%2Fc&d", "a#b%2Fc&d", "a%23b%252Fc&d"),
        ("o_corp/r@latest-1", "latest-1", "latest-1"),
    ] {
        let parsed = parse_release_spec(spec).unwrap();
        assert_eq!(parsed.spec, spec);
        assert_eq!(parsed.tag, tag);
        assert_eq!(
            release_url(&api, &parsed).as_str(),
            format!(
                "https://api.github.com/repos/{}/{}/releases/tags/{url_tag}",
                parsed.owner, parsed.repo
            )
        );
    }
    for (spec, says) in [
        ("o/r", "has no tag"),
        ("o/r@", "has no tag"),
        ("o/r@latest", "`latest` moves"),
        ("", "does not name a repository"),
        ("r@v1", "does not name a repository"),
        ("/r@v1", "does not name a repository"),
        ("o/@v1", "does not name a repository"),
        ("o/..@v1", "does not name a repository"),
        ("../r@v1", "does not name a repository"),
        ("o/r/x@v1", "does not name a repository"),
        ("github.com/o/r@v1", "does not name a repository"),
        ("https://github.com/o/r@v1", "does not name a repository"),
        ("o/r?x@v1", "does not name a repository"),
        ("o/r@v1 ", "has the character ' '"),
        ("o/r@v1\n", "has the character '\\n'"),
        ("o/r@v\u{e9}", "has the character '\u{e9}'"),
    ] {
        let err = parse_release_spec(spec).unwrap_err();
        assert!(err.contains(says), "{spec:?}: {err}");
    }
    for tag in [
        "..", ".", "a/../b", "a..b", "a/./b", ".a", "a/.b", "a.", "/a", "a/", "a//b", "a?b", "a*b",
        "a[b", "a~b", "a^b", "a:b", "a\\b", "a@{b", "a.lock", "a.lock/b",
    ] {
        let err = parse_release_spec(&format!("o/r@{tag}")).unwrap_err();
        assert!(
            err.contains("a tag that Git does not allow"),
            "{tag}: {err}"
        );
    }
}

#[test]
fn a_request_needs_a_file_and_its_hash() {
    let hash = "AB".repeat(32);
    let new = |asset: Option<&str>, member: Option<&str>, sha256: Option<&str>| {
        let options = Options {
            asset: asset.map(Into::into),
            member: member.map(Into::into),
            sha256: sha256.map(Into::into),
            ..Options::default()
        };
        let request = Request::new("o/r@v1", options.clone(), NamedIn::CommandLine);
        // Only a source in the config makes its keys count, so only then does an error name one.
        match (&request, Request::new("o/r@v1", options, NamedIn::Config)) {
            (Err(cli), Err(config)) => {
                assert!(!cli.contains("[fetch]"), "{cli}");
                assert!(config.contains("` in [fetch]"), "{config}");
            }
            (cli, config) => assert!(cli.is_ok() && config.is_ok()),
        }
        request
    };
    let good = new(Some("t.tar.gz"), Some("./bin/t"), Some(&hash)).unwrap();
    assert_eq!(good.sha256, "ab".repeat(32));
    assert!(new(Some("tool-linux-amd64"), None, Some(&hash)).is_ok());
    // As GitHub's release page and scratchsmith's own report show it.
    let prefixed = format!("sha256:{hash}");
    let same = new(Some("t.tar.gz"), Some("./bin/t"), Some(&prefixed)).unwrap();
    assert_eq!(same, good);
    let twice = format!("sha256:{prefixed}");
    for (asset, member, sha256, says) in [
        (None, None, Some(&*hash), "--asset <NAME>"),
        (Some("t"), None, None, "--sha256 <HEX>"),
        (Some("t"), None, Some(""), "takes 64 hex digits"),
        (Some("t"), None, Some(&hash[1..]), "takes 64 hex digits"),
        (
            Some("t"),
            None,
            Some(&*twice),
            "with or without `sha256:` in front",
        ),
        (
            Some("t"),
            None,
            Some(&*"zz".repeat(32)),
            "takes 64 hex digits",
        ),
        (Some(""), None, Some(&*hash), "plain name of a release file"),
        (
            Some("../t"),
            None,
            Some(&*hash),
            "plain name of a release file",
        ),
        (
            Some(".t"),
            None,
            Some(&*hash),
            "plain name of a release file",
        ),
        (Some("t.zip"), Some("t"), Some(&*hash), "is neither"),
        (
            Some("t.tgz"),
            Some("/bin/t"),
            Some(&*hash),
            "path of the program",
        ),
        (
            Some("t.tgz"),
            Some("../t"),
            Some(&*hash),
            "path of the program",
        ),
        (
            Some("t.tgz"),
            Some("bin/-t"),
            Some(&*hash),
            "path of the program",
        ),
        (
            Some("t.tgz"),
            Some("."),
            Some(&*hash),
            "path of the program",
        ),
        (Some("t.tgz"), Some("a\nb"), Some(&*hash), "not \"a\\nb\""),
    ] {
        let err = new(asset, member, sha256).unwrap_err();
        assert!(err.contains(says), "{asset:?} {member:?}: {err}");
    }
}

#[test]
fn a_raw_program_is_fetched_and_the_token_goes_to_the_api_alone() {
    let fake = Fake::serving("tool-linux-amd64", PROGRAM);
    let request = request("tool-linux-amd64", None, sha256(PROGRAM).to_uppercase());
    let var = |key: &str| (key == "GITHUB_TOKEN").then(|| " t0ken\n".to_string());
    let fetched = fetch_from(&fake.server(), &request, var).unwrap();
    assert_eq!(std::fs::read(&fetched.binary).unwrap(), PROGRAM);
    let mode = std::fs::metadata(&fetched.binary).unwrap().permissions();
    assert_eq!(mode.mode() & 0o7777, 0o755);
    let dir = fetched.binary.parent().unwrap();
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
    let source = &fetched.source;
    assert_eq!(
        source.image_path,
        Path::new("/usr/local/bin/tool-linux-amd64")
    );
    assert_eq!(
        serde_json::to_value(&source.report).unwrap(),
        serde_json::json!({
            "ecosystem": "github",
            "spec": "o/r@v1.0.0",
            "name": "o/r",
            "version": "v1.0.0",
            "asset": "tool-linux-amd64",
            "asset_member": null,
            "digest": format!("sha256:{}", sha256(PROGRAM)),
            "builder": "none",
            "verified": ["user-sha256"],
            "signer": null,
            "cgo": null,
            "confinement": null,
        })
    );
    assert_eq!(
        fetched.labels,
        [
            "org.opencontainers.image.source=https://github.com/o/r",
            "org.opencontainers.image.version=v1.0.0",
        ]
    );
    assert_eq!(fetched.warnings, [""; 0]);

    let api = sent(&fake.api);
    assert_eq!(api.len(), 2);
    for (sent, accept) in api
        .iter()
        .zip(["application/vnd.github+json", "application/octet-stream"])
    {
        assert_eq!(sent.headers["authorization"], "Bearer t0ken");
        assert_eq!(sent.headers["accept"], accept);
        assert!(sent.headers["user-agent"]
            .to_str()
            .unwrap()
            .starts_with("scratchsmith/"));
    }
    let files = sent(&fake.files);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].url.query(), Some("sig=secret"));
    assert!(!files[0].headers.contains_key("authorization"));
}

#[test]
fn the_program_in_an_archive_is_fetched_by_its_path_or_alone() {
    let dir = EntryType::Directory;
    let file = EntryType::Regular;
    let many = gzip(&tar_of(&[
        ("./", dir, b""),
        ("./bin/", dir, b""),
        ("../../etc/passwd", file, b"never written"),
        ("/abs", file, b"never written"),
        ("link", EntryType::Symlink, b"/etc/passwd"),
        ("./README", file, b"text"),
        ("./bin/tool", file, PROGRAM),
    ]));
    let fake = Fake::serving("t.tar.gz", &many);
    let fetched = fake
        .fetch(&request("t.tar.gz", Some("bin/tool"), sha256(&many)))
        .unwrap();
    assert_eq!(std::fs::read(&fetched.binary).unwrap(), PROGRAM);
    // The archive says 04755.
    let mode = std::fs::metadata(&fetched.binary).unwrap().permissions();
    assert_eq!(mode.mode() & 0o7777, 0o755);
    assert_eq!(fetched.source.image_path, Path::new("/usr/local/bin/tool"));
    let report = &fetched.source.report;
    assert_eq!(report.asset_member.as_deref(), Some("bin/tool"));
    assert_eq!(report.digest, Some(format!("sha256:{}", sha256(&many))));

    let err = fake.refusal(&request("t.tar.gz", None, sha256(&many)));
    assert!(
        err.contains("more than one file. Name the program with --asset-member <PATH>")
            && err.ends_with("Its executable files: \"./bin/tool\""),
        "{err}"
    );
    assert!(!err.contains("[fetch]"), "{err}");
    let in_config = Request {
        named_in: NamedIn::Config,
        ..request("t.tar.gz", None, sha256(&many))
    };
    let err = fake.refusal(&in_config);
    assert!(
        err.contains("--asset-member <PATH>, or set `asset-member` in [fetch]. Its exec"),
        "{err}"
    );
    let err = fake.refusal(&request("t.tar.gz", Some("tool"), sha256(&many)));
    assert!(
        err.contains("it has no file \"tool\". Its executable files:"),
        "{err}"
    );
    let err = fake.refusal(&request("t.tar.gz", Some("README"), sha256(&many)));
    assert!(err.contains("\"README\" is not an ELF program"), "{err}");

    // One file, in a gzip of two parts.
    let one = tar_of(&[("tool-1/", dir, b""), ("tool-1/tool", file, PROGRAM)]);
    let one = [gzip(&one[..700]), gzip(&one[700..])].concat();
    let fetched = Fake::serving("t.tgz", &one)
        .fetch(&request("t.tgz", None, sha256(&one)))
        .unwrap();
    assert_eq!(std::fs::read(&fetched.binary).unwrap(), PROGRAM);
    let report = &fetched.source.report;
    assert_eq!(report.asset_member.as_deref(), Some("tool-1/tool"));
}

#[test]
fn an_archive_entry_that_is_not_one_plain_file_is_refused() {
    let file = EntryType::Regular;
    let extract = |tar: &[u8], wanted: Option<&str>| {
        let mut out = Vec::new();
        let member = extract_member(tar, wanted, NamedIn::CommandLine, &mut out)?;
        assert_eq!(out, PROGRAM);
        anyhow::Ok(member)
    };
    let tool = |kind, data| tar_of(&[("bin/tool", kind, data)]);
    let mut sparse = tar::Header::new_gnu();
    sparse.set_path("bin/tool").unwrap();
    sparse.set_size(4);
    sparse.set_cksum();
    let mut pax_sparse = tar::Builder::new(Vec::new());
    pax_sparse
        .append_pax_extensions([("GNU.sparse.major", &b"1"[..])])
        .unwrap();
    pax_sparse.append(&sparse, &b"data"[..]).unwrap();
    // Nothing here compares how Go reads such a value, as `unpack` does for a layer.
    let mut newline = tar::Builder::new(Vec::new());
    newline
        .append_pax_extensions([("SCHILY.xattr.user.a", &b"a\nb"[..])])
        .unwrap();
    newline.append(&sparse, &b"data"[..]).unwrap();
    let whole = tool(file, PROGRAM);
    for (tar, says) in [
        (
            tool(EntryType::Symlink, b"/etc/passwd"),
            "not a regular file",
        ),
        (tool(EntryType::Link, b"/etc/passwd"), "not a regular file"),
        (tool(EntryType::Directory, b""), "not a regular file"),
        (tool(EntryType::Fifo, b""), "not a regular file"),
        (tool(EntryType::Char, b""), "not a regular file"),
        (tool(EntryType::GNUSparse, b""), "not a regular file"),
        (
            tar_of(&[("bin/tool/", file, PROGRAM)]),
            "not a regular file",
        ),
        (pax_sparse.into_inner().unwrap(), "sparse file"),
        (newline.into_inner().unwrap(), "malformed pax extension"),
        (
            tar_of(&[("bin/tool", file, PROGRAM), ("./bin//tool", file, b"x")]),
            "more than once",
        ),
        (
            tar_of(&[
                ("bin/tool", file, PROGRAM),
                ("bin/tool", EntryType::Symlink, b"/etc/passwd"),
            ]),
            "more than once",
        ),
        (tar_of(&[("/bin/tool", file, PROGRAM)]), "it has no file"),
        (
            tar_of(&[("x/../bin/tool", file, PROGRAM)]),
            "it has no file",
        ),
        (tar_of(&[]), "it has no file \"bin/tool\". Its files: none"),
        (
            whole[..512 + 10].to_vec(),
            "\"bin/tool\": the archive ends inside it",
        ),
        (vec![b'x'; 1024], "numeric field"),
    ] {
        let err = extract(&tar, Some("bin/tool")).unwrap_err();
        let err = refused::<Member>(Err(err));
        assert!(err.contains(says), "{says}: {err}");
    }
    // With no path given, only the one file's own path matters.
    for (path, says) in [
        ("/bin/tool", "is absolute"),
        ("../tool", "is absolute, has a `..` part"),
        ("bin/-tool", "no plain name"),
        ("bin/to\x1b[2Jol", "bin/to\\u{1b}[2Jol"),
    ] {
        let err = extract(&tar_of(&[(path, file, PROGRAM)]), None).unwrap_err();
        assert!(refused::<Member>(Err(err)).contains(says), "{path:?}");
    }
    let texts = tar_of(&[("../a", file, b"a"), ("/b\n", file, b"b")]);
    let err = refused(extract(&texts, None));
    assert!(err.ends_with("Its files: \"../a\", \"/b\\n\""), "{err}");
    let err = refused(extract(&tar_of(&[]), None));
    assert_eq!(err, "it holds no file");
    assert_eq!(extract(&whole, None).unwrap().path, "bin/tool");
    // A long name is read whole into memory, so its size is bounded.
    let long = tar_of(&[(
        "././@LongLink",
        EntryType::GNULongName,
        &vec![b'a'; 2 << 20],
    )]);
    let err = refused(extract(&long, None));
    assert!(
        err.contains("refusing a GNU long name of 2097152 bytes"),
        "{err}"
    );
}

#[test]
fn the_hash_is_compared_before_the_file_is_read() {
    // Not a gzip file, so opening it would give another error.
    let fake = Fake::serving("t.tar.gz", b"not an archive");
    let other = sha256(b"another file");
    let err = fake.refusal(&request("t.tar.gz", None, other.clone()));
    assert!(
        err.contains(&format!(
            "the SHA-256 of \"t.tar.gz\" is {}, not the {other} you gave. The file was not opened",
            sha256(b"not an archive")
        )),
        "{err}"
    );
    let err = fake.refusal(&request("t.tar.gz", None, sha256(b"not an archive")));
    assert!(
        err.starts_with("reading the archive \"t.tar.gz\": "),
        "{err}"
    );
    let fake = Fake::serving("tool", b"#!/bin/sh\n");
    let err = fake.refusal(&request("tool", None, sha256(b"#!/bin/sh\n")));
    assert!(err.contains("\"tool\" is not an ELF program"), "{err}");
}

#[test]
fn a_missing_release_file_or_repository_is_told_apart_from_a_rate_limit() {
    let hash = || sha256(PROGRAM);
    let err = Fake::serving("other\u{1b}[2J", PROGRAM).refusal(&request("tool", None, hash()));
    assert_eq!(
        err,
        "the release \"v1.0.0\" has no file \"tool\". Its files: \"other\\u{1b}[2J\""
    );
    let many = Fake::new();
    let assets: Vec<_> = (0..LISTED + 2)
        .map(|n| serde_json::json!({ "id": n, "name": format!("f{n}"), "size": 1 }))
        .collect();
    many.release(&serde_json::json!({ "tag_name": "v1.0.0", "assets": assets }));
    let err = many.refusal(&request("tool", None, hash()));
    assert!(err.ends_with("\"f29\", and 2 more"), "{err}");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let reset = (now.as_secs() + 90).to_string();
    let answer = ResponseTemplate::new;
    let message = r#"{"message":"Resource protected\u001b[2J by SSO"}"#;
    let token = Some("t0ken");
    for (answer, token, says) in [
        (answer(404), None, "GitHub has no public release o/r@v1.0.0 (404 Not Found). For a private repository, set GITHUB_TOKEN"),
        (answer(404), token, "GitHub has no release o/r@v1.0.0 that this GITHUB_TOKEN can read"),
        (answer(401), token, "GitHub refused the GITHUB_TOKEN (401"),
        (answer(429), None, "GitHub's rate limit stopped the request for the release o/r@v1.0.0 (429 Too Many Requests). Try again later, or set GITHUB_TOKEN"),
        (
            answer(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("x-ratelimit-reset", &*reset),
            None,
            "(403 Forbidden). Try again in 2 min, or set GITHUB_TOKEN",
        ),
        (answer(403).insert_header("retry-after", "30"), token, "Try again in 1 min"),
        (
            answer(403).insert_header("x-ratelimit-remaining", "9").set_body_string(message),
            token,
            "(403 Forbidden): \"Resource protected\\u{1b}[2J by SSO\"",
        ),
        (answer(500), None, "GitHub refused the request for the release o/r@v1.0.0 (500 Internal Server Error)"),
        (answer(301), None, "the repository o/r has moved"),
        (answer(200).set_body_string("{}"), None, "reading GitHub's description of the release: missing field"),
        (
            answer(200).set_body_string(r#"{"tag_name":"v2\n","assets":[]}"#),
            None,
            "answered with the release \"v2\\n\", not v1.0.0",
        ),
    ] {
        let fake = Fake::new();
        fake.on_api(RELEASE, answer);
        let var = |key: &str| token.filter(|_| key == "GITHUB_TOKEN").map(Into::into);
        let err = refused(fetch_from(&fake.server(), &request("tool", None, hash()), var));
        assert!(err.contains(says), "{says}: {err}");
        assert!(!err.contains("t0ken"), "{err}");
    }
}

// It never gets the token, so its refusal must not blame one, or ask for one.
#[test]
fn a_refusal_of_the_file_server_does_not_blame_the_token() {
    let tool = request("tool", None, sha256(PROGRAM));
    for token in [None, Some("t0ken")] {
        for (status, says) in [
            (401, "(401 Unauthorized)"),
            (404, "(404 Not Found)"),
            (429, "(429 Too Many Requests). Try again later"),
        ] {
            let fake = Fake::new();
            fake.release(&serde_json::json!({
                "tag_name": "v1.0.0",
                "assets": [{ "id": 7, "name": "tool", "size": 1 }],
            }));
            fake.redirect(&format!("{}{STORED}", fake.files.uri()));
            fake.stored(ResponseTemplate::new(status));
            let var = |key: &str| token.filter(|_| key == "GITHUB_TOKEN").map(Into::into);
            let err = refused(fetch_from(&fake.server(), &tool, var));
            assert!(err.ends_with(says), "{err}");
            assert!(err.contains("the release file \"tool\""), "{err}");
            assert!(!err.contains("GITHUB_TOKEN"), "{err}");
        }
    }
}

#[test]
fn a_download_is_sent_on_only_once_and_only_to_the_hosts_of_github() {
    for (url, ok) in [
        ("https://release-assets.githubusercontent.com/x?sig=1", true),
        ("https://objects.githubusercontent.com/x", true),
        ("http://release-assets.githubusercontent.com/x", false),
        ("https://release-assets.githubusercontent.com:8443/x", false),
        ("https://u@release-assets.githubusercontent.com/x", false),
        ("https://githubusercontent.com.evil.example/x", false),
        ("https://evilgithubusercontent.com/x", false),
        ("https://127.0.0.1/x", false),
        ("file:///etc/passwd", false),
    ] {
        assert_eq!(is_asset_host(&Url::parse(url).unwrap()), ok, "{url}");
    }
    let tool = request("tool", None, sha256(PROGRAM));
    let fake = Fake::serving("tool", PROGRAM);
    let strict = Server {
        may_follow: is_asset_host,
        ..fake.server()
    };
    let err = refused(fetch_from(&strict, &tool, |_| None));
    assert!(
        err.contains(&format!(
            "sent the release file \"tool\" on to \"{}\", which is not an https address",
            fake.files.uri()
        )),
        "{err}"
    );
    assert!(!err.contains("secret"), "{err}");
    assert!(sent(&fake.files).is_empty());

    let release = serde_json::json!({
        "tag_name": "v1.0.0",
        "assets": [{ "id": 7, "name": "tool", "size": 1 }],
    });
    let again = Fake::new();
    again.release(&release);
    again.redirect(&format!("{}{STORED}", again.files.uri()));
    again.stored(ResponseTemplate::new(302).insert_header("location", "/other"));
    let err = again.refusal(&tool);
    assert!(err.contains("sent it on again"), "{err}");
    let nowhere = Fake::new();
    nowhere.release(&release);
    nowhere.on_api(FILE, ResponseTemplate::new(302));
    let err = nowhere.refusal(&tool);
    assert!(err.contains("on to no readable address"), "{err}");
    // The API may also answer with the file itself.
    let direct = Fake::new();
    direct.release(&release);
    direct.on_api(FILE, ResponseTemplate::new(200).set_body_bytes(PROGRAM));
    assert!(direct.fetch(&tool).is_ok());
    // A failed connection does not print the signed address.
    let gone = Fake::new();
    gone.release(&release);
    gone.redirect("http://127.0.0.1:1/x?sig=secret");
    let err = gone.refusal(&tool);
    assert!(err.starts_with("connecting to 127.0.0.1: "), "{err}");
    assert!(!err.contains("secret"), "{err}");
}

#[test]
fn a_download_stops_at_its_limits() {
    let tar = gzip(&tar_of(&[("tool", EntryType::Regular, PROGRAM)]));
    let fake = Fake::serving("t.tgz", &tar);
    let request = request("t.tgz", None, sha256(&tar));
    let limited = |change: fn(&mut Server)| {
        let mut server = fake.server();
        change(&mut server);
        refused(fetch_from(&server, &request, |_| None))
    };
    let err = limited(|s| s.asset_max = 20);
    assert_eq!(
        err,
        "the release file \"t.tgz\" is larger than the limit of 20 B"
    );
    // The size in the JSON was enough to refuse it.
    assert_eq!(sent(&fake.api).len(), 1);
    let err = limited(|s| s.release_max = 20);
    assert_eq!(
        err,
        "GitHub's description of the release is larger than the limit of 20 B"
    );
    let err = limited(|s| s.unpacked_max = 1000);
    assert!(
        err.contains("it unpacks to more than the limit of 1.0 KB"),
        "{err}"
    );

    // A size that the JSON plays down is caught on the way.
    let lying = Fake::new();
    lying.release(&serde_json::json!({
        "tag_name": "v1.0.0",
        "assets": [{ "id": 7, "name": "t.tgz", "size": 1 }],
    }));
    lying.on_api(FILE, ResponseTemplate::new(200).set_body_bytes(&*tar));
    let server = Server {
        asset_max: 20,
        ..lying.server()
    };
    let err = refused(fetch_from(&server, &request, |_| None));
    assert!(err.contains("is larger than the limit of 20 B"), "{err}");

    // An error's answer is read up to a limit, and its message is left out past that.
    for (pad, says) in [
        (0, "(403 Forbidden): \"no\""),
        (64 << 10, "(403 Forbidden)"),
    ] {
        let fake = Fake::new();
        let body = serde_json::json!({ "message": "no", "pad": "x".repeat(pad) });
        fake.on_api(RELEASE, ResponseTemplate::new(403).set_body_json(body));
        let err = fake.refusal(&request);
        assert!(err.ends_with(says), "{err}");
    }

    let slow = Fake::new();
    slow.on_api(
        RELEASE,
        ResponseTemplate::new(200).set_delay(Duration::from_mins(1)),
    );
    let server = Server {
        limit: Duration::from_secs(1),
        ..slow.server()
    };
    let started = Instant::now();
    let err = refused(fetch_from(&server, &request, |_| None));
    assert!(err.contains("took longer than 1 second"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(30));

    let real = Server::github();
    assert_eq!(real.api.as_str(), "https://api.github.com/");
    let shown =
        [real.release_max, real.asset_max, real.unpacked_max].map(crate::report::human_size);
    assert_eq!(shown, ["16.0 MB", "500.0 MB", "2.0 GB"]);
    assert_eq!(real.limit, Duration::from_mins(30));
}

#[test]
fn a_token_of_another_server_is_kept_back() {
    let with = |set: &'static [(&str, &str)]| {
        token(move |key| {
            set.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        })
    };
    let (none, warnings) = with(&[("GITHUB_TOKEN", " ")]).unwrap();
    assert!(none.is_none() && warnings.is_empty());
    let (sent, warnings) = with(&[
        ("GITHUB_TOKEN", "t0ken"),
        ("GITHUB_SERVER_URL", "https://GitHub.com/"),
        ("GITHUB_API_URL", "https://api.github.com"),
    ])
    .unwrap();
    let sent = sent.unwrap();
    assert_eq!(warnings, [""; 0]);
    assert_eq!(sent, "Bearer t0ken");
    assert!(!format!("{sent:?}").contains("t0ken"));
    for (set, key) in [
        (
            &[
                ("GITHUB_TOKEN", "t0ken"),
                ("GITHUB_SERVER_URL", "https://ghe.example"),
            ][..],
            "GITHUB_SERVER_URL",
        ),
        (
            &[
                ("GITHUB_TOKEN", "t0ken"),
                ("GITHUB_API_URL", "https://ghe.example/api/v3"),
            ][..],
            "GITHUB_API_URL",
        ),
    ] {
        let (sent, warnings) = with(set).unwrap();
        assert!(sent.is_none());
        assert!(
            warnings.len() == 1
                && warnings[0].contains("GITHUB_TOKEN was not used")
                && warnings[0].contains(key),
            "{warnings:?}"
        );
    }
    let err = refused(with(&[("GITHUB_TOKEN", "t0\nken")]));
    assert_eq!(err, "GITHUB_TOKEN holds a character that no token has");
}

// The child fetches with `TMPDIR` set to a directory of the parent, which then looks for leftovers.
#[test]
fn a_failed_fetch_leaves_no_file_behind() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_LEFTOVERS";
    if std::env::var_os(CHILD).is_some() {
        let tar = gzip(&tar_of(&[("tool", EntryType::Regular, b"text")]));
        let fake = Fake::serving("t.tgz", &tar);
        fake.refusal(&request("t.tgz", None, sha256(b"other")));
        fake.refusal(&request("t.tgz", None, sha256(&tar)));
        fake.refusal(&request("t.tgz", Some("no"), sha256(&tar)));
        // The instrument sees a file: a fetched program is there until it is dropped.
        let good = Fake::serving("tool", PROGRAM);
        let fetched = good.fetch(&request("tool", None, sha256(PROGRAM))).unwrap();
        assert_eq!(std::fs::read_dir(std::env::temp_dir()).unwrap().count(), 1);
        drop(fetched);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    crate::test_support::rerun(
        "fetch::github::tests::a_failed_fetch_leaves_no_file_behind",
        [
            (CHILD, std::ffi::OsStr::new("1")),
            ("TMPDIR", tmp.path().as_os_str()),
        ],
    )
    .unwrap();
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[test]
fn a_fetched_program_is_packed_at_its_fixed_path() {
    let id = Path::new("/usr/bin/id");
    let id = required!(id.exists().then_some(id), "no /usr/bin/id");
    let body = std::fs::read(id).unwrap();
    let tar = gzip(&tar_of(&[("x/my-id", EntryType::Regular, &body)]));
    let fake = Fake::serving("id.tar.gz", &tar);
    let fetched = fake
        .fetch(&request("id.tar.gz", None, sha256(&tar)))
        .unwrap();
    let mut opts = crate::pack::PackOptions::default();
    opts.apply_fetched(&fetched);
    let out = tempfile::tempdir().unwrap();
    let sink = crate::pack::Sink::Rootfs(out.path().join("rootfs"));
    let report = crate::pack::pack(&fetched.binary, &opts, sink).unwrap();
    assert_eq!(report.entrypoint, "/usr/local/bin/my-id");
    let staged = out.path().join("rootfs/usr/local/bin/my-id");
    assert_eq!(std::fs::read(staged).unwrap(), body);
    assert_eq!(fetched.source.size, body.len() as u64);
    assert_eq!(report.source, Some(fetched.source.report.clone()));
    assert!(report.timings.fetch_ms.is_some());
}

// The child fetches with `TMPDIR` set to a directory of the parent, whose `lib` holds a library that
// `$ORIGIN/../lib` leads to from the directory of the program.
#[test]
fn a_release_program_takes_no_library_from_the_temporary_directory() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_PLANTED";
    let Some(program) = std::env::var_os(CHILD) else {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).to_str().unwrap().to_owned();
        std::fs::create_dir(at("lib")).unwrap();
        std::fs::write(at("foo.c"), "int foo(void) { return 0; }").unwrap();
        let main = "int foo(void); int main(void) { return foo(); }";
        std::fs::write(at("main.c"), main).unwrap();
        let cc = |args: &[&str]| std::process::Command::new("cc").args(args).output();
        let lib = at("lib/libfoo.so");
        let built = cc(&[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libfoo.so",
            &at("foo.c"),
            "-o",
            &lib,
        ]);
        let built = required!(built.ok(), "no C compiler");
        assert!(built.status.success(), "{built:?}");
        let rpath = "-Wl,-rpath,$ORIGIN:$ORIGIN/../lib";
        let built = cc(&[&at("main.c"), &lib, rpath, "-o", &at("tool")]).unwrap();
        assert!(built.status.success(), "{built:?}");
        crate::test_support::rerun(
            "fetch::github::tests::a_release_program_takes_no_library_from_the_temporary_directory",
            [(CHILD, at("tool")), ("TMPDIR", at(""))],
        )
        .unwrap();
        return;
    };
    let body = std::fs::read(program).unwrap();
    let fake = Fake::serving("tool", &body);
    let fetched = fake.fetch(&request("tool", None, sha256(&body))).unwrap();
    let temp = std::env::temp_dir();
    let dir = fetched.binary.parent().unwrap();
    assert!(dir.join("../lib/libfoo.so").is_file(), "{dir:?}");
    let out = tempfile::tempdir().unwrap();
    let mut opts = crate::pack::PackOptions::default();
    let mut pack = |fetched: Option<&Fetched>, name: &str| {
        if let Some(fetched) = fetched {
            opts.apply_fetched(fetched);
        }
        let sink = crate::pack::Sink::Rootfs(out.path().join(name));
        crate::pack::pack(&dir.join("tool"), &opts, sink)
    };
    // By its path it finds the planted library, so the plant works.
    pack(None, "by-path").unwrap();
    for name in ["beside", "in the directory"] {
        let err = format!("{:#}", pack(Some(&fetched), name).unwrap_err());
        assert_eq!(
            err, "cannot pack: unresolved dependencies: \"libfoo.so\"",
            "{name}"
        );
        std::fs::copy(temp.join("lib/libfoo.so"), dir.join("libfoo.so")).unwrap();
    }
}

const IDENTITY: &str = "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1.0.0";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const BUNDLE_NAME: &str = "tool.sigstore.json";

// A bundle with the shape that cosign 3 writes.
fn bundle() -> serde_json::Value {
    serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "certificate": { "rawBytes": "AA==" } },
        "messageSignature": { "signature": "AA==" },
    })
}

fn bundle_from(repository: &str) -> String {
    let mut bundle = bundle();
    bundle["messageSignature"]["signature"] = repository.into();
    bundle.to_string()
}

fn signed_options() -> Options {
    Options {
        asset: Some("tool".into()),
        sha256: Some(sha256(PROGRAM)),
        certificate_identity: Some(IDENTITY.into()),
        certificate_oidc_issuer: Some(ISSUER.into()),
        bundle: Some(BUNDLE_NAME.into()),
        ..Options::default()
    }
}

fn signed_request() -> Request {
    Request::new("o/r@v1.0.0", signed_options(), NamedIn::CommandLine).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)] // one table
fn a_signature_check_needs_one_signer_an_issuer_and_a_bundle() {
    let some = |value: &str| Some(value.to_string());
    let full = signed_options();
    let pattern = |pattern: &str| Options {
        certificate_identity: None,
        certificate_identity_regexp: some(pattern),
        ..signed_options()
    };
    let named = |repository: &str| Options {
        certificate_github_workflow_repository: some(repository),
        ..signed_options()
    };
    for (options, says) in [
        (
            Options {
                certificate_identity: None,
                ..full.clone()
            },
            "or a pattern for it with --asset-certificate-identity-regexp. Pass \
             --asset-certificate-identity",
        ),
        (
            Options {
                certificate_oidc_issuer: None,
                ..full.clone()
            },
            "Pass --asset-certificate-oidc-issuer",
        ),
        (
            Options {
                bundle: None,
                ..full.clone()
            },
            "Pass --asset-bundle",
        ),
        (
            Options {
                certificate_identity_regexp: some("^a"),
                ..full.clone()
            },
            "both name the signer. Keep one of them",
        ),
        (
            Options {
                certificate_identity: some(""),
                ..full.clone()
            },
            "is empty",
        ),
        (
            Options {
                certificate_oidc_issuer: some(""),
                ..full.clone()
            },
            "is empty",
        ),
        (
            Options {
                bundle: some("../b\n"),
                ..full.clone()
            },
            "takes the plain name of a release file, not \"../b\\n\"",
        ),
        (
            Options {
                sha256: None,
                ..full.clone()
            },
            "a GitHub source needs the SHA-256 of the release file. Pass --sha256 <HEX>",
        ),
        (named("o"), "as OWNER/REPO, such as cli/cli, not \"o\""),
        (named(""), "as OWNER/REPO, such as cli/cli, not \"\""),
        (named("o/r/x"), "not \"o/r/x\""),
        (named("o/r\n"), "not \"o/r\\n\""),
        (named("https://github.com/o/r"), "as OWNER/REPO"),
        (
            Options {
                certificate_github_workflow_repository: some("o/r"),
                ..Options::default()
            },
            "the check of the release file's signature also needs the signer's identity",
        ),
        (
            pattern("https://github"),
            "for example: --asset-certificate-identity-regexp '^https://github'",
        ),
        (pattern(""), "is empty"),
        (pattern("^a)|(b"), "is not a valid regular expression"),
        (
            pattern("^(a"),
            "does not take the pattern ^(a: unclosed group",
        ),
        (pattern("^[a"), "does not take the pattern ^[a: "),
        (pattern("^(?!a)"), "look-around"),
        (pattern("^a\\"), "does not take the pattern"),
        (pattern("^\n["), "does not take the pattern ^\\n[: "),
    ] {
        for named_in in [NamedIn::CommandLine, NamedIn::Config] {
            let err = Request::new("o/r@v1", options.clone(), named_in).unwrap_err();
            assert!(err.contains(says), "{options:?}: {err}");
            assert!(!err.chars().any(crate::display::breaks_a_line), "{err:?}");
        }
        let err = Request::new("o/r@v1", options.clone(), NamedIn::CommandLine).unwrap_err();
        assert!(err.contains(says) && !err.contains("[fetch]"), "{err}");
    }
    let err = Request::new(
        "o/r@v1",
        Options {
            bundle: None,
            ..full.clone()
        },
        NamedIn::Config,
    );
    assert!(err
        .unwrap_err()
        .ends_with("Pass --asset-bundle, or set `asset-bundle` in [fetch]"));
    for good in [
        r"^https://github\.com/o/r/\.github/workflows/[^/]+@refs/tags/v\d+$",
        "^a|b",
    ] {
        Request::new("o/r@v1", pattern(good), NamedIn::CommandLine).unwrap();
    }

    // A flag of either form replaces the key of the other, and each other flag its own key.
    let flag = Options {
        certificate_identity_regexp: some("^a"),
        ..Options::default()
    };
    let both = flag.or(full.clone());
    assert_eq!(both, pattern("^a"));
    let flags = Options {
        certificate_identity: some("me"),
        certificate_oidc_issuer: some("i"),
        bundle: some("b"),
        ..Options::default()
    };
    let both = flags.or(pattern("^a"));
    assert_eq!(both.certificate_identity_regexp, None);
    assert_eq!(both.certificate_identity.as_deref(), Some("me"));
    assert_eq!(both.certificate_oidc_issuer.as_deref(), Some("i"));
    assert_eq!(both.bundle.as_deref(), Some("b"));
    assert_eq!(Options::default().or(full.clone()), full);
    // As the issuer, the repository stays with another identity, and its flag replaces its key.
    let flag = |repository: Option<&str>| Options {
        certificate_github_workflow_repository: repository.and_then(some),
        certificate_identity: some("me"),
        ..Options::default()
    };
    for (repository, want) in [(None, "a/b"), (Some("c/d"), "c/d")] {
        let both = flag(repository).or(named("a/b"));
        let got = both.certificate_github_workflow_repository;
        assert_eq!(got.as_deref(), Some(want));
    }

    // A plain file on the command line has no member. An archive keeps the key, and a flag counts.
    let base = Options {
        asset: some("a.tgz"),
        member: some("bin/a"),
        ..Options::default()
    };
    for (asset, member, want) in [
        ("tool", None, None),
        ("b.tar.gz", None, Some("bin/a")),
        ("tool", Some("bin/b"), Some("bin/b")),
    ] {
        let flags = Options {
            asset: some(asset),
            member: member.and_then(some),
            ..Options::default()
        };
        assert_eq!(flags.or(base.clone()).member.as_deref(), want, "{asset}");
    }
}

#[test]
fn only_a_bundle_with_a_signature_of_a_file_is_read() {
    require_file_signature(bundle().to_string().as_bytes()).unwrap();
    let with = |key: &str, value: serde_json::Value| {
        let mut bundle = bundle();
        bundle[key] = value;
        bundle.to_string()
    };
    let attestation = "it holds an attestation, not a signature of the file";
    let other = "it is not a Sigstore bundle with a signature of a file";
    let older = r#"{"base64Signature":"AA==","cert":"AA==","rekorBundle":{}}"#;
    for (json, says) in [
        (with("dsseEnvelope", serde_json::json!({})), attestation),
        (with("dsse_envelope", serde_json::json!({})), attestation),
        (older.to_string(), other),
        // Go reads this as `cert`.
        (with("CERT", "AA==".into()), other),
        (with("messageSignature", serde_json::Value::Null), other),
        ("{}".into(), other),
        ("[]".into(), "it is not a cosign bundle"),
        ("\u{1b}[2J".into(), "it is not a cosign bundle"),
        (String::new(), "it is not a cosign bundle"),
    ] {
        let err = require_file_signature(json.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(err.starts_with(says), "{json}: {err}");
    }
}

// A cosign that logs its arguments and the variables that it gets, and keeps the two files. Its
// check is a comparison with what is in `$SIGNED`, in the place of the signature. The signature stands
// for the repository of the workflow run, or for a cosign that is slow or old.
const FAKE_COSIGN: &str = r#"#!/bin/sh
echo "$*" >> "$ASKED"
[ "$1" = verify-blob ] || exit "${VERSION_EXIT:-0}"
# sh can drop a variable with a dash in its name, so not `env`.
tr '\0' '\n' < /proc/$$/environ | grep '^COSIGN' >> "$ASKED"
[ -f "$SIGNED" ] || exit 9
cp "$3" "$ASKED.bundle"
file=$8 repository=
[ "$8" = --certificate-github-workflow-repository ] && repository=$9 file=${10}
grep -q '"signature":"slow"' "$3" && sleep 20
grep -q '"signature":"nap"' "$3" && sleep 3
[ -n "$repository" ] && grep -q '"signature":"old"' "$3" && { echo 'unknown flag
see help' >&2; exit 1; }
cmp -s "$file" "$SIGNED" || { echo 'Error: failed to verify signature' >&2; exit 1; }
[ "$5" = "$IDENTITY" ] || { echo 'Error: no matching CertificateIdentity found' >&2; exit 1; }
[ "$7" = "$ISSUER" ] || [ "$7" = https://accounts.google.com ] ||
  { echo 'Error: no matching issuer' >&2; exit 1; }
[ -z "$repository" ] || grep -q "\"signature\":\"$repository\"" "$3" ||
  { echo "Error: expected GithubWorkflowRepository to be $repository" >&2; exit 1; }
echo 'Verified OK' >&2
"#;

// The release `v1.0.0` with a program and the bundle for it.
fn signed_release(program: &[u8], bundle: &str) -> Fake {
    let fake = Fake::serving("tool", program);
    block_on(fake.api.reset());
    fake.release(&serde_json::json!({
        "tag_name": "v1.0.0",
        "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
        "assets": [
            { "id": 7, "name": "tool", "size": program.len() },
            { "id": 8, "name": BUNDLE_NAME, "size": bundle.len() },
        ],
    }));
    fake.redirect(&format!("{}{STORED}?sig=secret", fake.files.uri()));
    fake.on_api(
        "/repos/o/r/releases/assets/8",
        ResponseTemplate::new(200).set_body_string(bundle),
    );
    fake
}

// The child has the fake cosign first in its `PATH`, and a `TMPDIR` of its own.
#[test]
#[allow(clippy::too_many_lines)] // one child process for every case
fn cosign_checks_the_signer_of_the_file() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_SIGNER";
    if std::env::var_os(CHILD).is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).into_os_string();
        std::fs::create_dir(at("bin")).unwrap();
        std::fs::create_dir(at("tmp")).unwrap();
        crate::test_support::write_program(Path::new(&at("bin/cosign")), FAKE_COSIGN);
        std::fs::write(at("signed"), PROGRAM).unwrap();
        let mut path = at("bin");
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        crate::test_support::rerun(
            "fetch::github::tests::cosign_checks_the_signer_of_the_file",
            [
                (CHILD, "1".into()),
                ("PATH", path),
                ("TMPDIR", at("tmp")),
                ("ASKED", at("asked")),
                ("SIGNED", at("signed")),
                ("IDENTITY", IDENTITY.into()),
                ("ISSUER", ISSUER.into()),
                ("COSIGN_KEY", "k".into()),
                ("COSIGN_SK", "true".into()),
                ("COSIGN_CERTIFICATE", "c".into()),
                ("COSIGN_SIGNATURE", "s".into()),
                ("COSIGN_CERTIFICATE_IDENTITY", "i".into()),
                ("COSIGN_CERTIFICATE_IDENTITY_REGEXP", ".*".into()),
                ("COSIGN_CERTIFICATE-IDENTITY-REGEXP", ".*".into()),
                ("COSIGN_CERTIFICATE_OIDC_ISSUER_REGEXP", ".*".into()),
                ("COSIGN_NEW_BUNDLE_FORMAT", "false".into()),
                ("COSIGN_TRUSTED_ROOT", "mine".into()),
            ],
        )
        .unwrap();
        return;
    }
    let temp = std::env::temp_dir();
    let asked = std::env::var("ASKED").unwrap();
    let log = || {
        let text = std::fs::read_to_string(&asked).unwrap_or_default();
        let _ = std::fs::remove_file(&asked);
        text
    };
    let empty = || std::fs::read_dir(&temp).unwrap().count() == 0;

    let json = bundle_from("o/r");
    let fake = signed_release(PROGRAM, &json);
    let fetched = fake.fetch(&signed_request()).unwrap();
    assert_eq!(std::fs::read(&fetched.binary).unwrap(), PROGRAM);
    assert_eq!(fetched.warnings, [""; 0]);
    let report = &fetched.source.report;
    assert_eq!(report.verified, ["user-sha256", "cosign-identity"]);
    assert_eq!(
        serde_json::to_value(&report.signer).unwrap(),
        serde_json::json!({
            "identity": IDENTITY,
            "identity_is_regexp": false,
            "issuer": ISSUER,
            "github_workflow_repository": "o/r",
        })
    );
    // Only the program is left, not the copies for cosign.
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 1);
    drop(fetched);
    let said = log();
    let lines: Vec<&str> = said.lines().collect();
    let [version, check, root] = lines[..] else {
        panic!("{said}")
    };
    assert_eq!(version, "version");
    let words: Vec<&str> = check.split(' ').collect();
    assert_eq!(words[..2], ["verify-blob", "--bundle"]);
    let ours = temp.join("scratchsmith-signature-");
    for (path, name) in [(words[2], "/bundle.json"), (words[9], "/file")] {
        assert!(path.starts_with(ours.to_str().unwrap()), "{path}");
        assert!(path.ends_with(name), "{path}");
    }
    assert_eq!(
        words[3..9],
        [
            "--certificate-identity",
            IDENTITY,
            "--certificate-oidc-issuer",
            ISSUER,
            "--certificate-github-workflow-repository",
            "o/r",
        ]
    );
    // The user's own roots stay, and nothing that replaces the check does.
    assert_eq!(root, "COSIGN_TRUSTED_ROOT=mine");
    assert_eq!(
        std::fs::read_to_string(format!("{asked}.bundle")).unwrap(),
        json
    );

    // The whole pattern is anchored, and the report has the user's own.
    let by_pattern = Options {
        certificate_identity: None,
        certificate_identity_regexp: Some("^a|b".into()),
        ..signed_options()
    };
    let by_pattern = Request::new("o/r@v1.0.0", by_pattern, NamedIn::Config).unwrap();
    let err = fake.refusal(&by_pattern);
    assert!(
        err.contains(&format!(
            "in \"tool.sigstore.json\" by ^a|b, issued by {ISSUER}: cosign"
        )),
        "{err}"
    );
    assert!(log().contains(" --certificate-identity-regexp ^(?:^a|b) "));

    let other = Request::new(
        "o/r@v1.0.0",
        Options {
            certificate_oidc_issuer: Some("https://other.example".into()),
            ..signed_options()
        },
        NamedIn::CommandLine,
    )
    .unwrap();
    let err = fake.refusal(&other);
    assert!(err.contains("no matching issuer"), "{err}");

    // Another file, with the hash that the user gave. Not an ELF program, so opening it would give
    // another error.
    let changed = Request {
        sha256: sha256(b"changed"),
        ..signed_request()
    };
    let err = signed_release(b"changed", &json).refusal(&changed);
    assert!(
        err.starts_with("the signature check of \"tool\" failed, so nothing was packed.")
            && err.ends_with("cosign failed: Error: failed to verify signature"),
        "{err}"
    );
    log();

    // A wrong hash comes first, and cosign does not see the file.
    let err = signed_release(b"changed", &json).refusal(&signed_request());
    assert!(err.contains("The file was not opened"), "{err}");
    assert_eq!(log(), "version\n");

    // Each of these fails before the download of the program.
    let mut attestation = bundle();
    attestation["dsseEnvelope"] = serde_json::json!({});
    let large = format!("{json}{}", " ".repeat(1_000_000));
    for (fake, says) in [
        (
            Fake::serving("tool", PROGRAM),
            "the release \"v1.0.0\" has no file \"tool.sigstore.json\". Its files: \"tool\"",
        ),
        (
            signed_release(PROGRAM, &attestation.to_string()),
            "reading the signature bundle \"tool.sigstore.json\": it holds an attestation",
        ),
        (
            signed_release(PROGRAM, &large),
            "the signature bundle \"tool.sigstore.json\" is larger than the limit of",
        ),
    ] {
        let err = fake.refusal(&signed_request());
        assert!(err.contains(says), "{err}");
        assert_eq!(log(), "version\n");
        assert_eq!(sent(&fake.files).len(), 0);
    }
    assert!(empty(), "a refusal left a file behind");
}

// Each child has the fake cosign first in its `PATH`, and one of the variables below.
#[test]
#[allow(clippy::too_many_lines)] // one child process for every case
fn cosign_checks_the_repository_of_the_signature() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_REPOSITORY";
    const NAME: &str = "fetch::github::tests::cosign_checks_the_repository_of_the_signature";
    let Some(case) = std::env::var_os(CHILD) else {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).into_os_string();
        std::fs::create_dir(at("bin")).unwrap();
        crate::test_support::write_program(Path::new(&at("bin/cosign")), FAKE_COSIGN);
        std::fs::write(at("signed"), PROGRAM).unwrap();
        let mut path = at("bin");
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        for (case, name, value) in [
            ("unset", "COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY", ""),
            (
                "set",
                "COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY",
                "x/y",
            ),
            (
                "set",
                "COSIGN_CERTIFICATE-GITHUB-WORKFLOW-REPOSITORY",
                "x/y",
            ),
        ] {
            let env = [
                (CHILD, case.into()),
                ("PATH", path.clone()),
                ("ASKED", at("asked")),
                ("SIGNED", at("signed")),
                ("IDENTITY", IDENTITY.into()),
                ("ISSUER", ISSUER.into()),
                (name, value.into()),
            ];
            let out = crate::test_support::rerun(NAME, env).unwrap();
            let said = String::from_utf8(out.stderr).unwrap();
            // The reason is there with `--verbose`, and a break in it cannot start a line.
            for reason in [
                "Error: expected GithubWorkflowRepository to be o/r",
                "see help",
            ] {
                let mut lines = said.lines().filter(|line| line.contains(reason));
                let why =
                    "verbose: the signature is not confirmed for the repository o/r: cosign failed:";
                assert_eq!(lines.clone().next().is_some(), case == "unset", "{said}");
                assert!(lines.all(|line| line.starts_with(why)), "{said}");
            }
        }
        return;
    };
    crate::verbose::set(true);
    let asked = std::env::var("ASKED").unwrap();
    // The repository that each check named.
    let runs = || {
        let text = std::fs::read_to_string(&asked).unwrap_or_default();
        let _ = std::fs::remove_file(&asked);
        let checks = text.lines().filter(|line| line.starts_with("verify-blob "));
        checks
            .map(|line| {
                let mut words = line.split(' ');
                words.find(|word| *word == "--certificate-github-workflow-repository");
                words.next().unwrap_or("none").to_string()
            })
            .collect::<Vec<_>>()
    };
    let from = |repository: &str| signed_release(PROGRAM, &bundle_from(repository));
    let reported = |fetched: &Fetched| {
        let signer = fetched.source.report.signer.as_ref().unwrap();
        signer.github_workflow_repository.clone()
    };
    let asks =
        |options: Options| Request::new("o/r@v1.0.0", options, NamedIn::CommandLine).unwrap();

    // cosign gets the user's own variable, so it has the last word.
    if case == "set" {
        let fetched = from("a/b").fetch(&signed_request()).unwrap();
        assert_eq!(fetched.warnings, [""; 0]);
        assert_eq!(reported(&fetched), None);
        // A shell passes on only the name that it could set itself.
        if std::env::var_os("COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY").is_some() {
            let said = std::fs::read_to_string(&asked).unwrap();
            assert!(said.contains("REPOSITORY=x/y"), "{said}");
        }
        assert_eq!(runs(), ["none"]);
        return;
    }

    // Another repository, none at all, and a cosign that does not know the option.
    for repository in ["a/b", "", "old"] {
        let fetched = from(repository).fetch(&signed_request()).unwrap();
        assert_eq!(
            fetched.warnings,
            [
                "cosign did not confirm that the signature of \"tool\" is from a workflow run of \
                 o/r, the repository of the release. This is deprecated, and 3.0 will refuse the \
                 file. If another repository signs it, name that one with \
                 --asset-certificate-github-workflow-repository"
            ]
        );
        let verified = &fetched.source.report.verified;
        assert_eq!(*verified, ["user-sha256", "cosign-identity"]);
        assert_eq!(reported(&fetched), None);
        assert_eq!(runs(), ["o/r", "none"], "{repository}");
    }

    let config = Request::new("o/r@v1.0.0", signed_options(), NamedIn::Config).unwrap();
    let fetched = from("a/b").fetch(&config).unwrap();
    let key = "-repository, or set `asset-certificate-github-workflow-repository` in [fetch]";
    assert!(fetched.warnings[0].ends_with(key), "{:?}", fetched.warnings);
    runs();

    // The failure is the one of the user's own check.
    let other = Options {
        certificate_identity: Some("me@example.com".into()),
        ..signed_options()
    };
    let err = from("a/b").refusal(&asks(other));
    assert_eq!(
        err,
        format!(
            "the signature check of \"tool\" failed, so nothing was packed. It needs a signature in \
             \"{BUNDLE_NAME}\" by me@example.com, issued by {ISSUER}: cosign failed: Error: no \
             matching CertificateIdentity found"
        )
    );
    assert_eq!(runs(), ["o/r", "none"]);

    // A certificate of another issuer names no repository.
    let google = Options {
        certificate_oidc_issuer: Some("https://accounts.google.com".into()),
        ..signed_options()
    };
    let fetched = from("").fetch(&asks(google)).unwrap();
    assert_eq!(fetched.warnings, [""; 0]);
    assert_eq!(reported(&fetched), None);
    assert_eq!(runs(), ["none"]);

    // The user's own repository takes the place of the source.
    let named = |repository: &str| {
        asks(Options {
            certificate_github_workflow_repository: Some(repository.into()),
            ..signed_options()
        })
    };
    let fetched = from("a/b").fetch(&named("a/b")).unwrap();
    assert_eq!(fetched.warnings, [""; 0]);
    assert_eq!(reported(&fetched).as_deref(), Some("a/b"));
    assert_eq!(runs(), ["a/b"]);
    let err = from("o/r").refusal(&named("a/b"));
    assert!(
        err.ends_with(
            ", from a workflow run of a/b: cosign failed: Error: expected \
             GithubWorkflowRepository to be a/b"
        ),
        "{err}"
    );
    assert_eq!(runs(), ["a/b"]);

    // GitHub ignores the case of the name, and the certificate has GitHub's spelling.
    let fake = from("o/r");
    let release = serde_json::json!({
        "tag_name": "v1.0.0",
        "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
        "assets": [
            { "id": 7, "name": "tool", "size": PROGRAM.len() },
            { "id": 8, "name": BUNDLE_NAME, "size": 9 },
        ],
    });
    let answer = ResponseTemplate::new;
    let to = format!("{}{STORED}", fake.files.uri());
    for (at, answer) in [
        (RELEASE, answer(200).set_body_json(release)),
        (FILE, answer(302).insert_header("location", &*to)),
        (
            "/repos/o/r/releases/assets/8",
            answer(200).set_body_string(bundle_from("o/r")),
        ),
    ] {
        fake.on_api(&at.replace("/o/r/", "/O/R/"), answer);
    }
    let loud = Request::new("O/R@v1.0.0", signed_options(), NamedIn::CommandLine).unwrap();
    let fetched = fake.fetch(&loud).unwrap();
    assert_eq!(fetched.warnings, [""; 0]);
    assert_eq!(reported(&fetched).as_deref(), Some("o/r"));
    assert_eq!(runs(), ["o/r"]);

    // A first run that takes the whole limit ends the check, and another leaves the second all of it.
    let within = |fake: &Fake, seconds| {
        let server = Server {
            check_limit: Duration::from_secs(seconds),
            ..fake.server()
        };
        fetch_from(&server, &signed_request(), |_| None)
    };
    let err = refused(within(&from("slow"), 1));
    assert!(err.contains("did not finish within 1 second"), "{err}");
    assert_eq!(runs(), ["o/r"]);
    let fetched = within(&from("nap"), 5).unwrap();
    assert_eq!(fetched.warnings.len(), 1);
    assert_eq!(runs(), ["o/r", "none"]);
}

fn attested_options() -> Options {
    Options {
        bundle: None,
        certificate_oidc_issuer: None,
        attestation: true,
        ..signed_options()
    }
}

fn attested_request() -> Request {
    Request::new("o/r@v1.0.0", attested_options(), NamedIn::CommandLine).unwrap()
}

#[test]
fn an_attestation_takes_the_place_of_a_bundle() {
    let check = attested_request().signature.unwrap();
    assert_eq!(check.by, By::Attestation);
    assert_eq!(check.signer.issuer, ISSUER);
    let own = Options {
        certificate_oidc_issuer: Some("https://i.example".into()),
        ..attested_options()
    };
    let own = Request::new("o/r@v1", own, NamedIn::CommandLine).unwrap();
    assert_eq!(own.signature.unwrap().signer.issuer, "https://i.example");

    let alone = Options {
        certificate_identity: None,
        ..attested_options()
    };
    let twice = Options {
        bundle: Some("b".into()),
        ..attested_options()
    };
    let neither = Options {
        bundle: None,
        ..signed_options()
    };
    let named = Options {
        certificate_github_workflow_repository: Some("o/r".into()),
        ..attested_options()
    };
    for (options, says) in [
        (
            named,
            "is for --asset-bundle. --asset-attestation always checks that the attestation is from \
             the repository of the source. Drop one of them",
        ),
        (
            alone,
            "the check of the release file's attestation also needs the signer's identity",
        ),
        (
            twice.clone(),
            "both name the proof of the signer. Keep one of them",
        ),
        (
            neither,
            "or --asset-attestation for the file's attestation on GitHub. Pass --asset-bundle",
        ),
    ] {
        for named_in in [NamedIn::CommandLine, NamedIn::Config] {
            let err = Request::new("o/r@v1", options.clone(), named_in).unwrap_err();
            assert!(err.contains(says), "{err}");
            assert_eq!(err.contains("[fetch]"), named_in == NamedIn::Config);
        }
    }

    // Each of the two flags replaces the key of the other.
    let flag = Options {
        attestation: true,
        ..Options::default()
    };
    assert!(!flag.is_empty());
    // The repository is for a bundle only, so it goes too.
    let both = flag.or(Options {
        certificate_github_workflow_repository: Some("a/b".into()),
        ..signed_options()
    });
    assert!(both.attestation && both.bundle.is_none());
    assert_eq!(both.certificate_github_workflow_repository, None);
    let flag = Options {
        bundle: Some("b".into()),
        ..Options::default()
    };
    let both = flag.or(attested_options());
    assert!(!both.attestation && both.bundle.as_deref() == Some("b"));
    assert!(Options::default().or(attested_options()).attestation);
}

const PROVENANCE: &str = "https://slsa.dev/provenance/v1";

// A bundle in the form of GitHub's, with what each test changes. `sig` stands for the repository of
// the workflow run, which the fake cosign compares.
fn attestation(predicate_type: &str, sig: &str) -> serde_json::Value {
    use base64::Engine as _;
    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": predicate_type,
    });
    let engine = base64::engine::general_purpose::STANDARD;
    serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "tlogEntries": [{ "logIndex": "1" }] },
        "dsseEnvelope": {
            "payload": engine.encode(statement.to_string()),
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{ "sig": sig }],
        },
    })
}

fn packed(text: impl AsRef<[u8]>) -> Vec<u8> {
    snap::raw::Encoder::new()
        .compress_vec(text.as_ref())
        .unwrap()
}

#[test]
fn only_a_logged_build_provenance_is_read() {
    let good = attestation(PROVENANCE, "o/r");
    let read = provenance_bundle(&packed(good.to_string())).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&read).unwrap(),
        good
    );
    let with = |at: &str, value: serde_json::Value| {
        let mut bundle = good.clone();
        let (parent, key) = at.rsplit_once('/').unwrap();
        bundle.pointer_mut(parent).unwrap()[key] = value;
        packed(bundle.to_string())
    };
    // cosign gets only the value that was checked.
    let twice = good
        .to_string()
        .replacen('{', "{\"dsseEnvelope\":{\"payload\":\"first\"},", 1);
    let read = provenance_bundle(&packed(twice)).unwrap();
    assert!(!String::from_utf8(read).unwrap().contains("first"));
    let other = "it is not a Sigstore bundle with an in-toto attestation";
    let private = "it has no entry in the public transparency log. GitHub makes none for a \
                   repository that is private when the file is built, and scratchsmith does not \
                   support that";
    let sbom = attestation("https://spdx.dev/Document\n", "o/r").to_string();
    // A statement that is no good JSON in a field that is not read: no UTF-8, and half a character.
    let statement = |kind: &[u8]| {
        use base64::Engine as _;
        let end = format!("\",\"predicateType\":\"{PROVENANCE}\"}}");
        let text = [b"{\"_type\":\"", kind, end.as_bytes()].concat();
        base64::engine::general_purpose::STANDARD.encode(text)
    };
    let payload = |kind: &[u8]| with("/dsseEnvelope/payload", statement(kind).into());
    assert!(provenance_bundle(&payload(b"x")).is_ok());
    for (packed, says) in [
        (payload(b"\xd1"), other),
        (payload(b"\\ud800"), other),
        (
            packed(sbom),
            "it is no build provenance (https://slsa.dev/provenance/v1), but \
             \"https://spdx.dev/Document\\n\"",
        ),
        (
            with("/verificationMaterial/tlogEntries", serde_json::json!([])),
            private,
        ),
        (
            with("/verificationMaterial", serde_json::json!({})),
            private,
        ),
        (with("/messageSignature", serde_json::json!({})), other),
        (with("/dsse_envelope", serde_json::json!({})), other),
        (
            with("/dsseEnvelope/payload_type", "application/x".into()),
            other,
        ),
        (
            with("/dsseEnvelope/payloadType", "application/x".into()),
            other,
        ),
        (with("/dsseEnvelope/payload", "*".into()), other),
        (with("/dsseEnvelope", serde_json::Value::Null), other),
        (packed(bundle().to_string()), other),
        (packed("[]"), "it is not a Sigstore bundle, which is a JSON"),
        (b"{}".to_vec(), "it is not in the snappy format"),
        (Vec::new(), "it is not in the snappy format"),
        // A length of 1,000,001 and no data, so the size alone is refused.
        (
            vec![0xc1, 0x84, 0x3d],
            "it unpacks to more than the limit of 1 MB",
        ),
        // One byte less is only wrong.
        (vec![0xc0, 0x84, 0x3d], "it is not in the snappy format"),
    ] {
        let err = provenance_bundle(&packed).unwrap_err().to_string();
        assert!(err.starts_with(says), "{says}: {err}");
    }
}

#[test]
fn an_attestation_is_read_only_from_githubs_storage() {
    let list = |url: &str| {
        let entry = serde_json::json!({ "bundle_url": url, "bundle": null });
        serde_json::json!({ "attestations": [entry] }).to_string()
    };
    let good = "https://tmaproduction.blob.core.windows.net/attestations/1.json.sn?sig=s";
    let read = parse_attestations(list(good).as_bytes()).unwrap();
    assert_eq!(read[0].as_str(), good);
    assert_eq!(parse_attestations(b"{\"attestations\":[]}").unwrap(), []);
    let many =
        serde_json::json!({ "attestations": vec![serde_json::json!({ "bundle_url": good }); 31] });
    assert_eq!(
        parse_attestations(many.to_string().as_bytes())
            .unwrap()
            .len(),
        30
    );
    let host = "which is not an https address in blob.core.windows.net";
    for (json, says) in [
        (list("http://a.blob.core.windows.net/s3cret"), host),
        (list("https://a.blob.core.windows.net:8443/s3cret"), host),
        (list("https://u:s3cret@a.blob.core.windows.net/"), host),
        (list("https://blob.core.windows.net.example/s3cret"), host),
        (list("https://ablob.core.windows.net/s3cret"), host),
        (list("data:s3cret"), host),
        (list("/s3cret"), "GitHub named no readable address"),
        (
            "{\"attestations\":\"s3cret\"}".into(),
            "not a list of attestations",
        ),
        ("{}".into(), "not a list of attestations"),
    ] {
        let err = parse_attestations(json.as_bytes()).unwrap_err().to_string();
        assert!(err.contains(says), "{json}: {err}");
        assert!(!err.contains("s3cret"), "{err}");
    }
}

// As `FAKE_COSIGN`, for `verify-blob-attestation`.
const FAKE_ATTESTATION_COSIGN: &str = r#"#!/bin/sh
echo "$*" >> "$ASKED"
[ "$1" = verify-blob-attestation ] || exit 0
# sh can drop a variable with a dash in its name, so not `env`.
tr '\0' '\n' < /proc/$$/environ | grep '^COSIGN' >> "$ASKED"
grep -q '"sig":"nap"' "$3" && sleep 1
grep -q '"sig":"slow"' "$3" && sleep 5
[ "$5" = "$IDENTITY" ] || { echo 'Error: no matching CertificateIdentity found' >&2; exit 1; }
[ "$7" = "$ISSUER" ] || { echo 'Error: no matching issuer' >&2; exit 1; }
[ "$8" = --certificate-github-workflow-repository ] && grep -q "\"sig\":\"$9\"" "$3" ||
  { echo 'Error: expected GitHub Workflow Repository not found in certificate' >&2; exit 1; }
"#;

const ATTESTATIONS: &str = "/repos/o/r/attestations/sha256:";

// The release `v1.0.0` with a program, and its attestations in GitHub's storage.
fn attested_release(attestations: &[Vec<u8>]) -> Fake {
    let fake = Fake::serving("tool", PROGRAM);
    block_on(fake.api.reset());
    fake.release(&serde_json::json!({
        "tag_name": "v1.0.0",
        "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
        "assets": [{ "id": 7, "name": "tool", "size": PROGRAM.len() }],
    }));
    fake.redirect(&format!("{}{STORED}?sig=secret", fake.files.uri()));
    let mut list = Vec::new();
    for (i, body) in attestations.iter().enumerate() {
        let at = format!("/attestations/{i}");
        list.push(
            serde_json::json!({ "bundle_url": format!("{}{at}?sig=secret", fake.files.uri()) }),
        );
        let stored = Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()));
        block_on(stored.mount(&fake.files));
    }
    let list = serde_json::json!({ "attestations": list });
    fake.on_api(
        &format!("{ATTESTATIONS}{}", sha256(PROGRAM)),
        ResponseTemplate::new(200).set_body_json(list),
    );
    fake
}

// Whether the program itself was asked for.
fn downloaded(fake: &Fake) -> bool {
    sent(&fake.files).iter().any(|r| r.url.path() == STORED)
}

// The child has the fake cosign first in its `PATH`, and a `TMPDIR` of its own.
#[test]
#[allow(clippy::too_many_lines)] // one child process for every case
fn cosign_checks_the_attestation_of_the_file() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_ATTESTATION";
    if std::env::var_os(CHILD).is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name).into_os_string();
        std::fs::create_dir(at("bin")).unwrap();
        std::fs::create_dir(at("tmp")).unwrap();
        crate::test_support::write_program(Path::new(&at("bin/cosign")), FAKE_ATTESTATION_COSIGN);
        let mut path = at("bin");
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        crate::test_support::rerun(
            "fetch::github::tests::cosign_checks_the_attestation_of_the_file",
            [
                (CHILD, "1".into()),
                ("PATH", path),
                ("TMPDIR", at("tmp")),
                ("ASKED", at("asked")),
                ("IDENTITY", IDENTITY.into()),
                ("ISSUER", ISSUER.into()),
                // With `false`, cosign takes an attestation of another file.
                ("COSIGN_CHECK_CLAIMS", "false".into()),
                ("COSIGN_CHECK-CLAIMS", "false".into()),
                ("COSIGN_KEY", "k".into()),
                ("COSIGN_CERTIFICATE_IDENTITY_REGEXP", ".*".into()),
                ("COSIGN_NEW_BUNDLE_FORMAT", "false".into()),
                ("COSIGN_TRUSTED_ROOT", "mine".into()),
            ],
        )
        .unwrap();
        return;
    }
    let temp = std::env::temp_dir();
    let asked = std::env::var("ASKED").unwrap();
    let log = || {
        let text = std::fs::read_to_string(&asked).unwrap_or_default();
        let _ = std::fs::remove_file(&asked);
        text
    };
    let of = |sig: &str| packed(attestation(PROVENANCE, sig).to_string());

    // The newest has the right identity, but is from a run in another repository.
    let fake = attested_release(&[of("evil/r"), of("o/r"), of("evil/r")]);
    let var = |key: &str| (key == "GITHUB_TOKEN").then(|| "t0ken".to_string());
    let fetched = fetch_from(&fake.server(), &attested_request(), var).unwrap();
    assert_eq!(std::fs::read(&fetched.binary).unwrap(), PROGRAM);
    let report = &fetched.source.report;
    assert_eq!(report.verified, ["user-sha256", "github-attestation"]);
    assert_eq!(
        serde_json::to_value(&report.signer).unwrap(),
        serde_json::json!({
            "identity": IDENTITY,
            "identity_is_regexp": false,
            "issuer": ISSUER,
            "github_workflow_repository": "o/r",
        })
    );
    // Only the program is left.
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 1);
    drop(fetched);
    let said = log();
    let lines: Vec<&str> = said.lines().collect();
    let [version, first, root, second, _] = lines[..] else {
        panic!("{said}")
    };
    assert_eq!((version, first), ("version", second));
    let words: Vec<&str> = first.split(' ').collect();
    assert_eq!(words[..2], ["verify-blob-attestation", "--bundle"]);
    assert!(words[2].starts_with(temp.join("scratchsmith-signature-").to_str().unwrap()));
    assert_eq!(
        words[3..],
        [
            "--certificate-identity",
            IDENTITY,
            "--certificate-oidc-issuer",
            ISSUER,
            "--certificate-github-workflow-repository",
            "o/r",
            "--type",
            PROVENANCE,
            "--digest",
            &sha256(PROGRAM),
            "--digestAlg",
            "sha256",
        ]
    );
    // Nothing that weakens the check reaches cosign.
    assert_eq!(root, "COSIGN_TRUSTED_ROOT=mine");
    let requests = sent(&fake.api);
    let list = requests
        .iter()
        .find(|r| r.url.path().starts_with(ATTESTATIONS))
        .unwrap();
    assert_eq!(
        list.url.query(),
        Some("predicate_type=provenance&per_page=30")
    );
    assert_eq!(list.headers["x-github-api-version"], "2026-03-10");
    assert_eq!(list.headers["authorization"], "Bearer t0ken");
    let stored = sent(&fake.files);
    assert_eq!(stored.len(), 4);
    assert!(stored
        .iter()
        .all(|r| !r.headers.contains_key("authorization")));

    // None passes.
    let err = attested_release(&[of("evil/r"), of("evil/r")]).refusal(&attested_request());
    assert_eq!(
        err,
        format!(
            "the attestation check of \"tool\" failed, so nothing was packed. It needs a build \
             provenance attestation by {IDENTITY}, issued by {ISSUER}, from a workflow run of o/r. \
             The newest of 2 failed: cosign failed: Error: expected GitHub Workflow Repository not \
             found in certificate"
        )
    );
    let other = Options {
        certificate_identity: Some("https://github.com/o/r/other.yml@refs/heads/main".into()),
        ..attested_options()
    };
    let other = Request::new("o/r@v1.0.0", other, NamedIn::CommandLine).unwrap();
    let err = attested_release(&[of("o/r")]).refusal(&other);
    assert!(err.contains("no matching CertificateIdentity"), "{err}");

    // GitHub ignores the case of the name, and the certificate has GitHub's spelling.
    let fake = attested_release(&[of("o/r")]);
    let shout = |at: &str| at.replace("/o/r/", "/O/R/");
    let base = fake.files.uri();
    for (at, body) in [
        (
            shout(RELEASE),
            serde_json::json!({
                "tag_name": "v1.0.0",
                "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
                "assets": [{ "id": 7, "name": "tool", "size": PROGRAM.len() }],
            }),
        ),
        (
            shout(&format!("{ATTESTATIONS}{}", sha256(PROGRAM))),
            serde_json::json!({ "attestations": [{ "bundle_url": format!("{base}/attestations/0") }] }),
        ),
    ] {
        fake.on_api(&at, ResponseTemplate::new(200).set_body_json(body));
    }
    let to = format!("{base}{STORED}");
    fake.on_api(
        &shout(FILE),
        ResponseTemplate::new(302).insert_header("location", &*to),
    );
    let loud = Request::new("O/R@v1.0.0", attested_options(), NamedIn::CommandLine).unwrap();
    fake.fetch(&loud).unwrap();
    log();

    // Each of these fails before the download of the program.
    let sbom = packed(attestation("https://spdx.dev/Document", "o/r").to_string());
    let mut private = attestation(PROVENANCE, "o/r");
    private["verificationMaterial"] = serde_json::json!({});
    let private = packed(private.to_string());
    let digest = sha256(PROGRAM);
    let none = format!(
        "GitHub has no build provenance attestation of \"tool\" (sha256:{digest}) in o/r, so \
         nothing was packed. If the release has a signature file, use --asset-bundle"
    );
    for (attestations, says) in [
        (vec![], &*none),
        (
            vec![sbom, private.clone()],
            "no attestation of \"tool\" in o/r can be checked, so nothing was packed. The newest \
             cannot be used: it is no build provenance (https://slsa.dev/provenance/v1), but \
             \"https://spdx.dev/Document\"",
        ),
        (
            vec![private],
            "The newest cannot be used: it has no entry in the public transparency log. GitHub \
             makes none for a repository that is private when the file is built, and scratchsmith \
             does not support that",
        ),
        (
            vec![vec![0; 1_000_001]],
            "no attestation of \"tool\" in o/r can be checked, so nothing was packed. The newest \
             cannot be used: an attestation of \"tool\" is larger than the limit of 1.0 MB",
        ),
    ] {
        let fake = attested_release(&attestations);
        let err = fake.refusal(&attested_request());
        assert!(err.ends_with(says) || err.starts_with(says), "{err}");
        assert!(!downloaded(&fake), "{err}");
        assert_eq!(log(), "version\n");
    }
    // One that is too large, or that the server does not send, does not stop the others.
    let large = vec![0; 1_000_001];
    let fake = attested_release(&[large.clone(), of("o/r")]);
    fake.fetch(&attested_request()).unwrap();
    let unsent = |attestations: &[Vec<u8>]| {
        let fake = attested_release(attestations);
        let gone = Mock::given(path("/attestations/0")).respond_with(ResponseTemplate::new(503));
        block_on(gone.with_priority(1).mount(&fake.files));
        fake
    };
    unsent(&[vec![], of("o/r")])
        .fetch(&attested_request())
        .unwrap();
    log();
    // No other is good, and the error names the one that was not checked.
    let refused_by_server =
        "GitHub's file server refused the request for an attestation of \"tool\" (503 Service \
         Unavailable)";
    let fake = unsent(&[vec![]]);
    let err = fake.refusal(&attested_request());
    assert_eq!(
        err,
        format!(
            "no attestation of \"tool\" in o/r can be checked, so nothing was packed. The newest \
             cannot be used: {refused_by_server}"
        )
    );
    assert!(!downloaded(&fake));
    assert_eq!(log(), "version\n");
    let err = unsent(&[vec![], of("evil/r"), large]).refusal(&attested_request());
    let named = format!(
        "from a workflow run of o/r. 2 more cannot be used (the newest: \
         {refused_by_server}). The newest of 1 failed: cosign failed"
    );
    assert!(err.contains(&named), "{err}");
    log();

    // The other form of "none", and one that the token can be the reason for.
    let fake = Fake::new();
    let release = |url: Option<&str>| {
        fake.release(&serde_json::json!({
            "tag_name": "v1.0.0",
            "html_url": url,
            "assets": [{ "id": 7, "name": "tool", "size": PROGRAM.len() }],
        }));
    };
    release(Some("https://github.com/o/r/releases/tag/v1.0.0"));
    assert_eq!(fake.refusal(&attested_request()), none);
    let err = refused(fetch_from(&fake.server(), &attested_request(), var));
    assert!(
        err.contains("in o/r that this GITHUB_TOKEN can read, so"),
        "{err}"
    );
    for url in [
        None,
        Some("https://github.com/evil/r/releases/tag/v1.0.0"),
        Some("https://github.com/o/r"),
    ] {
        block_on(fake.api.reset());
        release(url);
        let err = fake.refusal(&attested_request());
        assert!(err.contains("does not say that it is in o/r"), "{err}");
    }
    // An address elsewhere, and a list that is too long.
    let fake = Fake::new();
    release_with_list(&fake, "https://evil.example/s3cret");
    let server = Server {
        may_read_bundle: attestation::is_bundle_host,
        ..fake.server()
    };
    let err = refused(fetch_from(&server, &attested_request(), |_| None));
    assert!(
        err.contains("GitHub named https://evil.example for"),
        "{err}"
    );
    let server = Server {
        bundle_max: 10,
        ..fake.server()
    };
    let err = refused(fetch_from(&server, &attested_request(), |_| None));
    assert!(
        err.contains("GitHub's list of the attestations of"),
        "{err}"
    );
    assert!(err.contains("is larger than the limit"), "{err}");
    log();

    // All runs of cosign share one limit, so the second one gets what the first one left.
    let fake = attested_release(&[of("nap"), of("slow"), of("o/r"), vec![0; 1_000_001]]);
    let server = Server {
        check_limit: Duration::from_secs(2),
        ..fake.server()
    };
    let err = refused(fetch_from(&server, &attested_request(), |_| None));
    let start =
        "the attestation check of \"tool\" took longer than 2 seconds in all, so nothing was \
         packed. 1 more cannot be used (the newest: an attestation of \"tool\" is \
         larger than the limit of 1.0 MB): cosign did not finish within ";
    assert!(err.starts_with(start), "{err}");
    assert!(!err.contains("within 2 seconds"), "{err}");

    assert_eq!(
        std::fs::read_dir(&temp).unwrap().count(),
        0,
        "a refusal left a file behind"
    );
}

// The release, with one attestation at `url` and more on a next page.
fn release_with_list(fake: &Fake, url: &str) {
    fake.release(&serde_json::json!({
        "tag_name": "v1.0.0",
        "html_url": "https://github.com/o/r/releases/tag/v1.0.0",
        "assets": [{ "id": 7, "name": "tool", "size": PROGRAM.len() }],
    }));
    let next = "<https://api.github.com/repositories/1/attestations?after=2>; rel=\"next\"";
    fake.on_api(
        &format!("{ATTESTATIONS}{}", sha256(PROGRAM)),
        ResponseTemplate::new(200)
            .insert_header("link", next)
            .set_body_json(serde_json::json!({ "attestations": [{ "bundle_url": url }] })),
    );
}

#[test]
fn a_message_says_that_only_the_newest_attestations_were_read() {
    let fake = Fake::new();
    release_with_list(&fake, &format!("{}{STORED}", fake.files.uri()));
    fake.stored(ResponseTemplate::new(200).set_body_bytes(packed("[]")));
    let client = client().unwrap();
    let release = parse_release(
        br#"{"tag_name":"v1.0.0","html_url":"https://github.com/o/r/releases/tag/v1","assets":[]}"#,
    )
    .unwrap();
    let request = attested_request();
    let server = fake.server();
    let found = attestation::find(&server, &client, &request, &release, None);
    let Err(err) = block_on(found) else {
        panic!("taken")
    };
    let err = format!("{err:#}");
    assert!(
        err.contains("so nothing was packed. Only the newest 30 were read. The newest cannot"),
        "{err}"
    );
}

// The child's `PATH` has no cosign.
#[test]
fn a_missing_cosign_fails_before_the_download() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_NO_COSIGN";
    if std::env::var_os(CHILD).is_none() {
        let tmp = tempfile::tempdir().unwrap();
        crate::test_support::rerun(
            "fetch::github::tests::a_missing_cosign_fails_before_the_download",
            [
                (CHILD, std::ffi::OsStr::new("1")),
                ("PATH", tmp.path().as_os_str()),
            ],
        )
        .unwrap();
        return;
    }
    let fake = signed_release(PROGRAM, &bundle().to_string());
    let err = fake.refusal(&signed_request());
    assert_eq!(
        err,
        "the check of the release file's signer needs cosign, so nothing was downloaded: \
         cosign not found; install cosign: https://github.com/sigstore/cosign"
    );
    assert_eq!(sent(&fake.api).len(), 0);
    // Without the check, no cosign is needed.
    fake.fetch(&request("tool", None, sha256(PROGRAM))).unwrap();
}

// cosign has Go's regexp. Go 1.24 refuses each pattern of the first list but the marked ones, which
// it reads in another way, or which an older Go refuses. The parser alone takes them all.
#[test]
fn only_a_pattern_that_cosign_can_read_is_taken() {
    let checked = |pattern: &str| {
        let options = Options {
            certificate_identity: None,
            certificate_identity_regexp: Some(pattern.to_string()),
            ..signed_options()
        };
        Request::new("o/r@v1", options, NamedIn::CommandLine).map(|_| ())
    };
    for (pattern, part) in [
        ("^https{1001}", "{1001}"),
        ("^a{1,1001}", "{1,1001}"),
        ("^a{1001,}?", "{1001,}?"),
        ("^(a{100}){11}", "{100}"),
        ("^((a{1000})*|b){2}", "{1000}"),
        ("^a**", "*"),
        ("^a{2}{3}", "{3}"),
        ("^a{02}", "{02}"),     // Go: plain text
        ("^a{2, 3}", "{2, 3}"), // Go: plain text
        ("^(?x)", "(?x)"),
        ("^(?i-u)a", "(?i-u)"),
        ("^(?R)a", "(?R)"),
        (r"^https\p{Foo}", r"\p{Foo}"),
        (r"^\PX", r"\PX"),
        (r"^[a\p{Letter}]", r"\p{Letter}"),
        (r"^a\b{start}", r"\b{start}"), // Go: a boundary, then plain text
        (r"^a\>", r"\>"),               // Go: a plain `>`
        (r"^\u0041", r"\u0041"),
        (r"^\U{41}", r"\U{41}"),
        (r"^[\u0041]", r"\u0041"),
        (r"^[a-\u007a]", r"a-\u007a"),
        ("^[a--b]", "[a--b]"),
        ("^[a&&b]", "[a&&b]"), // Go: plain characters
        ("^[[:foo:]]", "[:foo:]"),
        ("^[--a]", "[--a]"),   // Go: a range
        ("^[^]-a]", "[^]-a]"), // Go: a range
        ("^(?P<n.m>a)", "(?P<n.m>a)"),
        ("^(?<n>a)", "(?<n>a)"), // Go: from 1.22 on
        // Go before 1.26: `b` matches the first, and not the second.
        ("^(?:(?i:b)c|B)", "(?i:b)"),
        (r"^(?:B\d|(?i)b)", "(?i)"),
        // More of these forms. Go is not wrong for each of them.
        ("^a(?i)b", "(?i)"),
        ("^(?i)(?s)a", "(?s)"),
        ("^(?-i:a)", "(?-i:a)"),
        // Not the class, which a newer Go reads.
        (r"^([Bb]c|B)\pL", r"\pL"),
    ] {
        let want = format!("cosign may refuse {part} there, or match something else with it");
        let err = checked(pattern).unwrap_err();
        assert!(err.ends_with(&want), "{pattern}: {err}");
    }
    let long = |length: usize| format!("^{}", "a".repeat(length - 1));
    let err = checked(&long(1001)).unwrap_err();
    assert!(err.ends_with(": it is longer than 1000 bytes"), "{err}");
    // Go takes each of these.
    for pattern in [
        &long(1000),
        r"^[\w.%+-]+@example\.(com|org)$",
        r"^(?i)https://(?:a|b)/[^/]*?/\x41\x{42}\t(?:[Bb]c|B)",
        "^(?ms-U)a.",
        r"^[Oo]wner/(?:[Oo])(a|A)(?:[a-c]|[A-a]|[ab]|[aB]|[a-z]|[^/]|[^\s]|x|)",
        "^((a{10}){10}){10}(a{0}){1000}b{2,}?c{2,3}",
        "^(a*)*",
        r"\A?\b\B[[:alpha:]\d-][]a][-a][a-z\n]\/|\z",
        "^()||a",
    ] {
        // `check_anchored` wants a `^` first, which is not the subject here.
        assert_eq!(super::pattern::check(pattern), Ok(None), "{pattern}");
    }
    // Go before 1.26: `b` matches the first three. It is not wrong for each of the others.
    for (pattern, part) in [
        ("^(?:[Bb]c|B)", "[Bb]"),
        (r"^(?:[\x62B]c|B)", r"[\x62B]"),
        ("^(?:(?:b|B)c|B)", "(?:b|B)"),
        ("^(?-i)([Bb]{2}c|B{2})", "[Bb]"),
        ("^(?:[A-Aa]c|A)", "[A-Aa]"),
        ("^(?:[BbB]c|B)", "[BbB]"),
        ("^(?:[Ā-ā]c|Ā)", "[Ā-ā]"),
        ("^(?:[éÉ]a|É)", "[éÉ]"),
        (
            r"^(?:[^\x00-AC-ac-\x{10FFFF}]c|B)",
            r"[^\x00-AC-ac-\x{10FFFF}]",
        ),
        (r"^(?:[^\Wac-zAC-Z\d_]c|B)", r"[^\Wac-zAC-Z\d_]"),
        ("^(?:[^[:^alpha:]ac-zAC-Z]c|B)", "[^[:^alpha:]ac-zAC-Z]"),
    ] {
        assert_eq!(super::pattern::check(pattern), Ok(Some(part)), "{pattern}");
        checked(pattern).unwrap();
    }
}

#[test]
fn only_a_release_of_go_1_26_or_later_reads_each_alternation() {
    for (go, reads) in [
        ("go1.26.0", true),
        ("go1.26.10", true),
        ("go1.27.3", true),
        ("go2.0.0", true),
        ("go1.26.1 X:nodwarf5", true),
        ("go1.25.7", false),
        ("go1.25.7 X:boringcrypto", false),
        ("go1.3.26", false),
        ("go0.27.0", false),
        ("go1.26", false),
        ("go1.26rc1", false),
        ("go1.26.0rc1", false),
        ("go1.27-devel_ab12 Tue Jan 6", false),
        ("devel go1.27-ab12 Tue Jan 6", false),
        ("go1.+26.0", false),
        ("go1.26.", false),
        ("go1.26.0.1", false),
        ("go1.99999999999.0", false),
        ("1.26.0", false),
        ("unknown", false),
        ("", false),
    ] {
        assert_eq!(super::pattern::reads_alternations(go), reads, "{go}");
    }
    let version = super::pattern::go_version;
    let real = br#"{"gitVersion":"v3.1.7","goVersion":"go1.27.3","compiler":"gc"}"#;
    assert_eq!(version(real).as_deref(), Some("go1.27.3"));
    let long = format!(r#"{{"goVersion":"go1.26.0 {}"}}"#, "x".repeat(100));
    for json in [
        r#"{"gitVersion":"v3.1.7"}"#,
        r#"{"goVersion":""}"#,
        r#"{"goVersion":1.26}"#,
        r#"{"goVersion":"go1.25.7","goVersion":"go1.26.0"}"#,
        "GitVersion: v3.1.7\nGoVersion: go1.27.3\n",
        &long,
        "",
    ] {
        assert_eq!(version(json.as_bytes()), None, "{json}");
    }
}

// The child has the fake cosign first in its `PATH`, and writes a new one for each case.
#[test]
fn a_pattern_that_an_older_go_misreads_needs_an_answer_from_cosign() {
    const CHILD: &str = "SCRATCHSMITH_TEST_GITHUB_GO_VERSION";
    const NAME: &str =
        "fetch::github::tests::a_pattern_that_an_older_go_misreads_needs_an_answer_from_cosign";
    let Some(bin) = std::env::var_os(CHILD) else {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().as_os_str();
        let mut path = bin.to_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        crate::test_support::rerun(NAME, [(CHILD, bin), ("PATH", &path)]).unwrap();
        return;
    };
    let options = Options {
        certificate_identity: None,
        certificate_identity_regexp: Some("^([Bb]c|B)$".into()),
        ..signed_options()
    };
    let fresh = Request::new("o/r@v1.0.0", options, NamedIn::CommandLine).unwrap();
    let ask = |script: &str| {
        let cosign = format!("#!/bin/sh\n{script}\n");
        crate::test_support::write_program(&Path::new(&bin).join("cosign"), cosign);
        let mut request = fresh.clone();
        let check = request.signature.as_mut().unwrap();
        let asked = check.check_installed_cosign(Duration::from_secs(2));
        (asked, request)
    };
    let started = Instant::now();
    for (script, says) in [
        ("exec /bin/sleep 60", "did not finish within 2 seconds"),
        // This one gets no end of file and no SIGPIPE.
        (
            "trap '' PIPE; while :; do echo x; done 2>/dev/null",
            "did not finish within 2 seconds",
        ),
        ("printf '%070000d' 0", "printed more than 64 KiB"),
        ("echo no >&2; exit 3", "cosign failed: no"),
        (
            "echo '{}'",
            "names no Go version that scratchsmith can read",
        ),
    ] {
        let (asked, request) = ask(script);
        let err = asked.unwrap_err();
        assert!(err.contains(says), "{script}: {err}");
        // A caller that goes on gets no download.
        let fake = signed_release(PROGRAM, &bundle().to_string());
        let err = fake.fetch(&request).map(|_| ()).unwrap_err();
        assert!(crate::error::is_usage(&err), "{err:#}");
        assert_eq!(sent(&fake.api).len(), 0);
    }
    assert!(started.elapsed() < Duration::from_secs(40));

    let (asked, request) = ask(r#"echo '{"goVersion":"go1.26.0"}'"#);
    asked.unwrap();
    // This cosign passes each file.
    let fake = signed_release(PROGRAM, &bundle().to_string());
    fake.fetch(&request).unwrap();
}

const PROGRAM_TAKEN: &str = "SCRATCHSMITH_TEST_GITHUB_PROGRAM_TAKEN";

// The child half of the test below. It holds the program, as the pack does.
#[test]
fn is_ended_with_the_program() {
    if let Some(taken) = std::env::var_os(PROGRAM_TAKEN) {
        let _fetched = Fake::serving("tool", PROGRAM)
            .fetch(&request("tool", None, sha256(PROGRAM)))
            .unwrap();
        std::fs::write(taken, "").unwrap();
        std::thread::sleep(Duration::from_secs(60));
        panic!("no signal came");
    }
}

// TASK-1072: the program can hold up to 2 GB.
#[test]
fn a_signal_removes_the_program() {
    use std::os::unix::process::ExitStatusExt;
    for signal in [rustix::process::Signal::INT, rustix::process::Signal::TERM] {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        std::fs::create_dir(at("tmp")).unwrap();
        // A run with SIGINT ignored would pass that on.
        let mut child = std::process::Command::new("env")
            .arg("--default-signal=INT,TERM")
            .arg(std::env::current_exe().unwrap())
            .args(["fetch::github::tests::is_ended_with_the_program", "--exact"])
            .env(PROGRAM_TAKEN, at("taken"))
            .env("TMPDIR", at("tmp"))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while !at("taken").exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        let left = || std::fs::read_dir(at("tmp")).unwrap().count();
        let before = left();
        rustix::process::kill_process(rustix::process::Pid::from_child(&child), signal).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(before, 1, "no directory to remove");
        assert_eq!(status.signal(), Some(signal.as_raw()), "{status}");
        assert_eq!(left(), 0, "the directory stayed after {signal:?}");
    }
}

// The child half of the test below. The fake cosign does not end, so the signal ends the fetch.
#[test]
fn is_ended_while_cosign_runs() {
    if std::env::var_os(COSIGN_PID).is_some() {
        let _ = signed_release(PROGRAM, &bundle().to_string()).fetch(&signed_request());
        panic!("the check ended");
    }
}

const COSIGN_PID: &str = "SCRATCHSMITH_TEST_GITHUB_COSIGN_PID";

// TASK-1180. With a user timeout, one lost keepalive probe ends a download before `READ_TIMEOUT`.
#[test]
fn tcp_ends_no_download_before_the_read_timeout() {
    let limits = tcp_limits(|host| {
        block_on(async {
            client()
                .unwrap()
                .get(format!("http://{host}/"))
                .send()
                .await
        })
        .unwrap();
    });
    let want = TcpLimits {
        user_timeout: 0,
        keepalive: [1, 15, 15, 3],
    };
    assert_eq!(limits, want);
}

// The copy of the release file for cosign has a name, and it can be large.
#[test]
fn a_signal_removes_the_copy_for_cosign() {
    use std::os::unix::process::ExitStatusExt;
    let tmp = tempfile::tempdir().unwrap();
    let at = |name: &str| tmp.path().join(name);
    std::fs::create_dir(at("bin")).unwrap();
    std::fs::create_dir(at("tmp")).unwrap();
    let cosign = format!(
        "#!/bin/sh\n[ \"$1\" = verify-blob ] || exit 0\necho $$ > \"${COSIGN_PID}.new\"\n\
         /bin/mv \"${COSIGN_PID}.new\" \"${COSIGN_PID}\"\nexec /bin/sleep 60\n"
    );
    crate::test_support::write_program(&at("bin/cosign"), cosign);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "fetch::github::tests::is_ended_while_cosign_runs",
            "--exact",
        ])
        .env(COSIGN_PID, at("pid"))
        .env("PATH", at("bin"))
        .env("TMPDIR", at("tmp"))
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while !at("pid").exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    let left = || std::fs::read_dir(at("tmp")).unwrap().count();
    let (asked, before) = (std::fs::read_to_string(at("pid")), left());
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(before, 1, "no copy to remove");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status}");
    assert_eq!(left(), 0, "the copy stayed");
    let asked = asked.unwrap().trim().parse().unwrap();
    assert!(crate::test_support::ended(asked), "cosign runs on");
}
