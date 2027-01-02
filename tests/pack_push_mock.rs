//! `pack --push` and `index` against a mock registry (wiremock) on a loopback port. No test here
//! needs a Docker daemon, the network, or a real `cosign` or `syft`: those two are scripts or
//! absent. They need `/usr/bin/id` to pack, and skip without it. The tests against a real
//! registry are in `tests/pack.rs`.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::process::Command;

mod common;
use common::{
    fake_tools, mock_registry, mock_registry_with, refusing_address, skip_required, small_fixture,
    without_settings, FAKE_SYFT, LOG_SETTINGS,
};

fn received(rt: &tokio::runtime::Runtime, server: &wiremock::MockServer) -> usize {
    rt.block_on(server.received_requests()).unwrap().len()
}

#[test]
fn a_digest_in_push_warns_and_never_panics_when_the_registry_sends_no_location() {
    // TASK-241. oci-client, through 0.20.0, panics on a push to a digest when the manifest PUT comes
    // back with no `Location`. The push still goes to the digest, and it warns.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry_with(false);
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let digest = format!("sha256:{}", "0".repeat(64));
    for reference in [format!("{host}/app@{digest}"), format!("{host}/app:1")] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--push"])
            .arg(&reference)
            .arg(bin)
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{reference}: {stderr}");
        assert!(!stderr.contains("panicked"), "{reference}: {stderr}");
        let warned = stderr.contains(&format!(
            "warning: a digest in the --push reference ({digest}) is deprecated"
        ));
        assert_eq!(warned, reference.contains('@'), "{reference}: {stderr}");
    }
    let manifests: Vec<String> = rt
        .block_on(server.received_requests())
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "PUT" && r.url.path().starts_with("/v2/app/manifests/"))
        .map(|r| r.url.path().to_string())
        .collect();
    assert_eq!(
        manifests,
        [
            format!("/v2/app/manifests/{digest}"),
            "/v2/app/manifests/1".to_string()
        ]
    );
}

// Run `pack --push` of `bin` to `app:1` at `server` with no login. Returns the exit code and stderr.
fn push_anonymously(server: &wiremock::MockServer, bin: &std::path::Path) -> (Option<i32>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--push"])
        .arg(format!("{}/app:1", server.address()))
        .arg(bin)
        .env("HOME", tmp.path())
        .env("DOCKER_CONFIG", tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr)
}

// Make every upload to `server` need `Bearer <token>`, and name `realm` for it.
fn need_token(
    rt: &tokio::runtime::Runtime,
    server: &wiremock::MockServer,
    realm: &str,
    token: &str,
) {
    use wiremock::matchers::{header, method};
    use wiremock::{Mock, ResponseTemplate};
    let bearer = format!(r#"Bearer realm="{realm}",service="s""#);
    let challenge = Some(("WWW-Authenticate", bearer.as_str()));
    mount_get(rt, server, "/v2/", u64::MAX, 401, challenge);
    rt.block_on(async {
        Mock::given(method("POST"))
            .and(header("Authorization", format!("Bearer {token}").as_str()))
            .respond_with(ResponseTemplate::new(202).insert_header("Location", "/upload"))
            .with_priority(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", bearer.as_str()),
            )
            .with_priority(2)
            .mount(server)
            .await;
    });
}

#[test]
fn a_token_that_no_header_can_hold_fails_the_push() {
    // TASK-834. oci-client 0.18.0 panicked on such a token, so the release build exited 134.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (login, want) in [
        (true, "sent a token that no HTTP header can hold"),
        (false, "failed to parse header value"),
    ] {
        let (rt, server) = mock_registry();
        need_token(&rt, &server, &format!("{}/token", server.uri()), "tok");
        rt.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/token"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "token": "to\u{1}ken" })),
                )
                .mount(&server),
        );
        let (code, stderr) = if login {
            let target = format!("{}/app:1", server.address());
            let bin = bin.to_str().unwrap();
            let args = ["pack", "--packages", "none", "--push", &target, bin];
            let (code, stderr, _) = run_with_login(&rt, &server, &args);
            (code, stderr)
        } else {
            push_anonymously(&server, bin)
        };
        assert_eq!(code, Some(1), "login {login}: {stderr}");
        assert!(stderr.contains(want), "login {login}: {stderr}");
    }
}

#[test]
fn an_upload_location_that_is_no_url_fails_the_push() {
    // TASK-834. A 200 to the PATCH makes oci-client start again with one PUT. 0.18.0 panicked on a
    // `Location` of that second start that is no URL, so the release build exited 134.
    use wiremock::matchers::{method, path};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let answer = |status, to| wiremock::ResponseTemplate::new(status).insert_header("Location", to);
    rt.block_on(async {
        for (verb, at, status, to, times) in [
            ("POST", "/v2/app/blobs/uploads/", 202, "/upload", 1),
            ("POST", "/v2/app/blobs/uploads/", 202, "upload?sess=1", 9),
            ("PATCH", "/upload", 200, "/upload", 9),
        ] {
            wiremock::Mock::given(method(verb))
                .and(path(at))
                .respond_with(answer(status, to))
                .up_to_n_times(times)
                .with_priority(1)
                .mount(&server)
                .await;
        }
    });
    let (code, stderr) = push_anonymously(&server, bin);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("Error parsing Url relative URL without a base"),
        "{stderr}"
    );
}

#[test]
fn a_failed_transfer_shows_no_query_of_a_signed_address() {
    // TASK-815. A registry can send an upload or a manifest to a storage address that is signed in
    // its query. Nothing listens on port 1.
    use wiremock::matchers::{method, path};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let host = server.address().to_string();
    let signed = "/signed?X-Sig=SECRET&n=1";
    let dead = "http://127.0.0.1:1/signed?X-Sig=SECRET";
    rt.block_on(
        wiremock::Mock::given(path("/signed"))
            .respond_with(
                wiremock::ResponseTemplate::new(403).set_body_string(format!(
                    "<Url>https://s3/b?X-Sig=SECRET</Url>{}",
                    "x".repeat(5000)
                )),
            )
            .mount(&server),
    );
    for (tag, to) in [("signed", signed), ("dead", dead)] {
        let at = format!("/v2/app/manifests/{tag}");
        mount_get(&rt, &server, &at, 9, 307, Some(("Location", to)));
    }
    let upload = |to: &str| {
        rt.block_on(
            wiremock::Mock::given(method("POST"))
                .respond_with(wiremock::ResponseTemplate::new(202).insert_header("Location", to))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server),
        );
        push_anonymously(&server, bin)
    };
    let read = |args: &[&str]| {
        let (code, stderr, _) = run_with_login(&rt, &server, args);
        (code, stderr)
    };
    let (target, source) = (format!("{host}/app:1"), format!("{host}/app:signed"));
    let gone = format!("{host}/app:dead");
    let refused = format!("url http://{host}/signed, code: 403");
    let no_answer = "for url (http://127.0.0.1:1/signed)".to_string();
    for (what, (code, stderr), want) in [
        ("push", upload(signed), &refused),
        ("push to a dead address", upload(dead), &no_answer),
        ("index", read(&["index", &target, &source]), &refused),
        (
            "index of a dead address",
            read(&["index", &target, &gone]),
            &no_answer,
        ),
    ] {
        assert_eq!(code, Some(1), "{what}: {stderr}");
        assert!(stderr.contains(want.as_str()), "{what}: {stderr}");
        assert!(!stderr.contains("SECRET"), "{what}: {stderr}");
        assert!(stderr.len() < 3000, "{what}: {}", stderr.len());
    }
}

#[test]
fn an_anonymous_push_gets_its_token_from_another_host() {
    // oci-client 0.20.0 refuses a realm outside the registry's origin, also when it has no login
    // to protect. GitLab's registry has its token server on another host.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let tokens = rt.block_on(wiremock::MockServer::start());
    mount_get(&rt, &tokens, "/token", u64::MAX, 200, None);
    need_token(&rt, &server, &format!("{}/token", tokens.uri()), "tok");
    let (code, stderr) = push_anonymously(&server, bin);
    assert_eq!(code, Some(0), "{stderr}");
}

#[test]
fn a_token_server_that_gives_no_anonymous_token_is_named_with_its_reason() {
    // oci-client alone says only "Untrusted token realm", which hides why there is no token.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (status, reason) in [(403, "403 Forbidden"), (503, "503 Service Unavailable")] {
        for (needed, want) in [(true, 1), (false, 0)] {
            let (rt, server) = mock_registry();
            let tokens = rt.block_on(wiremock::MockServer::start());
            mount_get(&rt, &tokens, "/token", u64::MAX, status, None);
            let realm = format!("{}/token", tokens.uri());
            if needed {
                need_token(&rt, &server, &realm, "tok");
            } else {
                let bearer = format!(r#"Bearer realm="{realm}",service="s""#);
                let challenge = Some(("WWW-Authenticate", bearer.as_str()));
                mount_get(&rt, &server, "/v2/", u64::MAX, 401, challenge);
            }
            let (code, stderr) = push_anonymously(&server, bin);
            assert_eq!(code, Some(want), "{status}: {stderr}");
            let warned = stderr.lines().any(|l| {
                l.starts_with("warning: anonymous login at ")
                    && l.contains(&realm)
                    && l.contains(reason)
                    && l.contains("goes on without a token for")
            });
            assert!(warned, "{status}: {stderr}");
        }
    }
    // A token server that does not answer.
    let (_held, gone) = refusing_address();
    let realm = format!("http://{gone}/token");
    let (rt, server) = mock_registry();
    need_token(&rt, &server, &realm, "tok");
    let (code, stderr) = push_anonymously(&server, bin);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("warning: asking {realm}")) && stderr.contains("refused"),
        "{stderr}"
    );
}

// Serve a linux/amd64 image in `app`, as a source for `index`, with the tag `amd64`. Returns its
// digest.
async fn mount_index_source(server: &wiremock::MockServer) -> String {
    mount_index_source_of(server, 0, 0).await
}

// As `mount_index_source`, with the manifest and the config filled up with spaces to these sizes.
async fn mount_index_source_of(
    server: &wiremock::MockServer,
    manifest_size: usize,
    config_size: usize,
) -> String {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let pad = |json: String, size: usize| {
        let spaces = size.saturating_sub(json.len());
        json + &" ".repeat(spaces)
    };
    let config = r#"{"architecture":"amd64","os":"linux"}"#.to_string();
    let config = pad(config, config_size);
    let config_digest = format!("sha256:{}", common::sha256_hex(config.as_bytes()));
    let child = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config.len(),
        },
        "layers": [],
    })
    .to_string();
    let child = pad(child, manifest_size);
    let child_digest = format!("sha256:{}", common::sha256_hex(child.as_bytes()));
    let manifest = ResponseTemplate::new(200)
        .set_body_raw(child, "application/vnd.oci.image.manifest.v1+json");
    let blob = ResponseTemplate::new(200).set_body_bytes(config);
    for (at, answer) in [
        ("/v2/app/manifests/amd64".to_string(), manifest.clone()),
        (format!("/v2/app/manifests/{child_digest}"), manifest),
        (format!("/v2/app/blobs/{config_digest}"), blob),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(answer)
            .mount(server)
            .await;
    }
    child_digest
}

// Run `index` for the source with the tag `amd64` at `server`, with no login. Returns the exit code and
// stderr.
fn index_anonymously(server: &wiremock::MockServer) -> (Option<i32>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let app = format!("{}/app", server.address());
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["index", &format!("{app}:1"), &format!("{app}:amd64")])
        .env("HOME", tmp.path())
        .env("DOCKER_CONFIG", tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr)
}

const ANSWER_LIMIT: usize = 16 * 1024 * 1024;

#[test]
fn an_index_source_with_a_manifest_or_config_over_16_mib_exits_1_and_names_the_limit() {
    for (manifest, config, refused) in [
        (ANSWER_LIMIT, ANSWER_LIMIT, None),
        (ANSWER_LIMIT + 1, 0, Some(("the manifest", "the manifest"))),
        (
            0,
            ANSWER_LIMIT + 1,
            Some(("the config", "the image config")),
        ),
    ] {
        let (rt, server) = mock_registry();
        rt.block_on(mount_index_source_of(&server, manifest, config));
        let (code, stderr) = index_anonymously(&server);
        let puts = rt.block_on(server.received_requests()).unwrap();
        let puts = puts.iter().filter(|r| r.method.as_str() == "PUT").count();
        let want = refused.map_or_else(String::new, |(pulled, what)| {
            format!(
                "error: pulling {pulled} for {}/app:amd64: HTTP transport error: \
                 refusing to read more than 16777216 bytes (16 MiB) of {what}\n",
                server.address()
            )
        });
        assert_eq!(stderr, want);
        assert_eq!(code, Some(i32::from(refused.is_some())), "{stderr}");
        assert_eq!(puts, usize::from(refused.is_none()), "{manifest} {config}");
    }
}

// Nothing reads the body of these answers. After the last PUT, the registry has the image already.
#[test]
fn a_push_succeeds_whatever_the_size_of_the_answers() {
    use wiremock::matchers::{method, path_regex};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    rt.block_on(mount_index_source(&server));
    for (verb, status) in [("POST", 202), ("PATCH", 202), ("PUT", 201)] {
        let answer = wiremock::ResponseTemplate::new(status)
            .insert_header("Location", "/upload")
            .set_body_bytes(vec![b'x'; ANSWER_LIMIT + 1]);
        let any = wiremock::Mock::given(method(verb)).and(path_regex("^/"));
        rt.block_on(any.respond_with(answer).with_priority(1).mount(&server));
    }
    for (code, stderr) in [push_anonymously(&server, bin), index_anonymously(&server)] {
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
    }
}

// The token server is at the registry's own address, so oci-client asks for the token.
#[test]
fn a_push_exits_1_if_the_answer_with_its_anonymous_token_is_over_16_mib() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for (size, code, want) in [
        (ANSWER_LIMIT, 0, ""),
        (
            ANSWER_LIMIT + 1,
            1,
            "refusing to read more than 16777216 bytes (16 MiB) of the answer of the token server",
        ),
    ] {
        let (rt, server) = mock_registry();
        need_token(&rt, &server, &format!("{}/token", server.uri()), "tok");
        let mut answer = br#"{"token":"tok"}"#.to_vec();
        answer.resize(size, b' ');
        rt.block_on(
            wiremock::Mock::given(wiremock::matchers::path("/token"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(answer))
                .mount(&server),
        );
        let (got, stderr) = push_anonymously(&server, bin);
        assert_eq!(got, Some(code), "{size}: {stderr}");
        assert!(stderr.contains(want), "{size}: {stderr}");
    }
}

#[test]
fn another_digest_in_the_answer_fails_sign_and_warns_without_it() {
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, ResponseTemplate};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let other = format!("sha256:{}", "0".repeat(64));
    let at_other = format!("/v2/app/manifests/{other}");
    let at_tag = "/v2/app/manifests/1";
    // The `Location`, the `Docker-Content-Digest`, and whether one of them names another digest.
    for (location, header, differs) in [
        (None, None, false),
        (None, Some("sha512:abc"), false),
        (Some(at_tag), Some("sha512:abc"), false),
        (None, Some(other.as_str()), true),
        (Some(at_tag), Some(other.as_str()), true),
        (Some(at_other.as_str()), None, true),
        (Some(at_other.as_str()), Some("sha512:abc"), true),
    ] {
        for (index, sign) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("{location:?} {header:?}, index {index}, sign {sign}");
            let (rt, server) = mock_registry();
            let source = rt.block_on(mount_index_source(&server));
            let mut answer = ResponseTemplate::new(201);
            for (name, value) in [("Location", location), ("Docker-Content-Digest", header)] {
                if let Some(value) = value {
                    answer = answer.insert_header(name, value);
                }
            }
            rt.block_on(async {
                Mock::given(method("PUT"))
                    .and(path_regex("^/v2/app/manifests/"))
                    .respond_with(answer)
                    .with_priority(1)
                    .mount(&server)
                    .await;
            });
            let tmp = tempfile::tempdir().unwrap();
            let asked = tmp.path().join("asked");
            let tools = fake_tools(tmp.path(), &[("cosign", r#"echo "$*" >> "$ASKED""#)]);
            let repo = format!("{}/app", server.address());
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
            if index {
                cmd.args(["index", &format!("{repo}:1")])
                    .arg(format!("{repo}@{source}"));
            } else {
                cmd.args(["pack", "--packages", "none", "--push"])
                    .arg(format!("{repo}:1"))
                    .arg(bin);
            }
            let out = cmd
                .args(sign.then_some("--sign"))
                .env("HOME", tmp.path())
                .env("DOCKER_CONFIG", tmp.path())
                .env("PATH", tools)
                .env("ASKED", &asked)
                .output()
                .unwrap();
            // The report's warnings are on stdout.
            let said = [out.stdout, out.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            let refused = differs && sign;
            assert_eq!(
                out.status.code(),
                Some(i32::from(refused)),
                "{case}: {said}"
            );
            for (text, want) in [
                ("cannot sign: the registry reported digest", refused),
                ("warning: the registry reported digest", differs && !sign),
            ] {
                assert_eq!(said.contains(text), want, "{case}: {said}");
            }
            // What was signed is the manifest that the registry got, never one that it named.
            let puts = rt.block_on(server.received_requests()).unwrap();
            let put = puts
                .iter()
                .find(|r| r.method.as_str() == "PUT" && r.url.path().contains("/manifests/"))
                .unwrap();
            let ours = format!("{repo}@sha256:{}", common::sha256_hex(&put.body));
            let asked = std::fs::read_to_string(&asked).unwrap_or_default();
            let signed: Vec<_> = asked.lines().filter(|l| l.starts_with("sign ")).collect();
            assert_eq!(
                signed.len(),
                usize::from(sign && !differs),
                "{case}: {asked}"
            );
            assert!(signed.iter().all(|l| l.ends_with(&ours)), "{case}: {asked}");
        }
    }
}

// base64("u:s3cret")
const LOGIN: &str = "Basic dTpzM2NyZXQ=";

// Run scratchsmith with `args`, a stored login (`LOGIN`) for `server`, and a `cosign` that accepts
// everything. Returns the exit code,
// stderr, and the path and `Authorization` header of each request that `server` ever got.
fn run_with_login(
    rt: &tokio::runtime::Runtime,
    server: &wiremock::MockServer,
    args: &[&str],
) -> (Option<i32>, String, Seen) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("config.json"),
        format!(
            r#"{{"auths":{{"{}":{{"auth":"dTpzM2NyZXQ="}}}}}}"#,
            server.address()
        ),
    )
    .unwrap();
    // `verify` needs a signature in cosign's answer.
    let found = r#"echo '[{"critical":{"type":"https://sigstore.dev/cosign/sign/v1"}}]'"#;
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .env("HOME", tmp.path())
        .env("PATH", fake_tools(tmp.path(), &[("cosign", found)]))
        .env("DOCKER_CONFIG", tmp.path())
        .output()
        .unwrap();
    let seen = rt
        .block_on(server.received_requests())
        .unwrap()
        .iter()
        .map(|r| {
            let auth = r.headers.get("authorization");
            (
                r.url.path().to_string(),
                auth.map_or(String::new(), |a| a.to_str().unwrap().to_string()),
            )
        })
        .collect();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr, seen)
}

// Mount a GET of `at`, answered `times` times at most, with `status` and one header if given.
fn mount_get(
    rt: &tokio::runtime::Runtime,
    server: &wiremock::MockServer,
    at: &str,
    times: u64,
    status: u16,
    header: Option<(&str, &str)>,
) {
    use wiremock::matchers::{method, path};
    let mut answer = wiremock::ResponseTemplate::new(status)
        .set_body_json(serde_json::json!({ "token": "tok" }));
    if let Some((name, value)) = header {
        answer = answer.insert_header(name, value);
    }
    rt.block_on(
        wiremock::Mock::given(method("GET"))
            .and(path(at))
            .respond_with(answer)
            .up_to_n_times(times)
            .mount(server),
    );
}

#[test]
fn a_registry_that_changes_its_challenge_never_gets_the_login_sent_to_a_realm() {
    // TASK-808. The first `/v2/` answer names no Bearer challenge, every later one does. The
    // realm was not checked, so no request to it may carry the login.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    let basic = ("WWW-Authenticate", r#"Basic realm="x""#);
    for (status, first) in [(200, None), (401, Some(basic))] {
        // The mock serves no manifest, so `index` fails at its source.
        for (command, want) in [("pack", 0), ("index", 1)] {
            let (rt, server) = mock_registry();
            let bearer = format!(r#"Bearer realm="{}/token",service="s""#, server.uri());
            mount_get(&rt, &server, "/v2/", 1, status, first);
            let later = Some(("WWW-Authenticate", bearer.as_str()));
            mount_get(&rt, &server, "/v2/", u64::MAX, 401, later);
            mount_get(&rt, &server, "/token", u64::MAX, 200, None);
            let target = format!("{}/app:1", server.address());
            let source = format!("{}/app:amd64", server.address());
            let args = match command {
                "pack" => vec!["pack", "--packages", "none", "--push", &target, bin],
                _ => vec!["index", &target, &source],
            };
            let (code, stderr, seen) = run_with_login(&rt, &server, &args);
            assert_eq!(code, Some(want), "{command} {first:?}: {stderr}");
            assert!(
                !seen
                    .iter()
                    .any(|(at, auth)| at == "/token" && auth == LOGIN),
                "{command} {first:?}: {seen:?}"
            );
            // The registry itself gets the login only if it asked for it.
            if command == "pack" {
                let uploads: Vec<_> = seen.iter().filter(|(at, _)| at == "/upload").collect();
                assert!(!uploads.is_empty(), "{seen:?}");
                for (_, auth) in uploads {
                    assert_eq!(auth == LOGIN, first.is_some(), "{first:?}: {seen:?}");
                }
            }
        }
    }
}

#[test]
fn an_index_push_keeps_a_basic_login_when_the_challenge_changes() {
    // TASK-843. `/v2/` asks for Basic first and for a token later. The registry serves the source
    // only to the login, so a token that came without it does not do.
    use wiremock::matchers::{header, method, path_regex};
    let (rt, server) = mock_registry();
    let bearer = format!(r#"Bearer realm="{}/token",service="s""#, server.uri());
    let bearer = ("WWW-Authenticate", bearer.as_str());
    let basic = ("WWW-Authenticate", BASIC);
    mount_get(&rt, &server, "/v2/", 1, 401, Some(basic));
    mount_get(&rt, &server, "/v2/", u64::MAX, 401, Some(bearer));
    mount_get(&rt, &server, "/token", u64::MAX, 200, None);
    let config = r#"{"architecture":"amd64","os":"linux"}"#;
    let digest = format!("sha256:{}", common::sha256_hex(config.as_bytes()));
    let manifest = format!(r#"{{"schemaVersion":2,"config":{{"digest":"{digest}"}}}}"#);
    rt.block_on(async {
        for (at, body) in [
            ("^/v2/app/manifests/", &*manifest),
            ("^/v2/app/blobs/", config),
        ] {
            wiremock::Mock::given(method("GET"))
                .and(path_regex(at))
                .and(header("Authorization", LOGIN))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
            wiremock::Mock::given(method("GET"))
                .and(path_regex(at))
                .respond_with(
                    wiremock::ResponseTemplate::new(401).insert_header(bearer.0, bearer.1),
                )
                .with_priority(9)
                .mount(&server)
                .await;
        }
    });
    let target = format!("{}/app:1", server.address());
    let source = format!("{}/app:amd64", server.address());
    let (code, stderr, seen) = run_with_login(&rt, &server, &["index", &target, &source]);
    assert_eq!(code, Some(0), "{stderr} {seen:?}");
    assert!(
        !seen
            .iter()
            .any(|(at, auth)| at == "/token" && auth == LOGIN),
        "{seen:?}"
    );
}

#[test]
fn a_login_works_at_a_registry_that_redirects_its_challenge() {
    // TASK-808. The probe follows the redirect, so the login is used as the last answer asks.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    for bearer in [true, false] {
        let (rt, server) = mock_registry();
        let challenge = if bearer {
            format!(r#"Bearer realm="{}/token",service="s""#, server.uri())
        } else {
            r#"Basic realm="x""#.to_string()
        };
        let (moved, asks) = (
            ("Location", "/v2"),
            ("WWW-Authenticate", challenge.as_str()),
        );
        mount_get(&rt, &server, "/v2/", u64::MAX, 307, Some(moved));
        mount_get(&rt, &server, "/v2", u64::MAX, 401, Some(asks));
        mount_get(&rt, &server, "/token", u64::MAX, 200, None);
        let target = format!("{}/app:1", server.address());
        let args = ["pack", "--packages", "none", "--push", &target, bin];
        let (code, stderr, seen) = run_with_login(&rt, &server, &args);
        assert_eq!(code, Some(0), "{challenge}: {stderr}");
        let want = if bearer { "Bearer tok" } else { LOGIN };
        let uploads: Vec<_> = seen.iter().filter(|(at, _)| at == "/upload").collect();
        assert!(!uploads.is_empty(), "{seen:?}");
        assert!(uploads.iter().all(|(_, auth)| auth == want), "{seen:?}");

        // `index` asks for its source with the same login. The mock serves none, so it fails.
        let source = format!("{}/app:amd64", server.address());
        let (code, stderr, seen) = run_with_login(&rt, &server, &["index", &target, &source]);
        assert_eq!(code, Some(1), "{challenge}: {stderr}");
        let pulls: Vec<_> = seen
            .iter()
            .filter(|(at, _)| at == "/v2/app/manifests/amd64")
            .collect();
        assert!(!pulls.is_empty(), "{seen:?}");
        assert!(pulls.iter().all(|(_, auth)| auth == want), "{seen:?}");
    }
}

// Mount a blob store for repository `app` on `server`, which takes any path under `/2`, and one
// redirect of `/1` to it. Uploads go to the registry's own `/upload`.
fn mount_store(rt: &tokio::runtime::Runtime, server: &wiremock::MockServer) {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use wiremock::matchers::path_regex;
    use wiremock::{Mock, ResponseTemplate};
    // What a PATCH sent, and each blob and manifest by the last part of its path.
    let part: Mutex<Vec<u8>> = Mutex::default();
    let stored: Mutex<HashMap<String, Vec<u8>>> = Mutex::default();
    let store = move |req: &wiremock::Request| {
        let (mut part, mut stored) = (part.lock().unwrap(), stored.lock().unwrap());
        let path = req.url.path();
        let name = path.rsplit('/').next().unwrap().to_string();
        let put = |status, at: &str| ResponseTemplate::new(status).insert_header("Location", at);
        match (req.method.as_str(), name.as_str()) {
            ("POST", _) => put(202, "/upload"),
            ("PATCH", _) => {
                part.clone_from(&req.body);
                put(202, "/upload")
            }
            ("PUT", "upload") => {
                let digest = req.url.query_pairs().find(|(k, _)| k == "digest").unwrap();
                stored.insert(digest.1.into_owned(), std::mem::take(&mut *part));
                put(201, "/v2/app/blobs/x")
            }
            ("PUT", _) => {
                let digest = format!("sha256:{}", common::sha256_hex(&req.body));
                stored.insert(name, req.body.clone());
                stored.insert(digest.clone(), req.body.clone());
                put(201, &format!("/v2/app/manifests/{digest}"))
            }
            _ => match stored.get(&name) {
                Some(bytes) => ResponseTemplate::new(200).set_body_bytes(bytes.clone()),
                None => ResponseTemplate::new(404),
            },
        }
    };
    let on = |req: &wiremock::Request| {
        let query = req.url.query().unwrap_or_default();
        let to = format!("/2{}?{query}", &req.url.path()[2..]);
        ResponseTemplate::new(307).insert_header("Location", to.as_str())
    };
    rt.block_on(async {
        Mock::given(path_regex("^/1/"))
            .respond_with(on)
            .mount(server)
            .await;
        Mock::given(path_regex("^/2/"))
            .respond_with(store)
            .mount(server)
            .await;
    });
}

#[test]
fn a_login_stays_at_the_registry_when_every_request_is_redirected_twice() {
    // TASK-871. The registry sends each request on to a store, which sends it on once more. The
    // commands work, and the store sees the login only if it is the registry itself.
    use wiremock::matchers::path_regex;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    for (bearer, foreign) in [(true, true), (false, true), (true, false), (false, false)] {
        let (rt, server) = common::mock_server();
        let other = rt.block_on(wiremock::MockServer::start());
        let store = if foreign { &other } else { &server };
        mount_store(&rt, store);
        let challenge = if bearer {
            BEARER.replace("{realm}", &format!("{}/token", server.uri()))
        } else {
            BASIC.to_string()
        };
        let asks = Some(("WWW-Authenticate", challenge.as_str()));
        mount_get(&rt, &server, "/v2/", u64::MAX, 401, asks);
        mount_get(&rt, &server, "/token", u64::MAX, 200, None);
        let to = store.uri();
        let on = move |req: &wiremock::Request| {
            let query = req.url.query().unwrap_or_default();
            let to = format!("{to}/1{}?{query}&sig=a%2Fb%2B", req.url.path());
            wiremock::ResponseTemplate::new(307).insert_header("Location", to.as_str())
        };
        rt.block_on(
            wiremock::Mock::given(path_regex("^/(v2/app|upload)"))
                .respond_with(on)
                .mount(&server),
        );

        let image = |tag: &str| format!("{}/app:{tag}", server.address());
        let (one, all) = (image("one"), image("all"));
        let identity = ["--certificate-identity", "x"];
        let issuer = ["--certificate-oidc-issuer", "https://example.com"];
        for args in [
            vec!["pack", "--packages", "none", "--push", &one, bin],
            // This one finds its blobs in the store.
            vec!["pack", "--packages", "none", "--push", &one, bin],
            vec!["index", &all, &one],
            [&["verify", &all][..], &identity, &issuer].concat(),
        ] {
            let what = format!("bearer {bearer}, foreign {foreign}, {args:?}");
            let (code, stderr, seen) = run_with_login(&rt, &server, &args);
            assert_eq!(code, Some(0), "{what}: {stderr}");
            let want = if bearer { "Bearer tok" } else { LOGIN };
            let at_registry: Vec<_> = seen
                .iter()
                .filter(|(at, _)| at != "/v2/" && at != "/token")
                .collect();
            assert!(!at_registry.is_empty(), "{what}");
            assert!(
                at_registry.iter().all(|(_, auth)| auth == want),
                "{what}: {seen:?}"
            );
        }
        let at_other = rt.block_on(other.received_requests()).unwrap();
        let sent = |verb: &str| at_other.iter().any(|r| r.method.as_str() == verb);
        for verb in ["HEAD", "POST", "PATCH", "PUT", "GET"] {
            assert_eq!(sent(verb), foreign, "{verb}");
        }
        for r in at_other {
            assert!(!r.headers.contains_key("authorization"), "{r:?}");
            assert!(r.url.query().unwrap().ends_with("&sig=a%2Fb%2B"), "{r:?}");
        }
    }
}

#[test]
fn an_anonymous_push_follows_a_redirect_of_the_token_endpoint() {
    // As in 2.7.2, wherever the realm is: at the registry, where oci-client asks for the token, or
    // on another host, where scratchsmith does.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    for at_registry in [true, false] {
        let (rt, server) = mock_registry();
        let tokens = rt.block_on(wiremock::MockServer::start());
        let realm = if at_registry { &server } else { &tokens };
        let moved = format!("{}/moved", tokens.uri());
        mount_get(
            &rt,
            realm,
            "/token",
            u64::MAX,
            302,
            Some(("Location", &moved)),
        );
        mount_get(&rt, &tokens, "/moved", u64::MAX, 200, None);
        need_token(&rt, &server, &format!("{}/token", realm.uri()), "tok");
        let (code, stderr) = push_anonymously(&server, bin);
        assert_eq!(code, Some(0), "at the registry: {at_registry}: {stderr}");
    }
}

#[test]
fn an_anonymous_token_redirect_that_leads_nowhere_is_named_without_its_query() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_held, gone) = refusing_address();
    let away = format!("http://{gone}");
    let tokens_say = |to: &str| {
        let (rt, server) = mock_registry();
        let tokens = rt.block_on(wiremock::MockServer::start());
        let realm = format!("{}/token", tokens.uri());
        mount_get(
            &rt,
            &tokens,
            "/token",
            u64::MAX,
            307,
            Some(("Location", to)),
        );
        let nowhere = Some(("Location", "http://["));
        mount_get(&rt, &tokens, "/stuck", u64::MAX, 307, nowhere);
        mount_get(&rt, &tokens, "/refused", u64::MAX, 403, None);
        need_token(&rt, &server, &realm, "tok");
        let (code, stderr) = push_anonymously(&server, bin);
        assert_eq!(code, Some(1), "{to}: {stderr}");
        assert!(!stderr.contains("registry credential"), "{to}: {stderr}");
        assert!(!stderr.contains("s3cret"), "{to}: {stderr}");
        let warning = stderr.lines().find(|l| l.contains("without a token for"));
        (tokens.uri(), warning.unwrap_or_default().to_string())
    };
    let (_, said) = tokens_say(&format!("{away}/x?sig=s3cret"));
    assert!(said.contains(&away) && said.contains("refused"), "{said}");
    let (host, said) = tokens_say("/token?sig=s3cret");
    let many = format!("too many redirects, the last from {host};");
    assert!(said.contains(&many), "{said}");
    let (_, said) = tokens_say("/stuck?sig=s3cret");
    let unread =
        "answered with a redirect (307 Temporary Redirect) that scratchsmith cannot follow";
    assert!(said.contains(unread), "{said}");
    let (host, said) = tokens_say("/refused?sig=s3cret");
    let refused = format!("{host}/refused failed (403 Forbidden)");
    assert!(said.contains(&refused), "{said}");
}

// A status and one header.
type Answer<'a> = (u16, Option<(&'a str, &'a str)>);
// The path and `Authorization` header of each request.
type Seen = Vec<(String, String)>;

// A mock registry whose `/v2/` first gives `first` `times` times, then `challenge` ("{realm}" is
// its `/token`), and whose `/token` answers `token`. Pushes with `LOGIN` stored. Returns the exit
// code, stderr, and the requests, those to `/upload` apart.
fn push_after(
    bin: &str,
    (first, times): (Answer, u64),
    challenge: &str,
    token: Answer,
) -> (Option<i32>, String, Seen, Seen) {
    let (rt, server) = mock_registry();
    let challenge = challenge.replace("{realm}", &format!("{}/token", server.uri()));
    let asks = Some(("WWW-Authenticate", challenge.as_str()));
    if times > 0 {
        mount_get(&rt, &server, "/v2/", times, first.0, first.1);
    }
    for at in ["/v2/", "/v2"] {
        mount_get(&rt, &server, at, u64::MAX, 401, asks);
    }
    mount_get(&rt, &server, "/token", u64::MAX, token.0, token.1);
    let target = format!("{}/app:1", server.address());
    let args = ["pack", "--packages", "none", "--push", &target, bin];
    let (code, stderr, seen) = run_with_login(&rt, &server, &args);
    let (uploads, others) = seen.into_iter().partition(|(at, _)| at == "/upload");
    (code, stderr, uploads, others)
}

const BASIC: &str = r#"Basic realm="x""#;
const BEARER: &str = r#"Bearer realm="{realm}",service="s""#;
const WITHOUT_LOGIN: &str = "scratchsmith goes on without the stored login";

#[test]
fn a_failed_first_probe_does_not_lose_the_login() {
    // TASK-808. A short outage of an honest registry: the probe is repeated.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    let token = (200, None);
    for status in [503, 429] {
        for (challenge, want) in [(BASIC, LOGIN), (BEARER, "Bearer tok")] {
            let (code, stderr, uploads, _) = push_after(bin, ((status, None), 1), challenge, token);
            assert_eq!(code, Some(0), "{status} {challenge}: {stderr}");
            assert!(!stderr.contains(WITHOUT_LOGIN), "{stderr}");
            assert!(!uploads.is_empty(), "{status} {challenge}");
            assert!(uploads.iter().all(|(_, auth)| auth == want), "{uploads:?}");
        }
    }
}

#[test]
fn a_probe_that_keeps_failing_pushes_without_the_login_and_says_so() {
    // TASK-808. The registry takes a push without a login, as it did with 2.7.0. Nothing
    // listens on port 1.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    for (first, why) in [
        ((503, None), "answered 503"),
        (
            (307, Some(("Location", "http://127.0.0.1:1/"))),
            "gives no answer",
        ),
    ] {
        let (code, stderr, uploads, others) =
            push_after(bin, (first, u64::MAX), BASIC, (200, None));
        assert_eq!(code, Some(0), "{why}: {stderr}");
        let said = stderr
            .lines()
            .filter(|l| l.starts_with("warning: ") && l.contains(why) && l.contains(WITHOUT_LOGIN))
            .count();
        assert_eq!(said, 1, "{stderr}");
        assert!(!uploads.is_empty(), "{why}");
        let mut seen = uploads.iter().chain(&others);
        assert!(
            !seen.any(|(_, auth)| auth == LOGIN),
            "{uploads:?} {others:?}"
        );
    }
}

#[test]
fn a_realm_that_refuses_the_login_behind_a_redirect_does_not_fail_the_push() {
    // TASK-808. With 2.7.0 a stale login failed the push only at a registry that names its realm
    // in the first answer. Now a redirect from the realm fails it in both cases.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    let to_v2 = ((307, Some(("Location", "/v2"))), u64::MAX);
    let bearer_first = ((200, None), 0);
    let refuses = (401, None);
    let redirects = (307, Some(("Location", "/elsewhere")));
    for (first, token, want) in [
        (to_v2, refuses, 0),
        (bearer_first, refuses, 1),
        (to_v2, redirects, 1),
        (bearer_first, redirects, 1),
    ] {
        let (code, stderr, uploads, others) = push_after(bin, first, BEARER, token);
        assert_eq!(code, Some(want), "{first:?} {token:?}: {stderr}");
        assert_eq!(stderr.contains(WITHOUT_LOGIN), want == 0, "{stderr}");
        assert_eq!(uploads.is_empty(), want == 1, "{uploads:?}");
        assert!(
            !uploads.iter().any(|(_, auth)| auth == LOGIN),
            "{uploads:?}"
        );
        assert!(
            !others.iter().any(|(at, _)| at == "/elsewhere"),
            "{others:?}"
        );
    }
}

#[test]
fn verbose_says_that_a_stored_login_is_not_used() {
    // TASK-843. A registry that names no challenge gets no login.
    let (rt, server) = mock_registry();
    mount_get(&rt, &server, "/v2/", u64::MAX, 200, None);
    let target = format!("{}/app:1", server.address());
    let source = format!("{}/app:amd64", server.address());
    for verbose in [true, false] {
        let mut args = vec!["index", &target, &source];
        args.extend(verbose.then_some("--verbose"));
        let (_, stderr, seen) = run_with_login(&rt, &server, &args);
        let line = format!(
            "verbose: {} asks for no login at /v2/, so the stored login for it is not used",
            server.address()
        );
        assert_eq!(stderr.lines().any(|l| l == line), verbose, "{stderr}");
        assert!(!seen.iter().any(|(_, auth)| auth == LOGIN), "{seen:?}");
    }
}

#[test]
fn verbose_says_why_a_push_uploads_a_blob() {
    // TASK-581. A failed blob check uploads the blob in silence; --verbose names the reason.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    rt.block_on(
        wiremock::Mock::given(wiremock::matchers::method("HEAD"))
            .respond_with(wiremock::ResponseTemplate::new(401))
            .mount(&server),
    );
    let reference = format!("{}/app:1", server.address());
    let tmp = tempfile::tempdir().unwrap();
    for verbose in [true, false] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
        if verbose {
            cmd.arg("--verbose");
        }
        let out = cmd
            .args(["pack", "--packages", "none", "--push", &reference])
            .arg(bin)
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let said = stderr
            .lines()
            .filter(|l| {
                l.starts_with("verbose: the registry did not say whether it has blob sha256:")
                    && l.contains("(401 Unauthorized)")
                    && l.ends_with("a login that can pull lets a push skip a blob the registry has")
            })
            .count();
        assert_eq!(said, if verbose { 2 } else { 0 }, "{stderr}");
    }
}

#[test]
fn a_missing_cosign_fails_sign_before_anything_is_pushed() {
    // TASK-232. A PATH with no cosign, and a registry that records every request.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let pack = [
        "pack",
        "--push",
        &format!("{host}/app:1"),
        "--sign",
        bin.to_str().unwrap(),
    ];
    let index = [
        "index",
        "--sign",
        &format!("{host}/app:multi"),
        &format!("{host}/app:1"),
    ];
    for args in [&pack[..], &index[..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .env("PATH", &empty)
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("--sign needs cosign, so nothing was pushed")
                && stderr.contains("cosign not found"),
            "{args:?}: {stderr}"
        );
        assert_eq!(received(&rt, &server), 0, "{args:?} reached the registry");
    }
}

// TASK-703: cosign signs the digest that the manifest was pushed to, also when the push makes no
// tag. `tests/pack.rs` makes and checks a real signature.
#[test]
fn an_untagged_push_is_signed_by_its_digest() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let asked = tmp.path().join("asked");
    let tools = fake_tools(tmp.path(), &[("cosign", r#"echo "$*" >> "$ASKED""#)]);
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--push-untagged", "--push"])
        .arg(format!("{host}/app"))
        .arg("--sign")
        .arg(bin)
        .env("PATH", tools)
        .env("ASKED", &asked)
        .env("HOME", tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let requests = rt.block_on(server.received_requests()).unwrap();
    let pushed: Vec<&str> = requests
        .iter()
        .filter(|r| r.method.as_str() == "PUT")
        .filter_map(|r| r.url.path().strip_prefix("/v2/app/manifests/"))
        .collect();
    let [digest] = pushed[..] else {
        panic!("not one manifest: {pushed:?}");
    };
    assert!(digest.starts_with("sha256:"), "{digest}");
    assert_eq!(
        std::fs::read_to_string(&asked).unwrap(),
        format!("version\nsign --yes {host}/app@{digest}\n")
    );
}

#[test]
fn a_signing_that_fails_after_the_push_says_the_image_is_not_signed() {
    // TASK-232. cosign answers `version`, then fails to sign the pushed image. With --sbom, a
    // sign that works and an attest that fails says the image is signed but not attested.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let sbom = tmp.path().join("sbom.json");
    // The current directory, as the program sees it.
    let private = tmp.path().canonicalize().unwrap();
    let private = private.to_str().unwrap();
    // TASK-917: a cosign in a container may not see the private SBOM, so the error says where it is.
    let not_attested = format!(
        "app:1 was pushed and signed, but its SBOM attestation failed. cosign reads the SBOM from \
         a private folder in $TMPDIR ({private}), so a cosign in a container must see that folder: "
    );
    let with_sbom = &["--sbom", "--sbom-file", sbom.to_str().unwrap()][..];
    for (fails, extra, says, env_dir) in [
        (
            "sign",
            &[][..],
            "app:1 was pushed, but it is not signed",
            private,
        ),
        ("attest", with_sbom, &not_attested, private),
        // An empty `$TMPDIR` is the current directory, and the error names that.
        ("attest", with_sbom, &not_attested, ""),
    ] {
        let dir = tmp.path().join(fails);
        let tools = fake_tools(
            &dir,
            &[
                (
                    "cosign",
                    &format!(r#"[ "$1" = {fails} ] || exit 0; echo "no OIDC token" >&2; exit 1"#),
                ),
                ("syft", FAKE_SYFT),
            ],
        );
        let reference = format!("{host}/app:1");
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(["pack", "--packages", "none", "--push"])
            .arg(&reference)
            .arg("--sign")
            .args(extra)
            .arg(bin)
            .current_dir(tmp.path())
            .env("PATH", tools)
            .env("HOME", tmp.path())
            .env("TMPDIR", env_dir)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{fails}: {stderr}");
        assert!(
            // TASK-233: cosign's message shows on scratchsmith's stderr, and the error points to it.
            stderr.contains(&format!("{host}/{says}"))
                && stderr.starts_with("  | no OIDC token\n")
                && stderr.contains("cosign failed (exit status: 1); its messages are above"),
            "{fails}: {stderr}"
        );
    }
    assert!(
        received(&rt, &server) > 0,
        "the push never reached the registry"
    );
}

// A signed push from `dir`, whose tools are `cosign` and `syft`, with `$TMPDIR` in `dir/private`,
// under a umask of 002.
fn signed_push(dir: &std::path::Path, host: &str, tools: [&str; 2], args: &[&str]) -> Command {
    let private = dir.join("private");
    std::fs::create_dir_all(&private).unwrap();
    let [cosign, syft] = tools;
    let path = fake_tools(dir, &[("cosign", cosign), ("syft", syft)]);
    let mut pack = Command::new("sh");
    pack.args(["-c", r#"umask 002; exec "$0" "$@""#])
        .arg(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--sbom", "--sign", "--push"])
        .arg(format!("{host}/app:1"))
        .args(args)
        .current_dir(dir)
        .env("PATH", path)
        .env("HOME", dir)
        .env("TMPDIR", private);
    pack
}

// TASK-917: cosign gets the SBOM that syft made, whatever is at the user's path since then.
#[test]
fn a_changed_sbom_file_does_not_change_the_attestation() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    // The file changes as soon as syft ends, and again after the push. cosign keeps what it gets.
    let syft = format!(r#"{FAKE_SYFT}; [ "$1" = version ] || echo changed > "$SBOM""#);
    let cosign = r#"case $1 in
        sign) cp "$SBOM" written; echo changed > "$SBOM" ;;
        attest) cp "$6" attested; exit "$ATTEST_EXIT" ;;
    esac"#;
    let kept = ["--symlinks", "preserve", "--add-file", "link:/etc/link"];
    for (name, args, exit) in [
        ("sbom.json", &[][..], 0),
        ("sbom.json", &kept[..], 0),
        ("sbom.json", &[], 1),
        ("bom.json", &["--sbom-file", "bom.json"], 0),
        (
            "bom.json",
            &[&["--sbom-file", "bom.json"][..], &kept].concat(),
            0,
        ),
        ("bom.json", &["--sbom-file", "bom.json"], 1),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("target"), "x").unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
        let out = signed_push(dir, &host, [cosign, &syft], args)
            .arg(bin)
            .env("SBOM", dir.join(name))
            .env("ATTEST_EXIT", exit.to_string())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(exit), "{args:?}: {stderr}");
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(read("attested"), "{}\n", "{args:?}");
        assert_eq!(read("written"), "{}\n", "{args:?}");
        assert_eq!(read(name), "changed\n", "{args:?}");
        let left: Vec<_> = std::fs::read_dir(dir.join("private")).unwrap().collect();
        assert!(left.is_empty(), "{args:?}: {left:?}");
    }
}

// The report names a signed digest, so no setting of cosign may sign something else or keep the
// signature out of the registry. Who signs, and with which services, stays the user's choice.
#[test]
fn a_signed_push_ignores_the_settings_that_leave_the_digest_unsigned() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let kept = ["COSIGN_KEY", "COSIGN_PASSWORD", "COSIGN_TLOG_UPLOAD"];
    let ignored = [
        ("sign", &["ATTACHMENT", "PAYLOAD", "UPLOAD"][..]),
        ("attest", &["NO_UPLOAD"]),
    ];
    for (command, options) in ignored {
        let mut pack = signed_push(tmp.path(), &host, [LOG_SETTINGS, FAKE_SYFT], &[]);
        let out = without_settings(&mut pack)
            .arg(bin)
            .env("ASKED", tmp.path().join("asked"))
            .envs(kept.map(|name| (name, "x")))
            .envs(
                options
                    .iter()
                    .map(|option| (format!("COSIGN_{option}"), "x")),
            )
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{command}: {stderr}");
        let got = std::fs::read_to_string(tmp.path().join(format!("asked.{command}"))).unwrap();
        assert_eq!(got.lines().collect::<Vec<_>>(), kept, "{command}");
    }
}

// TASK-917: with `--sign`, scratchsmith itself writes the file of `--sbom-file`, as syft does.
#[test]
fn a_signed_push_writes_the_sbom_file_as_syft_does() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let cosign = r#"[ "$1" != attest ] || cp "$6" attested"#;
    let push = |path: &str| {
        let _ = std::fs::remove_file(dir.join("attested"));
        let args = ["--format", "json", "--sbom-file", path];
        let mut pack = signed_push(dir, &host, [cosign, FAKE_SYFT], &args);
        let out = pack.arg(bin).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{path}: {stderr}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["sbom"], path);
        let attested = std::fs::read_to_string(dir.join("attested")).unwrap();
        assert_eq!(attested, "{}\n", "{path}");
    };
    let mode = |name: &str| {
        let meta = std::fs::symlink_metadata(dir.join(name)).unwrap();
        meta.permissions().mode() & 0o777
    };

    std::fs::write(dir.join("old"), "a longer text").unwrap();
    std::fs::set_permissions(dir.join("old"), PermissionsExt::from_mode(0o600)).unwrap();
    symlink("behind", dir.join("link")).unwrap();
    for (path, written, has) in [
        ("new.json", "new.json", 0o644),
        ("a/b/deep.json", "a/b/deep.json", 0o644),
        ("old", "old", 0o600),
        ("link", "behind", 0o644),
        ("~/home.json", "home.json", 0o644),
    ] {
        push(path);
        assert_eq!(std::fs::read_to_string(dir.join(written)).unwrap(), "{}\n");
        assert_eq!(mode(written), has, "{path}");
    }
    assert_eq!(mode("a/b"), 0o755);
    assert!(dir.join("link").is_symlink());
    // The report stays the only text on standard output.
    push("/dev/stdout");

    let fifo = dir.join("fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let reader = std::thread::spawn(move || std::fs::read_to_string(fifo).unwrap());
    push("fifo");
    assert_eq!(reader.join().unwrap(), "{}\n");
}

#[test]
fn what_cosign_prints_stays_behind_the_bar() {
    // TASK-870. A registry's words are in cosign's messages, and they reach a terminal or a CI log.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    let (rt, server) = mock_registry();
    let source = rt.block_on(mount_index_source(&server));
    let host = server.address().to_string();
    let tmp = tempfile::tempdir().unwrap();
    let sbom = tmp.path().join("sbom.json");
    // Written in two parts, with the escape sequence and a character cut between them.
    let says = r#"[ "$1" = "$FAILS" ] || exit 0
        printf 'tlog entry: \303\251 https://rekor.example/?a=1&b=2\nError: \033' >&2
        sleep 0.2
        printf '[2J\rerror: forged\r\nerror: forged\n::error::forged\n##[error]forged\n\302' >&2
        sleep 0.2
        printf '\2332J warning: forged' >&2
        exit 1"#;
    let tools = fake_tools(tmp.path(), &[("cosign", says), ("syft", FAKE_SYFT)]);
    let target = format!("{host}/app:1");
    let source = format!("{host}/app@{source}");
    let pack = ["pack", "--packages", "none", "--push", &target, "--sign"];
    let with_sbom = ["--sbom", "--sbom-file", sbom.to_str().unwrap(), bin];
    for (fails, args) in [
        ("sign", [&pack[..], &[bin]].concat()),
        ("attest", [&pack[..], &with_sbom].concat()),
        ("sign", vec!["index", "--sign", &target, &source]),
    ] {
        for actions in ["true", "false"] {
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(&args)
                .env("PATH", &tools)
                .env("FAILS", fails)
                .env("GITHUB_ACTIONS", actions)
                .env("HOME", tmp.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
            let legacy = match actions {
                "true" => r"#\u0023[error]forged",
                _ => "##[error]forged",
            };
            let shown = format!(
                "  | tlog entry: \u{e9} https://rekor.example/?a=1&b=2\n  | Error: \
                 \\u{{1b}}[2J\\rerror: forged\\r\n  | error: forged\n  | ::error::forged\n  | \
                 {legacy}\n  | \\u{{9b}}2J warning: forged\nerror: "
            );
            assert!(stderr.contains(&shown), "{args:?} {actions}: {stderr:?}");
            assert!(
                !stderr.contains(|c: char| c.is_control() && c != '\n'),
                "{args:?} {actions}: {stderr:?}"
            );
            assert!(
                stderr.ends_with("cosign failed (exit status: 1); its messages are above\n"),
                "{args:?} {actions}: {stderr:?}"
            );
        }
    }
}

#[test]
fn a_long_line_of_cosign_stays_behind_the_bar() {
    // TASK-870. In GitHub Actions the output filter ends a line past 64 KiB, and rewrites `##[`.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (_rt, server) = mock_registry();
    let tmp = tempfile::tempdir().unwrap();
    let says = tmp.path().join("says");
    let cosign = r#"[ "$1" = version ] || { cat "$SAYS" >&2; exit 1; }"#;
    let tools = fake_tools(tmp.path(), &[("cosign", cosign)]);
    let url = format!("https://oauth2.example/auth?state={}", "x".repeat(16_000));
    for padding in ["a".repeat(65_530), "##[".repeat(8_190)] {
        let text = format!("{url}\nError: 403: {padding}error: forged by the registry");
        std::fs::write(&says, text).unwrap();
        for actions in ["true", "false"] {
            let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
                .args(["pack", "--packages", "none", "--sign", "--push"])
                .arg(format!("{}/app:1", server.address()))
                .arg(bin)
                .env("PATH", &tools)
                .env("SAYS", &says)
                .env("GITHUB_ACTIONS", actions)
                .env("HOME", tmp.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8(out.stderr).unwrap();
            let mut lines = stderr.lines();
            assert!(lines
                .next_back()
                .unwrap()
                .ends_with("its messages are above"));
            // The login link stays whole.
            assert_eq!(lines.next(), Some(format!("  | {url}").as_str()));
            let mut said = String::new();
            for line in lines {
                let part = line.strip_prefix("  | ");
                said += part.unwrap_or_else(|| panic!("{actions}: {line:.80}"));
            }
            assert!(said.ends_with("error: forged by the registry"), "{actions}");
        }
    }
}

// scratchsmith signs with `cosign` as the foreground job of a terminal of its own, whose other end
// comes back.
fn sign_in_a_terminal(cosign: &str, dir: &std::path::Path) -> Option<Terminal> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return None;
    };
    let registry = mock_registry();
    let tools = fake_tools(dir, &[("cosign", cosign)]);
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty fills in the two fds, and the other three may be null.
    let made = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: openpty just made both, and nothing else owns them.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    command
        .args(["pack", "--packages", "none", "--sign", "--push"])
        .arg(format!("{}/app:1", registry.1.address()))
        .arg(bin)
        .env("PATH", tools)
        .env("DIR", dir)
        .env("HOME", dir)
        // A pack that a signal ends leaves its stage behind.
        .env("TMPDIR", dir)
        .env_remove("GITHUB_ACTIONS")
        .stdin(slave.try_clone().unwrap())
        .stdout(std::process::Stdio::null())
        .stderr(slave);
    // SAFETY: two system calls between fork and exec, which allocate nothing.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    Some(Terminal {
        child,
        screen: std::fs::File::from(master),
        shown: String::new(),
        _registry: registry,
    })
}

struct Terminal {
    child: std::process::Child,
    screen: std::fs::File,
    shown: String,
    _registry: (tokio::runtime::Runtime, wiremock::MockServer),
}

impl Terminal {
    // Read the screen until it ends in `text`, or for 30 seconds.
    fn wait_for(&mut self, text: &str) {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        use std::io::Read;
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let tick = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        while !self.shown.ends_with(text) {
            assert!(std::time::Instant::now() < until, "{:?}", self.shown);
            if poll(&mut [PollFd::new(&self.screen, PollFlags::IN)], Some(&tick)).unwrap() > 0 {
                let mut part = [0; 4096];
                let len = self.screen.read(&mut part).unwrap_or(0);
                self.shown += &String::from_utf8_lossy(&part[..len]);
            }
        }
    }

    fn type_in(&mut self, keys: &[u8]) {
        std::io::Write::write_all(&mut self.screen, keys).unwrap();
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// cosign's login without a browser, in its own words.
const LOGIN_PROMPT: &str = r#"[ "$1" = sign ] || exit 0
    echo $$ > "$DIR/pid"
    printf 'Go to the following link in a browser:\n\n\t https://oauth2.example/auth?a=1&b=2\n' >&2
    printf 'Enter verification code: ' >&2
    read -r code
    echo "$code" > "$DIR/code"
    printf '\nSuccessfully verified SCT...\n' >&2"#;

#[test]
fn the_login_prompt_shows_at_once_and_the_answer_reaches_cosign() {
    // TASK-870. The prompt has no line end, and cosign waits for the answer behind it.
    let tmp = tempfile::tempdir().unwrap();
    let Some(mut terminal) = sign_in_a_terminal(LOGIN_PROMPT, tmp.path()) else {
        return;
    };
    terminal.wait_for(
        "  | Go to the following link in a browser:\r\n  | \r\n  | \t \
         https://oauth2.example/auth?a=1&b=2\r\n  | Enter verification code: ",
    );
    assert!(!tmp.path().join("code").exists());
    terminal.type_in(b"4/abc\n");
    terminal.wait_for("4/abc\r\n\r\n  | Successfully verified SCT...\r\n");
    assert_eq!(terminal.child.wait().unwrap().code(), Some(0));
    let code = std::fs::read_to_string(tmp.path().join("code")).unwrap();
    assert_eq!(code, "4/abc\n");
}

#[test]
fn a_ctrl_c_at_the_login_prompt_ends_cosign_and_scratchsmith() {
    use std::os::unix::process::ExitStatusExt;
    let tmp = tempfile::tempdir().unwrap();
    let Some(mut terminal) = sign_in_a_terminal(LOGIN_PROMPT, tmp.path()) else {
        return;
    };
    terminal.wait_for("Enter verification code: ");
    terminal.type_in(b"\x03");
    let status = terminal.child.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status}");
    let pid = std::fs::read_to_string(tmp.path().join("pid")).unwrap();
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
    assert!(
        stat.is_err() || stat.unwrap().contains(") Z "),
        "cosign runs on"
    );
}

// A registry for `app` at an https address, a second one like it, and a plain http one that counts
// all requests that come to plain http, also those that 2.x still sends there. Each takes a push and serves the image `amd64`. The plain one
// gives the token `PLAIN` at `/token` and refuses `/page` with that word.
struct Https {
    rt: tokio::runtime::Runtime,
    registry: wiremock::MockServer,
    other: wiremock::MockServer,
    plain: wiremock::MockServer,
    fronts: [common::HttpsFront; 2],
    dir: tempfile::TempDir,
    // The digest of the image.
    source: String,
}

// What `Https::run` has stored for the registry.
const NO_LOGIN: &str = "";
const PASSWORD: &str = r#""auth":"dTpzM2NyZXQ=""#;
const IDENTITY: &str = r#""auth":"dTpzM2NyZXQ=","identitytoken":"refresh""#;

const REFUSED: &str =
    "refusing a redirect from https to plain http; make the server that sent it, or \
                       the proxy before it, redirect to https: ";
const WITHOUT_TOKEN: &str = "scratchsmith goes on without a token for ";

impl Https {
    // `None` on a host with no `openssl`.
    fn new() -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        let (rt, registry) = mock_registry();
        let ((_, other), (_, plain)) = (mock_registry(), mock_registry());
        let fronts = common::https_front(dir.path(), [*registry.address(), *other.address()])?;
        let mut source = String::new();
        for server in [&registry, &other, &plain] {
            source = rt.block_on(mount_index_source(server));
        }
        for (at, status) in [("/token", 200), ("/page", 403)] {
            let answer = wiremock::ResponseTemplate::new(status)
                .set_body_json(serde_json::json!({ "token": "PLAIN" }));
            rt.block_on(
                wiremock::Mock::given(wiremock::matchers::path(at))
                    .respond_with(answer)
                    .mount(&plain),
            );
        }
        mount_get(&rt, &other, "/token", u64::MAX, 200, None);
        Some(Https {
            rt,
            registry,
            other,
            plain,
            fronts,
            dir,
            source,
        })
    }

    fn other(&self) -> String {
        format!("https://{}", self.fronts[1].address)
    }

    // Answer `verb` at a path of `server` that matches `at` with a redirect to the same path at `to`.
    fn redirect(&self, server: &wiremock::MockServer, verb: &str, at: &str, to: &str) {
        let to = to.to_string();
        let on = move |req: &wiremock::Request| {
            let query = req.url.query().map_or(String::new(), |q| format!("{q}&"));
            let to = format!("{to}{}?{query}sig=s1gned", req.url.path());
            wiremock::ResponseTemplate::new(307).insert_header("Location", to.as_str())
        };
        self.rt.block_on(
            wiremock::Mock::given(wiremock::matchers::method(verb))
                .and(wiremock::matchers::path_regex(at))
                .respond_with(on)
                .with_priority(1)
                .mount(server),
        );
    }

    // Answer `verb` at `at` of the registry with an upload address at `to`, another one each time.
    fn upload_at(&self, verb: &str, at: &str, to: &str) {
        let to = to.replace("://", "://us3r:s3cret@");
        let count = std::sync::atomic::AtomicUsize::new(0);
        let on = move |_: &wiremock::Request| {
            let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let to = format!("{to}/up/{n}?sig=s1gned");
            wiremock::ResponseTemplate::new(202).insert_header("Location", to.as_str())
        };
        self.rt.block_on(async {
            wiremock::Mock::given(wiremock::matchers::method(verb))
                .and(wiremock::matchers::path(at))
                .respond_with(on)
                .with_priority(1)
                .mount(&self.registry)
                .await;
            for server in [&self.other, &self.plain] {
                for (verb, status) in [("PATCH", 202), ("PUT", 201)] {
                    let answer = wiremock::ResponseTemplate::new(status);
                    wiremock::Mock::given(wiremock::matchers::method(verb))
                        .and(wiremock::matchers::path_regex("^/up/"))
                        .respond_with(answer.insert_header("Location", "/upload"))
                        .mount(server)
                        .await;
                }
            }
        });
    }

    // Run `command` against the registry: `push`, `index` of the image by its tag, `index @` by its
    // digest, or `verify`, also with `@`. Returns the exit code and stderr.
    fn run(&self, command: &str, login: &str, bin: &str) -> (Option<i32>, String) {
        self.run_at(self.fronts[0].address, command, login, bin)
    }

    // As `run`, with the registry at `host`.
    fn run_at(
        &self,
        host: std::net::SocketAddr,
        command: &str,
        login: &str,
        bin: &str,
    ) -> (Option<i32>, String) {
        let (all, source) = (format!("{host}/app:all"), format!("{host}/app:amd64"));
        let digest = format!("{host}/app@{}", self.source);
        let args = match command {
            "push" => vec![
                "pack",
                "--verbose",
                "--packages",
                "none",
                "--push",
                &all,
                bin,
            ],
            "index" => vec!["index", &all, &source],
            "index @" => vec!["index", &all, &digest],
            _ => vec![
                "verify",
                if command == "verify @" {
                    &digest
                } else {
                    &source
                },
                "--certificate-identity",
                "x",
                "--certificate-oidc-issuer",
                "https://example.com",
            ],
        };
        let home = self.dir.path();
        let logins = match login {
            NO_LOGIN => "{}".to_string(),
            login => format!(r#"{{"auths":{{"{host}":{{{login}}}}}}}"#),
        };
        std::fs::write(home.join("config.json"), logins).unwrap();
        let found = r#"echo '[{"critical":{"type":"https://sigstore.dev/cosign/sign/v1"}}]'"#;
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .env("HOME", home)
            .env("DOCKER_CONFIG", home)
            .env("PATH", fake_tools(home, &[("cosign", found)]))
            .env("SSL_CERT_FILE", &self.fronts[0].cert)
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), stderr)
    }

    // No request came to the plain server, and nothing that it says went anywhere.
    fn assert_plain_not_asked(&self, what: &str, stderr: &str) {
        assert_eq!(received(&self.rt, &self.plain), 0, "{what}: {stderr}");
        assert!(!stderr.contains("PLAIN"), "{what}: {stderr}");
        assert!(!stderr.contains("s1gned"), "{what}: {stderr}");
        for server in [&self.registry, &self.other] {
            for r in self.rt.block_on(server.received_requests()).unwrap() {
                let auth = r.headers.get("authorization");
                let plain = auth.is_some_and(|a| a.to_str().unwrap().contains("PLAIN"));
                assert!(!plain, "{what}: {r:?}");
            }
        }
    }
}

#[test]
fn an_https_registry_cannot_redirect_a_write_or_a_read_by_tag_to_plain_http() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    for (command, verb, at) in [
        ("push", "POST", "^/v2/app/blobs/uploads/"),
        ("push", "PATCH", "^/upload"),
        ("push", "PUT", "^/upload"),
        ("push", "PUT", "^/v2/app/manifests/"),
        ("index", "PUT", "^/v2/app/manifests/"),
        ("index", "GET", "^/v2/app/manifests/amd64"),
        ("verify", "GET", "^/v2/app/manifests/amd64"),
    ] {
        // To another https server that is asked, to the plain one, and to that one by the other.
        for (first, second) in [(false, false), (true, false), (false, true)] {
            let Some(https) = Https::new() else {
                skip_required("no openssl that makes a certificate");
                return;
            };
            let plain = https.plain.uri();
            let to = if first { plain.clone() } else { https.other() };
            https.redirect(&https.registry, verb, at, &to);
            if second {
                https.redirect(&https.other, verb, at, &plain);
            }
            let (code, stderr) = https.run(command, NO_LOGIN, bin);
            let what = format!("{command} {verb} {at}, {first} {second}");
            let refused = first || second;
            assert_eq!(code, Some(i32::from(refused)), "{what}: {stderr}");
            // Once: the text is long.
            assert_eq!(
                stderr.matches(&format!("{REFUSED}{plain}/")).count(),
                usize::from(refused),
                "{what}: {stderr}"
            );
            let at_other = received(&https.rt, &https.other);
            assert_eq!(at_other > 0, !first, "{what}: {stderr}");
            https.assert_plain_not_asked(&what, &stderr);
        }
    }
}

#[test]
fn a_blob_check_that_is_redirected_to_plain_http_uploads_the_blob() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let Some(https) = Https::new() else {
        skip_required("no openssl that makes a certificate");
        return;
    };
    https.redirect(
        &https.registry,
        "HEAD",
        "^/v2/app/blobs/",
        &https.plain.uri(),
    );
    let (code, stderr) = https.run("push", NO_LOGIN, bin.to_str().unwrap());
    assert_eq!(code, Some(0), "{stderr}");
    let why = format!("({REFUSED}{}/v2/app/blobs/sha256:", https.plain.uri());
    assert_eq!(stderr.matches(&why).count(), 2, "{stderr}");
    let seen = https
        .rt
        .block_on(https.registry.received_requests())
        .unwrap();
    let uploads = seen
        .iter()
        .filter(|r| r.method.as_str() == "PUT" && r.url.path() == "/upload");
    assert_eq!(uploads.count(), 2, "{stderr}");
    https.assert_plain_not_asked("push", &stderr);
}

#[test]
fn a_read_by_digest_that_is_redirected_to_plain_http_goes_on_with_one_warning() {
    // TASK-1122. The bytes are compared with the digest, so the address does not decide the result.
    let (manifest, config) = ("^/v2/app/manifests/sha256:", "^/v2/app/blobs/sha256:");
    for (command, paths) in [
        ("index @", vec![manifest, config]),
        ("index @", vec![manifest]),
        ("index @", vec![config]),
        ("index", vec![config]),
        ("verify @", vec![manifest]),
    ] {
        // Whether the registry has https, and if the redirect goes to the plain server at once, by the
        // other https server, or not at all.
        for (tls, first, second) in [
            (true, true, false),
            (true, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            let Some(https) = Https::new() else {
                skip_required("no openssl that makes a certificate");
                return;
            };
            let plain = https.plain.uri();
            for at in &paths {
                let to = if first { plain.clone() } else { https.other() };
                https.redirect(&https.registry, "GET", at, &to);
                if second {
                    https.redirect(&https.other, "GET", at, &plain);
                }
            }
            let host = if tls {
                https.fronts[0].address
            } else {
                *https.registry.address()
            };
            let (code, stderr) = https.run_at(host, command, NO_LOGIN, "");
            let what = format!("{command} {paths:?}, {tls} {first} {second}");
            assert_eq!(code, Some(0), "{what}: {stderr}");
            let asked = if first || second { paths.len() } else { 0 };
            assert_eq!(received(&https.rt, &https.plain), asked, "{what}: {stderr}");
            let warned = usize::from(tls && asked > 0);
            let (start, end) = (
                format!(
                    "warning: {host} has https, but a read by digest is redirected to a plain http \
                     address ({plain}{}",
                    paths[0].trim_start_matches('^')
                ),
                "). That is deprecated, and 3.0 will refuse it. Make the server that sent the \
                 redirect, or the proxy before it, redirect to https",
            );
            let lines = stderr
                .lines()
                .filter(|l| l.starts_with(&start) && l.ends_with(end));
            assert_eq!(lines.count(), warned, "{what}: {stderr}");
            assert_eq!(
                stderr.matches("plain http").count(),
                warned,
                "{what}: {stderr}"
            );
            assert!(!stderr.contains("s1gned"), "{what}: {stderr}");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One table, for each step of an upload.
fn an_upload_address_at_plain_http_is_used_with_one_warning() {
    // TASK-1124. The answer to the start of an upload names the address of the PATCH, and the answer to
    // the PATCH that of the PUT. After a 200 to the PATCH, oci-client starts again with a single PUT.
    // oci-client sends a layer in one PATCH for each 4 MiB, so the programs have a known size and need no
    // library of the host. The noise is there because the layer is compressed.
    let tmp = tempfile::tempdir().unwrap();
    let (small, large) = (tmp.path().join("small"), tmp.path().join("large"));
    let mut program = common::tiny_static_elf();
    std::fs::write(&small, &program).unwrap();
    let noise = std::iter::successors(Some(1u64), |n| {
        let n = n ^ (n << 13);
        let n = n ^ (n >> 7);
        Some(n ^ (n << 17))
    });
    program.extend(noise.take(5 << 17).flat_map(u64::to_le_bytes));
    std::fs::write(&large, &program).unwrap();
    let start = "/v2/app/blobs/uploads/";
    for (verb, at, again, bin, sent) in [
        ("POST", start, false, &small, ["PATCH", "PATCH"]),
        ("PATCH", "/upload", false, &small, ["PUT", "PUT"]),
        // The answer to the first PATCH of the layer names the address of the second.
        ("PATCH", "/upload", false, &large, ["PATCH", "PUT"]),
        // Only the layer starts again, and its second start names the address.
        ("POST", start, true, &small, ["PUT", "PATCH"]),
    ] {
        let bin = bin.to_str().unwrap();
        // Whether the registry has https, whether the address has plain http, and the login that the
        // registry asks for.
        for (tls, to_plain, login) in [
            (true, true, None),
            (true, true, Some("Basic")),
            (true, true, Some("Bearer")),
            (true, false, None),
            (false, true, None),
        ] {
            let Some(https) = Https::new() else {
                skip_required("no openssl that makes a certificate");
                return;
            };
            let plain = https.plain.uri();
            let to = if to_plain {
                plain.clone()
            } else {
                https.other()
            };
            if again {
                for (verb, at, status) in [("POST", start, 202), ("PATCH", "/upload", 200)] {
                    let answer = wiremock::ResponseTemplate::new(status);
                    https.rt.block_on(
                        wiremock::Mock::given(wiremock::matchers::method(verb))
                            .and(wiremock::matchers::path(at))
                            .respond_with(answer.insert_header("Location", "/upload"))
                            .up_to_n_times(1)
                            .with_priority(1)
                            .mount(&https.registry),
                    );
                }
            }
            https.upload_at(verb, at, &to);
            if let Some(scheme) = login {
                let asks = format!(r#"{scheme} realm="{}/token",service="s""#, https.other());
                let asks = Some(("WWW-Authenticate", asks.as_str()));
                mount_get(&https.rt, &https.registry, "/v2/", u64::MAX, 401, asks);
            }
            let host = if tls {
                https.fronts[0].address
            } else {
                *https.registry.address()
            };
            let stored = login.map_or(NO_LOGIN, |_| PASSWORD);
            let (code, stderr) = https.run_at(host, "push", stored, bin);
            let what = format!("{verb} {bin}, again {again}, {tls} {to_plain} {login:?}");
            assert_eq!(code, Some(0), "{what}: {stderr}");
            // The registry gets the login with each upload, and the other address none.
            let auth = |r: &wiremock::Request| {
                let auth = r.headers.get("authorization");
                auth.map(|a| a.to_str().unwrap().to_string())
            };
            let want = login.map(|scheme| match scheme {
                "Basic" => "Basic dTpzM2NyZXQ=".to_string(),
                _ => "Bearer tok".to_string(),
            });
            let at_registry = https
                .rt
                .block_on(https.registry.received_requests())
                .unwrap();
            let starts: Vec<_> = at_registry
                .iter()
                .filter(|r| r.url.path() == start)
                .collect();
            assert_eq!(starts.len(), if again { 3 } else { 2 }, "{what}: {stderr}");
            assert!(starts.iter().all(|r| auth(r) == want), "{what}: {stderr}");
            // The layer and the config.
            let server = if to_plain { &https.plain } else { &https.other };
            let seen = https.rt.block_on(server.received_requests()).unwrap();
            assert!(seen.iter().all(|r| auth(r).is_none()), "{what}: {stderr}");
            let seen: Vec<_> = seen
                .iter()
                .map(|r| (r.method.as_str(), r.url.path()))
                .collect();
            assert_eq!(
                seen,
                [(sent[0], "/up/0"), (sent[1], "/up/1")],
                "{what}: {stderr}"
            );
            let warned = usize::from(tls && to_plain);
            let line = format!(
                "warning: {host} has https, but names a plain http address for an upload \
                 ({plain}/up/0). That is deprecated, and 3.0 will refuse it. Make the registry, or the \
                 proxy before it, name an https address"
            );
            let lines = stderr.lines().filter(|l| *l == line);
            assert_eq!(lines.count(), warned, "{what}: {stderr}");
            assert_eq!(
                stderr.matches("plain http").count(),
                warned,
                "{what}: {stderr}"
            );
            for secret in ["s1gned", "us3r", "s3cret"] {
                assert!(!stderr.contains(secret), "{what}: {stderr}");
            }
        }
    }
}

#[test]
fn an_https_registry_gets_no_anonymous_token_from_plain_http() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    // The realm, whether the registry needs the token, and the exit code of a push.
    for (realm, needed, want) in [
        ("{plain}/token", true, 1),
        ("{plain}/token", false, 0),
        ("{plain}/page", false, 0),
        ("{other}/to-plain", true, 1),
        ("{other}/to-plain", false, 0),
        // Here oci-client asks for the token, and only if the registry needs it.
        ("{registry}/to-plain", true, 1),
        ("{registry}/to-plain", false, 0),
        // These are asked.
        ("{other}/token", true, 0),
        ("{other}/to-https", true, 0),
        ("{registry}/to-https", true, 0),
    ] {
        let Some(https) = Https::new() else {
            skip_required("no openssl that makes a certificate");
            return;
        };
        let (rt, plain) = (&https.rt, https.plain.uri());
        let to_plain = format!("{plain}/token?sig=s1gned");
        let to_https = format!("{}/token", https.other());
        for server in [&https.registry, &https.other] {
            for (at, to) in [("/to-plain", &to_plain), ("/to-https", &to_https)] {
                mount_get(rt, server, at, u64::MAX, 307, Some(("Location", to)));
            }
        }
        let url = realm
            .replace("{plain}", &plain)
            .replace("{other}", &https.other())
            .replace(
                "{registry}",
                &format!("https://{}", https.fronts[0].address),
            );
        if needed {
            need_token(rt, &https.registry, &url, "tok");
        } else {
            let bearer = format!(r#"Bearer realm="{url}",service="s""#);
            let asks = Some(("WWW-Authenticate", bearer.as_str()));
            mount_get(rt, &https.registry, "/v2/", u64::MAX, 401, asks);
        }
        let (code, stderr) = https.run("push", NO_LOGIN, bin);
        let what = format!("{realm}, needed {needed}");
        assert_eq!(code, Some(want), "{what}: {stderr}");
        let host = https.fronts[0].address;
        let why = if realm.starts_with("{plain}") {
            format!("warning: {host} names the token server {url}, which is not https; ")
        } else {
            format!("{REFUSED}{plain}/token")
        };
        let at_registry = realm.starts_with("{registry}");
        let refused = !realm.ends_with("/to-https") && realm != "{other}/token";
        let asked = needed || !at_registry;
        assert_eq!(stderr.contains(&why), refused && asked, "{what}: {stderr}");
        assert_eq!(
            stderr.contains(&format!("{WITHOUT_TOKEN}{host}")),
            refused && !at_registry,
            "{what}: {stderr}"
        );
        https.assert_plain_not_asked(&what, &stderr);
        // The other commands open the session the same way.
        if !needed {
            for command in ["index", "verify"] {
                let (code, stderr) = https.run(command, NO_LOGIN, bin);
                assert_eq!(code, Some(0), "{command} {what}: {stderr}");
                assert_eq!(
                    stderr.contains(&why),
                    !at_registry,
                    "{command} {what}: {stderr}"
                );
                https.assert_plain_not_asked(&what, &stderr);
            }
        }
    }
}

#[test]
fn a_login_check_that_is_redirected_to_plain_http_stops_only_a_login() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let bin = bin.to_str().unwrap();
    for through_other in [false, true] {
        let Some(https) = Https::new() else {
            skip_required("no openssl that makes a certificate");
            return;
        };
        let plain = https.plain.uri();
        let to = if through_other {
            https.other()
        } else {
            plain.clone()
        };
        https.redirect(&https.registry, "GET", "^/v2/$", &to);
        https.redirect(&https.other, "GET", "^/v2/$", &plain);
        let host = https.fronts[0].address;
        let why = format!("asking https://{host}/v2/ for an auth challenge: {REFUSED}{plain}/v2/");
        for (login, want) in [(NO_LOGIN, 0), (PASSWORD, 1), (IDENTITY, 1)] {
            for command in ["push", "index", "verify"] {
                let what = format!("{command} with {login:?}, {through_other}");
                let (code, stderr) = https.run(command, login, bin);
                assert_eq!(code, Some(want), "{what}: {stderr}");
                let start = if want == 0 { "warning: " } else { "error: " };
                assert!(
                    stderr.contains(&format!("{start}{why}")),
                    "{what}: {stderr}"
                );
                assert_eq!(
                    stderr.contains(WITHOUT_TOKEN),
                    want == 0,
                    "{what}: {stderr}"
                );
                https.assert_plain_not_asked(&what, &stderr);
            }
        }
    }
}

#[test]
fn a_local_http_registry_can_redirect_to_any_http_address() {
    // 192.0.2.1 is an address for documentation. The proxy that answers for it is a mock.
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let away = "http://192.0.2.1";
    let (rt, server) = mock_registry();
    let (_, proxy) = mock_registry();
    mount_get(&rt, &proxy, "/token", u64::MAX, 200, None);
    need_token(&rt, &server, &format!("{away}/token"), "tok");
    let challenge = format!(r#"Bearer realm="{away}/token",service="s""#);
    let asks = Some(("WWW-Authenticate", challenge.as_str()));
    mount_get(&rt, &proxy, "/v2/", u64::MAX, 401, asks);
    let to = |at: &str| {
        let to = format!("{away}{at}");
        wiremock::ResponseTemplate::new(307).insert_header("Location", to.as_str())
    };
    rt.block_on(async {
        for (verb, at) in [("GET", "/v2/"), ("PUT", "/v2/app/manifests/1")] {
            wiremock::Mock::given(wiremock::matchers::method(verb))
                .and(wiremock::matchers::path(at))
                .respond_with(to(at))
                .with_priority(1)
                .mount(&server)
                .await;
        }
    });
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--push"])
        .arg(format!("{}/app:1", server.address()))
        .arg(bin)
        .env("HOME", tmp.path())
        .env("DOCKER_CONFIG", tmp.path())
        .env("http_proxy", proxy.uri())
        .env("no_proxy", "127.0.0.1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let seen = rt.block_on(proxy.received_requests()).unwrap();
    let seen: Vec<_> = seen.iter().map(|r| r.url.path().to_string()).collect();
    assert_eq!(seen, ["/v2/", "/token", "/v2/app/manifests/1"], "{stderr}");
}

// Make `server` refuse each request without the newest token of `tokens`, and each token after `uses`
// requests. Token `n` is `tok-n`, and `tokens` gives at most `last`. The refusal of an old token names
// `later` as the realm, and `/v2/` names `tokens`.
fn mount_expiring(
    rt: &tokio::runtime::Runtime,
    server: &wiremock::MockServer,
    tokens: &wiremock::MockServer,
    later: &wiremock::MockServer,
    (uses, last): (u32, u32),
) {
    use std::sync::{Arc, Mutex};
    use wiremock::{matchers::path, Mock, Request, ResponseTemplate};
    let challenge = |at: &wiremock::MockServer| format!(r#"Bearer realm="{}/token""#, at.uri());
    let state = Arc::new(Mutex::new((0, 0)));
    let issued = state.clone();
    let token = move |_: &Request| {
        let mut state = issued.lock().unwrap();
        if state.0 == last {
            return ResponseTemplate::new(403).set_body_string("no more");
        }
        *state = (state.0 + 1, 0);
        let token = format!("tok-{}", state.0);
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": token }))
    };
    let refused = move |r: &Request| {
        if ["/v2/", "/token"].contains(&r.url.path()) {
            return false;
        }
        let mut state = state.lock().unwrap();
        state.1 += 1;
        let login = r.headers.get("authorization");
        let newest = format!("Bearer tok-{}", state.0);
        state.1 > uses || login.is_none_or(|l| l.to_str().unwrap() != newest)
    };
    let ask = |at| ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge(at));
    rt.block_on(async {
        Mock::given(path("/token"))
            .respond_with(token)
            .mount(tokens)
            .await;
        Mock::given(path("/v2/"))
            .respond_with(ask(tokens))
            .mount(server)
            .await;
        Mock::given(refused)
            .respond_with(ask(later))
            .with_priority(1)
            .mount(server)
            .await;
    });
}

// Push to `server` with this `auths` entry (`PASSWORD` or `IDENTITY`), if any.
fn push_as(server: &wiremock::MockServer, bin: &str, entry: Option<&str>) -> (Option<i32>, String) {
    let tmp = tempfile::tempdir().unwrap();
    let host = server.address();
    if let Some(entry) = entry {
        let config = format!(r#"{{"auths":{{"{host}":{{{entry}}}}}}}"#);
        std::fs::write(tmp.path().join("config.json"), config).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(["pack", "--packages", "none", "--push"])
        .args([&format!("{host}/app:1"), bin])
        .env("HOME", tmp.path())
        .env("DOCKER_CONFIG", tmp.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr)
}

// TASK-1071. Each token is good for two requests, so the upload of the layer is refused first. The
// refusals name another realm, which must get nothing. The program must be small: oci-client uploads a
// large layer in parts.
#[test]
fn a_push_that_outlives_its_token_gets_the_next_one_the_same_way() {
    let dir = tempfile::tempdir().unwrap();
    let Some(bin) = common::small_program(dir.path()) else {
        skip_required("no id binary to pack");
        return;
    };
    for entry in [Some(PASSWORD), Some(IDENTITY), None] {
        let (rt, server) = mock_registry();
        let [tokens, evil] = [(); 2].map(|()| rt.block_on(wiremock::MockServer::start()));
        mount_expiring(&rt, &server, &tokens, &evil, (2, u32::MAX));
        let (code, stderr) = push_as(&server, bin.to_str().unwrap(), entry);
        assert_eq!(code, Some(0), "{entry:?}: {stderr}");
        assert!(!stderr.contains("warning"), "{entry:?}: {stderr}");
        assert_eq!(received(&rt, &evil), 0, "{entry:?}");

        // Nine requests, two for each token.
        let asked = rt.block_on(tokens.received_requests()).unwrap();
        assert_eq!(asked.len(), 5, "{entry:?}");
        for ask in &asked {
            let first = &asked[0];
            assert_eq!((&ask.method, &ask.url), (&first.method, &first.url));
            assert_eq!(ask.body, first.body);
            let login = ask.headers.get("authorization");
            let want = (entry == Some(PASSWORD)).then_some(LOGIN);
            assert_eq!(login.map(|l| l.to_str().unwrap()), want, "{entry:?}");
        }
        let identity = String::from_utf8_lossy(&asked[4].body).contains("refresh_token=refresh");
        assert_eq!(identity, entry == Some(IDENTITY));

        // The refused upload and the next try hold the same bytes, and they are the layer.
        let seen = rt.block_on(server.received_requests()).unwrap();
        let sent = |verb: &str| -> Vec<&wiremock::Request> {
            seen.iter().filter(|r| r.method.as_str() == verb).collect()
        };
        let layer: Vec<_> = sent("PATCH");
        assert_eq!(layer.len(), 4, "{entry:?}");
        assert!(layer[0].body == layer[1].body, "{entry:?}");
        let digest = format!("sha256:{}", common::sha256_hex(&layer[1].body));
        let manifest: serde_json::Value =
            serde_json::from_slice(&sent("PUT").last().unwrap().body).unwrap();
        assert_eq!(manifest["layers"][0]["digest"], digest, "{entry:?}");
    }
}

// Without a login and with the token server at the registry's own address, oci-client gets each token.
#[test]
fn oci_client_renews_the_token_that_it_got_itself() {
    let dir = tempfile::tempdir().unwrap();
    let Some(bin) = common::small_program(dir.path()) else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    mount_expiring(&rt, &server, &server, &server, (2, u32::MAX));
    let (code, stderr) = push_as(&server, bin.to_str().unwrap(), None);
    assert_eq!(code, Some(0), "{stderr}");
    let seen = rt.block_on(server.received_requests()).unwrap();
    let logins: std::collections::BTreeSet<_> = seen
        .iter()
        .filter(|r| r.method.as_str() == "PATCH" || r.method.as_str() == "PUT")
        .filter_map(|r| r.headers.get("authorization"))
        .collect();
    assert!(logins.len() > 1, "{logins:?}");
}

#[test]
fn a_token_that_cannot_be_renewed_fails_the_push_and_never_drops_the_login() {
    let dir = tempfile::tempdir().unwrap();
    let Some(bin) = common::small_program(dir.path()) else {
        skip_required("no id binary to pack");
        return;
    };
    // The token server refuses the second exchange, or the registry refuses every token.
    for (uses, last) in [(2, 1), (0, u32::MAX)] {
        for entry in [PASSWORD, IDENTITY] {
            let (rt, server) = mock_registry();
            let tokens = rt.block_on(wiremock::MockServer::start());
            mount_expiring(&rt, &server, &tokens, &tokens, (uses, last));
            let (code, stderr) = push_as(&server, bin.to_str().unwrap(), Some(entry));
            assert_eq!(code, Some(1), "{stderr}");
            let host = server.address();
            let why =
                format!("warning: {host} refused the token, and scratchsmith got no new one: ");
            let warned = stderr.lines().filter(|l| l.starts_with(&why)).count();
            assert_eq!(warned, usize::from(last == 1), "{stderr}");
            assert_eq!(stderr.contains("403 Forbidden"), last == 1, "{stderr}");
            assert!(!stderr.contains("s3cret") && !stderr.contains("refresh_token"));

            let seen = rt.block_on(server.received_requests()).unwrap();
            let after: Vec<_> = seen.iter().filter(|r| r.url.path() != "/v2/").collect();
            assert!(after
                .iter()
                .all(|r| r.headers.contains_key("authorization")));
            // HEAD and POST pass and PATCH is refused once, or HEAD and POST are refused twice each.
            let want = if last == 1 { (3, 2) } else { (4, 3) };
            assert_eq!((after.len(), received(&rt, &tokens)), want, "{stderr}");
        }
    }
}

// A syft that writes an SPDX document, whose time and namespace change with each run, and `{}` in any other
// format. It logs its arguments to `$SYFT_ASKED`. `$NAMED` puts the private folder of the pack in the
// namespace: with `always`, or with `unflagged` only if it got no name for the source.
const SPDX_SYFT: &str = r#"echo "$*" >> "$SYFT_ASKED"
folder=x
pack=$(basename "$(dirname "${1#dir:}")")
case "$NAMED $*" in "always "*) folder=$pack;; "unflagged "*--source-name*) ;; "unflagged "*) folder=$pack;; esac
for a; do case "$a" in
    spdx-json=*) printf '{"spdxVersion":"SPDX-2.3","name":"n","documentNamespace":"https://s/%s-%s","creationInfo":{"created":"%s"},"packages":[]}' \
        "$folder" "$(date +%s%N)" "$(date +%s%N)" > "${a#*=}" ;;
    *=*) echo '{}' > "${a#*=}" ;;
esac; done"#;

// One pack to `server` from `dir` with `SPDX_SYFT` and a cosign that logs to `asked`.
fn push_spdx(dir: &std::path::Path, server: &wiremock::MockServer, args: &[&str]) -> Command {
    let tools = [("cosign", r#"echo "$*" >> "$ASKED""#), ("syft", SPDX_SYFT)];
    let path = fake_tools(dir, &tools);
    let untagged = args.contains(&"--push-untagged");
    let private = dir.join("private");
    std::fs::create_dir_all(&private).unwrap();
    let mut pack = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    pack.args(["pack", "--packages", "none", "--push"])
        .arg(format!(
            "{}/app{}",
            server.address(),
            if untagged { "" } else { ":1" }
        ))
        .args(args)
        .arg(small_fixture().unwrap())
        .current_dir(dir)
        .env("PATH", path)
        .env("HOME", dir)
        .env("DOCKER_CONFIG", dir)
        .env("TMPDIR", private)
        .env("ASKED", dir.join("asked"))
        .env("SYFT_ASKED", dir.join("syft-asked"));
    pack
}

// The last part of the path and the body of each manifest that `server` got.
fn manifests(
    rt: &tokio::runtime::Runtime,
    server: &wiremock::MockServer,
) -> Vec<(String, Vec<u8>)> {
    let requests = rt.block_on(server.received_requests()).unwrap();
    let puts = requests.iter().filter(|r| r.method.as_str() == "PUT");
    puts.filter_map(|r| {
        let name = r.url.path().strip_prefix("/v2/app/manifests/")?;
        Some((name.to_string(), r.body.clone()))
    })
    .collect()
}

fn digest_of(body: &[u8]) -> String {
    format!("sha256:{}", common::sha256_hex(body))
}

// decision-315. The image keeps the digest that it has without the option, two packs give one index, and
// the tag is the last thing that is written.
#[test]
fn a_push_with_the_sbom_for_docker_names_the_same_index_each_time() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let push = |args: &[&str]| {
        let (rt, server) = mock_registry();
        let out = push_spdx(tmp.path(), &server, args).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{args:?}: {said}");
        let repo = format!("{}/app", server.address());
        let stdout = String::from_utf8(out.stdout).unwrap();
        (manifests(&rt, &server), stdout, repo)
    };
    let (plain, stdout, _) = push(&["--sbom", "--format", "json"]);
    let [(tag, image)] = &plain[..] else {
        panic!("not one manifest: {plain:?}");
    };
    assert_eq!(tag, "1");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(report["docker_sbom"].is_null(), "{report}");
    let asked = std::fs::read_to_string(tmp.path().join("syft-asked")).unwrap();
    assert!(!asked.contains("spdx-json"), "{asked}");

    let (first, stdout, repo) = push(&["--sbom", "--push-docker-sbom", "--format", "json"]);
    let names: Vec<&str> = first.iter().map(|(name, _)| name.as_str()).collect();
    let [_, (_, attestation), (_, index)] = &first[..] else {
        panic!("not three manifests: {names:?}");
    };
    assert_eq!(names, [&digest_of(image), &digest_of(attestation), "1"]);
    assert_eq!(&first[0].1, image);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["pushed"], format!("{repo}:1"));
    assert_eq!(
        report["docker_sbom"],
        serde_json::json!({
            "index": format!("{repo}@{}", digest_of(index)),
            "image": format!("{repo}@{}", digest_of(image)),
        })
    );
    let listed: serde_json::Value = serde_json::from_slice(index).unwrap();
    for (at, body) in [(0, image), (1, attestation)] {
        let entry = &listed["manifests"][at];
        assert_eq!(entry["digest"], digest_of(body));
        assert_eq!(entry["size"], body.len());
    }
    assert_eq!(listed["manifests"][0]["platform"]["os"], "linux");

    let (second, text, _) = push(&["--sbom", "--push-docker-sbom"]);
    assert_eq!(second, first);
    let (index, image) = (digest_of(index), digest_of(image));
    let line = format!(
        "pushed the SBOM in Docker's form: the tag names the index {index}, the image is {image}\n"
    );
    assert!(text.contains(&line), "{text}");

    // From the config, and with no tag.
    std::fs::write(
        tmp.path().join("scratchsmith.toml"),
        "sbom = true\npush-docker-sbom = true\n",
    )
    .unwrap();
    let (untagged, text, _) = push(&["--push-untagged", "--config", "scratchsmith.toml"]);
    let names: Vec<&str> = untagged.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, [&image, &digest_of(attestation), &index]);
    let line = format!("Docker's form: the index is {index}, the image is {image}\n");
    assert!(text.contains(&line), "{text}");
}

// What is refused, the request, the status, if the push has no tag, and what stderr says and does not say.
type Refusal<'a> = (
    &'a str,
    Box<dyn Fn(&wiremock::Request) -> bool + Send + Sync>,
    u16,
    bool,
    &'a [&'a str],
    &'a [&'a str],
);

// Each thing that the option adds, and the image itself, refused in turn. It is certain that the tag stays
// only if the push fails before the index, or if the registry answers the index with a 4xx.
#[allow(clippy::too_many_lines)] // One table.
#[test]
fn a_registry_that_refuses_a_part_of_the_docker_sbom_keeps_its_tag() {
    use wiremock::{Mock, Request, ResponseTemplate};
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let docker = "error: pushing the SBOM in Docker's form to";
    let (kept, hint) = (
        ". The tag was not changed",
        ". Some registries do not take this kind of manifest: drop --push-docker-sbom to push the \
         image alone\n",
    );
    let statement = |r: &Request| {
        r.method.as_str() == "PATCH" && r.body.starts_with(br#"{"_type":"https://in-toto.io/"#)
    };
    let manifest = |r: &Request, what: &str| {
        let body = String::from_utf8_lossy(&r.body);
        r.url.path().contains("/manifests/") && r.method.as_str() == "PUT" && body.contains(what)
    };
    let image = move |r: &Request| manifest(r, "rootfs") || manifest(r, "image.layer.v1.tar+gzip");
    let attestation = move |r: &Request| manifest(r, "in-toto");
    let index = move |r: &Request| manifest(r, "image.index.v1+json");
    let empty = |r: &Request| r.method.as_str() == "PATCH" && r.body == b"{}";
    let cases: [Refusal; 9] = [
        (
            "empty config",
            Box::new(empty),
            400,
            false,
            &[docker, kept, hint],
            &[],
        ),
        (
            "SBOM",
            Box::new(statement),
            400,
            false,
            &[docker, kept, hint],
            &[],
        ),
        (
            "image",
            Box::new(image),
            400,
            false,
            &["error: pushing to "],
            &[docker, kept, hint],
        ),
        (
            "attestation",
            Box::new(attestation),
            400,
            false,
            &[docker, kept, hint],
            &[],
        ),
        // About the login, not the kind of manifest.
        (
            "attestation",
            Box::new(attestation),
            403,
            false,
            &[docker, kept],
            &[hint],
        ),
        (
            "attestation",
            Box::new(attestation),
            500,
            false,
            &[docker, kept, hint],
            &[],
        ),
        (
            "index",
            Box::new(index),
            404,
            false,
            &[docker, kept, hint],
            &[],
        ),
        // The registry can have stored the index before it failed.
        (
            "index",
            Box::new(index),
            500,
            false,
            &[docker, hint],
            &[kept],
        ),
        (
            "index",
            Box::new(index),
            400,
            true,
            &[docker, hint],
            &[kept],
        ),
    ];
    for (what, refused, status, untagged, says, not) in cases {
        let (rt, server) = mock_registry();
        rt.block_on(
            Mock::given(refused)
                .respond_with(ResponseTemplate::new(status).set_body_string("no"))
                .with_priority(1)
                .mount(&server),
        );
        let tmp = tempfile::tempdir().unwrap();
        let mut args = vec!["--sbom", "--push-docker-sbom", "--sign"];
        args.extend(untagged.then_some("--push-untagged"));
        let out = push_spdx(tmp.path(), &server, &args).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{what} {status}: {said}");
        for text in says {
            assert!(said.contains(text), "{what} {status}: {text}: {said}");
        }
        for text in not {
            assert!(!said.contains(text), "{what} {status}: {text}: {said}");
        }
        let tagged = manifests(&rt, &server).iter().any(|(name, _)| name == "1");
        assert_eq!(tagged, what == "index" && !untagged, "{what} {status}");
        let asked = std::fs::read_to_string(tmp.path().join("asked")).unwrap_or_default();
        assert!(!asked.contains("sign "), "{what} {status}: {asked}");
    }
}

// An answer that names another digest counts for each of the three manifests.
#[test]
fn another_digest_for_a_part_of_the_docker_sbom_fails_sign_and_warns_without_it() {
    use wiremock::{Mock, Request, ResponseTemplate};
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let other = format!("sha256:{}", "0".repeat(64));
    for part in ["image.layer.v1.tar+gzip", "in-toto", "image.index.v1+json"] {
        for sign in [false, true] {
            let (rt, server) = mock_registry();
            let about = move |r: &Request| {
                r.url.path().contains("/manifests/")
                    && String::from_utf8_lossy(&r.body).contains(part)
            };
            let answer = ResponseTemplate::new(201).insert_header("Docker-Content-Digest", &*other);
            rt.block_on(
                Mock::given(about)
                    .respond_with(answer)
                    .with_priority(1)
                    .mount(&server),
            );
            let tmp = tempfile::tempdir().unwrap();
            let mut args = vec!["--sbom", "--push-docker-sbom"];
            args.extend(sign.then_some("--sign"));
            let out = push_spdx(tmp.path(), &server, &args).output().unwrap();
            let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
            assert_eq!(out.status.code(), Some(i32::from(sign)), "{part}: {said}");
            let says = if sign {
                "cannot sign: the registry reported digest"
            } else {
                "warning: the registry reported digest"
            };
            assert!(said.contains(says), "{part}: {said}");
            let asked = std::fs::read_to_string(tmp.path().join("asked")).unwrap_or_default();
            assert!(!asked.contains("sign "), "{part}: {asked}");
        }
    }
}

// TASK-1057: `--sign` signs and attests the index, and `verify` takes the digest that `signed` names.
#[test]
fn a_signed_push_with_the_sbom_for_docker_passes_verify() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    let (rt, server) = mock_registry();
    let tmp = tempfile::tempdir().unwrap();
    let args = ["--sbom", "--push-docker-sbom", "--sign", "--format", "json"];
    let out = push_spdx(tmp.path(), &server, &args).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let signed = report["signed"].as_str().unwrap();
    assert_eq!(report["docker_sbom"]["index"], signed);
    let asked = std::fs::read_to_string(tmp.path().join("asked")).unwrap();
    assert!(asked.contains(&format!("sign --yes {signed}\n")), "{asked}");
    let attest = asked.lines().find(|l| l.starts_with("attest ")).unwrap();
    assert!(attest.ends_with(signed), "{asked}");

    let pushed = manifests(&rt, &server);
    for (name, body) in [&pushed[2], &(digest_of(&pushed[2].1), pushed[2].1.clone())] {
        rt.block_on(
            wiremock::Mock::given(wiremock::matchers::path(format!(
                "/v2/app/manifests/{name}"
            )))
            .and(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(body.clone(), "application/vnd.oci.image.index.v1+json"),
            )
            .mount(&server),
        );
    }
    for sbom in [false, true] {
        let mut args = vec!["verify", signed];
        args.extend([
            "--certificate-identity",
            "me",
            "--certificate-oidc-issuer",
            "https://i",
        ]);
        args.extend(sbom.then_some("--sbom"));
        let (code, stderr, _) = run_with_login(&rt, &server, &args);
        assert_eq!(code, Some(0), "--sbom {sbom}: {stderr}");
    }
}

// A cosign that keeps each attestation under `$SEEN`, by its type and digest, and confirms only those.
const KEEPING_COSIGN: &str = r#"case $1 in
verify) echo '[{"critical":{"type":"https://sigstore.dev/cosign/sign/v1"}}]' ;;
attest) cp "$6" "$SEEN/$4-${7##*@}" ;;
verify-attestation)
    kept="$SEEN/$4-${2##*@}"
    [ -f "$kept" ] || { echo 'Error: none of the attestations matched' >&2; exit 1; }
    statement="{\"predicateType\":\"https://slsa.dev/provenance/v1\",\"predicate\":$(cat "$kept")}"
    printf '{"payload":"%s"}\n' "$(printf %s "$statement" | base64 | tr -d '\n')" ;;
esac"#;

// The SBOM and the record go to the index, which is what `verify` resolves the tag to.
#[test]
fn both_attestations_of_a_push_with_the_sbom_for_docker_pass_verify() {
    let Some(bin) = small_fixture() else {
        skip_required("no id binary to pack");
        return;
    };
    let (rt, server) = mock_registry();
    let tmp = tempfile::tempdir().unwrap();
    let go = common::fake_go(bin, "h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
    let tools = [("cosign", KEEPING_COSIGN), ("syft", SPDX_SYFT), ("go", &go)];
    let path = fake_tools(tmp.path(), &tools);
    let tag = format!("{}/app:1", server.address());
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
            .args(args)
            .args(["--format", "json"])
            .current_dir(tmp.path())
            .env("PATH", &path)
            .env("HOME", tmp.path())
            .env("DOCKER_CONFIG", tmp.path())
            .env("SEEN", tmp.path())
            .env("SYFT_ASKED", tmp.path().join("syft-asked"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code(), out.stdout, said)
    };
    let pack = ["pack", "go", "a.com/b@v1.0.0", "--packages", "none"];
    let with = ["--sbom", "--push-docker-sbom", "--sign", "--provenance"];
    let (code, stdout, said) = run(&[&pack[..], &["--push", &tag], &with].concat());
    assert_eq!(code, Some(0), "{said}");
    let packed: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(packed["docker_sbom"]["index"], packed["signed"]);

    let pushed = manifests(&rt, &server);
    let (image, index) = (&pushed[0].1, &pushed[2].1);
    for (name, body, media_type) in [
        ("1", index, "application/vnd.oci.image.index.v1+json"),
        (
            &digest_of(image),
            image,
            "application/vnd.oci.image.manifest.v1+json",
        ),
    ] {
        let at = format!("/v2/app/manifests/{name}");
        rt.block_on(
            wiremock::Mock::given(wiremock::matchers::path(at))
                .and(wiremock::matchers::method("GET"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200).set_body_raw(body.clone(), media_type),
                )
                .mount(&server),
        );
    }
    let signer = [
        "--certificate-identity",
        "me",
        "--certificate-oidc-issuer",
        "https://i",
    ];
    let (code, stdout, said) =
        run(&[&["verify", &tag, "--sbom", "--provenance"], &signer[..]].concat());
    assert_eq!(code, Some(0), "{said}");
    let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report["image"], packed["signed"]);
    assert_eq!(report["attestation"], "cyclonedx");
    assert_eq!(report["provenance"][0]["source"], "a.com/b@v1.0.0");
    // The image alone has neither.
    let image = packed["docker_sbom"]["image"].as_str().unwrap();
    for flag in ["--sbom", "--provenance"] {
        let (code, _, said) = run(&[&["verify", image, flag], &signer[..]].concat());
        assert_eq!(code, Some(1), "{flag}: {said}");
        assert!(said.contains("none of the attestations matched"), "{said}");
    }
}

// The push makes the document public, so a syft that puts the folder of the pack in it gets a name for the
// source. The file of the user stays as syft wrote it first.
#[test]
fn the_sbom_for_docker_names_no_directory_of_the_host() {
    if small_fixture().is_none() {
        skip_required("no id binary to pack");
        return;
    }
    for (named, code, runs) in [("never", 0, 1), ("unflagged", 0, 2), ("always", 1, 2)] {
        let (rt, server) = mock_registry();
        let tmp = tempfile::tempdir().unwrap();
        let args = ["--sbom", "--sbom-format", "spdx-json", "--push-docker-sbom"];
        let out = push_spdx(tmp.path(), &server, &args)
            .env("NAMED", named)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{named}: {said}");
        let asked = std::fs::read_to_string(tmp.path().join("syft-asked")).unwrap();
        assert_eq!(asked.lines().count(), runs, "{named}: {asked}");
        let says = "error: the SBOM names the private directory of this pack, ";
        assert_eq!(said.contains(says), code == 1, "{named}: {said}");
        let way_out =
            "/rootfs. The setting `source.base-path` of syft (SYFT_SOURCE_BASE_PATH) can \
                       cause this. If you set it, remove it for this pack\n";
        assert_eq!(said.contains(way_out), code == 1, "{named}: {said}");
        let private = "https://s/.tmp";
        let sbom = std::fs::read_to_string(tmp.path().join("sbom.json")).unwrap();
        assert_eq!(sbom.contains(private), named != "never", "{named}: {sbom}");
        for request in rt.block_on(server.received_requests()).unwrap() {
            let body = String::from_utf8_lossy(&request.body);
            assert!(!body.contains(private), "{named}: {body}");
        }
        let pushed = manifests(&rt, &server).len();
        assert_eq!(pushed, if code == 0 { 3 } else { 0 }, "{named}");
    }
}
