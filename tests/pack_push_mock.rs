//! `pack --push` and `index` against a mock registry (wiremock) on a loopback port. No test here
//! needs a Docker daemon, the network, or a real `cosign` or `syft`: those two are scripts or
//! absent. They need `/usr/bin/id` to pack, and skip without it. The tests against a real
//! registry are in `tests/pack.rs`.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use std::process::Command;

mod common;
use common::{fake_tools, skip_required, small_fixture, FAKE_SYFT};

// A mock registry for repository `app` that accepts any blob and manifest, so a push
// succeeds with no Docker daemon. A manifest PUT answers with its own digest.
fn mock_registry() -> (tokio::runtime::Runtime, wiremock::MockServer) {
    mock_registry_with(true)
}

// As `mock_registry`, but with `location: false` a manifest PUT answers 201 with no
// `Location`, as AWS ECR does.
fn mock_registry_with(location: bool) -> (tokio::runtime::Runtime, wiremock::MockServer) {
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, ResponseTemplate};
    let (rt, server) = common::mock_server();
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
                let digest = format!("sha256:{}", common::sha256_hex(&req.body));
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

fn received(rt: &tokio::runtime::Runtime, server: &wiremock::MockServer) -> usize {
    rt.block_on(server.received_requests()).unwrap().len()
}

#[test]
fn a_digest_in_push_warns_and_never_panics_when_the_registry_sends_no_location() {
    // TASK-241. oci-client 0.18.0 panicked on a push to a digest when the manifest PUT came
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

// base64("u:s3cret")
const LOGIN: &str = "Basic dTpzM2NyZXQ=";

// Run scratchsmith with `args` and a stored login (`LOGIN`) for `server`. Returns the exit code,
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
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args(args)
        .env("HOME", tmp.path())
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
    // TASK-917: a cosign in a container may not see the private SBOM, so the error says where it is.
    let not_attested = format!(
        "app:1 was pushed and signed, but its SBOM attestation failed. cosign reads the SBOM from \
         a private folder in $TMPDIR ({}), so a cosign in a container must see that folder: ",
        tmp.path().display()
    );
    for (fails, extra, says) in [
        ("sign", &[][..], "app:1 was pushed, but it is not signed"),
        (
            "attest",
            &["--sbom", "--sbom-file", sbom.to_str().unwrap()][..],
            &not_attested,
        ),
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
            .env("PATH", tools)
            .env("HOME", tmp.path())
            .env("TMPDIR", tmp.path())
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
    mount_index_source(&rt, &server);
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
    let source = format!("{host}/app:amd64");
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

// The one source of an `index`: a manifest and its config, at the tag `amd64`.
fn mount_index_source(rt: &tokio::runtime::Runtime, server: &wiremock::MockServer) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let config =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let digest = format!("sha256:{}", common::sha256_hex(config.as_bytes()));
    let kind = "application/vnd.oci.image.manifest.v1+json";
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": kind,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": &digest,
            "size": config.len(),
        },
        "layers": [],
    })
    .to_string();
    for (at, body, kind) in [
        ("manifests/amd64".to_string(), manifest, kind),
        (
            format!("blobs/{digest}"),
            config.to_string(),
            "application/octet-stream",
        ),
    ] {
        let answer = ResponseTemplate::new(200).set_body_raw(body, kind);
        let mock = Mock::given(method("GET")).and(path(format!("/v2/app/{at}")));
        rt.block_on(mock.respond_with(answer).mount(server));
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
