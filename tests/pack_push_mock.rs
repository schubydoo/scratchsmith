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

// TASK-703: with --push-untagged there is no tag to sign, so cosign gets the digest that the
// manifest was pushed to. `tests/pack.rs` makes and checks a real signature.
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
    for (fails, extra, says) in [
        ("sign", &[][..], "app:1 was pushed, but it is not signed"),
        (
            "attest",
            &["--sbom", "--sbom-file", sbom.to_str().unwrap()][..],
            "app:1 was pushed and signed, but its SBOM attestation failed",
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
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{fails}: {stderr}");
        assert!(
            // TASK-233: cosign writes to scratchsmith's own stderr, so its message shows
            // as it is, and the error points to it.
            stderr.contains(&format!("{host}/{says}"))
                && stderr.contains("no OIDC token\n")
                && stderr.contains("cosign failed (exit status: 1); its messages are above"),
            "{fails}: {stderr}"
        );
    }
    assert!(
        received(&rt, &server) > 0,
        "the push never reached the registry"
    );
}
