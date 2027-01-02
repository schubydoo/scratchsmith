use super::*;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

// A digest as `manifest_digest` writes it, and another one a registry might name instead.
pub(super) const PUSHED: &str =
    "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
const EVIL: &str = "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

#[test]
fn digest_ref_from_builds_a_by_digest_reference() {
    let r: Reference = "ghcr.io/you/app:latest".parse().unwrap();
    let at = |url: &str| match digest_ref_from(&r, [url], PUSHED) {
        PushedDigest::Confirmed(reference) => Some(reference),
        PushedDigest::Unreported(reference) => {
            assert_eq!(reference, format!("ghcr.io/you/app@{PUSHED}"));
            None
        }
        PushedDigest::Mismatch(err) => panic!("{err:#}"),
    };
    let want = Some(format!("ghcr.io/you/app@{PUSHED}"));
    assert_eq!(
        at(&format!("https://ghcr.io/v2/you/app/manifests/{PUSHED}")),
        want
    );
    // A namespace/query suffix on the URL is trimmed.
    assert_eq!(
        at(&format!(
            "https://ghcr.io/v2/you/app/manifests/{PUSHED}?ns=ghcr.io"
        )),
        want
    );
    // A URL without a sha256 digest is unreported (a plain push must not fail on it).
    assert_eq!(at("https://ghcr.io/v2/you/app/manifests/latest"), None);
    assert_eq!(at("https://ghcr.io/v2/you/app/manifests/sha512:abc"), None);
}

#[test]
fn digest_ref_from_refuses_a_digest_other_than_the_one_pushed() {
    let r: Reference = "ghcr.io/you/app:latest".parse().unwrap();
    let upper = PUSHED.to_uppercase().replace("SHA256", "sha256");
    let truncated = &PUSHED[..PUSHED.len() - 1];
    let extra_path = format!("{PUSHED}/x");
    for tail in [EVIL, &upper, truncated, &extra_path, "sha256:"] {
        let err = digest_ref_from(
            &r,
            [format!("https://ghcr.io/v2/you/app/manifests/{tail}").as_str()],
            PUSHED,
        )
        .for_signing()
        .expect_err("only the pushed digest may be signed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("cannot sign") && msg.contains(tail) && msg.contains(PUSHED),
            "got: {msg}"
        );
    }
    // The registry's text is escaped, so it cannot forge a line of output.
    let PushedDigest::Mismatch(err) = digest_ref_from(
        &r,
        ["https://ghcr.io/v2/you/app/manifests/sha256:\nforged"],
        PUSHED,
    ) else {
        panic!("a forged digest is a mismatch, not an absent one");
    };
    assert!(!format!("{err:#}").contains('\n'), "got: {err:#}");
}

#[test]
fn an_unreported_digest_signs_the_manifest_that_was_put() {
    let ours = format!("ghcr.io/you/app@{PUSHED}");
    let got = PushedDigest::Unreported(ours.clone()).for_signing();
    assert_eq!(got.unwrap(), ours);
}

// How the mock registry answers a manifest PUT.
#[derive(Clone, Copy)]
enum ManifestAnswer {
    // `Location` names the digest of the bytes it received.
    Honest,
    // `Location` names another digest: the registry picks what would be signed.
    Names(&'static str),
    // No `Location` (ECR), and this `Docker-Content-Digest` header, if any.
    NoLocation(Option<&'static str>),
    // `Location` names the tag, not a digest.
    Tag,
    // As `Honest`, with this `Docker-Content-Digest` header.
    Header(&'static [u8]),
    // As `Names`, with this `Docker-Content-Digest` header.
    NamesWith(&'static str, &'static str),
}

// The name of a `PushedDigest` variant, so a table can state the one each case expects.
fn variant(digest: &PushedDigest) -> &'static str {
    match digest {
        PushedDigest::Confirmed(_) => "Confirmed",
        PushedDigest::Unreported(_) => "Unreported",
        PushedDigest::Mismatch(_) => "Mismatch",
    }
}

fn sha256_of(bytes: &[u8]) -> String {
    format!("sha256:{}", image::hex(Sha256::digest(bytes)))
}

// A mock registry for repository `app`: blob uploads succeed, `extra` mocks are mounted,
// and a manifest PUT is answered per `answer`.
fn mock_registry(answer: ManifestAnswer, extra: Vec<Mock>) -> MockServer {
    block_on(async {
        let server = MockServer::start().await;
        let upload = |status| ResponseTemplate::new(status).insert_header("Location", "/upload");
        Mock::given(method("POST"))
            .and(path("/v2/app/blobs/uploads/"))
            .respond_with(upload(202))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/upload"))
            .respond_with(upload(202))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/upload"))
            .respond_with(upload(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::path_regex("^/v2/app/manifests/"))
            .respond_with(move |req: &wiremock::Request| {
                let res = ResponseTemplate::new(201);
                let res = match answer {
                    ManifestAnswer::Header(d) => {
                        let digest = reqwest::header::HeaderValue::from_bytes(d).unwrap();
                        res.insert_header("Docker-Content-Digest", digest)
                    }
                    ManifestAnswer::NoLocation(Some(d)) | ManifestAnswer::NamesWith(_, d) => {
                        res.insert_header("Docker-Content-Digest", d)
                    }
                    _ => res,
                };
                let digest = match answer {
                    ManifestAnswer::Honest | ManifestAnswer::Header(_) => sha256_of(&req.body),
                    ManifestAnswer::Names(d) | ManifestAnswer::NamesWith(d, _) => d.to_string(),
                    ManifestAnswer::NoLocation(_) => return res,
                    ManifestAnswer::Tag => {
                        let tag = req.url.path().rsplit('/').next().unwrap_or_default();
                        tag.to_string()
                    }
                };
                res.insert_header("Location", format!("/v2/app/manifests/{digest}").as_str())
            })
            .mount(&server)
            .await;
        for m in extra {
            m.mount(&server).await;
        }
        server
    })
}

// The digest of the one manifest the mock registry received: the image actually pushed.
fn received_manifest_digest(server: &MockServer) -> String {
    let requests = block_on(server.received_requests()).expect("recording is on");
    let puts: Vec<_> = requests
        .iter()
        .filter(|r| r.method.as_str() == "PUT" && r.url.path().starts_with("/v2/app/manifests/"))
        .collect();
    assert_eq!(puts.len(), 1, "one manifest PUT");
    sha256_of(&puts[0].body)
}

// TASK-454: a blob the registry has (HEAD 200) is not sent again; any other HEAD answer
// uploads it. The manifest PUT, and its digest, are the same either way.
#[test]
fn a_blob_the_registry_has_is_not_uploaded_again() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    // (HEAD status, blobs expected to upload). 401 and 403 stand in for a push-only
    // credential, which is refused a pull; 405 is a registry with no HEAD; 500 is any
    // error.
    let mut digests = Vec::new();
    for (status, uploads) in [(200, 0), (404, 2), (401, 2), (403, 2), (405, 2), (500, 2)] {
        let head = Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex("^/v2/app/blobs/sha256:"))
            .respond_with(ResponseTemplate::new(status));
        let server = mock_registry(ManifestAnswer::Honest, vec![head]);
        let host = server.address().to_string();
        push_to_registry(
            &staged,
            &format!("{host}/app:1"),
            &ImageConfig::default(),
            false,
            None,
        )
        .unwrap_or_else(|e| panic!("HEAD {status}: the push succeeds: {e:#}"));
        let requests = block_on(server.received_requests()).unwrap();
        let count = |verb: &str, prefix: &str| {
            requests
                .iter()
                .filter(|r| r.method.as_str() == verb && r.url.path().starts_with(prefix))
                .count()
        };
        assert_eq!(count("HEAD", "/v2/app/blobs/"), 2, "HEAD {status}");
        assert_eq!(
            count("POST", "/v2/app/blobs/uploads/"),
            uploads,
            "HEAD {status}"
        );
        assert_eq!(count("PUT", "/upload"), uploads, "HEAD {status}");
        if uploads == 0 {
            assert_eq!(count("PATCH", "/upload"), 0, "HEAD {status}");
        }
        // Each blob is checked, and uploaded, under its own digest from the manifest.
        let put = requests
            .iter()
            .find(|r| r.method.as_str() == "PUT" && r.url.path().starts_with("/v2/app/manifests/"))
            .expect("a manifest PUT");
        let manifest: serde_json::Value = serde_json::from_slice(&put.body).unwrap();
        let blobs = [
            manifest["layers"][0]["digest"].as_str().unwrap(),
            manifest["config"]["digest"].as_str().unwrap(),
        ];
        let heads: Vec<String> = requests
            .iter()
            .filter(|r| r.method.as_str() == "HEAD")
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            heads,
            blobs.map(|d| format!("/v2/app/blobs/{d}")),
            "HEAD {status}"
        );
        let uploaded: Vec<String> = requests
            .iter()
            .filter(|r| r.method.as_str() == "PUT" && r.url.path() == "/upload")
            .filter_map(|r| r.url.query_pairs().find(|(k, _)| k == "digest"))
            .map(|(_, v)| v.into_owned())
            .collect();
        let expected: &[&str] = if uploads == 0 { &[] } else { &blobs };
        assert_eq!(uploaded, expected, "HEAD {status}");
        digests.push(received_manifest_digest(&server));
    }
    digests.dedup();
    assert_eq!(digests.len(), 1, "one manifest digest: {digests:?}");
}

// TASK-581: an anonymous push at a Bearer registry whose token server refuses a pull-only
// scope. oci-client asks for that scope when the HEAD gets a 401, and fails the check on the
// refusal, which uploads the blob. A login never reaches this: a login
// (password or identity token) gets its own pull,push token, or Basic auth, and the HEAD
// reuses it, so a push-only login is the 401/403 row of
// a_blob_the_registry_has_is_not_uploaded_again. This pins the fallback across an
// oci-client bump.
#[test]
fn a_refused_pull_token_uploads_the_blob_with_the_push_token() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    let server = mock_registry(ManifestAnswer::Honest, Vec::new());
    block_on(async {
        let realm = format!("{}/token", server.uri());
        let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
        mount_v2(&server, 401, &[&challenge]).await;
        let refused =
            || ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str());
        Mock::given(method("HEAD"))
            .respond_with(refused())
            .mount(&server)
            .await;
        // An upload starts only with the push token.
        Mock::given(method("POST"))
            .and(header("authorization", "Bearer push-token"))
            .respond_with(ResponseTemplate::new(202).insert_header("Location", "/upload"))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(refused())
            .with_priority(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(query_param("scope", "repository:app:pull"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(query_param("scope", "repository:app:pull,push"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "token": "push-token" })),
            )
            .mount(&server)
            .await;
    });
    let host = server.address().to_string();
    push_to_registry(
        &staged,
        &format!("{host}/app:1"),
        &ImageConfig::default(),
        false,
        None,
    )
    .expect("a refused pull token still pushes");
    let requests = block_on(server.received_requests()).unwrap();
    let scopes: Vec<String> = requests
        .iter()
        .filter(|r| r.url.path() == "/token")
        .filter_map(|r| r.url.query_pairs().find(|(k, _)| k == "scope"))
        .map(|(_, v)| v.into_owned())
        .collect();
    assert!(
        scopes.contains(&"repository:app:pull".to_string()),
        "the HEAD asked for a pull token: {scopes:?}"
    );
    let auth = |r: &wiremock::Request| {
        r.headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_string())
    };
    let heads: Vec<_> = requests
        .iter()
        .filter(|r| r.method.as_str() == "HEAD")
        .map(auth)
        .collect();
    assert_eq!(heads, [None, None], "each HEAD went out with no token");
    let uploads: Vec<_> = requests
        .iter()
        .filter(|r| r.method.as_str() == "PUT" && r.url.path() == "/upload")
        .map(auth)
        .collect();
    let push = Some("Bearer push-token".to_string());
    assert_eq!(
        uploads,
        [push.clone(), push],
        "both blobs went up with the push token"
    );
}

// With the token server on another host, an anonymous push gets a token for pull and push, and the
// HEAD and the upload both carry it. Each HEAD that is refused asks for another token and goes out
// once more. A token server that gives no token does not fail the push: the registry may not need one.
#[test]
fn an_anonymous_push_renews_a_refused_token_and_goes_on_without_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    for (status, want) in [(200, Some("Bearer push-token".to_string())), (401, None)] {
        let head = Mock::given(method("HEAD"))
            .and(wiremock::matchers::path_regex("^/v2/app/blobs/sha256:"))
            .respond_with(ResponseTemplate::new(401));
        let server = mock_registry(ManifestAnswer::Honest, vec![head]);
        let tokens = block_on(async {
            let tokens = MockServer::start().await;
            let challenge = format!(r#"Bearer realm="{}/token",service="reg""#, tokens.uri());
            mount_v2(&server, 401, &[&challenge]).await;
            Mock::given(method("GET"))
                .and(path("/token"))
                .and(query_param("scope", "repository:app:pull,push"))
                .and(query_param("service", "reg"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(serde_json::json!({ "token": "push-token" })),
                )
                .mount(&tokens)
                .await;
            tokens
        });
        let host = server.address().to_string();
        push_to_registry(
            &staged,
            &format!("{host}/app:1"),
            &ImageConfig::default(),
            false,
            None,
        )
        .unwrap_or_else(|e| panic!("token {status}: the push succeeds: {e:#}"));
        let requests = block_on(server.received_requests()).unwrap();
        let sent = |verb: &str, prefix: &str| -> Vec<Option<String>> {
            requests
                .iter()
                .filter(|r| r.method.as_str() == verb && r.url.path().starts_with(prefix))
                .map(|r| {
                    let auth = r.headers.get("authorization");
                    auth.map(|v| v.to_str().unwrap().to_string())
                })
                .collect()
        };
        let (heads, asks) = if want.is_some() { (4, 3) } else { (2, 1) };
        assert_eq!(sent("HEAD", "/v2/app/blobs/"), vec![want.clone(); heads]);
        assert_eq!(sent("PUT", "/upload"), vec![want; 2], "token {status}");
        let asked = block_on(tokens.received_requests()).unwrap();
        assert_eq!(asked.len(), asks, "token {status}");
        assert!(asked
            .iter()
            .all(|r| !r.headers.contains_key("authorization")));
    }
}

#[test]
fn a_blob_check_says_why_a_blob_is_or_is_not_uploaded() {
    let d = "sha256:abc";
    let has = blob_decision(d, &Ok(true));
    assert!(
        has.contains(d) && has.contains("not uploaded again"),
        "{has}"
    );
    let lacks = blob_decision(d, &Ok(false));
    assert!(
        lacks.contains(d) && lacks.contains("does not have") && lacks.contains("so it is uploaded"),
        "{lacks}"
    );
    let failed = |denied| {
        blob_decision(
            d,
            &Err(BlobCheckFailure {
                shown: "401 Unauthorized".into(),
                denied,
            }),
        )
    };
    let refused = failed(true);
    assert!(
        refused.contains(d)
            && refused.contains("(401 Unauthorized)")
            && refused.contains("a login that can pull"),
        "{refused}"
    );
    let other = failed(false);
    assert!(
        other.contains(d) && !other.contains("a login that can pull"),
        "{other}"
    );
}

#[test]
fn an_oci_client_error_in_a_blob_check_shows_no_url_or_token() {
    use oci_client::errors::{OciDistributionError as E, OciEnvelope};
    const UNSHOWN: &str = "a registry client error that scratchsmith does not show; report \
                           it with the scratchsmith version";
    let url = "http://reg/cdn?sig=SECRETSIG".to_string();
    for (err, want, denied) in [
        (
            E::ServerError {
                code: 403,
                url: url.clone(),
                message: format!("denied, see {url}"),
            },
            "403 Forbidden",
            true,
        ),
        (
            E::UnauthorizedError { url: url.clone() },
            "401 Unauthorized",
            true,
        ),
        (
            E::RegistryError {
                code: 405,
                envelope: OciEnvelope { errors: Vec::new() },
                url: url.clone(),
            },
            "405 Method Not Allowed",
            false,
        ),
        (
            E::AuthenticationFailure {
                status: 401,
                reason: format!("token server {url} said SECRETSIG"),
            },
            "the token server answered 401 Unauthorized",
            true,
        ),
        (
            E::UntrustedTokenRealm {
                registry: "reg".into(),
            },
            "Untrusted token realm for registry reg; check the registry and its trusted token \
             origins",
            false,
        ),
        (
            E::RegistryTokenDecodeError("invalid type: SECRETSIG".into()),
            "the answer of the token server holds no token",
            false,
        ),
        // The two others that blob_exists can return keep their text.
        (
            E::GenericError(Some("failed to parse header value".into())),
            "failed to parse header value",
            false,
        ),
        (
            E::UrlParseError("invalid port number".into()),
            "Error parsing Url invalid port number",
            false,
        ),
        // Any other variant gets fixed text, since a later one may hold a URL or a token.
        (E::GenericError(Some(url.clone())), UNSHOWN, false),
        (E::ImageManifestNotFoundError(url.clone()), UNSHOWN, false),
        (
            E::TransportError(format!("no answer from {url}").into()),
            UNSHOWN,
            false,
        ),
        (E::PushNoDataError, UNSHOWN, false),
    ] {
        let got = blob_check_failure(err);
        assert!(!got.shown.contains("SECRETSIG"), "{got:?}");
        assert_eq!(got.shown, want);
        assert_eq!(got.denied, denied, "{want}");
    }
}

// TASK-462: the manifest built from `build_image`'s digests is the one `build` makes from
// the blobs, byte for byte, so the pushed (and signed) digest does not move.
#[test]
fn the_push_manifest_from_known_digests_matches_oci_client_build() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    let built = image::build_image(&staged, &ImageConfig::default()).unwrap();
    let layer = ImageLayer::oci_v1_gzip(built.layer.gzip, None);
    let config = OciConfig::oci_v1(built.config_bytes, None);
    let canonical = |m: OciImageManifest| {
        let mut body = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(
            &mut body,
            olpc_cjson::CanonicalFormatter::new(),
        );
        serde::Serialize::serialize(&OciManifest::Image(m.clone()), &mut ser).unwrap();
        (
            body,
            digest_of(&manifest_bytes(&OciManifest::Image(m)).unwrap()),
        )
    };
    let want = canonical(OciImageManifest::build(
        std::slice::from_ref(&layer),
        &config,
        None,
    ));
    let got = canonical(image_manifest(
        &layer,
        &built.layer.digest,
        &config,
        &built.config_digest,
    ));
    assert_eq!(
        String::from_utf8(got.0).unwrap(),
        String::from_utf8(want.0).unwrap()
    );
    assert_eq!(got.1, want.1);
}

#[test]
fn a_push_signs_the_manifest_it_put_never_a_digest_the_registry_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    let push = |answer| {
        let server = mock_registry(answer, Vec::new());
        let host = server.address().to_string();
        let got = push_to_registry(
            &staged,
            &format!("{host}/app:1"),
            &ImageConfig::default(),
            false,
            None,
        )
        .expect("the push itself succeeds whatever digest the registry reports")
        .digest;
        (got, host, received_manifest_digest(&server))
    };
    // A tag-based `Location` names no digest, so the bytes put are signed (TASK-232).
    for (answer, want) in [
        (ManifestAnswer::Honest, "Confirmed"),
        (ManifestAnswer::NoLocation(None), "Unreported"),
        (ManifestAnswer::NoLocation(Some("sha512:abc")), "Unreported"),
        (ManifestAnswer::Tag, "Unreported"),
        // oci-client would fail on these headers, so the transport keeps them from it.
        (ManifestAnswer::Header(b"sha512:abc"), "Confirmed"),
        (ManifestAnswer::Header(b"sha256:\xff"), "Confirmed"),
    ] {
        let (got, host, put) = push(answer);
        assert_eq!(variant(&got), want, "{got:?}");
        assert!(got.warning().is_none(), "{got:?}");
        assert_eq!(got.for_signing().unwrap(), format!("{host}/app@{put}"));
    }
    for answer in [
        ManifestAnswer::Names(EVIL),
        ManifestAnswer::Header(EVIL.as_bytes()),
        ManifestAnswer::NoLocation(Some(EVIL)),
        ManifestAnswer::NamesWith(EVIL, "sha512:abc"),
    ] {
        let (got, _, put) = push(answer);
        let msg = format!(
            "{:#}",
            got.for_signing()
                .expect_err("a digest the registry chose is not signed")
        );
        assert!(msg.contains(EVIL) && msg.contains(&put), "got: {msg}");
    }
}

#[test]
fn an_index_push_signs_the_index_it_put_never_a_digest_the_registry_names() {
    let config = br#"{"architecture":"amd64","os":"linux"}"#;
    let config_digest = sha256_of(config);
    let child = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": crate::image::OCI_MANIFEST,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config.len(),
        },
        "layers": [],
    }))
    .unwrap();
    let push = |answer| {
        let server = mock_registry(
            answer,
            vec![
                Mock::given(method("GET"))
                    .and(path("/v2/app/manifests/amd64"))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .set_body_raw(child.clone(), crate::image::OCI_MANIFEST),
                    ),
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/blobs/{config_digest}")))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(config.to_vec())),
            ],
        );
        let host = server.address().to_string();
        let outcome = push_index(&format!("{host}/app:multi"), &[format!("{host}/app:amd64")])
            .expect("the index push itself succeeds whatever digest the registry reports");
        (outcome.digest_ref, host, received_manifest_digest(&server))
    };
    // A tag-based `Location` names no digest, so the bytes put are signed (TASK-232).
    for (answer, want) in [
        (ManifestAnswer::Honest, "Confirmed"),
        (ManifestAnswer::NoLocation(None), "Unreported"),
        (ManifestAnswer::NoLocation(Some("sha512:abc")), "Unreported"),
        (ManifestAnswer::Tag, "Unreported"),
        // oci-client would fail on these headers, so the transport keeps them from it.
        (ManifestAnswer::Header(b"sha512:abc"), "Confirmed"),
        (ManifestAnswer::Header(b"sha256:\xff"), "Confirmed"),
    ] {
        let (got, host, put) = push(answer);
        assert_eq!(variant(&got), want, "{got:?}");
        assert!(got.warning().is_none(), "{got:?}");
        assert_eq!(got.for_signing().unwrap(), format!("{host}/app@{put}"));
    }
    for answer in [
        ManifestAnswer::Names(EVIL),
        ManifestAnswer::Header(EVIL.as_bytes()),
        ManifestAnswer::NoLocation(Some(EVIL)),
        ManifestAnswer::NamesWith(EVIL, "sha512:abc"),
    ] {
        let (got, _, put) = push(answer);
        let msg = format!(
            "{:#}",
            got.for_signing()
                .expect_err("a digest the registry chose is not signed")
        );
        assert!(msg.contains(EVIL) && msg.contains(&put), "got: {msg}");
    }
}

// Arrival time of each child manifest GET, by architecture.
type Arrivals = std::sync::Arc<std::sync::Mutex<Vec<(&'static str, std::time::Instant)>>>;

// A mock registry that serves one per-arch source per `(arch, delay in ms, status)`, at tag
// `arch`. Each manifest GET records when it arrived, then answers `status` after the delay.
fn index_registry(sources: &[(&'static str, u64, u16)]) -> (MockServer, Arrivals) {
    let arrivals = Arrivals::default();
    let mut mocks = Vec::new();
    for &(arch, delay, status) in sources {
        let config = format!(r#"{{"architecture":"{arch}","os":"linux"}}"#).into_bytes();
        let config_digest = sha256_of(&config);
        let child = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": crate::image::OCI_MANIFEST,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len(),
            },
            "layers": [],
        }))
        .unwrap();
        let seen = arrivals.clone();
        mocks.push(
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/manifests/{arch}")))
                .respond_with(move |_: &wiremock::Request| {
                    seen.lock().unwrap().push((arch, std::time::Instant::now()));
                    ResponseTemplate::new(status)
                        .set_body_raw(child.clone(), crate::image::OCI_MANIFEST)
                        .set_delay(std::time::Duration::from_millis(delay))
                }),
        );
        mocks.push(
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/blobs/{config_digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(config)),
        );
    }
    (mock_registry(ManifestAnswer::Honest, mocks), arrivals)
}

fn push_index_from(server: &MockServer, archs: &[&str]) -> Result<IndexOutcome> {
    let host = server.address().to_string();
    let sources: Vec<String> = archs.iter().map(|a| format!("{host}/app:{a}")).collect();
    push_index(&format!("{host}/app:multi"), &sources)
}

// A mock registry with images and indexes, as `index` reads them.
#[derive(Default)]
struct Shelf(Vec<Mock>);

impl Shelf {
    // Serve `manifest` under its digest and `tag`, and return the digest.
    fn manifest(&mut self, tag: &str, manifest: &serde_json::Value) -> String {
        let raw = manifest.to_string().into_bytes();
        let digest = sha256_of(&raw);
        let media_type = manifest["mediaType"].as_str().unwrap();
        for name in [tag, &digest] {
            self.0.push(
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/manifests/{name}")))
                    .respond_with(ResponseTemplate::new(200).set_body_raw(raw.clone(), media_type)),
            );
        }
        digest
    }

    // An image with the config `config`.
    fn image(&mut self, tag: &str, config: &str) -> String {
        let digest = sha256_of(config.as_bytes());
        self.0.push(
            Mock::given(method("GET"))
                .and(path(format!("/v2/app/blobs/{digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(config.as_bytes())),
        );
        let config = serde_json::json!({ "digest": digest });
        let image = serde_json::json!({ "mediaType": image::OCI_MANIFEST, "config": config });
        self.manifest(tag, &image)
    }

    // An index as buildx pushes it, of `image` and these attestation manifests. Each annotation that
    // `index` must not copy has the value `smuggled`.
    fn index(&mut self, tag: &str, image: &str, attestations: &[&str]) -> String {
        let mut manifests = vec![serde_json::json!({
            "mediaType": image::OCI_MANIFEST,
            "digest": image,
            // Neither a size nor a platform that is a lie gets into the new index.
            "size": 1,
            "platform": { "os": "linux", "architecture": "smuggled" },
            "annotations": { "x": "smuggled" },
            "urls": ["smuggled"],
        })];
        manifests.extend(attestations.iter().map(|digest| {
            serde_json::json!({
                "mediaType": image::OCI_MANIFEST,
                "digest": digest,
                "size": 831,
                "platform": { "os": "unknown", "architecture": "unknown", "variant": "smuggled" },
                "annotations": {
                    "vnd.docker.reference.type": "attestation-manifest",
                    "vnd.docker.reference.digest": image,
                    "x": "smuggled",
                },
                "urls": ["smuggled"],
                "artifactType": "smuggled",
            })
        }));
        let index = serde_json::json!({
            "mediaType": image::OCI_INDEX,
            "manifests": manifests,
            "annotations": { (docker_sbom::MARK): "smuggled" },
        });
        self.manifest(tag, &index)
    }

    fn serve(self) -> MockServer {
        mock_registry(ManifestAnswer::Honest, self.0)
    }
}

// The one manifest that the mock registry received.
fn received_manifest(server: &MockServer) -> String {
    let requests = block_on(server.received_requests()).unwrap();
    let mut puts = requests.iter().filter(|r| r.method.as_str() == "PUT");
    let put = puts.next().expect("a manifest PUT");
    assert!(puts.next().is_none(), "one manifest PUT");
    String::from_utf8(put.body.clone()).unwrap()
}

const AMD64: &str = r#"{"architecture":"amd64","os":"linux"}"#;
const ARM64: &str = r#"{"architecture":"arm64","os":"linux","variant":"v8"}"#;

// TASK-988: an image that buildx pushed with an SBOM keeps it in the new index.
#[test]
fn an_index_push_carries_the_attestation_manifests_of_its_sources() {
    let mut shelf = Shelf::default();
    let attestations = ["1", "2", "3"].map(|n| format!("sha256:{}", n.repeat(64)));
    let [first, second, third] = attestations.each_ref().map(String::as_str);
    let arm = shelf.image("arm", ARM64);
    let arm_index = shelf.index("arm64", &arm, &[second, first]);
    let riscv = shelf.image("riscv64", r#"{"architecture":"riscv64","os":"linux"}"#);
    let amd = shelf.image("amd", AMD64);
    let amd_index = shelf.index("amd64", &amd, &[third]);
    let server = shelf.serve();
    let outcome = push_index_from(&server, &["arm64", "riscv64", "amd64"]).unwrap();

    let entry = |digest: &str, platform: serde_json::Value| {
        // All three are this long.
        let size = 152;
        serde_json::json!({
            "mediaType": image::OCI_MANIFEST, "digest": digest, "size": size, "platform": platform,
        })
    };
    let attestation = |digest: &str, image: &str| {
        serde_json::json!({
            "mediaType": image::OCI_MANIFEST,
            "digest": digest,
            "size": 831,
            "platform": { "os": "unknown", "architecture": "unknown" },
            "annotations": {
                "vnd.docker.reference.type": "attestation-manifest",
                "vnd.docker.reference.digest": image,
            },
        })
    };
    let pushed: serde_json::Value = serde_json::from_str(&received_manifest(&server)).unwrap();
    let want = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": image::OCI_INDEX,
        "manifests": [
            entry(&arm, serde_json::json!({"os": "linux", "architecture": "arm64", "variant": "v8"})),
            entry(&riscv, serde_json::json!({"os": "linux", "architecture": "riscv64"})),
            entry(&amd, serde_json::json!({"os": "linux", "architecture": "amd64"})),
            attestation(second, &arm),
            attestation(first, &arm),
            attestation(third, &amd),
        ],
    });
    assert_eq!(pushed, want, "{pushed:#}");

    // The report names the images, and the advice for --sign what the source names.
    let digests: Vec<_> = outcome
        .entries
        .iter()
        .map(|e| (&e.digest, &e.named))
        .collect();
    assert_eq!(
        digests,
        [(&arm, &arm_index), (&riscv, &riscv), (&amd, &amd_index)]
    );
}

#[test]
fn two_sources_with_attestations_for_one_platform_are_refused() {
    let mut shelf = Shelf::default();
    let image = shelf.image("image", AMD64);
    shelf.index("one", &image, &[EVIL]);
    let server = shelf.serve();
    let err = push_index_from(&server, &["one", "image"]).unwrap_err();
    assert!(
        err.to_string().contains("same platform linux/amd64"),
        "{err:#}"
    );
}

// The index of one image says so of what is none. `release.yml` greps for the words.
#[test]
fn an_index_whose_image_is_none_is_refused_as_any_other_index() {
    let mut shelf = Shelf::default();
    let image = shelf.image("image", AMD64);
    let nested = shelf.index("nested", &image, &[EVIL]);
    let artifact = shelf.image("artifact", "{}");
    let no_config = shelf.manifest(
        "no-config",
        &serde_json::json!({ "mediaType": image::OCI_MANIFEST }),
    );
    shelf.index("of-index", &nested, &[EVIL]);
    shelf.index("of-artifact", &artifact, &[EVIL]);
    shelf.index("of-no-config", &no_config, &[EVIL]);
    let server = shelf.serve();
    for source in ["of-index", "of-artifact", "of-no-config"] {
        let err = format!("{:#}", push_index_from(&server, &[source]).unwrap_err());
        let words = format!(
            "app:{source} is itself a multi-arch index ({})",
            image::OCI_INDEX
        );
        assert!(err.contains(&words), "{err}");
    }
    // An image that the registry has lost is not that.
    let mut shelf = Shelf::default();
    shelf.index("lost", EVIL, &[&image]);
    let err = push_index_from(&shelf.serve(), &["lost"]).unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains(&format!("pulling the manifest {EVIL} for ")),
        "{err}"
    );
    assert!(!err.contains("multi-arch"), "{err}");
}

#[test]
fn an_index_push_of_plain_images_has_the_bytes_of_2_11() {
    let mut shelf = Shelf::default();
    let (amd, arm) = (shelf.image("amd64", AMD64), shelf.image("arm64", ARM64));
    let server = shelf.serve();
    push_index_from(&server, &["amd64", "arm64"]).unwrap();
    let want = format!(
        r#"{{"manifests":[{{"digest":"{amd}","mediaType":"application/vnd.oci.image.manifest.v1+json","platform":{{"architecture":"amd64","os":"linux"}},"size":152}},{{"digest":"{arm}","mediaType":"application/vnd.oci.image.manifest.v1+json","platform":{{"architecture":"arm64","os":"linux","variant":"v8"}},"size":152}}],"mediaType":"application/vnd.oci.image.index.v1+json","schemaVersion":2}}"#
    );
    assert_eq!(received_manifest(&server), want);
}

// TASK-463: the children are fetched in parallel, but a slow first source keeps its place,
// so neither the entries nor the pushed index's digest depend on which answer came first.
#[test]
fn a_slow_first_source_keeps_its_place_in_the_index() {
    let run = |first_delay| {
        let (server, _) = index_registry(&[("amd64", first_delay, 200), ("arm64", 0, 200)]);
        let outcome = push_index_from(&server, &["amd64", "arm64"]).expect("the push");
        let platforms: Vec<String> = outcome.entries.into_iter().map(|e| e.platform).collect();
        (platforms, received_manifest_digest(&server))
    };
    let fast = run(0);
    assert_eq!(fast.0, ["linux/amd64", "linux/arm64"]);
    assert_eq!(run(500), fast, "a slow first source changed the index");
}

// TASK-463: with several bad sources, the error names the first in input order, not the
// first to fail.
#[test]
fn an_index_push_names_the_first_bad_source_in_input_order() {
    let (server, _) =
        index_registry(&[("amd64", 0, 200), ("arm64", 500, 404), ("riscv64", 0, 404)]);
    let err = push_index_from(&server, &["amd64", "arm64", "riscv64"])
        .expect_err("a missing source fails the push");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("app:arm64") && !msg.contains("app:riscv64"),
        "got: {msg}"
    );
}

// TASK-463: the fetches run in parallel, but at most INDEX_FETCHES at a time.
#[test]
fn an_index_push_fetches_its_sources_in_parallel_within_a_bound() {
    let archs = ["amd64", "arm64", "riscv64", "ppc64le", "s390x", "386"];
    const { assert!(INDEX_FETCHES > 1) };
    assert!(archs.len() > INDEX_FETCHES);
    let delay = 1000;
    let sources: Vec<_> = archs.iter().map(|&a| (a, delay, 200)).collect();
    let (server, arrivals) = index_registry(&sources);
    push_index_from(&server, &archs).expect("the push");
    let mut at: Vec<_> = arrivals.lock().unwrap().iter().map(|&(_, t)| t).collect();
    at.sort();
    assert_eq!(at.len(), archs.len());
    let after = |i: usize| at[i].duration_since(at[0]).as_millis();
    assert!(
        after(INDEX_FETCHES - 1) < 800,
        "the first {INDEX_FETCHES} fetches did not start together: {}ms",
        after(INDEX_FETCHES - 1)
    );
    assert!(
        after(INDEX_FETCHES) >= 900,
        "fetch {} did not wait for a free slot: {}ms",
        INDEX_FETCHES + 1,
        after(INDEX_FETCHES)
    );
}

// TASK-463: the parallel fetches share one token. A registry that sends a Bearer
// challenge gets one token request to pull and one to push, not one per source.
#[test]
fn an_index_push_asks_for_one_pull_token_for_all_its_sources() {
    let archs = ["amd64", "arm64", "riscv64", "ppc64le"];
    let sources: Vec<_> = archs.iter().map(|&a| (a, 200, 200)).collect();
    let (server, _) = index_registry(&sources);
    let challenge = format!(r#"Bearer realm="{}/token",service="test""#, server.uri());
    block_on(async {
        mount_v2(&server, 401, &[&challenge]).await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"token": "t"})),
            )
            .mount(&server)
            .await;
        // oci-client asks for a token only after a 401.
        Mock::given(method("PUT"))
            .and(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            )
            .with_priority(1)
            .mount(&server)
            .await;
    });
    push_index_from(&server, &archs).expect("the push");
    let requests = block_on(server.received_requests()).unwrap();
    let scopes: Vec<String> = requests
        .iter()
        .filter(|r| r.url.path() == "/token")
        .map(|r| {
            r.url
                .query_pairs()
                .find(|(k, _)| k == "scope")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        })
        .collect();
    let pulls = scopes.iter().filter(|s| s.ends_with(":pull")).count();
    assert_eq!(pulls, 1, "token scopes: {scopes:?}");
    assert_eq!(scopes.len(), 2, "token scopes: {scopes:?}");
}

pub(super) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

// Mount the `GET /v2/` probe: `status`, with one `WWW-Authenticate` header per entry of
// `challenges`, each sent as given.
pub(super) async fn mount_v2(server: &MockServer, status: u16, challenges: &[&str]) {
    let mut v2 = ResponseTemplate::new(status);
    for c in challenges {
        v2 = v2.append_header("WWW-Authenticate", *c);
    }
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(v2)
        .mount(server)
        .await;
}

// TASK-241: a digest becomes the tag, so oci-client builds the same manifest URL and its
// no-`Location` fallback cannot panic. Registry and repository stay as written.
#[test]
fn a_digest_reference_pushes_its_manifest_under_the_digest_as_the_tag() {
    let digest = format!("sha256:{}", "a".repeat(64));
    for written in [
        format!("ghcr.io/owner/app@{digest}"),
        format!("ghcr.io/owner/app:1.0@{digest}"),
    ] {
        let r: Reference = written.parse().unwrap();
        let target = manifest_target(&r);
        assert_eq!(target.registry(), "ghcr.io", "{written}");
        assert_eq!(target.repository(), "owner/app", "{written}");
        assert_eq!(target.tag(), Some(digest.as_str()), "{written}");
        assert_eq!(target.digest(), None, "{written}");
    }
    let tagged: Reference = "ghcr.io/owner/app:1.0".parse().unwrap();
    assert_eq!(manifest_target(&tagged), tagged);
}

#[test]
fn an_untagged_reference_names_a_repository_and_nothing_else() {
    for ok in ["ghcr.io/owner/app", "localhost:5000/app", "app"] {
        let r = untagged_reference(ok).unwrap_or_else(|e| panic!("{ok}: {e:#}"));
        assert_eq!(r.digest(), None, "{ok}");
    }
    // `:latest` written out is a tag the user asked for, though a bare name parses the same.
    for (tagged, tag) in [
        ("ghcr.io/owner/app:1.0", "1.0"),
        ("app:latest", "latest"),
        ("localhost:5000/app:1", "1"),
    ] {
        let err = format!("{:#}", untagged_reference(tagged).unwrap_err());
        assert!(err.contains(&format!("drop `:{tag}`")), "{tagged}: {err}");
    }
    let digest = format!("ghcr.io/owner/app@sha256:{}", "a".repeat(64));
    let err = format!("{:#}", untagged_reference(&digest).unwrap_err());
    assert!(err.contains("with no digest"), "{err}");
    assert!(untagged_reference("Bad/Ref").is_err());
}

#[test]
fn an_untagged_push_puts_the_manifest_under_its_digest_and_no_tag() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    for answer in [ManifestAnswer::Honest, ManifestAnswer::NoLocation(None)] {
        let server = mock_registry(answer, Vec::new());
        let host = server.address().to_string();
        let got = push_to_registry(
            &staged,
            &format!("{host}/app"),
            &ImageConfig::default(),
            true,
            None,
        )
        .expect("an untagged push succeeds");
        let put = received_manifest_digest(&server);
        let requests = block_on(server.received_requests()).unwrap();
        let paths: Vec<_> = requests
            .iter()
            .filter(|r| r.method.as_str() == "PUT" && r.url.path().contains("/manifests/"))
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(paths, [format!("/v2/app/manifests/{put}")]);
        assert_eq!(got.by_digest, format!("{host}/app@{put}"));
        assert_eq!(got.digest.for_signing().unwrap(), got.by_digest);
    }
}

// TASK-492: a tagged push reports, as `by_digest`, the reference `--sign` signs.
#[test]
fn a_tagged_push_reports_the_by_digest_reference_it_signs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("app"), b"app").unwrap();
    let staged = StagedTree {
        root,
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    for answer in [
        ManifestAnswer::Honest,
        ManifestAnswer::NoLocation(None),
        ManifestAnswer::Tag,
    ] {
        let server = mock_registry(answer, Vec::new());
        let host = server.address().to_string();
        let got = push_to_registry(
            &staged,
            &format!("{host}/app:1"),
            &ImageConfig::default(),
            false,
            None,
        )
        .expect("a tagged push succeeds");
        let put = received_manifest_digest(&server);
        assert_eq!(got.by_digest, format!("{host}/app@{put}"));
        assert_eq!(got.digest.for_signing().unwrap(), got.by_digest);
    }
}

// TASK-492: `resolve` builds its by-digest reference with `by_digest`, which is the same
// string `Reference::with_digest(..).whole()` gave, and keeps the Docker-config registry.
#[test]
fn by_digest_matches_the_reference_whole_form_and_keeps_the_registry() {
    let digest = format!("sha256:{}", "a".repeat(64));
    for (raw, want) in [
        ("app:1", "docker.io/library/app"),
        ("docker.io/owner/app:1", "docker.io/owner/app"),
        // oci-client reads `index.docker.io` as `docker.io`.
        ("index.docker.io/library/app:1", "docker.io/library/app"),
        ("ghcr.io/owner/app:1.0", "ghcr.io/owner/app"),
        ("localhost:5000/team/app:1", "localhost:5000/team/app"),
        (
            &format!("reg.example.com:8443/a/b/c@{digest}"),
            "reg.example.com:8443/a/b/c",
        ),
    ] {
        let r: Reference = raw.parse().unwrap();
        let got = by_digest(&r, &digest);
        assert_eq!(got, format!("{want}@{digest}"), "{raw}");
        let whole = Reference::with_digest(
            r.registry().to_string(),
            r.repository().to_string(),
            digest.clone(),
        )
        .whole();
        assert_eq!(got, whole, "{raw}");
    }
}

#[test]
fn the_digest_deprecation_names_the_digest_and_the_way_out() {
    let line = digest_push_deprecation("sha256:abc");
    assert!(line.contains("(sha256:abc) is deprecated"), "{line}");
    assert!(line.contains("3.0 will refuse it"), "{line}");
    assert!(line.contains("Push to a tag instead"), "{line}");
}

pub(super) fn child(arch: &str, os: &str, digest: &str) -> Child {
    child_v(arch, os, None, digest)
}

fn child_v(arch: &str, os: &str, variant: Option<&str>, digest: &str) -> Child {
    Child {
        source: format!("reg/app:{arch}"),
        media_type: "application/vnd.oci.image.manifest.v1+json".into(),
        digest: digest.into(),
        size: 100,
        architecture: arch.into(),
        os: os.into(),
        variant: variant.map(str::to_string),
        named: digest.into(),
        attestations: Vec::new(),
    }
}

#[test]
fn build_index_assembles_children_with_their_platforms() {
    let children = vec![
        child("amd64", "linux", "sha256:aaa"),
        child("arm64", "linux", "sha256:bbb"),
    ];
    let index = build_index(&children).expect("assemble");
    // Round-trip through JSON to pin the wire shape the registry will receive.
    let json = serde_json::to_value(&index).unwrap();
    assert_eq!(json["schemaVersion"], 2);
    assert_eq!(json["mediaType"], "application/vnd.oci.image.index.v1+json");
    let manifests = json["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 2);
    assert_eq!(manifests[0]["digest"], "sha256:aaa");
    assert_eq!(manifests[0]["size"], 100);
    assert_eq!(manifests[0]["platform"]["architecture"], "amd64");
    assert_eq!(manifests[0]["platform"]["os"], "linux");
    assert_eq!(manifests[1]["platform"]["architecture"], "arm64");
}

#[test]
fn build_index_rejects_duplicate_platforms() {
    let children = vec![
        child("amd64", "linux", "sha256:aaa"),
        child("amd64", "linux", "sha256:ccc"),
    ];
    let err = build_index(&children).expect_err("duplicate platform must be rejected");
    assert!(
        format!("{err:#}").contains("same platform linux/amd64"),
        "got: {err}"
    );
}

#[test]
fn a_duplicate_platform_error_escapes_the_registry_label() {
    // os/arch come from a config blob the registry serves.
    let evil = "linux\nsigned evil\x1b[2J";
    let children = vec![
        child("amd64", evil, "sha256:aaa"),
        child("amd64", evil, "sha256:ccc"),
    ];
    let err = format!(
        "{:#}",
        build_index(&children).expect_err("duplicate platform")
    );
    assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
    assert!(err.contains("linux\\nsigned evil"), "{err}");
}

#[test]
fn build_index_keeps_an_unknown_architecture() {
    // An unmapped arch must survive as-is (oci-client stores it as Arch::Other), not
    // be dropped or rejected — the whole point of stamping the real host arch upstream.
    let index = build_index(&[child("riscv64", "linux", "sha256:ddd")]).expect("assemble");
    let json = serde_json::to_value(&index).unwrap();
    assert_eq!(json["manifests"][0]["platform"]["architecture"], "riscv64");
}

#[test]
fn build_index_carries_the_variant_and_treats_variants_as_distinct_platforms() {
    // arm/v7 and arm/v6 are different platforms — both must be kept, each with its
    // variant in the descriptor, not collapsed as a duplicate.
    let children = vec![
        child_v("arm", "linux", Some("v7"), "sha256:a7"),
        child_v("arm", "linux", Some("v6"), "sha256:a6"),
    ];
    let index = build_index(&children).expect("distinct variants must both be kept");
    let json = serde_json::to_value(&index).unwrap();
    assert_eq!(json["manifests"].as_array().unwrap().len(), 2);
    assert_eq!(json["manifests"][0]["platform"]["variant"], "v7");
    assert_eq!(json["manifests"][1]["platform"]["variant"], "v6");
    // No variant key when the config declares none (amd64), rather than a null.
    let amd = build_index(&[child("amd64", "linux", "sha256:aaa")]).unwrap();
    let amd = serde_json::to_value(&amd).unwrap();
    assert!(amd["manifests"][0]["platform"].get("variant").is_none());
}

#[test]
fn build_index_rejects_a_duplicate_variant_and_names_it() {
    // Same os/arch/variant is a duplicate; the message renders the variant via
    // platform_label's Some(variant) arm (os/arch/variant).
    let children = vec![
        child_v("arm", "linux", Some("v7"), "sha256:a"),
        child_v("arm", "linux", Some("v7"), "sha256:b"),
    ];
    let err = build_index(&children).expect_err("same os/arch/variant must be rejected");
    assert!(
        format!("{err:#}").contains("same platform linux/arm/v7"),
        "got: {err}"
    );
}

#[test]
fn push_index_rejects_a_cross_repository_source() {
    // A child in a sibling repo can't be referenced by an index in another repo. This
    // is caught synchronously, before any network call — so no registry is contacted.
    let err = push_index(
        "reg.example.com/you/app:1.0",
        &["reg.example.com/you/other:1.0-amd64".into()],
    )
    .expect_err("a cross-repository source must be rejected");
    assert!(
        format!("{err:#}").contains("target's repository"),
        "got: {err}"
    );
}

#[test]
fn push_index_rejects_an_empty_source_list() {
    let err = push_index("reg.example.com/you/app:1.0", &[])
        .expect_err("an empty source list must be rejected");
    assert!(
        format!("{err:#}").contains("no source images"),
        "got: {err}"
    );
}

#[test]
fn multi_arch_media_types_are_recognized() {
    assert!(is_multi_arch_media_type(
        "application/vnd.oci.image.index.v1+json"
    ));
    assert!(is_multi_arch_media_type(
        "application/vnd.docker.distribution.manifest.list.v2+json"
    ));
    assert!(!is_multi_arch_media_type(
        "application/vnd.oci.image.manifest.v1+json"
    ));
    assert!(!is_multi_arch_media_type(
        "application/vnd.docker.distribution.manifest.v2+json"
    ));
}

#[test]
fn manifest_kind_reads_each_accepted_media_type() {
    for (media_type, kind) in [
        (
            "application/vnd.oci.image.manifest.v1+json",
            ManifestKind::Image,
        ),
        (
            "application/vnd.docker.distribution.manifest.v2+json",
            ManifestKind::Image,
        ),
        (
            "application/vnd.oci.image.index.v1+json",
            ManifestKind::Index,
        ),
        (
            "application/vnd.docker.distribution.manifest.list.v2+json",
            ManifestKind::Index,
        ),
    ] {
        assert!(CHILD_MANIFEST_TYPES.contains(&media_type));
        let raw = format!(r#"{{"schemaVersion":2,"mediaType":"{media_type}"}}"#);
        assert_eq!(manifest_kind(raw.as_bytes()).unwrap(), kind, "{media_type}");
    }
}

#[test]
fn manifest_kind_without_a_media_type_looks_for_a_manifests_array() {
    // The OCI spec makes `mediaType` optional, so an index may carry none.
    let index = br#"{"schemaVersion":2,"manifests":[]}"#;
    assert_eq!(manifest_kind(index).unwrap(), ManifestKind::Index);
    let image = br#"{"schemaVersion":2,"config":{"digest":"sha256:a"},"layers":[]}"#;
    assert_eq!(manifest_kind(image).unwrap(), ManifestKind::Image);
    // `manifests` that is not an array does not make an index.
    let odd = br#"{"schemaVersion":2,"manifests":{}}"#;
    assert_eq!(manifest_kind(odd).unwrap(), ManifestKind::Image);
}

#[test]
fn manifest_kind_errors_on_bytes_that_are_not_a_json_object() {
    assert!(manifest_kind(b"not json").is_err());
    assert!(manifest_kind(b"[1,2]").is_err());
}

#[test]
fn parse_child_manifest_reads_media_type_and_config_digest() {
    let raw = br#"{"mediaType":"application/vnd.oci.image.manifest.v1+json",
            "config":{"digest":"sha256:abc"}}"#;
    let (media_type, digest) = parse_child_manifest(raw, "src").unwrap();
    assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
    assert_eq!(digest, "sha256:abc");
}

#[test]
fn parse_child_manifest_defaults_the_media_type_when_absent() {
    // No mediaType: fall back to the OCI manifest type rather than fail.
    let (media_type, digest) =
        parse_child_manifest(br#"{"config":{"digest":"sha256:d"}}"#, "src").unwrap();
    assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
    assert_eq!(digest, "sha256:d");
}

#[test]
fn parse_child_manifest_rejects_a_multi_arch_index() {
    let raw = br#"{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
    let err = parse_child_manifest(raw, "src").unwrap_err().to_string();
    assert!(err.contains("multi-arch index"), "{err}");
}

#[test]
fn the_multi_arch_rejection_escapes_the_media_type() {
    let raw = br#"{"mediaType":"application/vnd.oci.image.index.v1+json\nerror: forged\u001b[2J","manifests":[]}"#;
    let err = parse_child_manifest(raw, "src").unwrap_err().to_string();
    assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
    assert!(err.contains("json\\nerror: forged"), "{err}");
}

#[test]
fn parse_child_manifest_errors_without_a_config_digest() {
    let err = parse_child_manifest(br#"{"config":{}}"#, "src")
        .unwrap_err()
        .to_string();
    assert!(err.contains("no config.digest"), "{err}");
}

#[test]
fn parse_child_manifest_errors_on_non_json() {
    assert!(parse_child_manifest(b"not json", "src").is_err());
}

#[test]
fn parse_child_config_reads_architecture_os_and_variant() {
    let raw = br#"{"architecture":"arm64","os":"linux","variant":"v8"}"#;
    let (arch, os, variant) = parse_child_config(raw, "src").unwrap();
    assert_eq!(arch, "arm64");
    assert_eq!(os, "linux");
    assert_eq!(variant.as_deref(), Some("v8"));
}

#[test]
fn parse_child_config_leaves_variant_none_when_absent() {
    let (arch, os, variant) =
        parse_child_config(br#"{"architecture":"amd64","os":"linux"}"#, "src").unwrap();
    assert_eq!(arch, "amd64");
    assert_eq!(os, "linux");
    assert_eq!(variant, None);
}

#[test]
fn parse_child_config_errors_without_architecture() {
    let err = parse_child_config(br#"{"os":"linux"}"#, "src")
        .unwrap_err()
        .to_string();
    assert!(err.contains("no architecture"), "{err}");
}

#[test]
fn parse_child_config_errors_without_os() {
    // A missing os must fail loud, never silently stamp linux on a foreign image.
    let err = parse_child_config(br#"{"architecture":"amd64"}"#, "src")
        .unwrap_err()
        .to_string();
    assert!(err.contains("no os"), "{err}");
}
