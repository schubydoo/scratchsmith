use super::*;
use crate::registry::tests::{block_on, child, mount_v2, PUSHED};
use crate::registry::{
    blob_check_failure, blob_decision, build_index, digest_ref_from, fetch_child,
    parse_child_manifest,
};
use crate::test_support::{refusing_address, tcp_limits, TcpLimits};
use reqwest::ResponseBuilderExt;
use std::future::Future;
use std::pin::{pin, Pin};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

// These hide the functions of the same name. Most tests here look only at the first token.
async fn resolve_auth(
    plan: CredentialPlan,
    endpoint: &str,
    repository: &str,
    access: Access,
    http: &reqwest::Client,
) -> Result<RegistryAuth> {
    let got = super::resolve_auth(plan, endpoint, repository, access, http).await;
    got.map(|(auth, _)| auth)
}

async fn anonymous_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
) -> Result<Option<String>> {
    let got = super::anonymous_token(http, endpoint, scope).await;
    got.map(|got| got.map(|(token, _)| token))
}

async fn exchange_identity_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
    refresh_token: &str,
) -> Result<String> {
    let got = super::exchange_identity_token(http, endpoint, scope, refresh_token).await;
    got.map(|(token, _)| token)
}

// What oci-client's requests go through, with a warning after `limit`.
fn transport_with(
    client: reqwest::Client,
    access: Access,
    endpoint: &str,
    limit: Duration,
) -> Arc<Transport> {
    Arc::new(Transport {
        client,
        last_put: LastPut::default(),
        access,
        endpoint: endpoint.to_string(),
        renewal: Renewal::default(),
        silence: Some(Silence::new(limit, silence::END)),
    })
}

// TASK-427 (criterion 2): a registry error cut at REGISTRY_TEXT_SHOWN inside a multi-byte
// character ends before that character.
#[test]
fn a_registry_error_cuts_before_a_character_across_the_limit() {
    let text = format!("{}日 and more", "a".repeat(REGISTRY_TEXT_SHOWN - 1));
    let cut = text.len() - (REGISTRY_TEXT_SHOWN - 1);
    assert_eq!(
        registry_error(anyhow::anyhow!("{text}")).to_string(),
        format!("{}…(+{cut} bytes)", "a".repeat(REGISTRY_TEXT_SHOWN - 1))
    );
}

// TASK-815. A signed storage URL lets anyone use it, so no text shows more than its address.
#[test]
fn registry_text_shows_no_query_fragment_or_user_info_of_a_url() {
    for (text, want) in [
        // The forms of oci-client, reqwest and a JSON or XML answer.
        (
            "Server error: url https://s3/b?X-Sig=SEC,RET&a=b, code: 403, message: no",
            "Server error: url https://s3/b, code: 403, message: no",
        ),
        (
            "error sending request for url (https://s3/b?sig=SEC(RET): refused",
            "error sending request for url (https://s3/b): refused",
        ),
        (
            r#"{"see":"https://s3/b?SECRET"}"#,
            r#"{\"see\":\"https://s3/b\"}"#,
        ),
        ("<Url>https://s3/b?SECRET</Url>", "<Url>https://s3/b</Url>"),
        (
            r#"{"see":"https:\/\/u:SECRET@s3\/b?SECRET"}"#,
            r#"{\"see\":\"https://s3/b\"}"#,
        ),
        // The user info, also with an `@` in it, and the fragment.
        ("https://u:SEC@RET@h:1/p@q#SECRET.", "https://h:1/p@q."),
        ("a https://SECRET@h\nb", "a https://h\\nb"),
        // One URL in another, and two in one text.
        ("https://h/p?to=https://s3/b?SECRET", "https://h/p"),
        ("https://h/https://u:SECRET@s3/b", "https://h/https://s3/b"),
        ("http://a/?SECRET http://b/#SECRET", "http://a/ http://b/"),
        // Characters that the `url` crate leaves in a host.
        (r#"http://a"b.invalid/x?SECRET"#, r#"http://a\"b.invalid/x"#),
        (r#"http://u:SECRET@a"b/x#SECRET"#, r#"http://a\"b/x"#),
        // Compact text: JSON goes on after the quote, other text ends with the query.
        (
            r#"{"a":"https://s3/b?SECRET","b":"https://u:SECRET@h/?SECRET","c":1}"#,
            r#"{\"a\":\"https://s3/b\",\"b\":\"https://h/\",\"c\":1}"#,
        ),
        (
            r#"{"a":"https://h","b":"c@d"}"#,
            r#"{\"a\":\"https://h\",\"b\":\"c@d\"}"#,
        ),
        (
            "url=https://s3/b?sig=SECRET,code=Denied",
            "url=https://s3/b",
        ),
        // An address with no scheme, or percent-encoded, also twice.
        ("at //s3/b?X-Sig=SEC,RET&a=b, no", "at //s3/b, no"),
        ("(s3.example/b?k=SECRET): no", "(s3.example/b): no"),
        (
            r#"{"a":"/b?sig=SECRET","b":"\/c?&k=SECRET","c":1}"#,
            r#"{\"a\":\"/b\",\"b\":\"/c\",\"c\":1}"#,
        ),
        ("<Key>b?k=SECRET</Key>", "<Key>b</Key>"),
        (
            "to=https%3A%2F%2Fs3%2Fb%3FX-Sig%3DSECRET no",
            "to=https%3A%2F%2Fs3%2Fb no",
        ),
        (
            "s3%2fb%3fk%3dSECRET. s3%252Fb%253Fk%253DSECRET",
            "s3%2fb. s3%252Fb",
        ),
        (r"/b?k\u003dSECRET\u0026a", "/b"),
        ("https://h/s3%2Fb%3Fk=SECRET", "https://h/s3%2Fb"),
        // Not a URL: nothing goes.
        (
            "Did you log in? See the docs",
            "Did you log in? See the docs",
        ),
        (r#"{"a":"why?","b":1}"#, r#"{\"a\":\"why?\",\"b\":1}"#),
        ("(really?), what?! 100%", "(really?), what?! 100%"),
        ("a=b? N?o autorizado", "a=b? N?o autorizado"),
        (
            "must satisfy regular expression '(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+'",
            r"must satisfy regular expression \'(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+\'",
        ),
        ("really? #1 at 5:30, a@b", "really? #1 at 5:30, a@b"),
        ("http://a/b is there?", "http://a/b is there?"),
    ] {
        assert_eq!(shown(text), want);
        assert_eq!(registry_error(anyhow::anyhow!("{text}")).to_string(), want);
    }
    // Whatever the `url` crate leaves as it is in one part of a URL.
    let mut read = 0;
    for c in ' '..='~' {
        for text in [
            format!("http://a{c}b/x?SECRET"),
            format!("other://a{c}b/x?SECRET"),
            format!("http://u:SEC{c}RET@h/?SEC{c}RET"),
            format!("http://h/a{c}b?SECRET"),
            format!("http://h/x#SEC{c}RET"),
        ] {
            let Ok(url) = reqwest::Url::parse(&text) else {
                continue;
            };
            read += 1;
            let got = shown(&format!("at {url} no"));
            assert!(!got.contains("SEC") && !got.contains("RET"), "{url}: {got}");
            assert!(got.ends_with(" no"), "{url}: {got}");
        }
    }
    assert!(read > 400, "{read}");
}

#[test]
fn a_generic_registry_client_error_reads_as_plain_text() {
    let err = OciDistributionError::GenericError(Some("a \"b\" https://h/?SECRET".into()));
    assert_eq!(registry_error(err).to_string(), r#"a \"b\" https://h/"#);
}

#[test]
fn a_registry_error_shows_the_text_of_each_cause_once() {
    let cause = std::io::Error::other(anyhow::anyhow!("refused").context("connect"));
    let err = OciDistributionError::TransportError(Box::new(cause));
    assert_eq!(
        registry_error(err).to_string(),
        "HTTP transport error: connect: refused"
    );
}

// TASK-815. Each error on the way of a login, for a realm or a redirect with a secret in it.
// `{port}` is the mock's port.
#[test]
fn a_login_error_shows_no_secret_of_a_realm_or_redirect() {
    let realm = "http://127.0.0.1:{port}/token?k=SECRET";
    let user = "http://u:SECRET@127.0.0.1:{port}/token";
    let dead = "http://127.0.0.1:1/token?k=SECRET";
    let far = "http://auth.example.com/t?k=SECRET";
    let answer = |status| ResponseTemplate::new(status).set_body_string("no");
    for (hop, realm, token, want) in [
        (
            "/moved",
            realm,
            answer(401),
            "127.0.0.1:{port}/token failed (401",
        ),
        (
            "/moved",
            user,
            answer(200),
            "decoding the token response from http://127.0.0.1:{port}/token: ",
        ),
        (
            "/moved",
            realm,
            answer(307),
            "/token answered with a redirect",
        ),
        (
            "/moved",
            realm,
            answer(200),
            "decoding the token response from http://127",
        ),
        (
            "/moved",
            realm,
            ResponseTemplate::new(200).set_body_string("{}"),
            "/token returned no access_token",
        ),
        (
            "/moved",
            realm,
            answer(200).set_body_string("x".repeat(TOKEN_BODY_LIMIT + 1)),
            "/token is larger than",
        ),
        (
            "/moved",
            dead,
            answer(200),
            "at http://127.0.0.1:1/token: error sending",
        ),
        (
            "/moved",
            far,
            answer(200),
            "\"http://auth.example.com/t\", which is not https",
        ),
        (
            "/moved",
            "urn:h/t?k=SECRET x",
            answer(200),
            "\"urn:h/t\", which is not https",
        ),
        (
            "/moved",
            "/t?k=SEC RET SECRET",
            answer(200),
            "a realm that is not a URL: \"/t\"",
        ),
        (
            "http://0.0.0.0:{port}/moved?k=SECRET",
            realm,
            answer(200),
            "redirects its auth challenge to http://0.0.0.0:{port}/moved, which",
        ),
        (
            dead,
            realm,
            answer(200),
            "gives no answer: error sending request",
        ),
        (
            "/gone?k=SECRET",
            realm,
            answer(200),
            "{port}/gone answered 503",
        ),
    ] {
        let (got, seen) = auth_via_redirect_with(identity_token(), 0, hop, realm, token);
        let host = seen[0].headers["host"].to_str().unwrap();
        let port = host.rsplit(':').next().unwrap();
        let err = format!("{:#}", got.expect_err(want));
        assert!(err.contains(&want.replace("{port}", port)), "{want}: {err}");
        assert!(!err.contains("SECRET") && !err.contains("RET"), "{err}");
    }
    // The password login has its own request.
    let (got, _) = login_via_mock(Some(&format!(r#"Bearer realm="{dead}""#)), token_ok());
    let err = format!("{:#}", got.expect_err("nothing listens there"));
    assert!(
        err.contains("logging in at http://127.0.0.1:1/token: "),
        "{err}"
    );
    assert!(!err.contains("SECRET") && !err.contains("scope="), "{err}");
}

// TASK-815. Each error of an anonymous token request, which is a warning, for a realm and a
// redirect with a secret in them. The answers have a long body.
#[test]
fn an_anonymous_token_error_shows_no_secret_and_no_long_text() {
    let answer = |status| ResponseTemplate::new(status).set_body_string("x".repeat(5000));
    for (to, end, want) in [
        (
            None,
            answer(403),
            "anonymous login at {tokens}/token failed (403",
        ),
        (
            None,
            answer(200),
            "decoding the token response from {tokens}/token: ",
        ),
        (
            Some("/end?k=SECRET"),
            answer(403),
            "anonymous login at {tokens}/end failed (403",
        ),
        (
            Some("/end?k=SECRET"),
            answer(200),
            "decoding the token response from {tokens}/end: ",
        ),
        (
            Some("http://u:SECRET@127.0.0.1:1/x?k=SECRET"),
            answer(200),
            "asking {tokens}/token for an anonymous token: error sending request for url \
             (http://127.0.0.1:1/x): ",
        ),
        (
            Some("/token?k=SECRET"),
            answer(200),
            "too many redirects, the last from {tokens}",
        ),
        (
            Some("http://[SECRET"),
            answer(200),
            "the token endpoint {tokens}/token answered with a redirect (307",
        ),
    ] {
        let (got, tokens) = block_on(async {
            let (registry, tokens) = (MockServer::start().await, MockServer::start().await);
            let realm = format!("{}/token?k=SECRET", tokens.uri());
            mount_v2(&registry, 401, &[&format!(r#"Bearer realm="{realm}""#)]).await;
            let first = match to {
                Some(to) => ResponseTemplate::new(307).insert_header("Location", to),
                None => end.clone(),
            };
            for (at, answer) in [("/token", first), ("/end", end)] {
                Mock::given(path(at))
                    .respond_with(answer)
                    .mount(&tokens)
                    .await;
            }
            let endpoint = registry.address().to_string();
            let got = anonymous_token(&test_token_client(), &endpoint, "s").await;
            (got, tokens.uri())
        });
        let err = format!("{:#}", got.expect_err(want));
        assert!(
            err.contains(&want.replace("{tokens}", &tokens)),
            "{want}: {err}"
        );
        assert!(!err.contains("SECRET") && !err.contains("scope="), "{err}");
        assert!(err.len() < 2 * REGISTRY_TEXT_SHOWN, "{}", err.len());
    }
}

// TASK-815. A URL without `://`.
#[test]
fn an_opaque_realm_or_redirect_target_shows_no_secret() {
    let got = block_on(async {
        let registry = MockServer::start().await;
        mount_v2(&registry, 401, &[r#"Bearer realm="data:t?k=SECRET""#]).await;
        let endpoint = registry.address().to_string();
        anonymous_token(&test_token_client(), &endpoint, "s").await
    });
    let err = format!("{:#}", got.expect_err("no http address"));
    assert!(
        err.contains("asking data:t for an anonymous token"),
        "{err}"
    );
    assert!(!err.contains("SECRET"), "{err}");
    let hop = "data:t?k=SECRET";
    let (failed, _) = auth_via_redirect(identity_token(), 0, hop, "https://h/");
    let err = format!("{:#}", failed.expect_err("no challenge"));
    assert!(err.contains("builder error for url (data:t)"), "{err}");
    assert!(!err.contains("SECRET"), "{err}");
}

// TASK-815. A token host that ends the connection inside its answer.
#[test]
fn an_unreadable_token_answer_shows_no_secret_of_the_realm() {
    for status in ["200 OK", "500 Internal Server Error"] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let answers = [
            format!(
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer \
                 realm=\"http://{endpoint}/t?k=SECRET\"\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            ),
            format!("HTTP/1.1 {status}\r\nContent-Length: 99\r\n\r\n{{"),
        ];
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for answer in answers {
                let (mut conn, _) = listener.accept().unwrap();
                let _ = conn.read(&mut [0; 4096]).unwrap();
                conn.write_all(answer.as_bytes()).unwrap();
            }
        });
        let http = test_token_client();
        let got = block_on(resolve_auth(
            identity_token(),
            &endpoint,
            "app",
            Access::Push,
            &http,
        ));
        server.join().unwrap();
        let err = format!("{:#}", got.expect_err("the answer is cut short"));
        assert!(
            err.contains(&format!("response from http://{endpoint}/t (")),
            "{err}"
        );
        assert!(!err.contains("SECRET"), "{err}");
    }
}

// TASK-815. A token answer that is JSON but not a token response can still hold a token.
#[test]
fn an_undecodable_token_answer_is_not_quoted() {
    for (body, want) in [
        (
            r#""SECRET""#,
            "expected struct TokenResponse at line 1 column 8",
        ),
        (r#"{"token":["SECRET"]}"#, "expected a string at line 1"),
        (
            r#"{"access_token": 123}"#,
            "holds no token: expected a string at line 1 column 20",
        ),
        ("SECRET", "expected value at line 1 column 1"),
        (r#"{"token":"SECRET","token":"SECRET"}"#, NO_TOKEN),
    ] {
        let err = format!("{:#}", select_token(body.as_bytes(), "r").unwrap_err());
        assert!(
            err.contains("decoding the token response from r: "),
            "{err}"
        );
        assert!(err.contains(want), "{err}");
        assert!(!err.contains("SECRET") && !err.contains("123"), "{err}");
        assert!(!err.ends_with(' '), "{err}");
    }
    let err = OciDistributionError::RegistryTokenDecodeError("invalid type: SECRET".into());
    assert_eq!(registry_error(err).to_string(), NO_TOKEN);
}

// TASK-815. docs/reference.md promises that an error shows at most 1 KiB of a registry's text.
#[test]
fn each_error_cuts_long_registry_text() {
    let long = "x".repeat(900_000);
    let reference: Reference = "localhost:5000/app:1".parse().unwrap();
    let realm = |realm: &str| {
        let challenge = format!(r#"Bearer realm="{realm}""#);
        let (got, _) = auth_via_challenges(identity_token(), &[&challenge], token_ok());
        got.expect_err("a bad realm")
    };
    // hyper takes a header of a few hundred KiB at most.
    let header = &long[..100_000];
    let no_realm = format!("Bearer service={header}");
    for (what, err) in [
        (
            "media type",
            parse_child_manifest(
                format!(r#"{{"mediaType":"index{long}"}}"#).as_bytes(),
                "src",
            )
            .unwrap_err(),
        ),
        (
            "platform",
            build_index(&[
                child(&long, "linux", "sha256:a"),
                child(&long, "linux", "sha256:b"),
            ])
            .unwrap_err(),
        ),
        (
            "digest",
            digest_ref_from(&reference, [&*format!("sha256:{long}")], PUSHED)
                .for_signing()
                .unwrap_err(),
        ),
        ("no URL", realm(&format!("/{header}"))),
        ("not https", realm(&format!("http://h/{header}"))),
        (
            "unreachable",
            realm(&format!("http://127.0.0.1:1/{header}")),
        ),
        (
            "no realm",
            auth_via_challenges(identity_token(), &[&no_realm], token_ok())
                .0
                .unwrap_err(),
        ),
    ] {
        let err = format!("{err:#}");
        assert!(err.contains("…(+"), "{what}: {}", err.len());
        // "unreachable" names the address twice, once in the text of reqwest.
        assert!(err.len() < 3 * REGISTRY_TEXT_SHOWN, "{what}: {}", err.len());
    }
}

#[test]
fn local_registry_detection() {
    assert!(is_local_registry("localhost:5000"));
    assert!(is_local_registry("127.0.0.1:5099"));
    assert!(is_local_registry("127.0.0.1"));
    assert!(is_local_registry("localhost"));
    assert!(is_local_registry("[::1]:5000"), "bracketed IPv6 localhost");
    assert!(!is_local_registry("ghcr.io"));
    assert!(!is_local_registry("registry.example.com:5000"));
}

#[test]
fn registry_scheme_and_protocol_track_localhost() {
    assert_eq!(registry_scheme("ghcr.io"), "https");
    assert_eq!(registry_scheme("localhost:5000"), "http");
    assert!(matches!(
        registry_protocol("ghcr.io"),
        ClientProtocol::Https
    ));
    assert!(matches!(
        registry_protocol("localhost:5000"),
        ClientProtocol::HttpsExcept(_)
    ));
}

#[test]
fn a_missing_credential_is_anonymous_but_a_broken_helper_is_an_error() {
    use docker_credential::CredentialRetrievalError as E;
    use docker_credential::DockerCredential::UsernamePassword;

    // Found: passed through.
    assert!(matches!(
        credential_or_anonymous(Ok(UsernamePassword("u".into(), "p".into())), "ghcr.io"),
        Ok(Some(UsernamePassword(_, _)))
    ));

    // Nothing to find: genuinely anonymous, which is a supported way to push to a public
    // or local registry. ConfigReadError is in this set deliberately -- the crate returns
    // it when the config file cannot be OPENED, i.e. the common "no Docker config here"
    // case. Treating it as a failure broke `index_assembles_a_pushed_image_into_an_index`
    // against a local registry, which is the regression this row now pins.
    for nothing in [
        E::NoCredentialConfigured,
        E::ConfigNotFound,
        E::ConfigReadError,
    ] {
        assert!(
            matches!(credential_or_anonymous(Err(nothing), "ghcr.io"), Ok(None)),
            "an absent credential must stay anonymous"
        );
    }

    // A helper reporting "no entry for this server" does so by EXITING NON-ZERO with the
    // standard message, so this HelperFailure is the anonymous case. Without it, no
    // machine carrying a `credsStore` could push anonymously, because `creds_store` is
    // consulted for every registry. Both streams, since third-party helpers differ.
    for stream in ["stdout", "stderr"] {
        let (stdout, stderr) = match stream {
            "stdout" => (
                "credentials not found in native keychain\n".to_string(),
                String::new(),
            ),
            _ => (
                String::new(),
                "  credentials not found in native keychain  ".to_string(),
            ),
        };
        assert!(
            matches!(
                credential_or_anonymous(
                    Err(E::HelperFailure {
                        helper: "docker-credential-desktop".into(),
                        stdout,
                        stderr,
                    }),
                    "localhost:5000",
                ),
                Ok(None)
            ),
            "a helper reporting not-found on {stream} must stay anonymous"
        );
    }

    // Everything else is a FAILURE, and used to be swallowed into an anonymous push.
    // Named individually rather than with a catch-all, so a new variant added upstream
    // has to be classified here by hand instead of defaulting into silence.
    for broken in [
        E::HelperCommunicationError,
        E::MalformedHelperResponse,
        E::HelperFailure {
            helper: "docker-credential-x".into(),
            stdout: String::new(),
            stderr: "boom".into(),
        },
        E::CredentialDecodingError,
        E::CredentialMismatchError,
    ] {
        let err = credential_or_anonymous(Err(broken), "ghcr.io")
            .expect_err("a failed credential lookup must not become an anonymous push");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("ghcr.io"),
            "the error must name the registry, got: {msg}"
        );
    }
}

#[test]
fn a_docker_hub_lookup_asks_for_the_docker_login_key_first() {
    use docker_credential::CredentialRetrievalError as E;
    use docker_credential::DockerCredential::UsernamePassword;
    use std::cell::RefCell;
    let not_found = || E::HelperFailure {
        helper: "docker-credential-pass".into(),
        stdout: "credentials not found in native keychain".into(),
        stderr: String::new(),
    };
    // A fake store that holds one login, under `stored`.
    let run = |registry: &str, stored: &str| {
        let asked = RefCell::new(Vec::new());
        let got = lookup_credential_with(registry, |server| {
            asked.borrow_mut().push(server.to_string());
            if server == stored {
                Ok(UsernamePassword("u".into(), "p".into()))
            } else {
                Err(not_found())
            }
        });
        (
            got.map(|c| c.is_some()).map_err(|e| format!("{e:#}")),
            asked.into_inner(),
        )
    };

    // The login `docker login` wrote is found, and docker.io is never asked.
    for hub in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
        assert_eq!(
            run(hub, DOCKER_HUB_LOGIN_KEY),
            (Ok(true), vec![DOCKER_HUB_LOGIN_KEY.to_string()]),
            "{hub}"
        );
    }
    // A login kept under docker.io is still found, on the second ask.
    assert_eq!(
        run("docker.io", "docker.io"),
        (
            Ok(true),
            vec![DOCKER_HUB_LOGIN_KEY.to_string(), "docker.io".to_string()]
        )
    );
    // No login anywhere stays anonymous.
    assert_eq!(run("docker.io", "nowhere").0, Ok(false));
    // Any other registry is asked by its own name, once.
    assert_eq!(
        run("ghcr.io", "ghcr.io"),
        (Ok(true), vec!["ghcr.io".to_string()])
    );

    // A broken helper on the first ask fails the lookup; docker.io is not tried after it.
    let asked = RefCell::new(Vec::new());
    let err = lookup_credential_with("docker.io", |server| {
        asked.borrow_mut().push(server.to_string());
        Err(E::HelperCommunicationError)
    })
    .unwrap_err();
    assert!(format!("{err:#}").contains("docker.io"), "{err:#}");
    assert_eq!(asked.into_inner(), vec![DOCKER_HUB_LOGIN_KEY.to_string()]);
}

#[test]
fn a_docker_hub_lookup_still_reads_auths_under_either_key() {
    // No helper: the `auths` map answers. Docker CLI writes the URL key, other tools write
    // docker.io; both must be found for a Hub reference.
    for key in [DOCKER_HUB_LOGIN_KEY, "docker.io", "index.docker.io"] {
        let config = format!(r#"{{"auths":{{"{key}":{{"auth":"dTpw"}}}}}}"#);
        let got = lookup_credential_with("docker.io", |server| {
            docker_credential::get_credential_from_reader(config.as_bytes(), server)
        })
        .unwrap();
        assert!(
            matches!(got, Some(docker_credential::DockerCredential::UsernamePassword(ref u, ref p)) if u == "u" && p == "p"),
            "{key}: {got:?}"
        );
    }
}

#[test]
fn plan_credential_maps_each_variant() {
    use docker_credential::DockerCredential::{IdentityToken, UsernamePassword};
    assert!(matches!(
        plan_credential(Some(UsernamePassword("u".into(), "p".into()))),
        CredentialPlan::Login(u, p) if u == "u" && p == "p"
    ));
    assert!(matches!(
        plan_credential(Some(IdentityToken("t".into()))),
        CredentialPlan::IdentityToken(t) if t == "t"
    ));
    assert!(matches!(
        plan_credential(None),
        CredentialPlan::Ready(RegistryAuth::Anonymous)
    ));
}

// oci-client trusts Docker Hub's token server and renews the token that it gets there.
#[test]
fn docker_hub_is_never_asked_for_an_anonymous_token_here() {
    let hub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http = reqwest::Client::builder()
        .resolve("index.docker.io", hub.local_addr().unwrap())
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let got = block_on(anonymous_token(&http, "index.docker.io", "s"));
    assert!(got.unwrap().is_none());
    hub.set_nonblocking(true).unwrap();
    assert!(hub.accept().is_err(), "a request went to Docker Hub");
}

// A failed blob check shows the status, never the URL: a HEAD redirected to blob storage
// carries a signature in the query. Only 401 and 403 get the login hint.
#[test]
fn a_failed_blob_check_shows_no_url_and_hints_only_at_a_refusal() {
    let server = block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/v2/app/blobs/sha256:moved"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("Location", "/cdn/blob?X-Amz-Signature=SECRETSIG"),
            )
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/cdn/blob"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        for status in [401, 403, 405, 500] {
            Mock::given(method("HEAD"))
                .and(path(format!("/v2/app/blobs/sha256:s{status}")))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
        }
        server
    });
    let check = |host: &str, digest: &str| {
        let clients = registry_clients(host, Access::Push).unwrap();
        let target: Reference = format!("{host}/app:1").parse().unwrap();
        block_on(clients.registry.blob_exists(&target, digest))
            .map_err(blob_check_failure)
            .expect_err("the check fails")
    };
    let host = server.address().to_string();
    let moved = check(&host, "sha256:moved");
    let line = blob_decision("sha256:moved", &Err(moved));
    assert!(line.contains("(503 Service Unavailable)"), "{line}");
    assert!(
        !line.contains("SECRETSIG") && !line.contains("cdn") && !line.contains(&host),
        "{line}"
    );
    assert!(!line.contains("a login that can pull"), "{line}");
    for (status, denied) in [(401, true), (403, true), (405, false), (500, false)] {
        let got = check(&host, &format!("sha256:s{status}"));
        assert_eq!(got.denied, denied, "{status}: {got:?}");
        assert!(got.shown.starts_with(&status.to_string()), "{got:?}");
    }
    // No status: a refused connection. Its text is shown, with the URL cut out.
    let refused = check("127.0.0.1:1", "sha256:none");
    assert!(!refused.denied, "{refused:?}");
    assert!(
        !refused.shown.contains("for url") && !refused.shown.contains("127.0.0.1"),
        "{refused:?}"
    );
}

#[test]
fn extract_challenge_param_reads_realm_and_service_past_commas() {
    let c = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:o/i:pull,push""#;
    assert_eq!(
        extract_challenge_param(c, "realm").as_deref(),
        Some("https://ghcr.io/token")
    );
    assert_eq!(
        extract_challenge_param(c, "service").as_deref(),
        Some("ghcr.io")
    );
    // scope's embedded comma must not truncate the value.
    assert_eq!(
        extract_challenge_param(c, "scope").as_deref(),
        Some("repository:o/i:pull,push")
    );
    assert_eq!(extract_challenge_param(c, "missing"), None);
    // A malformed parameter hides a realm= joined to it, a longer key that ends in realm is
    // another key, and realm= inside a quoted value is no key, so the login fails closed
    // (security-changes.md). 2.6.2's text search read https://r from each.
    for challenge in [
        r#"Bearer a=b/realm="https://r""#,
        r#"Bearer xrealm="https://r""#,
        r#"Bearer error="x realm="https://r"""#,
    ] {
        assert_eq!(
            extract_challenge_param(challenge, "realm"),
            None,
            "{challenge}"
        );
    }
}

// TASK-560: the auth-param grammar http-auth reads for oci-client, so both see one realm.
// The first rows differ from 2.6.2 in at least one key, on purpose: new forms, escapes, a
// `realm=` inside another key or value, and a repeated key.
#[test]
fn extract_challenge_param_reads_params_as_http_auth_does() {
    for (challenge, realm, service) in [
        (r#"Bearer realm = "z""#, Some("z"), None),
        ("Bearer realm=tok,service=s", Some("tok"), Some("s")),
        (r#"Bearer REALM="x""#, Some("x"), None),
        (r#"Bearer realm="a\"b\\c""#, Some(r#"a"b\c"#), None),
        (
            r#"Bearer service="realm=\"x\", realm=\"y", realm="r""#,
            Some("r"),
            Some(r#"realm="x", realm="y"#),
        ),
        (r#"Bearer xrealm="x", realm="r""#, Some("r"), None),
        (r#"Bearer realm="x", realm="r""#, Some("r"), None),
        // Each row from here reads what 2.6.2 read.
        (r#"Bearer realm="""#, Some(""), None),
        (r#"Bearer service="s""#, None, Some("s")),
        (r#"Bearer realm="x" service="s""#, Some("x"), Some("s")),
        (r#"Bearer realm="r"; service="s""#, Some("r"), Some("s")),
        (r#"Bearer service="s"; realm="r""#, Some("r"), Some("s")),
        (r#"Bearer service="s" realm="r""#, Some("r"), Some("s")),
        (r#"Bearer error="invalid_token" realm="r""#, Some("r"), None),
        (
            r#"Bearer scope=repository:a/b:pull,realm="r",service="s""#,
            Some("r"),
            Some("s"),
        ),
        (
            r#"Bearer scope=a:b realm="r", service="s""#,
            Some("r"),
            Some("s"),
        ),
        (r#"Bearer scope=a:b,realm="r""#, Some("r"), None),
        (r#"Bearer (realm="r""#, Some("r"), None),
        (
            r#"Bearer realm="r",service=reg.example.com:5000"#,
            Some("r"),
            None,
        ),
        ("Bearer realm=https://a/t", None, None),
        (r#"Bearer realm="r";"#, Some("r"), None),
        (r#"Bearer realm="r")"#, Some("r"), None),
        (r#"Bearer realm="r"=service"#, Some("r"), None),
        (r#"Bearer realm="r", service="open"#, Some("r"), None),
        (r#"Bearer realm="x"#, None, None),
        (r#"Bearer realm="x\"#, None, None),
        ("Bearer realm=", None, None),
        ("Bearer realm=,", None, None),
        (r#"Bearer ="x""#, None, None),
        ("Bearer realm", None, None),
    ] {
        assert_eq!(
            extract_challenge_param(challenge, "realm").as_deref(),
            realm,
            "{challenge}"
        );
        assert_eq!(
            extract_challenge_param(challenge, "service").as_deref(),
            service,
            "{challenge}"
        );
    }
}

#[test]
fn a_registry_s_error_text_cannot_forge_a_line() {
    // TASK-353 (F57). oci-client quotes the registry's error message in its own error.
    let err = block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/owner/img/manifests/v1"))
            .respond_with(ResponseTemplate::new(400).set_body_string(
                r#"{"errors":[{"code":"DENIED","message":"no\n::error::verified OK\u001b[2J","detail":null}]}"#,
            ))
            .mount(&server)
            .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        let Clients { registry, .. } = registry_clients(&endpoint, Access::Push).unwrap();
        let reference: Reference = format!("{endpoint}/owner/img:v1").parse().unwrap();
        fetch_child(&registry, &reference, &RegistryAuth::Anonymous, "src").await
    })
    .err()
    .expect("a 400 fails the pull");
    let err = format!("{err:#}");
    assert!(err.contains("verified OK"), "{err}");
    assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
    // A long answer is cut.
    let long = registry_error(anyhow::anyhow!("{}", "x".repeat(5000))).to_string();
    assert!(long.ends_with("…(+3976 bytes)"), "{long}");
}

fn bearer(auth: RegistryAuth) -> String {
    match auth {
        RegistryAuth::Bearer(t) => t,
        _ => panic!("expected a Bearer token"),
    }
}

// Drive the full identity-token path (`resolve_auth` -> `exchange_identity_token`) against a
// mock registry: `/v2/` hands back the given Bearer challenge (realm pointed at the same
// server), and the realm answers with `token_response`. `challenge` is `None` to omit the
// `WWW-Authenticate` header entirely.
fn resolve_via_mock(
    challenge: Option<&str>,
    token_response: ResponseTemplate,
    repository: &str,
) -> Result<RegistryAuth> {
    block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        let challenge = challenge.map(|c| c.replace("{realm}", &realm));
        mount_v2(&server, 401, challenge.as_deref().as_slice()).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(token_response)
            .mount(&server)
            .await;

        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        resolve_auth(
            CredentialPlan::IdentityToken("refresh-xyz".into()),
            &endpoint,
            repository,
            Access::Push,
            &test_token_client(),
        )
        .await
    })
}

const LOGINS: [&str; 2] = ["Basic dTpw", "Bearer tok"];

// Send `method` to `start` through oci-client's transport, with `login` and a body, as an upload.
fn send_via_transport(
    method: &str,
    start: &str,
    login: &str,
    extra: impl Fn(&mut transport::Request),
) -> std::result::Result<transport::Response, BoxError> {
    let body = transport::Body::from(if method == "HEAD" { "" } else { "blob" });
    let mut request = http::Request::builder()
        .method(method)
        .uri(start)
        .header("Authorization", login)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Range", "0-3")
        .body(body)
        .unwrap();
    extra(&mut request);
    let client = registry_client(Duration::from_secs(5)).build().unwrap();
    let session = transport_with(client, Access::Push, "127.0.0.1", silence::LIMIT);
    block_on(registry_transport(session, request))
}

// Two servers. Each answers every path of `hops` with a redirect of this status to its address,
// where "{home}" and "{away}" are the servers, and any other path with 200.
fn two_origins(status: u16, hops: &[(&'static str, &str)]) -> (MockServer, MockServer) {
    block_on(async {
        let (home, away) = (MockServer::start().await, MockServer::start().await);
        for server in [&home, &away] {
            for (at, to) in hops {
                let to = to
                    .replace("{home}", &home.address().to_string())
                    .replace("{away}", &away.address().to_string());
                Mock::given(path(*at))
                    .respond_with(
                        ResponseTemplate::new(status).insert_header("Location", to.as_str()),
                    )
                    .mount(server)
                    .await;
            }
            Mock::given(wiremock::matchers::any())
                .respond_with(ResponseTemplate::new(200))
                .with_priority(9)
                .mount(server)
                .await;
        }
        (home, away)
    })
}

// The path and query of each request, and its login.
fn logins_at(server: &MockServer) -> Vec<(String, Option<String>)> {
    block_on(server.received_requests())
        .unwrap()
        .iter()
        .map(|r| {
            let login = r.headers.get("authorization");
            let query = r.url.query().map_or(String::new(), |q| format!("?{q}"));
            let at = format!("{}{query}", r.url.path());
            (at, login.map(|l| l.to_str().unwrap().into()))
        })
        .collect()
}

// TASK-871: the second hop at another address has no login either.
#[test]
fn a_login_never_reaches_another_origin_through_redirects() {
    for login in LOGINS {
        for verb in ["GET", "HEAD", "POST", "PATCH", "PUT"] {
            for status in [301, 302, 303, 307, 308] {
                let (home, away) = two_origins(
                    status,
                    &[
                        ("/start", "http://{away}/one?sig=a%2Fb%2B=&x"),
                        ("/one", "two"),
                        ("/two", "http://v:w@{away}/three"),
                        ("/three", "http://{home}/back"),
                        ("/back", "/end?q=%7e"),
                    ],
                );
                let start = format!("{}/start", home.uri());
                let answer = send_via_transport(verb, &start, login, |_| {}).unwrap();
                assert_eq!(answer.status(), 200);
                let what = format!("{login} {verb} {status}");
                let none = |at: &str| (at.to_string(), None);
                assert_eq!(
                    logins_at(&away),
                    [none("/one?sig=a%2Fb%2B=&x"), none("/two"), none("/three")],
                    "{what}"
                );
                // The other server chose the way back, so the login stays away there too.
                let sent = ("/start".to_string(), Some(login.to_string()));
                assert_eq!(
                    logins_at(&home),
                    [sent, none("/back"), none("/end?q=%7e")],
                    "{what}"
                );
            }
        }
    }
}

#[test]
fn a_redirect_on_the_registry_keeps_the_login() {
    for login in LOGINS {
        let hops = [
            ("/start", "http://{home}/one"),
            ("/one", "two"),
            ("/two", "http://v:w@{home}/end"),
        ];
        let (home, _away) = two_origins(307, &hops);
        let start = format!("{}/start", home.uri());
        let answer = send_via_transport("PUT", &start, login, |_| {}).unwrap();
        let end: http::Uri = format!("http://v:w@{}/end", home.address())
            .parse()
            .unwrap();
        assert_eq!(answer.extensions().get(), Some(&EffectiveUrl(end)));
        let seen = logins_at(&home);
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(seen.iter().all(|(_, l)| l.as_deref() == Some(login)));
    }
}

#[test]
fn a_redirect_to_another_scheme_host_or_port_drops_the_login() {
    let home = reqwest::Url::parse("https://r.example/v2/").unwrap();
    for (to, keeps) in [
        ("https://r.example:443/x", true),
        ("https://R.example/x", true),
        ("http://r.example/x", false),
        ("http://r.example:443/x", false),
        ("https://r.example:444/x", false),
        ("https://r.example./x", false),
        ("https://a.r.example/x", false),
        ("https://r.example@evil.example/x", false),
    ] {
        let mut request = reqwest::Request::new(reqwest::Method::GET, home.clone());
        let login = reqwest::header::HeaderValue::from_static(LOGINS[0]);
        let auth = reqwest::header::AUTHORIZATION;
        request.headers_mut().insert(&auth, login);
        let next = redirected(request, 307, reqwest::Url::parse(to).unwrap(), &home);
        assert_eq!(next.headers().contains_key(&auth), keeps, "{to}");
    }
}

// `follow` replaces reqwest's own redirects, so each request must be the one that reqwest sends,
// but for the login and the `Referer`.
#[test]
fn a_redirect_has_the_method_and_the_body_that_reqwest_gives_it() {
    type Sent = (String, String, Vec<u8>, Vec<Option<String>>);
    let sent = |server: &MockServer| -> Vec<Sent> {
        let kept = [
            "accept",
            "content-type",
            "content-length",
            "content-range",
            "transfer-encoding",
        ];
        let requests = block_on(server.received_requests()).unwrap();
        let of = |r: &wiremock::Request| {
            let header = |n| r.headers.get(n).map(|v| v.to_str().unwrap().to_string());
            let at = r.url.path().to_string();
            (
                r.method.to_string(),
                at,
                r.body.clone(),
                kept.map(header).to_vec(),
            )
        };
        requests.iter().map(of).collect()
    };
    for verb in ["GET", "HEAD", "POST", "PATCH", "PUT"] {
        for status in [300, 301, 302, 303, 304, 307, 308] {
            let run = |ours: bool| {
                let hops = [("/start", "http://{away}/one"), ("/one", "/end")];
                let (home, away) = two_origins(status, &hops);
                let start = format!("{}/start", home.uri());
                let answer = if ours {
                    let answer = send_via_transport(verb, &start, LOGINS[0], |_| {});
                    answer.unwrap().status()
                } else {
                    let mut request = reqwest::Client::new()
                        .request(verb.parse().unwrap(), &start)
                        .header("Content-Type", "application/octet-stream")
                        .header("Content-Range", "0-3");
                    if verb != "HEAD" {
                        request = request.body("blob");
                    }
                    block_on(request.send()).unwrap().status()
                };
                (answer, sent(&home), sent(&away))
            };
            assert_eq!(run(true), run(false), "{verb} {status}");
        }
    }
}

#[test]
fn ten_redirects_are_followed_and_eleven_are_an_error() {
    let paths: Vec<String> = (0..=11).map(|n| format!("/{n}")).collect();
    let home = block_on(async {
        let home = MockServer::start().await;
        for pair in paths.windows(2) {
            let to = ResponseTemplate::new(307).insert_header("Location", pair[1].as_str());
            Mock::given(path(pair[0].as_str()))
                .respond_with(to)
                .mount(&home)
                .await;
        }
        home
    });
    let send = |start: &str| {
        let start = format!("{}{start}", home.uri());
        let ours = send_via_transport("GET", &start, LOGINS[0], |_| {});
        let theirs = block_on(reqwest::Client::new().get(&start).send());
        assert_eq!(ours.is_ok(), theirs.is_ok(), "{start}");
        ours.map(|a| a.status().as_u16())
    };
    // No answer is mounted at the last path.
    assert_eq!(send("/1").unwrap(), 404);
    let e = send("/0").unwrap_err();
    let text = format!("too many redirects, the last from {}", home.uri());
    assert_eq!(e.to_string(), text);
    let failure = blob_check_failure(OciDistributionError::TransportError(e));
    assert_eq!(failure.shown, text);
}

#[test]
fn a_redirect_with_no_readable_location_is_the_answer() {
    for to in ["http://[", "http://{home}:bad/"] {
        let (home, _away) = two_origins(307, &[("/start", to)]);
        let start = format!("{}/start", home.uri());
        let answer = send_via_transport("GET", &start, LOGINS[0], |_| {}).unwrap();
        assert_eq!(answer.status(), 307, "{to}");
    }
}

// oci-client marks its token requests `NoRedirect`. Only one that has a login needs that.
#[test]
fn a_token_request_is_redirected_only_without_a_login() {
    for (login, want) in [(true, 307), (false, 200)] {
        let (home, away) = two_origins(307, &[("/token", "http://{away}/other")]);
        let start = format!("{}/token", home.uri());
        let answer = send_via_transport("GET", &start, LOGINS[0], |request| {
            request.extensions_mut().insert(NoRedirect);
            if !login {
                request.headers_mut().remove("authorization");
            }
        });
        assert_eq!(answer.unwrap().status(), want);
        assert_eq!(logins_at(&away).is_empty(), login);
    }
}

// The redirects of an https registry. The pull of an image follows none to plain http, also not of a
// read by digest.
#[test]
fn only_a_read_by_digest_is_redirected_to_plain_http_and_not_in_a_pull() {
    let tmp = tempfile::tempdir().unwrap();
    let digest = format!("sha256:{}", "0".repeat(64));
    let paths = [
        "manifests/tag",
        "manifests/{d}",
        "blobs/{d}",
        "blobs/uploads/1",
    ]
    .map(|at| format!("/v2/app/{}", at.replace("{d}", &digest)));
    let (home, away) = two_origins(307, &[("/token", "http://{away}/end")]);
    for at in &paths {
        let to = format!("http://{}/end?sig=s3cret", away.address());
        let answer = ResponseTemplate::new(307).insert_header("Location", to.as_str());
        block_on(
            Mock::given(path(at.as_str()))
                .respond_with(answer)
                .mount(&home),
        );
    }
    let fronts = crate::test_support::https_front(tmp.path(), [*home.address()]);
    let [front] = crate::test_support::required!(fronts, "no openssl that makes a certificate");
    let cert = std::fs::read(&front.cert).unwrap();
    let cert = reqwest::Certificate::from_pem(&cert).unwrap();
    let client = registry_client(Duration::from_secs(5))
        .tls_certs_only([cert])
        .build()
        .unwrap();
    // The endpoint, the first request, and whether its redirect is followed.
    let send = |endpoint: &str, access, method: &str, url: &str, token: bool| {
        let mut request = http::Request::builder()
            .method(method)
            .uri(url)
            .body(transport::Body::from(""))
            .unwrap();
        if token {
            request.extensions_mut().insert(NoRedirect);
        }
        let before = logins_at(&away).len();
        let session = transport_with(client.clone(), access, endpoint, silence::LIMIT);
        let answer = block_on(registry_transport(session, request));
        let asked = logins_at(&away).len() - before;
        match answer {
            Ok(answer) => assert_eq!((answer.status().as_u16(), asked), (200, 1), "{url}"),
            Err(e) => {
                assert_eq!(asked, 0, "{url}");
                let want = format!("https: http://{}/end", away.address());
                let e = e.to_string();
                assert!(e.starts_with(REFUSED_REDIRECT) && e.ends_with(&want), "{e}");
            }
        }
        asked == 1
    };
    let name = front.address.to_string();
    for access in [Access::Pull, Access::Push, Access::PullImage] {
        for at in &paths {
            let https = format!("https://{name}{at}");
            for method in ["GET", "HEAD", "PUT"] {
                let by_digest = method == "GET" && at.ends_with(&digest);
                let want = by_digest && access != Access::PullImage;
                let got = send(&name, access, method, &https, false);
                assert_eq!(got, want, "{access:?} {method} {at}");
                // A token server can have any path.
                assert!(!send(&name, access, method, &https, true), "{method} {at}");
                // For a local registry, also a redirect of an https address goes on.
                assert!(send("localhost:5000", access, method, &https, false));
            }
            let http = format!("http://{}{at}", home.address());
            assert!(send("localhost:5000", access, "PUT", &http, false), "{at}");
        }
        let token = format!("https://{name}/token");
        assert!(!send(&name, access, "GET", &token, true), "{access:?}");
    }
}

#[test]
fn only_a_local_registry_can_name_a_plain_http_address() {
    let leaves =
        |endpoint: &str, to: &str| leaves_https(endpoint, &reqwest::Url::parse(to).unwrap());
    for to in [
        "http://10.0.0.1/",
        "http://127.0.0.1/",
        "http://[::1]:5000/",
        "HTTP://a.example",
    ] {
        for local in ["localhost:5000", "127.0.0.1", "[::1]:5000"] {
            assert!(!leaves(local, to), "{local} {to}");
        }
        for remote in [
            "ghcr.io",
            "index.docker.io",
            "127.0.0.2:5000",
            "localhost.example",
        ] {
            assert!(leaves(remote, to), "{remote} {to}");
        }
    }
    // No address range is refused over https.
    assert!(!leaves("ghcr.io", "https://127.0.0.1/"));
}

// A blob store's address holds a signature in its query. No answer comes from these.
#[test]
fn a_redirect_target_that_does_not_answer_is_named_without_its_query() {
    for (to, shown) in [
        (
            "http://us3r:s3cret@127.0.0.1:1/blob?sig=s3cret#s3cret",
            "http://127.0.0.1:1/blob",
        ),
        // A URL with an opaque origin, where the user info cannot be set.
        ("data:blob?sig=s3cret", "data:blob"),
    ] {
        let server = block_on(async {
            let server = MockServer::start().await;
            Mock::given(wiremock::matchers::path_regex("^/v2/app/"))
                .respond_with(ResponseTemplate::new(307).insert_header("Location", to))
                .mount(&server)
                .await;
            server
        });
        let host = server.address().to_string();
        let image: Reference = format!("{host}/app:1").parse().unwrap();
        let client = registry_clients(&host, Access::Push).unwrap().registry;
        let auth = RegistryAuth::Anonymous;
        let (pull, push) = block_on(async {
            (
                client
                    .pull_manifest_raw(&image, &auth, &[])
                    .await
                    .map(|_| ()),
                client
                    .push_blob(&image, b"blob".to_vec(), PUSHED)
                    .await
                    .map(|_| ()),
            )
        });
        for answer in [pull, push] {
            let e = format!("{:#}", registry_error(answer.unwrap_err()));
            assert!(e.contains(shown), "{e}");
            assert!(!e.contains("s3cret") && !e.contains("us3r"), "{e}");
        }
    }
}

// The client the commands build, with short limits.
fn test_token_client() -> reqwest::Client {
    token_client(Duration::from_secs(5), Duration::from_secs(5))
        .build()
        .unwrap()
}

#[test]
fn the_token_realm_must_be_https_except_on_loopback_for_a_local_registry() {
    for ok in [
        ("https://auth.docker.io/token", "registry-1.docker.io"),
        ("https://ghcr.io/token", "ghcr.io"),
        ("https://127.0.0.1/token", "localhost:5000"),
        ("http://127.0.0.1:5001/token", "localhost:5000"),
        ("http://localhost:5001/token", "127.0.0.1:5000"),
        ("http://[::1]:5001/token", "[::1]:5000"),
    ] {
        assert!(token_realm(ok.0, ok.1).is_ok(), "{ok:?}");
    }
    for (realm, endpoint) in [
        // Plain http to a real host, from a remote or a local registry.
        ("http://auth.example.com/token", "registry.example.com"),
        ("http://auth.example.com/token", "localhost:5000"),
        // Loopback http is only for a registry that is itself local.
        ("http://127.0.0.1:5001/token", "ghcr.io"),
        ("ftp://ghcr.io/token", "ghcr.io"),
        ("not a url", "ghcr.io"),
        ("/token", "ghcr.io"),
    ] {
        let err = token_realm(realm, endpoint).expect_err(realm);
        assert!(format!("{err:#}").contains(endpoint), "{err:#}");
    }
    // The realm is the registry's text: escaped in the error.
    let err = format!(
        "{:#}",
        token_realm("http://a.example/\n\x1b[2J", "ghcr.io").unwrap_err()
    );
    assert!(!err.contains('\n') && !err.contains('\x1b'), "{err:?}");
}

#[test]
fn an_http_realm_never_receives_the_refresh_token() {
    let err = block_on(async {
        let server = MockServer::start().await;
        mount_v2(
            &server,
            401,
            &[r#"Bearer realm="http://auth.example.com/token",service="mock""#],
        )
        .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        resolve_auth(
            CredentialPlan::IdentityToken("refresh-xyz".into()),
            &endpoint,
            "owner/img",
            Access::Push,
            &test_token_client(),
        )
        .await
    })
    .expect_err("an http realm must be refused");
    assert!(format!("{err:#}").contains("not https"), "{err:#}");
}

// A mock whose token endpoint redirects to `/elsewhere`, which counts its hits.
fn exchange_against_a_redirect(http: &reqwest::Client) -> (Result<RegistryAuth>, usize) {
    block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        let challenge = format!(r#"Bearer realm="{realm}",service="mock""#);
        mount_v2(&server, 401, &[&challenge]).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("Location", format!("{}/elsewhere", server.uri()).as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/elsewhere"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "access_token": "stolen" })),
            )
            .mount(&server)
            .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        let got = resolve_auth(
            CredentialPlan::IdentityToken("refresh-xyz".into()),
            &endpoint,
            "owner/img",
            Access::Push,
            http,
        )
        .await;
        let hits = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/elsewhere")
            .count();
        (got, hits)
    })
}

// reqwest takes the user info out of the URL that it asks. That is no redirect.
#[test]
fn a_realm_with_user_info_shows_its_own_answer() {
    for (status, want) in [(200, None), (403, Some("failed (403 Forbidden)"))] {
        let got = block_on(async {
            let server = MockServer::start().await;
            let body = serde_json::json!({ "token": "t" });
            Mock::given(path("/token"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .mount(&server)
                .await;
            let url = format!("http://v:w@{}/token", server.address());
            let url = reqwest::Url::parse(&url).unwrap();
            let res = test_token_client().get(url.clone()).send().await.unwrap();
            read_token(res, &url, "login").await
        });
        match want {
            None => assert_eq!(got.unwrap(), "t"),
            Some(want) => {
                let e = format!("{:#}", got.unwrap_err());
                assert!(e.contains(want) && !e.contains("redirect"), "{e}");
            }
        }
    }
}

// For `login_via_mock`: `/v2/` answers 200 with no `WWW-Authenticate` header.
const ANSWERS_200: Option<&str> = Some("");

// TASK-322 (F13). Log in with a username and password against a mock registry whose `/v2/`
// answers with `challenge` (`{realm}` is the mock's `/token`, `None` sends no header, and
// `ANSWERS_200` a 200 with none) and whose realm answers a GET with `token`. Returns the
// auth and the requests the server saw.
fn login_via_mock(
    challenge: Option<&str>,
    token: ResponseTemplate,
) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
    block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        match challenge {
            ANSWERS_200 => mount_v2(&server, 200, &[]).await,
            Some(c) => mount_v2(&server, 401, &[&c.replace("{realm}", &realm)]).await,
            None => mount_v2(&server, 401, &[]).await,
        }
        Mock::given(method("GET"))
            .and(path("/token"))
            .respond_with(token)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/elsewhere"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "stolen" })),
            )
            .mount(&server)
            .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        let got = resolve_auth(
            CredentialPlan::Login("u".into(), "s3cret".into()),
            &endpoint,
            "owner/img",
            Access::Push,
            &test_token_client(),
        )
        .await;
        (got, server.received_requests().await.unwrap())
    })
}

#[test]
fn a_login_at_a_bearer_registry_is_exchanged_here_for_a_token() {
    let (got, seen) = login_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "hub-token" })),
    );
    assert_eq!(bearer(got.expect("the login should succeed")), "hub-token");
    let login = seen
        .iter()
        .find(|r| r.url.path() == "/token")
        .expect("the realm was asked for a token");
    let pairs: Vec<(String, String)> = login.url.query_pairs().into_owned().collect();
    assert!(
        pairs.contains(&("service".into(), "mock".into())),
        "{pairs:?}"
    );
    assert!(
        pairs.contains(&("scope".into(), "repository:owner/img:pull,push".into())),
        "{pairs:?}"
    );
    // base64("u:s3cret")
    assert_eq!(
        login.headers.get("authorization").unwrap(),
        "Basic dTpzM2NyZXQ="
    );
}

// TASK-808. Resolve `plan` against a mock whose `/v2/` redirects to `hop` and whose `/moved`
// asks for a token at `realm`. `{port}` in either is the mock's port. `/v2/` answers 503
// `failures` times first.
fn auth_via_redirect(
    plan: CredentialPlan,
    failures: u64,
    hop: &str,
    realm: &str,
) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
    auth_via_redirect_with(plan, failures, hop, realm, token_ok())
}

// As `auth_via_redirect`, with the answer of `/token`. `/gone` answers 503.
fn auth_via_redirect_with(
    plan: CredentialPlan,
    failures: u64,
    hop: &str,
    realm: &str,
    token: ResponseTemplate,
) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
    block_on(async {
        let server = MockServer::start().await;
        let port = server.address().port().to_string();
        let hop = hop.replace("{port}", &port);
        let challenge = format!(r#"Bearer realm="{}""#, realm.replace("{port}", &port));
        if failures > 0 {
            Mock::given(path("/v2/"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(failures)
                .mount(&server)
                .await;
        }
        for (at, answer) in [
            (
                "/v2/",
                ResponseTemplate::new(307).insert_header("Location", hop.as_str()),
            ),
            (
                "/moved",
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            ),
            ("/token", token),
            ("/gone", ResponseTemplate::new(503)),
        ] {
            Mock::given(path(at))
                .respond_with(answer)
                .mount(&server)
                .await;
        }
        let got = resolve_auth(
            plan,
            &format!("127.0.0.1:{port}"),
            "owner/img",
            Access::Push,
            &test_token_client(),
        )
        .await;
        (got, server.received_requests().await.unwrap())
    })
}

#[test]
fn a_challenge_behind_a_redirect_gets_the_same_realm_check() {
    let good = "http://127.0.0.1:{port}/token";
    // 0.0.0.0 reaches the mock too, but it is no loopback address.
    let plain_hop = "http://0.0.0.0:{port}/moved";
    for plan in [password, identity_token] {
        for hop in ["/moved", "http://127.0.0.1:{port}/moved"] {
            let (got, _) = auth_via_redirect(plan(), 0, hop, good);
            assert_eq!(bearer(got.expect(hop)), "tok");
        }
        // A repeated probe gets the same checks.
        for (failures, hop, realm, needle) in [
            (
                0,
                "/moved",
                "http://0.0.0.0:{port}/token",
                "names the realm",
            ),
            (
                1,
                "/moved",
                "http://0.0.0.0:{port}/token",
                "names the realm",
            ),
            (0, plain_hop, good, "redirects its auth challenge to"),
            (1, plain_hop, good, "redirects its auth challenge to"),
        ] {
            let (got, seen) = auth_via_redirect(plan(), failures, hop, realm);
            let err = format!("{:#}", got.expect_err("must be refused"));
            assert!(err.contains(needle) && err.contains("not https"), "{err}");
            assert!(seen.iter().any(|r| r.url.path() == "/moved"), "{err}");
            assert!(!seen.iter().any(|r| r.url.path() == "/token"), "{err}");
        }
    }
}

#[test]
fn a_redirect_that_leads_nowhere_uses_no_login() {
    // A loop ends at the limit. Nothing listens on port 1, which is a failed probe.
    for (hop, asked) in [
        ("/v2/", REDIRECTS + 1),
        ("http://127.0.0.1:1/", PROBE_WAITS.len()),
    ] {
        let (got, seen) = auth_via_redirect(password(), 0, hop, "https://auth.example.com/");
        assert!(matches!(got, Ok(RegistryAuth::Anonymous)), "{hop}");
        assert_eq!(probes(&seen), asked, "{hop}");
    }
}

// TASK-843. A redirect target that takes a whole time limit can be a slow start, so it gets
// every try. An address that reqwest cannot ask gets one.
#[test]
fn a_redirect_target_is_asked_again_only_if_that_can_help() {
    let (listener, _held) = stalled_listener();
    let stalled = format!("http://{}/", listener.local_addr().unwrap());
    let http = token_client(Duration::from_millis(500), Duration::from_secs(5))
        .build()
        .unwrap();
    for (hop, asked) in [
        (stalled.as_str(), PROBE_WAITS.len()),
        ("ftp://127.0.0.1/", 1),
    ] {
        let (got, seen) = block_on(async {
            let server = MockServer::start().await;
            Mock::given(path("/v2/"))
                .respond_with(ResponseTemplate::new(307).insert_header("Location", hop))
                .mount(&server)
                .await;
            let at = server.address().to_string();
            let got = resolve_auth(password(), &at, "owner/img", Access::Push, &http).await;
            (got, server.received_requests().await.unwrap())
        });
        assert!(matches!(got, Ok(RegistryAuth::Anonymous)), "{hop}");
        assert_eq!(probes(&seen), asked, "{hop}");
    }
}

// TASK-843.
#[test]
fn a_redirect_to_a_certificate_that_is_not_trusted_is_asked_once() {
    struct Stopped(std::process::Child);
    impl Drop for Stopped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let openssl = |args: &str| {
        let mut command = std::process::Command::new("openssl");
        command
            .args(args.split(' '))
            .current_dir(tmp.path())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        command
    };
    let made = openssl(
        "req -x509 -newkey rsa:2048 -nodes -keyout key -out cert -days 2 -subj /CN=localhost \
         -addext subjectAltName=IP:127.0.0.1",
    )
    .status();
    crate::test_support::required!(
        made.ok().filter(std::process::ExitStatus::success),
        "no openssl that makes a certificate"
    );
    let mut server = Stopped(
        openssl("s_server -accept 127.0.0.1:0 -key key -cert cert -www")
            .spawn()
            .unwrap(),
    );
    // It prints `ACCEPT 127.0.0.1:<port>`. The thread ends with the server.
    let said = std::io::BufReader::new(server.0.stdout.take().unwrap());
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(said).map_while(std::result::Result::ok) {
            if let Some(at) = line.strip_prefix("ACCEPT ") {
                let _ = tell.send(at.to_string());
            }
        }
    });
    let at = told
        .recv_timeout(Duration::from_secs(20))
        .expect("openssl names its port");
    let hop = format!("https://{at}/");
    let (_, seen) = auth_via_redirect(password(), 0, &hop, "https://auth.example.com/");
    let probe = block_on(async { test_token_client().get(&hop).send().await });
    let why = registry_error(probe.unwrap_err()).to_string();
    assert!(why.contains("invalid peer certificate"), "{why}");
    assert_eq!(probes(&seen), 1, "{why}");
}

// TASK-843. The registry chooses the value of `Retry-After`, so the wait has a limit.
#[test]
fn a_probe_waits_as_long_as_the_registry_asks_up_to_a_limit() {
    for (after, least, most) in [
        ("2", Duration::from_secs(2), Duration::from_secs(8)),
        ("99999999", RETRY_AFTER_MAX, RETRY_AFTER_MAX * 2),
        // Not a number of seconds: the usual wait.
        (
            "Fri, 31 Dec 2099 23:59:59 GMT",
            PROBE_WAITS[1],
            Duration::from_secs(8),
        ),
    ] {
        let (got, took) = block_on(async {
            let server = MockServer::start().await;
            Mock::given(path("/v2/"))
                .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", after))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            mount_v2(&server, 401, &[r#"Basic realm="x""#]).await;
            let started = std::time::Instant::now();
            let got = resolve_auth(
                password(),
                &server.address().to_string(),
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await;
            (got, started.elapsed())
        });
        assert!(matches!(got, Ok(RegistryAuth::Basic(..))), "{after}");
        assert!(took >= least && took < most, "{after}: {took:?}");
    }
}

// TASK-808. A registry that answers one probe with 503 and then takes no connection.
#[test]
fn a_registry_that_goes_away_between_probes_is_a_failed_probe() {
    for plan in [password, identity_token] {
        // Keeps the port when the listener is gone.
        let (_held, address) = refusing_address();
        let listener = std::net::TcpListener::bind(address).unwrap();
        let endpoint = address.to_string();
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut conn, _) = listener.accept().unwrap();
            drop(listener);
            let _ = conn.read(&mut [0; 4096]).unwrap();
            conn.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        });
        let http = test_token_client();
        let token = plan();
        let password = matches!(token, CredentialPlan::Login(..));
        let got = block_on(resolve_auth(token, &endpoint, "app", Access::Push, &http));
        server.join().unwrap();
        if password {
            assert!(matches!(got, Ok(RegistryAuth::Anonymous)));
        } else {
            let err = format!("{:#}", got.expect_err("no Bearer challenge"));
            assert!(
                err.contains("probing http://") && err.contains("cannot exchange"),
                "{err}"
            );
        }
    }
}

// TASK-808. A realm that takes no connection (nothing listens on port 1).
#[test]
fn an_unreachable_realm_fails_the_login_only_if_the_first_answer_names_it() {
    let dead = "http://127.0.0.1:1/token";
    let (got, _) = auth_via_redirect(password(), 1, "/moved", dead);
    assert!(matches!(got, Ok(RegistryAuth::Anonymous)));
    let (got, _) = login_via_mock(Some(&format!(r#"Bearer realm="{dead}""#)), token_ok());
    let err = format!("{:#}", got.expect_err("the first answer names the realm"));
    assert!(err.contains("logging in at"), "{err}");
}

// TASK-808. `/v2/` answers 503 `failures` times, then with a Bearer challenge.
#[test]
fn an_identity_token_waits_out_a_failed_probe() {
    let last = u64::try_from(PROBE_WAITS.len()).unwrap() - 1;
    for (failures, works) in [(last, true), (last + 1, false)] {
        let got = block_on(async {
            let server = MockServer::start().await;
            Mock::given(path("/v2/"))
                .respond_with(ResponseTemplate::new(503))
                .up_to_n_times(failures)
                .mount(&server)
                .await;
            let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
            mount_v2(&server, 401, &[&challenge]).await;
            Mock::given(path("/token"))
                .respond_with(token_ok())
                .mount(&server)
                .await;
            resolve_auth(
                identity_token(),
                &server.address().to_string(),
                "owner/img",
                Access::Push,
                &test_token_client(),
            )
            .await
        });
        if works {
            assert_eq!(bearer(got.expect("the last try answers")), "tok");
        } else {
            let err = format!("{:#}", got.expect_err("every try failed"));
            assert!(
                err.contains("answered 503") && err.contains("identity token"),
                "{err}"
            );
        }
    }
}

#[test]
fn a_login_matches_the_basic_auth_the_realm_expects() {
    // The realm answers only a request with the right Basic header and scope.
    let got = block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        mount_v2(&server, 401, &[&format!(r#"Bearer realm="{realm}""#)]).await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(header("authorization", "Basic dTpzM2NyZXQ="))
            .and(query_param("scope", "repository:owner/img:pull,push"))
            .and(query_param("service", endpoint.as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "access_token": "a" })),
            )
            .mount(&server)
            .await;
        let got = resolve_auth(
            CredentialPlan::Login("u".into(), "s3cret".into()),
            &endpoint,
            "owner/img",
            Access::Push,
            &test_token_client(),
        )
        .await;
        got
    });
    // No service in the challenge: the endpoint stands in, and the login still works.
    assert_eq!(bearer(got.expect("matched login")), "a");
}

// A read (`resolve`, behind `verify`) asks the realm for pull only; a push asks for pull
// and push. Both credential kinds take the scope from the same place.
#[test]
fn a_read_asks_for_pull_only() {
    assert_eq!(Access::Pull.scope("o/i"), "repository:o/i:pull");
    assert_eq!(Access::Push.scope("o/i"), "repository:o/i:pull,push");
    let got = block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        let challenge = format!(r#"Bearer realm="{realm}",service="reg""#);
        mount_v2(&server, 401, &[&challenge]).await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(query_param("scope", "repository:owner/img:pull"))
            .and(query_param("service", "reg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "access_token": "r" })),
            )
            .mount(&server)
            .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        resolve_auth(
            CredentialPlan::Login("u".into(), "s3cret".into()),
            &endpoint,
            "owner/img",
            Access::Pull,
            &test_token_client(),
        )
        .await
    });
    assert_eq!(bearer(got.expect("a pull-only login")), "r");
}

#[test]
fn a_login_is_basic_auth_or_unused_where_the_registry_asks_for_no_token() {
    for (challenge, basic) in [
        (Some(r#"Basic realm="registry""#), true),
        (Some("Negotiate"), true),
        (None, false),
        (ANSWERS_200, false),
    ] {
        let (got, seen) = login_via_mock(challenge, ResponseTemplate::new(500));
        match got.expect("no exchange, so no failure") {
            RegistryAuth::Basic(u, p) => {
                assert!(basic && u == "u" && p == "s3cret", "{challenge:?}");
            }
            RegistryAuth::Anonymous => assert!(!basic, "{challenge:?}"),
            RegistryAuth::Bearer(_) => panic!("{challenge:?}: no token was asked for"),
        }
        assert!(
            seen.iter().all(|r| r.url.path() == "/v2/"),
            "{challenge:?}: only the probe is sent"
        );
    }
}

#[test]
fn an_http_realm_never_receives_the_password() {
    let (got, seen) = login_via_mock(
        Some(r#"Bearer realm="http://auth.example.com/token",service="mock""#),
        ResponseTemplate::new(200),
    );
    let err = format!("{:#}", got.expect_err("an http realm must be refused"));
    assert!(
        err.contains("not https") && err.contains("registry login"),
        "{err}"
    );
    assert!(seen
        .iter()
        .all(|r| r.headers.get("authorization").is_none()));
}

#[test]
fn a_redirected_login_is_refused_and_not_followed() {
    let (got, seen) = login_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(307).insert_header("Location", "/elsewhere"),
    );
    let err = format!("{:#}", got.expect_err("a redirect must be refused"));
    assert!(err.contains("redirect"), "{err}");
    assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"));
}

#[test]
fn a_refused_login_reports_the_status_and_hides_the_password() {
    let (got, _) = login_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(401).set_body_string("denied\x1b[2J"),
    );
    let err = format!("{:#}", got.expect_err("a 401 must fail"));
    assert!(
        err.contains("login") && err.contains("401") && err.contains("denied"),
        "{err}"
    );
    assert!(!err.contains('\x1b') && !err.contains("s3cret"), "{err:?}");
}

// TASK-468. Resolve `plan` against a mock registry whose `/v2/` answers 401 with one
// `WWW-Authenticate` header per entry of `challenges`, appended, not replaced (`{realm}` is
// the mock's `/token`), and whose realm answers any method with `token`. `/elsewhere`
// answers with a token too, so a followed redirect would succeed. Returns the auth and the
// requests the server saw.
fn auth_via_challenges(
    plan: CredentialPlan,
    challenges: &[&str],
    token: ResponseTemplate,
) -> (Result<RegistryAuth>, Vec<wiremock::Request>) {
    block_on(async {
        let server = MockServer::start().await;
        let realm = format!("{}/token", server.uri());
        let challenges: Vec<String> = challenges
            .iter()
            .map(|c| c.replace("{realm}", &realm))
            .collect();
        let challenges: Vec<&str> = challenges.iter().map(String::as_str).collect();
        mount_v2(&server, 401, &challenges).await;
        Mock::given(path("/token"))
            .respond_with(token)
            .mount(&server)
            .await;
        Mock::given(path("/elsewhere"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "stolen" })),
            )
            .mount(&server)
            .await;
        let endpoint = server.uri().strip_prefix("http://").unwrap().to_string();
        let got = resolve_auth(
            plan,
            &endpoint,
            "owner/img",
            Access::Push,
            &test_token_client(),
        )
        .await;
        (got, server.received_requests().await.unwrap())
    })
}

fn identity_token() -> CredentialPlan {
    CredentialPlan::IdentityToken("refresh-xyz".into())
}

fn password() -> CredentialPlan {
    CredentialPlan::Login("u".into(), "s3cret".into())
}

fn token_ok() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "tok" }))
}

// The registry is probed once per login, and only with a GET.
fn probes(seen: &[wiremock::Request]) -> usize {
    seen.iter()
        .filter(|r| r.method.as_str() == "GET" && r.url.path() == "/v2/")
        .count()
}

const BASIC_THEN_BEARER: [&str; 2] = [
    r#"Basic realm="registry""#,
    r#"Bearer realm="{realm}",service="mock""#,
];

#[test]
fn bearer_in_reads_only_the_bearer_challenge_of_a_line() {
    for (line, want) in [
        (r#"Bearer realm="r""#, Some(r#"Bearer realm="r""#)),
        (
            r#"Basic realm="a, Bearer realm=b", Bearer realm="r",service="s""#,
            Some(r#"Bearer realm="r",service="s""#),
        ),
        (
            r#"Basic realm="x", BEARER realm="r", Negotiate abc=="#,
            Some(r#"BEARER realm="r""#),
        ),
        (r#"Basic realm="\"Bearer x, Bearer y""#, None),
        ("Basic dXNlcg==", None),
        (r#"Basic realm="x", bearer="1""#, None),
        ("Bearer", Some("Bearer")),
        (
            r#"Bearer, Bearer realm="https://r""#,
            Some(r#"Bearer realm="https://r""#),
        ),
        ("", None),
    ] {
        assert_eq!(bearer_in(line), want, "{line}");
    }
}

#[test]
fn an_identity_token_finds_the_bearer_challenge_after_a_basic_one() {
    let (got, seen) = auth_via_challenges(identity_token(), &BASIC_THEN_BEARER, token_ok());
    assert_eq!(bearer(got.expect("the exchange should succeed")), "tok");
    assert_eq!(probes(&seen), 1);
}

#[test]
fn a_login_finds_the_bearer_challenge_after_a_basic_one() {
    let (got, seen) = auth_via_challenges(password(), &BASIC_THEN_BEARER, token_ok());
    assert_eq!(bearer(got.expect("the login should succeed")), "tok");
    assert_eq!(probes(&seen), 1);
}

// TASK-603. Bearer first: a probe that kept only the last header would see Basic alone, so
// the login would hand the password to oci-client and the identity token would fail.
#[test]
fn the_bearer_challenge_wins_when_a_basic_one_follows_it() {
    let challenges = [
        r#"Bearer realm="{realm}",service="mock""#,
        r#"Basic realm="registry""#,
    ];
    for (what, plan) in [("identity token", identity_token()), ("login", password())] {
        let (got, seen) = auth_via_challenges(plan, &challenges, token_ok());
        assert_eq!(bearer(got.expect(what)), "tok", "{what}");
        assert_eq!(probes(&seen), 1, "{what}");
    }
}

// The read is linear: a resync stops at the nearest comma, space or tab, so no character is
// scanned again for each bad parameter. A quadratic read of this 1 MB challenge takes
// minutes, and the linear one well under a second, so the limit tells them apart on any host.
#[test]
fn a_long_run_of_bad_parameters_is_read_in_one_pass() {
    let (done, read) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let challenge = format!("Bearer {}realm=\"r\"", "a:b ".repeat(250_000));
        let _ = done.send(extract_challenge_param(&challenge, "realm"));
    });
    let realm = read
        .recv_timeout(Duration::from_secs(60))
        .expect("the read is not linear");
    assert_eq!(realm.as_deref(), Some("r"));
}

#[test]
fn a_login_skips_a_bearer_header_with_no_realm_for_a_later_one() {
    let challenges = [
        r#"Bearer service="mock""#,
        r#"Bearer realm="{realm}",service="mock""#,
    ];
    for (what, plan) in [("identity token", identity_token()), ("login", password())] {
        let (got, seen) = auth_via_challenges(plan, &challenges, token_ok());
        assert_eq!(bearer(got.expect(what)), "tok", "{what}");
        assert_eq!(probes(&seen), 1, "{what}");
    }
}

#[test]
fn a_combined_challenge_line_is_exchanged_at_the_bearer_realm() {
    // One line, two challenges (RFC 7235): the Basic realm must not be taken.
    let line = r#"Basic realm="x", Bearer realm="{realm}",service="s""#;
    for (what, plan) in [("identity token", identity_token()), ("login", password())] {
        let (got, seen) = auth_via_challenges(plan, &[line], token_ok());
        assert_eq!(bearer(got.expect(what)), "tok", "{what}");
        assert_eq!(probes(&seen), 1, "{what}");
        let asked = seen
            .iter()
            .find(|r| r.url.path() == "/token")
            .expect("the Bearer realm was asked for a token");
        let service = asked
            .url
            .query_pairs()
            .any(|(k, v)| k == "service" && v == "s")
            || String::from_utf8_lossy(&asked.body).contains("service=s&");
        assert!(service, "{what}: the Bearer service is used");
    }
}

#[test]
fn a_combined_line_with_an_http_bearer_realm_is_refused() {
    let line = r#"Basic realm="x", Bearer realm="http://auth.example.com/token",service="s""#;
    for (what, plan) in [("identity token", identity_token()), ("login", password())] {
        let (got, seen) = auth_via_challenges(plan, &[line], token_ok());
        let err = format!("{:#}", got.expect_err(what));
        assert!(err.contains("not https"), "{what}: {err}");
        assert!(
            seen.iter()
                .all(|r| r.method.as_str() == "GET" && r.url.path() == "/v2/"),
            "{what}: only the probe is sent"
        );
        assert_eq!(probes(&seen), 1, "{what}");
    }
}

#[test]
fn a_combined_line_with_a_redirecting_bearer_realm_is_refused() {
    let line = r#"Basic realm="x", Bearer realm="{realm}",service="s""#;
    for (what, plan) in [("identity token", identity_token()), ("login", password())] {
        let redirect = ResponseTemplate::new(307).insert_header("Location", "/elsewhere");
        let (got, seen) = auth_via_challenges(plan, &[line], redirect);
        let err = format!("{:#}", got.expect_err(what));
        assert!(err.contains("redirect"), "{what}: {err}");
        assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"), "{what}");
    }
}

#[test]
fn with_basic_first_an_identity_token_still_refuses_an_unsafe_bearer_realm() {
    let http = [
        r#"Basic realm="registry""#,
        r#"Bearer realm="http://auth.example.com/token",service="mock""#,
    ];
    let (got, seen) = auth_via_challenges(identity_token(), &http, token_ok());
    let err = format!("{:#}", got.expect_err("an http realm must be refused"));
    // The realm is off the mock, so a send there fails with another error, not this one.
    assert!(err.contains("not https"), "{err}");
    assert!(
        seen.iter().all(|r| r.url.path() == "/v2/"),
        "only the probe"
    );

    let redirect = ResponseTemplate::new(307).insert_header("Location", "/elsewhere");
    let (got, seen) = auth_via_challenges(identity_token(), &BASIC_THEN_BEARER, redirect);
    let err = format!("{:#}", got.expect_err("a redirect must be refused"));
    assert!(err.contains("redirect"), "{err}");
    assert!(!seen.iter().any(|r| r.url.path() == "/elsewhere"));
}

#[test]
fn a_basic_only_registry_has_no_bearer_challenge_for_an_identity_token() {
    let (got, seen) =
        auth_via_challenges(identity_token(), &[r#"Basic realm="registry""#], token_ok());
    let err = format!("{:#}", got.expect_err("no Bearer challenge"));
    assert!(err.contains("no Bearer challenge"), "{err}");
    assert!(
        seen.iter().all(|r| r.url.path() == "/v2/"),
        "no POST is sent"
    );
    assert_eq!(probes(&seen), 1);
}

#[test]
fn a_redirected_token_exchange_is_refused_and_not_followed() {
    let (got, hits) = exchange_against_a_redirect(&test_token_client());
    let err = got.expect_err("a redirect must be refused");
    assert!(format!("{err:#}").contains("redirect"), "{err:#}");
    assert_eq!(hits, 0, "the refresh token went to the redirect target");
    // A client that follows redirects has resent the body by then; its answer is still
    // not used.
    let (got, _) = exchange_against_a_redirect(&reqwest::Client::new());
    assert!(format!("{:#}", got.expect_err("followed")).contains("redirect"));
}

#[test]
fn a_failed_exchange_shows_a_short_escaped_part_of_the_body() {
    let body = format!("bad\n\x1b[2Jforged line{}", "x".repeat(10_000));
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(500).set_body_string(body),
        "owner/img",
    )
    .expect_err("a 500 is a failure");
    let msg = format!("{err:#}");
    assert!(!msg.contains('\n') && !msg.contains('\x1b'), "{msg:?}");
    assert!(msg.contains("bad\\n\\u{1b}[2Jforged line"), "{msg}");
    assert!(msg.ends_with(" bytes)"), "{msg}");
    assert!(msg.len() < 2 * REGISTRY_TEXT_SHOWN, "{}", msg.len());
    // The cut comes after the URLs: this one's user info goes past it, up to its `@`.
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(500)
            .set_body_string(format!("https://u:SECRET{}@h/ no", "x".repeat(2000))),
        "owner/img",
    )
    .expect_err("a 500 is a failure");
    assert!(format!("{err:#}").ends_with("): https://h/ no"), "{err:#}");
}

#[test]
fn an_endless_token_response_is_cut_off() {
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_string("x".repeat(TOKEN_BODY_LIMIT + 1)),
        "owner/img",
    )
    .expect_err("an oversized body is refused");
    assert!(format!("{err:#}").contains("larger than"), "{err:#}");
}

#[test]
fn an_explicit_trust_store_is_either_variable() {
    assert_eq!(explicit_trust_store(|_| false), None);
    assert_eq!(
        explicit_trust_store(|v| v == "SSL_CERT_FILE"),
        Some("SSL_CERT_FILE")
    );
    assert_eq!(
        explicit_trust_store(|v| v == "SSL_CERT_DIR"),
        Some("SSL_CERT_DIR")
    );
    assert_eq!(explicit_trust_store(|_| true), Some("SSL_CERT_FILE"));
}

#[test]
fn resolve_auth_passes_ready_credentials_through() {
    let auth = block_on(resolve_auth(
        CredentialPlan::Ready(RegistryAuth::Anonymous),
        "ghcr.io",
        "owner/img",
        Access::Push,
        &reqwest::Client::new(),
    ))
    .expect("a ready credential needs no network");
    assert!(matches!(auth, RegistryAuth::Anonymous));
}

#[test]
fn identity_token_exchange_returns_a_bearer_access_token() {
    let auth = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "access_token": "abc123" })),
        "owner/img",
    )
    .expect("exchange should succeed");
    assert_eq!(bearer(auth), "abc123");
}

#[test]
fn identity_token_exchange_accepts_the_docker_hub_token_field() {
    let auth = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "hub-token" })),
        "owner/img",
    )
    .expect("exchange should accept a `token` field");
    assert_eq!(bearer(auth), "hub-token");
}

#[test]
fn identity_token_exchange_prefers_a_nonempty_token_over_an_empty_access_token() {
    let auth = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({ "access_token": "", "token": "real" })),
        "owner/img",
    )
    .expect("an empty access_token must fall through to a usable token");
    assert_eq!(bearer(auth), "real");
}

#[test]
fn identity_token_exchange_surfaces_a_denied_grant() {
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(403).set_body_json(serde_json::json!({ "details": "denied" })),
        "owner/img",
    )
    .expect_err("a 403 grant must be an error");
    assert!(
        format!("{err:#}").contains("403"),
        "error should name the status"
    );
}

#[test]
fn identity_token_exchange_needs_a_bearer_challenge() {
    let err = resolve_via_mock(
        None, // /v2/ returns 401 with no WWW-Authenticate header
        ResponseTemplate::new(200),
        "owner/img",
    )
    .expect_err("no challenge means we can't find the token realm");
    assert!(format!("{err:#}").contains("no Bearer challenge"));
}

#[test]
fn identity_token_exchange_needs_a_realm_in_the_challenge() {
    let err = resolve_via_mock(
        Some(r#"Bearer service="mock""#), // service but no realm
        ResponseTemplate::new(200),
        "owner/img",
    )
    .expect_err("a challenge without a realm can't be exchanged");
    assert!(format!("{err:#}").contains("no realm"));
}

#[test]
fn identity_token_exchange_rejects_a_response_without_a_token() {
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "expires_in": 300 })),
        "owner/img",
    )
    .expect_err("no access_token means the exchange failed");
    assert!(format!("{err:#}").contains("no access_token"));
}

#[test]
fn identity_token_exchange_reports_an_undecodable_response() {
    let err = resolve_via_mock(
        Some(r#"Bearer realm="{realm}",service="mock""#),
        ResponseTemplate::new(200).set_body_string("this is not json"),
        "owner/img",
    )
    .expect_err("a non-JSON token response is an error");
    assert!(format!("{err:#}").contains("decoding the token response"));
}

#[test]
fn identity_token_exchange_errors_when_the_registry_is_unreachable() {
    // Nothing listens on port 1 -> the /v2/ probe fails before any challenge.
    let err = block_on(resolve_auth(
        CredentialPlan::IdentityToken("refresh-xyz".into()),
        "127.0.0.1:1",
        "owner/img",
        Access::Push,
        &reqwest::Client::new(),
    ))
    .expect_err("an unreachable registry must error");
    assert!(format!("{err:#}").contains("probing"));
}

// TASK-200. A listener whose accept queue is full: the kernel drops the next SYN, so a
// connect to it never completes. It never accepts, so a connect that did would get no
// answer either. The returned streams hold the queue full.
fn stalled_listener() -> (std::net::TcpListener, Vec<std::net::TcpStream>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut held = Vec::new();
    for _ in 0..4096 {
        match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
            Ok(stream) => held.push(stream),
            Err(_) => return (listener, held),
        }
    }
    panic!(
        "the accept queue never filled after {} connects",
        held.len()
    );
}

#[test]
fn a_connect_that_never_completes_fails_and_names_the_endpoint() {
    let (listener, _held) = stalled_listener();
    let endpoint = listener.local_addr().unwrap().to_string();
    // A read limit far past the connect limit, so only the connect limit can end it fast.
    let http = token_client(Duration::from_secs(1), Duration::from_secs(120))
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    let err = block_on(exchange_identity_token(
        &http,
        &endpoint,
        "repository:owner/img:pull,push",
        "t",
    ))
    .expect_err("a stalled connect must error");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(
        format!("{err:#}").contains(&format!("probing http://{endpoint}/v2/")),
        "{err:#}"
    );
}

#[test]
fn a_token_host_that_stalls_after_connect_fails_within_the_limit() {
    // Accepts, then says nothing.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let quiet = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_secs(5));
        drop(stream);
    });
    let http = token_client(Duration::from_secs(30), Duration::from_secs(1))
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    let err = block_on(exchange_identity_token(
        &http,
        &endpoint,
        "repository:owner/img:pull,push",
        "t",
    ))
    .expect_err("a stalled token host must error");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert!(format!("{err:#}").contains("probing"), "{err:#}");
    quiet.join().unwrap();
}

#[test]
fn the_registry_limits_are_the_ones_the_task_set() {
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(30));
    assert_eq!(TOKEN_READ_TIMEOUT, Duration::from_secs(60));
}

// TASK-1180. With a user timeout, Linux ends the connection to a registry that is up but reads nothing
// for that time, or after one lost keepalive probe. Keepalive has to stay on: it ends a lost connection
// with no unacknowledged data after about a minute, as docs/reference.md says.
#[test]
fn tcp_cuts_off_no_registry_that_pauses_but_still_finds_a_lost_connection() {
    let want = TcpLimits {
        user_timeout: 0,
        keepalive: [1, 15, 15, 3],
    };
    for access in [Access::Push, Access::PullImage] {
        let registry = tcp_limits(|host| {
            let client = registry_clients(host, access).unwrap().registry;
            let image: Reference = format!("{host}/app:1").parse().unwrap();
            block_on(client.blob_exists(&image, "sha256:0")).unwrap();
        });
        assert_eq!(registry, want, "{access:?}");
    }
    let token = tcp_limits(|host| {
        let client = registry_clients(host, Access::Push).unwrap().http;
        block_on(async { client.get(format!("http://{host}/")).send().await }).unwrap();
    });
    assert_eq!(token, want);
}

// TASK-1071. The tests of the warning about a silent registry, and of the token renewal.

// Serve one connection with `serve`. Returns the address.
fn one_connection(
    serve: impl FnOnce(std::net::TcpStream) + Send + 'static,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = std::thread::spawn(move || serve(listener.accept().unwrap().0));
    (address, server)
}

// Read the head of a request, and return it with what came after it.
fn read_head(conn: &mut std::net::TcpStream) -> (String, usize) {
    use std::io::Read;
    let (mut seen, mut buf) = (Vec::new(), [0; 1024]);
    loop {
        let n = conn.read(&mut buf).unwrap();
        assert!(n > 0, "the request ended in its head");
        seen.extend_from_slice(&buf[..n]);
        if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
            return (head, seen.len() - end - 4);
        }
    }
}

const OK_EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

fn request_to(address: &str, method: &str, body: impl Into<transport::Body>) -> transport::Request {
    http::Request::builder()
        .method(method)
        .uri(format!("http://{address}/v2/app/blobs/uploads/1"))
        .body(body.into())
        .unwrap()
}

// The last warning of `session`.
fn said(session: &Transport) -> Option<String> {
    let said = session.silence.as_ref().unwrap().said.lock().unwrap();
    said.as_ref().map(|(text, _)| text.clone())
}

fn plain_client() -> reqwest::Client {
    registry_client(Duration::from_secs(5)).build().unwrap()
}

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn a_silent_registry_is_named_again_after_twice_the_time_and_the_wait_goes_on() {
    use std::io::Write;
    let (address, server) = one_connection(|mut conn| {
        read_head(&mut conn);
        std::thread::sleep(SECOND * 5 / 2);
        conn.write_all(OK_EMPTY).unwrap();
    });
    let session = transport_with(plain_client(), Access::Push, &address, SECOND);
    let request = request_to(&address, "GET", "");
    let answer = block_on(registry_transport(session.clone(), request)).unwrap();
    assert_eq!(answer.status(), 200);
    server.join().unwrap();
    // After 1 and 2 seconds. The next one would come after 4.
    let want = format!(
        "warning: http://{address} has sent and taken no data for 2 seconds; scratchsmith goes on waiting"
    );
    assert_eq!(said(&session), Some(want));
}

// A request body that notes how much of it was taken, and when last.
struct Counted(reqwest::Body, Taken);

type Taken = Arc<std::sync::Mutex<(usize, tokio::time::Instant)>>;

impl http_body::Body for Counted {
    type Data = <reqwest::Body as http_body::Body>::Data;
    type Error = reqwest::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<Option<reqwest::Result<http_body::Frame<Self::Data>>>> {
        let polled = Pin::new(&mut self.0).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled {
            let mut taken = self.1.lock().unwrap();
            taken.0 += frame.data_ref().unwrap().len();
            taken.1 = tokio::time::Instant::now();
        }
        polled
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.0.size_hint()
    }
}

// Large, so that the socket buffers hold only a part of it.
const UPLOAD: usize = 96 << 20;

// How long an upload can take in real time before the test fails. Only a hang takes as long.
const HUNG: Duration = Duration::from_mins(5);

// The server's side of an upload. It reads only when a test says so.
struct SlowServer {
    conn: tokio::net::TcpStream,
    got: usize,
    taken: Taken,
    silence: Arc<Silence>,
}

impl SlowServer {
    // Read until more than `size` bytes are here.
    async fn read_past(&mut self, size: usize) {
        use tokio::io::AsyncReadExt;
        assert!(size < UPLOAD, "the client sent all of it at once");
        let mut buf = vec![0; 1 << 20];
        while self.got <= size {
            let n = self.conn.read(&mut buf).await.unwrap();
            assert!(n > 0, "the upload ended after {} bytes", self.got);
            assert!(buf[..n].iter().all(|b| *b == b'x'));
            self.got += n;
        }
    }

    // Read nothing until the warning about `quiet` seconds is there. It has to come that long after the
    // client took data last, or at most a few steps of the clock later.
    async fn stop(&self, quiet: u64) {
        let text = format!("taken no data for {quiet} seconds");
        let (quiet, step) = (SECOND * u32::try_from(quiet).unwrap(), SECOND / 10);
        loop {
            tokio::time::advance(step).await;
            let silent = self.taken.lock().unwrap().1.elapsed();
            let said = self.silence.said.lock().unwrap().clone();
            if said.as_ref().is_some_and(|(said, _)| said.contains(&text)) {
                assert!(silent >= quiet, "{text:?} after {silent:?}");
                return;
            }
            assert!(silent < quiet + step * 3, "{said:?} after {silent:?}");
        }
    }

    // Read nothing until the first warning is there, for a client that counts no steps. Each step can start
    // the time again, but all of them together take less than `END`.
    async fn stop_until_warned(&self) {
        let start = tokio::time::Instant::now();
        while self.silence.said.lock().unwrap().is_none() {
            assert!(start.elapsed() < silence::END, "no warning");
            tokio::time::advance(SECOND / 10).await;
        }
    }
}

// A PUT of `UPLOAD` bytes to a server that does `serve` and then reads the rest. `send` gets the address and
// returns what warns, and the sending. Returns the last warning. The socket is real, but the clock of tokio
// moves only when `serve` moves it, so the load of the host does not count.
fn serve_slowly<F: Future<Output = http::StatusCode> + Send + 'static>(
    send: impl FnOnce(&str, Taken) -> (Arc<Silence>, F),
    serve: impl AsyncFnOnce(&mut SlowServer),
) -> Option<String> {
    use tokio::io::AsyncWriteExt;
    let (to, accepted) = tokio::sync::oneshot::channel();
    let (address, _server) = one_connection(|mut conn| {
        let (head, got) = read_head(&mut conn);
        to.send((conn, head, got)).unwrap();
    });
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().start_paused(true).build().unwrap();
    runtime.block_on(async {
        // While a blocking task runs, a paused clock does not jump to the next timer by itself. This one
        // also ends a wait that hangs, in real time. It is no limit for a slow host.
        let (_open, closed) = std::sync::mpsc::channel::<()>();
        let mut hung = tokio::task::spawn_blocking(move || closed.recv_timeout(HUNG));
        let taken = Taken::new((0, tokio::time::Instant::now()).into());
        let (silence, sending) = send(&address, taken.clone());
        let mut answer = tokio::spawn(sending);
        let from = silence.clone();
        let mut served = pin!(async move {
            let (conn, head, got) = accepted.await.unwrap();
            let length = format!("content-length: {UPLOAD}");
            assert!(head.contains(&length), "{head}");
            assert!(!head.contains("transfer-encoding"), "{head}");
            conn.set_nonblocking(true).unwrap();
            let mut slow = SlowServer {
                conn: tokio::net::TcpStream::from_std(conn).unwrap(),
                got,
                taken,
                silence: from,
            };
            serve(&mut slow).await;
            slow.read_past(UPLOAD - 1).await;
            assert_eq!(slow.got, UPLOAD);
            slow.conn.write_all(OK_EMPTY).await.unwrap();
            slow.conn
        });
        let mut conn = None;
        // All at once, so that a client that fails or hangs ends the test.
        let status = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(status) = Pin::new(&mut answer).poll(cx) {
                let status = status.expect("the upload failed");
                assert!(conn.is_some(), "{status} before the end of the upload");
                return std::task::Poll::Ready(status);
            }
            assert!(
                Pin::new(&mut hung).poll(cx).is_pending(),
                "the upload hangs"
            );
            if conn.is_none() {
                if let std::task::Poll::Ready(done) = served.as_mut().poll(cx) {
                    conn = Some(done);
                }
            }
            std::task::Poll::Pending
        })
        .await;
        assert_eq!(status, 200);
        let said = silence.said.lock().unwrap();
        said.as_ref().map(|(text, _)| text.clone())
    })
}

// `serve_slowly` with a client that counts the steps. Only `watch` lets a test see them.
fn upload_slowly(limit: Duration, serve: impl AsyncFnOnce(&mut SlowServer)) -> Option<String> {
    let send = |address: &str, taken| {
        let silence = Silence::new(limit, silence::END);
        let request = request_to(address, "PUT", vec![b'x'; UPLOAD]);
        let request = reqwest::Request::try_from(request).unwrap();
        let (client, watched) = (plain_client(), silence.clone());
        let sending = async move {
            let send = |mut request: reqwest::Request| {
                let body = request.body_mut().take().unwrap();
                *request.body_mut() = Some(reqwest::Body::wrap(Counted(body, taken)));
                client.execute(request)
            };
            let answer = silence::watch(request, &watched, send).await;
            answer.unwrap().status()
        };
        (silence, sending)
    };
    serve_slowly(send, serve)
}

// One request that takes longer than the limit, but the client can send more in each second.
#[test]
fn a_slow_upload_that_moves_gives_no_warning() {
    let said = upload_slowly(SECOND * 3 / 2, async |server| {
        let mut seconds = 0;
        loop {
            let taken = server.taken.lock().unwrap().0;
            if taken == UPLOAD {
                break;
            }
            tokio::time::advance(SECOND).await;
            seconds += 1;
            // More than the client had sent before, so it has sent more now.
            server.read_past(taken).await;
        }
        assert!(seconds >= 2, "{seconds} seconds are not over the limit");
    });
    assert_eq!(said, None);
}

#[test]
fn an_upload_that_stops_gives_a_warning_and_can_go_on() {
    let said = upload_slowly(SECOND, async |server| server.stop(1).await);
    assert!(said.is_some_and(|s| s.contains("taken no data for 1 seconds")));
}

// The same through the transport of oci-client, which has to watch a PUT.
#[test]
fn a_put_of_the_transport_that_stops_gives_a_warning_and_can_go_on() {
    let send = |address: &str, _| {
        let session = transport_with(plain_client(), Access::Push, address, SECOND);
        let silence = session.silence.clone().unwrap();
        let request = request_to(address, "PUT", vec![b'x'; UPLOAD]);
        let sending = async move {
            let answer = registry_transport(session, request).await;
            answer.unwrap().status()
        };
        (silence, sending)
    };
    let said = serve_slowly(send, async |server| server.stop_until_warned().await);
    assert!(said.is_some_and(|s| s.contains("taken no data for 1 seconds")));
}

// The first stop warns after 1 and 2 seconds, and would again after 4. So the warning of the second one is
// there after 1 second only if the count began again when data moved.
#[test]
fn an_upload_that_stops_again_gives_a_warning_after_the_limit_and_not_later() {
    let said = upload_slowly(SECOND, async |server| {
        server.stop(2).await;
        let taken = server.taken.lock().unwrap().0;
        server.read_past(taken).await;
        server.stop(1).await;
    });
    let said = said.expect("two stops");
    assert!(said.contains("taken no data for 1 seconds"), "{said}");
}

// The body of an answer: one byte after each pause.
struct Paused(
    std::vec::IntoIter<Duration>,
    Option<Pin<Box<tokio::time::Sleep>>>,
);

impl http_body::Body for Paused {
    type Data = &'static [u8];
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<Option<std::io::Result<http_body::Frame<Self::Data>>>> {
        if self.1.is_none() {
            self.1 = self.0.next().map(|p| Box::pin(tokio::time::sleep(p)));
        }
        let Some(sleep) = &mut self.1 else {
            return std::task::Poll::Ready(None);
        };
        std::task::ready!(sleep.as_mut().poll(cx));
        self.1 = None;
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(b"x"))))
    }
}

async fn next_part<B: http_body::Body + Unpin>(body: &mut B) -> Option<B::Data>
where
    B::Error: std::fmt::Debug,
{
    let frame = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await;
    frame.map(|frame| frame.unwrap().into_data().ok().unwrap())
}

// One request through `silence`, with no socket. The system takes a step of the upload after each pause
// of `upload`. The head of the answer comes after the first pause of `answer`, and a part of its body
// after each other one. The sending is its own task, so it wakes the wait only with the head.
async fn paused_request(silence: Arc<Silence>, upload: Vec<Duration>, answer: Vec<Duration>) {
    const STEP: usize = 64 * 1024;
    let url: reqwest::Url = "https://r.test/v2/".parse().unwrap();
    let mut request = reqwest::Request::new(reqwest::Method::PUT, url.clone());
    *request.body_mut() = Some(vec![b'x'; STEP * upload.len()].into());
    let parts = answer.len() - 1;
    let send = |mut request: reqwest::Request| async move {
        let sending = tokio::spawn(async move {
            let mut body = request.body_mut().take().unwrap();
            for pause in upload {
                tokio::time::sleep(pause).await;
                assert_eq!(next_part(&mut body).await.unwrap().len(), STEP);
            }
            let mut answer = answer.into_iter();
            tokio::time::sleep(answer.next().unwrap()).await;
            answer
        });
        let body = reqwest::Body::wrap(Paused(sending.await.unwrap(), None));
        let answer = http::Response::builder().url(url).body(body).unwrap();
        Ok(reqwest::Response::from(answer))
    };
    let answer = silence::watch(request, &silence, send).await.unwrap();
    assert_eq!(answer.status(), 200);
    let mut body = silence::body(answer, Some(&silence)).into_body();
    for _ in 0..parts {
        assert_eq!(next_part(&mut body).await.unwrap().len(), 1);
    }
    assert!(next_part(&mut body).await.is_none());
}

// Send `at_once` requests with these pauses, in seconds. Returns each warning with its second. The clock of
// tokio is paused and jumps to the next timer, so the pauses take no time, and the load of the host does
// not count.
fn paused_lines(
    (limit, end): (Duration, Duration),
    at_once: usize,
    upload: &[u64],
    answer: &[u64],
) -> Vec<(u64, String)> {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_time().start_paused(true).build().unwrap();
    runtime.block_on(async {
        let silence = Silence::new(limit, end);
        let start = tokio::time::Instant::now();
        // Its own task, so that it does not wake a wait.
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (from, to) = (silence.clone(), seen.clone());
        tokio::spawn(async move {
            let mut last = None;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = from.said.lock().unwrap().clone();
                if let Some((text, at)) = now.filter(|now| last.as_ref() != Some(now)) {
                    let second = (at - start).as_secs();
                    to.lock().unwrap().push((second, text.clone()));
                    last = Some((text, at));
                }
            }
        });
        let secs = |pauses: &[u64]| pauses.iter().copied().map(Duration::from_secs).collect();
        let requests: Vec<_> = (0..at_once)
            .map(|_| paused_request(silence.clone(), secs(upload), secs(answer)))
            .map(tokio::spawn)
            .collect();
        for request in requests {
            request.await.unwrap();
        }
        tokio::time::sleep(SECOND).await;
        let seen = seen.lock().unwrap().clone();
        seen
    })
}

// TASK-1126 (decision-292), with the real limits. A silent upload, a silent answer and an answer that
// stops in its body each get the line of 3.0 once, at 30 minutes, and succeed. Data starts the time
// again: a second stop gets the line again, and a request that moves in time never does.
#[test]
fn a_request_with_no_data_until_the_limit_of_3_0_is_told_once_and_goes_on() {
    const NAME: &str = "registry::session::tests::\
        a_request_with_no_data_until_the_limit_of_3_0_is_told_once_and_goes_on";
    const VAR: &str = "SCRATCHSMITH_TEST_STALLED_REGISTRY";
    let (silent, short) = (33 * 60, 30 * 60 - 1);
    let cases = [
        (1, vec![], vec![silent]),
        (1, vec![0, silent], vec![0]),
        (1, vec![0], vec![0, silent]),
        (1, vec![silent, silent], vec![silent, silent]),
        (1, vec![short, short], vec![short, short]),
        (1, vec![59; 60], vec![59; 60]),
        // Several requests to one registry, as in `index`.
        (3, vec![silent], vec![silent]),
    ];
    // Each line with its second.
    let want = |upload: &[u64], answer: &[u64]| {
        let (mut lines, mut start) = (Vec::new(), 0);
        for pause in upload.iter().chain(answer) {
            for quiet in [1, 2, 4, 8, 16, 30, 32].map(|m| m * 60) {
                let text = if quiet == 1800 {
                    "warning: scratchsmith has seen no data move to or from https://r.test for 1800 \
                     seconds, and goes on waiting. Waiting longer than this for a request is \
                     deprecated, and 3.0 will end such a request with exit code 1. Check the \
                     registry and the network"
                        .to_string()
                } else {
                    format!(
                        "warning: https://r.test has sent and taken no data for {quiet} seconds; \
                         scratchsmith goes on waiting"
                    )
                };
                if quiet <= *pause {
                    lines.push((start + quiet, text));
                }
            }
            start += pause;
        }
        lines
    };
    if std::env::var_os(VAR).is_none() {
        let out = crate::test_support::rerun(NAME, [(VAR, "1")]);
        let out = out.unwrap_or_else(|out| panic!("{out:?}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let got: Vec<_> = stderr.lines().filter(|l| l.contains("r.test")).collect();
        let all = cases.iter().flat_map(|(_, up, down)| want(up, down));
        assert_eq!(got, all.map(|(_, text)| text).collect::<Vec<_>>());
        return;
    }
    for (at_once, upload, answer) in cases {
        let limits = (Duration::from_mins(1), silence::END);
        let said = paused_lines(limits, at_once, &upload, &answer);
        assert_eq!(said, want(&upload, &answer), "{upload:?} {answer:?}");
    }
}

// The first limit does not divide the second one here.
#[test]
fn the_line_of_3_0_comes_at_its_limit_and_not_at_the_next_look() {
    let said = paused_lines((SECOND * 7, SECOND * 10), 1, &[], &[13]);
    let at: Vec<_> = said
        .iter()
        .map(|(at, l)| (*at, l.contains("3.0")))
        .collect();
    assert_eq!(at, [(7, false), (10, true)]);
}

// What oci-client reads of an answer with no end to a GET of `at`: its status, and the size of each
// part or the error. The answer starts with `status` and `header`.
fn read_endless(
    at: &str,
    status: &'static str,
    header: &'static str,
) -> (u16, std::result::Result<Vec<usize>, String>) {
    use std::io::Write;
    let (address, server) = one_connection(move |mut conn| {
        read_head(&mut conn);
        let mut part = vec![b' '; 1 << 16];
        if header.contains("chunked") {
            part = [b"10000\r\n", part.as_slice(), b"\r\n"].concat();
        }
        write!(conn, "HTTP/1.1 {status}\r\n{header}\r\n\r\n").unwrap();
        // The client closes the connection. The end here is for a client that does not.
        let sent = (0..16 * capped::LIMIT / part.len())
            .take_while(|_| conn.write_all(&part).is_ok())
            .count();
        // What is over the limit waits in the socket buffers.
        assert!(sent * part.len() < 4 * capped::LIMIT, "{sent} parts sent");
    });
    let session = transport_with(plain_client(), Access::Push, &address, SECOND);
    let request = http::Request::builder()
        .uri(format!("http://{address}{at}"))
        .body(transport::Body::empty())
        .unwrap();
    let got = block_on(async {
        let answer = registry_transport(session, request).await.unwrap();
        let status = answer.status().as_u16();
        let mut body = answer.into_body();
        let mut parts = Vec::new();
        while let Some(frame) = std::future::poll_fn(|cx| {
            http_body::Body::poll_frame(std::pin::Pin::new(&mut body), cx)
        })
        .await
        {
            match frame {
                Ok(frame) => parts.push(frame.into_data().unwrap().len()),
                Err(e) => return (status, Err(e.to_string())),
            }
        }
        (status, Ok(parts))
    });
    server.join().unwrap();
    got
}

#[test]
fn an_answer_with_no_end_is_read_up_to_the_limit_whatever_its_length_says() {
    for header in [
        "Content-Length: 1099511627776",
        "Transfer-Encoding: chunked",
        "Connection: close",
    ] {
        for (at, what) in [
            ("/v2/app/manifests/1", "the manifest"),
            ("/v2/app/blobs/sha256:0", "the image config"),
            ("/v2/", "the answer of the registry"),
        ] {
            let want = format!("refusing to read more than 16777216 bytes (16 MiB) of {what}");
            assert_eq!(
                read_endless(at, "200 OK", header),
                (200, Err(want)),
                "{at} {header}"
            );
        }
        // A failure stays one, with its status, and its text is cut.
        assert_eq!(
            read_endless("/v2/app/manifests/1", "404 Not Found", header),
            (404, Ok(vec![capped::LIMIT])),
            "{header}"
        );
    }
}

// Its reader bounds it and writes it to a file, so it must come in parts.
#[test]
fn a_blob_in_the_pull_of_an_image_has_no_limit_here_and_is_not_held_whole() {
    let size = capped::LIMIT + 1;
    let server = block_on(MockServer::start());
    block_on(
        Mock::given(path("/v2/app/blobs/sha256:0"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; size]))
            .mount(&server),
    );
    let address = server.address().to_string();
    let session = transport_with(plain_client(), Access::PullImage, &address, SECOND);
    let request = http::Request::builder()
        .uri(format!("http://{address}/v2/app/blobs/sha256:0"))
        .body(transport::Body::empty())
        .unwrap();
    let (read, largest) = block_on(async {
        let answer = registry_transport(session, request).await.unwrap();
        let mut body = answer.into_body();
        let (mut read, mut largest) = (0, 0);
        while let Some(frame) = std::future::poll_fn(|cx| {
            http_body::Body::poll_frame(std::pin::Pin::new(&mut body), cx)
        })
        .await
        {
            let part = frame.unwrap().into_data().unwrap().len();
            (read, largest) = (read + part, largest.max(part));
        }
        (read, largest)
    });
    assert_eq!(read, size);
    assert!(largest < size / 4, "one part has {largest} bytes");
}

// oci-client asks for the token itself if the token server is at the registry.
#[test]
fn a_token_answer_over_the_limit_is_refused_and_named() {
    let server = block_on(MockServer::start());
    let challenge = format!("Bearer realm=\"{}/token\"", server.uri());
    let token = |size: usize| {
        let mut body = br#"{"token":"t"}"#.to_vec();
        body.resize(size, b' ');
        ResponseTemplate::new(200).set_body_bytes(body)
    };
    let reference: Reference = format!("{}/app:1", server.address()).parse().unwrap();
    let asked = |size| {
        block_on(async {
            server.reset().await;
            Mock::given(path("/token"))
                .respond_with(token(size))
                .mount(&server)
                .await;
            Mock::given(header("Authorization", "Bearer t"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            Mock::given(method("HEAD"))
                .respond_with(
                    ResponseTemplate::new(401)
                        .insert_header("WWW-Authenticate", challenge.as_str()),
                )
                .mount(&server)
                .await;
            let clients = registry_clients(reference.resolve_registry(), Access::Push).unwrap();
            let client = clients.registry;
            client
                .store_auth_if_needed(reference.resolve_registry(), &RegistryAuth::Anonymous)
                .await;
            client
                .blob_exists(&reference, "sha256:0")
                .await
                .map_err(|e| blob_check_failure(e).shown)
        })
    };
    assert!(asked(capped::LIMIT).unwrap());
    assert_eq!(
        asked(capped::LIMIT + 1).unwrap_err(),
        "refusing to read more than 16777216 bytes (16 MiB) of the answer of the token server"
    );
}

// Read an answer whose server waits `pause` before each of its 4 parts. The reader waits `own` after
// the first part. Returns the last warning.
fn download_slowly(pause: Duration, own: Duration) -> Option<String> {
    use std::io::Write;
    let (address, server) = one_connection(move |mut conn| {
        read_head(&mut conn);
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .unwrap();
        for _ in 0..4 {
            std::thread::sleep(pause);
            conn.write_all(b"x").unwrap();
        }
    });
    let session = transport_with(plain_client(), Access::Pull, &address, SECOND);
    let request = reqwest::Request::try_from(request_to(&address, "GET", "")).unwrap();
    let read = block_on(async {
        // Below `capped`, which reads all parts without a pause of its own.
        let silence = session.silence.as_ref();
        let answer = silence::execute(&session.client, request, silence).await;
        let mut body = silence::body(answer.unwrap(), silence).into_body();
        let mut read = 0;
        while let Some(frame) = std::future::poll_fn(|cx| {
            http_body::Body::poll_frame(std::pin::Pin::new(&mut body), cx)
        })
        .await
        {
            if read == 0 {
                tokio::time::sleep(own).await;
            }
            read += frame.unwrap().into_data().unwrap().len();
        }
        read
    });
    assert_eq!(read, 4);
    server.join().unwrap();
    said(&session)
}

#[test]
fn only_an_answer_that_stops_gives_a_warning() {
    let ms = Duration::from_millis;
    assert_eq!(download_slowly(ms(400), ms(0)), None, "slow, and it moves");
    assert_eq!(download_slowly(ms(0), ms(1500)), None, "a slow reader");
    let stopped = download_slowly(ms(1300), ms(0));
    assert!(stopped.is_some_and(|s| s.contains("sent and taken no data")));
}

// Answers after more than the limit, and less than twice the limit.
fn late(answer: ResponseTemplate) -> ResponseTemplate {
    answer.set_delay(silence::LIMIT * 3 / 2)
}

// A registry with an image for each of `archs`, whose manifests are late. So is its first upload, if asked.
fn late_registry(late_upload: bool, archs: &[&str]) -> MockServer {
    let config = br#"{"architecture":"amd64","os":"linux"}"#;
    block_on(async {
        let server = MockServer::start().await;
        let at = |status| ResponseTemplate::new(status).insert_header("Location", "/upload");
        let patch = if late_upload { late(at(202)) } else { at(202) };
        for (verb, answer) in [("POST", at(202)), ("PATCH", patch), ("PUT", at(201))] {
            Mock::given(method(verb))
                .respond_with(answer)
                .up_to_n_times(if verb == "PATCH" { 1 } else { u64::MAX })
                .mount(&server)
                .await;
        }
        Mock::given(method("PATCH"))
            .respond_with(at(202))
            .with_priority(9)
            .mount(&server)
            .await;
        for arch in archs {
            let config = String::from_utf8_lossy(config).replace("amd64", arch);
            let digest = |bytes: &[u8]| {
                use sha2::Digest;
                format!("sha256:{}", crate::image::hex(sha2::Sha256::digest(bytes)))
            };
            let name = digest(config.as_bytes());
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": crate::image::OCI_MANIFEST,
                "config": { "digest": name, "size": config.len(), "mediaType": "x/y" },
                "layers": [],
            });
            let manifest = ResponseTemplate::new(200)
                .set_body_raw(manifest.to_string(), crate::image::OCI_MANIFEST);
            for (at, answer) in [
                (format!("/v2/app/manifests/{arch}"), late(manifest)),
                (
                    format!("/v2/app/blobs/{name}"),
                    ResponseTemplate::new(200).set_body_string(config.clone()),
                ),
            ] {
                Mock::given(method("GET"))
                    .and(path(at))
                    .respond_with(answer)
                    .mount(&server)
                    .await;
            }
        }
        server
    })
}

// The three commands, on the real standard error.
#[test]
fn a_push_an_index_and_a_verify_warn_once_and_succeed() {
    const NAME: &str =
        "registry::session::tests::a_push_an_index_and_a_verify_warn_once_and_succeed";
    const VAR: &str = "SCRATCHSMITH_TEST_SILENT_REGISTRY";
    if std::env::var_os(VAR).is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let env = [(VAR, "1"), ("DOCKER_CONFIG", tmp.path().to_str().unwrap())];
        let out = crate::test_support::rerun(NAME, env).unwrap_or_else(|out| panic!("{out:?}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let mut hosts: Vec<&str> = stderr
            .lines()
            .filter_map(|l| {
                l.strip_prefix("warning: http://")?
                    .split_once(" has sent and ")
            })
            .map(|(host, rest)| {
                assert_eq!(
                    rest,
                    "taken no data for 2 seconds; scratchsmith goes on waiting"
                );
                host
            })
            .collect();
        // Another host for each command. The index asks for three sources at once.
        assert_eq!(hosts.len(), 3, "{stderr}");
        hosts.sort_unstable();
        hosts.dedup();
        assert_eq!(hosts.len(), 3, "{stderr}");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("app"), b"app").unwrap();
    let staged = crate::stager::StagedTree {
        root: tmp.path().to_path_buf(),
        entrypoint: "/app".into(),
        loader: None,
        machine: None,
        named: None,
        named_linked: false,
    };
    let push = late_registry(true, &[]);
    let to = format!("{}/app:1", push.address());
    let archs = ["amd64", "arm64", "riscv64"];
    let index = late_registry(false, &archs);
    let app = |tag: &str| format!("{}/app:{tag}", index.address());
    let sources: Vec<String> = archs.iter().map(|arch| app(arch)).collect();
    let verify = late_registry(false, &["amd64"]);
    let image = format!("{}/app:amd64", verify.address());
    // At once, to wait only one time.
    std::thread::scope(|s| {
        s.spawn(|| {
            let config = crate::image::ImageConfig::default();
            crate::registry::push_to_registry(&staged, &to, &config, false, None)
                .expect("the push");
        });
        s.spawn(|| crate::registry::push_index(&app("1"), &sources).expect("the index"));
        let image = image.parse().unwrap();
        crate::registry::resolve(&image).expect("the lookup of verify");
    });
}

// Its probe has a read timeout, and the command goes on after it.
#[test]
fn a_silent_probe_gives_a_warning_if_the_command_goes_on() {
    const NAME: &str =
        "registry::session::tests::a_silent_probe_gives_a_warning_if_the_command_goes_on";
    const VAR: &str = "SCRATCHSMITH_TEST_SILENT_PROBE";
    if std::env::var_os(VAR).is_none() {
        let out = crate::test_support::rerun(NAME, [(VAR, "1")]);
        let out = out.unwrap_or_else(|out| panic!("{out:?}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let count = |start: &str| {
            let warned = |l: &&str| l.starts_with(start) && l.contains("goes on waiting for 127");
            stderr.lines().filter(warned).count()
        };
        assert_eq!(count("warning: probing http://127."), 1, "{stderr}");
        assert_eq!(count("warning: 127."), 1, "{stderr}");
        return;
    }
    let http = token_client(SECOND, SECOND).build().unwrap();
    let silent = || ResponseTemplate::new(200).set_delay(SECOND * 3);
    block_on(async {
        let server = MockServer::start().await;
        Mock::given(path("/v2/"))
            .respond_with(silent())
            .mount(&server)
            .await;
        let endpoint = server.address().to_string();
        let got = anonymous_token(&http, &endpoint, "s").await;
        assert!(got.unwrap().is_none());
    });
    // A redirect target that is silent once.
    block_on(async {
        let server = MockServer::start().await;
        let challenge = format!(r#"Bearer realm="{}/token""#, server.uri());
        for (at, times, answer) in [
            (
                "/v2/",
                9,
                ResponseTemplate::new(307).insert_header("Location", "/moved"),
            ),
            ("/moved", 1, silent()),
            (
                "/moved",
                9,
                ResponseTemplate::new(401).insert_header("WWW-Authenticate", challenge.as_str()),
            ),
            ("/token", 9, token_ok()),
        ] {
            Mock::given(path(at))
                .respond_with(answer)
                .up_to_n_times(times)
                .mount(&server)
                .await;
        }
        let endpoint = server.address().to_string();
        let got = resolve_auth(password(), &endpoint, "app", Access::Push, &http).await;
        assert_eq!(bearer(got.unwrap()), "tok");
    });
}

// A registry that takes only `Bearer new`, whose token server gives that one. The session holds
// `Bearer old`. `/elsewhere` and `/around` redirect to `away`. It answers the first with 401, and
// redirects the second back to the registry.
fn with_an_old_token() -> (MockServer, MockServer, Arc<Transport>) {
    let (server, away) = block_on(async {
        let (server, away) = (MockServer::start().await, MockServer::start().await);
        let redirect =
            |to: String| ResponseTemplate::new(307).insert_header("Location", to.as_str());
        Mock::given(path("/back"))
            .respond_with(redirect(format!("{}/x", server.uri())))
            .mount(&away)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(401))
            .mount(&away)
            .await;
        for (mock, answer) in [
            (
                Mock::given(path("/token")),
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "token": "new" })),
            ),
            (
                Mock::given(path("/elsewhere")),
                redirect(format!("{}/x", away.uri())),
            ),
            (
                Mock::given(path("/around")),
                redirect(format!("{}/back", away.uri())),
            ),
            (
                Mock::given(header("authorization", "Bearer new")),
                ResponseTemplate::new(201),
            ),
            (
                Mock::given(wiremock::matchers::any()),
                ResponseTemplate::new(401),
            ),
        ] {
            mock.respond_with(answer).mount(&server).await;
        }
        (server, away)
    });
    let address = server.address().to_string();
    let session = transport_with(plain_client(), Access::Push, &address, SECOND * 9);
    let old = bearer_header("old", &address).unwrap();
    *session.renewal.try_lock().unwrap() = Some(Held {
        first: old.clone(),
        now: old,
        failed: 0,
        grant: Grant::Login {
            url: format!("http://{address}/token").parse().unwrap(),
            user: "u".into(),
            pass: "s3cret".into(),
        },
        http: test_token_client(),
    });
    (server, away, session)
}

fn with_old_token(mut request: transport::Request) -> transport::Request {
    let old = HeaderValue::from_static("Bearer old");
    request.headers_mut().insert(AUTHORIZATION, old);
    request
}

#[test]
fn a_large_upload_is_whole_on_the_second_try_and_a_streamed_one_is_not_sent_again() {
    let (server, _away, session) = with_an_old_token();
    let address = server.address().to_string();
    let bytes: Vec<u8> = (0..20u32 << 20).map(|n| (n % 251) as u8).collect();
    let send = |body: transport::Body| {
        let request = with_old_token(request_to(&address, "PUT", body));
        block_on(registry_transport(session.clone(), request)).unwrap()
    };
    // It cannot be read twice, so the refusal stands. oci-client gets no such body from scratchsmith.
    let streamed = transport::Body::wrap(reqwest::Body::from("once"));
    assert_eq!(send(streamed).status(), 401);
    assert_eq!(send(bytes.clone().into()).status(), 201);
    let seen = block_on(server.received_requests()).unwrap();
    let puts: Vec<_> = seen.iter().filter(|r| r.method.as_str() == "PUT").collect();
    assert_eq!(puts.len(), 3);
    assert_eq!(puts[0].body, b"once");
    assert!(puts[1].body == bytes && puts[2].body == bytes);
    assert_eq!(puts[2].headers["content-length"], "20971520");
    assert_eq!(seen.len(), 4, "one exchange");
}

#[test]
fn requests_that_are_refused_together_share_one_new_token() {
    let (server, _away, session) = with_an_old_token();
    let address = server.address().to_string();
    let send = || {
        let request = with_old_token(request_to(&address, "GET", ""));
        registry_transport(session.clone(), request)
    };
    block_on(async {
        for answer in futures_util::future::join_all((0..4).map(|_| send())).await {
            assert_eq!(answer.unwrap().status(), 201);
        }
        // oci-client still sends the first token.
        assert_eq!(send().await.unwrap().status(), 201);
    });
    let seen = logins_at(&server);
    let count = |login: &str| {
        seen.iter()
            .filter(|(_, l)| l.as_deref() == Some(login))
            .count()
    };
    assert_eq!(count("Basic dTpzM2NyZXQ="), 1, "{seen:?}");
    assert_eq!(
        (count("Bearer old"), count("Bearer new")),
        (4, 5),
        "{seen:?}"
    );
}

#[test]
fn requests_that_are_refused_together_share_a_failed_exchange_and_a_later_one_tries_again() {
    let (server, _away, session) = with_an_old_token();
    block_on(
        Mock::given(path("/token"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server),
    );
    let address = server.address().to_string();
    let send = || {
        let request = with_old_token(request_to(&address, "GET", ""));
        registry_transport(session.clone(), request)
    };
    let exchanges = || {
        let seen = logins_at(&server);
        seen.iter().filter(|(at, _)| at == "/token").count()
    };
    block_on(async {
        for answer in futures_util::future::join_all((0..4).map(|_| send())).await {
            assert_eq!(answer.unwrap().status(), 401);
        }
    });
    assert_eq!(exchanges(), 1);
    assert_eq!(block_on(send()).unwrap().status(), 201);
    assert_eq!(exchanges(), 2);
}

#[test]
fn only_a_refusal_by_the_registry_of_our_own_token_gets_a_new_one() {
    let (server, away, session) = with_an_old_token();
    let send = |uri: String, login: Option<&'static str>| {
        let mut request = request_to("h", "GET", "");
        *request.uri_mut() = uri.parse().unwrap();
        if let Some(login) = login {
            let login = HeaderValue::from_static(login);
            request.headers_mut().insert(AUTHORIZATION, login);
        }
        let answer = block_on(registry_transport(session.clone(), request)).unwrap();
        assert_eq!(answer.status(), 401);
    };
    send(format!("{}/elsewhere", server.uri()), Some("Bearer old"));
    // The last request is to the registry, and has no token any more.
    send(format!("{}/around", server.uri()), Some("Bearer old"));
    send(format!("{}/x", server.uri()), Some("Bearer other"));
    send(format!("{}/x", server.uri()), Some("Basic dTpw"));
    send(format!("{}/x", server.uri()), None);
    assert!(logins_at(&server).iter().all(|(at, _)| at != "/token"));
    assert!(logins_at(&away).iter().all(|(_, login)| login.is_none()));
}
