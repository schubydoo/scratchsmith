use super::*;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

// A digest as `manifest_digest` writes it, and another one a registry might name instead.
const PUSHED: &str = "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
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

// With the token server on another host, an anonymous push gets one token, for pull and push, and
// the HEAD and the upload both carry it. A token server that gives no token does not fail the
// push: the registry may not need one.
#[test]
fn an_anonymous_push_uses_one_token_and_goes_on_without_one() {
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
        let both = [want.clone(), want];
        assert_eq!(sent("HEAD", "/v2/app/blobs/"), both, "token {status}");
        assert_eq!(sent("PUT", "/upload"), both, "token {status}");
        let asked = block_on(tokens.received_requests()).unwrap();
        assert_eq!(asked.len(), 1, "token {status}");
        assert!(!asked[0].headers.contains_key("authorization"));
    }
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
        let clients = registry_clients(host).unwrap();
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
        (body, manifest_digest(&OciManifest::Image(m)).unwrap())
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
        let Clients { registry, .. } = registry_clients(&endpoint).unwrap();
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

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

fn bearer(auth: RegistryAuth) -> String {
    match auth {
        RegistryAuth::Bearer(t) => t,
        _ => panic!("expected a Bearer token"),
    }
}

// Mount the `GET /v2/` probe: `status`, with one `WWW-Authenticate` header per entry of
// `challenges`, each sent as given.
async fn mount_v2(server: &MockServer, status: u16, challenges: &[&str]) {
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
    block_on(registry_transport(client, LastPut::default(), request))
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
        let client = registry_clients(&host).unwrap().registry;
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
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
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

#[test]
fn the_registry_limits_are_the_ones_the_task_set() {
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(30));
    assert_eq!(TOKEN_READ_TIMEOUT, Duration::from_secs(60));
}

fn child(arch: &str, os: &str, digest: &str) -> Child {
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
