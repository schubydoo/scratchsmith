//! `verify` end to end, against a mock registry and a fake cosign that logs its arguments.
//! A real check of a keyless signature needs a live identity, so it runs in
//! `push-auth-smoke.yml` instead. `tests/pack.rs` checks a real signature by a local key.

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use base64::Engine as _;
use std::path::Path;
use std::process::{Command, Output};

mod common;
use common::{fake_tools, without_settings, LOG_SETTINGS};

const IMAGE_MANIFEST: &str = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":2},"layers":[]}"#;
const INDEX_MANIFEST: &str = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":2,"platform":{"architecture":"amd64","os":"linux"}}]}"#;

const ISSUER: &str = "https://token.actions.githubusercontent.com";
const PATTERN: &str = r"^https://github\.com/you/app/\.github/workflows/release\.yml@";

const REPOSITORY: &str = "--certificate-github-workflow-repository";

// Its `)` closes no group.
const BAD_PATTERN: &str = "^a)|(b";
const BAD_PATTERN_ERROR: &str = "error: the pattern ^a)|(b is not a valid regular expression";

// The line that announces the exit code of 3.0 (TASK-1171).
fn notice(input: &str) -> String {
    format!("warning: exit code 1 for {input} is deprecated, and 3.0 will exit with code 2\n")
}
const BAD_PATTERN_INPUT: &str = "a pattern with an unmatched )";

fn digest_of(body: &str) -> String {
    format!("sha256:{}", common::sha256_hex(body.as_bytes()))
}

// What `pack --push-docker-sbom` pushes at a tag, with `mark` among the annotations of the index, and with
// the attestation manifest about the digest `about`.
fn docker_index(mark: &str, about: char) -> String {
    let manifest = "application/vnd.oci.image.manifest.v1+json";
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": manifest, "digest": digest('b'), "size": 2,
                "platform": { "architecture": "amd64", "os": "linux" },
            },
            {
                "mediaType": manifest, "digest": digest('c'), "size": 2,
                "annotations": {
                    "vnd.docker.reference.digest": digest(about),
                    "vnd.docker.reference.type": "attestation-manifest",
                },
                "platform": { "architecture": "unknown", "os": "unknown" },
            },
        ],
        "annotations": { mark: "1" },
    })
    .to_string()
}
const MARK: &str = "io.github.schubydoo.scratchsmith.docker-sbom";

// A registry for repository `app` that serves the image manifest at tag `1`, the index at tag `multi`,
// and three of `docker_index`, each also by its digest.
fn mock_registry() -> (tokio::runtime::Runtime, wiremock::MockServer) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};
    let (rt, server) = common::mock_server();
    rt.block_on(async {
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let index = "application/vnd.oci.image.index.v1+json";
        let marked = docker_index(MARK, 'b');
        for (tag, body, media_type) in [
            ("marked", marked.as_str(), index),
            ("unmarked", &docker_index("other", 'b'), index),
            ("odd", &docker_index(MARK, 'd'), index),
            (
                "1",
                IMAGE_MANIFEST,
                "application/vnd.oci.image.manifest.v1+json",
            ),
            (
                "multi",
                INDEX_MANIFEST,
                "application/vnd.oci.image.index.v1+json",
            ),
        ] {
            let digest = digest_of(body);
            for at in [tag, digest.as_str()] {
                Mock::given(method("GET"))
                    .and(path(format!("/v2/app/manifests/{at}")))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .insert_header("Content-Type", media_type)
                            .insert_header("Docker-Content-Digest", digest.as_str())
                            .set_body_raw(body.as_bytes().to_vec(), media_type),
                    )
                    .mount(&server)
                    .await;
            }
        }
    });
    (rt, server)
}

// A cosign that logs each call to `$ASKED` and exits with `$VERIFY_EXIT` for `verify` and
// `$ATTEST_EXIT` for `verify-attestation`, as cosign does on a mismatch. `$SIGNED_FROM` and
// `$ATTESTED_FROM` are the repositories in the certificates, by default any. A passing `verify` prints
// one entry whose type is `$VERIFY_TYPE`, by default a signature as cosign 3 reports it. A passing
// `verify-attestation` for provenance prints the file `$RECORDS`.
const FAKE_COSIGN: &str = r#"echo "$*" >> "$ASKED"
case "$1" in verify) from=$SIGNED_FROM ;; *) from=$ATTESTED_FROM ;; esac
case "$* " in
*"$from "*) ;;
*' --certificate-github-workflow-repository '*) echo "Error: expected another repository, got $from" >&2; exit 1 ;;
esac
case "$1" in
verify) [ "${VERIFY_EXIT:-0}" = 0 ] || { echo 'Error: no matching signatures' >&2; exit "$VERIFY_EXIT"; }
  printf '\n[{"critical":{"identity":{"docker-reference":"%s"},"type":"%s"},"optional":{}}]\n' "$2" "${VERIFY_TYPE:-https://sigstore.dev/cosign/sign/v1}" ;;
verify-attestation) [ "${ATTEST_EXIT:-0}" = 0 ] || { echo 'Error: none of the attestations matched' >&2; exit "$ATTEST_EXIT"; }
  case "$*" in *' --type slsaprovenance1 '*) cat "$RECORDS" ;; esac ;;
esac"#;

fn verify(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scratchsmith"));
    cmd.arg("verify")
        .args(args)
        .env("PATH", fake_tools(dir, &[("cosign", FAKE_COSIGN)]))
        .env("ASKED", dir.join("asked"))
        // No Docker config, so the registry read is anonymous.
        .env("HOME", dir)
        .env_remove("DOCKER_CONFIG");
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

fn asked(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("asked")).unwrap_or_default()
}

fn text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_tag_is_checked_by_the_digest_it_points_to() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let tag = format!("{host}/app:1");
    let by_digest = format!("{host}/app@{}", digest_of(IMAGE_MANIFEST));
    let tmp = tempfile::tempdir().unwrap();
    let out = verify(
        tmp.path(),
        &[
            &tag,
            "--certificate-identity-regexp",
            PATTERN,
            "--certificate-oidc-issuer",
            ISSUER,
        ],
        &[],
    );
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        asked(tmp.path()),
        format!(
            "version\nverify {by_digest} --certificate-identity-regexp ^(?:{PATTERN}) \
             --certificate-oidc-issuer {ISSUER} {REPOSITORY} you/app --output json\n"
        ),
        "cosign gets the digest, never the tag"
    );
    assert_eq!(
        stdout.trim_end(),
        format!(
            "verified signature: {by_digest}\n  signed by an identity that matches {PATTERN}\n  \
             issued by {ISSUER}\n  from a workflow run of you/app\nnote: this proves who signed \
             this image digest. It does not prove that the image is safe, or that the SBOM is complete.\nnote: {tag} is a tag. \
             It pointed to {} when verify ran. A tag can move, so pin the digest.",
            digest_of(IMAGE_MANIFEST)
        )
    );

    // JSON: `requested` keeps the tag, `image` is the digest reference, and no note is printed.
    let tmp = tempfile::tempdir().unwrap();
    let out = verify(
        tmp.path(),
        &[
            &tag,
            "--certificate-identity",
            "me@example.com",
            "--certificate-oidc-issuer",
            "https://accounts.example.com",
            "--format",
            "json",
        ],
        &[],
    );
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report,
        serde_json::json!({
            "requested": tag,
            "image": by_digest,
            "kind": "image",
            "identity": "me@example.com",
            "identity_is_regexp": false,
            "issuer": "https://accounts.example.com",
            "github_workflow_repository": null,
            "signature": true,
            "attestation": null,
            "provenance": null,
        })
    );
}

#[test]
fn sbom_checks_the_attestation_of_the_chosen_type() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let by_digest = format!("{host}/app@{}", digest_of(IMAGE_MANIFEST));
    for (extra, kind) in [
        (&[][..], "cyclonedx"),
        (&["--sbom-format", "spdx-json"][..], "spdxjson"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut args = vec![
            by_digest.as_str(),
            "--certificate-identity-regexp",
            PATTERN,
            "--certificate-oidc-issuer",
            ISSUER,
            "--sbom",
        ];
        args.extend(extra);
        let out = verify(tmp.path(), &args, &[]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        let ids = format!(
            "--certificate-identity-regexp ^(?:{PATTERN}) --certificate-oidc-issuer {ISSUER} \
             {REPOSITORY} you/app"
        );
        assert_eq!(
            asked(tmp.path()),
            format!(
                "version\nverify {by_digest} {ids} --output json\nverify-attestation {by_digest} --type {kind} \
                 {ids}\n"
            )
        );
        assert!(
            stdout.contains(&format!(
                "verified attestation: {kind} SBOM, same identity, issuer and repository\n"
            )),
            "{stdout}"
        );
        // A digest was given, so there is no tag note.
        assert!(!stdout.contains("is a tag"), "{stdout}");
    }
}

#[test]
fn an_index_is_checked_by_its_own_digest_and_refuses_sbom() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let index = format!("{host}/app:multi");
    let by_digest = format!("{host}/app@{}", digest_of(INDEX_MANIFEST));
    let base = [
        index.as_str(),
        "--certificate-identity-regexp",
        PATTERN,
        "--certificate-oidc-issuer",
        ISSUER,
    ];
    let tmp = tempfile::tempdir().unwrap();
    let out = verify(
        tmp.path(),
        &[&base[..], &["--format", "json"]].concat(),
        &[],
    );
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        asked(tmp.path()).contains(&format!("\nverify {by_digest} ")),
        "{}",
        asked(tmp.path())
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["kind"], "index", "{report}");

    let tmp = tempfile::tempdir().unwrap();
    let out = verify(tmp.path(), &base, &[]);
    let (stdout, _) = text(&out);
    assert!(
        stdout.ends_with(
            "note: this checked the signature on the index. It did not check the images that \
             the index lists.\n"
        ),
        "{stdout}"
    );

    let tmp = tempfile::tempdir().unwrap();
    let out = verify(tmp.path(), &[&base[..], &["--sbom"]].concat(), &[]);
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error: {index} is an image index. index --sign attaches no SBOM attestation, so \
             --sbom does not apply. Drop --sbom."
        )),
        "{stderr}"
    );
    assert_eq!(asked(tmp.path()), "version\n", "no check ran");

    let tmp = tempfile::tempdir().unwrap();
    let out = verify(tmp.path(), &[&base[..], &["--provenance"]].concat(), &[]);
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "error: {index} is an image index. index --sign attaches no provenance record, so \
             --provenance does not apply. Drop --provenance."
        )),
        "{stderr}"
    );
    assert_eq!(asked(tmp.path()), "version\n", "no check ran");
}

const PAGE: &str = "https://schubydoo.github.io/scratchsmith/latest/provenance/";

// A record as cosign prints it, for the release file of `source` with the hash `aa...`.
fn record(build_type: &str, source: &str) -> String {
    let statement = serde_json::json!({
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": build_type,
                "externalParameters": {"source": source},
                "resolvedDependencies": [{"name": "source", "digest": {"sha256": "a".repeat(64)}}],
            },
            "runDetails": {"builder": {"id": format!("{PAGE}#local-v1")}},
        },
    });
    let payload = base64::engine::general_purpose::STANDARD.encode(statement.to_string());
    serde_json::json!({"payload": payload}).to_string() + "\n"
}

#[test]
fn provenance_reports_what_the_records_of_the_signer_say() {
    let (_rt, server) = mock_registry();
    let image = format!("{}/app@{}", server.address(), digest_of(IMAGE_MANIFEST));
    let github = format!("{PAGE}#github-v1");
    let evil = "o/r@v1\nverified signature: forged\u{1b}[2J";
    let records = [
        record("https://mobyproject.org/buildkit@v1", "x"),
        record(&github, evil),
        record(&github, "o/r@v0"),
        record(&github, "o/r@v0"),
        "{\"payload\":\"\"}\n".into(),
    ]
    .concat();
    let run = |records: &str, extra: &[&str], env: &[(&str, &str)]| {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("records");
        std::fs::write(&file, records).unwrap();
        let args = [&image, "--certificate-identity-regexp", PATTERN];
        let args = [
            &args[..],
            &["--certificate-oidc-issuer", ISSUER, "--provenance"],
            extra,
        ];
        let env = [env, &[("RECORDS", file.to_str().unwrap())]].concat();
        let out = verify(tmp.path(), &args.concat(), &env);
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr, asked(tmp.path()))
    };
    let unread =
        "warning: 1 of the provenance records cannot be read, so the report leaves them out\n";

    let (code, stdout, stderr, asked) = run(&records, &["--format", "json"], &[]);
    assert_eq!((code, stderr.as_str()), (Some(0), unread));
    let ids = format!(
        "--certificate-identity-regexp ^(?:{PATTERN}) --certificate-oidc-issuer {ISSUER} \
         {REPOSITORY} you/app\n"
    );
    let call = format!("\nverify-attestation {image} --type slsaprovenance1 {ids}");
    assert!(asked.ends_with(&call), "{asked}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let claim = |source: &str| {
        serde_json::json!({
            "build_type": github,
            "source": source,
            "digest": format!("sha256:{}", "a".repeat(64)),
            "builder": format!("{PAGE}#local-v1"),
        })
    };
    assert_eq!(
        report["provenance"],
        serde_json::json!([claim("o/r@v0"), claim(evil)])
    );
    assert_eq!(report["attestation"], serde_json::Value::Null);

    let (code, stdout, _, _) = run(&records, &[], &[]);
    assert_eq!(code, Some(0));
    let hash = "a".repeat(64);
    let says = format!(
        "verified provenance: same identity, issuer and repository\n  \
         the signer says: packed from o/r@v0, sha256:{hash}\n  \
         the signer says: packed from o/r@v1\\nverified signature: forged\\u{{1b}}[2J, sha256:{hash}\n"
    );
    assert!(stdout.contains(&says), "{stdout}");

    // No record of scratchsmith's own, and one that cosign does not confirm.
    let foreign = record("https://mobyproject.org/buildkit@v1", "x");
    let too_much = format!("{}\n", " ".repeat(1 << 20)).repeat(17);
    for (records, env, why) in [
        (
            foreign.as_str(),
            &[][..],
            "cosign confirmed no record of pack --provenance that scratchsmith can read, only 1 of \
             another kind and 0 that cannot be read",
        ),
        ("", &[("ATTEST_EXIT", "1")], "cosign failed: Error: none of the attestations matched"),
        ("x", &[], "cosign exited 0, but its output is not the expected JSON"),
        (
            too_much.as_str(),
            &[],
            "cosign printed more than 16 MiB of attestations, which is too much to read",
        ),
    ] {
        let (code, stdout, stderr, _) = run(records, &["--format", "json"], env);
        let says = format!("error: provenance check failed for {image} with the pattern {PATTERN}: {why}");
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
        assert!(stderr.starts_with(&says), "{stderr}");
    }

    // 3.0 refuses it, as for the SBOM.
    let env = [("SIGNED_FROM", "you/app"), ("ATTESTED_FROM", "a/b")];
    let (code, stdout, stderr, _) = run(&records, &["--format", "json"], &env);
    assert_eq!(code, Some(0), "{stderr}");
    let warned = format!("did not confirm that the provenance record of {image} is from");
    assert!(stderr.contains(&warned), "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(report["github_workflow_repository"].is_null(), "{report}");
    assert_eq!(report["provenance"].as_array().unwrap().len(), 2);
    let (code, _, stderr, _) = run(&records, &[REPOSITORY, "you/app"], &env);
    assert_eq!(code, Some(1), "{stderr}");
}

// As for the SBOM below.
#[test]
fn provenance_is_checked_only_on_an_index_with_the_mark() {
    let (_rt, server) = mock_registry();
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("records");
    std::fs::write(&file, record(&format!("{PAGE}#github-v1"), "o/r@v1")).unwrap();
    for (tag, code) in [("marked", 0), ("unmarked", 2), ("odd", 2)] {
        let image = format!("{}/app:{tag}", server.address());
        let args = [&image, "--certificate-identity", "me", "--provenance"];
        let args = [&args[..], &["--certificate-oidc-issuer", "https://i"]].concat();
        let out = verify(tmp.path(), &args, &[("RECORDS", file.to_str().unwrap())]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(code), "{tag}: {stderr}");
        assert_eq!(stdout.contains("packed from o/r@v1"), code == 0, "{stdout}");
        let says = "index --sign attaches no provenance record, so --provenance does not apply";
        assert_eq!(stderr.contains(says), code == 2, "{tag}: {stderr}");
    }
    // The index is refused before a bad signer, as with `--sbom`.
    for (tag, code) in [("marked", 1), ("unmarked", 2)] {
        for signer in [
            "--certificate-identity=",
            "--certificate-identity-regexp=^a)",
        ] {
            let image = format!("{}/app:{tag}", server.address());
            let args = [&image, signer, "--provenance"];
            let args = [&args[..], &["--certificate-oidc-issuer", "https://i"]].concat();
            let out = verify(tmp.path(), &args, &[]);
            assert_eq!(out.status.code(), Some(code), "{tag} {signer}");
        }
    }
}

// decision-315. The mark leads only to the checks of an image: cosign still decides.
#[test]
fn sbom_is_checked_on_an_index_that_pack_pushed_with_an_sbom_for_docker() {
    let (_rt, server) = mock_registry();
    let repo = format!("{}/app", server.address());
    let by_digest = format!("{repo}@{}", digest_of(&docker_index(MARK, 'b')));
    let run = |tag: &str, signer: [&str; 2], env: &[(&str, &str)]| {
        let tmp = tempfile::tempdir().unwrap();
        let image = format!("{repo}:{tag}");
        let args = [
            image.as_str(),
            signer[0],
            signer[1],
            "--certificate-oidc-issuer",
            ISSUER,
            "--sbom",
            "--sbom-format",
            "spdx-json",
            REPOSITORY,
            "you/caller",
            "--format",
            "json",
        ];
        let out = verify(tmp.path(), &args, env);
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr, asked(tmp.path()))
    };
    let good = ["--certificate-identity-regexp", PATTERN];

    let (code, stdout, stderr, asked) = run("marked", good, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    let ids = format!(
        "--certificate-identity-regexp ^(?:{PATTERN}) --certificate-oidc-issuer {ISSUER} \
         {REPOSITORY} you/caller"
    );
    assert_eq!(
        asked,
        format!(
            "version\nverify {by_digest} {ids} --output json\nverify-attestation {by_digest} --type \
             spdxjson {ids}\n"
        )
    );
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (&report["kind"], &report["attestation"], &report["image"]),
        (&"index".into(), &"spdxjson".into(), &by_digest.into())
    );

    for (env, check) in [
        (("VERIFY_EXIT", "1"), "signature"),
        (("ATTEST_EXIT", "1"), "attestation"),
        (("SIGNED_FROM", "you/other"), "signature"),
        (("ATTESTED_FROM", "you/other"), "attestation"),
    ] {
        let (code, stdout, stderr, _) = run("marked", good, &[env]);
        assert_eq!(code, Some(1), "{env:?}: {stderr}");
        let says = format!("error: {check} check failed for {repo}@");
        assert!(stderr.starts_with(&says), "{env:?}: {stderr}");
        assert_eq!(stdout, "", "a failure prints no report");
    }

    // An empty identity is exit 1 as for an image, and for any other index the exit 2 comes first.
    for (tag, code, says) in [
        ("marked", 1, "error: --certificate-identity is empty."),
        (
            "unmarked",
            2,
            "app:unmarked is an image index. index --sign",
        ),
        ("odd", 2, "app:odd is an image index. index --sign"),
        ("multi", 2, "app:multi is an image index. index --sign"),
    ] {
        for signer in [good, ["--certificate-identity", ""]] {
            if (tag, signer) == ("marked", good) {
                continue;
            }
            let (got, _, stderr, asked) = run(tag, signer, &[]);
            assert_eq!(got, Some(code), "{tag} {signer:?}: {stderr}");
            assert!(stderr.contains(says), "{tag} {signer:?}: {stderr}");
            assert_eq!(asked, "version\n", "{tag} {signer:?}: no check ran");
        }
    }
}

#[test]
fn a_failed_check_exits_1_and_names_the_check() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let by_digest = format!("{host}/app@{}", digest_of(IMAGE_MANIFEST));
    let args = [
        by_digest.as_str(),
        "--certificate-identity-regexp",
        PATTERN,
        "--certificate-oidc-issuer",
        ISSUER,
        "--sbom",
        "--format",
        "json",
    ];
    for (env, check, cosign_said) in [
        (("VERIFY_EXIT", "1"), "signature", "no matching signatures"),
        (
            ("ATTEST_EXIT", "1"),
            "attestation",
            "none of the attestations matched",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let out = verify(tmp.path(), &args, &[env]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.starts_with(&format!(
                "error: {check} check failed for {by_digest} with the pattern {PATTERN}: "
            )) && stderr.contains(cosign_said),
            "{stderr}"
        );
        assert_eq!(stdout, "", "a failure prints no report");
    }
}

// Run `verify --format json` on the image with `args`. The result is the exit code, the repository in
// the report, stderr, and the repository that each check named.
fn repository_run(
    image: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> (Option<i32>, serde_json::Value, String, Vec<String>) {
    let tmp = tempfile::tempdir().unwrap();
    let out = verify(
        tmp.path(),
        &[&[image, "--format", "json"], args].concat(),
        env,
    );
    let (stdout, stderr) = text(&out);
    let report = serde_json::from_str::<serde_json::Value>(&stdout).unwrap_or_default();
    let checks = asked(tmp.path());
    let checks = checks.lines().filter(|line| *line != "version");
    let named = checks.map(|line| {
        let mut words = line.split(' ');
        let check = words.next().unwrap();
        words.find(|word| *word == REPOSITORY);
        format!("{check} {}", words.next().unwrap_or("none"))
    });
    (
        out.status.code(),
        report["github_workflow_repository"].clone(),
        stderr,
        named.collect(),
    )
}

#[test]
fn the_repository_of_the_flag_must_be_that_of_the_signature_and_the_attestation() {
    let (_rt, server) = mock_registry();
    let image = format!("{}/app@{}", server.address(), digest_of(IMAGE_MANIFEST));
    let id = [
        "--certificate-identity-regexp",
        PATTERN,
        "--certificate-oidc-issuer",
        ISSUER,
        REPOSITORY,
        "a/b",
        "--sbom",
    ];
    let (both, signature) = (
        &["verify a/b", "verify-attestation a/b"][..],
        &["verify a/b"][..],
    );
    for (signed, attested, failed, checks) in [
        ("a/b", "a/b", None, both),
        ("you/app", "a/b", Some("signature"), signature),
        ("a/b", "you/app", Some("attestation"), both),
    ] {
        let env = [("SIGNED_FROM", signed), ("ATTESTED_FROM", attested)];
        let (code, repository, stderr, ran) = repository_run(&image, &id, &env);
        assert_eq!(ran, checks, "{stderr}");
        if let Some(failed) = failed {
            assert_eq!(code, Some(1), "{stderr}");
            let says = format!(
                "error: {failed} check failed for {image} with the pattern {PATTERN}, from a \
                 workflow run of a/b: cosign failed: "
            );
            assert!(stderr.starts_with(&says), "{stderr}");
        } else {
            assert_eq!((code, stderr.as_str()), (Some(0), ""));
            assert_eq!(repository, "a/b");
        }
    }
    // The flag is for each issuer, and cosign decides.
    let other = ["--certificate-identity", "x", "--certificate-oidc-issuer"];
    let other = [&other[..], &["https://ghe.example", REPOSITORY, "a/b"]].concat();
    for (signed, code) in [("a/b", 0), ("you/app", 1)] {
        let got = repository_run(&image, &other, &[("SIGNED_FROM", signed)]);
        assert_eq!(got.0, Some(code), "{}", got.2);
        assert_eq!(got.3, ["verify a/b"]);
    }
}

#[test]
fn a_repository_that_is_not_owner_repo_exits_2_before_any_request() {
    let (rt, server) = mock_registry();
    let image = format!("{}/app:1", server.address());
    for (value, shown) in [
        ("", "\"\""),
        ("o", "\"o\""),
        ("o/r/x", "\"o/r/x\""),
        ("o/r\n", "\"o/r\\n\""),
        ("https://github.com/o/r", "\"https://github.com/o/r\""),
    ] {
        // Also before the refusal of an empty issuer, which exits 1.
        for issuer in [ISSUER, ""] {
            let id = ["--certificate-identity", "x", "--certificate-oidc-issuer"];
            let args = [&id[..], &[issuer, REPOSITORY, value]].concat();
            let (code, _, stderr, ran) = repository_run(&image, &args, &[]);
            assert_eq!(code, Some(2), "{stderr}");
            assert_eq!(
                stderr,
                format!(
                    "error: {REPOSITORY} takes a GitHub repository as OWNER/REPO, such as \
                     cli/cli, not {shown}\n"
                )
            );
            assert_eq!(ran, [""; 0]);
        }
    }
    let requests = rt.block_on(server.received_requests()).unwrap();
    assert_eq!(requests.len(), 0, "the registry was asked");
}

// 3.0 refuses it. 2.x only warns, and a check that passes at once runs cosign once.
#[test]
fn another_repository_than_that_of_the_identity_warns() {
    let (_rt, server) = mock_registry();
    let image = format!("{}/app@{}", server.address(), digest_of(IMAGE_MANIFEST));
    let warning = |what: &str| {
        format!(
            "warning: cosign did not confirm that the {what} of {image} is from a workflow run of \
             you/app, the repository that the identity names. This is deprecated, and 3.0 will \
             refuse the image. If another repository signs it, name that one with {REPOSITORY}\n"
        )
    };
    let id = [
        "--certificate-identity-regexp",
        PATTERN,
        "--certificate-oidc-issuer",
        ISSUER,
        "--sbom",
    ];
    for (signed, attested, warned, checks) in [
        (
            "you/app",
            "you/app",
            None,
            &["verify you/app", "verify-attestation you/app"][..],
        ),
        (
            "a/b",
            "a/b",
            Some("signature"),
            &["verify you/app", "verify none", "verify-attestation none"],
        ),
        (
            "you/app",
            "a/b",
            Some("attestation"),
            &[
                "verify you/app",
                "verify-attestation you/app",
                "verify-attestation none",
            ],
        ),
    ] {
        let env = [("SIGNED_FROM", signed), ("ATTESTED_FROM", attested)];
        let (code, repository, stderr, ran) = repository_run(&image, &id, &env);
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(stderr, warned.map_or_else(String::new, warning));
        assert_eq!(repository.as_str(), warned.xor(Some("you/app")));
        assert_eq!(ran, checks);
    }

    // The failure is the one of the user's own check, with no warning.
    let env = [("SIGNED_FROM", "a/b"), ("VERIFY_EXIT", "1")];
    let (code, _, stderr, ran) = repository_run(&image, &id, &env);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(": cosign failed: Error: no matching signatures\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("3.0"), "{stderr}");
    assert_eq!(ran, ["verify you/app", "verify none"]);

    // `--verbose` has the reason.
    let args = [&["--verbose"], &id[..]].concat();
    let (_, _, stderr, _) = repository_run(&image, &args, &[("SIGNED_FROM", "a/b")]);
    assert!(
        stderr.starts_with(
            "verbose: the signature is not confirmed for the repository you/app: cosign failed: \
             Error: expected another repository, got a/b\n"
        ),
        "{stderr}"
    );
}

#[test]
fn nothing_warns_if_the_repository_is_named_or_cannot_be_known() {
    const VARIABLE: &str = "COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY";
    let (_rt, server) = mock_registry();
    let image = format!("{}/app@{}", server.address(), digest_of(IMAGE_MANIFEST));
    let exact = "https://github.com/you/app/.github/workflows/release.yml@refs/heads/main";
    let any = r"^https://github\.com/.+/release\.yml@";
    for (id, value, issuer, flag, variable, want) in [
        // cosign reads the variable itself, and the report does not name it.
        ("", exact, ISSUER, None, "a/b", None),
        ("", exact, ISSUER, Some("a/b"), "x/y", Some("a/b")),
        ("", exact, "https://ghe.example", None, "", None),
        ("-regexp", any, ISSUER, None, "", None),
    ] {
        let id = format!("--certificate-identity{id}");
        let mut args = vec![id.as_str(), value, "--certificate-oidc-issuer", issuer];
        args.extend(flag.iter().flat_map(|flag| [REPOSITORY, *flag]));
        let env = [("SIGNED_FROM", "a/b"), (VARIABLE, variable)];
        let (code, repository, stderr, ran) = repository_run(&image, &args, &env);
        assert_eq!((code, stderr.as_str()), (Some(0), ""), "{args:?}");
        assert_eq!(repository.as_str(), want, "{args:?}");
        assert_eq!(ran, [format!("verify {}", flag.unwrap_or("none"))]);
    }
}

// cosign 3 before 3.1.6 exits 0 for an image that has an attestation and no signature.
#[test]
fn an_attestation_without_a_signature_exits_1() {
    let (_rt, server) = mock_registry();
    let by_digest = format!("{}/app@{}", server.address(), digest_of(IMAGE_MANIFEST));
    let tmp = tempfile::tempdir().unwrap();
    let args = [
        by_digest.as_str(),
        "--certificate-identity-regexp",
        PATTERN,
        "--certificate-oidc-issuer",
        ISSUER,
        "--sbom",
    ];
    let env = ("VERIFY_TYPE", "https://cyclonedx.org/bom");
    let out = verify(tmp.path(), &args, &[env]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.starts_with(&format!("error: signature check failed for {by_digest}"))
            && stderr.contains("cosign found no signature"),
        "{stderr}"
    );
    assert_eq!(stdout, "", "a failure prints no report");
}

#[test]
fn a_usage_refusal_exits_2_before_cosign_runs() {
    let id = ["--certificate-identity", "me@example.com"];
    let issuer = ["--certificate-oidc-issuer", ISSUER];
    let cases: [Vec<&str>; 6] = [
        // No identity flag.
        [&["reg.example/app:1"][..], &issuer].concat(),
        // Both identity flags.
        [
            &[
                "reg.example/app:1",
                "--certificate-identity-regexp",
                PATTERN,
            ][..],
            &id,
            &issuer,
        ]
        .concat(),
        // No issuer.
        [&["reg.example/app:1"][..], &id].concat(),
        // A pattern with no leading `^`.
        [
            &[
                "reg.example/app:1",
                "--certificate-identity-regexp",
                "github\\.com/you/",
            ][..],
            &issuer,
        ]
        .concat(),
        // --sbom-format without --sbom.
        [
            &["reg.example/app:1", "--sbom-format", "spdx-json"][..],
            &id,
            &issuer,
        ]
        .concat(),
        // A bad image reference.
        [&["Not A Ref!"][..], &id, &issuer].concat(),
    ];
    for args in cases {
        let tmp = tempfile::tempdir().unwrap();
        let out = verify(tmp.path(), &args, &[]);
        let (_, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert_eq!(asked(tmp.path()), "", "{args:?}: cosign was called");
    }
}

#[test]
fn a_pattern_with_an_unmatched_parenthesis_exits_1_before_any_request() {
    let (rt, server) = mock_registry();
    let tag = format!("{}/app:1", server.address());
    let requests = || rt.block_on(server.received_requests()).unwrap().len();
    let run = |pattern| {
        let tmp = tempfile::tempdir().unwrap();
        let args = [
            &tag,
            "--certificate-identity-regexp",
            pattern,
            "--certificate-oidc-issuer",
            ISSUER,
        ];
        let out = verify(tmp.path(), &args, &[]);
        (out.status.code(), text(&out).1, asked(tmp.path()))
    };
    let (code, stderr, asked) = run(BAD_PATTERN);
    assert_eq!(code, Some(1), "{stderr}");
    let says = notice(BAD_PATTERN_INPUT) + BAD_PATTERN_ERROR;
    assert!(stderr.starts_with(&says), "{stderr}");
    assert_eq!(requests(), 0, "the registry was asked");
    assert_eq!(asked, "", "cosign was called");
    // The count sees a request.
    let (code, stderr, _) = run(PATTERN);
    assert_eq!(code, Some(0));
    assert!(!stderr.contains("3.0"), "{stderr}");
    assert!(requests() > 0);
}

// cosign refuses these, and 3.0 keeps exit 1 for them.
#[test]
fn a_pattern_that_only_cosign_refuses_exits_1_with_no_notice() {
    let (_rt, server) = mock_registry();
    let tag = format!("{}/app:1", server.address());
    for pattern in ["^a(", "^[a"] {
        for sbom in [&[][..], &["--sbom"]] {
            let tmp = tempfile::tempdir().unwrap();
            let args = [
                &[
                    tag.as_str(),
                    "--certificate-identity-regexp",
                    pattern,
                    "--certificate-oidc-issuer",
                    ISSUER,
                ][..],
                sbom,
            ]
            .concat();
            let out = verify(tmp.path(), &args, &[("VERIFY_EXIT", "1")]);
            let (_, stderr) = text(&out);
            assert_eq!(out.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains("error: signature check failed for "),
                "{stderr}"
            );
            assert!(!stderr.contains("3.0"), "{stderr}");
        }
    }
}

// With `--sbom`, the refusal of an index (exit 2) comes first, and that needs the registry.
#[test]
fn with_sbom_an_index_is_refused_before_an_invalid_pattern() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    for (image, code, says) in [
        (
            format!("{host}/app:multi"),
            2,
            format!("error: {host}/app:multi is an image index."),
        ),
        (
            format!("{host}/app:1"),
            1,
            notice(BAD_PATTERN_INPUT) + BAD_PATTERN_ERROR,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let args = [
            &image,
            "--certificate-identity-regexp",
            BAD_PATTERN,
            "--certificate-oidc-issuer",
            ISSUER,
            "--sbom",
        ];
        let out = verify(tmp.path(), &args, &[]);
        let (_, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(code), "{stderr}");
        assert!(stderr.starts_with(&says), "{stderr}");
        assert_eq!(asked(tmp.path()), "version\n", "no check ran");
    }
}

// The fake cosign exits 0 for every value, so the refusal is scratchsmith's own.
#[test]
fn an_empty_identity_or_issuer_exits_1_and_never_reaches_a_check() {
    let (rt, server) = mock_registry();
    let app = format!("{}/app", server.address());
    let (image, index) = (format!("{app}:1"), format!("{app}:multi"));
    let requests = || rt.block_on(server.received_requests()).unwrap().len();
    let run = |image: &str, id: [&str; 2], issuer: &str, sbom: bool| {
        let tmp = tempfile::tempdir().unwrap();
        let mut args = vec![image, id[0], id[1], "--certificate-oidc-issuer", issuer];
        if sbom {
            args.push("--sbom");
        }
        let out = verify(tmp.path(), &args, &[]);
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr, asked(tmp.path()))
    };
    let exact = |value| ["--certificate-identity", value];
    let pattern = |value| ["--certificate-identity-regexp", value];
    for (id, issuer, flag) in [
        (exact(""), ISSUER, "--certificate-identity"),
        (exact(""), "", "--certificate-identity"),
        (exact("me@example.com"), "", "--certificate-oidc-issuer"),
        (pattern(PATTERN), "", "--certificate-oidc-issuer"),
    ] {
        let says = notice(&format!("an empty {flag}"))
            + &format!("error: {flag} is empty. Set it to the ");
        for image in [&image, &index] {
            let before = requests();
            let (code, stdout, stderr, asked) = run(image, id, issuer, false);
            assert_eq!(code, Some(1), "{id:?} {issuer:?}: {stderr}");
            assert!(stderr.starts_with(&says), "{stderr}");
            assert_eq!(stdout, "", "a failure prints no report");
            assert_eq!(asked, "", "cosign was called");
            assert_eq!(requests(), before, "the registry was asked");
        }
        // With `--sbom`, the refusal of an index comes first, and that needs the registry.
        let (code, stdout, stderr, asked) = run(&image, id, issuer, true);
        assert_eq!(code, Some(1), "{id:?} {issuer:?}: {stderr}");
        assert!(stderr.starts_with(&says), "{stderr}");
        assert_eq!(stdout, "", "a failure prints no report");
        assert_eq!(asked, "version\n", "no check ran");
        let (code, _, stderr, _) = run(&index, id, issuer, true);
        assert_eq!(code, Some(2), "{id:?} {issuer:?}: {stderr}");
        assert!(stderr.contains("is an image index."), "{stderr}");
        assert!(!stderr.contains("3.0"), "{stderr}");
        // A bad reference is still a usage error.
        for sbom in [false, true] {
            let (code, _, stderr, _) = run("Not A Ref!", id, issuer, sbom);
            assert_eq!(code, Some(2), "{id:?} {issuer:?}: {stderr}");
        }
    }
    // An empty pattern stays a usage error, also with an empty issuer.
    for (issuer, sbom) in [(ISSUER, false), (ISSUER, true), ("", false), ("", true)] {
        let (code, _, stderr, asked) = run(&image, pattern(""), issuer, sbom);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(
            stderr.starts_with("error: --certificate-identity-regexp is empty."),
            "{stderr}"
        );
        assert_eq!(asked, "", "cosign was called");
    }
}

// It counts as no login, and the exit code is the one without it.
#[test]
fn a_docker_config_that_cannot_be_read_warns_once() {
    let (_rt, server) = mock_registry();
    let local = format!("{}/app:1", server.address());
    // Docker Hub's login is looked up under two names. The proxy keeps the request on this host.
    let hub = "docker.io/you/app:1";
    // `None` for the content makes a folder, which root cannot read as a file either.
    for (content, warns) in [
        (Some("{\"auths\": s3cret"), true),
        (Some("{\"auths\": \"s3cret\"}"), true),
        (None, true),
        (Some("{}"), false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config.json");
        match content {
            Some(content) => std::fs::write(&config, content).unwrap(),
            None => std::fs::create_dir(&config).unwrap(),
        }
        let dir = tmp.path().to_str().unwrap();
        for (image, code) in [(local.as_str(), 0), (hub, 1)] {
            let (stderr, got) = verify_with_config(tmp.path(), image, dir);
            assert_eq!(got, Some(code), "{content:?} {image}: {stderr}");
            let warning = format!(
                "warning: the Docker configuration {} cannot be read or parsed, so scratchsmith \
                 goes on without a login\n",
                config.display()
            );
            assert_eq!(
                stderr.matches(&warning).count(),
                usize::from(warns),
                "{content:?} {image}: {stderr}"
            );
            assert!(!stderr.contains("s3cret"), "{stderr}");
        }
    }
    // A link to nothing, as to a secret that is not mounted.
    let tmp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("missing", tmp.path().join("config.json")).unwrap();
    let (stderr, got) = verify_with_config(tmp.path(), &local, tmp.path().to_str().unwrap());
    assert_eq!(got, Some(0), "{stderr}");
    assert!(stderr.contains("cannot be read or parsed"), "{stderr}");
    // No file: a folder that is not there, one with no file, and a path that is no folder.
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    for dir in [missing.as_path(), tmp.path(), Path::new("/dev/null")] {
        let (stderr, got) = verify_with_config(tmp.path(), &local, dir.to_str().unwrap());
        assert_eq!(got, Some(0), "{stderr}");
        assert!(!stderr.contains("Docker configuration"), "{stderr}");
    }
}

fn verify_with_config(dir: &Path, image: &str, config: &str) -> (String, Option<i32>) {
    let args = [
        image,
        "--certificate-identity",
        "me@example.com",
        "--certificate-oidc-issuer",
        ISSUER,
    ];
    let env = [
        ("DOCKER_CONFIG", config),
        ("HTTPS_PROXY", "http://127.0.0.1:1"),
        ("https_proxy", "http://127.0.0.1:1"),
        ("NO_PROXY", "127.0.0.1"),
        ("no_proxy", "127.0.0.1"),
    ];
    let out = verify(dir, &args, &env);
    (text(&out).1, out.status.code())
}

// TASK-1091. The limit is on what is read, so a manifest of exactly that size still passes.
#[test]
fn a_manifest_over_16_mib_exits_1_and_names_the_limit() {
    use wiremock::matchers::{method, path};
    let (rt, server) = mock_registry();
    let limit = 16 * 1024 * 1024;
    for (tag, size, code) in [("limit", limit, 0), ("over", limit + 1, 1)] {
        let manifest = IMAGE_MANIFEST.to_owned() + &" ".repeat(size - IMAGE_MANIFEST.len());
        let digest = digest_of(&manifest);
        for at in [tag, digest.as_str()] {
            let answer = wiremock::ResponseTemplate::new(200).set_body_raw(
                manifest.clone(),
                "application/vnd.oci.image.manifest.v1+json",
            );
            rt.block_on(
                wiremock::Mock::given(method("GET"))
                    .and(path(format!("/v2/app/manifests/{at}")))
                    .respond_with(answer)
                    .mount(&server),
            );
        }
        let app = format!("{}/app", server.address());
        for image in [format!("{app}:{tag}"), format!("{app}@{digest}")] {
            let tmp = tempfile::tempdir().unwrap();
            let args = [
                image.as_str(),
                "--certificate-identity",
                "x",
                "--certificate-oidc-issuer",
                ISSUER,
            ];
            let out = verify(tmp.path(), &args, &[]);
            let (_, stderr) = text(&out);
            assert_eq!(out.status.code(), Some(code), "{image}: {stderr}");
            let refused = format!(
                "error: pulling the manifest for {image}: HTTP transport error: refusing to \
                 read more than 16777216 bytes (16 MiB) of the manifest\n"
            );
            assert_eq!(stderr, if code == 0 { "" } else { &refused });
            assert_eq!(asked(tmp.path()).contains("verify "), code == 0, "{image}");
        }
    }
}

#[test]
fn a_wrong_digest_is_reported_once() {
    use wiremock::matchers::{method, path};
    let (rt, server) = mock_registry();
    let asked_for = format!("sha256:{}", "1".repeat(64));
    let answer = wiremock::ResponseTemplate::new(200)
        .set_body_raw(IMAGE_MANIFEST, "application/vnd.oci.image.manifest.v1+json");
    rt.block_on(
        wiremock::Mock::given(method("GET"))
            .and(path(format!("/v2/app/manifests/{asked_for}")))
            .respond_with(answer)
            .mount(&server),
    );
    let image = format!("{}/app@{asked_for}", server.address());
    let tmp = tempfile::tempdir().unwrap();
    let id = ["--certificate-identity", "x"];
    let args = [
        &[image.as_str()][..],
        &id,
        &["--certificate-oidc-issuer", ISSUER],
    ]
    .concat();
    let out = verify(tmp.path(), &args, &[]);
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        format!(
            "error: pulling the manifest for {image}: Digest error: Invalid digest. Expected \
             {asked_for}, got {}\n",
            digest_of(IMAGE_MANIFEST)
        )
    );
}

#[test]
fn no_cosign_exits_1_with_the_install_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let empty = tmp.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_scratchsmith"))
        .args([
            "verify",
            "reg.example/app:1",
            "--certificate-identity",
            "me@example.com",
            "--certificate-oidc-issuer",
            ISSUER,
        ])
        .env("PATH", &empty)
        .env("HOME", tmp.path())
        .output()
        .unwrap();
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("verify needs cosign")
            && stderr.contains("install cosign: https://github.com/sigstore/cosign"),
        "{stderr}"
    );
}

// cosign takes an option that is not on its command line from `COSIGN_<OPTION>`, with every dash of
// the option as `_` or every dash kept. A fake cosign cannot show what each one does, only which ones it gets.
#[test]
fn cosign_gets_no_setting_that_contradicts_the_report() {
    let (_rt, server) = mock_registry();
    let host = server.address().to_string();
    let image = format!("{host}/app@{}", digest_of(IMAGE_MANIFEST));
    let tmp = tempfile::tempdir().unwrap();
    let cosign = format!("{LOG_SETTINGS}\n{FAKE_COSIGN}");
    let ignored = [
        "ATTACHMENT",
        "CERTIFICATE-IDENTITY",
        "CERTIFICATE-IDENTITY-REGEXP",
        "CERTIFICATE-OIDC-ISSUER-REGEXP",
        "CHECK-CLAIMS",
        "KEY",
        "LOCAL-IMAGE",
        "SK",
    ]
    .map(|option| format!("COSIGN_{option}"));
    // A private Sigstore, a check that the user relaxed on purpose, and a password.
    let kept = [
        "COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY",
        "COSIGN_INSECURE_IGNORE_TLOG",
        "COSIGN_PASSWORD",
        "COSIGN_REKOR_URL",
        "COSIGN_TRUSTED_ROOT",
        "SIGSTORE_ROOT_FILE",
    ];
    let out = without_settings(&mut Command::new(env!("CARGO_BIN_EXE_scratchsmith")))
        .args(["verify", &image, "--certificate-identity", "x", "--sbom"])
        .args(["--certificate-oidc-issuer", ISSUER])
        .env("PATH", fake_tools(tmp.path(), &[("cosign", &cosign)]))
        .env("ASKED", tmp.path().join("asked"))
        .env("HOME", tmp.path())
        .envs(ignored.iter().map(|name| (name, "x")))
        .envs(ignored.iter().map(|name| (name.replace('-', "_"), "x")))
        .envs(kept.map(|name| (name, "x")))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out).1);
    for verb in ["verify", "verify-attestation"] {
        let got = std::fs::read_to_string(tmp.path().join(format!("asked.{verb}"))).unwrap();
        assert_eq!(got.lines().collect::<Vec<_>>(), kept, "{verb}");
    }
}
