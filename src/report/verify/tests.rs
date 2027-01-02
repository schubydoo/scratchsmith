use super::*;
use crate::report::tests::sorted_keys;

#[test]
fn verify_report_schema_is_stable() {
    // `verify --format json` is a contract (v2.3): pin the key set, so an added, removed
    // or renamed field is caught here. The text-only tag digest stays out of it.
    let report = VerifyReport {
        requested: "reg/app:1".into(),
        image: "reg/app@sha256:aaa".into(),
        kind: crate::registry::ManifestKind::Image,
        identity: "^https://github\\.com/you/".into(),
        identity_is_regexp: true,
        issuer: "https://token.actions.githubusercontent.com".into(),
        github_workflow_repository: Some("you/app".into()),
        signature: true,
        attestation: Some("cyclonedx".into()),
        provenance: Some(vec![ProvenanceClaim {
            build_type: "https://example.com/#go-v1".into(),
            source: "example.com/a@v1.0.0".into(),
            digest: None,
            builder: "https://example.com/#local-v1".into(),
        }]),
        tag_digest: Some("sha256:aaa".into()),
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        [
            "attestation",
            "github_workflow_repository",
            "identity",
            "identity_is_regexp",
            "image",
            "issuer",
            "kind",
            "provenance",
            "requested",
            "signature"
        ]
    );
    assert_eq!(
        sorted_keys(&json["provenance"][0]),
        ["build_type", "builder", "digest", "source"]
    );
    assert!(
        report.to_text().contains(
            "verified provenance: same identity, issuer and repository\n  the signer says: packed \
             from example.com/a@v1.0.0, with no checked hash\nnote: "
        ),
        "{}",
        report.to_text()
    );
    assert_eq!(json["kind"], "image");
    let index = VerifyReport {
        kind: crate::registry::ManifestKind::Index,
        ..report
    };
    assert_eq!(serde_json::to_value(&index).unwrap()["kind"], "index");
}

#[test]
fn verify_text_names_an_exact_identity() {
    let report = VerifyReport {
        requested: "reg/app@sha256:aaa".into(),
        image: "reg/app@sha256:aaa".into(),
        kind: crate::registry::ManifestKind::Image,
        identity: "me@example.com".into(),
        identity_is_regexp: false,
        issuer: "https://accounts.google.com".into(),
        github_workflow_repository: None,
        signature: true,
        attestation: None,
        provenance: None,
        tag_digest: None,
    };
    assert_eq!(
        report.to_text(),
        "verified signature: reg/app@sha256:aaa\n  signed by the identity me@example.com\n  \
         issued by https://accounts.google.com\nnote: this proves who signed this image \
         digest. It does not prove that the image is safe, or that the SBOM is complete."
    );
}
