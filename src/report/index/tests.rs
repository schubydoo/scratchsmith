use super::*;
use crate::display::breaks_a_line;
use crate::report::tests::sorted_keys;

#[test]
fn index_report_renders_text_and_json() {
    let report = IndexReport {
        pushed: "ghcr.io/you/app:1.0".into(),
        manifests: vec![
            IndexManifest {
                source: "ghcr.io/you/app:1.0-amd64".into(),
                platform: "linux/amd64".into(),
                digest: "sha256:aaa".into(),
            },
            IndexManifest {
                source: "ghcr.io/you/app:1.0-arm64".into(),
                platform: "linux/arm64".into(),
                digest: "sha256:bbb".into(),
            },
        ],
        signed: Some("ghcr.io/you/app@sha256:idx".into()),
        warnings: vec![],
    };
    let text = report.to_text();
    assert!(text.contains("pushed index ghcr.io/you/app:1.0"));
    assert!(text.contains("linux/amd64 sha256:aaa (ghcr.io/you/app:1.0-amd64)"));
    assert!(text.contains("signed ghcr.io/you/app@sha256:idx"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["pushed"], "ghcr.io/you/app:1.0");
    assert_eq!(json["manifests"][1]["platform"], "linux/arm64");
    assert_eq!(json["signed"], "ghcr.io/you/app@sha256:idx");
}

#[test]
fn index_report_text_escapes_a_crafted_platform() {
    // The platform is os/arch/variant out of a config blob the registry served. One with
    // a newline, a carriage return, a terminal escape, a line separator or a bidi
    // isolate must stay on its own line of the report, as text.
    let forged = "linux/amd64\nsigned evil\r\x1b[2J\u{2028}\u{2067}";
    let report = IndexReport {
        pushed: "ghcr.io/you/app:1.0".into(),
        manifests: vec![IndexManifest {
            source: "ghcr.io/you/app:1.0-amd64".into(),
            platform: forged.into(),
            digest: "sha256:aaa".into(),
        }],
        signed: None,
        warnings: vec![],
    };
    let text = report.to_text();
    assert!(
        text.lines().all(|l| !l.chars().any(breaks_a_line)),
        "{text:?}"
    );
    assert_eq!(
        text,
        "pushed index ghcr.io/you/app:1.0\n  \
         linux/amd64\\nsigned evil\\r\\u{1b}[2J\\u{2028}\\u{2067} \
         sha256:aaa (ghcr.io/you/app:1.0-amd64)"
    );

    // The JSON keeps the real value, as the graph report does.
    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(v["manifests"][0]["platform"], forged);
}

#[test]
fn index_report_schema_is_stable() {
    // The `index --format json` output is a SemVer-covered contract (v1.1): CI can gate
    // on it. Pin the top-level key set and the `manifests[]` sub-schema so any add,
    // remove, or rename is a deliberate change caught here, never silent drift.
    let report = IndexReport {
        pushed: "reg/app:1".into(),
        manifests: vec![IndexManifest {
            source: "reg/app:1-amd64".into(),
            platform: "linux/amd64".into(),
            digest: "sha256:aaa".into(),
        }],
        signed: None,
        warnings: vec![],
    };
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        sorted_keys(&json),
        ["manifests", "pushed", "signed", "warnings"]
    );
    assert_eq!(
        sorted_keys(&json["manifests"][0]),
        ["digest", "platform", "source"]
    );
}
