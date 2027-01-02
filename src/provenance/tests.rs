use super::*;
use crate::fetch::{Ecosystem, SourceReport};
use serde_json::{json, Value};

const HASH: &str = "h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const HASH_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn go() -> PackedSource {
    PackedSource {
        image_path: "/usr/local/bin/tool".into(),
        size: 7,
        platform: Some("linux/arm64".into()),
        report: SourceReport {
            ecosystem: Ecosystem::Go,
            spec: "example.com/Mod/cmd/tool@v1.4.2+incompatible".into(),
            name: "example.com/Mod".into(),
            version: "v1.4.2+incompatible".into(),
            asset: None,
            asset_member: None,
            digest: Some(HASH.into()),
            builder: "host:go1.24.4".into(),
            verified: vec!["go-sumdb".into()],
            signer: None,
            cgo: Some(false),
            confinement: Some(crate::fetch::Confinement {
                landlock: 5,
                extra_read: vec!["/home/someone/headers".into()],
            }),
        },
        fetch_ms: 1234,
    }
}

fn github() -> PackedSource {
    PackedSource {
        platform: None,
        report: SourceReport {
            ecosystem: Ecosystem::Github,
            spec: "owner/repo@v1.0".into(),
            name: "Owner/Repo".into(),
            version: "v1.0".into(),
            asset: Some("tool 1.0.tar.gz".into()),
            asset_member: Some("tool-1.0/tool".into()),
            digest: Some(format!("sha256:{HASH_HEX}")),
            builder: "none".into(),
            verified: vec!["sha256".into()],
            signer: None,
            cgo: None,
            confinement: None,
        },
        ..go()
    }
}

fn built(source: &PackedSource, sysroot_image: Option<&str>) -> Value {
    serde_json::to_value(record(source, b"program", sysroot_image).unwrap()).unwrap()
}

// Each record in full, so that a new value in one fails here. It can go to a public log for good.
#[test]
fn a_record_holds_these_values_and_no_other() {
    let program = crate::image::hex(crate::resolver::sha256(b"program"));
    let run = |versions: Value| {
        json!({
            "builder": {
                "id": "https://schubydoo.github.io/scratchsmith/latest/provenance/#local-v1",
                "version": versions,
            },
            "byproducts": [{"name": "/usr/local/bin/tool", "digest": {"sha256": program}}],
        })
    };
    let ours = env!("CARGO_PKG_VERSION");
    let root = format!(
        "registry.internal:5000/team/base:1@sha256:{}",
        "ab".repeat(32)
    );
    assert_eq!(
        built(&go(), Some(&root)),
        json!({
            "buildDefinition": {
                "buildType": "https://schubydoo.github.io/scratchsmith/latest/provenance/#go-v1",
                "externalParameters": {
                    "source": "example.com/Mod/cmd/tool@v1.4.2+incompatible",
                    "platform": "linux/arm64",
                    "cgo": false,
                },
                "resolvedDependencies": [
                    {
                        "name": "source",
                        "uri": "pkg:golang/example.com/Mod@v1.4.2%2Bincompatible",
                        "digest": {"dirHash1": HASH_HEX},
                    },
                    {"name": "sysroot-image", "digest": {"sha256": "ab".repeat(32)}},
                ],
            },
            "runDetails": run(json!({"scratchsmith": ours, "go": "go1.24.4"})),
        })
    );
    assert_eq!(
        built(&github(), None),
        json!({
            "buildDefinition": {
                "buildType": "https://schubydoo.github.io/scratchsmith/latest/provenance/#github-v1",
                "externalParameters": {
                    "source": "owner/repo@v1.0",
                    "asset": "tool 1.0.tar.gz",
                    "member": "tool-1.0/tool",
                },
                "resolvedDependencies": [{
                    "name": "source",
                    "uri": "https://github.com/Owner/Repo/releases/download/v1.0/tool%201.0.tar.gz",
                    "digest": {"sha256": HASH_HEX},
                }],
            },
            "runDetails": run(json!({"scratchsmith": ours})),
        })
    );
}

#[test]
fn a_record_leaves_out_what_was_not_checked_or_not_there() {
    let mut source = go();
    source.report.verified.clear();
    // A development version of Go, with the date of its commit.
    source.report.builder = "host:devel go1.27-3f9a1c Tue Dec 1 10:00:00 2026 +0000".into();
    let value = built(&source, None);
    let dependency = &value["buildDefinition"]["resolvedDependencies"][0];
    assert!(
        dependency["uri"].is_string() && dependency.get("digest").is_none(),
        "{value}"
    );
    assert_eq!(
        value["runDetails"]["builder"]["version"]["go"],
        "go1.27-3f9a1c"
    );

    let mut source = github();
    source.report.asset_member = None;
    let value = built(&source, None);
    let parameters = value["buildDefinition"]["externalParameters"]
        .as_object()
        .unwrap();
    assert!(!parameters.contains_key("member"), "{value}");
}

#[test]
fn a_hash_in_another_form_gives_no_record() {
    for hash in ["h2:AAEC", "h1:not base64"] {
        let mut source = go();
        source.report.digest = Some(hash.into());
        let err = record(&source, b"", None).unwrap_err().to_string();
        assert_eq!(err, "the hash of the module has another form");
    }
}

// Those who read a record rely on its fields. A change that takes one away needs a new `buildType`.
#[test]
fn provenance_schema_golden_matches() {
    let generator = schemars::generate::SchemaSettings::default()
        .for_serialize()
        .into_generator();
    let schema = generator.into_root_schema_for::<Record>();
    crate::test_support::check_schema_goldens(vec![(
        "provenance.schema.json",
        serde_json::to_value(schema).unwrap(),
    )]);
}
