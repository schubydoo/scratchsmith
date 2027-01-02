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

fn program_hash() -> String {
    crate::image::hex(crate::resolver::sha256(b"program"))
}

fn built(source: &PackedSource, sysroot_image: Option<&str>) -> Value {
    serde_json::to_value(record(source, program_hash(), sysroot_image).unwrap()).unwrap()
}

// Each record in full, so that a new value in one fails here. Whoever can read the image can read it.
#[test]
fn a_record_holds_these_values_and_no_other() {
    let program = program_hash();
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
fn the_hash_is_that_of_the_program_in_the_tree() {
    let tmp = crate::tempdir::private_tempdir("test").unwrap();
    let program = tmp.path().join("root/usr/local/bin/tool");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::write(&program, "program").unwrap();
    let to = tmp.path().join("record");
    write(&go(), &tmp.path().join("root"), None, &to).unwrap();
    let written: Value = serde_json::from_slice(&std::fs::read(to).unwrap()).unwrap();
    assert_eq!(written, built(&go(), None));
}

#[test]
fn a_hash_in_another_form_gives_no_record() {
    for hash in ["h2:AAEC", "h1:not base64"] {
        let mut source = go();
        source.report.digest = Some(hash.into());
        let err = record(&source, String::new(), None)
            .unwrap_err()
            .to_string();
        assert_eq!(err, "the hash of the module has another form");
    }
}

// As cosign prints an attestation with this predicate.
fn attested(predicate: &Value) -> String {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": PREDICATE_TYPE,
        "subject": [{"name": "localhost:5000/app", "digest": {"sha256": HASH_HEX}}],
        "predicate": predicate,
    });
    envelope(&statement.to_string())
}

fn envelope(statement: &str) -> String {
    json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": STANDARD.encode(statement),
        "signatures": [{"sig": "x"}],
    })
    .to_string()
}

#[test]
fn each_record_reads_back_as_its_source() {
    let mut unchecked = go();
    unchecked.report.verified.clear();
    let sources = [go(), github(), unchecked];
    let mut lines: Vec<_> = sources.iter().map(|s| attested(&built(s, None))).collect();
    lines.push(lines[0].clone());
    let records = read((lines.join("\n") + "\n").as_bytes()).unwrap();
    assert_eq!((records.foreign, records.unreadable), (0, 0));
    assert_eq!(records.claims.len(), 3, "each claim once");
    for (source, build_type) in sources.iter().zip([GO, GITHUB, GO]) {
        // The hash as in the pack report, so that a script can compare the two.
        let checked = !source.report.verified.is_empty();
        let claim = ProvenanceClaim {
            build_type: build_type.into(),
            source: source.report.spec.clone(),
            digest: source.report.digest.clone().filter(|_| checked),
            builder: LOCAL.into(),
        };
        assert!(records.claims.contains(&claim), "{claim:?}");
    }
}

#[test]
fn a_record_of_another_kind_is_skipped() {
    let mut later = built(&go(), None);
    later["buildDefinition"]["buildType"] = GO.replace("go-v1", "cargo-v1").into();
    let buildx = json!({"buildDefinition": {"buildType": "https://mobyproject.org/buildkit@v1"}});
    let older = json!({"buildType": GO, "materials": []});
    let lines = [&later, &buildx, &older, &json!([1]), &Value::Null].map(attested);
    let records = read(lines.join("\n").as_bytes()).unwrap();
    assert!(records.claims.is_empty());
    assert_eq!((records.foreign, records.unreadable), (5, 0));
}

#[test]
fn a_record_that_can_be_read_in_two_ways_or_lacks_a_value_is_left_out() {
    let whole = attested(&built(&github(), None));
    let text = |s: &PackedSource| {
        let line: Value = serde_json::from_str(&attested(&built(s, None))).unwrap();
        String::from_utf8(STANDARD.decode(line["payload"].as_str().unwrap()).unwrap()).unwrap()
    };
    let (go, github) = (text(&go()), text(&github()));
    for (from, old, new) in [
        (&github, r#""name":"source""#, r#""name":"other""#),
        (&github, r#""source":"owner"#, r#""Source":"owner"#),
        (&github, r#""source":"owner/repo@v1.0""#, r#""source":7"#),
        (&github, r#""id":"#, r#""ID":"#),
        (&github, r#""builder":{"#, r#""builder":{"id":"x","#),
        (&github, r#""builder":{"#, r#""Builder":1,"builder":{"#),
        (
            &github,
            r#""runDetails":"#,
            r#""RunDetails":1,"runDetails":"#,
        ),
        (
            &github,
            r#""buildType":"#,
            r#""buildtype":"x","buildType":"#,
        ),
        (&github, PREDICATE_TYPE, "https://slsa.dev/provenance/v0.2"),
        (&github, r#""sha256":"0001"#, r#""sha256":"0A01"#),
        (&github, r#""sha256":"0001"#, r#""sha256":"01"#),
        (
            &github,
            r#""resolvedDependencies":["#,
            &format!(
                r#""resolvedDependencies":[{{"name":"source","digest":{{"sha256":"{HASH_HEX}"}}}},"#
            ),
        ),
        (&go, r#""dirHash1":"0001"#, r#""dirHash1":"zz01"#),
        (&go, r#""dirHash1":""#, r#""dirHash1":1,"x":""#),
    ] {
        let changed = from.replace(old, new);
        assert_ne!(*from, changed, "{old}");
        let lines = [envelope(&changed), whole.clone()].join("\n");
        let records = read(lines.as_bytes()).unwrap();
        assert_eq!((records.claims.len(), records.unreadable), (1, 1), "{new}");
    }
    for payload in ["!", "e30", "eA=="] {
        let records = read(json!({"payload": payload}).to_string().as_bytes()).unwrap();
        assert_eq!(records.unreadable, 1, "{payload}");
    }
}

#[test]
fn output_that_is_not_of_cosign_and_too_many_claims_are_refused() {
    for output in ["Verified OK", "[1]", r#"{"payload":1}"#] {
        let err = read(output.as_bytes()).unwrap_err().to_string();
        assert!(err.contains("not the expected JSON"), "{err}");
    }
    let many = |count: usize| {
        let lines = (0..count).map(|n| {
            let mut source = github();
            source.report.spec = format!("o/r@v{n}");
            attested(&built(&source, None))
        });
        read(lines.collect::<Vec<_>>().join("\n").as_bytes())
    };
    assert_eq!(many(MAX_CLAIMS).unwrap().claims.len(), MAX_CLAIMS);
    let err = many(MAX_CLAIMS + 1).unwrap_err().to_string();
    assert_eq!(
        err,
        "the image has more than 100 different provenance records"
    );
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
