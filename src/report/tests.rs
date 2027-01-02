use super::*;
use crate::display::breaks_a_line;
use crate::stager::SizeReport;

// An object's keys, sorted: the `--format json` key-set tests pin these.
pub(super) fn sorted_keys(v: &serde_json::Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

#[test]
fn diff_and_index_text_print_ordinary_names_unchanged() {
    // The escaping must leave what an honest name holds alone, byte for byte.
    let diff = DiffReport {
        added: vec![DiffFile {
            path: "usr/lib/x86_64-linux-gnu/libssl.so.3".into(),
            size: 10,
        }],
        removed: vec![DiffFile {
            path: "usr/share/fonts/DejaVu Sans-Bold_1.2+x.ttf".into(),
            size: 4,
        }],
        changed: vec!["usr/share/locale/fr/café.mo".into()],
        size_before: 1_500_000,
        size_after: 1_499_000,
        ..Default::default()
    };
    assert_eq!(
        diff.to_text(),
        "+ usr/lib/x86_64-linux-gnu/libssl.so.3 (10 B)\n\
         - usr/share/fonts/DejaVu Sans-Bold_1.2+x.ttf (4 B)\n\
         ~ usr/share/locale/fr/café.mo\n\
         size: 1.5 MB -> 1.5 MB (-1.0 KB)"
    );

    let index = IndexReport {
        pushed: "ghcr.io/you/app:1.0".into(),
        manifests: vec![
            IndexManifest {
                source: "ghcr.io/you/app:1.0-amd64".into(),
                platform: "linux/amd64".into(),
                digest: "sha256:aaa".into(),
            },
            IndexManifest {
                source: "ghcr.io/you/app:1.0-armv7".into(),
                platform: "linux/arm/v7".into(),
                digest: "sha256:bbb".into(),
            },
        ],
        signed: Some("ghcr.io/you/app@sha256:idx".into()),
        warnings: vec![],
    };
    assert_eq!(
        index.to_text(),
        "pushed index ghcr.io/you/app:1.0\n  \
         linux/amd64 sha256:aaa (ghcr.io/you/app:1.0-amd64)\n  \
         linux/arm/v7 sha256:bbb (ghcr.io/you/app:1.0-armv7)\n\
         signed ghcr.io/you/app@sha256:idx"
    );

    // Nor may it touch a character that cannot break a line, though `escape_debug` alone
    // would: a quote, a backslash, a no-break or zero-width space, a leading combining
    // mark, or the RLM a Hebrew name can carry.
    for name in [
        "usr/share/doc/O'Reilly.txt",
        "srv/quote\"d.txt",
        "srv/back\\slash",
        "srv/no\u{a0}break",
        "srv/zero\u{200b}width",
        "\u{301}leading-mark",
        "srv/\u{5e9}\u{5dc}\u{5d5}\u{5dd}\u{200f}.txt",
    ] {
        let diff = DiffReport {
            added: vec![DiffFile {
                path: name.into(),
                size: 10,
            }],
            removed: vec![DiffFile {
                path: name.into(),
                size: 4,
            }],
            changed: vec![name.into()],
            size_before: 4,
            size_after: 10,
            ..Default::default()
        };
        assert_eq!(
            diff.to_text(),
            format!("+ {name} (10 B)\n- {name} (4 B)\n~ {name}\nsize: 4 B -> 10 B (+6 B)")
        );
        let index = IndexReport {
            pushed: "ghcr.io/you/app:1.0".into(),
            manifests: vec![IndexManifest {
                source: "ghcr.io/you/app:1.0-amd64".into(),
                platform: name.into(),
                digest: "sha256:aaa".into(),
            }],
            signed: None,
            warnings: vec![],
        };
        assert_eq!(
            index.to_text(),
            format!(
                "pushed index ghcr.io/you/app:1.0\n  \
                 {name} sha256:aaa (ghcr.io/you/app:1.0-amd64)"
            )
        );
    }
}

pub(super) fn sample_report() -> PackReport {
    PackReport {
        sysroot: "/".into(),
        sysroot_image: None,
        source: None,
        tag: Some("scratchsmith/app:packed".into()),
        archive: None,
        pushed: None,
        staged_dir: None,
        entrypoint: "/opt/app".into(),
        interpreter: Some("/lib64/ld-linux-x86-64.so.2".into()),
        libc: Some(crate::resolver::Libc::Glibc),
        size: SizeReport {
            entries: vec![],
            total_before: 200,
            total_after: 123,
            stripped: true,
            upx: false,
        },
        warnings: vec!["NSS module not found: libnss_dns.so.2".into()],
        smoke_ok: Some(true),
        smoke_start_unproven: false,
        sbom: Some("sbom.json".into()),
        scan: None,
        signed: None,
        docker_sbom: None,
        timings: Timings::default(),
        packages: None,
        apk_packages: None,
    }
}

#[test]
fn a_raw_warning_cannot_break_a_text_report_line() {
    // TASK-338 (F45). A warning builder that quotes an untrusted path raw would let it
    // forge a line of the report; the text report escapes any such warning whole.
    let forged = "--add-file: /etc/x links to a\nerror: forged\x1b[2J";
    let mut pack = sample_report();
    pack.warnings = vec![forged.into(), "an honest warning".into()];
    let index = IndexReport {
        pushed: "ghcr.io/you/app:1.0".into(),
        manifests: vec![],
        signed: None,
        warnings: vec![forged.into()],
    };
    for text in [pack.to_text(), index.to_text()] {
        assert!(
            text.lines().all(|l| !l.chars().any(breaks_a_line)),
            "{text:?}"
        );
        assert!(
            text.contains("warning: --add-file: /etc/x links to a\\nerror: forged\\u{1b}[2J\n"),
            "{text:?}"
        );
    }
    assert!(pack.to_text().contains("warning: an honest warning\n"));
    // The JSON keeps the value as it is.
    let v = serde_json::to_value(&pack).unwrap();
    assert_eq!(v["warnings"][0], forged);
}

#[test]
fn verify_and_unpack_text_escape_every_untrusted_value() {
    // One different value per field, so a field that stays raw or goes missing is named.
    let evil = |field: &str| format!("{field}\nerror: forged\x1b[2J\u{202e}");
    let verify = |identity_is_regexp| {
        VerifyReport {
            requested: evil("requested"),
            image: evil("image"),
            kind: crate::registry::ManifestKind::Image,
            identity: evil("identity"),
            identity_is_regexp,
            issuer: evil("issuer"),
            github_workflow_repository: Some(evil("repository")),
            signature: true,
            attestation: None,
            provenance: Some(vec![crate::report::ProvenanceClaim {
                build_type: evil("build type"),
                source: evil("source"),
                digest: Some(evil("hash")),
                builder: evil("builder"),
            }]),
            tag_digest: Some(evil("digest")),
        }
        .to_text()
    };
    let verify_fields = [
        "requested",
        "image",
        "identity",
        "issuer",
        "repository",
        "digest",
        "source",
        "hash",
    ];
    let unpack = UnpackReport {
        source: evil("source"),
        dir: evil("dir"),
        layers: 1,
        files: 1,
        stripped_setid: vec![],
        privileged_paths: vec![],
        file_capabilities: vec![],
        file_capabilities_complete: true,
        whiteouts_ambiguous: false,
        warnings: vec![],
    }
    .to_text();
    for (text, lines, fields) in [
        (verify(false), 8, &verify_fields[..]),
        (verify(true), 8, &verify_fields[..]),
        (unpack, 1, &["source", "dir"][..]),
    ] {
        assert_eq!(text.lines().count(), lines, "{text:?}");
        for field in fields {
            let shown = format!("{field}\\nerror: forged\\u{{1b}}[2J\\u{{202e}}");
            assert!(text.contains(&shown), "{field}: {text:?}");
        }
        for line in text.lines() {
            assert!(!line.chars().any(crate::display::breaks_a_line), "{line:?}");
        }
    }
}

#[test]
fn pack_and_index_text_escape_every_untrusted_value() {
    // TASK-683. One different value per field, so a field that stays raw or goes missing is named.
    let evil = |field: &str| format!("{field}\nerror: forged\x1b[2J\u{202e}");
    let mut pack = sample_report();
    pack.tag = Some(evil("tag"));
    pack.archive = Some(evil("archive"));
    pack.pushed = Some(evil("pushed"));
    pack.staged_dir = Some(evil("staged"));
    pack.sbom = Some(evil("sbom"));
    pack.signed = Some(evil("signed"));
    pack.docker_sbom = Some(DockerSbom {
        index: evil("index"),
        image: evil("image"),
    });
    pack.source = Some(crate::fetch::SourceReport {
        ecosystem: crate::fetch::Ecosystem::Go,
        spec: evil("spec"),
        name: evil("module"),
        version: evil("version"),
        asset: None,
        asset_member: None,
        digest: None,
        builder: evil("host:go"),
        verified: vec![],
        signer: None,
        cgo: None,
        confinement: None,
    });
    let mut other_builder = pack.clone();
    if let Some(source) = &mut other_builder.source {
        source.builder = evil("builder");
    }
    let index = IndexReport {
        pushed: evil("pushed"),
        manifests: vec![IndexManifest {
            source: evil("source"),
            platform: evil("platform"),
            digest: evil("digest"),
        }],
        signed: Some(evil("signed")),
        warnings: vec![],
    };
    let honest_lines = sample_report().to_text().lines().count();
    let pack_fields = [
        "tag", "archive", "pushed", "staged", "sbom", "signed", "spec", "module", "go", "index",
        "image",
    ];
    for (text, lines, fields) in [
        // The sample has no archive, pushed, staged, signed, built or Docker line.
        (pack.to_text(), honest_lines + 6, &pack_fields[..]),
        (other_builder.to_text(), honest_lines + 6, &["builder"][..]),
        (
            index.to_text(),
            3,
            &["pushed", "source", "platform", "digest", "signed"][..],
        ),
    ] {
        for field in fields {
            let shown = format!("{field}\\nerror: forged\\u{{1b}}[2J\\u{{202e}}");
            assert!(text.contains(&shown), "{field}: {text:?}");
        }
        assert_eq!(text.lines().count(), lines, "{text:?}");
        for line in text.lines() {
            assert!(!line.chars().any(breaks_a_line), "{line:?}");
        }
    }
    // The JSON keeps each value as it is.
    let v = serde_json::to_value(&pack).unwrap();
    assert_eq!(v["archive"], evil("archive"));
    assert_eq!(v["source"]["name"], evil("module"));
    let v = serde_json::to_value(&index).unwrap();
    assert_eq!(v["manifests"][0]["source"], evil("source"));
}

// The JSON shows no such character raw, in a key or a value, and reads back as the same text.
#[test]
fn json_escapes_what_breaks_a_line_and_reads_back_the_same() {
    let all: String = ('\0'..='\u{ffff}').collect::<String>() + "\u{1f600}\\u009b\"";
    let value = serde_json::json!({ all.clone(): [all], "n": 1 });
    let json = to_json(&value).unwrap();
    let raw: String = json.chars().filter(|c| breaks_a_line(*c)).collect();
    assert_eq!(raw, "\n".repeat(json.lines().count() - 1));
    assert_eq!(json.lines().count(), 6);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap(),
        value
    );
    // Text with none of them stays as serde writes it.
    let honest = serde_json::json!({ "name": "na\u{ef}ve\u{200b} \u{1f600}\n" });
    let plain = serde_json::to_string_pretty(&honest).unwrap();
    assert_eq!(to_json(&honest).unwrap(), plain);
}

// The `--format json` contract: each report's JSON Schema, as serde writes it, against
// its golden. See `check_schema_goldens` for the failure and the regen. The list is
// `json_reports!`.
#[test]
fn report_schema_goldens_match() {
    crate::test_support::check_schema_goldens(report_schemas());
}

pub(super) fn schema<T: schemars::JsonSchema>() -> serde_json::Value {
    let generator = schemars::generate::SchemaSettings::default()
        .for_serialize()
        .into_generator();
    serde_json::to_value(generator.into_root_schema_for::<T>()).unwrap()
}

// schemars writes a unit enum three ways, by which variants have a doc comment. The
// goldens must not see the difference.
#[test]
fn a_schema_enum_reads_the_same_whatever_its_doc_comments() {
    #[derive(schemars::JsonSchema)]
    #[allow(dead_code)]
    enum NoneDocumented {
        C,
        A,
        B,
    }
    #[derive(schemars::JsonSchema)]
    #[allow(dead_code)]
    enum OneDocumented {
        C,
        /// Documented.
        A,
        B,
    }
    #[derive(schemars::JsonSchema)]
    #[allow(dead_code)]
    enum AllDocumented {
        /// Documented.
        C,
        /// Documented.
        A,
        /// Documented.
        B,
    }
    let raw = [
        serde_json::to_value(schemars::schema_for!(NoneDocumented)).unwrap(),
        serde_json::to_value(schemars::schema_for!(OneDocumented)).unwrap(),
        serde_json::to_value(schemars::schema_for!(AllDocumented)).unwrap(),
    ];
    // The three shapes the fold handles, so the test cannot pass on one shape alone.
    assert!(raw[0].get("enum").is_some(), "{}", raw[0]);
    assert!(raw[1]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.get("enum").is_some()));
    assert!(raw[2]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i.get("const").is_some()));
    for mut schema in raw {
        crate::test_support::normalize(&mut schema);
        assert_eq!(
            schema,
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "enum": ["A", "B", "C"],
                "type": "string",
            })
        );
    }
}
