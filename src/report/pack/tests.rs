use super::*;
use crate::report::tests::{sample_report, sorted_keys};

fn sample_source() -> crate::fetch::SourceReport {
    crate::fetch::SourceReport {
        ecosystem: crate::fetch::Ecosystem::Go,
        spec: "example.com/hello/cmd/hi@v1.0.0".into(),
        name: "example.com/hello".into(),
        version: "v1.0.0".into(),
        asset: None,
        asset_member: None,
        digest: Some("h1:abc=".into()),
        builder: "host:go1.24.7".into(),
        verified: vec!["go-sumdb".into()],
        signer: None,
        cgo: Some(true),
        confinement: Some(crate::fetch::Confinement {
            landlock: 4,
            extra_read: Vec::new(),
        }),
    }
}

#[test]
fn the_text_report_names_what_was_built() {
    let mut r = sample_report();
    r.source = Some(sample_source());
    assert!(
        r.to_text().contains(
            "built example.com/hello/cmd/hi@v1.0.0 (module example.com/hello) with go1.24.7 \
             on this host\n"
        ),
        "{}",
        r.to_text()
    );
}

// TASK-827. Only a confined build with cgo off gets the line.
#[test]
fn the_text_report_says_that_a_confined_build_had_cgo_off() {
    let confinement = sample_source().confinement;
    for (cgo, confinement, said) in [
        (false, confinement.clone(), true),
        (true, confinement, false),
        (false, None, false),
        (true, None, false),
    ] {
        let mut r = sample_report();
        r.source = Some(crate::fetch::SourceReport {
            cgo: Some(cgo),
            confinement,
            ..sample_source()
        });
        let text = r.to_text();
        let line = " on this host\n  confined build, cgo off\n";
        assert_eq!(text.contains(line), said, "cgo {cgo}: {text}");
        assert_eq!(text.contains("cgo off"), said, "cgo {cgo}: {text}");
    }
}

#[test]
fn the_text_report_names_what_was_downloaded() {
    let mut r = sample_report();
    r.source = Some(crate::fetch::SourceReport {
        ecosystem: crate::fetch::Ecosystem::Github,
        spec: "o/r@v1".into(),
        name: "o/r".into(),
        version: "v1".into(),
        asset: Some("t\n.tgz".into()),
        asset_member: Some("bin/t\x1b[2J".into()),
        digest: Some("sha256:00".into()),
        builder: "none".into(),
        verified: vec!["user-sha256".into()],
        signer: None,
        cgo: None,
        confinement: None,
    });
    let line = "downloaded bin/t\\u{1b}[2J in t\\n.tgz from o/r@v1 (sha256:00)\n";
    assert!(r.to_text().contains(line), "{}", r.to_text());
    r.source.as_mut().unwrap().asset_member = None;
    let line = "downloaded t\\n.tgz from o/r@v1 (sha256:00)\n";
    assert!(r.to_text().contains(line), "{}", r.to_text());
    assert!(!r.to_text().contains("signed by"), "{}", r.to_text());

    let mut signer = crate::fetch::github::Signer {
        identity: "a\nb".into(),
        identity_is_regexp: false,
        issuer: "https://i\x1b[2J".into(),
        github_workflow_repository: None,
    };
    for (identity_is_regexp, by) in [
        (false, "the identity a\\nb"),
        (true, "an identity that matches a\\nb"),
    ] {
        signer.identity_is_regexp = identity_is_regexp;
        r.source.as_mut().unwrap().signer = Some(signer.clone());
        let lines = format!(
            "{line}  signed by {by}\n  issued by https://i\\u{{1b}}[2J\nnote: this proves who \
             signed the release file. It does not prove who built it.\n"
        );
        assert!(r.to_text().contains(&lines), "{}", r.to_text());
    }
    let source = r.source.as_mut().unwrap();
    source.verified.push("github-attestation".into());
    source.signer.as_mut().unwrap().github_workflow_repository = Some("o/r\n".into());
    let lines = "  attested by an identity that matches a\\nb\n  issued by https://i\\u{1b}[2J\n  from a \
                 workflow run of o/r\\n\nnote: this proves which workflow attested the release file. It does not prove that the workflow \
                 built it, that it is from this tag, or that it is safe.\n";
    assert!(r.to_text().contains(lines), "{}", r.to_text());
}

#[test]
fn json_report_has_stable_fields() {
    let json = serde_json::to_value(sample_report()).unwrap();
    assert_eq!(json["tag"], "scratchsmith/app:packed");
    assert_eq!(json["entrypoint"], "/opt/app");
    assert_eq!(json["size"]["total_after"], 123);
    assert_eq!(json["size"]["stripped"], true);
    assert!(json["staged_dir"].is_null());
    assert!(json["warnings"].is_array());
    assert_eq!(json["smoke_ok"], true);
}

#[test]
#[allow(clippy::too_many_lines)] // one report
fn json_report_schema_is_stable() {
    // The `--format json` output is a SemVer-covered contract as of v1.0: CI gates
    // consume these fields. This pins the exact top-level key set and the `size`/`scan`
    // sub-objects, so adding, removing, or renaming a field is a deliberate breaking
    // change caught here — never a silent schema drift for consumers.
    let mut r = sample_report();
    r.scan = Some(ScanSummary::default());
    // A populated entry so the `size.entries[]` sub-schema is pinned too, not just
    // the empty vec — a rename of a SizeEntry field must break this test.
    r.size.entries = vec![crate::stager::SizeEntry {
        path: "/opt/app".into(),
        before: 100,
        after: 50,
    }];
    let json = serde_json::to_value(&r).unwrap();

    assert_eq!(
        sorted_keys(&json),
        [
            "apk_packages",
            "archive",
            "docker_sbom",
            "entrypoint",
            "interpreter",
            "libc",
            "packages",
            "pushed",
            "sbom",
            "scan",
            "signed",
            "size",
            "smoke_ok",
            "source",
            "staged_dir",
            "sysroot",
            "sysroot_image",
            "tag",
            "timings",
            "warnings",
        ]
    );
    // `packages` is null in the sample; its element shape is pinned from the type.
    let package = serde_json::to_value(crate::packages::Package {
        name: "libc6".into(),
        version: "2.41-12".into(),
        arch: "amd64".into(),
        source: "glibc".into(),
        kind: "deb",
        files: vec!["/usr/lib/x86_64-linux-gnu/libc.so.6".into()],
    })
    .unwrap();
    assert_eq!(
        sorted_keys(&package),
        ["arch", "files", "name", "source", "type", "version"]
    );
    // `source` is null in the sample too (a file was packed); a built program's is pinned
    // from the type, with the values a consumer matches on.
    let source = serde_json::to_value(sample_source()).unwrap();
    assert_eq!(
        sorted_keys(&source),
        [
            "asset",
            "asset_member",
            "builder",
            "cgo",
            "confinement",
            "digest",
            "ecosystem",
            "name",
            "signer",
            "spec",
            "verified",
            "version",
        ]
    );
    assert_eq!(source["ecosystem"], "go");
    assert_eq!(source["verified"], serde_json::json!(["go-sumdb"]));
    assert_eq!(source["cgo"], true);
    let confinement = serde_json::json!({"landlock": 4, "extra_read": []});
    assert_eq!(source["confinement"], confinement);
    assert_eq!(
        sorted_keys(&json["timings"]),
        [
            "deliver_ms",
            "fetch_ms",
            "resolve_ms",
            "sbom_ms",
            "scan_ms",
            "sign_ms",
            "smoke_ms",
            "stage_ms",
            "total_ms",
        ]
    );
    assert_eq!(
        sorted_keys(&json["size"]),
        ["entries", "stripped", "total_after", "total_before", "upx"]
    );
    assert_eq!(
        sorted_keys(&json["size"]["entries"][0]),
        ["after", "before", "path"]
    );
    assert_eq!(
        sorted_keys(&json["scan"]),
        [
            "critical",
            "high",
            "low",
            "medium",
            "negligible",
            "total",
            "unknown"
        ]
    );
}

#[test]
fn text_report_renders_the_key_lines() {
    let text = sample_report().to_text();
    assert!(text.contains("warning: NSS module not found"));
    assert!(text.contains("loaded image scratchsmith/app:packed"));
    assert!(text.contains("smoke-run ok"));
    assert!(text.contains("200 -> 123"));
    assert!(text.contains("loader /lib64/ld-linux-x86-64.so.2"));
}

#[test]
fn an_elf_with_no_pt_interp_reports_no_loader() {
    // No PT_INTERP means no loader to name, which is the static-binary case and also a
    // shared object. The JSON says null rather than an empty string, and the text says
    // nothing at all.
    let mut r = sample_report();
    r.interpreter = None;
    assert!(!r.to_text().contains("loader"));
    let json = serde_json::to_value(&r).unwrap();
    assert!(json["interpreter"].is_null());
}

#[test]
fn text_report_escapes_the_loader_path() {
    // PT_INTERP is a raw string out of the packed binary.
    let mut report = sample_report();
    report.interpreter = Some("/lib64/ld.so\nerror: forged\x1b[2J".into());
    let text = report.to_text();
    assert!(!text.contains('\x1b'), "{text:?}");
    assert!(
        text.contains("loader /lib64/ld.so\\nerror: forged\\u{1b}[2J"),
        "{text}"
    );
}

#[test]
fn text_report_renders_a_pushed_reference() {
    let report = PackReport {
        pushed: Some("ghcr.io/you/app:latest".into()),
        ..sample_report()
    };
    assert!(report.to_text().contains("pushed ghcr.io/you/app:latest"));
}

#[test]
fn text_and_json_report_a_signed_digest() {
    let mut report = sample_report();
    report.signed = Some("ghcr.io/you/app@sha256:abc".into());
    assert!(report
        .to_text()
        .contains("signed ghcr.io/you/app@sha256:abc"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["signed"], "ghcr.io/you/app@sha256:abc");
}

#[test]
fn text_and_json_report_vulnerability_counts() {
    let mut report = sample_report();
    report.scan = Some(crate::supplychain::ScanSummary {
        critical: 1,
        high: 2,
        medium: 0,
        low: 3,
        negligible: 0,
        unknown: 1,
        total: 7,
    });
    let text = report.to_text();
    assert!(text.contains("vulnerabilities: 7 total"));
    assert!(text.contains("critical=1, high=2"));
    // The breakdown includes unknown so the parts reconcile with the total (1+2+0+3+0+1 = 7).
    assert!(text.contains("negligible=0, unknown=1"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["scan"]["total"], 7);
    assert_eq!(json["scan"]["critical"], 1);
    assert_eq!(json["scan"]["unknown"], 1);
}

#[test]
fn text_report_renders_a_staged_dir() {
    let report = PackReport {
        staged_dir: Some("/out/rootfs".into()),
        ..sample_report()
    };
    assert!(report.to_text().contains("staged to /out/rootfs"));
}
