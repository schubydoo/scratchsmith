#![no_main]
//! Fuzz the registry response parsers: `registry::parse_child_manifest`,
//! `registry::parse_child_config`, `registry::manifest_kind` and `registry::select_token`. A
//! registry and a token host can serve arbitrary bytes, so these JSON parses sit on the
//! untrusted-input boundary. The first three must give what a parse of the whole JSON gives
//! (`registry_oracle`). An error of `select_token` must quote no token.
//!
//! The input is also an image manifest, an image config and a `docker save` manifest.json for
//! `unpack::checked_json`, which must read and refuse what a parse that keeps the whole JSON does
//! (`image_json_oracle`).
//!
//! The input is also the output of `cosign verify`, which lists attestations from the registry
//! (`supplychain::require_signature`). Only an image signature may pass.
//!
//! It is also the output of `cosign verify-attestation`, and the statement, the predicate and the source
//! in one line of it (`provenance::read`). A record of another kind may give no claim.
//!
//! It is also the source of `index` (`registry::one_image_index`). What goes into the new index must be
//! well-formed, and must be all that the source lists.
//!
//! It is also the image index and the manifest that `--sysroot-image` pulls (`registry::image_for`,
//! `registry::image_blobs`). The digest of a blob goes into a URL and into the path of a file.

use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use scratchsmith::display::breaks_a_line;
use scratchsmith::provenance::{read, MAX_CLAIMS};
use scratchsmith::registry::{
    image_blobs, image_for, one_image_index, parse_child_manifest, select_token,
};
use scratchsmith::supplychain::require_signature;

#[path = "../../tests/common/registry_oracle.rs"]
mod registry_oracle;

#[path = "../../tests/common/image_json_oracle.rs"]
mod image_json_oracle;

const TOKEN: &str = "S3cr3tS3cr3t";
const SIGNATURES: [&str; 2] = [
    "https://sigstore.dev/cosign/sign/v1",
    "cosign container image signature",
];

// `Value` refuses some JSON in a field that scratchsmith skips, such as `1e999`. That is not judged.
fn lists_a_signature(json: &[u8]) -> bool {
    let Ok(list) = serde_json::from_slice::<serde_json::Value>(json) else {
        return true;
    };
    let mut entries = list.as_array().into_iter().flatten();
    entries.any(|e| {
        // serde reads a struct from a list too.
        let critical = e.get("critical").or(e.get(0));
        let kind = critical.and_then(|c| c.get("type").or(c.get(0))?.as_str());
        kind.is_some_and(|kind| SIGNATURES.contains(&kind))
    })
}

fn well_formed(digest: &str) {
    let hex = digest.strip_prefix("sha256:").expect("a sha256 digest");
    let lower = |b| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    assert!(hex.len() == 64 && hex.bytes().all(lower), "{digest}");
}

fn check_one_image(data: &[u8]) -> bool {
    let Some(index) = one_image_index(data) else {
        return false;
    };
    well_formed(&index.image);
    let source: serde_json::Value = serde_json::from_slice(data).expect("JSON");
    let listed = source["manifests"].as_array().expect("a list");
    assert_eq!(listed.len(), 1 + index.attestations.len());
    assert!((1..=16).contains(&index.attestations.len()));
    // Docker must read the same. `checked_json` does not look at a size, nor at annotations of an index.
    assert!(image_json_oracle::compare(data)[0]);
    let named = |object: &serde_json::Value, field: &str| {
        let keys = object.as_object().expect("an object").keys();
        let fold = |key: &&String| key.replace('\u{17f}', "s").eq_ignore_ascii_case(field);
        keys.filter(fold).cloned().collect::<Vec<_>>()
    };
    for entry in listed {
        assert_eq!(named(entry, "size"), ["size"], "{entry}");
    }
    assert!(named(&source, "annotations")
        .iter()
        .all(|key| key == "annotations"));
    for attestation in &index.attestations {
        well_formed(&attestation.digest);
        assert!(attestation.size <= 4 << 20, "{}", attestation.size);
        let entry = listed.iter().find(|e| e["digest"] == *attestation.digest);
        let entry = entry.expect("an entry of the source");
        assert_eq!(
            entry["annotations"]["vnd.docker.reference.digest"],
            *index.image
        );
        assert_eq!(entry["platform"]["os"], "unknown");
    }
    let mark = &source["annotations"]["io.github.schubydoo.scratchsmith.docker-sbom"];
    assert_eq!(index.marked, mark == "1");
    assert!(parse_child_manifest(data, "src").is_err());
    true
}

fn check_pull(data: &[u8]) {
    for platform in ["linux/amd64", "linux/arm64"] {
        let platform = platform.parse().expect("a platform");
        match image_for(data, &platform) {
            Ok(blob) => {
                well_formed(&blob.digest());
                assert!(blob.size <= 4 << 20, "{}", blob.size);
            }
            Err(e) => assert!(!format!("{e:#}").contains(breaks_a_line), "{e:?}"),
        }
    }
    match image_blobs(data) {
        Ok((layers, config)) => {
            layers
                .iter()
                .chain([&config])
                .for_each(|blob| well_formed(&blob.digest()));
            assert!(layers.len() <= 500, "{}", layers.len());
            let total: u64 = layers.iter().map(|layer| layer.size).sum();
            assert!(total <= 16 << 30, "{total}");
            assert!(config.size <= 4 << 20, "{}", config.size);
        }
        Err(e) => assert!(!format!("{e:#}").contains(breaks_a_line), "{e:?}"),
    }
}

// A record of `pack go`, in which the input takes the place of the source. The seed in
// `.clusterfuzzlite/build.sh` is one of `pack github`.
fn record(source: &str) -> String {
    let page = "https://schubydoo.github.io/scratchsmith/latest/provenance/";
    format!(
        r#"{{"buildDefinition":{{"buildType":"{page}#go-v1","externalParameters":{{"source":{source}}},"resolvedDependencies":[{{"name":"source","digest":{{"dirHash1":"{}"}}}}]}},"runDetails":{{"builder":{{"id":"{page}#local-v1"}}}}}}"#,
        "0".repeat(64)
    )
}

fn attested(predicate: &str) -> Vec<u8> {
    let kind = "https://slsa.dev/provenance/v1";
    envelope(format!(r#"{{"predicateType":"{kind}","predicate":{predicate}}}"#).as_bytes())
}

fn envelope(statement: &[u8]) -> Vec<u8> {
    let payload = base64::engine::general_purpose::STANDARD.encode(statement);
    format!(r#"{{"payload":"{payload}"}}"#).into_bytes()
}

// The number of claims in the output.
fn check_records(output: &[u8]) -> usize {
    let records = match read(output) {
        Ok(records) => records,
        Err(e) => {
            assert!(!format!("{e:#}").contains(breaks_a_line), "{e:?}");
            return 0;
        }
    };
    assert!(records.claims.len() <= MAX_CLAIMS);
    for claim in &records.claims {
        let digest = claim.digest.as_deref();
        match claim.build_type.rsplit_once('#') {
            Some((_, "go-v1")) => {
                let hash = |d: &str| d.len() == 47 && d.starts_with("h1:") && d.ends_with('=');
                assert!(digest.is_none_or(hash), "{digest:?}");
            }
            Some((_, "github-v1")) => well_formed(digest.expect("a digest")),
            _ => panic!("a record of another kind: {claim:?}"),
        }
    }
    records.claims.len()
}

// Without this, a `checked_json` that refuses each text, and an oracle that does too, would pass.
fn before_the_first_run() {
    let (image, attestation) = ("0".repeat(64), "1".repeat(64));
    let media_type = r#""mediaType":"application/vnd.oci.image"#;
    let index = format!(
        r#"{{{media_type}.index.v1+json","manifests":[{{{media_type}.manifest.v1+json","digest":"sha256:{image}","size":1,"platform":{{"architecture":"amd64","os":"linux"}}}},{{{media_type}.manifest.v1+json","digest":"sha256:{attestation}","size":1,"annotations":{{"vnd.docker.reference.digest":"sha256:{image}","vnd.docker.reference.type":"attestation-manifest"}},"platform":{{"architecture":"unknown","os":"unknown"}}}}]}}"#
    );
    assert!(check_one_image(index.as_bytes()), "{index}");
    assert_eq!(check_records(&attested(&record("\"a@v1\""))), 1);
    let descriptor = r#"{"digest":"a","size":7,"platform":{"os":"b"},"annotations":{"io.containerd.image.name":1,"io.containerd.image.name":2}}"#;
    for (json, taken) in [
        (
            format!(r#"{{"layers":[{descriptor}],"config":{descriptor}}}"#),
            [true; 3],
        ),
        (
            r#"{"os":"a","rootfs":{"diff_ids":["b",[1]]}}"#.into(),
            [true; 3],
        ),
        (
            r#"[{"Config":"a","Layers":["b"],"x":{"y":1,"y":2}}]"#.into(),
            [true; 3],
        ),
        (
            r#"{"rootfs":{"diff_ids":[],"Diff_IDs":[]}}"#.into(),
            [true, false, true],
        ),
        (
            r#"{"manifests":[{"platform":{"oſ":1}}]}"#.into(),
            [false, true, true],
        ),
        (r#"[{"Layers":[],"Layers":[]}]"#.into(), [true, true, false]),
        // Two refusals, of which the one of the outer object counts.
        (
            r#"{"config":{"digest":1,"digest":2},"config":3}"#.into(),
            [false, false, true],
        ),
        (r#"{"OS":1e999}"#.into(), [false; 3]),
    ] {
        assert_eq!(image_json_oracle::compare(json.as_bytes()), taken, "{json}");
    }
}

fuzz_target!(init: before_the_first_run(), |data: &[u8]| {
    registry_oracle::compare(data);
    image_json_oracle::compare(data);
    check_one_image(data);
    check_pull(data);

    let text = String::from_utf8_lossy(data);
    check_records(data);
    check_records(&envelope(data));
    check_records(&attested(&text));
    check_records(&attested(&record(&text)));
    for body in [
        data.to_vec(),
        text.to_string().into_bytes(),
        format!(r#"{{"token":["{TOKEN}"]}}"#).into_bytes(),
        format!(r#"{{"token":{text},"access_token":"{TOKEN}"}}"#).into_bytes(),
        format!(r#"{{"access_token":{{"{TOKEN}":{text}}}}}"#).into_bytes(),
        format!(r#""{text}{TOKEN}""#).into_bytes(),
    ] {
        if let Err(e) = select_token(&body, "fuzz") {
            let e = format!("{e:#}");
            assert!(!e.contains(TOKEN), "{e}");
            assert!(!e.contains(breaks_a_line), "{e:?}");
        }
    }

    match require_signature(data) {
        Ok(()) => assert!(lists_a_signature(data)),
        Err(e) => {
            let e = e.to_string();
            assert!(!e.contains(breaks_a_line), "{e:?}");
            // It quotes at most 200 characters, each as an escape such as `\u{10ffff}`.
            assert!(e.len() < 2500, "{}", e.len());
        }
    }
});
