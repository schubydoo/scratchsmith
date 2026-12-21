use super::*;
use crate::image::hex;
use crate::unpack::fixtures::{archive_of, tar_of};
use crate::unpack::run;
use sha2::{Digest, Sha256};

// TASK-427: a key letter outside ASCII matches no ASCII letter, even where its low byte is
// one (U+0161 is 0x61, `a`). Only the two Unicode folds Go reads match.
#[test]
fn go_fold_eq_matches_no_other_letter_outside_ascii() {
    assert!(!go_fold_eq("l\u{161}yers", "layers"));
    assert!(!go_fold_eq("\u{14B}", "K"));
    assert!(go_fold_eq("\u{212A}", "K"));
}

// TASK-427: a value of a type JSON has no form for says that JSON was expected.
#[test]
fn raw_json_expects_json() {
    use serde::Deserialize;
    let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
    let err = RawJson::deserialize(bytes).err().unwrap();
    assert!(err.to_string().ends_with("expected JSON"), "{err}");
}

// TASK-325 (F41): Go-based tools match keys in any case and keep the last repeat.
#[test]
fn json_keys_that_go_reads_another_way_are_refused() {
    for (doc, json) in [
        (Doc::Manifest, r#"{"layers":[],"Layers":[]}"#),
        (Doc::Manifest, r#"{"LAYERS":[]}"#),
        (Doc::Manifest, r#"{"layerſ":[]}"#),
        (
            Doc::Manifest,
            r#"{"manifests":[{"digest":"a","Digest":"b"}]}"#,
        ),
        (
            Doc::Manifest,
            r#"{"manifests":[{"digest":"a","digest":"b"}]}"#,
        ),
        (
            Doc::Manifest,
            r#"{"config":{"mediaType":"a","MediaType":"b"}}"#,
        ),
        (
            Doc::Manifest,
            r#"{"manifests":[{"platform":{"os":"linux","OS":"windows"}}]}"#,
        ),
        (
            Doc::Config,
            r#"{"architecture":"amd64","Architecture":"arm64"}"#,
        ),
        (Doc::DockerManifest, r#"[{"Config":"a","config":"b"}]"#),
    ] {
        let err = checked_json(json.as_bytes(), doc).unwrap_err();
        assert!(err.to_string().contains("the key"), "{json}: {err}");
    }
    // Keys unpack never reads may be anything: a label, or an annotation.
    for (doc, json) in [
        (
            Doc::Config,
            r#"{"os":"linux","config":{"Labels":{"OS":"x","os":"y"}}}"#,
        ),
        (
            Doc::Manifest,
            r#"{"annotations":{"Layers":"x"},"layers":[]}"#,
        ),
        (
            Doc::DockerManifest,
            r#"[{"Config":"a","Layers":[],"RepoTags":["x"]}]"#,
        ),
    ] {
        checked_json(json.as_bytes(), doc).unwrap();
    }
}

#[test]
fn go_fold_eq_matches_go_bytes_equal_fold() {
    assert!(go_fold_eq("LaYeRs", "layers"));
    assert!(go_fold_eq("layer\u{17F}", "layers"));
    assert!(go_fold_eq("\u{212A}", "k"));
    assert!(!go_fold_eq("layer", "layers"));
    assert!(!go_fold_eq("layersx", "layers"));
    assert!(!go_fold_eq("lay\u{e9}rs", "layers"));
}

#[test]
fn a_manifest_key_in_another_case_refuses_the_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let shown_layer = tar_of(&[("shown", b"x")]);
    let hidden_layer = tar_of(&[("hidden", b"x")]);
    let descriptor = |blob: &[u8]| {
        serde_json::json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": format!("sha256:{}", hex(Sha256::digest(blob))),
        })
    };
    let manifest = serde_json::json!({
        "layers": [descriptor(&shown_layer)],
        "Layers": [descriptor(&hidden_layer)],
    });
    let archive = archive_of(tmp.path(), &manifest, &[&shown_layer, &hidden_layer]);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("read as `layers`"), "{err:#}");
}
