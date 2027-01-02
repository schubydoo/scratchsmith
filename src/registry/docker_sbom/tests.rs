use super::*;
use crate::registry::parse_child_manifest;
use serde_json::json;

// What BuildKit 0.35.2 pushed for "FROM scratch" with one file, built with
// --platform linux/arm/v7 --sbom=true --provenance=false.
const IMAGE: &str = r#"{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.oci.image.config.v1+json",
    "digest": "sha256:40aa2359a4b9d24ad5e6f59432616b17b908fd32d8bd3674e3c4904ae3585f10",
    "size": 449
  },
  "layers": [
    {
      "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
      "digest": "sha256:c6bcc782cc586c03f47dc51de0eaeda9620276b79795594dbf9bd91e2b4ca1fb",
      "size": 99
    }
  ]
}"#;
const INDEX: &str = r#"{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:693eba12bb5c667fa459668ad8fa43ed8fd0c4632e6ddf5d9591409b7b95bdb6",
      "size": 475,
      "platform": {
        "architecture": "arm",
        "os": "linux",
        "variant": "v7"
      }
    },
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:4ac6381d4f5d91643a976d9cc9d4caa6475dced5957dd84d11a8c83aee861fb4",
      "size": 831,
      "annotations": {
        "vnd.docker.reference.digest": "sha256:693eba12bb5c667fa459668ad8fa43ed8fd0c4632e6ddf5d9591409b7b95bdb6",
        "vnd.docker.reference.type": "attestation-manifest"
      },
      "platform": {
        "architecture": "unknown",
        "os": "unknown"
      }
    }
  ]
}"#;
const MANIFEST: &str = r#"{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "artifactType": "application/vnd.docker.attestation.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.oci.empty.v1+json",
    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "size": 2,
    "data": "e30="
  },
  "layers": [
    {
      "mediaType": "application/vnd.in-toto+json",
      "digest": "sha256:e3b886fd7c61c676c302c6569785690eab839a1c6fe49832f5e9edab8f9abb61",
      "size": 1049,
      "annotations": {
        "in-toto.io/predicate-type": "https://spdx.dev/Document"
      }
    }
  ],
  "subject": {
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "digest": "sha256:693eba12bb5c667fa459668ad8fa43ed8fd0c4632e6ddf5d9591409b7b95bdb6",
    "size": 475
  }
}"#;
const STATEMENT: &str = r#"{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://spdx.dev/Document","subject":[{"name":"pkg:docker/localhost:32853/tiny@v1?platform=linux%2Farm%2Fv7","digest":{"sha256":"693eba12bb5c667fa459668ad8fa43ed8fd0c4632e6ddf5d9591409b7b95bdb6"}}],"predicate":{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"sbom","documentNamespace":"https://anchore.com/syft/dir/sbom-975560d5-a605-41d9-ab5a-36358220e6dd","creationInfo":{"licenseListVersion":"3.29","creators":["Organization: Anchore, Inc","Tool: syft-v1.57.2","Tool: buildkit-v0.35.2"],"created":"2027-01-02T05:35:48Z"},"packages":[{"name":"sbom","SPDXID":"SPDXRef-DocumentRoot-Directory-sbom","supplier":"NOASSERTION","downloadLocation":"NOASSERTION","filesAnalyzed":false,"licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION","copyrightText":"NOASSERTION","primaryPackagePurpose":"FILE"}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-DocumentRoot-Directory-sbom","relationshipType":"DESCRIBES"}]}}"#;

fn image() -> Descriptor<'static> {
    Descriptor::of(OCI_MANIFEST, IMAGE.as_bytes())
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

fn replaced(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}

#[test]
fn the_sbom_has_the_bytes_of_buildkit() {
    let predicate = STATEMENT.split_once(r#""predicate":"#).unwrap().1;
    let predicate = predicate.strip_suffix('}').unwrap();
    let predicate = reproducible_spdx(predicate.as_bytes()).unwrap();
    // The differences: the name, and the two SPDX fields. The hash is from Python.
    let mut want = STATEMENT.to_owned();
    for (from, to) in [
        ("pkg:docker/localhost:32853/tiny@v1?platform=linux%2Farm%2Fv7", "_"),
        ("2027-01-02T05:35:48Z", "1970-01-01T00:00:00Z"),
        (
            "https://anchore.com/syft/dir/sbom-975560d5-a605-41d9-ab5a-36358220e6dd",
            "https://github.com/schubydoo/scratchsmith/spdx/9cfbec3aa5041f2486f92d7684a3d1723de6b323c22e99dd344b5a69137a3bb0",
        ),
    ] {
        want = replaced(&want, from, to);
    }
    assert_eq!(text(statement(&predicate, &image()).unwrap()), want);

    let manifest = attestation_manifest(STATEMENT.as_bytes(), &image()).unwrap();
    assert_eq!(text(manifest), MANIFEST);

    let platform = "linux/arm/v7".parse().unwrap();
    let index = index(&image(), &platform, MANIFEST.as_bytes()).unwrap();
    // The one difference: the mark.
    let marked = "\n  ],\n  \"annotations\": {\n    \"io.github.schubydoo.scratchsmith.docker-sbom\": \"1\"\n  }\n}";
    assert_eq!(text(index), replaced(INDEX, "\n  ]\n}", marked));
}

fn spdx(created: &str, uuid: &str, package: &str) -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "documentNamespace": format!("https://anchore.com/syft/dir/app-{uuid}"),
        "creationInfo": { "creators": ["Tool: syft-1.51.0"], "created": created },
        "packages": [{ "name": package, "filesAnalyzed": false, "x": [1, -2, 0.5, null] }],
    })
}

fn pushed(sbom: &Value) -> Vec<u8> {
    let sbom = reproducible_spdx(sbom.to_string().as_bytes()).unwrap();
    statement(&sbom, &image()).unwrap()
}

#[test]
fn two_runs_of_syft_give_the_same_bytes() {
    let first = pushed(&spdx("2027-01-01T10:00:00Z", "1111", "libc6"));
    let second = pushed(&spdx("2027-01-02T11:22:33Z", "2222", "libc6"));
    assert_eq!(text(first.clone()), text(second));
    let namespace = |statement: &[u8]| {
        let statement: Value = serde_json::from_slice(statement).unwrap();
        statement["predicate"]["documentNamespace"].clone()
    };
    let other = pushed(&spdx("2027-01-01T10:00:00Z", "1111", "libc7"));
    assert_ne!(namespace(&first), namespace(&other));
}

#[test]
fn a_hostile_package_name_stays_one_string() {
    let name = "a\"},\n\r{\"b\\ <&> \u{2028}\u{2029}\u{1b} é";
    let sbom = spdx("2027-01-01T10:00:00Z", "1111", name);
    let bytes = text(pushed(&sbom));
    let statement: Value = serde_json::from_str(&bytes).unwrap();
    assert_eq!(statement["predicate"]["packages"], sbom["packages"]);
    // Go writes these as escapes.
    assert!(
        !bytes.contains(['\n', '<', '&', '>', '\u{2028}', '\u{2029}']),
        "{bytes}"
    );
    assert!(
        bytes.contains(r"\u003c\u0026\u003e \u2028\u2029\u001b é"),
        "{bytes}"
    );
}

#[test]
fn an_sbom_without_the_two_fields_is_an_error() {
    let whole = spdx("2027-01-01T10:00:00Z", "1111", "libc6");
    for (field, want) in [
        ("creationInfo", "creationInfo.created"),
        ("documentNamespace", "documentNamespace"),
    ] {
        for odd in [None, Some(json!("text"))] {
            let mut sbom = whole.clone();
            match odd {
                // A namespace of text is the right one.
                Some(_) if field == "documentNamespace" => continue,
                Some(odd) => sbom[field] = odd,
                None => drop(sbom.as_object_mut().unwrap().remove(field)),
            }
            let err = reproducible_spdx(sbom.to_string().as_bytes())
                .err()
                .unwrap();
            assert_eq!(
                err.to_string(),
                format!("the SPDX document of syft has no {want}")
            );
        }
    }
    assert!(reproducible_spdx(b"{} x").is_err());
}

const IMAGE_DIGEST: &str =
    "sha256:693eba12bb5c667fa459668ad8fa43ed8fd0c4632e6ddf5d9591409b7b95bdb6";
const MANIFEST_DIGEST: &str =
    "sha256:4ac6381d4f5d91643a976d9cc9d4caa6475dced5957dd84d11a8c83aee861fb4";

#[test]
fn an_index_of_one_image_and_its_attestation_is_read() {
    let want = |media_type| OneImage {
        media_type,
        image: IMAGE_DIGEST.into(),
        attestations: vec![Attestation {
            media_type: OCI_MANIFEST,
            digest: MANIFEST_DIGEST.into(),
            size: 831,
        }],
        marked: false,
    };
    assert_eq!(one_image_index(INDEX.as_bytes()), Some(want(OCI_INDEX)));
    // The order in the index does not matter, nor does the image's type.
    let mut index: Value = serde_json::from_str(INDEX).unwrap();
    index["mediaType"] = DOCKER_INDEX.into();
    index["manifests"][0]["mediaType"] = DOCKER_MANIFEST.into();
    index["manifests"].as_array_mut().unwrap().reverse();
    assert_eq!(
        one_image_index(index.to_string().as_bytes()),
        Some(want(DOCKER_INDEX))
    );
}

#[test]
fn only_the_mark_of_this_option_counts() {
    let platform = "linux/arm/v7".parse().unwrap();
    let ours = index(&image(), &platform, MANIFEST.as_bytes()).unwrap();
    assert!(one_image_index(&ours).unwrap().marked);
    let ours: Value = serde_json::from_slice(&ours).unwrap();
    let marked = |annotations: Value| {
        let mut index = ours.clone();
        index["annotations"] = annotations;
        one_image_index(index.to_string().as_bytes())
            .unwrap()
            .marked
    };
    assert!(marked(json!({ MARK: "1", "other": "x" })));
    // Go merges the two objects, and serde_json takes one of them.
    for key in ["Annotations", "annotations"] {
        let end = format!(",\"{key}\":{{}}}}");
        let raw = ours.to_string();
        let raw = raw.strip_suffix('}').unwrap().to_owned() + &end;
        assert!(serde_json::from_str::<Value>(&raw).is_ok(), "{raw}");
        assert_eq!(one_image_index(raw.as_bytes()), None, "{key}");
    }
    for odd in [json!({ MARK: "2" }), json!({ MARK: 1 }), json!([MARK, "1"])] {
        assert!(!marked(odd.clone()), "{odd}");
    }
    // On an entry, it is no mark of the index.
    let mut index: Value = serde_json::from_str(INDEX).unwrap();
    index["manifests"][0]["annotations"] = json!({ MARK: "1" });
    let read = one_image_index(index.to_string().as_bytes()).unwrap();
    assert!(!read.marked);
}

#[test]
fn any_other_index_is_refused_in_the_same_words_as_before() {
    let index: Value = serde_json::from_str(INDEX).unwrap();
    let refused = |what: &str, index: &Value| {
        let raw = index.to_string().into_bytes();
        assert_eq!(one_image_index(&raw), None, "{what}");
        let err = parse_child_manifest(&raw, "src").unwrap_err().to_string();
        assert!(
            err.contains("source src is itself a multi-arch index ("),
            "{what}: {err}"
        );
    };
    let other = format!("sha256:{}", "a".repeat(64));
    let entry = |i: usize| index["manifests"][i].clone();

    // Another set of entries.
    let mut second = entry(0);
    second["digest"] = other.clone().into();
    let mut artifact = second.clone();
    artifact.as_object_mut().unwrap().remove("platform");
    artifact["artifactType"] = "application/vnd.dev.sigstore.bundle.v0.3+json".into();
    for (what, manifests) in [
        ("no entry", json!([])),
        ("no attestation", json!([entry(0)])),
        ("no image", json!([entry(1)])),
        ("two images", json!([entry(0), second, entry(1)])),
        ("one image twice", json!([entry(0), entry(0), entry(1)])),
        (
            "an artifact beside them",
            json!([entry(0), entry(1), artifact]),
        ),
        ("an artifact as the image", json!([artifact, entry(1)])),
        (
            "one attestation twice",
            json!([entry(0), entry(1), entry(1)]),
        ),
        ("odd entries", json!([entry(0), entry(1), 1])),
        ("an object", json!({"a": entry(0), "b": entry(1)})),
    ] {
        let mut index = index.clone();
        index["manifests"] = manifests;
        refused(what, &index);
    }

    // One odd field.
    let digest_of = "/manifests/1/annotations/vnd.docker.reference.digest";
    for (at, value) in [
        (
            "/mediaType",
            json!("application/vnd.oci.image.index.v2+json"),
        ),
        ("/manifests/0/mediaType", json!(OCI_INDEX)),
        ("/manifests/0/digest", json!("sha256:abc")),
        ("/manifests/0/platform", json!(null)),
        ("/manifests/0/platform/os", json!("unknown")),
        ("/manifests/0/platform/architecture", json!("unknown")),
        ("/manifests/1/mediaType", json!(OCI_INDEX)),
        (
            "/manifests/1/mediaType",
            json!("application/vnd.in-toto+json"),
        ),
        ("/manifests/1/digest", json!(IMAGE_DIGEST)),
        ("/manifests/1/digest", json!(MANIFEST_DIGEST.to_uppercase())),
        (
            "/manifests/1/digest",
            json!(format!("{MANIFEST_DIGEST}/../x")),
        ),
        (
            "/manifests/1/digest",
            json!(format!("sha512:{}", "a".repeat(128))),
        ),
        ("/manifests/1/size", json!(-1)),
        ("/manifests/1/size", json!("831")),
        ("/manifests/1/size", json!(MAX_JSON_BYTES + 1)),
        (
            "/manifests/1/platform",
            json!({"os": "linux", "architecture": "amd64"}),
        ),
        ("/manifests/1/platform/os", json!("linux")),
        (
            "/manifests/1/annotations/vnd.docker.reference.type",
            json!("other"),
        ),
        (digest_of, json!(other)),
        (digest_of, json!(null)),
    ] {
        let mut index = index.clone();
        *index.pointer_mut(at).unwrap() = value.clone();
        refused(&format!("{at} = {value}"), &index);
    }
}

// Docker takes a key in any case, and the last of a repeated one, so it could run another image than the
// one that `index` lists.
#[test]
fn an_index_that_go_reads_another_way_is_refused() {
    let other = format!("sha256:{}", "a".repeat(64));
    let digest = format!(r#""digest": "{IMAGE_DIGEST}""#);
    let image = r#""size": 475"#;
    let unknown = r#""os": "unknown""#;
    for (at, more) in [
        ("\"manifests\": [", r#""Manifests": [], "#),
        ("\"manifests\": [", r#""manifests": [], "#),
        ("\"manifests\": [", r#""manifest\u017f": [], "#),
        ("\"schemaVersion\": 2", r#""MediaType": "x", "#),
        (&digest, &format!(r#""Digest": "{other}", "#)),
        (&digest, &format!(r#""digest": "{other}", "#)),
        (image, r#""Size": 1, "#),
        (image, r#""\u017fize": 1, "#),
        (image, r#""size": 1, "#),
        (image, r#""MediaType": "x", "#),
        (image, r#""Platform": {}, "#),
        (image, r#""Annotations": {}, "#),
        (r#""size": 831"#, r#""Size": 1, "#),
        (unknown, r#""OS": "linux", "#),
        (unknown, r#""Architecture": "amd64", "#),
    ] {
        let raw = replaced(INDEX, at, &format!("{more}{at}"));
        assert!(serde_json::from_str::<Value>(&raw).is_ok(), "{raw}");
        assert_eq!(one_image_index(raw.as_bytes()), None, "{more}");
    }
    // The names of annotations are exact for Docker too, and nobody reads `urls`.
    for (at, more) in [
        (
            r#""vnd.docker.reference.type""#,
            r#""VND.docker.reference.type": "x", "#,
        ),
        (image, r#""urls": [], "URLs": [], "#),
    ] {
        let raw = replaced(INDEX, at, &format!("{more}{at}"));
        assert!(one_image_index(raw.as_bytes()).is_some(), "{more}");
    }
}

#[test]
fn the_limits_of_an_index_hold_at_their_edge() {
    assert_eq!((MAX_INDEX_BYTES, MAX_ATTESTATIONS), (65_536, 16));
    let mut index: Value = serde_json::from_str(INDEX).unwrap();
    let mut one = index["manifests"][1].clone();
    one["size"] = MAX_JSON_BYTES.into();
    let manifests = index["manifests"].as_array_mut().unwrap();
    manifests.truncate(1);
    for i in 0..MAX_ATTESTATIONS {
        one["digest"] = format!("sha256:{i:064x}").into();
        manifests.push(one.clone());
    }
    let read = one_image_index(index.to_string().as_bytes()).unwrap();
    let digests = read.attestations.iter().map(|a| a.digest.clone());
    let want = (0..MAX_ATTESTATIONS).map(|i| format!("sha256:{i:064x}"));
    assert!(digests.eq(want), "{read:?}");

    let padded = |len: usize| {
        let mut raw = INDEX.to_owned();
        raw.push_str(&" ".repeat(len - raw.len()));
        one_image_index(raw.as_bytes())
    };
    assert!(padded(MAX_INDEX_BYTES).is_some());
    assert!(padded(MAX_INDEX_BYTES + 1).is_none());

    one["digest"] = format!("sha256:{}", "a".repeat(64)).into();
    index["manifests"].as_array_mut().unwrap().push(one);
    assert_eq!(one_image_index(index.to_string().as_bytes()), None);
}
