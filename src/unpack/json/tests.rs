use super::*;
use crate::unpack::fixtures::{archive_of, layer_descriptor, tar_of, TAR};
use crate::unpack::run;
use anyhow::bail;
use serde_json::json;
use std::fmt::Write as _;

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
fn a_value_of_no_json_type_says_what_was_expected() {
    let bytes = || serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
    let err = Reader(None).deserialize(bytes()).err().unwrap();
    assert!(err.to_string().ends_with("expected JSON"), "{err}");
    let err = Key::deserialize(bytes()).err().unwrap();
    assert!(err.to_string().ends_with("expected a string key"), "{err}");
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
        (Doc::Config, r#"{"RootFS":{"diff_ids":[]}}"#),
        (Doc::Config, r#"{"rootfs":{"Diff_IDs":[]}}"#),
        (Doc::Config, r#"{"rootfs":{"diff_ids":[],"diff_ids":[]}}"#),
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
    let descriptor = |blob: &[u8]| layer_descriptor(TAR, blob);
    let manifest = serde_json::json!({
        "layers": [descriptor(&shown_layer)],
        "Layers": [descriptor(&hidden_layer)],
    });
    let archive = archive_of(tmp.path(), &manifest, &[&shown_layer, &hidden_layer]);
    let err = run(&archive, &tmp.path().join("out")).unwrap_err();
    assert!(format!("{err:#}").contains("read as `layers`"), "{err:#}");
}

// TASK-1139: what nobody reads is not kept. A 4 MiB file of tiny objects took over 500 MiB of memory.
#[test]
fn only_what_unpack_reads_is_kept() {
    let tiny = vec![json!({}); 3];
    let config = json!({
        "os": "linux",
        "config": { "Labels": tiny },
        "history": tiny,
        "rootfs": { "type": "layers", "diff_ids": ["a", tiny] },
    });
    let kept = json!({ "os": "linux", "rootfs": { "diff_ids": ["a", []] } });
    assert_eq!(
        checked_json(config.to_string().as_bytes(), Doc::Config).unwrap(),
        kept
    );

    let descriptor = |more: &[(&str, Value)]| {
        let mut d = json!({
            "digest": "d",
            "size": 7,
            "platform": { "os": "linux" },
            "annotations": { "io.containerd.image.name": "app" },
        });
        for (key, value) in more {
            d[*key] = value.clone();
        }
        d
    };
    let unread = descriptor(&[("urls", json!(tiny)), ("data", json!("x"))]);
    let manifest = json!({ "schemaVersion": 2, "layers": [unread], "annotations": { "a": tiny } });
    assert_eq!(
        checked_json(manifest.to_string().as_bytes(), Doc::Manifest).unwrap(),
        json!({ "layers": [descriptor(&[])] })
    );

    let items = json!([{ "Config": "c", "RepoTags": tiny, "Layers": ["l"] }]);
    assert_eq!(
        checked_json(items.to_string().as_bytes(), Doc::DockerManifest).unwrap(),
        json!([{ "Config": "c", "Layers": ["l"] }])
    );
}

// TASK-1139: the same values and the same refusals, word for word, as a parse of the whole file.
#[test]
fn a_parse_of_the_whole_file_reads_and_refuses_the_same() {
    // Each can break the text at any place.
    const BREAKS: &[u8] = b"{}[],:\"0e\\\xff";
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut read, mut refused, mut no_json) = (0, 0, 0);
    let mut check = |text: &[u8], doc: Doc| {
        let shown = String::from_utf8_lossy(text);
        match (checked_whole(text, doc), checked_json(text, doc)) {
            (Ok(whole), Ok(kept)) => {
                assert_eq!(
                    what_is_read(&whole, doc),
                    what_is_read(&kept, doc),
                    "{shown}"
                );
                read += 1;
            }
            (Err(whole), Err(kept)) => {
                assert_eq!(format!("{whole:#}"), format!("{kept:#}"), "{shown}");
                if whole.is::<serde_json::Error>() {
                    no_json += 1;
                } else {
                    refused += 1;
                }
            }
            (whole, kept) => panic!("{shown}: whole {whole:?}, kept {kept:?}"),
        }
    };
    for doc in [Doc::Manifest, Doc::Config, Doc::DockerManifest] {
        for text in [
            // A refusal before the place where the text stops being JSON, and data after its end.
            r#"{"os":1,"os":2,"config":{"digest":1,"digest":2},"#,
            r#"[{"Config":1,"Config":2}] x"#,
            // A refusal of an outer object that comes after that of an inner one.
            r#"{"rootfs":{"diff_ids":1,"diff_ids":2},"layers":[{"digest":1,"Digest":2}],"OS":1,"LAYERS":2}"#,
            r#"{"config":{"platform":{"OS":1},"DIGEST":2}}"#,
            // Values that `IgnoredAny` accepts and a `Value` does not.
            r#"{"x":1e999}"#,
            r#"{"x":"\ud800"}"#,
            "",
        ] {
            check(text.as_bytes(), doc);
        }
        let deep = "[".repeat(200);
        check(format!("{{\"x\":{deep}").as_bytes(), doc);
        for _ in 0..20_000 {
            let mut text = String::new();
            random.document(doc, &mut text);
            let mut text = text.into_bytes();
            if random.below(8) == 0 {
                let at = random.below(text.len());
                let with = BREAKS[random.below(BREAKS.len())];
                match random.below(3) {
                    0 => text.truncate(at),
                    1 => text[at] = with,
                    _ => text.insert(at, with),
                }
            }
            check(&text, doc);
        }
    }
    // Each kind of result came up often enough to compare.
    assert!(read > 10_000, "{read}");
    assert!(refused > 5_000, "{refused}");
    assert!(no_json > 2_000, "{no_json}");
}

// Xorshift, so each run makes the same documents.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap() % n
    }

    fn document(&mut self, doc: Doc, out: &mut String) {
        match doc {
            Doc::DockerManifest => self.list(out, |random, out| {
                random.object(out, DOCKER_ITEM_KEYS, 0);
            }),
            Doc::Manifest => self.object(out, MANIFEST_KEYS, 0),
            Doc::Config => self.object(out, CONFIG_KEYS, 0),
            Doc::Provenance => unreachable!("`provenance` has its own tests"),
        }
    }

    fn list(&mut self, out: &mut String, item: impl Fn(&mut Self, &mut String)) {
        out.push('[');
        for i in 0..self.below(4) {
            if i > 0 {
                out.push(',');
            }
            item(self, out);
        }
        out.push(']');
    }

    // An object that mostly holds keys of `known`, at times in another case, escaped or twice.
    fn object(&mut self, out: &mut String, known: &[&str], depth: usize) {
        out.push('{');
        for i in 0..self.below(5) {
            if i > 0 {
                out.push(',');
            }
            let key = match self.below(8) {
                0 => ["x", "", "size", "urls", "ſ"][self.below(5)],
                _ => known[self.below(known.len())],
            };
            let written = match self.below(30) {
                0 => key.to_uppercase(),
                1 => key.replacen('s', "ſ", 1),
                2 => key.replacen('o', "\\u006f", 1),
                _ => key.to_owned(),
            };
            write!(out, "\"{written}\":").unwrap();
            self.value(out, key, depth + 1);
        }
        out.push('}');
    }

    // A value for `key`: most often of the type that image tools write there.
    fn value(&mut self, out: &mut String, key: &str, depth: usize) {
        const NAMES: &[&str] = &[
            "io.containerd.image.name",
            "org.opencontainers.image.ref.name",
        ];
        const ANY: &[&str] = &[
            "null",
            "true",
            "-1",
            "7",
            "1.5",
            "[]",
            "{}",
            r#"[{"a":[1]}]"#,
            r#""\n""#,
        ];
        if depth > 6 || self.below(6) == 0 {
            out.push_str(ANY[self.below(ANY.len())]);
            return;
        }
        match key {
            "manifests" | "layers" => self.list(out, |random, out| {
                random.object(out, DESCRIPTOR_KEYS, depth);
            }),
            "config" | "x" => self.object(out, DESCRIPTOR_KEYS, depth),
            "platform" => self.object(out, PLATFORM_KEYS, depth),
            "annotations" => self.object(out, NAMES, depth),
            "rootfs" => self.object(out, ROOTFS_KEYS, depth),
            "diff_ids" | "Layers" => self.list(out, |random, out| random.value(out, "", depth)),
            "size" => out.push_str(&self.below(1000).to_string()),
            _ => write!(out, "\"{}\"", self.below(1000)).unwrap(),
        }
    }
}

// Everything that `unpack` and `registry/pull.rs` ask of a document, read as they read it.
fn what_is_read(value: &Value, doc: Doc) -> Value {
    let descriptor = |d: &Value| {
        json!([
            d["digest"].as_str(),
            d["mediaType"].as_str(),
            d["size"].as_u64(),
            d["platform"].is_object(),
            d["platform"]["os"].as_str(),
            d["platform"]["architecture"].as_str(),
            d["platform"]["variant"].as_str(),
            d["annotations"]["io.containerd.image.name"].as_str(),
            d["annotations"]["org.opencontainers.image.ref.name"].as_str(),
        ])
    };
    let list = |value: &Value, item: &dyn Fn(&Value) -> Value| {
        let items = value.as_array();
        items.map(|items| items.iter().map(item).collect::<Vec<_>>())
    };
    let text = |value: &Value| json!(value.as_str());
    match doc {
        Doc::Manifest => json!([
            value.get("manifests").is_some(),
            list(&value["manifests"], &descriptor),
            list(&value["layers"], &descriptor),
            descriptor(&value["config"]),
        ]),
        Doc::Config => {
            let ids = value.pointer("/rootfs/diff_ids").unwrap_or(&Value::Null);
            json!([
                value["os"].as_str(),
                value["architecture"].as_str(),
                value["variant"].as_str(),
                ids.is_null(),
                list(ids, &text),
            ])
        }
        Doc::DockerManifest => json!(list(value, &|item| json!([
            item["Config"].as_str(),
            list(&item["Layers"], &text),
        ]))),
        Doc::Provenance => unreachable!("`provenance` has its own tests"),
    }
}

// `checked_json` as it was before TASK-1139: it reads the text twice, once into a tree that keeps
// each key as written, and once into a whole `Value`.
fn checked_whole(bytes: &[u8], doc: Doc) -> Result<Value> {
    let raw: RawJson = serde_json::from_slice(bytes)?;
    let descriptors = |obj: &[(String, RawJson)]| -> Result<()> {
        for (key, value) in obj {
            let list: Vec<&RawJson> = match (key.as_str(), value) {
                ("manifests" | "layers", RawJson::Array(items)) => items.iter().collect(),
                ("config", value) => vec![value],
                _ => continue,
            };
            for descriptor in list {
                if let RawJson::Object(d) = descriptor {
                    keys_read_one_way(d, DESCRIPTOR_KEYS)?;
                    for (key, platform) in d {
                        if let ("platform", RawJson::Object(p)) = (key.as_str(), platform) {
                            keys_read_one_way(p, PLATFORM_KEYS)?;
                        }
                    }
                }
            }
        }
        Ok(())
    };
    match (doc, &raw) {
        (Doc::Manifest, RawJson::Object(top)) => {
            keys_read_one_way(top, MANIFEST_KEYS)?;
            descriptors(top)?;
        }
        (Doc::Config, RawJson::Object(top)) => {
            keys_read_one_way(top, CONFIG_KEYS)?;
            for (key, rootfs) in top {
                if let ("rootfs", RawJson::Object(rootfs)) = (key.as_str(), rootfs) {
                    keys_read_one_way(rootfs, ROOTFS_KEYS)?;
                }
            }
        }
        (Doc::DockerManifest, RawJson::Array(items)) => {
            for item in items {
                if let RawJson::Object(item) = item {
                    keys_read_one_way(item, DOCKER_ITEM_KEYS)?;
                }
            }
        }
        _ => {}
    }
    Ok(serde_json::from_slice(bytes)?)
}

fn keys_read_one_way(obj: &[(String, RawJson)], known: &[&str]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for (key, _) in obj {
        if !seen.insert(key.as_str()) {
            bail!(
                "the key {} appears twice in one object; image tools may read either one",
                shown(key, SHOWN_MAX)
            );
        }
        if let Some(field) = known
            .iter()
            .find(|field| key != *field && go_fold_eq(key, field))
        {
            bail!(
                "the key {} is read as `{field}` by Go-based image tools, which match keys in \
                 any case, and not by unpack",
                shown(key, SHOWN_MAX)
            );
        }
    }
    Ok(())
}

// A JSON value that keeps every object's keys as written, repeats included, which
// `serde_json::Value` folds into one.
enum RawJson {
    Object(Vec<(String, RawJson)>),
    Array(Vec<RawJson>),
    Other,
}

impl<'de> serde::Deserialize<'de> for RawJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RawJson;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<RawJson, A::Error> {
                let mut obj = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    obj.push((key, map.next_value()?));
                }
                Ok(RawJson::Object(obj))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<RawJson, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(RawJson::Array(items))
            }
            fn visit_bool<E>(self, _: bool) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_str<E>(self, _: &str) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
            fn visit_unit<E>(self) -> Result<RawJson, E> {
                Ok(RawJson::Other)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
