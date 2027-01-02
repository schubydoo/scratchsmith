//! What `unpack::checked_json` must give: the values and the refusals of a parse that keeps the whole
//! JSON. The fuzz target `registry_parse` and its replay compare the two.

use scratchsmith::display::escape_for_display;
use scratchsmith::unpack::{checked_json, Doc};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Value};

// The keys that Go reads by name in one object, and the objects in it, in a list if `true`.
struct Rule {
    keys: &'static [&'static str],
    inner: &'static [(&'static str, bool, &'static Rule)],
}

const PLATFORM: Rule = Rule {
    keys: &["os", "architecture", "variant"],
    inner: &[],
};
const DESCRIPTOR: Rule = Rule {
    keys: &["mediaType", "digest", "platform", "annotations"],
    inner: &[("platform", false, &PLATFORM)],
};
const MANIFEST: Rule = Rule {
    keys: &["mediaType", "manifests", "layers", "config"],
    inner: &[
        ("manifests", true, &DESCRIPTOR),
        ("layers", true, &DESCRIPTOR),
        ("config", false, &DESCRIPTOR),
    ],
};
const ROOTFS: Rule = Rule {
    keys: &["diff_ids"],
    inner: &[],
};
const CONFIG: Rule = Rule {
    keys: &["os", "architecture", "variant", "rootfs"],
    inner: &[("rootfs", false, &ROOTFS)],
};
const DOCKER_ITEM: Rule = Rule {
    keys: &["Config", "Layers"],
    inner: &[],
};

// JSON with each key as it is written, also a repeated one.
enum Raw {
    Object(Vec<(String, Raw)>),
    Array(Vec<Raw>),
    Other,
}

impl<'de> Deserialize<'de> for Raw {
    fn deserialize<D: Deserializer<'de>>(json: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Raw;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Raw, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Raw::Object(entries))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Raw, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = list.next_element()? {
                    items.push(item);
                }
                Ok(Raw::Array(items))
            }
            fn visit_unit<E>(self) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
            fn visit_bool<E>(self, _: bool) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
            fn visit_str<E>(self, _: &str) -> Result<Raw, E> {
                Ok(Raw::Other)
            }
        }
        json.deserialize_any(Any)
    }
}

// As `bytes.EqualFold` of Go, for an ASCII `field`.
fn folds_to(key: &str, field: &str) -> bool {
    let key = key.replace('\u{17F}', "s").replace('\u{212A}', "k");
    key.eq_ignore_ascii_case(field)
}

// The first refusal: that of an object, and then those of the objects in it.
fn refusal(raw: &Raw, rule: &Rule) -> Option<String> {
    let Raw::Object(entries) = raw else {
        return None;
    };
    for (at, (key, _)) in entries.iter().enumerate() {
        let shown = escape_for_display(key);
        if entries[..at].iter().any(|(before, _)| before == key) {
            return Some(format!(
                "the key \"{shown}\" appears twice in one object; image tools may read either one"
            ));
        }
        let other = |field: &&&str| key != **field && folds_to(key, field);
        if let Some(field) = rule.keys.iter().find(other) {
            return Some(format!(
                "the key \"{shown}\" is read as `{field}` by Go-based image tools, which match keys in \
                 any case, and not by unpack"
            ));
        }
    }
    entries.iter().find_map(|(key, value)| {
        let (_, list, rule) = rule.inner.iter().find(|(name, ..)| name == key)?;
        match value {
            Raw::Array(items) if *list => items.iter().find_map(|item| refusal(item, rule)),
            _ if *list => None,
            value => refusal(value, rule),
        }
    })
}

// A value, or only the type of an array or an object.
fn shape(value: &Value) -> Value {
    match value {
        Value::Array(_) => json!([]),
        Value::Object(_) => json!({}),
        value => value.clone(),
    }
}

// All that unpack and `registry/pull.rs` read of a document.
fn what_is_read(value: &Value, doc: Doc) -> Vec<Value> {
    let items = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let descriptor = |d: &Value| {
        let (platform, names) = (&d["platform"], &d["annotations"]);
        let read = [
            d,
            &d["mediaType"],
            &d["digest"],
            &d["size"],
            platform,
            &platform["os"],
            &platform["architecture"],
            &platform["variant"],
            names,
            &names["io.containerd.image.name"],
            &names["org.opencontainers.image.ref.name"],
        ];
        read.map(shape)
    };
    let mut read = vec![shape(value)];
    match doc {
        Doc::Manifest => {
            read.push(value.get("manifests").is_some().into());
            for list in [&value["manifests"], &value["layers"]] {
                read.push(shape(list));
                read.extend(items(list).iter().flat_map(descriptor));
            }
            read.extend(descriptor(&value["config"]));
        }
        Doc::Config => {
            let rootfs = &value["rootfs"];
            let fields = [&value["os"], &value["architecture"], &value["variant"]];
            read.extend(fields.into_iter().chain([rootfs]).map(shape));
            read.push(shape(&rootfs["diff_ids"]));
            read.extend(items(&rootfs["diff_ids"]).iter().map(shape));
        }
        Doc::DockerManifest => {
            for item in items(value) {
                read.extend([&item, &item["Config"], &item["Layers"]].map(shape));
                read.extend(items(&item["Layers"]).iter().map(shape));
            }
        }
        Doc::Provenance => unreachable!("no image JSON"),
    }
    read
}

/// Panics unless `checked_json` gives the values or the error of the functions above, for `json` as each
/// kind of document. Returns which kinds it takes: a manifest, a config and a `docker save` manifest.
pub fn compare(json: &[u8]) -> [bool; 3] {
    // An error quotes only the start of a longer key.
    const KEY_MAX: usize = 8 * 1024;
    [Doc::Manifest, Doc::Config, Doc::DockerManifest].map(|doc| {
        let kept = checked_json(json, doc).map_err(|e| format!("{e:#}"));
        let text = || String::from_utf8_lossy(json);
        let whole: Value = match serde_json::from_slice(json) {
            Ok(whole) => whole,
            Err(e) => {
                assert_eq!(kept, Err(e.to_string()), "{}", text());
                return false;
            }
        };
        let raw: Raw = serde_json::from_slice(json).expect("it is JSON");
        let refused = match (doc, &raw) {
            (Doc::Manifest, raw) => refusal(raw, &MANIFEST),
            (Doc::Config, raw) => refusal(raw, &CONFIG),
            (Doc::DockerManifest, Raw::Array(items)) => {
                items.iter().find_map(|item| refusal(item, &DOCKER_ITEM))
            }
            _ => None,
        };
        match (&kept, &refused) {
            (Ok(kept), None) => {
                let [kept, whole] = [kept, &whole].map(|value| what_is_read(value, doc));
                assert_eq!(kept, whole, "{}", text());
            }
            (Err(kept), Some(refused)) if refused.len() < KEY_MAX => {
                assert_eq!(kept, refused, "{}", text());
            }
            (Err(_), Some(_)) => {}
            _ => panic!("{kept:?}, not {refused:?}: {}", text()),
        }
        kept.is_ok()
    })
}
