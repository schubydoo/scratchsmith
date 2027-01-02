//! Image JSON and the provenance records of `verify`, refused where Go's encoding/json reads a key another way than `serde_json` does.

use super::limits::{shown, SHOWN_MAX};
use anyhow::{anyhow, Error, Result};
use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

/// Which document `checked_json` reads, for the keys it holds to Go's reading.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Doc {
    // An index.json, or a manifest blob, which is an image manifest or an image index.
    Manifest,
    // An image config.
    Config,
    // A `docker save` manifest.json.
    DockerManifest,
    // An in-toto statement with a SLSA v1 provenance predicate, for `provenance::read`.
    Provenance,
}

// The keys `unpack` reads at the top of an index or image manifest, in each descriptor, in a
// descriptor's platform, at the top of an image config, in the config's `rootfs`, and in a
// manifest.json item.
const MANIFEST_KEYS: &[&str] = &["mediaType", "manifests", "layers", "config"];
const DESCRIPTOR_KEYS: &[&str] = &["mediaType", "digest", "platform", "annotations"];
const PLATFORM_KEYS: &[&str] = &["os", "architecture", "variant"];
const CONFIG_KEYS: &[&str] = &["os", "architecture", "variant", "rootfs"];
const ROOTFS_KEYS: &[&str] = &["diff_ids"];
const DOCKER_ITEM_KEYS: &[&str] = &["Config", "Layers"];

// What `unpack` and `registry/pull.rs` read of a JSON value. Text, a number, a `true` or a `false` is
// kept whole. Any other array or object than the one named here comes back empty.
enum Keep {
    Scalar,
    List(&'static Keep),
    Object {
        // The keys to hold to Go's reading, if the object is one that Go reads by field names.
        known: Option<&'static [&'static str]>,
        fields: &'static [(&'static str, Keep)],
    },
}

const PLATFORM: Keep = Keep::Object {
    known: Some(PLATFORM_KEYS),
    fields: &[
        ("os", Keep::Scalar),
        ("architecture", Keep::Scalar),
        ("variant", Keep::Scalar),
    ],
};
const DESCRIPTOR: Keep = Keep::Object {
    known: Some(DESCRIPTOR_KEYS),
    fields: &[
        ("mediaType", Keep::Scalar),
        ("digest", Keep::Scalar),
        // Only `registry/pull.rs` reads it.
        ("size", Keep::Scalar),
        ("platform", PLATFORM),
        (
            "annotations",
            Keep::Object {
                known: None,
                fields: &[
                    ("io.containerd.image.name", Keep::Scalar),
                    ("org.opencontainers.image.ref.name", Keep::Scalar),
                ],
            },
        ),
    ],
};
static MANIFEST: Keep = Keep::Object {
    known: Some(MANIFEST_KEYS),
    fields: &[
        ("manifests", Keep::List(&DESCRIPTOR)),
        ("layers", Keep::List(&DESCRIPTOR)),
        ("config", DESCRIPTOR),
    ],
};
static CONFIG: Keep = Keep::Object {
    known: Some(CONFIG_KEYS),
    fields: &[
        ("os", Keep::Scalar),
        ("architecture", Keep::Scalar),
        ("variant", Keep::Scalar),
        (
            "rootfs",
            Keep::Object {
                known: Some(ROOTFS_KEYS),
                fields: &[("diff_ids", Keep::List(&Keep::Scalar))],
            },
        ),
    ],
};
static DOCKER_MANIFEST: Keep = Keep::List(&Keep::Object {
    known: Some(DOCKER_ITEM_KEYS),
    fields: &[
        ("Config", Keep::Scalar),
        ("Layers", Keep::List(&Keep::Scalar)),
    ],
});

// The keys that a Go program reads as field names. It reads `externalParameters` and a `digest` into
// maps. `byproducts` and the other keys that nobody reads here are left out.
static PROVENANCE: Keep = Keep::Object {
    known: Some(&["predicateType", "predicate"]),
    fields: &[
        ("predicateType", Keep::Scalar),
        (
            "predicate",
            Keep::Object {
                known: Some(&["buildDefinition", "runDetails"]),
                fields: &[
                    (
                        "buildDefinition",
                        Keep::Object {
                            known: Some(&[
                                "buildType",
                                "externalParameters",
                                "resolvedDependencies",
                            ]),
                            fields: &[
                                ("buildType", Keep::Scalar),
                                (
                                    "externalParameters",
                                    Keep::Object {
                                        known: None,
                                        fields: &[("source", Keep::Scalar)],
                                    },
                                ),
                                ("resolvedDependencies", Keep::List(&DEPENDENCY)),
                            ],
                        },
                    ),
                    (
                        "runDetails",
                        Keep::Object {
                            known: Some(&["builder"]),
                            fields: &[(
                                "builder",
                                Keep::Object {
                                    known: Some(&["id"]),
                                    fields: &[("id", Keep::Scalar)],
                                },
                            )],
                        },
                    ),
                ],
            },
        ),
    ],
};
const DEPENDENCY: Keep = Keep::Object {
    known: Some(&["name", "digest"]),
    fields: &[
        ("name", Keep::Scalar),
        (
            "digest",
            Keep::Object {
                known: None,
                fields: &[("dirHash1", Keep::Scalar), ("sha256", Keep::Scalar)],
            },
        ),
    ],
};

/// Parse image JSON, refusing an object, at a place `unpack` reads, that repeats a key or spells
/// a key it reads in another case. Go's encoding/json, which Docker, containerd and skopeo use,
/// matches a field name in any case, so `{"layers":[a],"Layers":[b]}` names layer b to them and
/// layer a to `serde_json`. Objects `unpack` never reads, such as labels, may hold any keys. So may
/// `annotations`, which it does read: Go puts them in a map, which matches case exactly and keeps the
/// last of a repeated key, as `serde_json` does.
///
/// Returned is only what `Keep` names: whole trees of a 4 MiB file of tiny objects took over 500 MiB
/// (TASK-1139). Text that is no JSON is refused first, with the error of a parse into a `Value`.
/// Public for the `registry_parse` fuzz target.
///
/// # Errors
///
/// Fails for text that is no JSON, and for a key that Go reads in another way.
#[doc(hidden)]
pub fn checked_json(bytes: &[u8], doc: Doc) -> Result<Value> {
    #[cfg(test)]
    if matches!(doc, Doc::Config) {
        CONFIG_PARSES.set(CONFIG_PARSES.get() + 1);
    }
    let keep = match doc {
        Doc::Manifest => &MANIFEST,
        Doc::Config => &CONFIG,
        Doc::DockerManifest => &DOCKER_MANIFEST,
        Doc::Provenance => &PROVENANCE,
    };
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let Kept { value, refusal } = Reader(Some(keep)).deserialize(&mut json)?;
    json.end()?;
    refusal.map_or(Ok(value), Err)
}

// How many image configs `checked_json` has parsed, for a test.
#[cfg(test)]
thread_local!(pub(super) static CONFIG_PARSES: std::cell::Cell<usize> =
    const { std::cell::Cell::new(0) });

// The keys of one object so far.
struct Keys<'de> {
    known: &'static [&'static str],
    seen: HashSet<Cow<'de, str>>,
}

impl<'de> Keys<'de> {
    // Refuse a repeated key, or a key that Go reads as a known one though it is spelled another way.
    fn read_one_way(&mut self, key: Cow<'de, str>) -> Result<(), Error> {
        if self.seen.contains(&key) {
            return Err(anyhow!(
                "the key {} appears twice in one object; image tools may read either one",
                shown(key, SHOWN_MAX)
            ));
        }
        if let Some(field) = self
            .known
            .iter()
            .find(|field| key != **field && go_fold_eq(&key, field))
        {
            return Err(anyhow!(
                "the key {} is read as `{field}` by Go-based image tools, which match keys in \
                 any case, and not by unpack",
                shown(key, SHOWN_MAX)
            ));
        }
        self.seen.insert(key);
        Ok(())
    }
}

// Whether Go's `bytes.EqualFold` takes `key` for the ASCII `field`. Besides ASCII case, Unicode
// folds the Kelvin sign to `k` and the long s to `s`. No other character folds to ASCII.
pub(crate) fn go_fold_eq(key: &str, field: &str) -> bool {
    let mut field = field.bytes();
    for c in key.chars() {
        let folded = match c {
            '\u{212A}' => b'k',
            '\u{17F}' => b's',
            c if c.is_ascii() => (c as u8).to_ascii_lowercase(),
            _ => return false,
        };
        if field.next().map(|b| b.to_ascii_lowercase()) != Some(folded) {
            return false;
        }
    }
    field.next().is_none()
}

// What is kept of a value, and the first refusal in it: that of an object comes before those of the
// objects in it. The parse goes on after a refusal, so that text that is no JSON is refused as such.
struct Kept {
    value: Value,
    refusal: Option<Error>,
}

impl From<Value> for Kept {
    fn from(value: Value) -> Self {
        let refusal = None;
        Kept { value, refusal }
    }
}

// Reads a value and keeps what `Keep` names. With `None`, for a value that nobody reads, it keeps
// nothing. That goes through `deserialize_any` too, because `IgnoredAny` accepts what a `Value`
// refuses, such as `1e999`.
struct Reader(Option<&'static Keep>);

impl Reader {
    fn scalar(self, value: impl Into<Value>) -> Kept {
        self.0.map_or(Value::Null, |_| value.into()).into()
    }
}

impl<'de> DeserializeSeed<'de> for Reader {
    type Value = Kept;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Kept, D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Reader {
    type Value = Kept;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Kept, E> {
        Ok(Value::Null.into())
    }

    fn visit_bool<E>(self, value: bool) -> Result<Kept, E> {
        Ok(self.scalar(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Kept, E> {
        Ok(self.scalar(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Kept, E> {
        Ok(self.scalar(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Kept, E> {
        Ok(self.scalar(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Kept, E> {
        Ok(self.scalar(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Kept, A::Error> {
        let keep = match self.0 {
            Some(Keep::List(item)) => Some(*item),
            _ => None,
        };
        let (mut list, mut refusal) = (Vec::new(), None);
        while let Some(item) = items.next_element_seed(Reader(keep))? {
            if keep.is_some() {
                list.push(item.value);
                refusal = refusal.or(item.refusal);
            }
        }
        let value = Value::Array(list);
        Ok(Kept { value, refusal })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Kept, A::Error> {
        let (known, fields) = match self.0 {
            Some(Keep::Object { known, fields }) => (*known, *fields),
            _ => (None, &[][..]),
        };
        let mut keys = known.map(|known| Keys {
            known,
            seen: HashSet::new(),
        });
        let (mut object, mut own, mut inner) = (Map::new(), None, None);
        while let Some(Key(key)) = entries.next_key()? {
            let field = fields.iter().find(|(name, _)| *name == key);
            // After one refusal, no other key counts.
            if let Some(Err(refusal)) = keys.as_mut().map(|keys| keys.read_one_way(key)) {
                own = Some(refusal);
                keys = None;
            }
            let read = entries.next_value_seed(Reader(field.map(|(_, keep)| keep)))?;
            inner = inner.or(read.refusal);
            if let Some((name, _)) = field {
                // The last one of a repeated key counts, as in a `Value`.
                object.insert((*name).to_owned(), read.value);
            }
        }
        Ok(Kept {
            value: Value::Object(object),
            refusal: own.or(inner),
        })
    }
}

// A key, borrowed from the text unless it holds an escape.
struct Key<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for Key<'de> {
    fn deserialize<D: Deserializer<'de>>(json: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = Key<'de>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string key")
            }

            fn visit_borrowed_str<E>(self, key: &'de str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Borrowed(key)))
            }

            fn visit_str<E>(self, key: &str) -> Result<Key<'de>, E> {
                Ok(Key(Cow::Owned(key.to_owned())))
            }
        }
        json.deserialize_str(KeyVisitor)
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
