//! Reads only the fields that scratchsmith needs from the JSON of a registry, so the rest of a large
//! manifest or config is not kept. It accepts and refuses what a parse into a whole
//! `serde_json::Value` would, with the same errors, and the last of a repeated key counts.

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// The fields to keep of an object, each with those to keep of its own value.
pub(super) struct Fields(pub(super) &'static [(&'static str, Fields)]);

/// Parse `json`, but keep only the strings, arrays and objects that `fields` names. An array comes
/// back empty, a number, a `true` or a `false` as `Null`, and an object without its other fields.
pub(super) fn read(json: &[u8], fields: &'static Fields) -> serde_json::Result<Value> {
    let mut json = serde_json::Deserializer::from_slice(json);
    let value = Kept(Some(fields)).deserialize(&mut json)?;
    json.end()?;
    Ok(value)
}

// `None` is a value that nobody reads. It goes through `deserialize_any` too, not through
// `IgnoredAny`, because that one accepts what `Value` refuses, such as `1e999`.
struct Kept(Option<&'static Fields>);

impl<'de> DeserializeSeed<'de> for Kept {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Value, D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Kept {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, text: &str) -> Result<Value, E> {
        Ok(self.0.map_or(Value::Null, |_| Value::from(text)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        while items.next_element_seed(Kept(None))?.is_some() {}
        Ok(Value::Array(Vec::new()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut kept = Map::new();
        while let Some(field) = entries.next_key_seed(Name(self.0))? {
            // The last one of a repeated key counts, as in a `Value`.
            let value = entries.next_value_seed(Kept(field.map(|(_, fields)| fields)))?;
            if let Some((name, _)) = field {
                kept.insert((*name).to_owned(), value);
            }
        }
        Ok(Value::Object(kept))
    }
}

// Finds a key in the fields to keep.
struct Name(Option<&'static Fields>);

impl<'de> DeserializeSeed<'de> for Name {
    type Value = Option<&'static (&'static str, Fields)>;

    fn deserialize<D: Deserializer<'de>>(self, key: D) -> Result<Self::Value, D::Error> {
        key.deserialize_str(self)
    }
}

impl Visitor<'_> for Name {
    type Value = Option<&'static (&'static str, Fields)>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a string key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        let mut fields = self.0.into_iter().flat_map(|fields| fields.0);
        Ok(fields.find(|(name, _)| *name == key))
    }
}
