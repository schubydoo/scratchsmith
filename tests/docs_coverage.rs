//! Every user-facing switch is documented: each long flag of each subcommand, each
//! `scratchsmith.toml` key, and each GitHub Action input and output. A new one that reaches no
//! doc fails here, in the PR that adds it, instead of in a late docs audit.

use clap::CommandFactory;
use serde::Deserialize;
use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

// The user docs: the README and every page under docs/.
fn user_docs() -> String {
    let mut all = read("README.md");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
    let mut pages: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .collect();
    pages.sort();
    for page in pages {
        all.push_str(&std::fs::read_to_string(page).unwrap());
    }
    all
}

#[test]
fn every_long_flag_is_documented() {
    let docs = user_docs();
    let mut missing = Vec::new();
    let root = scratchsmith::cli::Cli::command();
    let mut commands = vec![("scratchsmith".to_string(), root.clone())];
    commands.extend(
        root.get_subcommands()
            .map(|c| (c.get_name().to_string(), c.clone())),
    );
    for (name, command) in commands {
        for arg in command.get_arguments() {
            let Some(long) = arg.get_long() else { continue };
            if long == "help" || long == "version" {
                continue;
            }
            // A flag shows in the docs as code: `--flag` or `--flag VALUE`.
            if !docs.contains(&format!("`--{long}`")) && !docs.contains(&format!("`--{long} ")) {
                missing.push(format!("{name} --{long}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "these flags appear in no doc (README.md or docs/*.md) as `--flag`: {missing:?}"
    );
}

// The field names a struct deserializes, as serde lists them (renames applied). Deserializing
// through this captures them and stops.
struct Fields(Vec<&'static str>);

impl<'de> serde::Deserializer<'de> for &mut Fields {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom("not a struct"))
    }

    fn deserialize_struct<V: serde::de::Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        self.0 = fields.to_vec();
        Err(serde::de::Error::custom("captured"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

/// The keys of one config table, as serde reads them.
fn keys_of<T: for<'de> Deserialize<'de>>() -> Vec<&'static str> {
    let mut fields = Fields(Vec::new());
    let _ = T::deserialize(&mut fields);
    assert!(!fields.0.is_empty(), "captured no fields");
    fields.0
}

#[test]
fn every_config_key_has_a_row_in_the_configuration_table() {
    let doc = read("docs/configuration.md");
    // A nested table's keys get a row each, written as a dotted key such as `fetch.source`.
    let nested = [
        ("fetch", keys_of::<scratchsmith::config::Fetch>()),
        ("hooks", keys_of::<scratchsmith::config::Hooks>()),
    ];
    let missing: Vec<_> = keys_of::<scratchsmith::config::Config>()
        .into_iter()
        // `[profile.<name>]` tables have their own section, not a table row.
        .filter(|key| *key != "profile")
        .flat_map(|key| match nested.iter().find(|(table, _)| *table == key) {
            Some((table, keys)) => keys.iter().map(|k| format!("{table}.{k}")).collect(),
            None => vec![key.to_string()],
        })
        .filter(|key| !doc.contains(&format!("\n| `{key}` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "these scratchsmith.toml keys have no row in docs/configuration.md: {missing:?}"
    );
    assert!(
        doc.contains("## Profiles"),
        "docs/configuration.md lost its Profiles section"
    );
}

// The names under a top-level `inputs:` or `outputs:` map of action.yml.
fn action_names(section: &str) -> Vec<String> {
    let text = read("action.yml");
    let mut names = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#') {
            inside = line == format!("{section}:");
            continue;
        }
        if inside {
            if let Some(name) = line
                .strip_prefix("  ")
                .filter(|rest| !rest.starts_with(' ') && !rest.starts_with('#'))
                .and_then(|rest| rest.strip_suffix(':'))
            {
                names.push(name.to_string());
            }
        }
    }
    assert!(!names.is_empty(), "action.yml has no `{section}:` entries");
    names
}

#[test]
fn every_action_input_and_output_has_a_row_in_the_action_page() {
    let doc = read("docs/github-action.md");
    let mut missing = Vec::new();
    for section in ["inputs", "outputs"] {
        for name in action_names(section) {
            if !doc.contains(&format!("\n| `{name}` |")) {
                missing.push(format!("{section}.{name}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "these action.yml entries have no row in docs/github-action.md: {missing:?}"
    );
}
