//! Every user-facing switch is documented: each long flag of each subcommand, each
//! `scratchsmith.toml` key, and each GitHub Action input and output. A new one that reaches no
//! doc fails here, in the PR that adds it, instead of in a late docs audit. The other way round,
//! each `scratchsmith pack go` and `scratchsmith pack github` command is valid.

// A test fixture needs no owner-only dir (clippy.toml).
#![allow(clippy::disallowed_methods)]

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

/// Every `scratchsmith.toml` key, a nested table's keys written dotted, such as `fetch.source`.
fn config_keys() -> Vec<String> {
    let nested = [
        ("fetch", keys_of::<scratchsmith::config::Fetch>()),
        ("hooks", keys_of::<scratchsmith::config::Hooks>()),
    ];
    keys_of::<scratchsmith::config::Config>()
        .into_iter()
        // `[profile.<name>]` tables have their own section, not a table row.
        .filter(|key| *key != "profile")
        .flat_map(|key| match nested.iter().find(|(table, _)| *table == key) {
            Some((table, keys)) => keys.iter().map(|k| format!("{table}.{k}")).collect(),
            None => vec![key.to_string()],
        })
        .collect()
}

// The demos need the network, so no test runs them. This one keeps their command lines valid. It
// knows no shell quoting, so a value with a space fails here.
#[test]
fn every_documented_pack_go_command_parses() {
    use clap::Parser;
    use scratchsmith::cli::{Cli, Command};
    let docs = user_docs();
    let commands = docs.lines().filter_map(|l| {
        // A workflow example has the command in a `run:` step.
        let l = l.trim_start().trim_start_matches("- run: ");
        l.starts_with("scratchsmith pack go ").then_some(l)
    });
    // One in running text is between two backticks, and may go on in the next line.
    let inline = docs
        .split('`')
        .filter(|span| span.starts_with("scratchsmith pack go "));
    let (mut found, mut with_cgo) = (0, false);
    for line in commands.chain(inline) {
        found += 1;
        let cli =
            Cli::try_parse_from(line.split_whitespace()).unwrap_or_else(|e| panic!("{line}: {e}"));
        let Some(Command::Pack(pack)) = cli.command else {
            panic!("{line}: not a pack")
        };
        let source = pack
            .source
            .as_deref()
            .unwrap_or_else(|| panic!("{line}: no source"));
        scratchsmith::fetch::parse_source_spec(source).unwrap_or_else(|e| panic!("{line}: {e}"));
        with_cgo |= pack.cgo;
    }
    assert!(found >= 6, "only {found} commands found");
    assert!(with_cgo, "the docs lost their --cgo demo");
}

#[test]
fn every_documented_pack_github_command_parses() {
    use clap::Parser;
    use scratchsmith::cli::{Cli, Command};
    use scratchsmith::fetch::github::{NamedIn, Options, Request};
    let docs = user_docs().replace("\\\n", " ");
    let mut found = 0;
    for line in docs
        .lines()
        .filter(|l| l.starts_with("scratchsmith pack github "))
    {
        found += 1;
        let cli =
            Cli::try_parse_from(line.split_whitespace()).unwrap_or_else(|e| panic!("{line}: {e}"));
        let Some(Command::Pack(pack)) = cli.command else {
            panic!("{line}: not a pack")
        };
        let options = Options {
            asset: pack.asset,
            member: pack.asset_member,
            sha256: pack.sha256,
            certificate_identity: pack.asset_certificate_identity,
            certificate_identity_regexp: pack.asset_certificate_identity_regexp,
            certificate_oidc_issuer: pack.asset_certificate_oidc_issuer,
            certificate_github_workflow_repository: pack
                .asset_certificate_github_workflow_repository,
            bundle: pack.asset_bundle,
            attestation: pack.asset_attestation,
        };
        Request::new(&pack.source.unwrap(), options, NamedIn::CommandLine)
            .unwrap_or_else(|e| panic!("{line}: {e}"));
    }
    assert!(found >= 1, "the docs lost their pack github demo");
}

#[test]
fn every_config_key_has_a_row_in_the_configuration_table() {
    let doc = read("docs/configuration.md");
    let missing: Vec<_> = config_keys()
        .into_iter()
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

#[test]
fn every_config_key_parses_the_same_in_the_base_and_in_a_profile() {
    use scratchsmith::config::Config;
    // One key per line, dotted for the nested tables, so the body stays valid under a
    // `[profile.x]` header. Every value differs from its default, which the loop below checks.
    const BODY: &str = r#"
binary = "/usr/bin/tool"
fetch.ecosystem = "go"
fetch.source = "github.com/o/r@v1.0.0"
fetch.platform = "linux/arm64"
fetch.cgo = true
fetch.cgo-confine = true
fetch.cgo-confine-read = ["/opt/cc"]
fetch.asset = "tool.tar.gz"
fetch.asset-member = "bin/tool"
fetch.sha256 = "00"
fetch.asset-certificate-identity = "me@example.com"
fetch.asset-certificate-identity-regexp = "^me@"
fetch.asset-certificate-oidc-issuer = "https://accounts.example.com"
fetch.asset-certificate-github-workflow-repository = "o/r"
fetch.asset-bundle = "tool.sigstore.json"
fetch.asset-attestation = true
entrypoint = "/usr/bin/tool"
cmd = ["--serve"]
env = ["FOO=bar"]
workdir = "/work"
user = "1000:1000"
label = ["role=api"]
healthcheck = ["/usr/bin/tool", "--health"]
strip = true
upx = true
smoke = true
sbom = true
sbom-file = "out.json"
sbom-format = "spdx-json"
scan = true
scan-fail-on = "high"
ca-certs = true
tz = true
tmp = true
init = true
add-file = ["./app.conf:/etc/app.conf"]
add-binary = ["/usr/bin/bash:/bin/bash"]
locale = ["en_US.UTF-8"]
symlinks = "preserve"
include = ["libfoo.so"]
sysroot = "/srv/glibc-root"
sysroot-image = "debian@sha256:0"
nss = ["files"]
packages = ["image"]
packages-confine = "on"
deny = ["libssl.so.3"]
require = ["libc.so.6"]
sign = true
provenance = true
push-untagged = true
push-docker-sbom = true
push = "ghcr.io/me/tool:latest"
max-size = "12MB"
runtime = "podman"
hooks.pre-pack = [["true"]]
hooks.post-pack = [["./notify.sh"]]
hooks.timeout-secs = 60
hooks.enabled = false
"#;
    let lines: Vec<&str> = BODY.lines().filter(|l| !l.is_empty()).collect();
    let mut set: Vec<&str> = lines
        .iter()
        .map(|l| l.split(" = ").next().unwrap())
        .collect();
    let mut keys = config_keys();
    set.sort_unstable();
    keys.sort_unstable();
    assert_eq!(set, keys, "the body must set every config key once");
    let base: Config = toml::from_str(BODY).unwrap();
    // Dropping any one line changes the parse, so no value equals its default and a key that
    // the profile layering drops shows below.
    for line in &lines {
        let without = BODY.replace(&format!("\n{line}\n"), "\n");
        let changed = toml::from_str::<Config>(&without).map_or(true, |c| c != base);
        assert!(changed, "{line} sets the default value");
    }
    let file: Config = toml::from_str(&format!("[profile.x]{BODY}")).unwrap();
    assert_eq!(file.profile["x"], base);
    // Layered over an empty base, the profile gives back the same config.
    assert_eq!(file.select_profile("x").unwrap(), base);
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

// The site keeps its pages under a version, so such a link needs `latest`, `dev` or `X.Y` before
// the page. docs.yml redirects a link without one, but only for a page that `latest` has.
fn links_with_no_version(text: &str) -> Vec<&str> {
    text.split("schubydoo.github.io/scratchsmith/")
        .skip(1)
        .map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && !"./-_".contains(c));
            &rest[..end.unwrap_or(rest.len())]
        })
        .filter(|path| {
            // A bare `latest` can end a sentence.
            let first = path.split('/').next().unwrap().trim_end_matches('.');
            first.starts_with(|c: char| c.is_ascii_alphabetic())
                && !["latest", "dev"].contains(&first)
        })
        .collect()
}

// Each such link in the files under `root` that a user reads: the top-level pages, docs/, the
// pending changesets, action.yml, install.sh and src/.
fn unversioned_site_links(root: &Path) -> Vec<String> {
    let mut files = vec![root.join("action.yml"), root.join("install.sh")];
    let mut dirs = vec![root.to_path_buf()];
    dirs.extend([".changeset", "docs", "src"].map(|dir| root.join(dir)));
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            // knope removes every fragment on the release branch, and so the folder.
            assert!(dir.ends_with(".changeset"), "reading {}", dir.display());
            continue;
        };
        for path in entries.map(|e| e.unwrap().path()) {
            if path.is_dir() && dir.starts_with(root.join("src")) {
                dirs.push(path);
            // The changelog holds old links, and nobody edits it by hand.
            } else if path.extension().is_some_and(|x| x == "md" || x == "rs")
                && !path.ends_with("CHANGELOG.md")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut found = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let name = path.strip_prefix(root).unwrap().display();
        let links = links_with_no_version(&text).into_iter();
        found.extend(links.map(|link| format!("{name}: {link}")));
    }
    found
}

#[test]
fn site_links_name_a_version() {
    let base = "https://schubydoo.github.io/scratchsmith";
    let sample = format!("({base}/usage/#x) ({base}/latest/usage/) ({base}/2.6/usage/) {base}/");
    assert_eq!(links_with_no_version(&sample), ["usage/"]);
    let short = format!("({base}/latest) {base}/dev. {base}/latest-news {base}/devel/");
    assert_eq!(links_with_no_version(&short), ["latest-news", "devel/"]);

    let found = unversioned_site_links(Path::new(env!("CARGO_MANIFEST_DIR")));
    assert!(
        found.is_empty(),
        "write /scratchsmith/latest/<page>/ in these links: {found:?}"
    );
}

#[test]
fn the_site_link_walk_reads_every_place() {
    let tmp = tempfile::tempdir().unwrap();
    let seen = [
        ".changeset/a.md",
        "README.md",
        "action.yml",
        "docs/usage.md",
        "install.sh",
        "src/lib.rs",
        "src/pack/tag.rs",
    ];
    for name in seen.into_iter().chain(["CHANGELOG.md", "docs/og.svg"]) {
        let path = tmp.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "https://schubydoo.github.io/scratchsmith/usage/").unwrap();
    }
    let want = seen.map(|name| format!("{name}: usage/"));
    assert_eq!(unversioned_site_links(tmp.path()), want);
}
