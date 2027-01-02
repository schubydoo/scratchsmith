//! The provenance record of `pack --provenance`: a SLSA v1 predicate that says from which source the
//! packed program came. `docs/provenance.md` explains each field to those who read a record.
//!
//! The record can go to a public log for good, so nothing of the host goes in: no path, host name, user
//! name, environment value or time, and no `--label` or `--env` value.

use crate::fetch::{Ecosystem, PackedSource};
use anyhow::{Context, Result};
use base64::Engine as _;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped
use std::path::Path;

/// The `cosign --type` of SLSA provenance v1. `slsaprovenance` is an older form.
pub(crate) const COSIGN_TYPE: &str = "slsaprovenance1";

// Each URI is an identifier for good, and leads to its section of the docs page.
const GO: &str = "https://schubydoo.github.io/scratchsmith/latest/provenance/#go-v1";
const GITHUB: &str = "https://schubydoo.github.io/scratchsmith/latest/provenance/#github-v1";
const LOCAL: &str = "https://schubydoo.github.io/scratchsmith/latest/provenance/#local-v1";

// The names of the dependencies. SLSA gives their list no order.
const SOURCE: &str = "source";
const SYSROOT_IMAGE: &str = "sysroot-image";

// in-toto's name for the `h1:` hash of Go, which it writes in hex.
const GO_HASH: &str = "dirHash1";

/// The predicate. Its JSON Schema has a golden, because others read it.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub(crate) struct Record {
    build_definition: BuildDefinition,
    run_details: RunDetails,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
struct BuildDefinition {
    build_type: &'static str,
    external_parameters: Parameters,
    resolved_dependencies: Vec<Artifact>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(untagged)]
enum Parameters {
    Go {
        source: String,
        platform: String,
        cgo: bool,
    },
    Github {
        source: String,
        asset: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        member: Option<String>,
    },
}

// in-toto's ResourceDescriptor.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct Artifact {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    digest: BTreeMap<&'static str, String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct RunDetails {
    builder: Builder,
    byproducts: Vec<Artifact>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct Builder {
    id: &'static str,
    version: BTreeMap<&'static str, String>,
}

/// The record of the program from `source`, whose bytes in the image are `program`. `sysroot_image` is
/// the value of `--sysroot-image`.
///
/// # Errors
///
/// Fails when `source` lacks a value that its ecosystem always sets, or has a hash in another form.
pub(crate) fn record(
    source: &PackedSource,
    program: &[u8],
    sysroot_image: Option<&str>,
) -> Result<Record> {
    let report = &source.report;
    let mut version = BTreeMap::from([("scratchsmith", env!("CARGO_PKG_VERSION").to_string())]);
    let (build_type, external_parameters, uri, digest) = match report.ecosystem {
        Ecosystem::Go => {
            // A development version of Go goes on with a date.
            let go = report.builder.strip_prefix("host:").unwrap_or_default();
            let go = go.split(' ').find(|word| word.starts_with("go"));
            version.insert("go", go.context("the build names no Go version")?.into());
            let parameters = Parameters::Go {
                source: report.spec.clone(),
                platform: source.platform.clone().context("no platform")?,
                cgo: report.cgo.context("no cgo setting")?,
            };
            // syft names a module in this way too.
            let uri = format!(
                "pkg:golang/{}@{}",
                in_purl(&report.name),
                in_purl(&report.version)
            );
            // Only a hash that the checksum database confirmed: nobody else can look up the others.
            let checked = report.verified.iter().any(|by| by == "go-sumdb");
            let hash = report.digest.as_deref().filter(|_| checked);
            let hash = hash.map(|hash| {
                let hash = hash.strip_prefix("h1:")?;
                let hash = base64::engine::general_purpose::STANDARD
                    .decode(hash)
                    .ok()?;
                Some((GO_HASH, crate::image::hex(hash)))
            });
            let hash = hash.map(|hash| hash.context("the hash of the module has another form"));
            (GO, parameters, uri, hash.transpose()?)
        }
        Ecosystem::Github => {
            let asset = report.asset.clone().context("no release file")?;
            let hash = report.digest.as_deref();
            let hash = hash.and_then(|hash| hash.strip_prefix("sha256:"));
            let hash = hash.context("no hash of the release file")?.to_string();
            let uri = download_url(&report.name, &report.version, &asset);
            let parameters = Parameters::Github {
                source: report.spec.clone(),
                asset,
                member: report.asset_member.clone(),
            };
            (GITHUB, parameters, uri, Some(("sha256", hash)))
        }
    };
    let mut resolved_dependencies = vec![Artifact {
        name: SOURCE.into(),
        uri: Some(uri),
        digest: digest.into_iter().collect(),
    }];
    if let Some(image) = sysroot_image {
        // Without the reference, which can name a host in a private network.
        let pinned = crate::registry::pinned(image)?;
        let digest = pinned.digest().and_then(|digest| digest.split_once(':'));
        let (algorithm, hash) = digest.context("no digest of the root's image")?;
        let algorithm = ["sha256", "sha384", "sha512"]
            .into_iter()
            .find(|known| *known == algorithm)
            .context("an unknown digest of the root's image")?;
        resolved_dependencies.push(Artifact {
            name: SYSROOT_IMAGE.into(),
            uri: None,
            digest: BTreeMap::from([(algorithm, hash.to_string())]),
        });
    }
    let program = Artifact {
        // Its place in the image, never on this host.
        name: source.image_path.to_string_lossy().into_owned(),
        uri: None,
        digest: BTreeMap::from([(
            "sha256",
            crate::image::hex(crate::resolver::sha256(program)),
        )]),
    };
    Ok(Record {
        build_definition: BuildDefinition {
            build_type,
            external_parameters,
            resolved_dependencies,
        },
        run_details: RunDetails {
            builder: Builder { id: LOCAL, version },
            byproducts: vec![program],
        },
    })
}

/// Write the record of the program in the tree at `rootfs` to `to`, for cosign.
///
/// # Errors
///
/// As [`record`], and when the program cannot be read or the file cannot be written.
pub(crate) fn write(
    source: &PackedSource,
    rootfs: &Path,
    sysroot_image: Option<&str>,
    to: &Path,
) -> Result<()> {
    let program = source.image_path.strip_prefix("/");
    let program = rootfs.join(program.unwrap_or(&source.image_path));
    let program = std::fs::read(&program)
        .with_context(|| format!("reading {}", crate::display::printable(&program)))?;
    let record = record(source, &program, sysroot_image)?;
    std::fs::write(to, serde_json::to_vec_pretty(&record)?)
        .with_context(|| format!("writing {}", crate::display::printable(to)))
}

// The address of a release file, which GitHub's API does not show for a private repository.
fn download_url(repository: &str, tag: &str, asset: &str) -> String {
    let mut url = reqwest::Url::parse("https://github.com").expect("a constant address");
    url.path_segments_mut()
        .expect("the address has a path")
        .extend(repository.split('/'))
        .extend(["releases", "download", tag, asset]);
    url.into()
}

// A part of a package URL. The case stays, because Go tells modules apart by it.
fn in_purl(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"/.-_~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests;
