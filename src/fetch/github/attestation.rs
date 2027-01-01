//! The GitHub attestations of a release file (`--asset-attestation`): the list from GitHub's API and
//! the bundles that it names. Both are untrusted input, so each has a fuzz target. Whether one is
//! good is for cosign to say, in `signature`.

use super::{accepted, get, is_https_in, save, Asked, Release, Request, Server};
use crate::display::{escape_for_display, quoted};
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use reqwest::header::{HeaderValue, LINK};
use reqwest::{StatusCode, Url};
use serde::Deserialize;

/// The build provenance that GitHub's own action writes. Other types, such as an SBOM or GitHub's
/// attestation of the release, do not say how the file was built.
pub(super) const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

/// The version of the API whose list has the address of each bundle and not the bundle.
const API_VERSION: &str = "2026-03-10";

/// The most attestations that are read, newest first.
const PAGE: usize = 30;

/// The most a bundle may hold once unpacked.
const UNPACKED_MAX: usize = 1_000_000;

/// The attestations of one file that cosign can check.
pub(super) struct Attestations {
    /// The repository's name as GitHub writes it.
    pub(super) repository: String,
    /// Each passed [`provenance_bundle`]. Newest first, and never empty.
    pub(super) bundles: Vec<Vec<u8>>,
    /// How many cosign cannot check, and why not the newest of them, as the end of a sentence. Empty
    /// when there is none.
    pub(super) unusable: String,
    /// Whether GitHub has more than `PAGE`.
    pub(super) more: bool,
}

/// Get the attestations of the file that `request` names, by its SHA-256.
pub(super) async fn find(
    server: &Server,
    client: &reqwest::Client,
    request: &Request,
    release: &Release,
    token: Option<&HeaderValue>,
) -> Result<Attestations> {
    let spec = &request.spec;
    let repository = release.repository(spec)?;
    let asset = quoted(&request.asset);
    let mut url = server.api.clone();
    url.path_segments_mut()
        .expect("the API address has a path")
        .pop_if_empty()
        .extend(["repos", &spec.owner, &spec.repo, "attestations"])
        .push(&format!("sha256:{}", request.sha256));
    url.query_pairs_mut()
        .append_pair("predicate_type", "provenance")
        .append_pair("per_page", &PAGE.to_string());
    let json = "application/vnd.github+json";
    let response = get(client, url, json, token, Some(API_VERSION)).await?;
    // GitHub answers "none" with an empty list or with a 404. It had the release, so the repository
    // is there.
    let missing = response.status() == StatusCode::NOT_FOUND;
    let none = || {
        let readable = if missing && token.is_some() {
            " that this GITHUB_TOKEN can read"
        } else {
            ""
        };
        format!(
            "GitHub has no build provenance attestation of {asset} (sha256:{}) in \
             {repository}{readable}, so nothing was packed. If the release has a signature file, \
             use --asset-bundle",
            request.sha256
        )
    };
    if missing {
        bail!(none());
    }
    let what = format!("the attestations of {asset}");
    let api = Asked::Api {
        with_token: token.is_some(),
    };
    let response = accepted(response, &what, api).await?;
    let more = response
        .headers()
        .get(LINK)
        .and_then(|link| link.to_str().ok())
        .is_some_and(|link| link.contains("rel=\"next\""));
    let mut body = Vec::new();
    let list = format!("GitHub's list of {what}");
    save(response, &mut body, server.bundle_max, &list).await?;
    let addresses = addresses(&body, server.may_read_bundle)?;
    if addresses.is_empty() {
        bail!(none());
    }

    let what = format!("an attestation of {asset}");
    let mut bundles = Vec::new();
    let mut failed = Vec::new();
    for url in addresses {
        let bundle = async {
            // The address carries its own signature, and the token is for the API only.
            let response = get(client, url, "*/*", None, None).await?;
            let response = accepted(response, &what, Asked::Files).await?;
            let mut packed = Vec::new();
            save(response, &mut packed, server.bundle_max, &what).await?;
            provenance_bundle(&packed)
        };
        // One good attestation is enough, so a bad one does not stop the others.
        match bundle.await {
            Ok(bundle) => bundles.push(bundle),
            Err(e) => failed.push(e),
        }
    }
    let count = failed.len();
    let mut unusable = String::new();
    if let Some(e) = failed.into_iter().next() {
        if bundles.is_empty() {
            return Err(e).with_context(|| {
                format!(
                    "no attestation of {asset} in {repository} can be checked, so nothing was \
                     packed{}. The newest cannot be used",
                    only_newest(more)
                )
            });
        }
        unusable = format!(". {count} more cannot be used (the newest: {e:#})");
    }
    Ok(Attestations {
        repository,
        bundles,
        unusable,
        more,
    })
}

/// The end of a sentence about all attestations, when there are `more`.
pub(super) fn only_newest(more: bool) -> String {
    if more {
        format!(". Only the newest {PAGE} were read")
    } else {
        String::new()
    }
}

// GitHub stores the bundles in Azure. The rule is the domain, as for a release file. Anyone can have a
// host there, but the address comes from GitHub's API, gets no token, and cosign checks the content.
pub(super) fn is_bundle_host(url: &Url) -> bool {
    is_https_in(url, ".blob.core.windows.net")
}

/// Read the API's list of attestations: the address of each bundle, all in the domain where GitHub
/// stores them.
///
/// # Errors
///
/// Fails when `json` is not such a list, or when an address is another.
pub fn parse_attestations(json: &[u8]) -> Result<Vec<Url>> {
    addresses(json, is_bundle_host)
}

fn addresses(json: &[u8], may_read: fn(&Url) -> bool) -> Result<Vec<Url>> {
    #[derive(Deserialize)]
    struct List {
        attestations: Vec<Entry>,
    }
    #[derive(Deserialize)]
    struct Entry {
        bundle_url: String,
    }
    // serde's message can quote an address, which holds a signature that lets anyone read it.
    let Ok(list) = serde_json::from_slice::<List>(json) else {
        bail!("GitHub's answer is not a list of attestations that scratchsmith can read");
    };
    let urls = list.attestations.into_iter().take(PAGE).map(|entry| {
        let Ok(url) = Url::parse(&entry.bundle_url) else {
            bail!("GitHub named no readable address for an attestation");
        };
        if !may_read(&url) {
            bail!(
                "GitHub named {} for an attestation, which is not an https address in \
                 blob.core.windows.net",
                escape_for_display(&url.origin().ascii_serialization())
            );
        }
        Ok(url)
    });
    urls.collect()
}

/// Unpack a stored bundle, and check that it is a Sigstore bundle with a build provenance and an entry
/// in the public transparency log. The result is the bundle for cosign.
///
/// # Errors
///
/// Fails when `packed` is anything else, or holds more than 1 MB.
// cosign 2.5.3 to 3.0.1 exit 0 for another type than the one in `--type`, so the type is checked here.
// The result is written anew, so cosign cannot read another value of a key that is there twice. A key
// that is not known here is refused at the top level and in `dsseEnvelope` only: what
// `verificationMaterial` holds is for cosign to check.
pub fn provenance_bundle(packed: &[u8]) -> Result<Vec<u8>> {
    type Object = serde_json::Map<String, serde_json::Value>;
    #[derive(Deserialize)]
    struct Statement {
        #[serde(rename = "predicateType")]
        predicate_type: String,
    }
    let only = |object: &Object, known: [&str; 3]| object.keys().all(|k| known.contains(&&**k));

    // The length is in front, so it is checked before the memory is taken.
    let Ok(size) = snap::raw::decompress_len(packed) else {
        bail!("it is not in the snappy format");
    };
    if size > UNPACKED_MAX {
        bail!("it unpacks to more than the limit of 1 MB");
    }
    let Ok(json) = snap::raw::Decoder::new().decompress_vec(packed) else {
        bail!("it is not in the snappy format");
    };
    let Ok(bundle) = serde_json::from_slice::<Object>(&json) else {
        bail!("it is not a Sigstore bundle, which is a JSON object");
    };
    let envelope = bundle
        .get("dsseEnvelope")
        .and_then(serde_json::Value::as_object)
        .filter(|envelope| {
            only(
                &bundle,
                ["mediaType", "verificationMaterial", "dsseEnvelope"],
            ) && only(envelope, ["payload", "payloadType", "signatures"])
                && envelope.get("payloadType") == Some(&"application/vnd.in-toto+json".into())
        });
    let statement = envelope
        .and_then(|envelope| envelope.get("payload")?.as_str())
        .and_then(|payload| {
            base64::engine::general_purpose::STANDARD
                .decode(payload)
                .ok()
        })
        // serde skips the text of a field that `Statement` has not, also if it is no UTF-8. cosign
        // could read such a statement in another way.
        .filter(|payload| serde_json::from_slice::<Object>(payload).is_ok())
        .and_then(|payload| serde_json::from_slice::<Statement>(&payload).ok());
    let Some(Statement { predicate_type }) = statement else {
        bail!("it is not a Sigstore bundle with an in-toto attestation");
    };
    if predicate_type != PREDICATE_TYPE {
        let kind: String = predicate_type.chars().take(200).collect();
        bail!(
            "it is no build provenance ({PREDICATE_TYPE}), but {}",
            quoted(&kind)
        );
    }
    let logged = bundle
        .get("verificationMaterial")
        .and_then(|material| material.get("tlogEntries")?.as_array())
        .is_some_and(|entries| !entries.is_empty());
    if !logged {
        bail!(
            "it has no entry in the public transparency log. GitHub makes none for a \
             repository that is private when the file is built, and scratchsmith does not support \
             that"
        );
    }
    serde_json::to_vec(&bundle).context("writing the attestation for cosign")
}
