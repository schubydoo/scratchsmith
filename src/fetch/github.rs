//! `pack github <owner>/<repo>@<tag>`: download one file of a GitHub release, prove its SHA-256
//! against the hash the user gave, and take the program out of it. The hash is compared before
//! anything reads the file's content. The spec, the release's JSON and the archive are untrusted
//! input, so each has a fuzz target. With a signer named, cosign checks the file too, in `signature`,
//! by a file of the release or by GitHub's attestation, which `attestation` gets.

mod attestation;
mod pattern;
mod signature;

pub use attestation::{parse_attestations, provenance_bundle};
pub use signature::{require_file_signature, Signer};

use super::{is_safe_name, size_of, Ecosystem, Fetched, PackedSource, SourceReport, IMAGE_BIN_DIR};
use crate::display::{escape_if_line_breaking, printable, quoted, quoted_char};
use crate::unpack::shown_archive_text as shown;
use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, LOCATION};
use reqwest::{Response, StatusCode, Url};
use serde::Deserialize;
use sha2::Digest;
use signature::By;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a server may go quiet while it answers.
const READ_TIMEOUT: Duration = Duration::from_mins(1);

/// The most of an error's body that is read for its message.
const ANSWER_MAX: u64 = 64 << 10;

/// The most file names one error lists.
const LISTED: usize = 30;

const EXAMPLE: &str = "Pass <owner>/<repo>@<tag>, such as cli/cli@v2.80.0";

/// A parsed GitHub source spec, `<owner>/<repo>@<tag>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSpec {
    /// The spec as given.
    pub spec: String,
    pub owner: String,
    pub repo: String,
    /// The release's exact tag.
    pub tag: String,
}

/// Parse a GitHub source spec.
///
/// # Errors
///
/// The error is the message to show, when `spec` is not a repository with an exact tag.
pub fn parse_release_spec(spec: &str) -> std::result::Result<ReleaseSpec, String> {
    let bad = |why: &str| Err(format!("the GitHub source {} {why}", quoted(spec)));
    // Printable ASCII only, so no message, label or report line below can be forged.
    if let Some(c) = spec.chars().find(|c| !c.is_ascii_graphic()) {
        return bad(&format!("has the character {}. {EXAMPLE}", quoted_char(c)));
    }
    // The first `@`: a repository name holds none, and a tag can (`pkg@1.2.3`).
    let (path, tag) = spec.split_once('@').unwrap_or((spec, ""));
    let Some((owner, repo)) = repository_parts(path) else {
        return bad(&format!("does not name a repository. {EXAMPLE}"));
    };
    if tag.is_empty() {
        return bad(&format!("has no tag. {EXAMPLE}"));
    }
    if tag == "latest" {
        return bad("names no exact release, because `latest` moves. Pass the release's tag");
    }
    if !is_git_tag(tag) {
        return bad(&format!("has a tag that Git does not allow. {EXAMPLE}"));
    }
    Ok(ReleaseSpec {
        spec: spec.to_string(),
        owner: owner.to_string(),
        repo: repo.to_string(),
        tag: tag.to_string(),
    })
}

/// The owner and the name in `<owner>/<repo>`.
pub(crate) fn repository_parts(path: &str) -> Option<(&str, &str)> {
    let name = |s: &str, more: &str| {
        !s.is_empty()
            && !matches!(s, "." | "..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
    };
    path.split_once('/')
        .filter(|(owner, repo)| name(owner, "-_") && name(repo, "-_."))
}

/// Check a `repository` that the user named for a signature. `flag` names the option.
///
/// # Errors
///
/// The error is the message to show, when it is not `OWNER/REPO`.
pub(crate) fn check_repository(repository: &str, flag: &str) -> std::result::Result<(), String> {
    if repository_parts(repository).is_none() {
        return Err(format!(
            "{flag} takes a GitHub repository as OWNER/REPO, such as cli/cli, not {}",
            quoted(repository)
        ));
    }
    Ok(())
}

// The rules of `git check-ref-format` for text that is printable ASCII already. No release can
// have another tag, and a `.` or `..` part would climb in the URL path.
fn is_git_tag(tag: &str) -> bool {
    !tag.contains(['~', '^', ':', '?', '*', '[', '\\'])
        && !tag.contains("..")
        && !tag.contains("@{")
        && !tag.ends_with('.')
        && tag.split('/').all(|part| {
            !part.is_empty() && !part.starts_with('.') && part.strip_suffix(".lock").is_none()
        })
}

/// The API address of the release that `spec` names. Each part is one path segment, so a `/`, `#`
/// or `%` in a tag is escaped.
///
/// # Panics
///
/// When `api` cannot have a path, as a `data:` URL.
#[must_use]
pub fn release_url(api: &Url, spec: &ReleaseSpec) -> Url {
    let mut url = api.clone();
    url.path_segments_mut()
        .expect("the API address has a path")
        .pop_if_empty()
        .extend(["repos", &spec.owner, &spec.repo, "releases", "tags"])
        .push(&spec.tag);
    url
}

/// What names the file, its hash and its signer: the `--asset`, `--asset-*` and `--sha256` flags,
/// or the `[fetch]` keys.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Options {
    pub asset: Option<String>,
    pub member: Option<String>,
    pub sha256: Option<String>,
    pub certificate_identity: Option<String>,
    pub certificate_identity_regexp: Option<String>,
    pub certificate_oidc_issuer: Option<String>,
    pub certificate_github_workflow_repository: Option<String>,
    pub bundle: Option<String>,
    pub attestation: bool,
}

impl Options {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// These options over `base`, such as the flags over the config's keys.
    pub(crate) fn or(self, mut base: Self) -> Self {
        // Two forms of one value, so either flag replaces both keys.
        if self.certificate_identity.is_some() || self.certificate_identity_regexp.is_some() {
            base.certificate_identity = None;
            base.certificate_identity_regexp = None;
        }
        // Two proofs of the signer, so either flag replaces both keys too.
        if self.bundle.is_some() || self.attestation {
            base.bundle = None;
            base.attestation = false;
        }
        // It is for a bundle only, and no flag can clear the key.
        if self.attestation {
            base.certificate_github_workflow_repository = None;
        }
        // A file that is no archive has no member, and no flag can clear the key.
        if self.asset.as_deref().is_some_and(|a| !is_archive(a)) {
            base.member = None;
        }
        Self {
            asset: self.asset.or(base.asset),
            member: self.member.or(base.member),
            sha256: self.sha256.or(base.sha256),
            certificate_identity: self.certificate_identity.or(base.certificate_identity),
            certificate_identity_regexp: self
                .certificate_identity_regexp
                .or(base.certificate_identity_regexp),
            certificate_oidc_issuer: self
                .certificate_oidc_issuer
                .or(base.certificate_oidc_issuer),
            certificate_github_workflow_repository: self
                .certificate_github_workflow_repository
                .or(base.certificate_github_workflow_repository),
            bundle: self.bundle.or(base.bundle),
            attestation: self.attestation || base.attestation,
        }
    }
}

/// Where the source is named. A source on the command line replaces the whole `[fetch]` table, so
/// an error names the table's keys only when the source is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedIn {
    CommandLine,
    Config,
}

impl NamedIn {
    // The rest of a sentence that names a flag to pass.
    fn or_set(self, key: &str) -> String {
        match self {
            Self::CommandLine => String::new(),
            Self::Config => format!(", or set `{key}` in [fetch]"),
        }
    }

    // A flag with a bad value, which the config's key can hold too.
    fn flag(self, flag: &str, key: &str) -> String {
        match self {
            Self::CommandLine => flag.to_string(),
            Self::Config => format!("{flag} (or `{key}` in [fetch])"),
        }
    }
}

/// A checked request for one release file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    spec: ReleaseSpec,
    named_in: NamedIn,
    asset: String,
    member: Option<String>,
    /// 64 lower-case hex digits.
    sha256: String,
    signature: Option<signature::Check>,
}

impl Request {
    /// Check a source spec and its options.
    ///
    /// # Errors
    ///
    /// The error is the message to show, when the spec or an option is missing or not valid.
    pub fn new(
        spec: &str,
        options: Options,
        named_in: NamedIn,
    ) -> std::result::Result<Self, String> {
        let spec = parse_release_spec(spec)?;
        let signature = signature::Check::new(&options, named_in)?;
        let asset = options.asset.ok_or_else(|| {
            format!(
                "a GitHub source needs the name of the release file. Pass --asset <NAME>{}",
                named_in.or_set("asset")
            )
        })?;
        let sha256 = options.sha256.ok_or_else(|| {
            format!(
                "a GitHub source needs the SHA-256 of the release file. Pass --sha256 <HEX>{}. \
                 GitHub shows the hash beside the file on the release page",
                named_in.or_set("sha256")
            )
        })?;
        // GitHub shows a hash as `sha256:<hex>`, and so does the report.
        let hex = sha256.strip_prefix("sha256:").unwrap_or(&sha256);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "{} takes 64 hex digits, with or without `sha256:` in front, not {}",
                named_in.flag("--sha256", "sha256"),
                quoted(&sha256)
            ));
        }
        let member_flag = named_in.flag("--asset-member", "asset-member");
        if is_archive(&asset) {
            if let Some(member) = &options.member {
                let name = member_key(member.as_bytes()).and_then(|key| program_name(&key));
                if name.is_none() {
                    return Err(format!(
                        "{member_flag} takes the path of the program in the archive, such as \
                         bin/tool, not {}",
                        quoted(member)
                    ));
                }
            }
        } else if options.member.is_some() {
            return Err(format!(
                "{member_flag} names a file in a .tar.gz or .tgz archive, and the release file \
                 {} is neither",
                quoted(&asset)
            ));
        } else if !is_safe_name(&asset) {
            return Err(format!(
                "{} takes the plain name of a release file, not {}",
                named_in.flag("--asset", "asset"),
                quoted(&asset)
            ));
        }
        Ok(Self {
            spec,
            named_in,
            asset,
            member: options.member,
            sha256: hex.to_ascii_lowercase(),
            signature,
        })
    }

    /// Ask the installed cosign for its Go version, if an older Go can misread the pattern for the
    /// signer. No other pattern starts cosign here. Call it before [`fetch`].
    ///
    /// # Errors
    ///
    /// The error is the message to show, when that cosign is not known to read the pattern.
    pub fn check_installed_cosign(&mut self) -> std::result::Result<(), String> {
        self.signature.as_mut().map_or(Ok(()), |check| {
            check.check_installed_cosign(signature::VERSION_LIMIT)
        })
    }

    /// As [`Request::check_installed_cosign`], for a cosign whose `version --json` prints `json`.
    /// Public for the `github_spec` fuzz target.
    ///
    /// # Errors
    ///
    /// As there.
    pub fn check_cosign_version(&self, json: &[u8]) -> std::result::Result<(), String> {
        let check = self.signature.as_ref();
        check.map_or(Ok(()), |check| check.check_cosign_version(json))
    }
}

fn is_archive(asset: &str) -> bool {
    // GitHub's names are case-sensitive, and so is this.
    [".tar.gz", ".tgz"].iter().any(|end| asset.ends_with(end))
}

/// A release as the GitHub API describes it: only what the download needs.
#[derive(Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    /// Its page, `https://github.com/<owner>/<repo>/releases/...`.
    pub html_url: Option<String>,
    pub assets: Vec<Asset>,
}

/// One file of a release.
#[derive(Debug, Deserialize)]
pub struct Asset {
    /// The number the download address is built from. The addresses in the JSON are not used.
    pub id: u64,
    pub name: String,
    pub size: u64,
}

/// Read the API's description of a release.
///
/// # Errors
///
/// Fails when `json` is not one.
pub fn parse_release(json: &[u8]) -> Result<Release> {
    serde_json::from_slice(json).map_err(|e| {
        let e = e.to_string();
        anyhow::anyhow!(
            "reading GitHub's description of the release: {}",
            escape_if_line_breaking(&e)
        )
    })
}

impl Release {
    /// The repository's name as GitHub writes it. GitHub ignores the case of the name in a request, and
    /// cosign does not when it compares the name in a certificate. Public for the `github_release` fuzz
    /// target.
    ///
    /// # Errors
    ///
    /// Fails when the release does not say that it is in the repository of `spec`.
    #[doc(hidden)]
    pub fn repository(&self, spec: &ReleaseSpec) -> Result<String> {
        let given = format!("{}/{}", spec.owner, spec.repo);
        self.html_url
            .as_deref()
            .and_then(|url| url.strip_prefix("https://github.com/"))
            .and_then(|path| path.split_once("/releases/"))
            .map(|(name, _)| name.to_string())
            .filter(|name| name.eq_ignore_ascii_case(&given))
            .with_context(|| {
                format!(
                    "GitHub's description of the release does not say that it is in {given}, so its \
                     attestations were not read"
                )
            })
    }

    /// The file named exactly `name`.
    ///
    /// # Errors
    ///
    /// Fails when the release has none, and lists the files it has.
    pub fn asset(&self, name: &str) -> Result<&Asset> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .with_context(|| {
                let mut names = Names::default();
                for asset in &self.assets {
                    names.add(&asset.name);
                }
                format!(
                    "the release {} has no file {}. Its files: {names}",
                    shown(&self.tag_name),
                    quoted(name)
                )
            })
    }
}

// Untrusted names for an error: the first `LISTED`, and how many more there are.
#[derive(Default)]
struct Names {
    shown: Vec<String>,
    count: usize,
}

impl Names {
    fn add(&mut self, name: &str) {
        if self.shown.len() < LISTED {
            self.shown.push(shown(name));
        }
        self.count += 1;
    }
}

impl std::fmt::Display for Names {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.count == 0 {
            return f.write_str("none");
        }
        f.write_str(&self.shown.join(", "))?;
        match self.count - self.shown.len() {
            0 => Ok(()),
            more => write!(f, ", and {more} more"),
        }
    }
}

// The server to ask and what a download may take, so a test can point it at itself.
struct Server {
    api: Url,
    /// Whether the API may send the download on to this address.
    may_follow: fn(&Url) -> bool,
    /// Whether the API may name this address for an attestation.
    may_read_bundle: fn(&Url) -> bool,
    /// The most a release's JSON may hold. The 683 files of the release 20250918 of
    /// astral-sh/python-build-standalone take more than 1 MB.
    release_max: u64,
    /// The most a release file may hold.
    asset_max: u64,
    /// The most a signature bundle, a stored attestation or the list of attestations may hold.
    bundle_max: u64,
    /// The most an archive may unpack to.
    unpacked_max: u64,
    /// How long all requests together may take.
    limit: Duration,
    /// How long cosign may check the attestations, all together, or a signature in one run.
    check_limit: Duration,
}

impl Server {
    fn github() -> Self {
        Self {
            api: Url::parse("https://api.github.com").expect("a constant address"),
            may_follow: is_asset_host,
            may_read_bundle: attestation::is_bundle_host,
            release_max: 16_000_000,
            asset_max: 500_000_000,
            bundle_max: 1_000_000,
            unpacked_max: 2_000_000_000,
            limit: Duration::from_mins(30),
            check_limit: Duration::from_mins(10),
        }
    }
}

// GitHub sends a download on to a host of this domain, such as `release-assets.`. The rule is the
// domain, so another host name in it still works.
fn is_asset_host(url: &Url) -> bool {
    is_https_in(url, ".githubusercontent.com")
}

fn is_https_in(url: &Url, domain: &str) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str().is_some_and(|host| host.ends_with(domain))
}

/// Download the release file that `request` names, check its hash, and take the program out of it.
///
/// # Errors
///
/// Fails when [`Request::check_installed_cosign`] did not pass yet for a pattern that needs it, when
/// the release or the file is missing, when a limit is passed, when the hash is not the
/// one in `request`, when the file has no signature or GitHub attestation by the signer in
/// `request`, and when it holds no program that can be picked. Nothing stays on disk.
pub fn fetch(request: &Request) -> Result<Fetched> {
    fetch_from(&Server::github(), request, |key| std::env::var(key).ok())
}

fn fetch_from(
    server: &Server,
    request: &Request,
    var: impl Fn(&str) -> Option<String>,
) -> Result<Fetched> {
    let started = Instant::now();
    let Request { spec, asset, .. } = request;
    if let Some(check) = &request.signature {
        if let Some(needs) = &check.needs_newer_go {
            bail!(crate::error::UsageError(needs.clone()));
        }
        crate::supplychain::check_cosign_to_verify_a_file()?;
    }
    let (token, mut warnings) = token(var)?;
    let client = client()?;
    // It has no name, so it is gone however this process ends. The copy for cosign has one, see
    // `signature::Check::run`.
    let mut file = tempfile::tempfile().context("creating a temporary file for the download")?;
    crate::stderr::line(format_args!(
        "downloading {} from the release {}",
        quoted(asset),
        spec.spec
    ));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("tokio runtime for the download")?;
    let downloaded = runtime
        .block_on(async {
            let download = download(server, &client, request, token.as_ref(), &mut file);
            tokio::time::timeout(server.limit, download).await
        })
        .with_context(|| {
            format!(
                "the download of {} took longer than {}, so it was stopped",
                quoted(asset),
                crate::proc::limit_text(server.limit)
            )
        })
        .and_then(|downloaded| downloaded);
    if downloaded.is_err() {
        // A failed run has no report to carry them, and a token kept back can be the reason.
        for warning in &warnings {
            crate::stderr::line(format_args!("warning: {warning}"));
        }
    }
    let (digest, proof) = downloaded?;
    if digest != request.sha256 {
        bail!(
            "the SHA-256 of {} is {digest}, not the {} you gave. The file was not opened. Check \
             the hash on the release page: a file that changed after the release is a reason to \
             stop",
            quoted(asset),
            request.sha256
        );
    }
    let mut verified = vec!["user-sha256".to_string()];
    let signer = match &request.signature {
        Some(check) => {
            let proof = proof.context("the proof of the signer was not downloaded")?;
            let (verified_by, signer, warning) =
                proof.check(server, check, asset, &digest, &mut file)?;
            verified.push(verified_by.to_string());
            warnings.extend(warning);
            Some(signer)
        }
        None => None,
    };

    let dir =
        crate::proc::DirAtSignal::new(|| crate::tempdir::private_tempdir("scratchsmith-github-"))
            .context("creating a directory for the program")?;
    let (binary, name, member) = take_program(server, request, file, dir.path())?;
    let version = spec.tag.clone();
    let repository = format!("{}/{}", spec.owner, spec.repo);
    let labels = vec![
        format!("org.opencontainers.image.source=https://github.com/{repository}"),
        format!("org.opencontainers.image.version={version}"),
    ];
    let size = size_of(&binary)?;
    Ok(Fetched {
        binary,
        source: PackedSource {
            image_path: Path::new(IMAGE_BIN_DIR).join(name),
            size,
            platform: None,
            report: SourceReport {
                ecosystem: Ecosystem::Github,
                spec: spec.spec.clone(),
                name: repository,
                version,
                asset: Some(asset.clone()),
                asset_member: member,
                digest: Some(format!("sha256:{digest}")),
                builder: "none".to_string(),
                verified,
                signer,
                cgo: None,
                confinement: None,
            },
            fetch_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        },
        warnings,
        labels,
        _dir: dir,
    })
}

// `GITHUB_TOKEN` as a header, and a warning when it is kept back. On a runner of a GitHub
// Enterprise server the token is that server's, and github.com must never see it.
fn token(var: impl Fn(&str) -> Option<String>) -> Result<(Option<HeaderValue>, Vec<String>)> {
    let Some(token) = var("GITHUB_TOKEN").filter(|t| !t.trim().is_empty()) else {
        return Ok((None, Vec::new()));
    };
    for (key, github) in [
        ("GITHUB_SERVER_URL", "https://github.com"),
        ("GITHUB_API_URL", "https://api.github.com"),
    ] {
        let other = var(key)
            .filter(|url| !url.is_empty())
            .is_some_and(|url| !url.trim_end_matches('/').eq_ignore_ascii_case(github));
        if other {
            let kept = format!(
                "GITHUB_TOKEN was not used, because {key} names another server than {github}, so \
                 the token is not for github.com"
            );
            return Ok((None, vec![kept]));
        }
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
        .ok()
        .context("GITHUB_TOKEN holds a character that no token has")?;
    header.set_sensitive(true);
    Ok((Some(header), Vec::new()))
}

// Follows no redirect by itself: `download` follows the one it expects, with no token. The trust
// rules are those of `registry_clients`: the system's store, the user's own, or as a last resort
// the bundled roots, with a warning.
fn client() -> Result<reqwest::Client> {
    let builder = || {
        reqwest::Client::builder()
            .user_agent(concat!("scratchsmith/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            // reqwest sets 30 seconds, and then one lost keepalive probe ends a download before
            // `READ_TIMEOUT`.
            .tcp_user_timeout(None)
            .redirect(reqwest::redirect::Policy::none())
            // The hash is of the file's own bytes, never of a decoded body.
            .no_gzip()
    };
    let system = match builder().build() {
        Ok(client) => return Ok(client),
        Err(e) => anyhow::Error::from(e),
    };
    if let Some(var) = crate::registry::explicit_trust_store(|v| std::env::var_os(v).is_some()) {
        return Err(system).with_context(|| {
            format!(
                "building the HTTPS client; {var} is set, so scratchsmith does not fall back to \
                 its bundled CA roots. Fix what it points at, or unset it"
            )
        });
    }
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|der| reqwest::Certificate::from_der(der))
        .collect::<reqwest::Result<Vec<_>>>()
        .context("reading the bundled CA roots")?;
    let client = builder()
        .tls_certs_only(roots)
        .build()
        .context("building the HTTPS client with the bundled CA roots")?;
    crate::stderr::line(format_args!(
        "warning: the system CA trust store could not be used ({system:#}), so TLS uses the \
         Mozilla root certificates bundled with scratchsmith. Set SSL_CERT_FILE to use your own."
    ));
    Ok(client)
}

// What shows who signed the file, before cosign checked it.
enum Proof {
    /// The release's signature bundle.
    Bundle {
        name: String,
        json: Vec<u8>,
        /// The repository of the release, as GitHub writes it.
        repository: String,
    },
    Attestations(attestation::Attestations),
}

impl Proof {
    // Have cosign check it for the release file `asset`, with its content and its SHA-256. The result is
    // the report's name for the check, the signer, and a warning.
    fn check(
        &self,
        server: &Server,
        check: &signature::Check,
        asset: &str,
        digest: &str,
        file: &mut File,
    ) -> Result<(&'static str, Signer, Option<String>)> {
        let limit = server.check_limit;
        match self {
            Self::Bundle {
                name,
                json,
                repository,
            } => {
                let (signer, warning) = check.run(asset, file, name, json, repository, limit)?;
                Ok(("cosign-identity", signer, warning))
            }
            Self::Attestations(found) => {
                let signer = check.run_attestations(asset, digest, found, limit)?;
                Ok(("github-attestation", signer, None))
            }
        }
    }
}

// Write the release file to `out`, and return its SHA-256 and the proof of its signer, if one is asked
// for.
async fn download(
    server: &Server,
    client: &reqwest::Client,
    request: &Request,
    token: Option<&HeaderValue>,
    out: &mut File,
) -> Result<(String, Option<Proof>)> {
    let spec = &request.spec;
    let url = release_url(&server.api, spec);
    let json = get(client, url, "application/vnd.github+json", token, None).await?;
    if json.status().is_redirection() {
        bail!(
            "the repository {}/{} has moved. Pass the name it has now",
            spec.owner,
            spec.repo
        );
    }
    let what = format!("the release {}", spec.spec);
    let api = Asked::Api {
        with_token: token.is_some(),
    };
    let json = accepted(json, &what, api).await?;
    let mut body = Vec::new();
    let what = "GitHub's description of the release";
    save(json, &mut body, server.release_max, what).await?;
    let release = parse_release(&body)?;
    if release.tag_name != spec.tag {
        bail!(
            "GitHub answered with the release {}, not {}",
            shown(&release.tag_name),
            spec.tag
        );
    }
    let asset = release.asset(&request.asset)?;
    let what = format!("the release file {}", quoted(&request.asset));
    check_size(asset.size, server.asset_max, &what)?;
    // First, so that a file with no usable proof fails before the larger download.
    let proof = match request.signature.as_ref().map(|check| &check.by) {
        Some(By::Bundle(name)) => {
            let asset = release.asset(name)?;
            let what = format!("the signature bundle {}", quoted(name));
            let response = open(server, client, spec, asset, &what, token).await?;
            let mut body = Vec::new();
            save(response, &mut body, server.bundle_max, &what).await?;
            require_file_signature(&body).with_context(|| format!("reading {what}"))?;
            // This check has no error for a description without the name, as before 2.11.
            let repository = release.repository(spec);
            Some(Proof::Bundle {
                name: name.clone(),
                json: body,
                repository: repository.unwrap_or_else(|_| format!("{}/{}", spec.owner, spec.repo)),
            })
        }
        Some(By::Attestation) => {
            let found = attestation::find(server, client, request, &release, token).await?;
            Some(Proof::Attestations(found))
        }
        None => None,
    };

    let response = open(server, client, spec, asset, &what, token).await?;
    let mut hashed = Hashed {
        out,
        hash: sha2::Sha256::new(),
    };
    save(response, &mut hashed, server.asset_max, &what).await?;
    Ok((crate::image::hex(hashed.hash.finalize()), proof))
}

// Ask for one file of a release, `what` in an error.
async fn open(
    server: &Server,
    client: &reqwest::Client,
    spec: &ReleaseSpec,
    asset: &Asset,
    what: &str,
    token: Option<&HeaderValue>,
) -> Result<Response> {
    let mut url = server.api.clone();
    url.path_segments_mut()
        .expect("the API address has a path")
        .pop_if_empty()
        .extend(["repos", &spec.owner, &spec.repo, "releases", "assets"])
        .push(&asset.id.to_string());
    let binary = "application/octet-stream";
    let mut response = get(client, url.clone(), binary, token, None).await?;
    let mut asked = Asked::Api {
        with_token: token.is_some(),
    };
    if response.status().is_redirection() {
        let to = response
            .headers()
            .get(LOCATION)
            .and_then(|to| to.to_str().ok())
            .and_then(|to| url.join(to).ok())
            .with_context(|| format!("GitHub sent {what} on to no readable address"))?;
        if !(server.may_follow)(&to) {
            bail!(
                "GitHub sent {what} on to {}, which is not an https address in \
                 githubusercontent.com",
                // Only the origin: the rest of the address can hold a signature.
                shown(&to.origin().ascii_serialization())
            );
        }
        // The address carries its own signature, and the token is for the API only.
        response = get(client, to, binary, None, None).await?;
        asked = Asked::Files;
        if response.status().is_redirection() {
            bail!("the server of {what} sent it on again, which scratchsmith does not follow");
        }
    }
    accepted(response, what, asked).await
}

struct Hashed<W> {
    out: W,
    hash: sha2::Sha256,
}

impl<W: Write> Write for Hashed<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

async fn get(
    client: &reqwest::Client,
    url: Url,
    accept: &'static str,
    token: Option<&HeaderValue>,
    api_version: Option<&'static str>,
) -> Result<Response> {
    let host = url.host_str().unwrap_or_default().to_string();
    let mut request = client.get(url).header(ACCEPT, accept);
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, token);
    }
    if let Some(version) = api_version {
        request = request.header("x-github-api-version", version);
    }
    request
        .send()
        .await
        // The address of a download holds a signature that lets anyone fetch the file.
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("connecting to {}", escape_if_line_breaking(&host)))
}

fn check_size(size: u64, max: u64, what: &str) -> Result<()> {
    if size > max {
        bail!(
            "{what} is larger than the limit of {}",
            crate::report::human_size(max)
        );
    }
    Ok(())
}

// Write a body to `out`, at most `max` bytes of it.
async fn save(mut body: Response, out: &mut impl Write, max: u64, what: &str) -> Result<()> {
    let mut size = 0;
    while let Some(chunk) = body
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("downloading {what}"))?
    {
        size += chunk.len() as u64;
        check_size(size, max, what)?;
        out.write_all(&chunk)
            .with_context(|| format!("writing {what} to a temporary file"))?;
    }
    Ok(())
}

// The body of the API's errors.
#[derive(Deserialize)]
struct Answer {
    message: String,
}

// The server that answered.
#[derive(Clone, Copy)]
enum Asked {
    Api {
        with_token: bool,
    },
    /// The host that the API sends a download on to. It never gets the token, so no error of it is
    /// about one.
    Files,
}

// The response when it is a success. Otherwise an error that tells a rate limit and a refused
// token from a missing release.
async fn accepted(response: Response, what: &str, asked: Asked) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if is_rate_limit(status, response.headers()) {
        let wait = wait_minutes(response.headers()).map_or_else(
            || "Try again later".to_string(),
            |minutes| format!("Try again in {minutes} min"),
        );
        let hint = match asked {
            Asked::Api { with_token: false } => ", or set GITHUB_TOKEN, which raises the limit",
            _ => "",
        };
        bail!("GitHub's rate limit stopped the request for {what} ({status}). {wait}{hint}");
    }
    match (status, asked) {
        (StatusCode::NOT_FOUND, Asked::Api { with_token: true }) => bail!(
            "GitHub has no {what} that this GITHUB_TOKEN can read ({status})",
            what = what.trim_start_matches("the ")
        ),
        (StatusCode::NOT_FOUND, Asked::Api { with_token: false }) => bail!(
            "GitHub has no public {what} ({status}). For a private repository, set GITHUB_TOKEN",
            what = what.trim_start_matches("the ")
        ),
        (StatusCode::UNAUTHORIZED, Asked::Api { with_token: true }) => {
            bail!("GitHub refused the GITHUB_TOKEN ({status}). Set a valid one, or unset it")
        }
        _ => {}
    }
    let mut body = Vec::new();
    let read = save(response, &mut body, ANSWER_MAX, "the answer").await;
    let said = read
        .ok()
        .and_then(|()| serde_json::from_slice::<Answer>(&body).ok())
        .map_or_else(String::new, |answer| {
            format!(": {}", shown(&answer.message))
        });
    let who = match asked {
        Asked::Api { .. } => "GitHub",
        Asked::Files => "GitHub's file server",
    };
    bail!("{who} refused the request for {what} ({status}){said}")
}

fn is_rate_limit(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (headers.contains_key("retry-after")
                || headers
                    .get("x-ratelimit-remaining")
                    .is_some_and(|left| left == "0")))
}

// The minutes until the limit ends, rounded up: `retry-after` in seconds, or the reset time.
fn wait_minutes(headers: &HeaderMap) -> Option<u64> {
    let number = |key: &str| headers.get(key)?.to_str().ok()?.parse::<u64>().ok();
    let seconds = number("retry-after").or_else(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        number("x-ratelimit-reset")?.checked_sub(now.ok()?.as_secs())
    })?;
    Some(seconds.div_ceil(60).max(1))
}

// Put the program from the checked `file` into `dir`. Returns its path, its name and the archive
// member it came from.
fn take_program(
    server: &Server,
    request: &Request,
    mut file: File,
    dir: &Path,
) -> Result<(PathBuf, String, Option<String>)> {
    let part = dir.join("part");
    let mut out = File::create(&part).with_context(|| format!("creating {}", printable(&part)))?;
    file.rewind().context("reading the download")?;
    let (name, member) = if is_archive(&request.asset) {
        // A gzip file can hold several parts, and a reader of only the first would cut the tar.
        let tar = Capped {
            inner: flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file)),
            left: server.unpacked_max,
            max: server.unpacked_max,
        };
        let wanted = request.member.as_deref();
        let member = extract_member(tar, wanted, request.named_in, &mut out)
            .with_context(|| format!("reading the archive {}", quoted(&request.asset)))?;
        (member.name, Some(member.path))
    } else {
        // Written twice, because nothing with a name may exist before the hash comparison.
        std::io::copy(&mut file, &mut out).context("copying the download")?;
        (request.asset.clone(), None)
    };
    // Whatever the archive says and the umask is: no setuid bit, and readable by the image's user.
    out.set_permissions(std::fs::Permissions::from_mode(0o755))
        .context("setting the program's mode")?;
    drop(out);
    let mut magic = Vec::new();
    File::open(&part)
        .and_then(|f| f.take(4).read_to_end(&mut magic))
        .context("reading the program")?;
    if magic != b"\x7fELF" {
        bail!(
            "{} is not an ELF program. pack github takes a release file that is the program \
             itself, or a .tar.gz or .tgz archive that holds it",
            quoted(member.as_ref().unwrap_or(&request.asset))
        );
    }
    let binary = dir.join(&name);
    std::fs::rename(&part, &binary)
        .with_context(|| format!("renaming the program to {}", printable(&binary)))?;
    Ok((binary, name, member))
}

// Fails once more than `max` bytes come out, so a small archive cannot fill the disk.
struct Capped<R> {
    inner: R,
    left: u64,
    max: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self.left.checked_sub(n as u64).ok_or_else(|| {
            let max = crate::report::human_size(self.max);
            std::io::Error::other(format!("it unpacks to more than the limit of {max}"))
        })?;
        Ok(n)
    }
}

/// The file that `extract_member` took.
#[derive(Debug, PartialEq, Eq)]
pub struct Member {
    /// Its path in the archive, with no `.` part.
    pub path: String,
    /// Its file name, one plain path element.
    pub name: String,
}

/// Copy one regular file out of a tar stream: the one at `wanted`, or the only one there is. No
/// other entry is written anywhere, so what their paths and links point at does not matter.
///
/// # Errors
///
/// Fails when that file is missing, not a plain regular file, there twice or cut short, and when
/// `wanted` is `None` and the archive holds more than one. `out` can then hold part of a file.
pub fn extract_member(
    tar: impl Read,
    wanted: Option<&str>,
    named_in: NamedIn,
    out: &mut impl Write,
) -> Result<Member> {
    let escape = crate::unpack::escape_tar_err;
    let key = wanted.map(|path| member_key(path.as_bytes()).unwrap_or_default());
    let mut archive = tar::Archive::new(crate::unpack::bound_archive_meta(tar));
    let mut found: Option<Result<Member>> = None;
    let mut files = Names::default();
    let mut programs = Names::default();
    for entry in archive.entries().map_err(escape)? {
        let mut entry = entry.map_err(escape)?;
        let path = entry.path_bytes().into_owned();
        // tar reads a file whose name ends in `/` as a directory, as old archives write one.
        let regular = entry.header().entry_type().is_file() && !path.ends_with(b"/");
        if regular {
            let name = String::from_utf8_lossy(&path);
            files.add(&name);
            if entry.header().mode().is_ok_and(|mode| mode & 0o111 != 0) {
                programs.add(&name);
            }
        }
        let picked = match &key {
            Some(key) => member_key(&path).as_ref() == Some(key),
            None => regular && found.is_none(),
        };
        if !picked {
            continue;
        }
        let shown_path = shown(&String::from_utf8_lossy(&path));
        if found.is_some() {
            bail!("it holds {shown_path} more than once, so which one is meant is unclear");
        }
        if !regular {
            bail!("{shown_path} is not a regular file (a link, a directory or a device)");
        }
        let member = copy_member(&mut entry, &path, out).with_context(|| shown_path);
        found = Some(match key {
            Some(_) => Ok(member?),
            // Kept until the archive is known to hold no other file.
            None => member,
        });
    }
    let more_than_one = files.count > 1;
    // Many archives hold more manual pages than a message can list.
    let list = match programs.count {
        0 => format!("Its files: {files}"),
        _ => format!("Its executable files: {programs}"),
    };
    if key.is_none() && more_than_one {
        bail!(
            "it holds more than one file. Name the program with --asset-member <PATH>{}. {list}",
            named_in.or_set("asset-member")
        );
    }
    found.with_context(|| match wanted {
        Some(wanted) => format!("it has no file {}. {list}", quoted(wanted)),
        None => "it holds no file".to_string(),
    })?
}

// Copy a regular `entry` of a tar at `path` to `out`.
fn copy_member<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    path: &[u8],
    out: &mut impl Write,
) -> Result<Member> {
    let member = member_key(path)
        .and_then(|path| {
            let name = program_name(&path)?;
            let path = String::from_utf8(path).ok()?;
            Some(Member { path, name })
        })
        .context("the path is absolute, has a `..` part or has no plain name")?;
    if crate::unpack::is_sparse_member(entry)? {
        bail!("a sparse file, which scratchsmith does not read");
    }
    let size = entry.size();
    // tar ends a file early, with no error, when the stream does.
    if std::io::copy(entry, out).map_err(crate::unpack::escape_tar_err)? != size {
        bail!("the archive ends inside it");
    }
    Ok(member)
}

// A path in an archive, to compare: with no `.` or empty part, so `./bin/tool` is `bin/tool`.
// `None` for an absolute path, one with a `..` part, and an empty one.
fn member_key(path: &[u8]) -> Option<Vec<u8>> {
    let parts: Vec<&[u8]> = path
        .split(|&b| b == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect();
    let climbs = path.starts_with(b"/") || parts.contains(&&b".."[..]);
    (!climbs && !parts.is_empty()).then(|| parts.join(&b'/'))
}

// The last part of a `member_key`, when it can name the program in the image.
fn program_name(key: &[u8]) -> Option<String> {
    let name = key.rsplit(|&b| b == b'/').next()?;
    let name = std::str::from_utf8(name).ok()?;
    is_safe_name(name).then(|| name.to_string())
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
