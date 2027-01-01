//! The login and the transport of a registry command: the credential from the Docker config, the
//! token exchange at a checked realm, and the HTTP clients. The clients follow no redirect. `follow`
//! and `probe_v2` do that, and an exchange that sends a login refuses one. A username and password
//! and an identity token are both exchanged here for a bearer token. A Basic login goes to oci-client
//! only through its token cache. `leaves_https` says which address a request of an https registry may
//! not go to, or, for a read by digest and an upload address until 3.0, goes to with a warning.
//! A bearer token from here is renewed here too (`Held`), because oci-client cannot do it.
//! `silence` warns about a registry that does not answer, and `capped` limits what is held of an answer.

mod capped;
mod silence;

pub(super) use self::capped::OVER_LIMIT;

use self::capped::Capped;
use self::silence::Silence;
use super::{LastPut, CONTENT_DIGEST};
use anyhow::{bail, Context, Result};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::errors::OciDistributionError;
use oci_client::secrets::RegistryAuth;
use oci_client::token_cache::RegistryTokenType;
use oci_client::transport::{self, BoxError, EffectiveUrl, NoRedirect};
use oci_client::{Client, Reference, RegistryOperation};
use reqwest::header::{HeaderValue, AUTHORIZATION};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

/// What to do with a Docker-config credential. "No credential" resolves to a `RegistryAuth`
/// directly; an identity token, and a username and password at a token-auth registry, need a
/// network exchange first, so they're kept distinct. Split from the exchange as a pure function so every arm is unit-testable
/// without real creds or a network.
enum CredentialPlan {
    Ready(RegistryAuth),
    IdentityToken(String),
    // A username and password: which auth they become depends on the registry's challenge.
    Login(String, String),
}

// Split "no credential is configured" from "the credential lookup FAILED".
//
// Both used to collapse to `None` via `.ok()` and push ANONYMOUSLY. Against a registry that
// requires auth the user then got an opaque 401 instead of "your credential helper failed";
// against one that accepts anonymous writes, the push SUCCEEDED under an identity they did not
// choose.
//
// The split is by "is there a credential here at all", NOT by how the variant name reads -- two
// of them read as failures and are not. Each arm below says which it is and why.
//
// Pure and takes the Result directly, so every variant is unit-testable without a Docker config
// on the machine.
fn credential_or_anonymous(
    got: std::result::Result<
        docker_credential::DockerCredential,
        docker_credential::CredentialRetrievalError,
    >,
    registry: &str,
) -> Result<Option<docker_credential::DockerCredential>> {
    use docker_credential::CredentialRetrievalError as E;

    // A credential helper reports "I have no entry for this server" by EXITING NON-ZERO with
    // this exact message, not by printing nothing. That is the docker-credential-helpers
    // protocol; the native stores print it on stdout.
    const CREDENTIALS_NOT_FOUND: &str = "credentials not found in native keychain";

    match got {
        Ok(cred) => Ok(Some(cred)),
        // A helper saying "nothing here" -- NOT a broken helper, despite the variant name.
        // `creds_store` is consulted for EVERY registry (docker_credential lib.rs:143-145),
        // so without this arm no machine carrying a `credsStore` could push anonymously --
        // Docker Desktop writes one, and so does `docker login` with pass or secretservice.
        // Docker's own CLI carves out the same case by name, in
        // cli/config/credentials/native_store.go. A helper reporting not-found with a
        // NON-standard message (ecr-login, gcloud) still lands in the fatal arm below, which
        // is the safe side to err on.
        Err(E::HelperFailure { stdout, stderr, .. })
            if stdout.trim() == CREDENTIALS_NOT_FOUND || stderr.trim() == CREDENTIALS_NOT_FOUND =>
        {
            Ok(None)
        }
        // Nothing to find. `ConfigReadError` belongs here and it is NOT obvious: the crate
        // returns it both when the config cannot be OPENED (`File::open`, lib.rs:232 -- the
        // ordinary "this machine has no Docker config" case) and when it cannot be PARSED
        // (config.rs:89). So an unreadable or corrupt config also pushes anonymously, and
        // `warn_unread_config` says so. The missing-file case dominates by far, and classifying
        // the variant as a failure broke every anonymous push to a local registry, which is how
        // this was caught. `ConfigNotFound` is narrower: the config PATH could not be resolved.
        Err(E::NoCredentialConfigured | E::ConfigNotFound | E::ConfigReadError) => Ok(None),
        // A credential for this registry EXISTS and something about using it broke. This is
        // the set the user must hear about: it used to become an anonymous push.
        Err(
            e @ (E::HelperCommunicationError
            | E::MalformedHelperResponse
            | E::HelperFailure { .. }
            | E::CredentialDecodingError
            | E::CredentialMismatchError),
        ) => Err(anyhow::Error::new(e)).with_context(|| {
            format!(
                "looking up the credential for {registry}; fix the credential helper or the \
                 stored login, or remove the entry to push anonymously"
            )
        }),
    }
}

/// The key `docker login` stores a Docker Hub login under.
const DOCKER_HUB_LOGIN_KEY: &str = "https://index.docker.io/v1/";

// The registry names a Docker Hub reference can carry (oci-client reports `docker.io`).
fn is_docker_hub(registry: &str) -> bool {
    matches!(
        registry,
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    )
}

// The stored credential for `registry`, or `None` to go anonymous.
fn lookup_credential(registry: &str) -> Result<Option<docker_credential::DockerCredential>> {
    lookup_credential_with(registry, |server| {
        let got = docker_credential::get_credential(server);
        if matches!(
            got,
            Err(docker_credential::CredentialRetrievalError::ConfigReadError)
        ) {
            warn_unread_config();
        }
        got
    })
}

// Warn if the Docker config that could not be read is there. The path is the one that
// `docker_credential` takes. The file is not opened again, because it can be a FIFO.
fn warn_unread_config() {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let dir = std::env::var_os("DOCKER_CONFIG")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".docker"))
        });
    let Some(path) = dir.map(|dir| dir.join("config.json")) else {
        return;
    };
    if std::fs::symlink_metadata(&path).is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory))
    {
        return;
    }
    // `once`: a Docker Hub lookup reads the file twice.
    crate::stderr::once(format_args!(
        "warning: the Docker configuration {} cannot be read or parsed, so scratchsmith goes on \
         without a login",
        crate::display::printable(&path)
    ));
}

// Docker CLI keeps the Hub login under `https://index.docker.io/v1/`, and the pass,
// secretservice, osxkeychain and wincred helpers match that string or its host exactly, so a
// helper asked for `docker.io` misses it (TASK-202). Ask for the CLI's key first. `docker.io`
// stays as the fallback, which still finds an `auths` or `credHelpers` entry keyed that way.
// A broken helper on the first ask is fatal, as on any other.
fn lookup_credential_with(
    registry: &str,
    get: impl Fn(
        &str,
    ) -> std::result::Result<
        docker_credential::DockerCredential,
        docker_credential::CredentialRetrievalError,
    >,
) -> Result<Option<docker_credential::DockerCredential>> {
    if is_docker_hub(registry) {
        if let Some(cred) = credential_or_anonymous(get(DOCKER_HUB_LOGIN_KEY), registry)? {
            return Ok(Some(cred));
        }
    }
    credential_or_anonymous(get(registry), registry)
}

fn plan_credential(cred: Option<docker_credential::DockerCredential>) -> CredentialPlan {
    use docker_credential::DockerCredential::{IdentityToken, UsernamePassword};
    match cred {
        // Token-auth registries (GHCR, Docker Hub) exchange these for a token at the realm
        // they name, which `resolve_auth` checks first (TASK-322).
        Some(UsernamePassword(user, pass)) => CredentialPlan::Login(user, pass),
        Some(IdentityToken(token)) => CredentialPlan::IdentityToken(token),
        // No credential is genuinely anonymous (public pull-through / local registry).
        None => CredentialPlan::Ready(RegistryAuth::Anonymous),
    }
}

/// What a token is asked for: a read (`resolve`, so `verify`) asks for pull only, a push or an
/// index push for pull and push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Pull,
    Push,
    /// As `Pull`, for an image that can be hostile: `answer_limit` bounds what is read into memory, and
    /// `PULL_READ_TIMEOUT` how long the registry can go quiet.
    PullImage,
}

impl Access {
    fn scope(self, repository: &str) -> String {
        match self {
            Access::Pull | Access::PullImage => format!("repository:{repository}:pull"),
            Access::Push => format!("repository:{repository}:pull,push"),
        }
    }

    // The most that an answer may hold in the pull of an image, except a successful blob, which its
    // reader (`Blob::pull`) bounds. oci-client reads each other answer whole into memory. The other
    // sessions have `capped`, whose limit is higher: this one would refuse a manifest that `verify` and
    // `index` accept.
    fn answer_limit(self) -> Option<usize> {
        match self {
            Access::PullImage => usize::try_from(crate::unpack::MAX_JSON_BYTES).ok(),
            Access::Pull | Access::Push => None,
        }
    }
}

async fn resolve_auth(
    plan: CredentialPlan,
    endpoint: &str,
    repository: &str,
    access: Access,
    http: &reqwest::Client,
) -> Result<(RegistryAuth, Option<Grant>)> {
    let scope = access.scope(repository);
    match plan {
        CredentialPlan::Ready(auth) => Ok((auth, None)),
        CredentialPlan::IdentityToken(token) => {
            let (access, grant) = exchange_identity_token(http, endpoint, &scope, &token).await?;
            Ok((RegistryAuth::Bearer(access), Some(grant)))
        }
        CredentialPlan::Login(user, pass) => {
            login_with_password(http, endpoint, &scope, user, pass).await
        }
    }
}

/// The request that got a token, to get the next one the same way: from the same address, with the same
/// login or with none. The registry is not asked for its token server again, so it cannot send a login
/// to another address later.
enum Grant {
    Login {
        url: reqwest::Url,
        user: String,
        pass: String,
    },
    Identity {
        realm: reqwest::Url,
        service: String,
        scope: String,
        refresh_token: String,
    },
    Anonymous {
        url: reqwest::Url,
        endpoint: String,
    },
}

impl Grant {
    async fn ask(&self, http: &reqwest::Client) -> Result<reqwest::Response> {
        match self {
            Grant::Login { url, user, pass } => http
                .get(url.clone())
                .basic_auth(user, Some(pass))
                .send()
                .await
                .map_err(registry_error)
                .with_context(|| format!("logging in at {}", shown(url.as_str()))),
            Grant::Identity {
                realm,
                service,
                scope,
                refresh_token,
            } => {
                let params = [
                    ("grant_type", "refresh_token"),
                    ("service", service),
                    ("scope", scope),
                    ("client_id", "scratchsmith"),
                    ("refresh_token", refresh_token),
                ];
                http.post(realm.clone())
                    .form(&params)
                    .send()
                    .await
                    .map_err(registry_error)
                    .with_context(|| {
                        format!("exchanging the identity token at {}", shown(realm.as_str()))
                    })
            }
            Grant::Anonymous { url, endpoint } => {
                let request = http.get(url.clone()).build().map_err(with_shown_url);
                let res = match request {
                    Ok(request) => follow(http, request, endpoint, false, None)
                        .await
                        .map(|(res, _)| res),
                    Err(e) => Err(e.into()),
                };
                res.map_err(|e| registry_error(anyhow::Error::from_boxed(e)))
                    .with_context(|| {
                        let asked = shown(shown_url(url).as_str());
                        format!("asking {asked} for an anonymous token")
                    })
            }
        }
    }

    // The token in the answer to `ask`.
    async fn read(&self, res: reqwest::Response) -> Result<String> {
        match self {
            Grant::Login { url, .. } => read_token(res, url, "login").await,
            Grant::Identity { realm, .. } => {
                read_token(res, realm, "identity-token exchange").await
            }
            Grant::Anonymous { .. } => {
                let url = res.url().clone();
                if res.status().is_redirection() {
                    bail!(
                        "the token endpoint {} answered with a redirect ({}) that scratchsmith cannot \
                         follow",
                        shown(url.as_str()),
                        res.status()
                    );
                }
                read_token(res, &url, "anonymous login").await
            }
        }
    }

    async fn token(&self, http: &reqwest::Client) -> Result<String> {
        self.read(self.ask(http).await?).await
    }
}

/// A bearer token that scratchsmith got itself. oci-client cannot get a new one for it, and sends the
/// `first` with every request, so the transport puts `now` in its place.
struct Held {
    first: HeaderValue,
    now: HeaderValue,
    // How many exchanges failed.
    failed: u32,
    grant: Grant,
    http: reqwest::Client,
}

// None until the login is done, and in a session whose token oci-client gets, or that has none.
type Renewal = Arc<tokio::sync::Mutex<Option<Held>>>;

fn bearer_header(token: &str, endpoint: &str) -> Result<HeaderValue> {
    // oci-client refuses it too, with an error that does not say what is wrong.
    let Ok(mut value) = HeaderValue::from_str(&format!("Bearer {token}")) else {
        bail!(
            "the token server of {endpoint} sent a token that no HTTP header can hold, \
             such as one with a control character"
        );
    };
    value.set_sensitive(true);
    Ok(value)
}

// The token that a request went out with, and `Held::failed` at that time.
struct Sent {
    token: HeaderValue,
    failed: u32,
}

// Put the newest token in `request`, if it carries the first one, and return it. oci-client puts that
// one only on a request to the registry.
async fn put_token(renewal: &Renewal, request: &mut reqwest::Request) -> Option<Sent> {
    let held = renewal.lock().await;
    let held = held.as_ref()?;
    let sent = request.headers_mut().get_mut(AUTHORIZATION)?;
    if *sent != held.first {
        return None;
    }
    *sent = held.now.clone();
    Some(Sent {
        token: held.now.clone(),
        failed: held.failed,
    })
}

// The token to try after the registry refused `refused`: a new one, or the one that another request got
// since. Requests that are refused together wait here for one exchange. `None` if it fails, for all of
// them, or each would wait for a silent token server in turn. The refusal then stands: to go on without
// the login could push under no name. A request sent after the failure tries again, because the token
// server can be back by then, as after a refused blob check, which does not stop a push.
async fn next_token(renewal: &Renewal, refused: &Sent, endpoint: &str) -> Option<HeaderValue> {
    let mut held = renewal.lock().await;
    let held = held.as_mut()?;
    if held.now == refused.token {
        if held.failed != refused.failed {
            return None;
        }
        let token = held.grant.token(&held.http).await;
        match token.and_then(|token| bearer_header(&token, endpoint)) {
            Ok(token) => held.now = token,
            Err(e) => {
                held.failed += 1;
                let why = format!("{e:#}");
                let why = crate::display::escape_if_line_breaking(&why);
                crate::stderr::once(format_args!(
                    "warning: {endpoint} refused the token, and scratchsmith got no new one: {why}"
                ));
                return None;
            }
        }
        crate::verbose::line(|| {
            format!("{endpoint} refused the token, so scratchsmith got a new one")
        });
    }
    Some(held.now.clone())
}

/// Use a username and password the way the registry's challenge asks, with the realm checked
/// first (TASK-322). For a Bearer challenge the exchange runs here, at a realm `token_realm`
/// allows, with the token client, which follows no redirect, and oci-client gets the token. A
/// registry that asks for auth but not for Bearer gets the login itself, as Basic. One that
/// names no challenge gets no login: nothing asked for it. One whose probe keeps failing gets
/// none either, with a warning: it can still take requests without a login.
///
/// Never give the `RegistryAuth::Basic` from here to oci-client as it is: see `hold_basic`.
async fn login_with_password(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
    user: String,
    pass: String,
) -> Result<(RegistryAuth, Option<Grant>)> {
    // Text from a registry or token host in `why` is escaped where it is made, so escaping all of it
    // again would double each backslash. This keeps one line whatever a caller passes.
    let without_login = |why: &str| {
        let why = crate::display::escape_if_line_breaking(why);
        crate::stderr::line(format_args!(
            "warning: {why}; scratchsmith goes on without the stored login for {endpoint}"
        ));
        Ok((RegistryAuth::Anonymous, None))
    };
    let (mut url, service, late) = match auth_challenge(http, endpoint).await? {
        Challenge::Bearer {
            realm,
            service,
            late,
        } => (realm, service, late),
        Challenge::Other => return Ok((RegistryAuth::Basic(user, pass), None)),
        Challenge::None => {
            crate::verbose::line(|| {
                format!(
                    "{endpoint} asks for no login at /v2/, so the stored login for it is not used"
                )
            });
            return Ok((RegistryAuth::Anonymous, None));
        }
        Challenge::Failed(why) => return without_login(&why),
    };
    url.query_pairs_mut()
        .append_pair("service", &service)
        .append_pair("scope", scope);
    let grant = Grant::Login { url, user, pass };
    let res = grant.ask(http).await;
    let redirected = matches!(&res, Ok(r) if r.status().is_redirection());
    let token = match res {
        Ok(res) => grant.read(res).await,
        Err(e) => Err(e),
    };
    match token {
        Ok(token) => Ok((RegistryAuth::Bearer(token), Some(grant))),
        // Through 2.7.0 oci-client ran this exchange, and went on without a login when it failed.
        // A redirect stays refused: it asks for the login at an address that nothing checked.
        Err(e) if late && !redirected => without_login(&format!("{e:#}")),
        Err(e) => Err(e),
    }
}

/// Make the auth safe to give to oci-client. Given `RegistryAuth::Basic`, it answers a Bearer
/// challenge with the login, at a realm that has the registry's own origin, or Docker Hub's token
/// server. So a registry that changes its answer after our probe would get the login sent to a
/// realm that `token_realm` never saw. A Basic login in its token cache is used as it is, for
/// requests to the registry itself, and never expires. Only a token that oci-client got without the
/// login can take its place. The cache is keyed by registry and scope, so the session must stay in
/// `reference`'s repository. A request that misses the cache finds only `Anonymous`, so no login
/// can leave by that way.
///
/// All this is how oci-client 0.20.0 works inside. On each bump, read `answer_challenge`,
/// `Client::auth` and `apply_auth_for_scopes` again. Read these too, for `follow` and
/// `registry_transport`: `targets_credential_registry`, which puts a login only on a request to the
/// registry, and `fetch_token`, the only place that marks a request `NoRedirect`.
async fn hold_basic(client: &Client, reference: &Reference, auth: RegistryAuth) -> RegistryAuth {
    let RegistryAuth::Basic(user, pass) = auth else {
        return auth;
    };
    for op in [RegistryOperation::Pull, RegistryOperation::Push] {
        let login = RegistryTokenType::Basic(user.clone(), pass.clone());
        client.tokens.insert(reference, op, login).await;
    }
    RegistryAuth::Anonymous
}

/// The token that a registry with its token server elsewhere, as GitLab has, gives without a login.
/// oci-client 0.20.0 asks only a realm that has the registry's own origin, or Docker Hub's. That
/// rule protects a login, and no credential is sent here. But the answer counts: a token in it goes to
/// the registry, and a warning quotes an error page. So the realm of an https registry, and each redirect
/// from it, must be https (`leaves_https`). The host can be any. `None` leaves the
/// token to oci-client: for Docker Hub and for a realm at the registry, where it also gets a new one
/// when the first expires, and when the registry names no realm that can be asked, or its `/v2/` gives
/// no answer. An error is a token server that gave no token, or an address that `leaves_https` refuses.
/// The caller must show it: oci-client then says only that it does not trust the realm. A redirect of the
/// realm is followed, as `registry_transport` follows one for oci-client's own request.
async fn anonymous_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
) -> Result<Option<(String, Grant)>> {
    if is_docker_hub(endpoint) {
        return Ok(None);
    }
    let answer = match probe_v2(http, endpoint).await {
        Ok(Probe::Answer { answer, .. }) => answer,
        Ok(Probe::Refused(why)) => bail!(why),
        Ok(Probe::Failed(failed)) | Err(failed) => {
            if failed.silent {
                warn_silent_probe(&failed.why, endpoint);
            }
            return Ok(None);
        }
    };
    let found = bearer_challenges(&answer);
    let Some(challenge) = first_with_realm(&found) else {
        return Ok(None);
    };
    let realm = extract_challenge_param(challenge, "realm");
    let Some(mut url) = realm.and_then(|r| reqwest::Url::parse(&r).ok()) else {
        return Ok(None);
    };
    let registry = format!("{}://{endpoint}", registry_scheme(endpoint));
    if reqwest::Url::parse(&registry).is_ok_and(|r| r.origin() == url.origin()) {
        return Ok(None);
    }
    if let Some(service) = extract_challenge_param(challenge, "service") {
        url.query_pairs_mut().append_pair("service", &service);
    }
    url.query_pairs_mut().append_pair("scope", scope);
    if leaves_https(endpoint, &url) {
        let asked = shown(shown_url(&url).as_str());
        bail!(
            "{endpoint} names the token server {asked}, which is not https; scratchsmith asks only \
             an https token server for a registry with https"
        );
    }
    let grant = Grant::Anonymous {
        url,
        endpoint: endpoint.to_string(),
    };
    let token = grant.token(http).await?;
    Ok(Some((token, grant)))
}

/// What a registry's answer to `/v2/` asks for.
enum Challenge {
    /// A token from this realm, which `token_realm` allows, for this service. `late` when the
    /// first answer was a redirect or a failure, so that a later one named the realm.
    Bearer {
        realm: reqwest::Url,
        service: String,
        late: bool,
    },
    /// Auth, but no Bearer challenge that we can read: in practice Basic.
    Other,
    /// Nothing: the answer has no `WWW-Authenticate` header, and is no failure.
    None,
    /// Not known: every probe failed, the last one for this reason, escaped for display.
    Failed(String),
}

// The waits before each probe of `/v2/`. A failed probe says nothing about the login, so a short
// outage must not turn into a push without it. An answer can ask for a longer wait.
const PROBE_WAITS: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

// The longest wait that a `Retry-After` header gets. The registry chooses its value.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(10);

// The auth challenge that `/v2/` answers with, its realm checked by `token_realm`. Both logins use
// it, so both see every challenge and the same checks (TASK-468). A failed probe is repeated if
// that can help, and each repeat gets every check. A registry that cannot be reached at the first
// try is an error.
async fn auth_challenge(http: &reqwest::Client, endpoint: &str) -> Result<Challenge> {
    let mut why = String::new();
    let mut answered = None;
    let mut asked = Duration::ZERO;
    let mut silent = false;
    for (n, wait) in PROBE_WAITS.into_iter().enumerate() {
        if silent {
            warn_silent_probe(&why, endpoint);
        }
        tokio::time::sleep(wait.max(asked)).await;
        let failed = match probe_v2(http, endpoint).await {
            Ok(Probe::Answer {
                answer,
                redirected,
                plain_hop,
            }) => {
                answered = Some((answer, plain_hop, redirected || n > 0));
                break;
            }
            Ok(Probe::Refused(why)) => bail!(why),
            Err(failed) if n == 0 => return Err(anyhow::Error::msg(failed.why)),
            Ok(Probe::Failed(failed)) | Err(failed) => failed,
        };
        (why, silent) = (failed.why, failed.silent);
        let Some(after) = failed.again else { break };
        asked = after.min(RETRY_AFTER_MAX);
    }
    let Some((probe, plain_hop, late)) = answered else {
        return Ok(Challenge::Failed(why));
    };
    let found = bearer_challenges(&probe);
    let Some(challenge) = first_with_realm(&found) else {
        let asks = probe
            .headers()
            .contains_key(reqwest::header::WWW_AUTHENTICATE);
        return Ok(if asks {
            Challenge::Other
        } else {
            Challenge::None
        });
    };
    // Anyone on the path of a plain http answer could name an https realm of their own.
    if let Some(hop) = plain_hop {
        anyhow::bail!(
            "{endpoint} redirects its auth challenge to {}, which is not https; scratchsmith \
             exchanges a registry login or identity token only where an https answer asks for it",
            shown(hop.as_str())
        );
    }
    let realm = extract_challenge_param(challenge, "realm").with_context(|| {
        format!(
            "no realm in the auth challenge from {endpoint}: \"{}\"",
            shown(challenge)
        )
    })?;
    let realm = token_realm(&realm, endpoint)?;
    let service =
        extract_challenge_param(challenge, "service").unwrap_or_else(|| endpoint.to_string());
    Ok(Challenge::Bearer {
        realm,
        service,
        late,
    })
}

// The Bearer challenge of each `WWW-Authenticate` line that has one.
fn bearer_challenges(answer: &reqwest::Response) -> Vec<&str> {
    answer
        .headers()
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .filter_map(bearer_in)
        .collect()
}

// One probe of `/v2/`, after its redirects.
enum Probe {
    // The last answer, whether a redirect led to it, and the first redirect target that
    // `may_get_login` refuses.
    Answer {
        answer: reqwest::Response,
        redirected: bool,
        plain_hop: Option<reqwest::Url>,
    },
    // No challenge, but a 429 or 5xx, or a redirect target that gave no answer.
    Failed(FailedProbe),
    // A redirect that `leaves_https` refuses, so its target was not asked. Escaped for display.
    Refused(String),
}

struct FailedProbe {
    // Escaped for display.
    why: String,
    // Whether to probe again, after this wait or a longer one.
    again: Option<Duration>,
    // Whether the address took the request and then sent nothing for `TOKEN_READ_TIMEOUT`.
    silent: bool,
}

// The command goes on after a silent probe, so without this the first minute of a silent registry would
// pass with no message.
fn warn_silent_probe(why: &str, endpoint: &str) {
    crate::stderr::line(format_args!(
        "warning: {why}; scratchsmith goes on waiting for {endpoint}"
    ));
}

// Whether a request that got no answer is worth another try. An address that reqwest cannot ask
// and a certificate that is not trusted stay as they are. No crate here names the rustls type, so
// the certificate is known by its text.
fn can_pass(e: &reqwest::Error) -> bool {
    let untrusted = std::iter::successors(std::error::Error::source(e), |e| e.source())
        .any(|e| e.to_string().contains("invalid peer certificate"));
    !e.is_builder() && !untrusted
}

// Ask `/v2/` for the auth challenge, with no login. A registry can redirect `/v2/` to the
// address that holds its challenge, so the redirects are followed, by hand because the token
// client follows none, and each target is checked before it is asked. An answer that already has a
// challenge is the last one. So is a redirect with no `Location` that parses. An error when the
// registry itself gives no answer.
async fn probe_v2(
    http: &reqwest::Client,
    endpoint: &str,
) -> std::result::Result<Probe, FailedProbe> {
    let no_answer = |what: String, e: reqwest::Error| FailedProbe {
        again: can_pass(&e).then_some(Duration::ZERO),
        silent: e.is_timeout() && !e.is_connect(),
        why: format!("{what}: {}", registry_error(with_shown_url(e))),
    };
    let v2 = format!("{}://{endpoint}/v2/", registry_scheme(endpoint));
    let mut answer = http
        .get(&v2)
        .send()
        .await
        .map_err(|e| no_answer(format!("probing {v2} for an auth challenge"), e))?;
    let (mut redirected, mut plain_hop) = (false, None);
    for _ in 0..REDIRECTS {
        let headers = answer.headers();
        // The statuses that reqwest follows.
        if !matches!(answer.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            || headers.contains_key(reqwest::header::WWW_AUTHENTICATE)
        {
            break;
        }
        let Some(next) = headers
            .get(reqwest::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .and_then(|l| answer.url().join(l).ok())
        else {
            break;
        };
        if leaves_https(endpoint, &next) {
            return Ok(Probe::Refused(format!(
                "asking {v2} for an auth challenge: {}",
                refused_redirect(&next)
            )));
        }
        let followed = match http.get(next.clone()).send().await {
            Ok(followed) => followed,
            Err(e) => {
                return Ok(Probe::Failed(no_answer(
                    format!("{endpoint} redirects {v2} to an address that gives no answer"),
                    e,
                )));
            }
        };
        redirected = true;
        if plain_hop.is_none() && !may_get_login(&next, endpoint) {
            plain_hop = Some(next);
        }
        answer = followed;
    }
    let status = answer.status();
    let asks = answer
        .headers()
        .contains_key(reqwest::header::WWW_AUTHENTICATE);
    if !asks && (status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS) {
        // In seconds. The other form, a date, is not read.
        let after = answer
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.trim().parse().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        return Ok(Probe::Failed(FailedProbe {
            why: format!(
                "{} answered {status} and named no login challenge",
                shown(answer.url().as_str())
            ),
            again: Some(after),
            silent: false,
        }));
    }
    Ok(Probe::Answer {
        answer,
        redirected,
        plain_hop,
    })
}

/// The Bearer challenge in one `WWW-Authenticate` line, from its scheme to the next challenge.
/// One line can hold several (RFC 7235), as in `Basic realm="x", Bearer realm="y"`, and the
/// realm must come from the Bearer one. A comma-separated item starts a challenge when its first
/// token is not followed by `=`. A comma inside a quoted string separates nothing.
///
/// The line comes from the registry, so it is untrusted: this never panics. `None` when the line
/// holds no Bearer challenge; a Bearer challenge with no readable realm is returned, so the login
/// fails closed with "no realm".
///
/// Invariant: where oci-client's http-auth parser finds a Bearer challenge with a realm, this finds
/// a Bearer challenge, and `extract_challenge_param` reads the same realm from it. The
/// `bearer_realm` fuzz target checks both. Where it misses one, a password login goes to the
/// registry as Basic auth, with no token exchange. Through 2.7.0, oci-client then sent it to that
/// realm with no https check. Like oci-client, it prefers the first Bearer challenge with a realm.
#[must_use]
pub fn bearer_in(line: &str) -> Option<&str> {
    // Where each challenge starts, and whether it is Bearer.
    let mut starts = Vec::new();
    let (mut item, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in line.char_indices().chain([(line.len(), ',')]) {
        if quoted && i < line.len() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => {
                let text = line[item..i].trim_start();
                let name = text
                    .split(|c: char| c.is_whitespace() || c == '=')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() && !text[name.len()..].trim_start().starts_with('=') {
                    starts.push((i - text.len(), name.eq_ignore_ascii_case("bearer")));
                }
                item = i + 1;
            }
            _ => {}
        }
    }
    let bearers: Vec<&str> = (0..starts.len())
        .filter(|&n| starts[n].1)
        .map(|n| {
            let end = starts.get(n + 1).map_or(line.len(), |&(at, _)| at);
            line[starts[n].0..end].trim_end_matches(|c: char| c == ',' || c.is_whitespace())
        })
        .collect();
    first_with_realm(&bearers)
}

// The first challenge that names a realm, else the first, whose error then says it has none.
fn first_with_realm<'a>(challenges: &[&'a str]) -> Option<&'a str> {
    challenges
        .iter()
        .find(|c| extract_challenge_param(c, "realm").is_some())
        .or(challenges.first())
        .copied()
}

/// Exchange a Docker identity token (an OAuth 2.0 refresh token) for a short-lived bearer
/// access token, per the Docker token-auth spec. oci-client only knows how to obtain a token
/// from Basic creds, so we run the `grant_type=refresh_token` POST ourselves and hand the
/// result back as `RegistryAuth::Bearer`. Two steps: read the Bearer challenge from `/v2/`
/// to find the realm (`auth_challenge`), then POST the grant.
async fn exchange_identity_token(
    http: &reqwest::Client,
    endpoint: &str,
    scope: &str,
    refresh_token: &str,
) -> Result<(String, Grant)> {
    // 1. Discover the token realm from the registry's Bearer challenge.
    let (realm, service) = match auth_challenge(http, endpoint).await? {
        Challenge::Bearer { realm, service, .. } => (realm, service),
        Challenge::Failed(why) => bail!("{why}; cannot exchange the identity token"),
        Challenge::Other | Challenge::None => {
            bail!("{endpoint} presented no Bearer challenge; cannot exchange the identity token")
        }
    };

    // 2. Run the refresh-token grant and pull the access token out of the response.
    let grant = Grant::Identity {
        realm,
        service,
        scope: scope.to_string(),
        refresh_token: refresh_token.to_string(),
    };
    let token = grant.token(http).await?;
    Ok((token, grant))
}

// The token from a token endpoint's answer to a request sent to `url`. `what` names the
// exchange in an error.
async fn read_token(res: reqwest::Response, url: &reqwest::Url, what: &str) -> Result<String> {
    let status = res.status();
    // The token client follows no redirect, so the credential is never sent on to a host the
    // challenge did not name. A redirect is refused, not followed by hand. A client that did
    // follow one has already resent the credential, and its answer is not used either.
    let bare = |url: &reqwest::Url| {
        let mut url = url.clone();
        // reqwest sends user info as a header, not in the URL.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url
    };
    if status.is_redirection() || bare(res.url()) != bare(url) {
        anyhow::bail!(
            "the token endpoint {} answered with a redirect ({status}); scratchsmith does not \
             send a registry credential on to another address",
            shown(url.as_str())
        );
    }
    let at = shown(url.as_str());
    // A body that cannot be READ is not an empty body. `unwrap_or_default()` turned a
    // connection reset mid-response into "", which then surfaced as a token-decoding error
    // that named the wrong cause. The status rides along in the context, so a non-success
    // exchange still reports it even when the body is unreadable.
    if !status.is_success() {
        // More than `shown` keeps, because it cuts the text only after the URLs in it.
        let (body, _) = read_capped(res, TOKEN_BODY_LIMIT)
            .await
            .with_context(|| format!("reading the {what} response from {at} ({status})"))?;
        let body = String::from_utf8_lossy(&body);
        anyhow::bail!("{what} at {at} failed ({status}): {}", shown(&body));
    }
    let (body, cut) = read_capped(res, TOKEN_BODY_LIMIT)
        .await
        .with_context(|| format!("reading the {what} response from {at} ({status})"))?;
    if cut {
        anyhow::bail!("the token response from {at} is larger than {TOKEN_BODY_LIMIT} bytes");
    }
    select_token(&body, &at)
}

// The most of a token response that is read. A token is a few KiB; this only stops a host
// that streams without end from filling memory.
const TOKEN_BODY_LIMIT: usize = 1 << 20;
pub(super) const NO_TOKEN: &str = "the answer of the token server holds no token";

// The most that an error shows of one text from a registry or token host.
const REGISTRY_TEXT_SHOWN: usize = 1024;

// An error of oci-client or reqwest, for the chain. Its text can quote the registry's own
// answer or a URL, so all of it goes through `shown` before it joins the chain (TASK-353).
pub(super) fn registry_error(err: impl Into<anyhow::Error>) -> anyhow::Error {
    let err = err.into();
    let text = match err.downcast_ref() {
        // It displays as `Generic error: Some("...")`.
        Some(OciDistributionError::GenericError(Some(text))) => text.clone(),
        // Its text can quote the answer, which can be a token.
        Some(OciDistributionError::RegistryTokenDecodeError(_)) => NO_TOKEN.to_string(),
        // An oci-client error can end with the text of its cause, which then stands there once.
        _ => err
            .chain()
            .map(ToString::to_string)
            .reduce(|text, cause| {
                if text.ends_with(&cause) {
                    text
                } else {
                    format!("{text}: {cause}")
                }
            })
            .unwrap_or_default(),
    };
    anyhow::Error::msg(shown(&text))
}

/// Text that a registry or token host can choose, for an error or a warning: with no URL secret,
/// cut to 1 KiB and escaped. Text that went through it must not do so again, which would double
/// each backslash. Public for the `registry_text` fuzz target.
#[must_use]
pub fn shown(text: &str) -> String {
    let text = without_queries(&without_url_secrets(text));
    let mut end = text.len().min(REGISTRY_TEXT_SHOWN);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let shown = crate::display::escape_for_display(&text[..end]);
    match text.len() - end {
        0 => shown,
        cut => format!("{shown}…(+{cut} bytes)"),
    }
}

// `text` with the user info, the query and the fragment cut out of each URL in it. A redirect or an
// upload `Location` can name a signed storage URL, whose query lets anyone use it. No serialized URL
// holds whitespace, `<` or `>`, so those end one. A `"` can stand in its host, but not in its user
// info or after its `?`, so only there it ends the part to cut. A query can hold `,` and `;`, so in
// `url=https://h/?a=b,code=1` all after the `?` goes. JSON can write each `/` as `\/`.
fn without_url_secrets(text: &str) -> String {
    let text = text.replace(r"\/", "/");
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(ends_url) {
        let mut rest = word;
        while let Some(at) = rest.find("://") {
            let (before, url) = rest.split_at(at + 3);
            out.push_str(before);
            let authority = &url[..url.find(['/', '?', '#', '"']).unwrap_or(url.len())];
            rest = &url[authority.rfind('@').map_or(0, |user| user + 1)..];
            let next = rest.find("://").unwrap_or(rest.len());
            if let Some(query) = rest[..next].find(['?', '#']) {
                out.push_str(&rest[..query]);
                rest = &rest[query..];
                let cut = &rest[..rest.find('"').unwrap_or(rest.len())];
                rest = &rest[cut.trim_end_matches(closes_url).len()..];
            }
        }
        out.push_str(rest);
    }
    out
}

fn ends_url(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>')
}

// What closes a URL in the text stays, such as the `)` of reqwest's `for url (...)`.
fn closes_url(c: char) -> bool {
    ends_url(c) || matches!(c, ')' | ']' | '}' | ',' | ';' | ':' | '.')
}

// `text` without the query of an address that does not show itself by `://`: one with no scheme, or a
// percent-encoded one. A `?` starts one if a `=` follows it in the same word, as in each signed address.
// So the `?` of a question, of most regular expressions or of a lost letter (`N?o`) stays.
fn without_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for word in text.split_inclusive(|c| ends_url(c) || c == '"') {
        let is = |at: usize, plain, hex| stands_for(&word[at..], plain, hex);
        let mut places = word.char_indices().map(|(at, _)| at);
        // The last `=` once per word: a host can send a word of 1 MiB that is all `?`.
        let equals = places.clone().rfind(|&at| is(at, '=', "3d")).unwrap_or(0);
        let query = places.find(|&at| at >= equals || is(at, '?', "3f"));
        let query = query.filter(|&at| at < equals).unwrap_or(word.len());
        let (kept, query) = word.split_at(query);
        out.push_str(kept);
        out.push_str(&query[query.trim_end_matches(|c| closes_url(c) || c == '"').len()..]);
    }
    out
}

// Whether `text` starts with `plain`, or with its code `hex`: `%3F`, `%253F` in an address that was
// encoded twice, or `\u003f` in JSON.
fn stands_for(text: &str, plain: char, hex: &str) -> bool {
    let percent = text.strip_prefix('%').map(|c| c.trim_start_matches("25"));
    let code = percent.or(text.strip_prefix(r"\u00"));
    text.starts_with(plain)
        || code
            .and_then(|c| c.get(..2))
            .is_some_and(|c| c.eq_ignore_ascii_case(hex))
}

// Read at most `limit` bytes of the body, and whether there was more.
async fn read_capped(mut res: reqwest::Response, limit: usize) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        let room = limit - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}

// The realm a login or refresh token may be sent to. The registry names it in its challenge, so
// it is untrusted, and `may_get_login` must allow it.
fn token_realm(realm: &str, endpoint: &str) -> Result<reqwest::Url> {
    // The whole text is one address, also where it does not read as a URL in running text.
    let bare = |address: &str| shown(address.split(['?', '#']).next().unwrap_or_default());
    let url = reqwest::Url::parse(realm).with_context(|| {
        format!(
            "the auth challenge from {endpoint} names a realm that is not a URL: \"{}\"",
            bare(realm)
        )
    })?;
    if !may_get_login(&url, endpoint) {
        anyhow::bail!(
            "the auth challenge from {endpoint} names the realm \"{}\", which is not https; \
             scratchsmith sends a registry login or identity token only over https",
            bare(url.as_str())
        );
    }
    Ok(url)
}

// Whether `url` is one the login for `endpoint` may go to: only https, so the login never crosses
// the network in the clear. Plain http only for a loopback address and a local registry, which
// already speaks http (`registry_scheme`) and never leaves the host.
fn may_get_login(url: &reqwest::Url, endpoint: &str) -> bool {
    let loopback = url.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    match url.scheme() {
        "https" => true,
        "http" => loopback && registry_scheme(endpoint) == "http",
        _ => false,
    }
}

/// Pick the usable token from a token-endpoint response body. A byte-level entry point for
/// fuzzing — the body comes from a third-party token host, so it is untrusted.
///
/// # Errors
///
/// Fails when `body` is not a JSON token response, or its tokens are all missing or empty.
pub fn select_token(body: &[u8], realm: &str) -> Result<String> {
    let parsed: TokenResponse = serde_json::from_slice(body)
        .map_err(|e| {
            // An error about the data quotes a value of it, which can be a token. The type that
            // it expected comes after the value, and is our own text. A repeated key names none.
            if e.is_data() {
                let text = e.to_string();
                let expected = text.rsplit_once(", expected ").map(|(_, t)| t);
                let expected = expected.map(|t| format!(": expected {t}"));
                anyhow::anyhow!("{NO_TOKEN}{}", expected.unwrap_or_default())
            } else {
                anyhow::Error::new(e)
            }
        })
        .with_context(|| format!("decoding the token response from {realm}"))?;
    // Prefer a non-empty `access_token`, else a non-empty `token` — filter each candidate
    // before the fallback so an empty `access_token` can't mask a usable `token`.
    let non_empty = |t: String| Some(t).filter(|t| !t.is_empty());
    parsed
        .access_token
        .and_then(non_empty)
        .or_else(|| parsed.token.and_then(non_empty))
        .with_context(|| format!("token endpoint {realm} returned no access_token"))
}

// The registry token endpoint answers with `token` and/or the OAuth2-standard `access_token`;
// accept either (Docker Hub uses `token`, most others `access_token`).
#[derive(serde::Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// One parameter of a challenge such as `Bearer realm="…",service=…`, read as RFC 7235
/// auth-params the way http-auth reads them for oci-client: the key in any case, spaces around
/// `=`, a token or a quoted string with its escapes undone, so a comma or a `key="` inside a
/// quoted value is only text. Like oci-client, a repeated key gives its last value.
///
/// The challenge comes from the registry, so it is untrusted: this never panics. A parameter that
/// does not parse gives nothing, and the read goes on after the next comma, space or tab outside
/// a quoted string. A stray character or quoted string where a key belongs is stepped over, and
/// an unterminated quote ends the read. So a malformed parameter hides the text up to that
/// separator, including a `realm=` joined to it. `None` when no value for `key` can be read.
pub fn extract_challenge_param(challenge: &str, key: &str) -> Option<String> {
    fn tchar(c: char) -> bool {
        c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
    }
    fn ows(s: &str) -> &str {
        s.trim_start_matches([' ', '\t'])
    }
    // Passes `each` the characters of a quoted string with its escapes undone, and returns the
    // text after its closing quote. `s` starts after the opening quote.
    fn quoted(s: &str, mut each: impl FnMut(char)) -> Option<&str> {
        let mut chars = s.char_indices();
        loop {
            match chars.next()? {
                (i, '"') => return Some(&s[i + 1..]),
                (_, '\\') => each(chars.next()?.1),
                (_, c) => each(c),
            }
        }
    }
    // The `key=value` at the start of `rest`: its key, its value, and the text after it.
    // A token value must end at a space, a tab, a comma or the end, or it was cut short.
    fn param(rest: &str) -> Option<(&str, String, &str)> {
        let name = &rest[..rest.find(|c| !tchar(c)).unwrap_or(rest.len())];
        let after = ows(ows(&rest[name.len()..]).strip_prefix('=')?);
        let (value, tail) = if let Some(q) = after.strip_prefix('"') {
            let mut value = String::new();
            let tail = quoted(q, |c| value.push(c))?;
            (value, tail)
        } else {
            let (value, tail) = after.split_at(after.find(|c| !tchar(c)).unwrap_or(after.len()));
            if value.is_empty() || !(tail.is_empty() || tail.starts_with([' ', '\t', ','])) {
                return None;
            }
            (value.to_string(), tail)
        };
        Some((name, value, tail))
    }
    // Past the next comma, space or tab outside a quoted string.
    fn resync(rest: &str) -> &str {
        let (mut in_quotes, mut escaped) = (false, false);
        for (i, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                ',' | ' ' | '\t' if !in_quotes => return &rest[i + 1..],
                _ => {}
            }
        }
        ""
    }
    let mut rest = challenge.trim_start().trim_start_matches(tchar);
    let mut found = None;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ',']);
        let Some(first) = rest.chars().next() else {
            return found;
        };
        rest = if !tchar(first) {
            // Not a key: step over the character, or over the whole quoted string it opens.
            match rest.strip_prefix('"') {
                Some(q) => quoted(q, |_| {}).unwrap_or(""),
                None => &rest[first.len_utf8()..],
            }
        } else if let Some((name, value, tail)) = param(rest) {
            if name.eq_ignore_ascii_case(key) {
                found = Some(value);
            }
            tail
        } else {
            resync(rest)
        };
    }
}

/// Whether `to` is a plain http address and the registry `endpoint` is reached over https. Anyone on
/// the path could write that answer, or read what is sent. Ask this before the request. For the
/// requests of oci-client, `registry_transport` decides which ones it asks for. A loopback address is
/// no exception, because the registry chose it and not the user. A local registry speaks http itself,
/// so it can name any address.
fn leaves_https(endpoint: &str, to: &reqwest::Url) -> bool {
    to.scheme() == "http" && registry_scheme(endpoint) == "https"
}

/// The error for a redirect to `to` that `leaves_https` refuses. The address comes last, because an
/// error is cut at its end.
fn refused_redirect(to: &reqwest::Url) -> String {
    format!(
        "{REFUSED_REDIRECT}; make the server that sent it, or the proxy before it, redirect to \
         https: {}",
        shown(shown_url(to).as_str())
    )
}

// The deprecation of a redirect that `follow` follows only for a read by digest. One line per run.
fn warn_plain_read(endpoint: &str, to: &reqwest::Url) {
    crate::stderr::first_of(
        "plain http read",
        format_args!(
            "warning: {endpoint} has https, but a read by digest is redirected to a plain http address \
             ({}). That is deprecated, and 3.0 will refuse it. Make the server that sent the redirect, \
             or the proxy before it, redirect to https",
            shown(shown_url(to).as_str())
        ),
    );
}

// The deprecation of an upload to a plain http address. One line per run.
fn warn_plain_upload(endpoint: &str, to: &reqwest::Url) {
    crate::stderr::first_of(
        "plain http upload",
        format_args!(
            "warning: {endpoint} has https, but names a plain http address for an upload ({}). That is \
             deprecated, and 3.0 will refuse it. Make the registry, or the proxy before it, name an \
             https address",
            shown(shown_url(to).as_str())
        ),
    );
}

// How that error starts.
pub(super) const REFUSED_REDIRECT: &str = "refusing a redirect from https to plain http";

// `http` for a localhost registry (matching Docker's insecure-localhost default), `https`
// otherwise — the string form of `registry_protocol`, for the URLs we build by hand.
fn registry_scheme(registry: &str) -> &'static str {
    if is_local_registry(registry) {
        "http"
    } else {
        "https"
    }
}

// How long a connect to a registry or token host may take. oci-client and reqwest set none by
// default, so a host that never answers blocked `--push` and `index` with no output.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

// How long the token host may go quiet while it answers. The registry client gets no read timeout,
// except for `Access::PullImage`: reqwest counts upload time against it, and oci-client can send a
// whole layer in one request, so it would cut off a slow upload. `silence` warns instead.
const TOKEN_READ_TIMEOUT: Duration = Duration::from_secs(60);

// How long the registry may go quiet in the pull of an image, which uploads nothing. Shorter in the
// tests, which wait for it.
const PULL_READ_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 60 });

// The client under oci-client. It follows no redirect: `follow` does.
fn registry_client(connect: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(connect)
        // reqwest sets 30 seconds. Linux counts the time of a server that is up but reads nothing
        // against that, and ends a silent connection at the first lost keepalive probe. `silence`
        // warns instead. With no such limit, keepalive ends a lost connection after about a minute if
        // the server had acknowledged all that was sent. Else the retries of Linux end it, after about
        // 15 to 30 minutes.
        .tcp_user_timeout(None)
        .redirect(reqwest::redirect::Policy::none())
}

// The plain client for the token exchanges, with its limits.
// It follows no redirect: one would resend the refresh token to whatever address it names.
fn token_client(connect: Duration, read: Duration) -> reqwest::ClientBuilder {
    registry_client(connect).read_timeout(read)
}

/// What one registry command works with: the registry client, a runtime to drive it, and the
/// auth to use, which is not asked for until `auth` is awaited inside `rt`. With it comes whether
/// `client` holds a Basic login (`hold_basic`).
pub(super) struct Session {
    pub(super) client: Client,
    pub(super) rt: tokio::runtime::Runtime,
    pub(super) auth: futures_util::future::LocalBoxFuture<'static, Result<(RegistryAuth, bool)>>,
    pub(super) last_put: LastPut,
}

/// Open the session for `reference`, with a token asked for `access`. The credential lookup comes
/// first, so a broken helper is the error a user sees.
pub(super) fn open_session(reference: &Reference, access: Access) -> Result<Session> {
    // `registry()` is the Docker-config key (e.g. `docker.io`); `resolve_registry()` is the
    // real endpoint we talk HTTP to (e.g. `index.docker.io`). Look creds up by the
    // former, exchange/probe against the latter.
    let plan = plan_credential(lookup_credential(reference.registry())?);
    let endpoint = reference.resolve_registry().to_string();
    let repository = reference.repository().to_string();
    let Clients {
        registry: client,
        http,
        last_put,
        renewal,
    } = registry_clients(&endpoint, access)?;
    // oci-client is async; one scoped current-thread runtime per command, rather than making
    // the whole CLI async.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("tokio runtime for the registry")?;
    let (held, reference) = (client.clone(), reference.clone());
    let auth = futures_util::FutureExt::boxed_local(async move {
        let (mut auth, mut grant) =
            resolve_auth(plan, &endpoint, &repository, access, &http).await?;
        if matches!(auth, RegistryAuth::Anonymous) {
            let scope = access.scope(&repository);
            match anonymous_token(&http, &endpoint, &scope).await {
                Ok(Some((token, from))) => {
                    (auth, grant) = (RegistryAuth::Bearer(token), Some(from));
                }
                Ok(None) => {}
                // Not fatal: the registry can still take requests without a token.
                Err(e) => {
                    let why = format!("{e:#}");
                    let why = crate::display::escape_if_line_breaking(&why);
                    crate::stderr::line(format_args!(
                        "warning: {why}; scratchsmith goes on without a token for {endpoint}"
                    ));
                }
            }
        }
        if let RegistryAuth::Bearer(token) = &auth {
            let first = bearer_header(token, &endpoint)?;
            *renewal.lock().await = grant.map(|grant| Held {
                now: first.clone(),
                first,
                failed: 0,
                grant,
                http,
            });
        }
        let holds_login = matches!(auth, RegistryAuth::Basic(..));
        Ok((hold_basic(&held, &reference, auth).await, holds_login))
    });
    Ok(Session {
        client,
        rt,
        auth,
        last_put,
    })
}

// The most redirects of one request, also of the `/v2/` probe. reqwest's own limit is the same.
const REDIRECTS: usize = 10;
// How the error for more starts. The rest names a host with no path or query, so it can be shown.
pub(super) const TOO_MANY_REDIRECTS: &str = "too many redirects, the last from ";

/// `url` as an error may show it. The query of a redirect target can hold a signature that opens
/// the blob. In a URL without `://`, `shown` cuts only the query, and the server can choose such a
/// URL.
fn shown_url(url: &reqwest::Url) -> reqwest::Url {
    let mut url = url.clone();
    // These fail only for a URL that can hold no user info.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn with_shown_url(mut e: reqwest::Error) -> reqwest::Error {
    if let Some(url) = e.url_mut() {
        *url = shown_url(url);
    }
    e
}

/// Send `request` with a client that follows no redirect, and follow its redirects here, as
/// `redirected` says. A redirect that cannot be followed is the answer: one with no `Location` that
/// parses, or for a streamed body, which scratchsmith never sends.
///
/// `endpoint` is the registry that the request is for. If the request starts at https, a redirect that
/// `leaves_https` refuses is an error, and its target is not asked. With `by_digest`, it is followed
/// with a warning. `silence` warns about each address on the way.
///
/// With the answer comes whether the last request, which got it, still carried the login.
async fn follow(
    client: &reqwest::Client,
    mut request: reqwest::Request,
    endpoint: &str,
    by_digest: bool,
    silence: Option<&Arc<Silence>>,
) -> std::result::Result<(reqwest::Response, bool), BoxError> {
    let home = request.url().clone();
    let mut followed = 0;
    loop {
        let again = request.try_clone();
        let login = request.headers().contains_key(AUTHORIZATION);
        let answer = silence::execute(client, request, silence)
            .await
            .map_err(with_shown_url)?;
        let status = answer.status().as_u16();
        let to = answer
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|l| std::str::from_utf8(l.as_bytes()).ok())
            .and_then(|l| answer.url().join(l).ok());
        let (301 | 302 | 303 | 307 | 308, Some(to), Some(again)) = (status, to, again) else {
            return Ok((answer, login));
        };
        let plain = home.scheme() == "https" && leaves_https(endpoint, &to);
        if plain && !by_digest {
            return Err(refused_redirect(&to).into());
        }
        if followed == REDIRECTS {
            let last = answer.url().origin().ascii_serialization();
            return Err(format!("{TOO_MANY_REDIRECTS}{last}").into());
        }
        if plain {
            warn_plain_read(endpoint, &to);
        }
        followed += 1;
        request = redirected(again, status, to, &home);
    }
}

/// The next request after `request` got a redirect with `status` to `to`, by reqwest's rules for the
/// method and the body. The login goes only to the origin of `home`, the first request: a redirect
/// to another scheme, host or port drops it for good, even if a later one leads back, because the
/// other server chose that address. reqwest compares only neighbors, so its own redirects bring the
/// login back on the second hop at the other address.
fn redirected(
    mut request: reqwest::Request,
    status: u16,
    to: reqwest::Url,
    home: &reqwest::Url,
) -> reqwest::Request {
    use reqwest::{header, Method};
    let post = request.method() == Method::POST;
    if status == 303 || (post && matches!(status, 301 | 302)) {
        if request.method() != Method::HEAD {
            *request.method_mut() = Method::GET;
        }
        *request.body_mut() = None;
        for name in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_ENCODING,
            header::TRANSFER_ENCODING,
        ] {
            request.headers_mut().remove(name);
        }
    }
    if to.origin() != home.origin() {
        request.headers_mut().remove(header::AUTHORIZATION);
    }
    *request.url_mut() = to;
    request
}

/// The transport of oci-client over `client`, which follows no redirect. `follow` does that.
/// oci-client marks its token requests `NoRedirect` to protect a login. One with no login is
/// followed, because an anonymous token endpoint can redirect.
///
/// For an https `endpoint`, `follow` refuses a redirect to plain http. For a read by digest, whose
/// bytes oci-client compares with that digest, it only warns until 3.0 (TASK-1123), except in the pull
/// of an image, where no released command depends on it. A request that starts at plain http goes to an
/// address that the registry named for an upload. It gets a warning until 3.0 too (TASK-1125).
///
/// `EffectiveUrl` is what oci-client needs to answer a 401 of the registry. The answer to a PUT goes
/// to `last_put`, and oci-client gets no digest from it: it fails a push whose digest header is wrong
/// or unknown to it, but the registry has the manifest by then, so scratchsmith compares it.
///
/// What is read of an answer has a limit. In the pull of an image, it is `Access::answer_limit`, and any
/// answer past it is an error. A successful blob has none here, because its reader (`Blob::pull`) bounds it.
/// Else it is `capped::LIMIT`, also for a blob, because only the config of an `index` source is one. Past
/// it, a success is an error, and a failure keeps its status and loses the rest of its text.
///
/// If the registry itself refuses a token that scratchsmith got (`Held`) with a 401, the request goes out
/// once more with the next token. A 401 to that one is the answer. After a redirect to another origin
/// the request has no token, also back at the registry, so a 401 there says nothing about the token.
async fn registry_transport(
    session: Arc<Transport>,
    request: transport::Request,
) -> std::result::Result<transport::Response, BoxError> {
    let Transport {
        client,
        last_put,
        access,
        endpoint,
        renewal,
        silence,
    } = &*session;
    let (access, silence) = (*access, silence.as_ref());
    let token = request.extensions().get::<NoRedirect>().is_some();
    let stay = token
        && request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION);
    let put = request.method() == reqwest::Method::PUT;
    // `/v2/<name>/blobs/<digest>`. A name can hold a part `blobs` too, but not at that place. The
    // registry chooses the address of the token server, so that one can look the same.
    let mut path = request.uri().path().rsplit('/');
    let (name, kind) = (path.next().unwrap_or_default(), path.next());
    let blob = !token && kind == Some("blobs");
    // A tag holds no `:`.
    let by_digest = blob || (!token && kind == Some("manifests") && name.contains(':'));
    let what = match kind {
        _ if token => "the answer of the token server",
        Some("manifests") => "the manifest",
        Some("blobs") => "the image config",
        _ => "the answer of the registry",
    };
    let only_warn =
        by_digest && request.method() == reqwest::Method::GET && access != Access::PullImage;
    let mut request = reqwest::Request::try_from(request)?;
    let answer = if stay {
        silence::execute(client, request, silence).await?
    } else {
        // oci-client takes only the address of a PATCH or PUT of a blob upload from the answer before
        // it. The other addresses it builds from the image reference, so with https here. It asks for a
        // token only at the origin of the registry, or at Docker Hub's https realm.
        if !token && leaves_https(endpoint, request.url()) {
            warn_plain_upload(endpoint, request.url());
        }
        let sent = put_token(renewal, &mut request).await;
        let again = sent.and_then(|sent| Some((sent, request.try_clone()?)));
        let (answer, login) = follow(client, request, endpoint, only_warn, silence).await?;
        match again {
            Some((sent, mut again))
                if login && answer.status() == reqwest::StatusCode::UNAUTHORIZED =>
            {
                match next_token(renewal, &sent, endpoint).await {
                    Some(token) => {
                        again.headers_mut().insert(AUTHORIZATION, token);
                        follow(client, again, endpoint, only_warn, silence).await?.0
                    }
                    None => answer,
                }
            }
            _ => answer,
        }
    };
    let url = answer.url().as_str().parse();
    let limit = access
        .answer_limit()
        .filter(|_| !(blob && answer.status().is_success()));
    let mut answer = if let Some(limit) = limit {
        let mut head = http::Response::new(());
        *head.status_mut() = answer.status();
        *head.headers_mut() = answer.headers().clone();
        let (body, cut) = read_capped(answer, limit).await?;
        if cut {
            return Err(
                format!("an answer of the registry is over {limit} bytes; refusing").into(),
            );
        }
        head.map(|()| transport::Body::from(body))
    } else {
        let refuse = answer.status().is_success().then_some(what);
        let answer = silence::body(answer, silence);
        if access == Access::PullImage {
            answer
        } else {
            answer.map(|body| transport::Body::wrap(Capped::new(body, refuse)))
        }
    };
    if let Ok(url) = url {
        answer.extensions_mut().insert(EffectiveUrl(url));
    }
    if put {
        let headers = answer.headers_mut();
        *last_put.lock().unwrap_or_else(PoisonError::into_inner) = headers.clone();
        headers.remove(CONTENT_DIGEST);
    }
    Ok(answer)
}

/// What `registry_transport` works with.
struct Transport {
    client: reqwest::Client,
    last_put: LastPut,
    access: Access,
    endpoint: String,
    renewal: Renewal,
    // Not for `Access::PullImage`, which `PULL_READ_TIMEOUT` ends.
    silence: Option<Arc<Silence>>,
}

/// The two HTTP clients a registry command uses: oci-client for the registry protocol, and a
/// plain one for the token exchanges that scratchsmith makes itself: for an identity token, for a
/// password, and for no login at a token server on another host.
struct Clients {
    registry: Client,
    http: reqwest::Client,
    last_put: LastPut,
    renewal: Renewal,
}

/// Build both clients for `endpoint`, reporting a failure instead of dying on it.
///
/// NOT `Client::new`: its redirects can send the login to another address (`follow`), and it
/// PANICS on a host with no CA certificate store, which is most minimal containers and every
/// `FROM scratch` image. With a transport of our own, oci-client ignores the TLS, proxy and timeout
/// fields of `ClientConfig`, so they are set on the client under it.
///
/// The system trust store comes first, so a corporate CA and `SSL_CERT_FILE` keep working and
/// a host that has a store sees no change. Only when that store cannot be used do the clients
/// fall back to the Mozilla roots compiled into the binary.
fn registry_clients(endpoint: &str, access: Access) -> Result<Clients> {
    // `roots`: the only roots to trust, or none for the system's store.
    let build = |roots: &[&[u8]]| -> Result<Clients> {
        let mut http = token_client(CONNECT_TIMEOUT, TOKEN_READ_TIMEOUT);
        let mut registry = registry_client(CONNECT_TIMEOUT);
        if access == Access::PullImage {
            registry = registry.read_timeout(PULL_READ_TIMEOUT);
        }
        if !roots.is_empty() {
            let certs = roots
                .iter()
                .map(|der| reqwest::Certificate::from_der(der))
                .collect::<reqwest::Result<Vec<_>>>()?;
            http = http.tls_certs_only(certs.clone());
            registry = registry.tls_certs_only(certs);
        }
        let registry = registry.build()?;
        let (last_put, renewal) = (LastPut::default(), Renewal::default());
        let session = Arc::new(Transport {
            client: registry,
            last_put: last_put.clone(),
            access,
            endpoint: endpoint.to_string(),
            renewal: renewal.clone(),
            silence: (access != Access::PullImage)
                .then(|| Silence::new(silence::LIMIT, silence::END)),
        });
        let config = ClientConfig {
            protocol: registry_protocol(endpoint),
            ..Default::default()
        };
        Ok(Clients {
            registry: Client::new_with_transport(
                config,
                tower::service_fn(move |request| registry_transport(session.clone(), request)),
            ),
            http: http.build()?,
            last_put,
            renewal,
        })
    };
    let system = match build(&[]) {
        Ok(clients) => return Ok(clients),
        Err(e) => e,
    };

    // Fail closed when the user chose the store. SSL_CERT_FILE or SSL_CERT_DIR is an explicit
    // trust decision, often a narrower one (a single corporate CA). Widening it to Mozilla's
    // whole set because the path is wrong or the file is empty would be the opposite of what
    // they asked for, so the bundled roots are only for a host that configured nothing.
    if let Some(var) = explicit_trust_store(|v| std::env::var_os(v).is_some()) {
        return Err(system).with_context(|| {
            format!(
                "building the registry client for {endpoint}; {var} is set, so scratchsmith \
                 does not fall back to its bundled CA roots. Fix what it points at, or unset it"
            )
        });
    }

    let roots: Vec<&[u8]> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(AsRef::as_ref)
        .collect();
    let clients = build(&roots).with_context(|| {
        format!(
            "building the registry client for {endpoint} with the bundled CA roots, after the \
             system trust store failed ({system:#}). Install ca-certificates or set SSL_CERT_FILE"
        )
    })?;
    // A supply-chain tool must not change whom it trusts in silence.
    crate::stderr::line(format_args!(
        "warning: the system CA trust store could not be used ({system:#}), so TLS uses the \
         Mozilla root certificates bundled with scratchsmith. Set SSL_CERT_FILE to use your own."
    ));
    Ok(clients)
}

// The variable that names the user's own trust store, if one is set. `is_set` is a parameter
// so the rule is testable without touching the process environment.
pub(crate) fn explicit_trust_store(is_set: impl Fn(&str) -> bool) -> Option<&'static str> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR"]
        .into_iter()
        .find(|var| is_set(var))
}

// Plain-HTTP for a localhost registry (matching Docker's insecure-localhost default),
// HTTPS otherwise.
fn registry_protocol(registry: &str) -> ClientProtocol {
    if is_local_registry(registry) {
        ClientProtocol::HttpsExcept(vec![registry.to_string()])
    } else {
        ClientProtocol::Https
    }
}

// Is this registry a localhost one? Handles `host[:port]` and bracketed IPv6
// (`[::1]:5000`); the colons inside a bare IPv6 address mean we can't just split on ':'.
fn is_local_registry(registry: &str) -> bool {
    let host = registry
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next()) // [::1]:5000 -> ::1
        .or_else(|| registry.rsplit_once(':').map(|(h, _)| h)) // host:port -> host
        .unwrap_or(registry);
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests;
