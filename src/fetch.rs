//! `pack go <package>@<version>`: build a Go program from its module with the host Go
//! toolchain, then hand the binary to the pack pipeline. The source spec is user input that
//! decides what code is fetched, so it is parsed strictly here and fuzzed. `pack github` is in
//! `github`.

pub mod github;

use crate::confine::Folder;
use crate::display::{escape_if_line_breaking, quoted, quoted_char, quoted_list};
use crate::error::UsageError;
use crate::platform::Platform;
use anyhow::{bail, Context, Result};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// How long `go install` may run before it is stopped. A cold module cache on a slow link can
/// take minutes; a build still running after this has hung.
const GO_INSTALL_LIMIT: Duration = Duration::from_mins(30);

/// `GOFLAGS` for every build: no host paths in the binary, and no change to a `go.mod`.
const GO_FLAGS: &str = "-trimpath -mod=readonly";

/// Where to get Go; `doctor` names it too.
pub(crate) const GO_URL: &str = "https://go.dev/dl/";

fn go_hint() -> String {
    format!("pack go needs the Go toolchain on PATH: {GO_URL}")
}

/// Where a fetched program sits in the image. Its host path is a temporary directory, so it
/// cannot keep that path as a packed file does.
pub const IMAGE_BIN_DIR: &str = "/usr/local/bin";

/// A source of programs: Go modules, or the files of GitHub releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive] // another ecosystem is a later, additive change
pub enum Ecosystem {
    Go,
    Github,
}

impl Ecosystem {
    /// Every ecosystem, for the CLI surface test: each word is a stable value.
    pub const ALL: &'static [Ecosystem] = &[Ecosystem::Go, Ecosystem::Github];

    /// The word that names it on the command line, in `[fetch] ecosystem` and in the report.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Go => "go",
            Self::Github => "github",
        }
    }

    /// The ecosystem a command-line word names: an exact, lower-case match.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|e| e.word() == word)
    }
}

/// Whether a build runs the C compiler on the cgo code of its packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cgo {
    Off,
    On,
}

/// The `GOARCH` of a platform that `pack go --platform` takes. `image::image_architecture`
/// reads both from the program, so the image names the right one.
///
/// # Errors
///
/// The error is the message to show, for any other platform.
pub fn goarch(platform: &Platform) -> std::result::Result<&'static str, String> {
    match platform.to_string().as_str() {
        "linux/amd64" => Ok("amd64"),
        "linux/arm64" => Ok("arm64"),
        other => Err(format!(
            "pack go cannot build for {other}: pass linux/amd64 or linux/arm64"
        )),
    }
}

// cgo needs a C compiler and the libraries of the other architecture, so it builds for `host` only.
pub(crate) fn check_cgo_platform(cgo: Cgo, goarch: &str, host: &str) -> Result<()> {
    if cgo == Cgo::On && goarch != host {
        bail!(UsageError(format!(
            "--cgo (or `cgo = true` in [fetch]) builds for this host's platform only, linux/{}, and \
             --platform (or `platform` in [fetch]) names linux/{goarch}. Build without cgo, or on a \
             host of that platform",
            escape_if_line_breaking(host)
        )));
    }
    Ok(())
}

/// A parsed Go source spec, `<package>@<version>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpec {
    /// The spec as given.
    pub spec: String,
    /// The Go package path to build.
    pub package: String,
    /// The exact version: a semver tag or a pseudo-version.
    pub version: String,
    /// The program's file name, as `go install` names it.
    pub name: String,
}

impl SourceSpec {
    /// Where the program sits in the image.
    #[must_use]
    pub fn image_path(&self) -> PathBuf {
        Path::new(IMAGE_BIN_DIR).join(&self.name)
    }
}

/// Parse a Go source spec: a package path, `@`, and an exact version. The command line and
/// the config decide it, so each refusal is a usage error, worded to say what to pass instead.
///
/// # Errors
///
/// The error is the message to show, when `spec` is not a package path with an exact version.
pub fn parse_source_spec(spec: &str) -> std::result::Result<SourceSpec, String> {
    // A Go package path and version are printable ASCII. Refusing the rest first also keeps a
    // control character or line break out of every message below, which quote the spec.
    if let Some(c) = spec.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!(
            "pack go: {} is not a Go source: it has the character {}. Pass \
             <package>@<version>, such as github.com/owner/repo/cmd/tool@v1.2.3",
            quoted(spec),
            quoted_char(c)
        ));
    }
    let Some((package, version)) = spec.split_once('@') else {
        // A bad path first, so the hint below never suggests one.
        check_package(spec)?;
        return Err(format!(
            "pack go needs a version: pass {spec}@<version>, such as {spec}@v1.2.3"
        ));
    };
    check_package(package)?;
    check_version(package, version)?;
    let name = exec_name(package);
    // A package path element is already a safe file name; this guards the rule itself.
    if !is_safe_name(name) {
        return Err(format!(
            "pack go cannot name the program {}: its file name must be one plain path element",
            quoted(name)
        ));
    }
    Ok(SourceSpec {
        spec: spec.to_string(),
        package: package.to_string(),
        version: version.to_string(),
        name: name.to_string(),
    })
}

fn path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+')
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(path_char)
        && !name.starts_with('.')
        && !name.starts_with('-')
}

fn check_package(package: &str) -> std::result::Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "pack go: {} is not a Go package path ({why}). Name the package as \
             `go install` does, such as github.com/owner/repo/cmd/tool",
            quoted(package)
        ))
    };
    if package.is_empty() {
        return bad("it is empty");
    }
    if package.contains("...") {
        return bad("a pattern with ... builds several programs; name one package");
    }
    let elements: Vec<&str> = package.split('/').collect();
    for element in &elements {
        if element.is_empty() {
            return bad("it has an empty path element");
        }
        if *element == "." || *element == ".." {
            return bad("a relative path is not a module source");
        }
        if element.starts_with('-') || element.starts_with('.') {
            return bad("a path element starts with - or .");
        }
        if let Some(c) = element.chars().find(|c| !path_char(*c)) {
            return bad(&format!("it has the character {}", quoted_char(c)));
        }
    }
    if !elements[0].contains('.') {
        return bad("its first element has no dot, so it names no module host");
    }
    Ok(())
}

fn check_version(package: &str, version: &str) -> std::result::Result<(), String> {
    if is_exact_version(version) {
        return Ok(());
    }
    let hint = format!(
        "`go list -m <module>@{}` prints the exact version it resolves to",
        if version.is_empty() {
            "latest"
        } else {
            version
        }
    );
    let source = quoted(&format!("{package}@{version}"));
    if version.len() >= 7 && version.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "pack go: {source} names a commit hash. Pass the commit's pseudo-version instead, \
             such as v0.0.0-20250915201037-7f05d217867b: {hint}"
        ));
    }
    Err(format!(
        "pack go: {source} is not an exact version, so the build could change from one run \
         to the next. Pass a full semver tag such as v1.2.3, or a pseudo-version: {hint}"
    ))
}

/// A canonical semver version with a `v`: `vMAJOR.MINOR.PATCH`, an optional pre-release (which
/// covers Go pseudo-versions), and `+incompatible` as the only build suffix, as Go writes it.
#[must_use]
pub fn is_exact_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix('v') else {
        return false;
    };
    let rest = rest.strip_suffix("+incompatible").unwrap_or(rest);
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let numeric = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| numeric(p)) {
        return false;
    }
    match pre {
        None => true,
        Some(pre) => pre.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (!id.bytes().all(|b| b.is_ascii_digit()) || numeric(id))
        }),
    }
}

// The file name `go install` gives the program: the last element of the package path, or the
// one before it when the last is a major-version suffix such as `v2` (Go's DefaultExecName).
fn exec_name(package: &str) -> &str {
    let mut elements = package.rsplit('/');
    let last = elements.next().unwrap_or(package);
    match elements.next() {
        Some(before) if is_version_element(last) => before,
        _ => last,
    }
}

// The repository a module lives in, for the source label: a `/vN` major-version suffix is a
// path element of the module, not of the repository.
fn source_url(module: &str) -> String {
    match module.rsplit_once('/') {
        Some((repo, last)) if is_version_element(last) => format!("https://{repo}"),
        _ => format!("https://{module}"),
    }
}

fn is_version_element(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'v' || b[1] == b'0' || (b[1] == b'1' && b.len() == 2) {
        return false;
    }
    b[1..].iter().all(u8::is_ascii_digit)
}

/// The `source` object of the pack report: where a fetched program came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SourceReport {
    /// `go` or `github`.
    pub ecosystem: Ecosystem,
    /// The source spec as given.
    pub spec: String,
    /// The module the program was built from, or the repository `<owner>/<repo>`.
    pub name: String,
    /// The module version that was built, or the release's tag.
    pub version: String,
    /// The release file (`github`).
    pub asset: Option<String>,
    /// The path of the program in the release file, when that is an archive (`github`).
    pub asset_member: Option<String>,
    /// The module's hash, as the Go checksum database records it (`h1:...`), or the hash of the
    /// release file (`sha256:...`).
    pub digest: Option<String>,
    /// What built it: `host:<go version>`, or `none` for a release file.
    pub builder: String,
    /// The integrity checks that applied: `go-sumdb` when the Go command checked the module
    /// against the checksum database, `user-sha256` when the release file had the hash that the
    /// user gave, `cosign-identity` when it also had a signature by `signer`, `github-attestation`
    /// when GitHub had a build provenance attestation of it by `signer` from the same repository.
    pub verified: Vec<String>,
    /// Who signed the release file or its attestation, when cosign checked that
    /// (`--asset-certificate-identity`). A signature of the file does not say who built the program.
    pub signer: Option<github::Signer>,
    /// Whether the build had cgo on (`go`). `None` for a release file, which was not built here.
    pub cgo: Option<bool>,
    /// How the build was confined (`--cgo-confine`). `None` when it was not.
    pub confinement: Option<Confinement>,
}

/// The confinement of a build. An object, so that it can say more later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Confinement {
    /// The newest Landlock version whose rules it used. The kernel can have a later one.
    pub landlock: u32,
    /// The folders of `--cgo-confine-read`, each by its real path when it was opened.
    pub extra_read: Vec<String>,
}

/// What the pack needs to know about a fetched program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedSource {
    /// Where the program sits in the image.
    pub image_path: PathBuf,
    /// The room that it takes in `$TMPDIR`, in bytes.
    pub size: u64,
    /// The platform that it was built for, such as `linux/amd64`. `None` for a downloaded one.
    pub platform: Option<String>,
    /// The report's `source` object.
    pub report: SourceReport,
    /// The fetch, and the build if there is one, in milliseconds.
    pub fetch_ms: u64,
}

/// A program from a source, ready to pack. The temporary directory that holds it is
/// removed when this drops, or when a signal ends scratchsmith.
#[derive(Debug)]
pub struct Fetched {
    /// The program on the host.
    pub binary: PathBuf,
    pub source: PackedSource,
    /// Environment settings that were ignored, a checksum database that did not apply, and a signature
    /// that cosign did not confirm for the repository of the release.
    pub warnings: Vec<String>,
    /// Labels for the image, `KEY=VALUE`: the module or repository, and the version.
    pub labels: Vec<String>,
    /// Holds the program, so it must live until the pack ends.
    _dir: crate::proc::DirAtSignal,
}

impl Fetched {
    /// A `Fetched` from parts, for tests outside this module.
    #[cfg(test)]
    pub(crate) fn for_test(
        binary: PathBuf,
        source: PackedSource,
        warnings: Vec<String>,
        labels: Vec<String>,
        dir: crate::proc::DirAtSignal,
    ) -> Self {
        Self {
            binary,
            source,
            warnings,
            labels,
            _dir: dir,
        }
    }
}

// The settings `go env` reports, as the user's environment and go env file set them.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct GoEnv {
    #[serde(default)]
    gohostos: String,
    #[serde(default)]
    gohostarch: String,
    #[serde(default)]
    goos: String,
    #[serde(default)]
    goarch: String,
    #[serde(default)]
    goflags: String,
    #[serde(default)]
    gosumdb: String,
    #[serde(default)]
    gonosumdb: String,
    #[serde(default)]
    goprivate: String,
    #[serde(default)]
    cc: String,
}

// Every go call in this module goes through here. GOTOOLCHAIN=local stops go from downloading
// and running another toolchain. Set nothing else: each call adds its own environment.
fn local_go(mut command: Command) -> Command {
    command.env("GOTOOLCHAIN", "local");
    command
}

fn go_command() -> Command {
    local_go(crate::proc::tool("go"))
}

fn go_env() -> Result<GoEnv> {
    go_env_json(go_command().args([
        "env",
        "-json",
        "GOHOSTOS",
        "GOHOSTARCH",
        "GOOS",
        "GOARCH",
        "GOFLAGS",
        "GOSUMDB",
        "GONOSUMDB",
        "GOPRIVATE",
        "CC",
    ]))
}

fn go_env_json<T: serde::de::DeserializeOwned>(command: &mut Command) -> Result<T> {
    let out = match command.output() {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("go not found; {}", go_hint()),
        Err(e) => return Err(e).context("running go env"),
    };
    if !out.status.success() {
        bail!(
            "go env failed ({}):{}",
            out.status,
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    serde_json::from_slice(&out.stdout).context("reading the output of go env -json")
}

/// Build `spec` with the host Go toolchain into a fresh temporary directory: for Linux on `goarch`
/// (this host's architecture if `None`), with the local toolchain only, and with cgo as `cgo` says.
/// With `confine`, Landlock confines the build, which can also read the folders in it.
///
/// # Errors
///
/// Fails when Go is missing or runs on another OS, when `go install` fails or runs past its time
/// limit, and when it did not build the one program that `spec` names. A confined build is refused on
/// a kernel that cannot confine it. With `cgo`, a `goarch` other than the host's is refused, and so is
/// a musl host that is neither `x86_64` nor arm64.
pub fn fetch_go(
    spec: &SourceSpec,
    goarch: Option<&str>,
    cgo: Cgo,
    confine: Option<&[Folder]>,
) -> Result<Fetched> {
    let started = Instant::now();
    let env = go_env()?;
    if let Some(goarch) = goarch {
        // Again, because this Go can be of another architecture than scratchsmith.
        check_cgo_platform(cgo, goarch, &env.gohostarch)?;
    }
    check_go_host(&env, cgo)?;
    let confinement = match confine {
        Some(folders) => Some(Confinement {
            landlock: crate::confine::check()?,
            extra_read: folders
                .iter()
                .map(|folder| folder.path().to_string_lossy().into_owned())
                .collect(),
        }),
        None => None,
    };
    let mut warnings = ignored_settings(&env, |key| std::env::var(key).ok(), cgo, goarch);
    let dir = crate::proc::DirAtSignal::new(|| crate::tempdir::private_tempdir("scratchsmith-go-"))
        .context("creating a directory for the Go build")?;
    let target = format!("{}@{}", spec.package, spec.version);
    let (name, limit) = (&spec.name, GO_INSTALL_LIMIT);
    let build = Build {
        goarch: goarch.unwrap_or(&env.gohostarch),
        cgo,
        confine,
    };
    let binary = go_install(&target, name, &env, &build, dir.path(), limit)?;
    let info = build_info(&binary)?;
    if info.path != spec.package {
        bail!(
            "go install {target} built the package {}, not {}",
            escape_if_line_breaking(&info.path),
            spec.package
        );
    }
    let sumdb = sumdb_checks(&env, &info.module);
    if !sumdb {
        warnings.push(format!(
            "the Go checksum database did not check {}@{} (GOSUMDB is off, or GONOSUMDB or \
             GOPRIVATE matches it or holds a pattern scratchsmith cannot read), so nothing \
             checked the module against a public record",
            escape_if_line_breaking(&info.module),
            escape_if_line_breaking(&info.version)
        ));
    }
    warnings.extend(unchecked_deps(&env, &info.module, &info.deps));
    let report = SourceReport {
        ecosystem: Ecosystem::Go,
        spec: spec.spec.clone(),
        name: info.module.clone(),
        version: info.version.clone(),
        asset: None,
        asset_member: None,
        digest: info.sum,
        builder: format!("host:{}", info.go),
        verified: if sumdb {
            vec!["go-sumdb".to_string()]
        } else {
            Vec::new()
        },
        signer: None,
        cgo: Some(cgo == Cgo::On),
        confinement,
    };
    let labels = vec![
        format!(
            "org.opencontainers.image.source={}",
            source_url(&info.module)
        ),
        format!("org.opencontainers.image.version={}", info.version),
    ];
    let size = size_of(&binary)?;
    Ok(Fetched {
        binary,
        source: PackedSource {
            image_path: spec.image_path(),
            size,
            platform: Some(format!("linux/{}", build.goarch)),
            report,
            fetch_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        },
        warnings,
        labels,
        _dir: dir,
    })
}

// Refuse a host that `pack go` does not support: not Linux, or musl with cgo on another
// architecture than x86_64 and arm64.
fn check_go_host(env: &GoEnv, cgo: Cgo) -> Result<()> {
    if env.gohostos != "linux" {
        bail!(
            "pack go builds for Linux, and this Go toolchain runs on {}. Run pack go on a Linux \
             host",
            escape_if_line_breaking(&env.gohostos)
        );
    }
    let packs_musl = matches!(&*env.gohostarch, "amd64" | "arm64");
    if cgo == Cgo::On && !packs_musl && host_cc_is_musl(&env.cc) {
        bail!(
            "pack go --cgo (or `cgo = true` in [fetch]) on this {} host builds a musl program, \
             and scratchsmith packs musl programs on x86_64 (amd64) and arm64 only. Build \
             without cgo, or on a glibc host",
            escape_if_line_breaking(&env.gohostarch)
        );
    }
    Ok(())
}

// How `go install` builds.
struct Build<'a> {
    goarch: &'a str,
    cgo: Cgo,
    confine: Option<&'a [Folder]>,
}

// Run `go install <target>` in `dir`, and return the path of the one program it must build.
fn go_install(
    target: &str,
    name: &str,
    env: &GoEnv,
    how: &Build,
    dir: &Path,
    limit: Duration,
) -> Result<PathBuf> {
    let confine = how.confine;
    let cross = how.goarch != env.gohostarch;
    let bin = make_dir(dir, "bin")?;
    // The folder that a confined build can write in, without `bin`: this process is not confined and
    // copies the program to there, so no confined build can change what is packed.
    let copied = cross || confine.is_some();
    let area = if copied {
        make_dir(dir, "build")?
    } else {
        dir.to_path_buf()
    };
    let installed = if cross {
        format!("bin/linux_{}", how.goarch)
    } else {
        "bin".into()
    };
    let gobin = area.join("bin");
    if copied && !cross {
        make_dir(&area, "bin")?;
    }
    let cgo = if how.cgo == Cgo::On { "1" } else { "0" };
    let mut settings = vec![
        ("GOOS", "linux".as_ref()),
        ("GOARCH", how.goarch.as_ref()),
        ("CGO_ENABLED", cgo.as_ref()),
        ("GOFLAGS", GO_FLAGS.as_ref()),
    ];
    if !cross {
        settings.push(("GOBIN", gobin.as_os_str()));
    }
    let mut all = BTreeMap::new();
    if cross || confine.is_some() {
        all = all_settings(&settings)?;
    }
    if cross {
        install_in_own_gopath(&mut all, &area)?;
    }
    let with_settings = |command: &mut Command| {
        if cross {
            command.env_remove("GOBIN").envs(&all);
        }
        command.envs(settings.iter().copied());
    };
    let (mut command, hint) = if let Some(folders) = confine {
        let mut command = local_go(Command::new(go_in_its_root(&all)?));
        crate::stderr::line(format_args!("downloading the modules of {target}"));
        let mut dry_run = go_command();
        dry_run.args(["install", "-n", target]);
        with_settings(&mut dry_run);
        dry_run.envs(NO_COMPILER);
        crate::supplychain::run_captured(dry_run, "go install -n", &go_hint(), limit)?;
        confine_build(&mut command, &all, folders, &area)?;
        let hint =
            ". With --cgo-confine the build reads little more than the system's folders such \
                    as /usr, the Go root, the module cache and the folders that --cgo-confine-read \
                    names, so it finds no compiler, header, library or other file elsewhere. It also gets few \
                    of your environment variables: --verbose names those that it does not get, or \
                    gets with another value";
        command.envs(settings.iter().copied());
        (command, hint)
    } else {
        let mut command = go_command();
        with_settings(&mut command);
        (command, "")
    };
    command.args(["install", target]);
    crate::stderr::line(format_args!("building {target} with go install"));
    let output = crate::proc::Output::Step;
    let status = crate::proc::run_streaming(&mut command, "go install", &go_hint(), limit, output)
        .map_err(|e| {
            // The kernel can refuse the confinement in the child, as under a seccomp profile.
            if confine.is_some() && e.is::<std::io::Error>() {
                e.context("building with --cgo-confine")
            } else {
                e
            }
        })?;
    if !status.success() {
        bail!("go install {target} failed ({status}); its messages are above{hint}");
    }
    if confine.is_some() {
        // The pack needs the room.
        let _ = std::fs::remove_dir_all(area.join("cache"));
    }
    let program = built_program(target, name, &area, &installed, confine.is_some())?;
    // A relative --include starts at the program's directory, so that is the same in each build.
    let binary = bin.join(name);
    if copied {
        copy_open(&program, &binary).with_context(|| {
            format!(
                "copying the program to {}",
                crate::display::printable(&binary)
            )
        })?;
        // The pack needs the room. No link in `area` or in its place is followed.
        let _ = std::fs::remove_dir_all(&area);
    }
    Ok(binary)
}

// The one program that `go install <target>` must leave in the folder `installed` of `area`, open.
fn built_program(
    target: &str,
    name: &str,
    area: &Path,
    installed: &str,
    confined: bool,
) -> Result<File> {
    let (built, program) = match open_built(area, installed, name, confined) {
        Err(Errno::LOOP | Errno::NOTDIR) if confined => bail!(
            "go install {target} left a link or another kind of file in place of the program {name} \
             or of its folder, and with --cgo-confine scratchsmith reads only a regular file there. \
             Nothing was packed"
        ),
        built => built.with_context(|| {
            let installed = area.join(installed);
            format!("reading {}", crate::display::printable(&installed))
        })?,
    };
    program.filter(|_| built.len() == 1).with_context(|| {
        format!(
            "go install {target} did not build one program named {name}: it wrote {}",
            quoted_list(built.iter().map(|name| name.to_string_lossy()))
        )
    })
}

// The names in the folder `installed` of `area`, and the regular file `name` there, open. With
// `confined`, no link below `area` is followed. Use the open file from here on, not its path.
fn open_built(
    area: &Path,
    installed: &str,
    name: &str,
    confined: bool,
) -> rustix::io::Result<(Vec<OsString>, Option<File>)> {
    let links = if confined {
        OFlags::NOFOLLOW
    } else {
        OFlags::empty()
    };
    let folder = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut dir = rustix::fs::open(area, folder, Mode::empty())?;
    for part in installed.split('/') {
        dir = rustix::fs::openat(&dir, part, folder | links, Mode::empty())?;
    }
    let mut built = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let entry = entry?;
        let entry = OsStr::from_bytes(entry.file_name().to_bytes());
        if entry != "." && entry != ".." {
            built.push(entry.to_owned());
        }
    }
    // NONBLOCK: a pipe must not hold up the open.
    let file = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(&dir, name, file | links, Mode::empty()) {
        Err(Errno::NOENT) => None,
        opened => Some(File::from(opened?)),
    };
    let is_regular = |file: &File| file.metadata().is_ok_and(|meta| meta.is_file());
    Ok((built, file.filter(is_regular)))
}

// Copy what `from` holds now, with its mode, to the new file `to`.
fn copy_open(from: &File, to: &Path) -> std::io::Result<()> {
    let meta = from.metadata()?;
    let mut to = File::create_new(to)?;
    // No more than this size, so that the copy has an end.
    std::io::copy(&mut from.take(meta.len()), &mut to)?;
    to.set_permissions(meta.permissions())
}

// Go installs a program for another architecture only into the GOPATH, and not at all if GOBIN is set,
// also by `go env -w`. So make `own` the GOPATH in `all`, the user's settings, and turn the go env
// file off. The module cache stays the user's, because `all` names it.
fn install_in_own_gopath(all: &mut BTreeMap<String, String>, own: &Path) -> Result<()> {
    // Go would put one in the new GOPATH, read-only, so that the folder could not be removed.
    if all.get("GOMODCACHE").is_none_or(String::is_empty) {
        bail!("module cache not found: set GOMODCACHE, GOPATH or HOME. Nothing was built");
    }
    all.remove("GOBIN");
    all.insert("GOENV".into(), "off".into());
    let path = own.to_str().context("$TMPDIR is not valid UTF-8")?;
    if path.contains(':') {
        bail!(
            "$TMPDIR has a `:` in its path, {}, and a build for another platform needs a GOPATH \
             there, which Go splits at each `:`. Set TMPDIR to another directory",
            crate::display::printable(own)
        );
    }
    let gopath = all.insert("GOPATH".into(), path.into());
    let gopath = gopath.unwrap_or_default();
    // What Go last saw of the checksum database is in the GOPATH. With the user's, it still notices
    // a database that changed its past.
    let first = std::env::split_paths(&gopath).next().unwrap_or_default();
    if all.get("GOSUMDB").is_none_or(|db| db != "off") && first.is_absolute() {
        let seen = first.join("pkg/sumdb");
        // Go makes it too. Where it cannot, this build starts with an empty state.
        if std::fs::create_dir_all(&seen).is_ok() {
            let link = make_dir(own, "pkg")?.join("sumdb");
            std::os::unix::fs::symlink(&seen, &link)
                .with_context(|| format!("creating {}", crate::display::printable(&link)))?;
        }
    }
    Ok(())
}

fn size_of(program: &Path) -> Result<u64> {
    let meta = std::fs::metadata(program);
    let meta = meta.with_context(|| format!("reading {}", crate::display::printable(program)))?;
    Ok(meta.len())
}

fn make_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    let dir = parent.join(name);
    std::fs::create_dir(&dir)
        .with_context(|| format!("creating {}", crate::display::printable(&dir)))?;
    Ok(dir)
}

// What `go env -w` can set and a plain `go env` does not list.
const UNLISTED_SETTINGS: [&str; 12] = [
    "CGO_CFLAGS_ALLOW",
    "CGO_CFLAGS_DISALLOW",
    "CGO_CPPFLAGS_ALLOW",
    "CGO_CPPFLAGS_DISALLOW",
    "CGO_CXXFLAGS_ALLOW",
    "CGO_CXXFLAGS_DISALLOW",
    "CGO_FFLAGS_ALLOW",
    "CGO_FFLAGS_DISALLOW",
    "CGO_LDFLAGS_ALLOW",
    "CGO_LDFLAGS_DISALLOW",
    "FC",
    "GO_EXTLINK_ENABLED",
];

// The settings that name a compiler, for a run of Go outside the confinement that builds nothing. A
// plain `go env` asks the one of `CC` which flags it knows, and `go install -n` asks each that a cgo
// package needs for its version (TASK-1217). Both go on without an answer, as on a host with no
// compiler, and nobody can execute this file.
const NO_COMPILER: [(&str, &str); 3] = [
    ("CC", "/dev/null"),
    ("CXX", "/dev/null"),
    ("FC", "/dev/null"),
];

// Every Go setting as a build with `settings` sees it, the user's go env file included.
fn all_settings(settings: &[(&str, &OsStr)]) -> Result<BTreeMap<String, String>> {
    let env = |names: &[&str], more: &[(&str, &str)]| {
        let mut command = go_command();
        command.args(["env", "-json"]).args(names);
        command.envs(settings.iter().copied());
        go_env_json::<BTreeMap<_, _>>(command.envs(more.iter().copied()))
    };
    let mut all = env(&[], &NO_COMPILER)?;
    // Named, no setting here starts a compiler.
    all.extend(env(
        &[&UNLISTED_SETTINGS[..], &["CC", "CXX"]].concat(),
        &[],
    )?);
    Ok(all)
}

fn setting<'a>(settings: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    let value = settings.get(name).filter(|value| !value.is_empty());
    let value = value.with_context(|| format!("go env reports no {name}"))?;
    Ok(value)
}

// The `go` that a confined build runs. A `go` on PATH can be a shim (asdf, mise) that the build
// may not read, and the exec would then go on to the next `go` on PATH, of any version.
fn go_in_its_root(settings: &BTreeMap<String, String>) -> Result<PathBuf> {
    let go = Path::new(setting(settings, "GOROOT")?).join("bin/go");
    if !go.is_file() {
        bail!(
            "--cgo-confine (or `cgo-confine = true` in [fetch]) runs the go command of the Go \
             root, and there is no {}. Nothing was built. Install a complete Go toolchain",
            crate::display::printable(&go)
        );
    }
    Ok(go)
}

// The Go settings that only a download uses. GOAUTH can hold a command with a login. GOPRIVATE's
// other use is the default of GONOSUMDB, and `go env` reports that one with the default applied.
const DOWNLOAD_SETTINGS: [&str; 4] = ["GOAUTH", "GOINSECURE", "GOPRIVATE", "GOVCS"];

// What a confined build gets of the user's environment beside the Go settings. docs/pack-go.md
// ("Build with cgo") lists it for the user. A variable can join in any release. To drop one can
// break a build.
const PASSED_VARIABLES: [&str; 26] = [
    "PATH",
    // A compiler wrapper can look for it, and a program can fail without one.
    "HOME",
    // The limits of the Go tools on CPU and memory. `pack go` ignores GOFLAGS, so `-p` is no way.
    "GOGC",
    "GOMAXPROCS",
    "GOMEMLIMIT",
    // The language of the compiler's messages and its character set.
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    // Where gcc and clang look for headers, libraries and their own programs.
    "COMPILER_PATH",
    "CPATH",
    "CPLUS_INCLUDE_PATH",
    "C_INCLUDE_PATH",
    "GCC_EXEC_PREFIX",
    "LIBRARY_PATH",
    "OBJC_INCLUDE_PATH",
    // The date that `__DATE__` and `__TIME__` give, for a reproducible build.
    "SOURCE_DATE_EPOCH",
    // ld looks here for the libraries of a library, and the loader for those of the compiler.
    "LD_LIBRARY_PATH",
    // The run path that ld writes into the program.
    "LD_RUN_PATH",
    // Where pkg-config finds its files, and which paths it leaves out of its answer.
    "PKG_CONFIG_ALLOW_SYSTEM_CFLAGS",
    "PKG_CONFIG_ALLOW_SYSTEM_LIBS",
    "PKG_CONFIG_LIBDIR",
    "PKG_CONFIG_PATH",
    "PKG_CONFIG_SYSROOT_DIR",
    "PKG_CONFIG_SYSTEM_INCLUDE_PATH",
    "PKG_CONFIG_SYSTEM_LIBRARY_PATH",
];

// Confine `go install` for `--cgo-confine`. C code from other people's modules can name a file to
// copy into the program, and with cgo off an assembly file can `#include` one. The dry run before
// this one downloaded the modules, so this build needs no network and no login.
fn confine_build(
    command: &mut Command,
    settings: &BTreeMap<String, String>,
    folders: &[Folder],
    dir: &Path,
) -> Result<()> {
    let modules = Path::new(setting(settings, "GOMODCACHE")?);
    let work = make_dir(dir, "work")?;
    // GOSUMDB is the database's key, and then a URL that can hold a password.
    let sumdb_key = setting(settings, "GOSUMDB").unwrap_or_default();
    let sumdb_key = sumdb_key.split_whitespace().next().unwrap_or_default();
    let passed = PASSED_VARIABLES
        .iter()
        .filter_map(|name| Some((name, std::env::var_os(name)?)));
    let settings_passed = settings
        .iter()
        .filter(|(name, _)| !DOWNLOAD_SETTINGS.contains(&name.as_str()));
    command
        .current_dir(&work)
        // Code in the build could send a token of the user's environment away.
        .env_clear()
        .envs(passed)
        .envs(settings_passed)
        .env("GOTOOLCHAIN", "local")
        .env("GOSUMDB", sumdb_key)
        // The go env file can hold a proxy password, so the build cannot read it.
        .env("GOENV", "off")
        .env("GOPROXY", file_url(&modules.join("cache/download")))
        .env("GONOPROXY", "none")
        // Not the user's build cache: an object that an unconfined build left there can hold a
        // file already, and what this build writes could reach a later one.
        .env("GOCACHE", dir.join("cache"))
        .env("GOCACHEPROG", "")
        .env("GOTMPDIR", &work)
        .env("TMPDIR", &work)
        // A ccache on PATH fails when it cannot write its cache, and an object in there can hold
        // a file already. With this it only runs the compiler.
        .env("CCACHE_DISABLE", "1");
    crate::verbose::line(|| {
        let given: BTreeMap<_, _> = command.get_envs().collect();
        let changed: BTreeSet<_> = std::env::vars_os()
            .filter(|(name, value)| given.get(name.as_os_str()) != Some(&Some(value)))
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        format!(
            "the confined build does not get these environment variables, or gets them with \
             another value: {}",
            quoted_list(changed)
        )
    });
    // The checksum database's signed state, which Go keeps in the first GOPATH entry.
    let sumdb = std::env::split_paths(setting(settings, "GOPATH")?).next();
    let sumdb = sumdb.unwrap_or_default().join("pkg/sumdb");
    let read = [
        "/usr",
        "/bin",
        "/lib",
        "/lib64",
        // The library paths of the glibc and of the musl loader.
        "/etc/ld.so.cache",
        "/etc/ld-musl-x86_64.path",
        "/etc/ld-musl-aarch64.path",
        setting(settings, "GOROOT")?,
    ]
    .map(Path::new);
    let clang = clang_settings(Path::new("/etc"));
    let clang = clang.iter().map(PathBuf::as_path).collect::<Vec<_>>();
    let read = [&read[..], &clang, &[modules, &sumdb]].concat();
    let write = [dir, Path::new("/dev/null")];
    crate::confine::confine(command, &read, folders, &write)
        .context("confining the build with Landlock")
}

// The directories of clang's configuration files in `etc`. clang fails if one exists and it cannot
// read it. `clang` is that of Fedora, RHEL and openSUSE. Alpine, and Fedora's packages of older
// versions, add the version, as in `clang23`.
fn clang_settings(etc: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(etc) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let version = name.as_bytes().strip_prefix(b"clang");
            version.is_some_and(|version| version.iter().all(u8::is_ascii_digit))
        })
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

// `GOPROXY` splits its value at a comma or a `|`, so everything but a plain path character is
// percent-encoded.
fn file_url(path: &Path) -> String {
    let mut url = String::from("file://");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url
}

// The settings a build ignores, each with a warning. `GOOS`, `GOARCH` and `GOFLAGS` are read
// from `go env`, so a go env file counts too. `CGO_ENABLED` is read from the environment:
// `go env` reports 1 whenever a C compiler exists. The JSON report holds each warning as it is
// here, so the values are escaped here.
fn ignored_settings(
    env: &GoEnv,
    var: impl Fn(&str) -> Option<String>,
    cgo: Cgo,
    goarch: Option<&str>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if !env.goos.is_empty() && env.goos != "linux" {
        warnings.push(format!(
            "GOOS={} is ignored: pack go builds for Linux",
            escape_if_line_breaking(&env.goos)
        ));
    }
    // `go env` gives the host's for a GOARCH that is not set.
    if !env.goarch.is_empty() && env.goarch != env.gohostarch && goarch != Some(&*env.goarch) {
        let set = escape_if_line_breaking(&env.goarch);
        warnings.push(match goarch {
            Some(goarch) => format!(
                "GOARCH={set} is ignored: --platform (or `platform` in [fetch]) names linux/{goarch}"
            ),
            None => format!(
                "GOARCH={set} is ignored: pack go builds for this host's architecture, {}, unless \
                 you pass --platform or set `platform` in [fetch]",
                escape_if_line_breaking(&env.gohostarch)
            ),
        });
    }
    match var("CGO_ENABLED").as_deref() {
        Some("1") if cgo == Cgo::Off => warnings.push(
            "CGO_ENABLED=1 is ignored: pack go builds with cgo off unless you pass --cgo or set \
             `cgo = true` in [fetch]"
                .to_string(),
        ),
        Some("0") if cgo == Cgo::On => warnings.push(
            "CGO_ENABLED=0 is ignored: --cgo (or `cgo = true` in [fetch]) builds with cgo on"
                .to_string(),
        ),
        _ => {}
    }
    if !env.goflags.trim().is_empty() {
        warnings.push(format!(
            "GOFLAGS={} is ignored: pack go sets GOFLAGS={GO_FLAGS}",
            escape_if_line_breaking(env.goflags.trim())
        ));
    }
    if let Some(toolchain) = var("GOTOOLCHAIN").filter(|t| !t.is_empty() && t != "local") {
        warnings.push(format!(
            "GOTOOLCHAIN={} is ignored: pack go uses the local Go toolchain only",
            escape_if_line_breaking(&toolchain)
        ));
    }
    warnings
}

// A warning for the dependencies the checksum database did not check: Go applies the same
// patterns to each one. With GOSUMDB off, the warning on the main module covers them all.
fn unchecked_deps(env: &GoEnv, module: &str, deps: &[String]) -> Option<String> {
    if env.gosumdb.trim() == "off" {
        return None;
    }
    let unchecked: Vec<&str> = deps
        .iter()
        .filter(|dep| !sumdb_checks(env, dep))
        .map(String::as_str)
        .collect();
    let module = escape_if_line_breaking(module);
    let names = unchecked.join(", ");
    let names = escape_if_line_breaking(&names);
    match unchecked.as_slice() {
        [] => None,
        [_] => Some(format!(
            "the Go checksum database did not check {names}, a module that {module} uses \
             (GONOSUMDB or GOPRIVATE matches it, or holds a pattern scratchsmith cannot read)"
        )),
        _ => Some(format!(
            "the Go checksum database did not check these modules that {module} uses \
             (GONOSUMDB or GOPRIVATE matches them, or holds a pattern scratchsmith cannot read): {names}"
        )),
    }
}

// Whether the C compiler Go would use targets musl, as on Alpine: its `-dumpmachine` triplet
// ends in `musl`. A compiler that cannot be asked counts as not musl, and `go install` then
// says what is wrong with it.
fn host_cc_is_musl(cc: &str) -> bool {
    let cc = cc.split_whitespace().next().unwrap_or("gcc");
    Command::new(cc)
        .arg("-dumpmachine")
        .output()
        .is_ok_and(|out| {
            out.status.success() && triplet_is_musl(&String::from_utf8_lossy(&out.stdout))
        })
}

fn triplet_is_musl(triplet: &str) -> bool {
    triplet
        .trim()
        .rsplit('-')
        .next()
        .is_some_and(|abi| abi.starts_with("musl"))
}

// Whether the Go command checks `module` against the checksum database. A glob this cannot
// read for sure (a `[` class or a `\` escape) counts as a match, so the answer errs to "no".
fn sumdb_checks(env: &GoEnv, module: &str) -> bool {
    if env.gosumdb.trim() == "off" {
        return false;
    }
    // Go reads GONOSUMDB, and GOPRIVATE when GONOSUMDB is unset.
    let globs = if env.gonosumdb.is_empty() {
        &env.goprivate
    } else {
        &env.gonosumdb
    };
    !match_prefix_patterns(globs, module)
}

// Go's `module.MatchPrefixPatterns`: a comma-separated list of globs, each matched against the
// leading path elements of `target`, as many as the glob has.
fn match_prefix_patterns(globs: &str, target: &str) -> bool {
    for glob in globs.split(',') {
        let glob = glob.strip_suffix('/').unwrap_or(glob);
        if glob.is_empty() {
            continue;
        }
        if glob.contains(['[', '\\']) {
            return true;
        }
        let n = glob.matches('/').count();
        let elements: Vec<&str> = target.split('/').collect();
        if elements.len() <= n {
            continue;
        }
        if glob_match(glob, &elements[..=n].join("/")) {
            return true;
        }
    }
    false
}

// `path.Match` for `*` and `?`, which never match a `/`.
fn glob_match(glob: &str, name: &str) -> bool {
    let (glob, name): (Vec<char>, Vec<char>) = (glob.chars().collect(), name.chars().collect());
    let (mut g, mut n) = (0, 0);
    // After a mismatch, only the last `*` takes one more character. To retry the earlier ones too
    // finds nothing new, and takes exponential time.
    let mut star = None;
    loop {
        match (glob.get(g), name.get(n)) {
            (Some('*'), _) => {
                g += 1;
                star = Some((g, n));
            }
            (None, None) => return true,
            (Some('?'), Some(c)) if *c != '/' => (g, n) = (g + 1, n + 1),
            (Some(want), Some(c)) if *want != '?' && want == c => (g, n) = (g + 1, n + 1),
            _ => match star {
                Some((after, end)) if name.get(end).is_some_and(|c| *c != '/') => {
                    star = Some((after, end + 1));
                    (g, n) = (after, end + 1);
                }
                _ => return false,
            },
        }
    }
}

/// What `go version -m` reports for the built program.
#[derive(Debug, PartialEq, Eq)]
pub struct BuildInfo {
    /// The Go version that built it, such as `go1.24.7`.
    pub go: String,
    /// The package path of the program.
    pub path: String,
    /// The main module's path.
    pub module: String,
    /// The main module's version.
    pub version: String,
    /// The main module's hash (`h1:...`), when the build information holds one.
    pub sum: Option<String>,
    /// The module paths of the dependencies built in.
    pub deps: Vec<String>,
}

fn build_info(binary: &Path) -> Result<BuildInfo> {
    let out = go_command()
        .args(["version", "-m"])
        .arg(binary)
        .output()
        .context("running go version -m")?;
    if !out.status.success() {
        bail!(
            "go version -m failed ({}):{}",
            out.status,
            crate::proc::quote_output(&out.stderr, crate::proc::QUOTED_LINES)
        );
    }
    parse_build_info(&String::from_utf8_lossy(&out.stdout))
        .context("reading the Go build information of the built program")
}

/// Read the output of `go version -m`: `<file>: go1.24.7`, then tab-separated `path`, `mod` and
/// other lines. Public for the `go_build_info` fuzz target.
///
/// # Errors
///
/// Fails when `text` names no Go version, no package path or no main module.
pub fn parse_build_info(text: &str) -> Result<BuildInfo> {
    let mut lines = text.lines();
    let go = lines
        .next()
        .and_then(|l| l.rsplit_once(": "))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| v.starts_with("go"))
        .context("no Go version")?;
    let (mut path, mut module, mut deps) = (None, None, Vec::new());
    for line in lines {
        let fields: Vec<&str> = line.trim_start_matches('\t').split('\t').collect();
        match fields.as_slice() {
            ["path", p] => path = Some(p.to_string()),
            ["mod", m, v, rest @ ..] => {
                module = Some((
                    m.to_string(),
                    v.to_string(),
                    rest.first().map(ToString::to_string),
                ));
            }
            ["dep", d, ..] => deps.push(d.to_string()),
            _ => {}
        }
    }
    let path = path.context("no package path")?;
    let (module, version, sum) = module.context("no main module")?;
    Ok(BuildInfo {
        go,
        path,
        module,
        version,
        sum: sum.filter(|s| !s.is_empty()),
        deps,
    })
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    // The fixture needs no owner-only dir.
    #[allow(clippy::disallowed_methods)]
    fn a_confined_build_reads_only_the_directories_of_clang_in_etc() {
        let etc = tempfile::tempdir().unwrap();
        for dir in ["clang", "clang23", "clang-secrets", "clang23.bak", "clangd"] {
            std::fs::create_dir(etc.path().join(dir)).unwrap();
        }
        std::fs::write(etc.path().join("clang22"), "").unwrap();
        let mut found = clang_settings(etc.path());
        found.sort();
        assert_eq!(found, ["clang", "clang23"].map(|dir| etc.path().join(dir)));
        assert_eq!(
            clang_settings(&etc.path().join("missing")),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn go_command_pins_the_local_toolchain_and_nothing_else() {
        let command = go_command();
        assert_eq!(command.get_program(), "go");
        let envs: Vec<_> = command.get_envs().collect();
        assert_eq!(
            envs,
            [(
                std::ffi::OsStr::new("GOTOOLCHAIN"),
                Some(std::ffi::OsStr::new("local"))
            )]
        );
    }

    #[test]
    fn accepts_exact_versions() {
        for spec in [
            "github.com/owner/repo@v1.2.3",
            "github.com/owner/repo/cmd/tool@v1.2.3-rc.1",
            "github.com/owner/repo@v2.0.0+incompatible",
            "golang.org/x/example/hello@v0.0.0-20250915201037-7f05d217867b",
            "example.com/m@v1.2.4-0.20250101000000-abcdefabcdef",
            "example.com/m@v1.2.3-pre.0.20250101000000-abcdefabcdef",
        ] {
            let parsed = parse_source_spec(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
            assert_eq!(parsed.spec, spec);
        }
    }

    #[test]
    fn refuses_everything_that_is_not_an_exact_version() {
        for (spec, says) in [
            ("github.com/owner/repo@latest", "not an exact version"),
            ("github.com/owner/repo@upgrade", "not an exact version"),
            ("github.com/owner/repo@patch", "not an exact version"),
            ("github.com/owner/repo@none", "not an exact version"),
            ("github.com/owner/repo@main", "not an exact version"),
            ("github.com/owner/repo@v1", "not an exact version"),
            ("github.com/owner/repo@v1.2", "not an exact version"),
            ("github.com/owner/repo@<v1.2.0", "not an exact version"),
            ("github.com/owner/repo@>=v1", "not an exact version"),
            ("github.com/owner/repo@1.2.3", "not an exact version"),
            ("github.com/owner/repo@v01.2.3", "not an exact version"),
            ("github.com/owner/repo@v1.2.3+build", "not an exact version"),
            ("github.com/owner/repo@v1.2.3-", "not an exact version"),
            ("github.com/owner/repo@v1.2.3-01", "not an exact version"),
            ("github.com/owner/repo@", "not an exact version"),
            ("github.com/owner/repo@3f2a9c1", "commit hash"),
            (
                "github.com/owner/repo@7f05d217867b2af52b0a28c6d1c91df97e1b5b39",
                "commit hash",
            ),
            ("github.com/owner/repo", "needs a version"),
            // Without a version, a bad path is still named first.
            ("tool", "no dot"),
            ("./...@v1.0.0", "not a Go package path"),
            ("github.com/owner/repo/...@v1.0.0", "several programs"),
            ("./cmd/tool@v1.0.0", "not a Go package path"),
            ("-toolexec=x@v1.0.0", "not a Go package path"),
            ("github.com//x@v1.0.0", "empty path element"),
            ("github.com/a/../b@v1.0.0", "relative path"),
            ("example/tool@v1.0.0", "no dot"),
            ("github.com/a b/c@v1.0.0", "character"),
            ("@v1.0.0", "it is empty"),
            ("github.com/owner/repo@v1.0.0\n", "character '\\n'"),
            ("github.com/owner/repo\n@v1.0.0", "character '\\n'"),
            (
                "github.com/owner/repo@v1.0.0\u{1b}[2J",
                "character '\\u{1b}'",
            ),
            (
                "github.com/owner/repo@v1.0.0\u{2028}",
                "character '\\u{2028}'",
            ),
            ("github.com/owner/r\u{e9}po@v1.0.0", "character"),
        ] {
            let err = parse_source_spec(spec).expect_err(spec);
            assert!(err.contains(says), "{spec}: {err}");
            // The message quotes the spec, so it must stay on one line, whatever the input.
            assert!(!err.chars().any(char::is_control), "{spec:?}: {err}");
            assert!(!err.contains('\u{2028}'), "{spec:?}: {err}");
        }
    }

    #[test]
    fn names_the_program_as_go_install_does() {
        for (spec, name) in [
            ("github.com/owner/repo@v1.0.0", "repo"),
            ("github.com/owner/repo/cmd/tool@v1.0.0", "tool"),
            ("github.com/owner/repo/v2@v2.0.0", "repo"),
            ("github.com/owner/repo/v2/cmd/tool@v2.0.0", "tool"),
            ("github.com/owner/v1@v1.0.0", "v1"),
            ("github.com/owner/v0@v0.1.0", "v0"),
            ("github.com/owner/repo/v10@v10.0.0", "repo"),
        ] {
            let parsed = parse_source_spec(spec).unwrap();
            assert_eq!(parsed.name, name, "{spec}");
            assert_eq!(
                parsed.image_path(),
                Path::new("/usr/local/bin").join(name),
                "{spec}"
            );
        }
    }

    #[test]
    fn the_source_label_names_the_repository() {
        assert_eq!(
            source_url("github.com/owner/repo/v2"),
            "https://github.com/owner/repo"
        );
        assert_eq!(
            source_url("github.com/owner/repo"),
            "https://github.com/owner/repo"
        );
        assert_eq!(source_url("gopkg.in/yaml.v3"), "https://gopkg.in/yaml.v3");
        assert_eq!(source_url("example.com/m/v1"), "https://example.com/m/v1");
    }

    #[test]
    fn the_ecosystem_word_is_an_exact_match() {
        assert_eq!(Ecosystem::from_word("go"), Some(Ecosystem::Go));
        assert_eq!(Ecosystem::from_word("Go"), None);
        assert_eq!(Ecosystem::from_word("cargo"), None);
    }

    #[test]
    fn reads_go_version_m() {
        let text = "/tmp/b/hello: go1.24.7\n\
                    \tpath\tgolang.org/x/example/hello\n\
                    \tmod\tgolang.org/x/example/hello\tv0.0.0-20250915201037-7f05d217867b\th1:+gZE=\n\
                    \tdep\tgolang.org/x/text\tv0.1.0\th1:x=\n\
                    \tbuild\t-trimpath=true\n";
        assert_eq!(
            parse_build_info(text).unwrap(),
            BuildInfo {
                go: "go1.24.7".into(),
                path: "golang.org/x/example/hello".into(),
                module: "golang.org/x/example/hello".into(),
                version: "v0.0.0-20250915201037-7f05d217867b".into(),
                sum: Some("h1:+gZE=".into()),
                deps: vec!["golang.org/x/text".into()],
            }
        );
        let no_sum = "/b: go1.24.7\n\tpath\tex.com/m\n\tmod\tex.com/m\tv1.0.0\n";
        assert_eq!(parse_build_info(no_sum).unwrap().sum, None);
        assert!(parse_build_info("").is_err());
        assert!(parse_build_info("/b: go1.24.7\n\tpath\tex.com/m\n").is_err());
        assert!(parse_build_info("/b: go1.24.7\n\tmod\tex.com/m\tv1.0.0\n").is_err());
    }

    #[test]
    fn matches_go_prefix_patterns() {
        assert!(match_prefix_patterns(
            "github.com/corp",
            "github.com/corp/x"
        ));
        assert!(match_prefix_patterns(
            "*.corp.example",
            "git.corp.example/x/y"
        ));
        assert!(match_prefix_patterns(
            "a.com/x,github.com/*",
            "github.com/o/r"
        ));
        // As Go does, a space is part of its glob, and only one slash at the end is dropped.
        assert!(!match_prefix_patterns(
            "a.com/x, github.com/*",
            "github.com/o/r"
        ));
        assert!(!match_prefix_patterns(
            "github.com/corp//",
            "github.com/corp/r"
        ));
        assert!(match_prefix_patterns(
            "github.com/c?rp/",
            "github.com/corp/r"
        ));
        assert!(!match_prefix_patterns(
            "github.com/corp",
            "github.com/corpx/r"
        ));
        assert!(!match_prefix_patterns(
            "github.com/corp/x/y",
            "github.com/corp/x"
        ));
        assert!(!match_prefix_patterns("", "github.com/corp"));
        assert!(!match_prefix_patterns("github.com/*x", "github.com/a/bx"));
        // A class this does not read counts as a match.
        assert!(match_prefix_patterns("github.com/[ab]", "github.com/zzz"));
    }

    // TASK-1104: with a retry of every `*`, this takes more than a minute.
    #[test]
    fn a_pattern_with_many_stars_is_matched_fast() {
        let start = std::time::Instant::now();
        let name = "a".repeat(60);
        assert!(!glob_match(&format!("{}b", "a*".repeat(8)), &name));
        assert!(glob_match(&"a*".repeat(8), &name));
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    // Every string of up to `max` characters of `alphabet`.
    fn strings_of(alphabet: &str, max: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut longest = all.clone();
        for _ in 0..max {
            longest = longest
                .iter()
                .flat_map(|s| alphabet.chars().map(move |c| format!("{s}{c}")))
                .collect();
            all.extend_from_slice(&longest);
        }
        all
    }

    // Go's own answers: a row for each glob list, with one digit for each target. The digit is 1
    // when `module.MatchPrefixPatterns` matches, plus 2 when `path.Match` does. The first comes
    // from the source of the host's `go` command, the code that decides which modules skip the
    // checksum database.
    fn go_matches(x_mod: &Path, globs: &[String], targets: &[String]) -> Vec<Vec<u8>> {
        const MAIN: &str = r#"package main

import (
	"bufio"
	"os"
	"path"
	"strings"

	"golang.org/x/mod/module"
)

func lines(name string) []string {
	b, err := os.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return strings.Split(string(b), "\n")
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	targets := lines("targets")
	for _, globs := range lines("globs") {
		for _, target := range targets {
			answer := byte('0')
			if module.MatchPrefixPatterns(globs, target) {
				answer += 1
			}
			if ok, _ := path.Match(globs, target); ok {
				answer += 2
			}
			out.WriteByte(answer)
		}
		out.WriteByte('\n')
	}
}
"#;
        let tmp = tempfile::tempdir().unwrap();
        // A copy, because Go lets no other module import a package that `cmd` vendors. Writable,
        // as a read-only GOROOT would give a folder that nothing can write or remove.
        let dir = tmp.path().join("mod");
        let copied = Command::new("sh")
            .args(["-c", r#"cp -r "$0" "$1" && chmod -R u+w "$1""#])
            .args([x_mod, &dir])
            .status()
            .unwrap();
        assert!(copied.success());
        let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        write("globs", &globs.join("\n"));
        write("targets", &targets.join("\n"));
        write("main.go", MAIN);
        // The language version of the toolchain, or Go would read its own source as Go 1.16.
        let version = go_command().args(["env", "GOVERSION"]).output().unwrap();
        let version = String::from_utf8(version.stdout).unwrap();
        let minor = version.trim().trim_start_matches("go").split('.').take(2);
        let minor = minor.collect::<Vec<_>>().join(".");
        write(
            "go.mod",
            &format!("module golang.org/x/mod\n\ngo {minor}\n"),
        );
        let out = go_command()
            .args(["run", "."])
            .current_dir(&dir)
            .envs([("GOENV", "off"), ("GO111MODULE", "on"), ("GOFLAGS", "")])
            .envs([("GOWORK", "off"), ("GOPROXY", "off")])
            .env_remove("GOOS")
            .env_remove("GOARCH")
            .env_remove("GOEXPERIMENT")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
            .split(|&b| b == b'\n')
            .filter(|row| !row.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    }

    // A Go release that changes the matcher turns this test red, and that is its purpose.
    #[test]
    fn prefix_patterns_match_as_the_go_command_matches_them() {
        let goroot = go_command().args(["env", "GOROOT"]).output().ok();
        let x_mod = goroot
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .map(|root| Path::new(&root).join("src/cmd/vendor/golang.org/x/mod"))
            .filter(|dir| dir.join("module/module.go").is_file());
        let x_mod = crate::test_support::required!(x_mod, "no Go toolchain with its source");

        let mut globs = strings_of("a*?/, [\\", 4);
        globs.extend(
            [
                "*.corp.example,github.com/c?rp/*",
                "github.com/corp,,golang.org/x/",
                "github.com/*/r*o",
                "*/*/*",
                "[a-c]*.com/x",
                "a.com/x, github.com/*",
                "a.com//",
            ]
            .map(str::to_owned),
        );
        // A module path has no empty element.
        let mut targets = strings_of("ab/", 5);
        targets.retain(|t| t.split('/').all(|element| !element.is_empty()));
        targets.extend(
            [
                "github.com/corp/repo",
                "github.com/corpx/repo/v2",
                "git.corp.example/x/y",
                "golang.org/x/text",
                "a.com/x",
                "b.com/x/y",
            ]
            .map(str::to_owned),
        );

        let rows = go_matches(&x_mod, &globs, &targets);
        assert_eq!(rows.len(), globs.len());
        let mut same = [0, 0];
        for (glob, row) in globs.iter().zip(&rows) {
            assert_eq!(row.len(), targets.len());
            // A class or an escape is read more widely than in Go, so that a module which
            // skipped the database is never reported as checked.
            let wider = glob.contains(['[', '\\']);
            for (target, answer) in targets.iter().zip(row) {
                let (go, go_glob) = (answer & 1 != 0, answer & 2 != 0);
                let ours = match_prefix_patterns(glob, target);
                assert!(
                    ours == go || (wider && ours),
                    "{glob:?} on {target:?}: Go says {go}, scratchsmith {ours}"
                );
                same[usize::from(go)] += usize::from(!wider);
                // `glob_match` never sees a class or an escape.
                if !wider {
                    assert_eq!(glob_match(glob, target), go_glob, "{glob:?} on {target:?}");
                }
            }
        }
        // Both answers must come up often, or the loop above compared nothing.
        assert!(same.iter().all(|&n| n > 10_000), "{same:?}");
    }

    #[test]
    fn says_when_the_checksum_database_does_not_apply() {
        let env = |sumdb: &str, nosumdb: &str, private: &str| GoEnv {
            gosumdb: sumdb.into(),
            gonosumdb: nosumdb.into(),
            goprivate: private.into(),
            ..GoEnv::default()
        };
        assert!(sumdb_checks(
            &env("sum.golang.org", "", ""),
            "github.com/o/r"
        ));
        assert!(!sumdb_checks(&env("off", "", ""), "github.com/o/r"));
        assert!(!sumdb_checks(
            &env("", "", "github.com/o"),
            "github.com/o/r"
        ));
        assert!(!sumdb_checks(
            &env("", "github.com/o", ""),
            "github.com/o/r"
        ));
        // GONOSUMDB, when set, is read instead of GOPRIVATE.
        assert!(sumdb_checks(
            &env("", "other.com", "github.com/o"),
            "github.com/o/r"
        ));
        // The same patterns apply to each dependency.
        let deps = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        let corp = env("", "corp.com", "");
        assert_eq!(
            unchecked_deps(&corp, "ex.com/m", &deps(&["golang.org/x/text"])),
            None
        );
        assert_eq!(
            unchecked_deps(
                &corp,
                "ex.com/m",
                &deps(&["corp.com/a", "golang.org/x/text"])
            ),
            Some(
                "the Go checksum database did not check corp.com/a, a module that ex.com/m uses \
                 (GONOSUMDB or GOPRIVATE matches it, or holds a pattern scratchsmith cannot read)"
                    .into()
            )
        );
        assert_eq!(
            unchecked_deps(&corp, "ex.com/m", &deps(&["corp.com/a", "corp.com/b"])),
            Some(
                "the Go checksum database did not check these modules that ex.com/m uses \
                 (GONOSUMDB or GOPRIVATE matches them, or holds a pattern scratchsmith cannot read): corp.com/a, corp.com/b"
                    .into()
            )
        );
        // With GOSUMDB off, the warning on the main module says it for all of them.
        assert_eq!(
            unchecked_deps(&env("off", "", ""), "ex.com/m", &deps(&["corp.com/a"])),
            None
        );
        // TASK-758: a control character in any of the names is escaped.
        let hostile = deps(&["corp.com/a\n", "corp.com/b\u{202e}"]);
        let one = unchecked_deps(&corp, "ex.com/m\r", &hostile[..1]).unwrap();
        assert!(
            one.contains(r"check corp.com/a\n, a module that ex.com/m\r uses"),
            "{one:?}"
        );
        let many = unchecked_deps(&corp, "ex.com/m\r", &hostile).unwrap();
        assert!(many.contains(r"modules that ex.com/m\r uses"), "{many:?}");
        assert!(
            many.ends_with(r": corp.com/a\n, corp.com/b\u{202e}"),
            "{many:?}"
        );
    }

    #[test]
    fn warns_about_each_ignored_setting() {
        let env = GoEnv {
            gohostarch: "amd64".into(),
            goos: "darwin".into(),
            goarch: "arm64".into(),
            goflags: "-tags=netgo".into(),
            ..GoEnv::default()
        };
        let var = |key: &str| match key {
            "CGO_ENABLED" => Some("1".to_string()),
            "GOTOOLCHAIN" => Some("go1.30.0".to_string()),
            _ => None,
        };
        assert_eq!(
            ignored_settings(&env, var, Cgo::Off, None),
            [
                "GOOS=darwin is ignored: pack go builds for Linux",
                "GOARCH=arm64 is ignored: pack go builds for this host's architecture, amd64, unless \
                 you pass --platform or set `platform` in [fetch]",
                "CGO_ENABLED=1 is ignored: pack go builds with cgo off unless you pass --cgo or \
                 set `cgo = true` in [fetch]",
                "GOFLAGS=-tags=netgo is ignored: pack go sets GOFLAGS=-trimpath -mod=readonly",
                "GOTOOLCHAIN=go1.30.0 is ignored: pack go uses the local Go toolchain only",
            ]
        );
        // With --platform, GOARCH is ignored only if it names another architecture.
        let goarch = |platform| {
            let env = GoEnv {
                gohostarch: "amd64".into(),
                goarch: "arm64".into(),
                ..GoEnv::default()
            };
            ignored_settings(&env, |_| None, Cgo::Off, Some(platform))
        };
        assert_eq!(goarch("arm64"), [] as [String; 0]);
        assert_eq!(
            goarch("amd64"),
            ["GOARCH=arm64 is ignored: --platform (or `platform` in [fetch]) names linux/amd64"]
        );
        let quiet = GoEnv {
            gohostarch: "amd64".into(),
            goos: "linux".into(),
            goarch: "amd64".into(),
            ..GoEnv::default()
        };
        let var = |key: &str| match key {
            "CGO_ENABLED" => Some("0".to_string()),
            "GOTOOLCHAIN" => Some("local".to_string()),
            _ => None,
        };
        assert_eq!(
            ignored_settings(&quiet, var, Cgo::Off, None),
            [] as [String; 0]
        );
        // With --cgo the two CGO_ENABLED values swap roles.
        assert_eq!(
            ignored_settings(&quiet, var, Cgo::On, None),
            ["CGO_ENABLED=0 is ignored: --cgo (or `cgo = true` in [fetch]) builds with cgo on"]
        );
        let on = |key: &str| (key == "CGO_ENABLED").then(|| "1".to_string());
        assert_eq!(
            ignored_settings(&quiet, on, Cgo::On, None),
            [] as [String; 0]
        );
        // TASK-740: a control or bidi character in any of the values is escaped.
        let hostile = GoEnv {
            gohostarch: "h\n".into(),
            goos: "a\u{1b}[2J".into(),
            goarch: "b\u{202e}".into(),
            goflags: "-tags=c\rd".into(),
            ..GoEnv::default()
        };
        let var = |key: &str| (key == "GOTOOLCHAIN").then(|| "e\nf".to_string());
        assert_eq!(
            ignored_settings(&hostile, var, Cgo::Off, None),
            [
                "GOOS=a\\u{1b}[2J is ignored: pack go builds for Linux",
                "GOARCH=b\\u{202e} is ignored: pack go builds for this host's architecture, h\\n, \
                 unless you pass --platform or set `platform` in [fetch]",
                "GOFLAGS=-tags=c\\rd is ignored: pack go sets GOFLAGS=-trimpath -mod=readonly",
                "GOTOOLCHAIN=e\\nf is ignored: pack go uses the local Go toolchain only",
            ]
        );
    }

    // The child half of `go_install_is_stopped_at_its_limit`, which sets the fake `go`'s PATH.
    #[test]
    fn a_go_install_that_hangs() {
        const LIMIT: Duration = Duration::from_secs(1);
        if std::env::var_os(HANGING_GO).is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let env = GoEnv::default();
        let build = Build {
            goarch: "",
            cgo: Cgo::Off,
            confine: None,
        };
        let err = go_install("a.com/b@v1.0.0", "b", &env, &build, dir.path(), LIMIT).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("go install did not finish within 1 second"),
            "{err}"
        );
    }

    const HANGING_GO: &str = "SCRATCHSMITH_TEST_HANGING_GO";

    // TASK-289. The real limit is too long to wait for, so the test pins its value and stops a
    // hanging `go` at a short one.
    #[test]
    fn go_install_is_stopped_at_its_limit() {
        assert_eq!(GO_INSTALL_LIMIT, Duration::from_mins(30));
        let dir = tempfile::tempdir().unwrap();
        let script = "#!/bin/sh\nexec /bin/sleep 30\n";
        crate::test_support::write_program(&dir.path().join("go"), script);
        let started = Instant::now();
        let envs = [(HANGING_GO, "1".as_ref()), ("PATH", dir.path().as_os_str())];
        crate::test_support::rerun("fetch::tests::a_go_install_that_hangs", envs).unwrap();
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    // TASK-288.05: with an empty state, Go would not notice a checksum database that changed its past.
    #[test]
    fn a_build_for_another_platform_keeps_the_state_of_the_checksum_database() {
        let tmp = tempfile::tempdir().unwrap();
        let (user, other) = (tmp.path().join("user"), tmp.path().join("other"));
        let gopath = format!("{}:{}", user.display(), other.display());
        for (gosumdb, kept) in [("sum.golang.org", true), ("off", false)] {
            let own = tmp.path().join(gosumdb);
            std::fs::create_dir(&own).unwrap();
            let mut all = BTreeMap::from(
                [
                    ("GOPATH", &*gopath),
                    ("GOMODCACHE", "/m"),
                    ("GOSUMDB", gosumdb),
                    ("GOBIN", "/b"),
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
            );
            install_in_own_gopath(&mut all, &own).unwrap();
            assert_eq!(all["GOPATH"], own.to_str().unwrap());
            assert!(!all.contains_key("GOBIN"));
            let state = own.join("pkg/sumdb");
            assert_eq!(state.exists(), kept, "{gosumdb}");
            if kept {
                std::fs::write(state.join("latest"), "seen").unwrap();
            }
        }
        assert!(user.join("pkg/sumdb/latest").is_file());
        assert!(!other.exists());
    }

    #[test]
    fn a_proxy_path_with_a_separator_stays_one_url() {
        assert_eq!(file_url(Path::new("/a-b/c.d_e~f")), "file:///a-b/c.d_e~f");
        assert_eq!(file_url(Path::new("/a b,c|d%")), "file:///a%20b%2Cc%7Cd%25");
    }

    // A user reads in docs/pack-go.md what a confined build gets, and which Go settings it does
    // not.
    #[test]
    fn the_docs_list_what_a_confined_build_gets() {
        // Those of the second list that `confine_build` sets itself. It also sets `GOTOOLCHAIN`
        // and `CCACHE_DISABLE`, which that list leaves out.
        const REPLACED: [&str; 8] = [
            "GOCACHE",
            "GOCACHEPROG",
            "GOENV",
            "GONOPROXY",
            "GOPROXY",
            "GOSUMDB",
            "GOTMPDIR",
            "TMPDIR",
        ];
        const EXAMPLES: [&str; 3] = ["CC", "CGO_CFLAGS", "GITHUB_TOKEN"];
        let docs = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/pack-go.md");
        let docs = std::fs::read_to_string(docs).unwrap();
        let (_, gets) = docs.split_once("    - It gets only these").unwrap();
        let (gets, rest) = gets.split_once("    - It does not get").unwrap();
        let (not, _) = rest.split_once("    - ").unwrap();
        for (text, lists) in [
            (gets, [&PASSED_VARIABLES[..], &EXAMPLES]),
            (not, [&DOWNLOAD_SETTINGS, &REPLACED]),
        ] {
            let is_name = |c: char| c.is_ascii_uppercase() || c == '_';
            let quoted = text.split('`').skip(1).step_by(2);
            let names: BTreeSet<_> = quoted.filter(|name| name.chars().all(is_name)).collect();
            assert_eq!(names, BTreeSet::from_iter(lists.concat()));
        }
    }

    // A Go release that adds a setting turns this test red, and that is its purpose: a confined
    // build would drop the setting without a word.
    #[test]
    fn all_settings_has_every_setting_that_go_env_can_write() {
        let known = go_command().args(["env", "GOROOT"]).output().ok();
        let known = known
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .and_then(|root| std::fs::read_to_string(root + "/src/internal/cfg/cfg.go").ok());
        let known = crate::test_support::required!(known, "no Go toolchain with its source");
        let known = known.split('`').nth(1).unwrap().split_whitespace();
        // The settings of one architecture each, where `go env` lists the one of the build's, and
        // one that a confined build turns off.
        let not_passed = [
            "GOCACHEPROG",
            "GO386",
            "GOAMD64",
            "GOARM",
            "GOARM64",
            "GOMIPS",
            "GOMIPS64",
            "GOPPC64",
            "GORISCV64",
            "GOWASM",
        ];
        let all = all_settings(&[]).unwrap();
        let (kept, dropped): (Vec<_>, Vec<_>) = known
            .filter(|name| !not_passed.contains(name))
            .partition(|name| all.contains_key(*name));
        assert!(kept.len() > 40, "{kept:?}");
        assert_eq!(dropped, [""; 0]);
    }

    #[test]
    fn a_musl_triplet_is_told_from_a_glibc_one() {
        for (triplet, musl) in [
            ("aarch64-alpine-linux-musl\n", true),
            ("x86_64-linux-musl", true),
            ("arm-linux-musleabihf", true),
            ("aarch64-linux-gnu\n", false),
            ("x86_64-pc-linux-gnu", false),
            ("x86_64-redhat-linux", false),
            ("", false),
        ] {
            assert_eq!(triplet_is_musl(triplet), musl, "{triplet:?}");
        }
        assert!(!host_cc_is_musl("/nonexistent/cc"));
    }
}
