//! Command-line surface and dispatch.

use crate::config::OrBase;
use crate::confine::Folder;
use crate::display::{escape_if_line_breaking, printable};
use crate::fetch::github::{NamedIn, Request};
use crate::fetch::{Cgo, Ecosystem};
use crate::packages::PackagesConfine;
use crate::platform::Platform;
use crate::report::JsonReport;
use anyhow::{bail, ensure, Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::generate;
use std::path::{Path, PathBuf};

pub use crate::error::{is_usage, usage, UsageError};

/// What a pack packs: a file, or a program to build or download first.
enum Target {
    Path(PathBuf),
    /// With the `GOARCH` of `--platform`, and the folders that a confined build can read too, or `None`
    /// for a build that is not confined.
    Fetch(
        crate::fetch::SourceSpec,
        Option<&'static str>,
        Cgo,
        Option<Vec<Folder>>,
    ),
    /// With what an error of a later check starts with: where the config sets the source, or nothing.
    Github(Box<Request>, String),
}

// The flags that belong to one ecosystem: `--platform` and the cgo flags to `go`, the others to
// `github`.
struct SourceFlags {
    platform: Option<Platform>,
    cgo: CgoFlags,
    github: crate::fetch::github::Options,
}

impl SourceFlags {
    // Refuse the flags of an ecosystem that is not the one to pack. `what` is the target.
    fn refuse_foreign(&self, ecosystem: Option<Ecosystem>, what: &str) -> Result<()> {
        if ecosystem != Some(Ecosystem::Go) {
            self.cgo.refuse(what)?;
            if self.platform.is_some() {
                bail!(UsageError(format!(
                    "--platform names what to build a Go program for, and {what}. Drop --platform, \
                     because the file is for one platform already, or build from the module: pack go \
                     <package>@<version> --platform <OS/ARCH>"
                )));
            }
        }
        if !self.github.is_empty() && ecosystem != Some(Ecosystem::Github) {
            bail!(UsageError(format!(
                "--asset, the --asset-* flags and --sha256 are for a file of a GitHub release, and \
                 {what}. Drop them, or pack the release file: pack github <owner>/<repo>@<tag> \
                 --asset <NAME> --sha256 <HEX>"
            )));
        }
        Ok(())
    }
}

// The cgo flags as given, or as the flags and `[fetch]` set them together.
struct CgoFlags {
    cgo: bool,
    confine: bool,
    read: Vec<PathBuf>,
}

impl CgoFlags {
    // `replaces_table` says that the source is from the command line, which drops any `[fetch]`
    // table.
    fn build(&self, replaces_table: bool) -> Result<(Cgo, Option<Vec<Folder>>)> {
        if !self.read.is_empty() && !self.confine {
            let (option, why) = if replaces_table {
                (
                    "--cgo-confine-read",
                    ": a source on the command line replaces the whole [fetch] table, a \
                     `cgo-confine = true` in it included",
                )
            } else {
                ("--cgo-confine-read (or `cgo-confine-read` in [fetch])", "")
            };
            bail!(UsageError(format!(
                "{option} names a folder for a confined build to read, and --cgo-confine is \
                 off{why}. Add --cgo-confine, or drop it"
            )));
        }
        let cgo = if self.cgo { Cgo::On } else { Cgo::Off };
        if !self.confine {
            return Ok((cgo, None));
        }
        let home = std::env::var_os("HOME");
        let folders = self
            .read
            .iter()
            .map(|path| Folder::open(path, home.as_deref()));
        Ok((cgo, Some(folders.collect::<Result<_>>()?)))
    }

    // Refuse the flags for a target that is no Go source. `what` is the target.
    fn refuse(&self, what: &str) -> Result<()> {
        let read = !self.read.is_empty();
        let given = [
            (self.cgo, "--cgo"),
            (self.confine, "--cgo-confine"),
            (read, "--cgo-confine-read"),
        ];
        let given: Vec<_> = given.iter().filter(|(on, _)| *on).map(|f| f.1).collect();
        let given = given.join(" ");
        let (does, build) = match (self.cgo, self.confine, read) {
            (false, false, false) => return Ok(()),
            (false, _, true) => (
                "is for the confined build of a Go program",
                "--cgo-confine --cgo-confine-read <DIR>",
            ),
            (true, _, true) => (
                "is for the confined build of a Go program",
                "--cgo --cgo-confine --cgo-confine-read <DIR>",
            ),
            (true, false, _) => ("builds a Go program with cgo on", "--cgo"),
            (false, true, _) => ("confines the build of a Go program", "--cgo-confine"),
            (true, true, _) => ("builds a Go program with cgo on", "--cgo --cgo-confine"),
        };
        bail!(UsageError(format!(
            "{given} {does}, and {what}. Drop {given}, or build from the module: pack go \
             <package>@<version> {build}"
        )))
    }
}

// The `GOARCH` of a `--platform` or `[fetch] platform`.
fn goarch(platform: &Platform, cgo: Cgo) -> Result<&'static str> {
    let goarch = crate::fetch::goarch(platform).map_err(UsageError)?;
    crate::fetch::check_cgo_platform(cgo, goarch, crate::image::host_architecture())?;
    Ok(goarch)
}

// Pick the pack target. A path on the command line wins over the config, and so does a source;
// with neither, the config's `binary` or `[fetch]`, which cannot both be set. One positional
// is always a path, so `pack go` still packs a file named `go`.
fn pack_target(
    binary: Option<PathBuf>,
    source: Option<String>,
    flags: SourceFlags,
    file_binary: Option<PathBuf>,
    file_fetch: Option<crate::config::Fetch>,
    config: Option<&Path>,
    profile: Option<&str>,
) -> Result<Target> {
    // Where a config value came from: the file, and the profile layered over it.
    let at = || {
        let at = config.map(printable).unwrap_or_default();
        match profile {
            Some(name) => format!("{at} with {}", profile_table(name)),
            None => at,
        }
    };
    if let (Some(path), Some(_)) = (&file_binary, &file_fetch) {
        let at = at();
        bail!(UsageError(format!(
            "{at} sets both `binary` ({}) and `[fetch]`, so it names two things to pack. Keep \
             one of them",
            printable(path)
        )));
    }
    let a_file = |path: &Path| format!("\"{}\" is a file to pack, not a source", printable(path));
    match (binary, source) {
        (Some(word), Some(spec)) => {
            let Some(ecosystem) = word.to_str().and_then(Ecosystem::from_word) else {
                bail!(UsageError(format!(
                    "\"{}\" is not an ecosystem to fetch from: the ecosystems are `go` and \
                     `github`. To pack a file, pass only its path",
                    printable(&word)
                )));
            };
            flags.refuse_foreign(
                Some(ecosystem),
                &format!("this is pack {}", ecosystem.word()),
            )?;
            match ecosystem {
                Ecosystem::Go => {
                    let spec = crate::fetch::parse_source_spec(&spec).map_err(UsageError)?;
                    let (cgo, confine) = flags.cgo.build(true)?;
                    let dropped = file_fetch.and_then(|fetch| match (&confine, cgo) {
                        (None, _) if fetch.cgo_confine => Some((
                            "cgo-confine",
                            "This build is not confined. Add --cgo-confine to confine it",
                        )),
                        // Up to 2.10 this exited 2, so the build without cgo must not be silent.
                        (Some(_), Cgo::Off) if fetch.cgo => Some((
                            "cgo",
                            "This confined build has cgo off. Add --cgo to build with cgo",
                        )),
                        _ => None,
                    });
                    if let Some((key, result)) = dropped {
                        crate::stderr::line(format_args!(
                            "warning: `{key} = true` in {} does not apply, because a source on \
                             the command line replaces the whole [fetch] table. {result}",
                            at()
                        ));
                    }
                    let platform = flags.platform.as_ref();
                    let goarch = platform.map(|p| goarch(p, cgo)).transpose()?;
                    Ok(Target::Fetch(spec, goarch, cgo, confine))
                }
                Ecosystem::Github => {
                    let request = Request::new(&spec, flags.github, NamedIn::CommandLine);
                    let request = Box::new(request.map_err(UsageError)?);
                    Ok(Target::Github(request, String::new()))
                }
            }
        }
        (Some(path), None) => {
            flags.refuse_foreign(None, &a_file(&path))?;
            if path == Path::new("go") && !path.exists() {
                bail!(
                    "no file named go to pack. To build and pack a Go program, pass a source \
                     after it: pack go <package>@<version>"
                );
            }
            if path == Path::new("github") && !path.exists() {
                bail!(
                    "no file named github to pack. To pack a file of a GitHub release, pass a \
                     source after it: pack github <owner>/<repo>@<tag>"
                );
            }
            Ok(Target::Path(path))
        }
        (None, Some(_)) => unreachable!("clap fills the first positional first"),
        (None, None) => match (file_binary, file_fetch) {
            (Some(path), _) => {
                flags.refuse_foreign(None, &a_file(&path))?;
                Ok(Target::Path(path))
            }
            (None, Some(fetch)) => fetch_table_target(fetch, flags, &at()),
            (None, None) => bail!(UsageError(
                "no binary to pack: pass one on the command line, or set `binary` or `[fetch]` in \
                 --config"
                    .into()
            )),
        },
    }
}

// The target of a config's `[fetch]` table, with the flags over its keys. `at` is where it is set.
fn fetch_table_target(fetch: crate::config::Fetch, flags: SourceFlags, at: &str) -> Result<Target> {
    let word = fetch.ecosystem.word();
    let this = format!("`[fetch]` in {at} has `ecosystem = \"{word}\"`");
    flags.refuse_foreign(Some(fetch.ecosystem), &this)?;
    let keys = crate::fetch::github::Options {
        asset: fetch.asset,
        member: fetch.asset_member,
        sha256: fetch.sha256,
        certificate_identity: fetch.asset_certificate_identity,
        certificate_identity_regexp: fetch.asset_certificate_identity_regexp,
        certificate_oidc_issuer: fetch.asset_certificate_oidc_issuer,
        certificate_github_workflow_repository: fetch.asset_certificate_github_workflow_repository,
        bundle: fetch.asset_bundle,
        attestation: fetch.asset_attestation,
    };
    match fetch.ecosystem {
        Ecosystem::Go => {
            if !keys.is_empty() {
                bail!(UsageError(format!(
                    "{this}, and `asset`, the `asset-*` keys and `sha256` are for `github`. Remove \
                     them"
                )));
            }
            let spec = crate::fetch::parse_source_spec(&fetch.source).map_err(|e| {
                // The user typed no `pack go`, so the message doesn't say it.
                let e = match e.strip_prefix("pack go: ") {
                    Some(rest) => rest.to_string(),
                    None => match e.strip_prefix("pack go ") {
                        Some(rest) => format!("the source {rest}"),
                        None => e,
                    },
                };
                UsageError(format!("`[fetch] source` in {at}: {e}"))
            })?;
            let cgo = CgoFlags {
                cgo: flags.cgo.cgo || fetch.cgo,
                confine: flags.cgo.confine || fetch.cgo_confine,
                read: flags.cgo.read.or_base(fetch.cgo_confine_read),
            };
            let (cgo, confine) = cgo.build(false)?;
            let in_file = |e| UsageError(format!("`[fetch] platform` in {at}: {e}"));
            let key = fetch.platform.map(|p| p.parse::<Platform>());
            let key = key.transpose().map_err(in_file)?;
            if let Some(key) = &key {
                crate::fetch::goarch(key).map_err(in_file)?;
            }
            let platform = flags.platform.or(key);
            let goarch = platform.map(|p| goarch(&p, cgo)).transpose()?;
            Ok(Target::Fetch(spec, goarch, cgo, confine))
        }
        Ecosystem::Github => {
            let cgo = fetch.cgo || fetch.cgo_confine || !fetch.cgo_confine_read.is_empty();
            if cgo || fetch.platform.is_some() {
                bail!(UsageError(format!(
                    "{this}, and `platform`, `cgo`, `cgo-confine` and `cgo-confine-read` are for \
                     `go`. Remove them"
                )));
            }
            let options = flags.github.or(keys);
            let set_in = format!("`[fetch]` in {at}: ");
            let request = Request::new(&fetch.source, options, NamedIn::Config)
                .map_err(|e| UsageError(format!("{set_in}{e}")))?;
            Ok(Target::Github(Box::new(request), set_in))
        }
    }
}

// `--sysroot DIR`, canonical, so a library path read under it starts with exactly this
// prefix, and `/` under any spelling is the host root, the default.
fn sysroot_dir(dir: Option<PathBuf>) -> Result<crate::resolver::Root> {
    let Some(dir) = dir else {
        return Ok(crate::resolver::Root::host());
    };
    let real = std::fs::canonicalize(&dir)
        .ok()
        .filter(|real| real.is_dir())
        .ok_or_else(|| UsageError(format!("--sysroot {} is not a directory", printable(&dir))))?;
    Ok(crate::resolver::Root::new(real))
}

// The root to read under: the one of `--sysroot` or the host's, and the image of `--sysroot-image`,
// which replaces it once it is pulled. Both are refused here, before any work.
fn root_of(
    dir: Option<PathBuf>,
    image: Option<String>,
) -> Result<(crate::resolver::Root, Option<String>)> {
    if dir.is_some() && image.is_some() {
        bail!(UsageError(
            "--sysroot-image and --sysroot both name the root. Keep one of them".into()
        ));
    }
    if let Some(image) = &image {
        crate::registry::pinned(image)?;
    }
    Ok((sysroot_dir(dir)?, image))
}

/// Output format for the pack report.
#[derive(Clone, Copy, Debug, ValueEnum)]
#[non_exhaustive] // may gain formats in a minor; not a stable exhaustive library API
pub enum Format {
    Text,
    Json,
}

/// Shells Scratchsmith generates completion scripts for. Deliberately just the
/// three we document and exercise in CI, so `--help` lists exactly what is
/// supported rather than `clap_complete`'s wider (untested) set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[non_exhaustive] // may gain shells in a minor; not a stable exhaustive library API
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

impl Shell {
    fn generator(self) -> clap_complete::Shell {
        match self {
            Shell::Bash => clap_complete::Shell::Bash,
            Shell::Zsh => clap_complete::Shell::Zsh,
            Shell::Fish => clap_complete::Shell::Fish,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "scratchsmith", version, about, long_about = None)]
// A completion dump needs no subcommand, so the subcommand is optional; an empty
// invocation still prints help rather than doing nothing.
#[command(arg_required_else_help = true)]
pub struct Cli {
    /// Emit a shell completion script to stdout and exit (bash, zsh, fish).
    #[arg(long, value_enum, value_name = "SHELL")]
    pub completions: Option<Shell>,
    /// Print on stderr each library-resolution and staging decision (pack and graph), each blob
    /// check of a push, a stored registry login that is not used, a refused registry token that was
    /// replaced, the environment variables that a --cgo-confine build does not get, or gets with
    /// another value, and why cosign did not confirm the repository of a signature or an attestation
    /// (pack github and verify).
    #[arg(long, global = true)]
    pub verbose: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// The flags and positionals of `pack`.
#[derive(clap::Args, Debug)]
#[allow(clippy::struct_excessive_bools)] // each bool is a flag of `pack`, so contract
pub struct PackArgs {
    /// Path to the binary to pack (or set `binary` in --config). With SOURCE after it, the
    /// ecosystem to fetch SOURCE from instead: `go` or `github`.
    pub binary: Option<PathBuf>,
    /// A program to fetch and pack, after the ecosystem word. For `go`, a Go package and an
    /// exact version to build, `<package>@<version>`. Needs `go`. For `github`, a repository and
    /// the exact tag of a release, `<owner>/<repo>@<tag>`, with --asset and --sha256. To fetch
    /// the `[fetch]` source in --config instead, pass no positional.
    #[arg(value_name = "SOURCE")]
    pub source: Option<String>,
    /// Read defaults from a scratchsmith.toml; CLI flags override it. Its `[hooks]` commands
    /// run on this host: pass only a file you trust.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Apply a named `[profile.<name>]` from the config (layered over its base). Needs --config.
    #[arg(long, value_name = "NAME", requires = "config")]
    pub profile: Option<String>,
    /// After loading, run the image once and fail if the binary can't start. Needs the
    /// default load sink, not --no-build, --oci-archive or --push.
    #[arg(long, conflicts_with = "no_build")]
    pub smoke: bool,
    /// Stage the rootfs only; build no image. Requires --output.
    #[arg(short = 'n', long, requires = "output")]
    pub no_build: bool,
    /// Directory to write the rootfs into (with --no-build).
    #[arg(short = 'o', long, value_name = "DIR", requires = "no_build")]
    pub output: Option<PathBuf>,
    /// Write a daemonless OCI-archive tarball instead of loading into the container engine.
    #[arg(long, value_name = "FILE", conflicts_with = "no_build")]
    pub oci_archive: Option<PathBuf>,
    /// Push the image straight to a registry reference, daemonless (uses your docker login).
    #[arg(long, value_name = "REF", conflicts_with_all = ["no_build", "oci_archive"])]
    pub push: Option<String>,
    /// Sign the pushed image with cosign (keyless) and attest the SBOM, if one was
    /// generated. Requires a push target, --push or `push` in the config (cosign signs a
    /// registry image by digest).
    // No clap `requires = "push"`: a config `push` is a target too, and clap cannot see it.
    // The sink check after the config merge refuses a pack with no target.
    #[arg(long)]
    pub sign: bool,
    /// Attach a signed SLSA provenance record of the module or release file to the pushed image. Needs
    /// --push, --sign, and `pack go`, `pack github` or `[fetch]`. Whoever can read the image can read
    /// the record, also the path of a private module or repository. By default, cosign also sends
    /// it to a public log, which shows only the signer's identity and hashes.
    #[arg(long)]
    pub provenance: bool,
    /// Push the image by its digest only, creating or moving no image tag. The push
    /// reference then names just the repository, with no tag. Requires a push target,
    /// --push or `push` in the config. With --sign, cosign still stores its signature under
    /// a `sha256-<hex>` tag.
    #[arg(long = "push-untagged")]
    pub push_untagged: bool,
    /// Also push the SBOM in the form that Docker Hub and docker scout read (needs --push and
    /// --sbom). The push is then an image index, which the tag names if there is one.
    #[arg(long = "push-docker-sbom")]
    pub push_docker_sbom: bool,
    /// Image entrypoint (defaults to the packed binary's real path, after symlinks).
    #[arg(long, value_name = "PATH")]
    pub entrypoint: Option<String>,
    /// Default argument for the entrypoint; repeatable. Flag-like values are
    /// allowed, so `--cmd --version` passes `--version` through.
    #[arg(long = "cmd", value_name = "ARG", allow_hyphen_values = true)]
    pub cmd: Vec<String>,
    /// Environment entry `KEY=VALUE`; repeatable.
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = crate::smoke::env_pair)]
    pub env: Vec<String>,
    /// Working directory inside the image, as an absolute path. A relative one is deprecated,
    /// and 3.0 refuses it.
    #[arg(long, value_name = "DIR")]
    pub workdir: Option<String>,
    /// Image user `UID[:GID]` (defaults to a non-root user). Root warns. An empty or
    /// whitespace-only uid is deprecated, and 3.0 refuses it.
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,
    /// Container engine for the default load + `--smoke` run (docker/podman/nerdctl;
    /// default docker). Ignored by `--oci-archive`/`--push`, which are daemonless.
    #[arg(long, value_enum, value_name = "RUNTIME")]
    pub runtime: Option<crate::image::Runtime>,
    /// OCI image label `KEY=VALUE`; repeatable.
    #[arg(long = "label", value_name = "KEY=VALUE", value_parser = crate::smoke::label_pair)]
    pub label: Vec<String>,
    /// HEALTHCHECK command; repeatable, exec form (must be runnable in the scratch
    /// image, e.g. the packed binary). Flag-like values pass through.
    #[arg(long = "healthcheck", value_name = "CMD", allow_hyphen_values = true)]
    pub healthcheck: Vec<String>,
    /// Strip symbols from the binary and libraries (strip --strip-unneeded; for another
    /// architecture, the target's binutils strip or llvm-strip). A file from
    /// --add-binary keeps its symbols, unless pack also stages it at the same path as a
    /// library of the image.
    #[arg(long)]
    pub strip: bool,
    /// Compress the packed binary with UPX (it self-decompresses at runtime). Not with
    /// --scan-fail-on for a Go program. With --sbom or --scan it is deprecated, and 3.0
    /// refuses it.
    #[arg(long)]
    pub upx: bool,
    /// Fail the pack if the staged image (payload, NSS files, extras, added files, locales
    /// and package records) exceeds this size, e.g. `12MB` or `512KiB`.
    #[arg(long = "max-size", value_name = "SIZE")]
    pub max_size: Option<String>,
    /// Generate an SBOM of the packed rootfs (requires syft).
    #[arg(long)]
    pub sbom: bool,
    /// SBOM output path (with --sbom; defaults to sbom.json).
    #[arg(long = "sbom-file", value_name = "FILE")]
    pub sbom_file: Option<PathBuf>,
    /// SBOM format (with --sbom; defaults to cyclonedx-json).
    #[arg(long = "sbom-format", value_enum)]
    pub sbom_format: Option<crate::supplychain::SbomFormat>,
    /// Vulnerability-scan the packed rootfs with grype (the files, even with --sbom).
    #[arg(long)]
    pub scan: bool,
    /// Fail the pack if grype finds a vuln at or above this severity (implies --scan).
    #[arg(long = "scan-fail-on", value_enum, value_name = "SEVERITY")]
    pub scan_fail_on: Option<crate::supplychain::Severity>,
    /// Add the TLS CA bundle (/etc/ssl/certs/ca-certificates.crt, with links from the paths where
    /// the TLS clients of other distributions look). Read from the first of these that exists:
    /// /etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt,
    /// /etc/ssl/certs/ca-bundle.crt, /etc/ssl/ca-bundle.pem.
    #[arg(long = "ca-certs")]
    pub ca_certs: bool,
    /// Add the resolved local timezone (/etc/localtime).
    #[arg(long)]
    pub tz: bool,
    /// Add a minimal init (tini) as pid 1 wrapping the entrypoint.
    #[arg(long)]
    pub init: bool,
    /// Add an empty, world-writable /tmp (mode 1777, owned by root). An existing /tmp directory is
    /// kept and set to 1777. A /tmp that is not a directory fails the pack.
    #[arg(long)]
    pub tmp: bool,
    /// Copy a host file into the image: `SRC:DST`, or `SRC` to keep its own absolute
    /// path. Regular files only, unless --symlinks keeps a symlink as a link; repeatable.
    #[arg(long = "add-file", value_name = "SRC[:DST]")]
    pub add_file: Vec<String>,
    /// Copy a host ELF into the image with the shared libraries it needs, resolved as for
    /// the packed binary: `SRC:DST`, or `SRC` to keep its own absolute path. Repeatable.
    #[arg(long = "add-binary", value_name = "SRC[:DST]")]
    pub add_binary: Vec<String>,
    /// Stage a compiled glibc locale at /usr/lib/locale, e.g. en_US.UTF-8; repeatable.
    /// Set the locale to use with --env LANG=...
    #[arg(long = "locale", value_name = "NAME")]
    pub locale: Vec<String>,
    /// What a symlink you name becomes in the image (the packed binary's own path, and
    /// each --add-file source). Default: copy-all, which copies the target's content.
    #[arg(long = "symlinks", value_name = "MODE")]
    pub symlinks: Option<crate::stager::SymlinkMode>,
    /// Force-stage an extra library (soname or path), e.g. a dlopen'd plugin; repeatable.
    /// A relative path starts at the directory of the binary's real file. For `github`, that is
    /// `/usr/local/bin`. For `go`, it is the temporary directory of the build, which is
    /// deprecated, so write an absolute path there.
    #[arg(long = "include", value_name = "LIB")]
    pub include: Vec<String>,
    /// Read the libraries, the loader and the NSS modules under this root directory instead
    /// of `/`, e.g. a pinned glibc root, or an arm64 root to pack an arm64 binary on an amd64
    /// host (or the other way round). A file under it sits in the image without the prefix,
    /// but until 3.0 an --add-file or --add-binary SRC with no DST keeps it. Not with --cgo.
    #[arg(long = "sysroot", value_name = "DIR")]
    pub sysroot: Option<PathBuf>,
    /// Read them from the root of this image instead, e.g.
    /// `docker.io/library/debian@sha256:...`. The digest is needed. Pulls the image for the
    /// architecture of the binary into $TMPDIR, without a container engine, and removes it after.
    /// Not with --sysroot, --watch or --cgo.
    #[arg(long = "sysroot-image", value_name = "REF")]
    pub sysroot_image: Option<String>,
    /// Name-service (NSS) modules to stage for glibc lookups (comma-separated:
    /// files, dns; or none). Fewer modules trim CVE surface. Default: files,dns.
    #[arg(
        long = "nss",
        value_enum,
        value_delimiter = ',',
        value_name = "MODULES"
    )]
    pub nss: Vec<crate::stager::NssModule>,
    /// Where to record the distribution packages that own the bundled files
    /// (comma-separated: report, sbom, image; or none). Default: report,sbom. With the
    /// text report, the default skips report. sbom runs only with --sbom or --scan.
    #[arg(
        long = "packages",
        value_enum,
        value_delimiter = ',',
        value_name = "OUTPUTS"
    )]
    pub packages: Vec<crate::packages::PackagesOutput>,
    /// With --sysroot or --sysroot-image, let the tools that read the root's package database write
    /// only in their private copy of it. Default: off. auto warns where this host cannot do that,
    /// such as before Linux 6.7, and on fails there.
    #[arg(long, value_enum, value_name = "MODE")]
    pub packages_confine: Option<PackagesConfine>,
    /// Fail the pack if this library ships. Resolved libraries, the loader, NSS modules,
    /// --add-binary libraries and the files that --init adds for a dynamic tini are all in scope.
    /// Matches the library's file name, any soname that a file asks for, or the one that it
    /// records; repeatable.
    #[arg(long = "deny", value_name = "SONAME")]
    pub deny: Vec<String>,
    /// Fail the pack if this library does NOT ship; repeatable.
    #[arg(long = "require", value_name = "SONAME")]
    pub require: Vec<String>,
    /// Pack again each time the binary changes, until interrupted. For the default load
    /// and --oci-archive only. Not with --format json, a program from a source, or
    /// `[hooks]`.
    #[arg(long, conflicts_with_all = ["push", "no_build"])]
    pub watch: bool,
    /// Build the Go program for this platform: linux/amd64 or linux/arm64 (pack go or `[fetch]`
    /// only). Default: this host's. Another platform than the host's does not go with --cgo.
    #[arg(long, value_name = "OS/ARCH")]
    pub platform: Option<Platform>,
    /// Build the Go program with cgo on (pack go or `[fetch]` only; not with --sysroot or
    /// --sysroot-image). Needs the C compiler Go uses, and gives a dynamic binary linked against
    /// this host's libc, packed with its libraries. The module's C code can copy any file you can
    /// read into the image: use it only for code you trust.
    #[arg(long)]
    pub cgo: bool,
    /// Confine the Go build with Landlock, with or without --cgo: it reads little more than the
    /// system's folders such as /usr, the Go root and the module cache, writes only its temporary
    /// directory and /dev/null, cannot connect out over plain TCP, and gets few of your environment
    /// variables. Without --cgo, cgo stays off. Needs Linux 6.7 or later, and fails without it. A
    /// newer kernel stops more, such as UDP.
    #[arg(long)]
    pub cgo_confine: bool,
    /// Let the --cgo-confine build also read this folder, and run programs from it, e.g. for a
    /// compiler in /opt; repeatable. The code that is built can copy any file in it into the image,
    /// so name the smallest folder. Not `/`, /dev, /proc or a folder of its file system, or your
    /// home folder or one above it.
    #[arg(long, value_name = "DIR")]
    pub cgo_confine_read: Vec<PathBuf>,
    /// The release file to download, by its exact name: the program itself, or a .tar.gz or
    /// .tgz archive that holds it (pack github or `[fetch]` only).
    #[arg(long, value_name = "NAME")]
    pub asset: Option<String>,
    /// The program's path in the --asset archive. Needed when the archive holds more than one
    /// file.
    #[arg(long, value_name = "PATH")]
    pub asset_member: Option<String>,
    /// The SHA-256 that the --asset file must have: 64 hex digits, with or without `sha256:` in
    /// front. Always needed with it: the file is not opened before its hash is checked.
    #[arg(long, value_name = "HEX")]
    pub sha256: Option<String>,
    /// Check with cosign that this exact identity (an email, or a workflow URL) signed the --asset
    /// file. Needs --asset-bundle and --asset-certificate-oidc-issuer, or --asset-attestation.
    #[arg(long, value_name = "ID")]
    pub asset_certificate_identity: Option<String>,
    /// As --asset-certificate-identity, with a pattern that the identity must match. It must start
    /// with `^`, and the whole pattern matches only from the start of the identity.
    #[arg(long, value_name = "REGEX")]
    pub asset_certificate_identity_regexp: Option<String>,
    /// The OIDC issuer that the signer's certificate must name, e.g.
    /// `https://token.actions.githubusercontent.com`.
    #[arg(long, value_name = "URL")]
    pub asset_certificate_oidc_issuer: Option<String>,
    /// With --asset-bundle: the GitHub repository whose workflow run must have made the signature, in
    /// the upper and lower case of GitHub. The identity of a reusable workflow is the same for each
    /// repository that calls it. If the issuer is that of GitHub Actions, 3.0 will
    /// check the repository of the source by default.
    #[arg(long, value_name = "OWNER/REPO")]
    pub asset_certificate_github_workflow_repository: Option<String>,
    /// The file of the same release that holds the signature of the --asset file, by its exact
    /// name: a Sigstore bundle, as `cosign sign-blob --bundle` writes it.
    #[arg(long, value_name = "NAME")]
    pub asset_bundle: Option<String>,
    /// In place of --asset-bundle, check GitHub's own attestation of the --asset file: a workflow run of
    /// the named repository, with this identity, attested it. The repository must have been public
    /// then. The issuer is that of GitHub Actions, if --asset-certificate-oidc-issuer names no other.
    #[arg(long)]
    pub asset_attestation: bool,
    /// Skip the `[hooks]` commands of the config file for this pack.
    #[arg(long)]
    pub no_hooks: bool,
    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

#[derive(Subcommand, Debug)]
// non_exhaustive: the library API is not a stable contract (COMPATIBILITY.md), and new
// subcommands land in minor releases — marking it so keeps that a non-breaking library change.
#[non_exhaustive]
pub enum Command {
    /// Pack a dynamic ELF binary, a Go program built from its module, or a file of a GitHub
    /// release into a minimal scratch image.
    Pack(Box<PackArgs>),
    /// Report a binary's ELF hardening posture (PIE/RELRO/NX/canary/FORTIFY).
    Lint {
        /// Path to the binary to inspect.
        binary: PathBuf,
        /// Fail (non-zero) if a mitigation is missing; repeatable.
        #[arg(long = "fail-on", value_enum, value_name = "CHECK")]
        fail_on: Vec<crate::lint::Gate>,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Check for the external tools Scratchsmith can use (syft, cosign, ...).
    Doctor,
    /// Assemble per-arch images already pushed to a registry into a multi-arch image index
    /// (the daemonless `docker manifest create`).
    Index {
        /// The index reference to create and push, e.g. `ghcr.io/you/app:1.0`.
        target: String,
        /// Per-arch source images already pushed to the target's repository (one or more), e.g.
        /// `ghcr.io/you/app:1.0-amd64 ghcr.io/you/app:1.0-arm64`. With --sign, give them by
        /// digest (`ghcr.io/you/app@sha256:...`); a tag source is deprecated there.
        #[arg(required = true, num_args = 1..)]
        sources: Vec<String>,
        /// Sign the pushed index with cosign (keyless), by digest. Name the sources by digest.
        #[arg(long)]
        sign: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Print a binary's resolved dependency tree (the libraries `pack` resolves; NSS modules
    /// and --add-binary are not shown).
    Graph {
        /// Path to the dynamically linked binary to inspect.
        binary: PathBuf,
        /// Also resolve these extra libraries (soname or path), like `pack --include`;
        /// repeatable — e.g. a `dlopen`'d plugin. A relative path starts at the
        /// directory of the binary's real file.
        #[arg(long = "include", value_name = "LIB")]
        include: Vec<String>,
        /// Read the libraries and the loader under this root directory instead
        /// of `/`, e.g. a pinned glibc root, or a root of another architecture.
        #[arg(long = "sysroot", value_name = "DIR")]
        sysroot: Option<PathBuf>,
        /// Read them from the root of this image instead, e.g.
        /// `docker.io/library/debian@sha256:...`. The digest is needed. Pulls the image for the
        /// architecture of the binary into $TMPDIR, without a container engine, and removes it after. Not
        /// with --sysroot.
        #[arg(long = "sysroot-image", value_name = "REF")]
        sysroot_image: Option<String>,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Compare two staged rootfs directories: files added, removed, changed, mode changes,
    /// empty directories, special files, size delta.
    Diff {
        /// The baseline rootfs directory (e.g. a previous `pack --no-build --output`).
        before: PathBuf,
        /// The new rootfs directory to compare against the baseline.
        after: PathBuf,
        /// Exit non-zero if the two directories differ (a CI drift gate). A difference in only FIFOs,
        /// sockets or devices does not count until 3.0.
        #[arg(long = "exit-code")]
        exit_code: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Extract an OCI image archive back to a directory (audit an image you did not build).
    Unpack {
        /// The OCI-archive tarball to extract (e.g. from `pack --oci-archive`, or a `docker save`
        /// archive from Docker 25 or later).
        archive: PathBuf,
        /// Directory to extract the image rootfs into (created if absent).
        output: PathBuf,
        /// The platform to unpack from an archive of several images, as os/arch[/variant],
        /// e.g. `linux/arm64`. Without it, the first image is unpacked, with a warning when
        /// there are several. An archive whose first entry is an image index needs it.
        #[arg(long, value_name = "OS/ARCH[/VARIANT]")]
        platform: Option<Platform>,
        /// The most that all layers of the image may hold together once decompressed, e.g. `40GiB`.
        /// A larger image is refused. It also limits an archive read from a pipe. Unpacking can
        /// need about twice the size of the image on disk, three times from a pipe, and more with many
        /// small files.
        #[arg(long = "max-size", value_name = "SIZE", default_value = "16GiB", value_parser = unpack_max_size)]
        max_size: u64,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Check the keyless cosign signature on a registry image, with --sbom its SBOM attestation and
    /// with --provenance its provenance record, against the signer identity and issuer you expect
    /// (needs cosign).
    #[command(group(
        clap::ArgGroup::new("identity")
            .required(true)
            .args(["certificate_identity", "certificate_identity_regexp"])
    ))]
    Verify {
        /// The image to check, by tag or digest, e.g. `ghcr.io/you/app@sha256:…`. A tag is
        /// resolved to its digest once, and cosign checks that digest.
        image: String,
        /// The exact signer identity the certificate must name (an email, or a workflow URL).
        #[arg(long = "certificate-identity", value_name = "ID")]
        certificate_identity: Option<String>,
        /// A pattern the signer identity must match. It must start with `^`, and the whole
        /// pattern, with every `|` alternative, matches only from the start of the identity.
        #[arg(long = "certificate-identity-regexp", value_name = "REGEX")]
        certificate_identity_regexp: Option<String>,
        /// The OIDC issuer the certificate must name, e.g.
        /// `https://token.actions.githubusercontent.com`.
        #[arg(long = "certificate-oidc-issuer", value_name = "URL")]
        certificate_oidc_issuer: String,
        /// The GitHub repository whose workflow run must have made the signature, and with --sbom
        /// and --provenance the attestations, in the upper and lower case of GitHub. The identity of a
        /// reusable workflow is the same for each repository that calls it. If the issuer is that of GitHub
        /// Actions, 3.0 will check the repository that the identity names by default.
        #[arg(
            long = "certificate-github-workflow-repository",
            value_name = "OWNER/REPO"
        )]
        certificate_github_workflow_repository: Option<String>,
        /// Also check the SBOM attestation that `pack --push --sign --sbom` attaches.
        #[arg(long)]
        sbom: bool,
        /// The SBOM attestation format to check (with --sbom; defaults to cyclonedx-json).
        #[arg(long = "sbom-format", value_enum, requires = "sbom")]
        sbom_format: Option<crate::supplychain::SbomFormat>,
        /// Also check the record that `pack --provenance` attaches, and report which module or release
        /// file it names. The record is a claim of the signer.
        #[arg(long)]
        provenance: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
}

/// Escape each typed value in clap's parse error that holds a character that breaks or reorders a
/// line. clap builds the text from these values when it prints, so any other error prints as before.
pub fn escape_parse_error(err: &mut clap::Error) {
    use clap::error::ContextValue::{String as One, Strings, StyledStrs};
    let context: Vec<_> = err.context().map(|(k, v)| (k, v.clone())).collect();
    let typed: Vec<&String> = context
        .iter()
        .flat_map(|(_, value)| match value {
            One(text) => std::slice::from_ref(text),
            Strings(texts) => texts,
            _ => &[],
        })
        .filter(|text| text.contains(crate::display::breaks_a_line))
        .collect();
    if typed.is_empty() {
        return;
    }
    let shown = |text: &String| escape_if_line_breaking(text).into_owned();
    for (kind, value) in &context {
        let value = match value {
            One(text) => One(shown(text)),
            Strings(texts) => Strings(texts.iter().map(shown).collect()),
            // A tip repeats a value inside text that clap has already styled. The usage is styled
            // text too, but it names no value.
            StyledStrs(tips) => StyledStrs(
                tips.iter()
                    .map(|tip| {
                        let tip = tip.ansi().to_string();
                        let tip = typed.iter().fold(tip, |tip, t| tip.replace(*t, &shown(t)));
                        tip.into()
                    })
                    .collect(),
            ),
            _ => continue,
        };
        err.insert(*kind, value);
    }
}

/// Run an already parsed command line. `main` parses first and prints clap's own text, for `--help`
/// or a parse error, itself, because a failed write of that text keeps the exit code.
///
/// # Errors
///
/// Fails when the command line is refused, which [`is_usage`] tells, or when the command fails.
pub fn run_parsed(cli: Cli) -> Result<()> {
    dispatch(cli)
}

// Write a shell completion script for `shell` to `out`. Split out so tests can
// capture the output into a buffer instead of stdout.
fn write_completions<W: std::io::Write>(shell: Shell, out: &mut W) {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    generate(shell.generator(), &mut cmd, name, out);
}

// The body of `run_parsed`. Tests call it on a parsed `Cli`, without spawning a process.
fn dispatch(cli: Cli) -> Result<()> {
    crate::verbose::set(cli.verbose);
    if let Some(shell) = cli.completions {
        // Fail loud rather than silently dropping a subcommand passed alongside.
        if cli.command.is_some() {
            bail!(UsageError(
                "--completions cannot be combined with a subcommand".into()
            ));
        }
        write_completions(shell, &mut crate::stdout::Stdout);
        return Ok(());
    }
    // `arg_required_else_help` prints help for an empty invocation before we get
    // here; any remaining `None` means flags were given without a subcommand.
    let Some(command) = cli.command else {
        bail!(UsageError(
            "no command given; run with --help to see available commands".into()
        ));
    };
    run_command(command)
}

// Run one subcommand.
#[allow(clippy::too_many_lines)] // one arm for each command
fn run_command(command: Command) -> Result<()> {
    match command {
        Command::Pack(args) => run_pack(*args),
        Command::Doctor => crate::doctor::run(),
        Command::Lint {
            binary,
            fail_on,
            format,
        } => {
            let report = crate::lint::run(&binary, &fail_on)?;
            // The report prints first, so a failing gate still leaves it whole on stdout.
            emit(&report, format)?;
            crate::lint::check_gates(&report)
        }
        Command::Index {
            target,
            sources,
            sign,
            format,
        } => {
            if sign {
                crate::supplychain::check_cosign()?;
            }
            let outcome = crate::registry::push_index(&target, &sources)?;
            let pushed = target.clone();
            let report = index_report(target, outcome, sign)
                .with_context(|| format!("the index {pushed} was pushed, but it is not signed"))?;
            emit(&report, format)?;
            Ok(())
        }
        Command::Verify {
            image,
            certificate_identity,
            certificate_identity_regexp,
            certificate_oidc_issuer,
            certificate_github_workflow_repository,
            sbom,
            sbom_format,
            provenance,
            format,
        } => {
            use crate::supplychain::{CertificateIdentity, SbomFormat};
            // The clap group requires exactly one of the two, so no pattern means an identity.
            let identity = certificate_identity_regexp.map_or_else(
                || CertificateIdentity::Exact(certificate_identity.unwrap_or_default()),
                CertificateIdentity::Regexp,
            );
            let request = crate::verify::Request {
                image,
                identity,
                issuer: certificate_oidc_issuer,
                repository: certificate_github_workflow_repository,
                sbom: sbom.then(|| sbom_format.unwrap_or(SbomFormat::CyclonedxJson)),
                provenance,
            };
            let report = crate::verify::run(&request)?;
            emit(&report, format)?;
            Ok(())
        }
        Command::Graph {
            binary,
            include,
            sysroot,
            sysroot_image,
            format,
        } => {
            let (root, image) = root_of(sysroot, sysroot_image)?;
            let pulled = image.map(|image| crate::graph::pull_sysroot(&binary, &image));
            // The directory of the image goes away with `_dir`, after the report.
            let (root, _dir) = match pulled.transpose()? {
                Some((root, dir)) => (root, Some(dir)),
                None => (root, None),
            };
            // As in `pack`: each `open_in` in the root starts from this one fd.
            let _root =
                (!root.is_host()).then(|| crate::resolver::hold_root(root.path(), root.image()));
            let report = crate::graph::build(&binary, &include, &root)?;
            emit(&report, format)?;
            // Print the graph first, then fail loudly on any unresolved dependency so a
            // text-mode CI gate does not pass on a binary that could not be packed.
            crate::graph::check_complete(&report)
        }
        Command::Diff {
            before,
            after,
            exit_code,
            format,
        } => run_diff(&before, &after, exit_code, format),
        Command::Unpack {
            archive,
            output,
            platform,
            max_size,
            format,
        } => {
            let report = crate::unpack::run_within(&archive, &output, platform.as_ref(), max_size)?;
            for warning in &report.warnings {
                crate::stderr::line(format_args!("warning: {warning}"));
            }
            // stderr, so the JSON on stdout stays parseable. The path is archive text.
            for path in &report.privileged_paths {
                crate::stderr::line(format_args!("warning: {}", path.warning()));
            }
            for file in &report.file_capabilities {
                crate::stderr::line(format_args!("warning: {}", file.warning()));
            }
            emit(&report, format)?;
            Ok(())
        }
    }
}

fn run_diff(before: &Path, after: &Path, exit_code: bool, format: Format) -> Result<()> {
    for warning in crate::diff::warnings(before, after) {
        crate::stderr::line(format_args!("warning: {warning}"));
    }
    let report = crate::diff::build(before, after)?;
    if exit_code && report.only_special_files_differ() {
        crate::stderr::line(format_args!(
            "warning: only FIFOs, sockets or devices differ, and --exit-code exits with \
             code 0. This is deprecated, and 3.0 will exit with code 1"
        ));
    }
    emit(&report, format)?;
    // With --exit-code, drift is a failure so CI can gate on it (like `git diff`).
    if exit_code && report.has_changes() {
        bail!("rootfs directories differ");
    }
    Ok(())
}

// Where pack's values come from, for the refusals and warnings that name them: the config file
// and profile, and where a list or flag is set. Traced on the base config, before the profile
// is layered over it.
struct Trace {
    config: Option<PathBuf>,
    profile: Option<String>,
    nss_set_in: Option<String>,
    locale_set_in: Option<String>,
    label_from: String,
    env_from: String,
    // (in the base, in the selected profile), for `bool_set_in`.
    smoke_set: (bool, bool),
    sign_set: (bool, bool),
    sbom_file_in: Option<String>,
    sbom_format_in: Option<String>,
}

// The delivery flags: the CLI sinks, the config's `push`, and the flags the sink refusals name.
#[allow(clippy::struct_excessive_bools)] // each bool is a flag or a config key of its own
struct SinkFlags {
    push: Option<String>,
    oci_archive: Option<PathBuf>,
    no_build: bool,
    output: Option<PathBuf>,
    file_push: Option<String>,
    sign: bool,
    push_untagged: bool,
    file_push_untagged: bool,
    push_docker_sbom: bool,
    file_push_docker_sbom: bool,
}

// A pack after the config merge.
struct PackRequest {
    target: Target,
    hooks: crate::hooks::Plan,
    opts: crate::pack::PackOptions,
    trace: Trace,
    watch: bool,
    format: Format,
}

// Merge, refuse, pick the sink, then build and deliver. Every flag and config refusal comes before
// the build and the pre-pack hook. Only the last one, in `deliver`, can run a tool: it asks cosign for
// its Go version. Refusals that read the binary
// or files under the sysroot come later, in pack::pack, and so does the pull of an image: here `root_of`
// only checks that the root is a directory, or that the image has a digest.
fn run_pack(mut args: PackArgs) -> Result<()> {
    let (mut file, trace) = load_pack_config(&mut args)?;
    let (target, hooks) = resolve_target(&mut args, &mut file, &trace)?;
    let flags = sink_flags(&mut args, &mut file);
    let (watch, format) = (args.watch, args.format);
    let opts = merge_pack_options(args, file, &trace)?;
    let request = PackRequest {
        target,
        hooks,
        opts,
        trace,
        watch,
        format,
    };
    validate_pack_request(&request)?;
    let sink = select_sink(&flags, &request)?;
    deliver(request, &sink)
}

// Load the config file (if any), trace where its values are set, then apply a selected profile.
// CLI flags win later, in the merge.
fn load_pack_config(args: &mut PackArgs) -> Result<(crate::config::Config, Trace)> {
    let config = args.config.take();
    let profile = args.profile.take();
    let file = match &config {
        Some(path) => crate::config::Config::load(path)?,
        None => crate::config::Config::default(),
    };
    // Where the label and env lists come from, for the refusal of a bad entry. A CLI
    // list replaces the file's, and a selected profile's list replaces the base's.
    let list_from = |cli: &[String], pick: fn(&crate::config::Config) -> &Vec<String>| {
        let in_profile = profile.as_ref().and_then(|n| file.profile.get(n));
        match (&config, &profile) {
            _ if !cli.is_empty() => "the command line".to_string(),
            (Some(path), Some(name)) if in_profile.is_some_and(|p| !pick(p).is_empty()) => {
                format!("{} {}", printable(path), profile_table(name))
            }
            (Some(path), _) => printable(path),
            (None, _) => "the command line".to_string(),
        }
    };
    // Where an explicit value is set, before any default, for the musl refusals (`nss`,
    // `locale`) and the SBOM warning: the command line, the selected profile, or the base. A
    // selected profile's value wins over the base's, so the profile is named when it sets one.
    let set_in = |cli_set: bool, pick: fn(&crate::config::Config) -> bool| {
        if cli_set {
            return Some("the command line".to_string());
        }
        let path = config.as_ref()?;
        match &profile {
            Some(name) if file.profile.get(name).is_some_and(pick) => {
                Some(format!("{} {}", printable(path), profile_table(name)))
            }
            _ if pick(&file) => Some(printable(path)),
            _ => None,
        }
    };
    // Where `smoke` and `sign` are set, for the sink refusals: in the base, in the selected
    // profile, or in both.
    let bool_set = |pick: fn(&crate::config::Config) -> bool| {
        let in_profile = profile.as_ref().and_then(|n| file.profile.get(n));
        (pick(&file), in_profile.is_some_and(pick))
    };
    let nss_set_in = set_in(!args.nss.is_empty(), |c| !c.nss.is_empty());
    let locale_set_in = set_in(!args.locale.is_empty(), |c| !c.locale.is_empty());
    let label_from = list_from(&args.label, |c| &c.label);
    let env_from = list_from(&args.env, |c| &c.env);
    let smoke_set = bool_set(|c| c.smoke);
    let sign_set = bool_set(|c| c.sign);
    // The file's place only: the warning names a set flag itself.
    let sbom_file_in = set_in(false, |c| c.sbom_file.is_some());
    let sbom_format_in = set_in(false, |c| c.sbom_format.is_some());
    let file = match &profile {
        Some(name) => file.select_profile(name).map_err(usage)?,
        None => file,
    };
    let trace = Trace {
        config,
        profile,
        nss_set_in,
        locale_set_in,
        label_from,
        env_from,
        smoke_set,
        sign_set,
        sbom_file_in,
        sbom_format_in,
    };
    Ok((file, trace))
}

// What to pack and the hooks around it, with the refusals that need only those two. It takes
// the config's `binary`, `[fetch]` and `[hooks]`, so the merge skips them.
fn resolve_target(
    args: &mut PackArgs,
    file: &mut crate::config::Config,
    trace: &Trace,
) -> Result<(Target, crate::hooks::Plan)> {
    let target = pack_target(
        args.binary.take(),
        args.source.take(),
        SourceFlags {
            platform: args.platform.take(),
            cgo: CgoFlags {
                cgo: args.cgo,
                confine: args.cgo_confine,
                read: std::mem::take(&mut args.cgo_confine_read),
            },
            github: crate::fetch::github::Options {
                asset: args.asset.take(),
                member: args.asset_member.take(),
                sha256: args.sha256.take(),
                certificate_identity: args.asset_certificate_identity.take(),
                certificate_identity_regexp: args.asset_certificate_identity_regexp.take(),
                certificate_oidc_issuer: args.asset_certificate_oidc_issuer.take(),
                certificate_github_workflow_repository: args
                    .asset_certificate_github_workflow_repository
                    .take(),
                bundle: args.asset_bundle.take(),
                attestation: args.asset_attestation,
            },
        },
        file.binary.take(),
        file.fetch.take(),
        trace.config.as_deref(),
        trace.profile.as_deref(),
    )?;
    let image = args.sysroot_image.is_some() || file.sysroot_image.is_some();
    if matches!(target, Target::Fetch(_, _, Cgo::On, _))
        && (image || args.sysroot.is_some() || file.sysroot.is_some())
    {
        let option = if image { "sysroot-image" } else { "sysroot" };
        bail!(UsageError(format!(
            "--cgo (or `cgo = true` in [fetch]) links the program against this host's \
             libc, and --{option} (or the `{option}` key) would stage another root's \
             libraries beside it. Drop the {option}, or pack a program built against \
             that root by its path"
        )));
    }
    let hooks_from = trace
        .config
        .as_deref()
        .map_or("the config".into(), printable);
    let hooks_from = match &trace.profile {
        Some(name) => format!("{hooks_from} with {}", profile_table(name)),
        None => hooks_from,
    };
    let hooks =
        crate::hooks::Plan::new(std::mem::take(&mut file.hooks), args.no_hooks, &hooks_from)
            .map_err(UsageError)?;
    let from_source = !matches!(target, Target::Path(_));
    // A hook between the fetch and the pack could change the program after its source was
    // checked, and the report, labels and SBOM would still name that source. A post-pack hook
    // runs after the delivery, so it cannot.
    if from_source && hooks.has(crate::hooks::Stage::PrePack) {
        bail!(UsageError(
            "[hooks] pre-pack cannot run with a program from a source: the hook could change \
             the program after scratchsmith checked where it came from. A post-pack hook can \
             run, so use a config file that lists no pre-pack. Or turn off both with \
             --no-hooks or `enabled = false` in [hooks]"
                .into()
        ));
    }
    if args.watch && from_source {
        bail!(UsageError(
            "--watch packs again each time the binary file changes, and a program from a \
             source has no file to watch. Drop --watch, or pack the program's file by its \
             path"
                .into()
        ));
    }
    if args.watch && image {
        bail!(UsageError(
            "--watch cannot run with --sysroot-image, which would pull the image for each pack. \
             Unpack it once and use --sysroot"
                .into()
        ));
    }
    // A hook that rebuilds the binary would set off the watch again.
    if args.watch && !hooks.is_empty() {
        bail!(UsageError(
            "[hooks] cannot run with --watch: a hook that writes the binary would \
             start the next pack, and the next. Pass --no-hooks, or set \
             `enabled = false` in [hooks]"
                .into()
        ));
    }
    Ok((target, hooks))
}

// An SBOM path or format with no --sbom is dropped. Say so in the report rather than refuse: a
// refusal would tighten validation, and a config can set them once for packs that pass --sbom
// only some of the time.
fn sbom_notes(args: &PackArgs, file: &crate::config::Config, trace: &Trace) -> Vec<String> {
    let mut notes = Vec::new();
    if args.sbom || file.sbom {
        return notes;
    }
    for (cli_set, file_in, flag, key) in [
        (
            args.sbom_file.is_some(),
            &trace.sbom_file_in,
            "--sbom-file",
            "sbom-file",
        ),
        (
            args.sbom_format.is_some(),
            &trace.sbom_format_in,
            "--sbom-format",
            "sbom-format",
        ),
    ] {
        let what = if cli_set {
            flag.to_string()
        } else if let Some(at) = file_in {
            format!("`{key}` in {at}")
        } else {
            continue;
        };
        notes.push(format!(
            "{what} is set, but --sbom is not on, so no SBOM is written and it does \
             nothing. Add --sbom, or remove {what}"
        ));
    }
    notes
}

// The delivery flags. The config's `push` counts only when no CLI sink is given, so it is kept
// apart from the merged options.
fn sink_flags(args: &mut PackArgs, file: &mut crate::config::Config) -> SinkFlags {
    SinkFlags {
        push: args.push.take(),
        oci_archive: args.oci_archive.take(),
        no_build: args.no_build,
        output: args.output.take(),
        file_push: file.push.take(),
        sign: args.sign,
        push_untagged: args.push_untagged,
        file_push_untagged: file.push_untagged,
        push_docker_sbom: args.push_docker_sbom,
        file_push_docker_sbom: file.push_docker_sbom,
    }
}

// Each CLI flag over the config's value. Every key by name and no `..`, so a key added to
// `Config` fails to compile here until this pack reads it, rather than parse and do nothing.
#[allow(clippy::too_many_lines)] // one line for each key
fn merge_pack_options(
    args: PackArgs,
    file: crate::config::Config,
    trace: &Trace,
) -> Result<crate::pack::PackOptions> {
    let notes = sbom_notes(&args, &file, trace);
    let crate::config::Config {
        // Taken by `resolve_target` and `sink_flags`.
        binary: _,
        fetch: _,
        hooks: _,
        push: _,
        entrypoint: file_entrypoint,
        cmd: file_cmd,
        env: file_env,
        workdir: file_workdir,
        user: file_user,
        label: file_label,
        healthcheck: file_healthcheck,
        strip: file_strip,
        upx: file_upx,
        smoke: file_smoke,
        sbom: file_sbom,
        sbom_file: file_sbom_file,
        sbom_format: file_sbom_format,
        scan: file_scan,
        scan_fail_on: file_scan_fail_on,
        ca_certs: file_ca_certs,
        tz: file_tz,
        init: file_init,
        tmp: file_tmp,
        add_file: file_add_file,
        add_binary: file_add_binary,
        locale: file_locale,
        symlinks: file_symlinks,
        include: file_include,
        sysroot: file_sysroot,
        sysroot_image: file_sysroot_image,
        nss: file_nss,
        packages: file_packages,
        packages_confine: file_packages_confine,
        deny: file_deny,
        require: file_require,
        sign: file_sign,
        provenance: file_provenance,
        push_untagged: file_push_untagged,
        push_docker_sbom: file_push_docker_sbom,
        max_size: file_max_size,
        runtime: file_runtime,
        // Already applied: select_profile layered the chosen profile over the base.
        profile: _,
    } = file;
    let image = args.sysroot_image.or(file_sysroot_image);
    let (sysroot, sysroot_image) = root_of(args.sysroot.or(file_sysroot), image)?;
    let confine = args.packages_confine.or(file_packages_confine);
    let opts = crate::pack::PackOptions {
        smoke: args.smoke || file_smoke,
        strip: args.strip || file_strip, // either source enabling an option is enough
        upx: args.upx || file_upx,
        sbom: sbom_request(
            args.sbom || file_sbom,
            args.sbom_file.or(file_sbom_file),
            args.sbom_format.or(file_sbom_format),
        ),
        scan: scan_request(
            args.scan || file_scan,
            args.scan_fail_on.or(file_scan_fail_on),
        ),
        project_error: None,
        extras: crate::stager::RuntimeExtras {
            ca_certs: args.ca_certs || file_ca_certs,
            tz: args.tz || file_tz,
            init: args.init || file_init,
            tmp: args.tmp || file_tmp,
        },
        add_files: add_files(&args.add_file.or_base(file_add_file), "--add-file")?,
        add_binaries: add_files(&args.add_binary.or_base(file_add_binary), "--add-binary")?,
        locales: args.locale.or_base(file_locale),
        symlinks: args.symlinks.or(file_symlinks).unwrap_or_default(),
        includes: args.include.or_base(file_include),
        nss: crate::stager::NssSelection::from_modules(&args.nss.or_base(file_nss))
            .map_err(usage)?,
        sysroot,
        sysroot_image,
        deny: args.deny.or_base(file_deny),
        require: args.require.or_base(file_require),
        image: crate::image::ImageConfig {
            entrypoint: args.entrypoint.or(file_entrypoint).into_iter().collect(),
            cmd: args.cmd.or_base(file_cmd),
            env: args.env.or_base(file_env),
            workdir: args.workdir.or(file_workdir),
            user: args.user.or(file_user),
            labels: args.label.or_base(file_label),
            healthcheck: args.healthcheck.or_base(file_healthcheck),
        },
        sign: args.sign || file_sign,
        provenance: args.provenance || file_provenance,
        push_untagged: args.push_untagged || file_push_untagged,
        push_docker_sbom: args.push_docker_sbom || file_push_docker_sbom,
        max_size: max_size(args.max_size.or(file_max_size))?,
        runtime: args.runtime.or(file_runtime).unwrap_or_default(),
        notes,
        nss_set_in: trace.nss_set_in.clone(),
        locale_set_in: trace.locale_set_in.clone(),
        packages: packages_for(&args.packages.or_base(file_packages), args.format)?,
        packages_confine: confine.unwrap_or_default(),
        // Set after the build, once every refusal has run.
        source: None,
    };
    Ok(opts)
}

// The `pack --max-size` limit in bytes. A bad one is a usage refusal.
fn max_size(limit: Option<String>) -> Result<Option<u64>> {
    limit
        .map(|s| crate::report::parse_size(&s).map_err(usage))
        .transpose()
}

// The `unpack --max-size` limit in bytes. 0 is refused, because it could pass for "no limit".
fn unpack_max_size(limit: &str) -> Result<u64> {
    let bytes = crate::report::parse_size(limit)?;
    ensure!(bytes > 0, "the limit must be at least 1 byte");
    Ok(bytes)
}

// The SBOM to write, if on: the path and format given, or the defaults.
fn sbom_request(
    on: bool,
    path: Option<PathBuf>,
    format: Option<crate::supplychain::SbomFormat>,
) -> Option<crate::supplychain::SbomRequest> {
    on.then(|| crate::supplychain::SbomRequest {
        default_path: path.is_none(),
        path: path.unwrap_or_else(|| PathBuf::from("sbom.json")),
        format: format.unwrap_or(crate::supplychain::SbomFormat::CyclonedxJson),
    })
}

// The scan to run, if on. A `fail_on` gate turns it on.
fn scan_request(
    on: bool,
    fail_on: Option<crate::supplychain::Severity>,
) -> Option<crate::supplychain::ScanRequest> {
    (on || fail_on.is_some()).then_some(crate::supplychain::ScanRequest {
        fail_on,
        project_fail_on: None,
    })
}

// The `--add-file` or `--add-binary` specs, parsed. A bad one is a usage refusal.
fn add_files(specs: &[String], flag: &str) -> Result<Vec<crate::stager::AddFile>> {
    specs
        .iter()
        .map(|spec| crate::stager::AddFile::parse_as(spec, flag).map_err(usage))
        .collect()
}

// The `--packages` outputs. The text report has no `packages` field, so its default skips it.
fn packages_for(
    outputs: &[crate::packages::PackagesOutput],
    format: Format,
) -> Result<crate::packages::PackagesSelection> {
    let selection = crate::packages::PackagesSelection::from_outputs(outputs).map_err(usage)?;
    Ok(match format {
        Format::Text => selection.for_text_report(),
        Format::Json => selection,
    })
}

// The refusals of the merged options that need no file. They come before the build and the
// hooks too.
fn validate_pack_request(request: &PackRequest) -> Result<()> {
    let opts = &request.opts;
    // The effective config is complete and every sink is still ahead. clap checked the flags,
    // so this catches the config-file keys.
    crate::image::require_pairs(
        &opts.image,
        &request.trace.label_from,
        &request.trace.env_from,
    )
    .map_err(usage)?;
    // TASK-401 (F301, decision-084): `pack go` builds a Go program, so its gate on a
    // UPX-compressed program is refused before the build. A path is read in the pack.
    if opts.upx
        && opts.scan.as_ref().is_some_and(|s| s.fail_on.is_some())
        && matches!(request.target, Target::Fetch(..))
    {
        bail!(UsageError(crate::pack::GO_UPX_SCAN_GATE.into()));
    }
    if opts.provenance && matches!(request.target, Target::Path(..)) {
        bail!(UsageError(crate::pack::NO_PROVENANCE_SOURCE.into()));
    }
    // `off` asks for nothing, and it is how a command line turns the config's value off.
    if opts.packages_confine != PackagesConfine::Off && !opts.names_root() {
        bail!(UsageError(
            "--packages-confine (or the `packages-confine` key) limits the tools that read the \
             package database of a --sysroot root, and this pack reads no other root than `/`. \
             Name another root with --sysroot or --sysroot-image, or set it to off"
                .into()
        ));
    }
    // A name from the config file is named by its key and file, not by the flag.
    let locale_config = opts
        .locale_set_in
        .as_deref()
        .filter(|at| *at != "the command line");
    for name in &opts.locales {
        crate::stager::validate_locale_name(name, locale_config)?;
    }
    let mut seen = std::collections::HashSet::new();
    if let Some(dup) = opts.locales.iter().find(|l| !seen.insert(l.as_str())) {
        let what = match locale_config {
            Some(at) => format!("`locale` in {at}"),
            None => "--locale".to_string(),
        };
        bail!(UsageError(format!(
            "{what}: {} is given more than once; give each locale only once",
            escape_if_line_breaking(dup)
        )));
    }
    // Path equality compares components, so `/etc//x` and `/etc/./x` match `/etc/x`.
    // The stager still refuses a collision with a file the pack staged itself.
    let mut seen = std::collections::HashSet::new();
    if let Some(dup) = opts
        .add_files
        .iter()
        .find(|f| !seen.insert(f.dst.as_path()))
    {
        bail!(UsageError(format!(
            "--add-file: {} is given more than once; give each image path only once",
            printable(&dup.dst.components().collect::<std::path::PathBuf>())
        )));
    }
    // `seen` holds the --add-file paths, so this also catches one given to both flags.
    if let Some(dup) = opts
        .add_binaries
        .iter()
        .find(|f| !seen.insert(f.dst.as_path()))
    {
        bail!(UsageError(format!(
            "--add-binary: {} is given more than once, or also to --add-file; give each \
             image path only once",
            printable(&dup.dst.components().collect::<std::path::PathBuf>())
        )));
    }
    Ok(())
}

// Where the image goes, with the refusals of that choice. An explicit CLI delivery sink always
// wins; `push` from the config/profile is only the default when no CLI sink flag was given —
// otherwise a `[profile.ci]` `push` would silently override `--oci-archive`/`--no-build` and
// turn a local pack into a registry publish.
fn select_sink(flags: &SinkFlags, request: &PackRequest) -> Result<crate::pack::Sink> {
    let sink = if let Some(reference) = flags.push.clone() {
        crate::pack::Sink::Push(reference)
    } else if let Some(archive) = flags.oci_archive.clone() {
        crate::pack::Sink::OciArchive(archive)
    } else if flags.no_build {
        // clap guarantees output is present when no_build is set.
        crate::pack::Sink::Rootfs(flags.output.clone().expect("--no-build requires --output"))
    } else if let Some(reference) = flags.file_push.clone() {
        crate::pack::Sink::Push(reference)
    } else {
        crate::pack::Sink::EngineLoad
    };
    // Parse the push reference now: the sink parses it again, but only after staging
    // the whole rootfs, and a typo should not cost a full pack to find.
    if let crate::pack::Sink::Push(reference) = &sink {
        let parsed = reference
            .parse::<oci_client::Reference>()
            .with_context(|| {
                format!(
                    "invalid image reference {}",
                    crate::display::quoted(reference)
                )
            })
            .map_err(usage)?;
        if request.opts.push_untagged {
            crate::registry::untagged_reference(reference).map_err(usage)?;
        }
        if request.opts.push_docker_sbom {
            crate::registry::index_reference(&parsed).map_err(usage)?;
        }
    }
    // Every sink and --watch rule, before any staging. clap catches the flag pairs it
    // can; what reaches here came from the config, so two refusals name where it is set.
    let json = matches!(request.format, Format::Json);
    if let Some(conflict) = sink.conflict(&request.opts, request.watch, json) {
        bail!(UsageError(conflict_message(
            conflict,
            &sink,
            flags,
            &request.trace
        )));
    }
    Ok(sink)
}

// The refusal text for a sink conflict, naming where a config value is set.
fn conflict_message(
    conflict: crate::pack::Conflict,
    sink: &crate::pack::Sink,
    flags: &SinkFlags,
    trace: &Trace,
) -> String {
    use crate::pack::{Conflict, Sink};
    let (config, profile) = (trace.config.as_deref(), trace.profile.as_deref());
    match conflict {
        // A profile cannot turn a base `smoke` off, so the advice says where it is.
        Conflict::SmokeNoBuild => format!(
            "--smoke needs a built image, so it isn't supported with --no-build. {}, \
             or drop --no-build and -o",
            bool_set_in("smoke", config, profile, trace.smoke_set)
        ),
        // A CLI sink beats a config `push`, so setting one there would not help. The
        // second part is what to drop: -o needs --no-build.
        Conflict::SignWithoutPush => {
            let set_in = if trace.sign_set == (false, false) {
                "drop --sign".to_string()
            } else {
                let in_file = bool_set_in("sign", config, profile, trace.sign_set);
                if flags.sign {
                    format!("drop --sign, and {in_file}")
                } else {
                    in_file
                }
            };
            match sink {
                Sink::OciArchive(_) => cli_sink_sign("--oci-archive", "--oci-archive", &set_in),
                Sink::Rootfs(_) => cli_sink_sign("--no-build", "--no-build and -o", &set_in),
                _ => format!("{conflict}: {set_in}"),
            }
        }
        // As for --sign: a CLI sink beats a config `push`, so that advice is only
        // for the engine-load sink (`Sink::EngineLoad`). The last part names where the flag is set.
        Conflict::UntaggedWithoutPush => {
            let set_in = (flags.push_untagged, flags.file_push_untagged);
            no_push_target("push-untagged", sink, &drop_option("push-untagged", set_in))
        }
        Conflict::DockerSbomWithoutPush => {
            let set_in = (flags.push_docker_sbom, flags.file_push_docker_sbom);
            let drop_it = drop_option("push-docker-sbom", set_in);
            no_push_target("push-docker-sbom", sink, &drop_it)
        }
        Conflict::DockerSbomWithoutSbom => {
            let set_in = (flags.push_docker_sbom, flags.file_push_docker_sbom);
            format!(
                "--push-docker-sbom needs --sbom. Pass --sbom or set `sbom = true`, or {}",
                drop_option("push-docker-sbom", set_in)
            )
        }
        other => other.to_string(),
    }
}

// Fetch last, after every flag and config refusal: a build can take minutes. Then the pre-pack
// hook, the pack, the report and the post-pack hook, once or on each change with --watch.
fn deliver(request: PackRequest, sink: &crate::pack::Sink) -> Result<()> {
    let PackRequest {
        mut target,
        hooks,
        mut opts,
        trace: _,
        watch,
        format,
    } = request;
    // First, because this refusal exits 2 and the next one exits 1.
    if let Target::Github(request, set_in) = &mut target {
        request
            .check_installed_cosign()
            .map_err(|e| UsageError(format!("{set_in}{e}")))?;
    }
    crate::pack::check_packages_confine(&opts)?;
    // The checks that read the binary or files under the --sysroot root come after the build.
    let (binary, _fetched) = match target {
        Target::Path(path) => (path, None),
        Target::Fetch(spec, goarch, cgo, confine) => {
            let fetched = crate::fetch::fetch_go(&spec, goarch, cgo, confine.as_deref())?;
            opts.apply_fetched(&fetched);
            (fetched.binary.clone(), Some(fetched))
        }
        Target::Github(request, _) => {
            let fetched = crate::fetch::github::fetch(&request)?;
            opts.apply_fetched(&fetched);
            (fetched.binary.clone(), Some(fetched))
        }
    };
    // After every flag and config refusal, so such a pack runs no hook. The checks
    // that read the binary come after it, because the hook may write the binary.
    hooks.run(crate::hooks::Stage::PrePack, &binary, None)?;
    let pack_once = || -> Result<()> {
        let report = crate::pack::pack(&binary, &opts, sink.clone())?;
        // The report prints first, so a failed post-pack hook still leaves CI the
        // digest of what was delivered.
        emit(&report, format)?;
        if hooks.has(crate::hooks::Stage::PostPack) {
            let post_pack = || -> Result<()> {
                let mut file = tempfile::NamedTempFile::new()
                    .context("creating the report file for the post-pack hook")?;
                crate::report::to_json(&report)
                    .map_err(std::io::Error::from)
                    .and_then(|json| std::io::Write::write_all(&mut file, json.as_bytes()))
                    .context("writing the report file for the post-pack hook")?;
                hooks.run(crate::hooks::Stage::PostPack, &binary, Some(file.path()))
            };
            post_pack().with_context(|| delivered(&report))?;
        }
        Ok(())
    };
    if !watch {
        return pack_once();
    }
    crate::watch::run(&binary, pack_once)
}

// The only place a `--format` report reaches stdout: pretty JSON or its text, one trailing
// newline.
fn emit(report: &impl JsonReport, format: Format) -> Result<()> {
    use std::io::Write as _;
    // A failed write is kept for main, which reports it.
    match format {
        Format::Text => writeln!(crate::stdout::Stdout, "{}", report.to_text())?,
        Format::Json => crate::actions::print_json(&crate::report::to_json(report)?),
    }
    Ok(())
}

// A profile's table header for a message. The name comes from `--profile`, and a quoted TOML key
// can hold a line break too.
fn profile_table(name: &str) -> String {
    format!("[profile.{}]", escape_if_line_breaking(name))
}

// Where a config boolean that came out true is set, and how to turn it off. Profiles OR
// booleans (`select_profile`), so a profile cannot unset the base: every place it is set is
// named. `set` is (in the base, in the selected profile).
fn bool_set_in(
    key: &str,
    config: Option<&std::path::Path>,
    profile: Option<&str>,
    set: (bool, bool),
) -> String {
    let Some(path) = config.map(printable) else {
        return format!("drop `{key}`");
    };
    match (set, profile) {
        ((true, true), Some(name)) => {
            format!(
                "`{key} = true` is set in both {path} and its {}: remove it from both",
                profile_table(name)
            )
        }
        ((false, true), Some(name)) => {
            format!(
                "`{key} = true` is set in {path} {}: remove it there",
                profile_table(name)
            )
        }
        (_, Some(_)) => format!(
            "`{key} = true` is set in {path}, and a profile cannot turn it off: remove it there"
        ),
        (_, None) => format!("`{key} = true` is set in {path}: remove it there"),
    }
}

// Where a pack put its image, for an error after delivery. The hook's own error follows and
// says that it failed.
fn delivered(report: &crate::report::PackReport) -> String {
    let at = [
        report
            .pushed
            .as_ref()
            .map(|r| format!("the image was pushed as {}", escape_if_line_breaking(r))),
        report
            .archive
            .as_ref()
            .map(|a| format!("the image was written to {}", escape_if_line_breaking(a))),
        report
            .tag
            .as_ref()
            .map(|t| format!("the image was loaded as {}", escape_if_line_breaking(t))),
        // --no-build builds no image.
        report
            .staged_dir
            .as_ref()
            .map(|d| format!("the rootfs was staged in {}", escape_if_line_breaking(d))),
    ];
    match at.into_iter().flatten().next() {
        Some(at) => format!("after {at}"),
        None => "after the pack finished".into(),
    }
}

// The --sign refusal when a CLI sink flag took the place of a config `push`.
fn cli_sink_sign(flag: &str, drop: &str, set_in: &str) -> String {
    format!(
        "--sign needs a push target, and {flag} on the command line takes the place of any \
         `push` in the config. Drop {drop}, and pass --push, or turn signing off: {set_in}"
    )
}

// How to turn off the option `name`, set on the command line, in the config, or in both.
fn drop_option(name: &str, set_in: (bool, bool)) -> String {
    match set_in {
        (true, true) => format!("drop --{name} and remove `{name} = true`"),
        (true, false) => format!("drop --{name}"),
        _ => format!("remove `{name} = true`"),
    }
}

// The refusal of the option `name`, which only a push can honour.
fn no_push_target(name: &str, sink: &crate::pack::Sink, drop_it: &str) -> String {
    use crate::pack::Sink;
    // The flag or flags to drop.
    let sink = match sink {
        Sink::OciArchive(_) => "--oci-archive",
        Sink::Rootfs(_) => "--no-build and -o",
        _ => {
            return format!(
            "--{name} needs a push target. Pass --push or set `push` in the config, or {drop_it}"
        )
        }
    };
    format!(
        "--{name} needs a push target, and {sink} on the command line takes the place of any `push` \
         in the config. Drop {sink}, and pass --push, or {drop_it}"
    )
}

// The `index` report: sign the pushed index if asked. A registry that names a manifest other than
// the one just pushed must not pass in silence, so that is a warning, as `pack` reports it too. With
// `--sign`, it is a refusal.
fn index_report(
    target: String,
    outcome: crate::registry::IndexOutcome,
    sign: bool,
) -> Result<crate::report::IndexReport> {
    let warnings = outcome.digest_ref.warning().into_iter().collect();
    let signed = if sign {
        // cosign signs a registry image by digest.
        let dref = outcome.digest_ref.for_signing()?;
        for line in tag_source_deprecations(&outcome.entries) {
            crate::stderr::line(format_args!("warning: {line}"));
        }
        crate::supplychain::cosign_sign(&dref)?;
        Some(dref)
    } else {
        None
    };
    Ok(crate::report::IndexReport {
        pushed: target,
        manifests: outcome
            .entries
            .into_iter()
            .map(|e| crate::report::IndexManifest {
                source: e.source,
                platform: e.platform,
                digest: e.digest,
            })
            .collect(),
        signed,
        warnings,
    })
}

// One deprecation line for each `index --sign` source named by a tag (TASK-309, TASK-323). The
// index lists the image that the tag named at that moment, by its own digest or in an index of
// one image, so the signature vouches for whatever image the tag pointed to, which may not be the one the signer pushed.
// A source by digest names the image itself. 3.0 refuses a tag source with --sign.
fn tag_source_deprecations(entries: &[crate::registry::IndexEntry]) -> Vec<String> {
    use crate::display::escape_for_display as shown;
    entries
        .iter()
        .filter(|e| {
            e.source
                .parse::<oci_client::Reference>()
                .map_or(true, |r| r.digest().is_none())
        })
        .map(|e| {
            let repo = e.source.parse::<oci_client::Reference>().map_or_else(
                |_| e.source.clone(),
                |r| format!("{}/{}", r.registry(), r.repository()),
            );
            format!(
                "index --sign source {} is a tag, which the registry resolved to {}. A tag \
                 can move, so the signature vouches for whatever image it named. A tag source \
                 with --sign is deprecated, and 3.0 will refuse it. Name the source by digest \
                 instead, such as {}@{}",
                shown(&e.source),
                shown(&e.named),
                shown(&repo),
                shown(&e.named),
            )
        })
        .collect()
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::registry::{IndexEntry, IndexOutcome, PushedDigest};
    use crate::report::TextReport;
    use clap::error::ErrorKind;
    use clap::CommandFactory;

    // TASK-482. No `--sysroot`, `/`, and a link to `/` are all the host; a real directory is
    // a sysroot at its canonical path.
    #[test]
    fn sysroot_dir_maps_slash_to_the_host() {
        assert!(sysroot_dir(None).unwrap().is_host());
        assert!(sysroot_dir(Some(PathBuf::from("/"))).unwrap().is_host());
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("slash");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert!(sysroot_dir(Some(link)).unwrap().is_host());
        let dir = tmp.path().join("root");
        std::fs::create_dir(&dir).unwrap();
        let root = sysroot_dir(Some(dir.clone())).unwrap();
        assert!(!root.is_host());
        assert_eq!(root.path(), std::fs::canonicalize(&dir).unwrap());
    }

    #[test]
    fn a_signed_index_warns_once_for_each_tag_source_and_names_its_digest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let entry = |source: &str| IndexEntry {
            source: source.into(),
            platform: "linux/amd64".into(),
            // The image in an index of its own, which the advice must not name (TASK-988).
            digest: format!("sha256:{}", "b".repeat(64)),
            named: digest.clone(),
        };
        let entries = [
            entry("ghcr.io/you/app:1.0-amd64"),
            entry(&format!("ghcr.io/you/app@{digest}")),
            entry("ghcr.io/you/app:1.0-arm64"),
        ];
        let lines = super::tag_source_deprecations(&entries);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("index --sign source ghcr.io/you/app:1.0-amd64 is a tag"));
        assert!(
            lines[0].contains(&format!("resolved to {digest}")),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].contains("deprecated, and 3.0 will refuse it"),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].ends_with(&format!("ghcr.io/you/app@{digest}")),
            "{}",
            lines[0]
        );
        assert!(lines[1].contains("1.0-arm64"), "{}", lines[1]);
        // Escaped, so a hostile source cannot forge a second line.
        let forged = super::tag_source_deprecations(&[entry("app:1\nwarning: forged")]);
        assert!(!forged[0].contains('\n'), "{}", forged[0]);
    }

    #[test]
    fn an_unsigned_index_reports_a_digest_mismatch_as_a_warning() {
        let outcome = |digest_ref| IndexOutcome {
            entries: Vec::new(),
            digest_ref,
        };
        let mismatch = || PushedDigest::Mismatch(anyhow::anyhow!("the registry reported X"));
        let report = index_report("r:1".into(), outcome(mismatch()), false).unwrap();
        assert_eq!(report.warnings, ["the registry reported X"]);
        assert!(report
            .to_text()
            .starts_with("warning: the registry reported X\n"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["warnings"][0], "the registry reported X");

        for quiet in [
            PushedDigest::Confirmed("r@sha256:x".into()),
            PushedDigest::Unreported("r@sha256:x".into()),
        ] {
            let report = index_report("r:1".into(), outcome(quiet), false).unwrap();
            assert_eq!(report.warnings, [] as [String; 0]);
        }
        // With --sign the mismatch is a refusal, before cosign is ever run.
        let err = index_report("r:1".into(), outcome(mismatch()), true).unwrap_err();
        assert!(format!("{err:#}").starts_with("cannot sign:"), "{err:#}");
    }

    #[test]
    fn a_config_boolean_is_traced_to_every_place_that_sets_it() {
        let cfg = Some(std::path::Path::new("s.toml"));
        let at = |set, profile| bool_set_in("smoke", cfg, profile, set);
        assert_eq!(
            at((true, false), None),
            "`smoke = true` is set in s.toml: remove it there"
        );
        // A profile ORs booleans, so it cannot be the fix for a base `smoke`.
        assert_eq!(
            at((true, false), Some("ci")),
            "`smoke = true` is set in s.toml, and a profile cannot turn it off: remove it there"
        );
        assert_eq!(
            at((false, true), Some("ci")),
            "`smoke = true` is set in s.toml [profile.ci]: remove it there"
        );
        assert_eq!(
            at((true, true), Some("ci")),
            "`smoke = true` is set in both s.toml and its [profile.ci]: remove it from both"
        );
        assert_eq!(
            bool_set_in("sign", None, None, (false, false)),
            "drop `sign`"
        );
    }

    #[test]
    fn the_place_a_failed_hook_names_cannot_forge_a_line() {
        // TASK-683. The first place set in the report is the one named.
        let evil = |field: &str| Some(format!("{field}\nerror: forged"));
        let mut report: crate::report::PackReport = crate::report::PackReport {
            tag: None,
            archive: None,
            pushed: evil("pushed"),
            staged_dir: evil("staged"),
            entrypoint: "/x".into(),
            interpreter: None,
            libc: None,
            sysroot: "/".into(),
            sysroot_image: None,
            size: crate::stager::SizeReport::default(),
            warnings: vec![],
            smoke_ok: None,
            smoke_start_unproven: false,
            sbom: None,
            scan: None,
            signed: None,
            docker_sbom: None,
            timings: crate::report::Timings::default(),
            packages: None,
            apk_packages: None,
            source: None,
        };
        let pushed = delivered(&report);
        report.pushed = None;
        report.archive = evil("archive");
        let archive = delivered(&report);
        report.archive = None;
        report.tag = evil("tag");
        let tag = delivered(&report);
        report.tag = None;
        let staged = delivered(&report);
        for (text, field) in [
            (pushed, "pushed"),
            (archive, "archive"),
            (tag, "tag"),
            (staged, "staged"),
        ] {
            let shown = format!("{field}\\nerror: forged");
            assert!(text.ends_with(&shown), "{field}: {text:?}");
        }
    }

    #[test]
    fn cli_definition_is_valid() {
        // Catches malformed clap attributes (arg conflicts, bad names) at test time.
        Cli::command().debug_assert();
    }

    #[test]
    fn graph_parses_binary_include_and_format() {
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "graph",
            "--include",
            "libz.so.1",
            "--format",
            "json",
            "/bin/ls",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Graph {
                binary,
                include,
                format,
                ..
            }) => {
                assert_eq!(binary, PathBuf::from("/bin/ls"));
                assert_eq!(include, vec!["libz.so.1".to_string()]);
                assert!(matches!(format, Format::Json));
            }
            other => panic!("expected Graph, got {other:?}"),
        }
    }

    #[test]
    fn diff_parses_dirs_and_exit_code() {
        let cli =
            Cli::try_parse_from(["scratchsmith", "diff", "--exit-code", "old", "new"]).unwrap();
        match cli.command {
            Some(Command::Diff {
                before,
                after,
                exit_code,
                ..
            }) => {
                assert_eq!(before, PathBuf::from("old"));
                assert_eq!(after, PathBuf::from("new"));
                assert!(exit_code);
            }
            other => panic!("expected Diff, got {other:?}"),
        }
    }

    #[test]
    fn unpack_parses_archive_and_output() {
        let cli = Cli::try_parse_from(["scratchsmith", "unpack", "img.tar", "out"]).unwrap();
        match cli.command {
            Some(Command::Unpack {
                archive,
                output,
                max_size,
                ..
            }) => {
                assert_eq!(archive, PathBuf::from("img.tar"));
                assert_eq!(output, PathBuf::from("out"));
                assert_eq!(max_size, crate::unpack::MAX_TOTAL_BYTES);
            }
            other => panic!("expected Unpack, got {other:?}"),
        }
    }

    #[test]
    fn only_a_line_breaking_value_changes_a_parse_error() {
        let shown = |args: &[&str]| {
            let mut err = Cli::try_parse_from(args).unwrap_err();
            let before = err.render().ansi().to_string();
            escape_parse_error(&mut err);
            (before, err.render().ansi().to_string())
        };
        // The tip shows the value two more times, and the styles around it stay.
        for (value, escaped) in [
            ("--a'\\b\"é", "--a'\\b\"é"),
            ("--a'\n\x1b[2Jb", r"--a\'\n\u{1b}[2Jb"),
        ] {
            let (before, after) = shown(&["scratchsmith", "pack", "x", value]);
            assert_eq!(before.matches(value).count(), 3, "{before:?}");
            assert_eq!(after, before.replace(value, escaped));
        }
        for args in [
            &["pack", "x", "--packages", "it's"][..],
            &["pakc"],
            &["index"],
        ] {
            let (before, after) = shown(&[&["scratchsmith"], args].concat());
            assert_eq!(after, before);
        }
    }

    // Each shape of parse error that shows a typed value, with a hostile value and an honest one. The
    // characters that break a line must be the same in both: clap's own newlines and styles.
    #[test]
    fn no_shape_of_parse_error_shows_a_line_breaking_character() {
        use std::os::unix::ffi::OsStringExt;
        const HOSTILE: &str = "q\nerror: forged\r\x1b[2J\u{9b}\u{2028}\u{202e}";
        let render = |args: &[&[u8]], value: &str| {
            let args = args.iter().map(|arg| {
                let at = arg.iter().position(|b| *b == b'@');
                let mut bytes = arg[..at.unwrap_or(arg.len())].to_vec();
                if at.is_some() {
                    bytes.extend(value.as_bytes());
                }
                std::ffi::OsString::from_vec(bytes)
            });
            let mut err = Cli::try_parse_from(args).unwrap_err();
            escape_parse_error(&mut err);
            let text = err.render();
            let colored = text.ansi().to_string();
            [text.to_string(), colored]
        };
        let breaks = |text: &str| -> String {
            let breaks = text.chars().filter(|c| crate::display::breaks_a_line(*c));
            breaks.collect()
        };
        let honest = HOSTILE.replace(crate::display::breaks_a_line, "");
        let shapes: [&[&[u8]]; 13] = [
            &[b"@"],
            &[b"help", b"@"],
            &[b"diff", b"a", b"b", b"@"],
            &[b"pack", b"x", b"--@"],
            &[b"pack", b"x", b"--\xff@"],
            &[b"pack", b"x", b"--strip=@"],
            &[b"pack", b"x", b"--packages", b"@"],
            &[b"pack", b"x", b"--nss", b"files,@"],
            &[b"pack", b"x", b"--label", b"@"],
            &[b"pack", b"x", b"--env", b"@"],
            &[b"unpack", b"a", b"b", b"--platform", b"@"],
            &[b"unpack", b"a", b"b", b"--max-size", b"@"],
            &[b"pack", b"x", b"--format=@"],
        ];
        for shape in shapes {
            let args = [&[&b"scratchsmith"[..]], shape].concat();
            let name = String::from_utf8_lossy(&shape.concat()).into_owned();
            for (hostile, plain) in render(&args, HOSTILE).iter().zip(render(&args, &honest)) {
                assert!(
                    hostile.contains(r"q\nerror: forged\r"),
                    "{name}: {hostile:?}"
                );
                assert_eq!(breaks(hostile), breaks(&plain), "{name}: {hostile:?}");
            }
        }
    }

    #[test]
    fn no_build_requires_output() {
        // -n without -o is a usage error (clap `requires`).
        let err = Cli::try_parse_from(["scratchsmith", "pack", "-n", "/bin/ls"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn sign_and_push_untagged_parse_without_push() {
        // A config `push` is a target too, which clap cannot see, so the refusal of a pack with
        // no target comes after the config merge, not from clap.
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "pack",
            "--sign",
            "--push-untagged",
            "/bin/ls",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Pack(pack)) if matches!(*pack, PackArgs {
                sign: true,
                push_untagged: true,
                push: None,
                ..
            })
        ));
    }

    #[test]
    fn smoke_conflicts_with_no_build() {
        let err = Cli::try_parse_from([
            "scratchsmith",
            "pack",
            "-n",
            "-o",
            "out",
            "--smoke",
            "/bin/ls",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn missing_subcommand_is_an_error() {
        // A subcommand is required, so clap renders help and reports failure.
        let err = Cli::try_parse_from(["scratchsmith"]).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn unknown_subcommand_is_an_error() {
        let err = Cli::try_parse_from(["scratchsmith", "bogus"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn pack_without_binary_or_config_errors_at_dispatch() {
        // binary is now optional at parse (config may supply it); `pack_target` enforces
        // the requirement with a clear message.
        let cli = Cli::try_parse_from(["scratchsmith", "pack"]).unwrap();
        let err = dispatch(cli).unwrap_err();
        assert!(err.to_string().contains("no binary to pack"));
    }

    #[test]
    fn version_flag_short_circuits_parsing() {
        let err = Cli::try_parse_from(["scratchsmith", "--version"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayVersion);
    }

    #[test]
    fn help_flag_short_circuits_parsing() {
        let err = Cli::try_parse_from(["scratchsmith", "--help"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
    }

    #[test]
    fn lint_runs_on_a_real_binary() {
        // /bin/sh is a real dynamic ELF everywhere the tests run.
        let cli = Cli::try_parse_from(["scratchsmith", "lint", "/bin/sh"]).unwrap();
        assert!(dispatch(cli).is_ok());
    }

    #[test]
    fn index_parses_target_sources_and_sign() {
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "index",
            "ghcr.io/you/app:1.0",
            "ghcr.io/you/app:1.0-amd64",
            "ghcr.io/you/app:1.0-arm64",
            "--sign",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Index {
                target,
                sources,
                sign,
                ..
            }) => {
                assert_eq!(target, "ghcr.io/you/app:1.0");
                assert_eq!(
                    sources,
                    ["ghcr.io/you/app:1.0-amd64", "ghcr.io/you/app:1.0-arm64"]
                );
                assert!(sign);
            }
            other => panic!("expected Index, got {other:?}"),
        }
    }

    #[test]
    fn index_requires_at_least_one_source() {
        // Only a target, no sources: the single positional fills `target`, leaving the
        // required variadic `sources` empty -> a clap usage error.
        let err =
            Cli::try_parse_from(["scratchsmith", "index", "ghcr.io/you/app:1.0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn completions_flag_parses_without_a_subcommand() {
        let cli = Cli::try_parse_from(["scratchsmith", "--completions", "zsh"]).unwrap();
        assert_eq!(cli.completions, Some(Shell::Zsh));
        assert!(cli.command.is_none());
    }

    #[test]
    fn completions_with_a_subcommand_is_an_error() {
        // Fail loud instead of silently dropping the subcommand. This also keeps
        // the dispatch completions branch tested without spraying a script onto
        // the test's stdout (generation itself is covered by the buffer test).
        let cli = Cli::try_parse_from(["scratchsmith", "--completions", "fish", "doctor"]).unwrap();
        let err = dispatch(cli).unwrap_err();
        assert!(err
            .to_string()
            .contains("cannot be combined with a subcommand"));
        assert!(is_usage(&err), "{err}");
    }

    #[test]
    fn dispatch_without_a_command_is_an_error() {
        // argv cannot reach this (clap prints help first), but `dispatch` must not panic on it.
        let cli = Cli {
            completions: None,
            verbose: false,
            command: None,
        };
        let err = dispatch(cli).unwrap_err();
        assert!(err.to_string().starts_with("no command given"), "{err}");
        assert!(is_usage(&err), "{err}");
    }

    #[test]
    fn completions_emit_a_script_for_each_supported_shell() {
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut buf = Vec::new();
            write_completions(shell, &mut buf);
            let script = String::from_utf8(buf).unwrap();
            assert!(
                script.contains("scratchsmith"),
                "{shell:?} completion script missing the binary name"
            );
        }
    }
}
