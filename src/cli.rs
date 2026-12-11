//! Command-line surface and dispatch.

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::generate;
use std::path::{Path, PathBuf};

/// A refusal of the command line itself (a flag pair, a missing argument, a bad value) that
/// clap cannot see, because it needs the config or the other flags. `main` exits 2 for it, the
/// same code as a clap parse error, so a script can tell "called wrong" from "the pack failed".
#[derive(Debug)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

/// What a pack packs: a file, or a program to build first.
enum Target {
    Path(PathBuf),
    /// The spec, and whether to build with cgo on.
    Fetch(crate::fetch::SourceSpec, bool),
}

// Pick the pack target. A path on the command line wins over the config, and so does a source;
// with neither, the config's `binary` or `[fetch]`, which cannot both be set. One positional
// is always a path, so `pack go` still packs a file named `go`.
fn pack_target(
    binary: Option<PathBuf>,
    source: Option<String>,
    cgo: bool,
    file_binary: Option<PathBuf>,
    file_fetch: Option<crate::config::Fetch>,
    config: Option<&Path>,
    profile: Option<&str>,
) -> Result<Target> {
    // Where a config value came from: the file, and the profile layered over it.
    let at = || {
        let at = config.map(|c| c.display().to_string()).unwrap_or_default();
        match profile {
            Some(name) => format!("{at} with [profile.{name}]"),
            None => at,
        }
    };
    if let (Some(path), Some(_)) = (&file_binary, &file_fetch) {
        let at = at();
        bail!(UsageError(format!(
            "{at} sets both `binary` ({}) and `[fetch]`, so it names two things to pack. Keep \
             one of them",
            path.display()
        )));
    }
    match (binary, source) {
        (Some(word), Some(spec)) => {
            let ecosystem = word.to_str().and_then(crate::fetch::Ecosystem::from_word);
            let Some(crate::fetch::Ecosystem::Go) = ecosystem else {
                bail!(UsageError(format!(
                    "{:?} is not an ecosystem to build from: the one ecosystem is `go`. To pack \
                     a file, pass only its path",
                    word.display().to_string()
                )));
            };
            let spec = crate::fetch::parse_source_spec(&spec).map_err(UsageError)?;
            Ok(Target::Fetch(spec, cgo))
        }
        (Some(path), None) if cgo => Err(cgo_without_source(&path)),
        (Some(path), None) => {
            if path == Path::new("go") && !path.exists() {
                bail!(
                    "no file named go to pack. To build and pack a Go program, pass a source \
                     after it: pack go <package>@<version>"
                );
            }
            Ok(Target::Path(path))
        }
        (None, Some(_)) => unreachable!("clap fills the first positional first"),
        (None, None) => match (file_binary, file_fetch) {
            (Some(path), _) if cgo => Err(cgo_without_source(&path)),
            (Some(path), _) => Ok(Target::Path(path)),
            (None, Some(fetch)) => match fetch.ecosystem {
                crate::fetch::Ecosystem::Go => {
                    let spec = crate::fetch::parse_source_spec(&fetch.source).map_err(|e| {
                        // The user typed no `pack go`, so the message doesn't say it.
                        let e = match e.strip_prefix("pack go: ") {
                            Some(rest) => rest.to_string(),
                            None => match e.strip_prefix("pack go ") {
                                Some(rest) => format!("the source {rest}"),
                                None => e,
                            },
                        };
                        UsageError(format!("`[fetch] source` in {}: {e}", at()))
                    })?;
                    Ok(Target::Fetch(spec, cgo || fetch.cgo))
                }
            },
            (None, None) => bail!(UsageError(
                "no binary to pack: pass one on the command line, or set `binary` or `[fetch]` in \
                 --config"
                    .into()
            )),
        },
    }
}

fn cgo_without_source(path: &Path) -> anyhow::Error {
    UsageError(format!(
        "--cgo builds a Go program with cgo on, and {:?} is a file to pack, not a source. Drop \
         --cgo, or build from the module: pack go <package>@<version> --cgo",
        path.display()
    ))
    .into()
}

// `--sysroot DIR`, canonical, so a library path read under it starts with exactly this
// prefix. `/` is the host root and the default, so it reads as unset.
fn sysroot_dir(dir: Option<PathBuf>) -> Result<Option<PathBuf>> {
    let Some(dir) = dir else {
        return Ok(None);
    };
    let real = std::fs::canonicalize(&dir)
        .ok()
        .filter(|real| real.is_dir())
        .ok_or_else(|| {
            UsageError(format!(
                "--sysroot {} is not a directory",
                crate::resolver::printable(&dir)
            ))
        })?;
    Ok((real != Path::new("/")).then_some(real))
}

/// Mark an error from a value check as a usage error. The text, cause chain included, is kept.
pub fn usage(err: anyhow::Error) -> anyhow::Error {
    UsageError(format!("{err:#}")).into()
}

/// Whether `err`, or any cause in its chain, is a usage error.
pub fn is_usage(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<UsageError>())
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
/// supported rather than clap_complete's wider (untested) set.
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
    /// Print each library-resolution and staging decision on stderr (pack and graph).
    #[arg(long, global = true)]
    pub verbose: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
// Pack carries many flags, dwarfing Lint/Doctor. This enum is parsed once at startup,
// so the size difference is irrelevant; boxing it would only add noise.
#[allow(clippy::large_enum_variant)]
// non_exhaustive: the library API is not a stable contract (COMPATIBILITY.md), and new
// subcommands land in minor releases — marking it so keeps that a non-breaking library change.
#[non_exhaustive]
pub enum Command {
    /// Pack a dynamic ELF binary, or a Go program built from its module, into a minimal
    /// scratch image.
    Pack {
        /// Path to the binary to pack (or set `binary` in --config). With SOURCE after it, the
        /// ecosystem to build SOURCE with instead: `go`.
        binary: Option<PathBuf>,
        /// A program to build and pack, after the ecosystem word: for `go`, a Go package and an
        /// exact version, `<package>@<version>`. Needs `go`. To build the `[fetch]` source in
        /// --config instead, pass no positional.
        #[arg(value_name = "SOURCE")]
        source: Option<String>,
        /// Read defaults from a scratchsmith.toml; CLI flags override it. Its `[hooks]` commands
        /// run on this host: pass only a file you trust.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Apply a named `[profile.<name>]` from the config (layered over its base). Needs --config.
        #[arg(long, value_name = "NAME", requires = "config")]
        profile: Option<String>,
        /// After loading, run the image once and fail if the binary can't start. Needs the
        /// default load sink, not --no-build, --oci-archive or --push.
        #[arg(long, conflicts_with = "no_build")]
        smoke: bool,
        /// Stage the rootfs only; build no image. Requires --output.
        #[arg(short = 'n', long, requires = "output")]
        no_build: bool,
        /// Directory to stage into (with --no-build).
        #[arg(short = 'o', long, value_name = "DIR", requires = "no_build")]
        output: Option<PathBuf>,
        /// Write a daemonless OCI-archive tarball instead of loading into the container engine.
        #[arg(long, value_name = "FILE", conflicts_with = "no_build")]
        oci_archive: Option<PathBuf>,
        /// Push the image straight to a registry reference, daemonless (uses your docker login).
        #[arg(long, value_name = "REF", conflicts_with_all = ["no_build", "oci_archive"])]
        push: Option<String>,
        /// Sign the pushed image with cosign (keyless) and attest the SBOM, if one was
        /// generated. Requires a push target, --push or `push` in the config (cosign signs a
        /// registry image by digest).
        // No clap `requires = "push"`: a config `push` is a target too, and clap cannot see it.
        // The sink check after the config merge refuses a pack with no target.
        #[arg(long)]
        sign: bool,
        /// Push the image by its digest only, creating or moving no image tag. The push
        /// reference then names just the repository, with no tag. Requires a push target,
        /// --push or `push` in the config. With --sign, cosign still stores its signature under
        /// a `sha256-<hex>` tag.
        #[arg(long = "push-untagged")]
        push_untagged: bool,
        /// Image entrypoint (defaults to the packed binary's path).
        #[arg(long, value_name = "PATH")]
        entrypoint: Option<String>,
        /// Default argument for the entrypoint; repeatable. Flag-like values are
        /// allowed, so `--cmd --version` passes `--version` through.
        #[arg(long = "cmd", value_name = "ARG", allow_hyphen_values = true)]
        cmd: Vec<String>,
        /// Environment entry `KEY=VALUE`; repeatable.
        #[arg(long = "env", value_name = "KEY=VALUE", value_parser = crate::image::env_pair)]
        env: Vec<String>,
        /// Working directory inside the image.
        #[arg(long, value_name = "DIR")]
        workdir: Option<String>,
        /// Image user `UID[:GID]` (defaults to a non-root user). Root warns. An empty or
        /// whitespace-only uid is deprecated, and 3.0 refuses it.
        #[arg(long, value_name = "USER")]
        user: Option<String>,
        /// Container engine for the default load + `--smoke` run (docker/podman/nerdctl;
        /// default docker). Ignored by `--oci-archive`/`--push`, which are daemonless.
        #[arg(long, value_enum, value_name = "RUNTIME")]
        runtime: Option<crate::image::Runtime>,
        /// OCI image label `KEY=VALUE`; repeatable.
        #[arg(long = "label", value_name = "KEY=VALUE", value_parser = crate::image::label_pair)]
        label: Vec<String>,
        /// HEALTHCHECK command; repeatable, exec form (must be runnable in the scratch
        /// image, e.g. the packed binary). Flag-like values pass through.
        #[arg(long = "healthcheck", value_name = "CMD", allow_hyphen_values = true)]
        healthcheck: Vec<String>,
        /// Strip symbols from the binary and libraries (strip --strip-unneeded; for another
        /// architecture, the target's binutils strip or llvm-strip).
        #[arg(long)]
        strip: bool,
        /// Compress the packed binary with UPX (it self-decompresses at runtime). Not with
        /// --scan-fail-on for a Go program. With --sbom or --scan it is deprecated, and 3.0
        /// refuses it.
        #[arg(long)]
        upx: bool,
        /// Fail the pack if the staged image (payload, NSS files, extras, added files, locales
        /// and package records) exceeds this size, e.g. `12MB` or `512KiB`.
        #[arg(long = "max-size", value_name = "SIZE")]
        max_size: Option<String>,
        /// Generate an SBOM of the packed rootfs (requires syft).
        #[arg(long)]
        sbom: bool,
        /// SBOM output path (with --sbom; defaults to sbom.json).
        #[arg(long = "sbom-file", value_name = "FILE")]
        sbom_file: Option<PathBuf>,
        /// SBOM format (with --sbom; defaults to cyclonedx-json).
        #[arg(long = "sbom-format", value_enum)]
        sbom_format: Option<crate::supplychain::SbomFormat>,
        /// Vulnerability-scan the packed rootfs with grype (the files, even with --sbom).
        #[arg(long)]
        scan: bool,
        /// Fail the pack if grype finds a vuln at or above this severity (implies --scan).
        #[arg(long = "scan-fail-on", value_enum, value_name = "SEVERITY")]
        scan_fail_on: Option<crate::supplychain::Severity>,
        /// Add the TLS CA bundle (/etc/ssl/certs/ca-certificates.crt, linked from
        /// /etc/ssl/cert.pem).
        #[arg(long = "ca-certs")]
        ca_certs: bool,
        /// Add the resolved local timezone (/etc/localtime).
        #[arg(long)]
        tz: bool,
        /// Add a minimal init (tini) as pid 1 wrapping the entrypoint.
        #[arg(long)]
        init: bool,
        /// Add an empty, world-writable /tmp (mode 1777, owned by root); an existing one is kept.
        #[arg(long)]
        tmp: bool,
        /// Copy a host file into the image: `SRC:DST`, or `SRC` to keep its own absolute
        /// path. Regular files only, unless --symlinks keeps a symlink as a link; repeatable.
        #[arg(long = "add-file", value_name = "SRC[:DST]")]
        add_file: Vec<String>,
        /// Copy a host ELF into the image with the shared libraries it needs, resolved as for
        /// the packed binary: `SRC:DST`, or `SRC` to keep its own absolute path. Repeatable.
        #[arg(long = "add-binary", value_name = "SRC[:DST]")]
        add_binary: Vec<String>,
        /// Stage a compiled glibc locale at /usr/lib/locale, e.g. en_US.UTF-8; repeatable.
        /// Set the locale to use with --env LANG=...
        #[arg(long = "locale", value_name = "NAME")]
        locale: Vec<String>,
        /// What a symlink you name becomes in the image (the packed binary's own path, and
        /// each --add-file source). Default: copy-all, which copies the target's content.
        #[arg(long = "symlinks", value_name = "MODE")]
        symlinks: Option<crate::stager::SymlinkMode>,
        /// Force-stage an extra library (soname or path), e.g. a dlopen'd plugin;
        /// repeatable.
        #[arg(long = "include", value_name = "LIB")]
        include: Vec<String>,
        /// Read the libraries, the loader and the NSS modules under this root directory instead
        /// of `/`, e.g. a pinned glibc root, or an arm64 root to pack an arm64 binary on an amd64
        /// host (or the other way round). A file under it sits in the image without the prefix.
        /// Not with --cgo.
        #[arg(long = "sysroot", value_name = "DIR")]
        sysroot: Option<PathBuf>,
        /// Name-service (NSS) modules to stage for glibc lookups (comma-separated:
        /// files, dns; or none). Fewer modules trim CVE surface. Default: files,dns.
        #[arg(
            long = "nss",
            value_enum,
            value_delimiter = ',',
            value_name = "MODULES"
        )]
        nss: Vec<crate::stager::NssModule>,
        /// Where to record the distribution packages that own the bundled files
        /// (comma-separated: report, sbom, image; or none). Default: report,sbom. With the
        /// text report, the default skips report. sbom runs only with --sbom or --scan.
        #[arg(
            long = "packages",
            value_enum,
            value_delimiter = ',',
            value_name = "OUTPUTS"
        )]
        packages: Vec<crate::packages::PackagesOutput>,
        /// Fail the pack if this library ships. Resolved libraries, the loader, NSS modules
        /// and --add-binary libraries are all in scope. Matches any soname or file name the
        /// library has in the image; repeatable.
        #[arg(long = "deny", value_name = "SONAME")]
        deny: Vec<String>,
        /// Fail the pack if this library does NOT ship (same scope as --deny); repeatable.
        #[arg(long = "require", value_name = "SONAME")]
        require: Vec<String>,
        /// Pack again each time the binary changes, until interrupted. For the default load
        /// and --oci-archive only. Not with a program built from a source, or with `[hooks]`.
        #[arg(long, conflicts_with_all = ["push", "no_build"])]
        watch: bool,
        /// Build the Go program with cgo on (pack go or `[fetch]` only; not with --sysroot).
        /// Needs the C compiler Go uses, and gives a dynamic binary linked against this host's
        /// libc, packed with its libraries. The module's C code can copy any file you can read
        /// into the image: use it only for code you trust.
        #[arg(long)]
        cgo: bool,
        /// Skip the `[hooks]` commands of the config file for this pack.
        #[arg(long)]
        no_hooks: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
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
        /// repeatable — e.g. a `dlopen`'d plugin.
        #[arg(long = "include", value_name = "LIB")]
        include: Vec<String>,
        /// Read the libraries and the loader under this root directory instead
        /// of `/`, e.g. a pinned glibc root, or a root of another architecture.
        #[arg(long = "sysroot", value_name = "DIR")]
        sysroot: Option<PathBuf>,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Compare two staged rootfs directories: files added, removed, changed, mode changes,
    /// empty directories, size delta.
    Diff {
        /// The baseline rootfs directory (e.g. a previous `pack --no-build --output`).
        before: PathBuf,
        /// The new rootfs directory to compare against the baseline.
        after: PathBuf,
        /// Exit non-zero if the two directories differ (a CI drift gate).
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
        /// there are several.
        #[arg(long, value_name = "OS/ARCH[/VARIANT]")]
        platform: Option<crate::platform::Platform>,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Check the keyless cosign signature on a registry image, and with --sbom its SBOM
    /// attestation, against the signer identity and issuer you expect (needs cosign).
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
        /// A pattern the signer identity must match. It must start with `^`, since cosign
        /// matches a pattern anywhere in the identity.
        #[arg(long = "certificate-identity-regexp", value_name = "REGEX")]
        certificate_identity_regexp: Option<String>,
        /// The OIDC issuer the certificate must name, e.g.
        /// `https://token.actions.githubusercontent.com`.
        #[arg(long = "certificate-oidc-issuer", value_name = "URL")]
        certificate_oidc_issuer: String,
        /// Also check the SBOM attestation that `pack --push --sign --sbom` attaches.
        #[arg(long)]
        sbom: bool,
        /// The SBOM attestation format to check (with --sbom; defaults to cyclonedx-json).
        #[arg(long = "sbom-format", value_enum, requires = "sbom")]
        sbom_format: Option<crate::supplychain::SbomFormat>,
        /// Report format.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
}

/// Parse process arguments and run the chosen subcommand.
///
/// Clap handles `--help`/`--version` by printing and exiting before dispatch.
pub fn run() -> Result<()> {
    dispatch(Cli::parse())
}

/// Run an already parsed command line. `main` parses first, so clap's own exit, for `--help`
/// or a parse error, happens before the output is routed through a filter it would bypass.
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

// Split from `run` so tests drive dispatch directly on a parsed `Cli`, without
// touching argv or spawning a process.
fn dispatch(cli: Cli) -> Result<()> {
    crate::verbose::set(cli.verbose);
    if let Some(shell) = cli.completions {
        // Fail loud rather than silently dropping a subcommand passed alongside.
        if cli.command.is_some() {
            bail!(UsageError(
                "--completions cannot be combined with a subcommand".into()
            ));
        }
        write_completions(shell, &mut std::io::stdout());
        return Ok(());
    }
    // `arg_required_else_help` prints help for an empty invocation before we get
    // here; any remaining `None` means flags were given without a subcommand.
    let Some(command) = cli.command else {
        bail!(UsageError(
            "no command given; run with --help to see available commands".into()
        ));
    };
    match command {
        Command::Pack {
            binary,
            source,
            config,
            profile,
            smoke,
            no_build,
            output,
            oci_archive,
            push,
            sign,
            push_untagged,
            entrypoint,
            cmd,
            env,
            workdir,
            user,
            runtime,
            label,
            healthcheck,
            strip,
            upx,
            max_size,
            sbom,
            sbom_file,
            sbom_format,
            scan,
            scan_fail_on,
            ca_certs,
            tz,
            init,
            tmp,
            add_file,
            add_binary,
            locale,
            symlinks,
            include,
            sysroot,
            nss,
            packages,
            deny,
            require,
            watch,
            cgo,
            no_hooks,
            format,
        } => {
            // Load the config file (if any), apply a selected profile, then let CLI flags win.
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
                        format!("{} [profile.{name}]", path.display())
                    }
                    (Some(path), _) => path.display().to_string(),
                    (None, _) => "the command line".to_string(),
                }
            };
            // Where an explicit `nss` or `locale` value is set, before any default, for the
            // musl refusals: the command line, the selected profile, or the base.
            let set_in = |cli_set: bool, pick: fn(&crate::config::Config) -> bool| {
                if cli_set {
                    return Some("the command line".to_string());
                }
                let path = config.as_ref()?;
                match &profile {
                    Some(name) if file.profile.get(name).is_some_and(pick) => {
                        Some(format!("{} [profile.{name}]", path.display()))
                    }
                    _ if pick(&file) => Some(path.display().to_string()),
                    _ => None,
                }
            };
            let nss_set_in = set_in(!nss.is_empty(), |c| !c.nss.is_empty());
            let locale_set_in = set_in(!locale.is_empty(), |c| !c.locale.is_empty());
            let label_from = list_from(&label, |c| &c.label);
            let env_from = list_from(&env, |c| &c.env);
            // Where `smoke` and `sign` are set, for the refusals below: in the base, in the
            // selected profile, or in both.
            let bool_set = |pick: fn(&crate::config::Config) -> bool| {
                let in_profile = profile.as_ref().and_then(|n| file.profile.get(n));
                (pick(&file), in_profile.is_some_and(pick))
            };
            let smoke_set = bool_set(|c| c.smoke);
            let sign_set = bool_set(|c| c.sign);
            // Where `sbom-file` and `sbom-format` are set, for the warning below. A selected
            // profile's value wins over the base's, so the profile is named when it sets one.
            let key_in = |pick: fn(&crate::config::Config) -> bool| {
                let path = config.as_ref()?;
                match &profile {
                    Some(name) if file.profile.get(name).is_some_and(pick) => {
                        Some(format!("{} [profile.{name}]", path.display()))
                    }
                    _ if pick(&file) => Some(path.display().to_string()),
                    _ => None,
                }
            };
            let sbom_file_in = key_in(|c| c.sbom_file.is_some());
            let sbom_format_in = key_in(|c| c.sbom_format.is_some());
            let file = match &profile {
                Some(name) => file.select_profile(name).map_err(usage)?,
                None => file,
            };
            // Every key by name and no `..`, so a key added to `Config` fails to compile here
            // until this pack reads it, rather than parse and do nothing.
            let crate::config::Config {
                binary: file_binary,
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
                nss: file_nss,
                packages: file_packages,
                deny: file_deny,
                require: file_require,
                sign: file_sign,
                push_untagged: file_push_untagged,
                push: file_push,
                max_size: file_max_size,
                runtime: file_runtime,
                fetch: file_fetch,
                hooks: file_hooks,
                // Already applied: select_profile layered the chosen profile over the base.
                profile: _,
            } = file;
            let target = pack_target(
                binary,
                source,
                cgo,
                file_binary,
                file_fetch,
                config.as_deref(),
                profile.as_deref(),
            )?;
            if matches!(target, Target::Fetch(_, true))
                && (sysroot.is_some() || file_sysroot.is_some())
            {
                bail!(UsageError(
                    "--cgo (or `cgo = true` in [fetch]) links the program against this host's \
                     libc, and --sysroot (or the `sysroot` key) would stage another root's \
                     libraries beside it. Drop the sysroot, or pack a program built against \
                     that root by its path"
                        .into()
                ));
            }
            let hooks_from = config
                .as_deref()
                .map_or("the config".into(), |p| p.display().to_string());
            let hooks_from = match &profile {
                Some(name) => format!("{hooks_from} with [profile.{name}]"),
                None => hooks_from,
            };
            let hooks =
                crate::hooks::Plan::new(file_hooks, no_hooks, &hooks_from).map_err(UsageError)?;
            if !hooks.is_empty() {
                // A hook after the build could change the program after its source was
                // checked, and the report, labels and SBOM would still name that source.
                if matches!(target, Target::Fetch(..)) {
                    bail!(UsageError(
                        "[hooks] cannot run with a program built from a source yet: a hook \
                         could change the program after scratchsmith checked where it came \
                         from. Pass --no-hooks, or set `enabled = false` in [hooks]"
                            .into()
                    ));
                }
                // A pre-pack hook that rebuilds the binary would set off the watch again.
                if watch {
                    bail!(UsageError(
                        "[hooks] cannot run with --watch: a hook that writes the binary would \
                         start the next pack, and the next. Pass --no-hooks, or set \
                         `enabled = false` in [hooks]"
                            .into()
                    ));
                }
            }
            if watch && matches!(target, Target::Fetch(..)) {
                bail!(UsageError(
                    "--watch packs again each time the binary file changes, and a program built \
                     from a source has no file to watch. Drop --watch, or pack the built binary \
                     by its path"
                        .into()
                ));
            }

            // An SBOM path or format with no --sbom is dropped. Say so in the report rather than
            // refuse: a refusal would tighten validation, and a config can set them once for
            // packs that pass --sbom only some of the time.
            let mut notes = Vec::new();
            if !(sbom || file_sbom) {
                for (cli_set, file_in, flag, key) in [
                    (
                        sbom_file.is_some(),
                        sbom_file_in,
                        "--sbom-file",
                        "sbom-file",
                    ),
                    (
                        sbom_format.is_some(),
                        sbom_format_in,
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
            }

            let mut opts = crate::pack::PackOptions {
                smoke: smoke || file_smoke,
                strip: strip || file_strip, // either source enabling an option is enough
                upx: upx || file_upx,
                sbom: (sbom || file_sbom).then(|| crate::supplychain::SbomRequest {
                    path: sbom_file
                        .or(file_sbom_file)
                        .unwrap_or_else(|| PathBuf::from("sbom.json")),
                    format: sbom_format
                        .or(file_sbom_format)
                        .unwrap_or(crate::supplychain::SbomFormat::CyclonedxJson),
                }),
                scan: {
                    let fail_on = scan_fail_on.or(file_scan_fail_on);
                    (scan || file_scan || fail_on.is_some())
                        .then_some(crate::supplychain::ScanRequest { fail_on })
                },
                extras: crate::stager::RuntimeExtras {
                    ca_certs: ca_certs || file_ca_certs,
                    tz: tz || file_tz,
                    init: init || file_init,
                    tmp: tmp || file_tmp,
                },
                add_files: if add_file.is_empty() {
                    file_add_file
                } else {
                    add_file
                }
                .iter()
                .map(|spec| crate::stager::AddFile::parse(spec).map_err(usage))
                .collect::<Result<Vec<_>>>()?,
                add_binaries: if add_binary.is_empty() {
                    file_add_binary
                } else {
                    add_binary
                }
                .iter()
                .map(|spec| crate::stager::AddFile::parse_as(spec, "--add-binary").map_err(usage))
                .collect::<Result<Vec<_>>>()?,
                locales: if locale.is_empty() {
                    file_locale
                } else {
                    locale
                },
                symlinks: symlinks.or(file_symlinks).unwrap_or_default(),
                includes: if include.is_empty() {
                    file_include
                } else {
                    include
                },
                nss: crate::stager::NssSelection::from_modules(if nss.is_empty() {
                    &file_nss
                } else {
                    &nss
                })
                .map_err(usage)?,
                sysroot: sysroot_dir(sysroot.or(file_sysroot))?,
                deny: if deny.is_empty() { file_deny } else { deny },
                require: if require.is_empty() {
                    file_require
                } else {
                    require
                },
                image: crate::image::ImageConfig {
                    entrypoint: entrypoint
                        .or(file_entrypoint)
                        .map(|e| vec![e])
                        .unwrap_or_default(),
                    cmd: if cmd.is_empty() { file_cmd } else { cmd },
                    env: if env.is_empty() { file_env } else { env },
                    workdir: workdir.or(file_workdir),
                    user: user.or(file_user),
                    labels: if label.is_empty() { file_label } else { label },
                    healthcheck: if healthcheck.is_empty() {
                        file_healthcheck
                    } else {
                        healthcheck
                    },
                },
                sign: sign || file_sign,
                push_untagged: push_untagged || file_push_untagged,
                max_size: max_size
                    .or(file_max_size)
                    .map(|s| crate::report::parse_size(&s).map_err(usage))
                    .transpose()?,
                runtime: runtime.or(file_runtime).unwrap_or_default(),
                notes,
                nss_set_in,
                locale_set_in,
                packages: {
                    let selection =
                        crate::packages::PackagesSelection::from_outputs(if packages.is_empty() {
                            &file_packages
                        } else {
                            &packages
                        })
                        .map_err(usage)?;
                    match format {
                        Format::Text => selection.for_text_report(),
                        Format::Json => selection,
                    }
                },
                // Set after the build below, once every refusal has run.
                source: None,
            };

            // Refuse here, not in a sink path: the effective config is complete and every sink
            // is still ahead. clap checked the flags, so this catches the config-file keys.
            crate::image::require_pairs(&opts.image, &label_from, &env_from).map_err(usage)?;
            // TASK-401 (F301, decision-084): `pack go` builds a Go program, so its gate on a
            // UPX-compressed program is refused before the build. A path is read in the pack.
            if opts.upx
                && opts.scan.as_ref().is_some_and(|s| s.fail_on.is_some())
                && matches!(target, Target::Fetch(..))
            {
                bail!(UsageError(crate::pack::GO_UPX_SCAN_GATE.into()));
            }
            // A name check needs no file, so it comes before the build and the hooks too. A
            // name from the config file is named by its key and file, not by the flag.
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
                    "{what}: {dup} is given more than once; give each locale only once"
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
                    dup.dst
                        .components()
                        .collect::<std::path::PathBuf>()
                        .display()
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
                    dup.dst
                        .components()
                        .collect::<std::path::PathBuf>()
                        .display()
                )));
            }

            // An explicit CLI delivery sink always wins; `push` from the config/profile is only
            // the default when no CLI sink flag was given — otherwise a `[profile.ci]` `push`
            // would silently override `--oci-archive`/`--no-build` and turn a local pack into a
            // registry publish.
            let sink = if let Some(reference) = push {
                crate::pack::Sink::Push(reference)
            } else if let Some(archive) = oci_archive {
                crate::pack::Sink::OciArchive(archive)
            } else if no_build {
                // clap guarantees output is present when no_build is set.
                crate::pack::Sink::Rootfs(output.expect("--no-build requires --output"))
            } else if let Some(reference) = file_push {
                crate::pack::Sink::Push(reference)
            } else {
                crate::pack::Sink::DockerLoad
            };
            // Parse the push reference now: the sink parses it again, but only after staging
            // the whole rootfs, and a typo should not cost a full pack to find.
            if let crate::pack::Sink::Push(reference) = &sink {
                reference
                    .parse::<oci_client::Reference>()
                    .with_context(|| format!("invalid image reference {reference:?}"))
                    .map_err(usage)?;
                if opts.push_untagged {
                    crate::registry::untagged_reference(reference).map_err(usage)?;
                }
            }
            // Every sink and --watch rule, before any staging. clap catches the flag pairs it
            // can; what reaches here came from the config, so two refusals name where it is set.
            if let Some(conflict) = sink.conflict(&opts, watch, matches!(format, Format::Json)) {
                use crate::pack::{Conflict, Sink};
                bail!(UsageError(match conflict {
                    // A profile cannot turn a base `smoke` off, so the advice says where it is.
                    Conflict::SmokeNoBuild => format!(
                        "--smoke needs a built image, so it isn't supported with --no-build. {}, \
                         or drop --no-build and -o",
                        bool_set_in("smoke", config.as_deref(), profile.as_deref(), smoke_set)
                    ),
                    // A CLI sink beats a config `push`, so setting one there would not help. The
                    // second part is what to drop: -o needs --no-build.
                    Conflict::SignWithoutPush => {
                        let set_in = if sign_set == (false, false) {
                            "drop --sign".to_string()
                        } else {
                            let in_file = bool_set_in(
                                "sign",
                                config.as_deref(),
                                profile.as_deref(),
                                sign_set,
                            );
                            if sign {
                                format!("drop --sign, and {in_file}")
                            } else {
                                in_file
                            }
                        };
                        match &sink {
                            Sink::OciArchive(_) => {
                                cli_sink_sign("--oci-archive", "--oci-archive", &set_in)
                            }
                            Sink::Rootfs(_) => {
                                cli_sink_sign("--no-build", "--no-build and -o", &set_in)
                            }
                            _ => format!("{conflict}: {set_in}"),
                        }
                    }
                    // As for --sign: a CLI sink beats a config `push`, so that advice is only
                    // for the Docker sink. The last part names where the flag is set.
                    Conflict::UntaggedWithoutPush => {
                        let drop_it = match (push_untagged, file_push_untagged) {
                            (true, true) => {
                                "drop --push-untagged and remove `push-untagged = true`"
                            }
                            (true, false) => "drop --push-untagged",
                            _ => "remove `push-untagged = true`",
                        };
                        match &sink {
                            Sink::OciArchive(_) => cli_sink_untagged("--oci-archive", drop_it),
                            Sink::Rootfs(_) => cli_sink_untagged("--no-build and -o", drop_it),
                            _ => format!(
                                "--push-untagged needs a push target. Pass --push or set `push` \
                                 in the config, or {drop_it}"
                            ),
                        }
                    }
                    other => other.to_string(),
                }));
            }
            // Build last, after every flag and config refusal: a build can take minutes. The
            // checks that read the binary or the --sysroot root come after it.
            let (binary, _fetched) = match target {
                Target::Path(path) => (path, None),
                Target::Fetch(spec, cgo) => {
                    let fetched = crate::fetch::fetch_go(&spec, cgo)?;
                    fetched.apply(&mut opts);
                    (fetched.binary.clone(), Some(fetched))
                }
            };
            // After every flag and config refusal, so such a pack runs nothing. The checks
            // that read the binary come after it, because the hook may write the binary.
            hooks.run(crate::hooks::Stage::PrePack, &binary, None)?;
            let pack_once = || -> Result<()> {
                let report = crate::pack::pack(&binary, &opts, sink.clone())?;
                // The report prints first, so a failed post-pack hook still leaves CI the
                // digest of what was delivered.
                match format {
                    Format::Text => println!("{}", report.to_text()),
                    Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                }
                if hooks.has(crate::hooks::Stage::PostPack) {
                    let post_pack = || -> Result<()> {
                        let mut file = tempfile::NamedTempFile::new()
                            .context("creating the report file for the post-pack hook")?;
                        serde_json::to_writer_pretty(&mut file, &report)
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
        Command::Doctor => crate::doctor::run(),
        Command::Lint {
            binary,
            fail_on,
            format,
        } => crate::lint::run(&binary, &fail_on, format),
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
            match format {
                Format::Text => println!("{}", report.to_text()),
                Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            Ok(())
        }
        Command::Verify {
            image,
            certificate_identity,
            certificate_identity_regexp,
            certificate_oidc_issuer,
            sbom,
            sbom_format,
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
                sbom: sbom.then(|| sbom_format.unwrap_or(SbomFormat::CyclonedxJson)),
            };
            let report = crate::verify::run(&request)?;
            match format {
                Format::Text => println!("{}", report.to_text()),
                Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            Ok(())
        }
        Command::Graph {
            binary,
            include,
            sysroot,
            format,
        } => {
            let root = sysroot_dir(sysroot)?;
            let report = crate::graph::build(&binary, &include, root.as_deref())?;
            match format {
                Format::Text => println!("{}", report.to_text()),
                Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            // Print the graph first, then fail loudly on any unresolved dependency so a
            // text-mode CI gate does not pass on a binary that could not be packed.
            crate::graph::check_complete(&report)
        }
        Command::Diff {
            before,
            after,
            exit_code,
            format,
        } => {
            let report = crate::diff::build(&before, &after)?;
            match format {
                Format::Text => println!("{}", report.to_text()),
                Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            // With --exit-code, drift is a failure so CI can gate on it (like `git diff`).
            if exit_code && report.has_changes() {
                bail!("rootfs directories differ");
            }
            Ok(())
        }
        Command::Unpack {
            archive,
            output,
            platform,
            format,
        } => {
            let report = crate::unpack::run_for(&archive, &output, platform.as_ref())?;
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            // stderr, so the JSON on stdout stays parseable. The path is archive text.
            for path in &report.stripped_setid {
                eprintln!(
                    "warning: cleared the setuid/setgid bit on {}",
                    crate::unpack::shown_archive_text(path)
                );
            }
            match format {
                Format::Text => println!("{}", report.to_text()),
                Format::Json => println!("{}", serde_json::to_string_pretty(&report)?),
            }
            Ok(())
        }
    }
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
    let Some(path) = config.map(|p| p.display().to_string()) else {
        return format!("drop `{key}`");
    };
    match (set, profile) {
        ((true, true), Some(name)) => {
            format!("`{key} = true` is set in both {path} and its [profile.{name}]: remove it from both")
        }
        ((false, true), Some(name)) => {
            format!("`{key} = true` is set in {path} [profile.{name}]: remove it there")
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
            .map(|r| format!("the image was pushed as {r}")),
        report
            .archive
            .as_ref()
            .map(|a| format!("the image was written to {a}")),
        report
            .tag
            .as_ref()
            .map(|t| format!("the image was loaded as {t}")),
        // --no-build builds no image.
        report
            .staged_dir
            .as_ref()
            .map(|d| format!("the rootfs was staged in {d}")),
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

// The --push-untagged form of `cli_sink_sign`. `sink` is the flag or flags to drop.
fn cli_sink_untagged(sink: &str, drop_it: &str) -> String {
    format!(
        "--push-untagged needs a push target, and {sink} on the command line takes the place of \
         any `push` in the config. Drop {sink}, and pass --push, or {drop_it}"
    )
}

// The `index` report: sign the pushed index if asked, else carry a digest mismatch as a
// warning. Nothing reads the digest without `--sign`, but a registry that names a manifest other
// than the one just pushed must not pass in silence, as `pack` reports it too.
fn index_report(
    target: String,
    outcome: crate::registry::IndexOutcome,
    sign: bool,
) -> Result<crate::report::IndexReport> {
    let mut warnings = Vec::new();
    let signed = if sign {
        // cosign signs a registry image by digest; the push must have returned one.
        let dref = outcome.digest_ref.for_signing()?;
        for line in tag_source_deprecations(&outcome.entries) {
            eprintln!("warning: {line}");
        }
        crate::supplychain::cosign_sign(&dref)?;
        Some(dref)
    } else {
        if let crate::registry::PushedDigest::Mismatch(e) = &outcome.digest_ref {
            warnings.push(format!("{e:#}"));
        }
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
// index lists the digest the registry served for the tag at that moment, so the signature
// vouches for whatever image the tag pointed to, which may not be the one the signer pushed.
// A source by digest names the image itself. 3.0 refuses a tag source with --sign.
fn tag_source_deprecations(entries: &[crate::registry::IndexEntry]) -> Vec<String> {
    use crate::resolver::escape_for_display as shown;
    entries
        .iter()
        .filter(|e| {
            e.source
                .parse::<oci_client::Reference>()
                .map_or(true, |r| r.digest().is_none())
        })
        .map(|e| {
            let repo = e
                .source
                .parse::<oci_client::Reference>()
                .map(|r| format!("{}/{}", r.registry(), r.repository()))
                .unwrap_or_else(|_| e.source.clone());
            format!(
                "index --sign source {} is a tag, which the registry resolved to {}. A tag \
                 can move, so the signature vouches for whatever image it named. A tag source \
                 with --sign is deprecated, and 3.0 will refuse it. Name the source by digest \
                 instead, such as {}@{}",
                shown(&e.source),
                shown(&e.digest),
                shown(&repo),
                shown(&e.digest),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_signed_index_warns_once_for_each_tag_source_and_names_its_digest() {
        use crate::registry::IndexEntry;
        let digest = format!("sha256:{}", "a".repeat(64));
        let entry = |source: &str| IndexEntry {
            source: source.into(),
            platform: "linux/amd64".into(),
            digest: digest.clone(),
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
        use crate::registry::{IndexOutcome, PushedDigest};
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
            assert!(report.warnings.is_empty());
        }
        // With --sign the mismatch is a refusal, before cosign is ever run.
        let err = index_report("r:1".into(), outcome(mismatch()), true).unwrap_err();
        assert!(format!("{err:#}").starts_with("cannot sign:"), "{err:#}");
    }

    use super::*;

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
    use clap::error::ErrorKind;
    use clap::CommandFactory;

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
                archive, output, ..
            }) => {
                assert_eq!(archive, PathBuf::from("img.tar"));
                assert_eq!(output, PathBuf::from("out"));
            }
            other => panic!("expected Unpack, got {other:?}"),
        }
    }

    #[test]
    fn pack_parses_deny_and_require() {
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "pack",
            "--deny",
            "libssl.so.3",
            "--require",
            "libc.so.6",
            "/bin/ls",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Pack { deny, require, .. }) => {
                assert_eq!(deny, vec!["libssl.so.3".to_string()]);
                assert_eq!(require, vec!["libc.so.6".to_string()]);
            }
            other => panic!("expected Pack, got {other:?}"),
        }
    }

    #[test]
    fn pack_parses_binary_path_and_smoke_flag() {
        let cli = Cli::try_parse_from(["scratchsmith", "pack", "--smoke", "/bin/ls"]).unwrap();
        match cli.command {
            Some(Command::Pack { binary, smoke, .. }) => {
                assert_eq!(binary, Some(PathBuf::from("/bin/ls")));
                assert!(smoke);
            }
            other => panic!("expected Pack, got {other:?}"),
        }
    }

    #[test]
    fn pack_parses_no_build_with_output() {
        let cli =
            Cli::try_parse_from(["scratchsmith", "pack", "-n", "-o", "out", "/bin/ls"]).unwrap();
        match cli.command {
            Some(Command::Pack {
                no_build, output, ..
            }) => {
                assert!(no_build);
                assert_eq!(output, Some(PathBuf::from("out")));
            }
            other => panic!("expected Pack, got {other:?}"),
        }
    }

    #[test]
    fn no_build_requires_output() {
        // -n without -o is a usage error (clap `requires`).
        let err = Cli::try_parse_from(["scratchsmith", "pack", "-n", "/bin/ls"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn pack_parses_scan_flags() {
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "pack",
            "--scan",
            "--scan-fail-on",
            "high",
            "/bin/ls",
        ])
        .unwrap();
        // `matches!` (not a match arm) so there is no unreachable panic branch to leave uncovered.
        assert!(matches!(
            cli.command,
            Some(Command::Pack {
                scan: true,
                scan_fail_on: Some(crate::supplychain::Severity::High),
                ..
            })
        ));
    }

    #[test]
    fn pack_parses_runtime() {
        let cli = Cli::try_parse_from(["scratchsmith", "pack", "--runtime", "podman", "/bin/ls"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Pack {
                runtime: Some(crate::image::Runtime::Podman),
                ..
            })
        ));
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
            Some(Command::Pack {
                sign: true,
                push_untagged: true,
                push: None,
                ..
            })
        ));
    }

    #[test]
    fn sign_with_push_parses() {
        let cli = Cli::try_parse_from([
            "scratchsmith",
            "pack",
            "--push",
            "ghcr.io/you/app:latest",
            "--sign",
            "/bin/ls",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Pack { sign, push, .. }) => {
                assert!(sign);
                assert_eq!(push, Some("ghcr.io/you/app:latest".into()));
            }
            other => panic!("expected Pack, got {other:?}"),
        }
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
    fn lint_parses_binary_path() {
        let cli = Cli::try_parse_from(["scratchsmith", "lint", "/bin/ls"]).unwrap();
        match cli.command {
            Some(Command::Lint { binary, .. }) => assert_eq!(binary, PathBuf::from("/bin/ls")),
            other => panic!("expected Lint, got {other:?}"),
        }
    }

    #[test]
    fn doctor_parses_with_no_args() {
        let cli = Cli::try_parse_from(["scratchsmith", "doctor"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Doctor)));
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
        // binary is now optional at parse (config may supply it); the requirement is
        // enforced at dispatch with a clear message.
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
    fn help_lists_all_subcommands() {
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("pack"), "help missing pack: {help}");
        assert!(help.contains("lint"), "help missing lint: {help}");
        assert!(help.contains("doctor"), "help missing doctor: {help}");
        assert!(help.contains("index"), "help missing index: {help}");
    }

    #[test]
    fn lint_runs_on_a_real_binary() {
        // /bin/sh is a real dynamic ELF everywhere the tests run.
        let cli = Cli::try_parse_from(["scratchsmith", "lint", "/bin/sh"]).unwrap();
        assert!(dispatch(cli).is_ok());
    }

    #[test]
    fn doctor_runs_and_succeeds() {
        let cli = Cli::try_parse_from(["scratchsmith", "doctor"]).unwrap();
        assert!(dispatch(cli).is_ok(), "doctor always exits 0");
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
    fn a_marked_error_keeps_its_text_and_a_plain_one_is_not_usage() {
        let plain = anyhow::anyhow!("inner").context("outer");
        assert!(!is_usage(&plain));
        let marked = usage(plain);
        assert!(is_usage(&marked));
        assert_eq!(format!("{marked:#}"), "outer: inner");
        // A context added on top must not hide the mark.
        assert!(is_usage(&marked.context("more")));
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
