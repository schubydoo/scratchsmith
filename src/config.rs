//! Load `scratchsmith.toml`, optionally select a `[profile.<name>]`, and merge with CLI
//! flags (flags win).

use crate::supplychain::{SbomFormat, Severity};
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A pack configuration read from `scratchsmith.toml`. Every field is optional so a config
/// can set just what it needs; a selected profile layers over the base, and the CLI overrides
/// whatever it also specifies. Covers every *packing* flag — the delivery sinks
/// `--oci-archive` and `-n -o`, the display-only `--format`, `--watch` and `--no-hooks` stay
/// CLI-only.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)] // an unknown key is a typo, not a silent no-op
#[allow(clippy::struct_excessive_bools)] // each bool is a scratchsmith.toml key, so contract
pub struct Config {
    /// The binary to pack, if not given on the command line.
    pub binary: Option<PathBuf>,
    /// Image entrypoint override.
    pub entrypoint: Option<String>,
    /// Default arguments (`Cmd`).
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Environment entries `KEY=VALUE`.
    #[serde(default)]
    pub env: Vec<String>,
    /// Working directory.
    pub workdir: Option<String>,
    /// Image user `UID[:GID]`.
    pub user: Option<String>,
    /// OCI image labels (`KEY=VALUE`).
    #[serde(default)]
    pub label: Vec<String>,
    /// HEALTHCHECK command in exec form, e.g. `["/app", "--health"]`.
    #[serde(default)]
    pub healthcheck: Vec<String>,
    /// Strip symbols during pack.
    #[serde(default)]
    pub strip: bool,
    /// Compress the packed binary with UPX.
    #[serde(default)]
    pub upx: bool,
    /// Smoke-run the image after building.
    #[serde(default)]
    pub smoke: bool,
    /// Generate an SBOM of the packed rootfs.
    #[serde(default)]
    pub sbom: bool,
    /// SBOM output path (defaults to `sbom.json` when unset).
    #[serde(rename = "sbom-file")]
    pub sbom_file: Option<PathBuf>,
    /// SBOM format (`cyclonedx-json` or `spdx-json`).
    #[serde(rename = "sbom-format")]
    pub sbom_format: Option<SbomFormat>,
    /// Vulnerability-scan the packed rootfs with grype.
    #[serde(default)]
    pub scan: bool,
    /// Fail the pack when grype finds a vuln at or above this severity (implies `scan`).
    #[serde(rename = "scan-fail-on")]
    pub scan_fail_on: Option<Severity>,
    /// Add the TLS CA bundle (`/etc/ssl/certs/ca-certificates.crt`, with links from the paths
    /// where the TLS clients of other distributions look). Read from the first of these that
    /// exists:
    /// `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
    /// `/etc/ssl/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`.
    #[serde(default, rename = "ca-certs")]
    pub ca_certs: bool,
    /// Add the resolved local timezone (`/etc/localtime`).
    #[serde(default)]
    pub tz: bool,
    /// Add a minimal init (`tini`) as pid 1.
    #[serde(default)]
    pub init: bool,
    /// Add an empty, world-writable `/tmp` (mode 1777).
    #[serde(default)]
    pub tmp: bool,
    /// Host files to copy into the image, each `SRC:DST` or bare `SRC` (`--add-file`).
    #[serde(default, rename = "add-file")]
    pub add_file: Vec<String>,
    /// Host ELF files to copy in with their libraries, each `SRC:DST` or `SRC` (`--add-binary`).
    #[serde(default, rename = "add-binary")]
    pub add_binary: Vec<String>,
    /// Compiled glibc locales to stage under `/usr/lib/locale` (`--locale`).
    #[serde(default)]
    pub locale: Vec<String>,
    /// What a symlink you name becomes in the image (`--symlinks`): `copy-all` (default),
    /// `preserve`, `copy-unsafe`, or `skip-unsafe`.
    pub symlinks: Option<crate::stager::SymlinkMode>,
    /// Force-stage extra libraries (sonames or paths), e.g. dlopen'd plugins.
    #[serde(default)]
    pub include: Vec<String>,
    /// Read the libraries under this root directory instead of `/` (`--sysroot`).
    pub sysroot: Option<PathBuf>,
    /// Read the libraries from the root of this image, named with a digest, instead of `/`
    /// (`--sysroot-image`). Not with `sysroot`.
    #[serde(rename = "sysroot-image")]
    pub sysroot_image: Option<String>,
    /// Name-service (NSS) modules to stage (`files`, `dns`, or `none`); empty = files + dns.
    #[serde(default)]
    pub nss: Vec<crate::stager::NssModule>,
    /// Where the owning-package data goes (`report`, `sbom`, `image`, or `none`); empty =
    /// report,sbom.
    #[serde(default)]
    pub packages: Vec<crate::packages::PackagesOutput>,
    /// With `sysroot` or `sysroot-image`, let the tools that read the root's package database write only in their
    /// private copy of it (`--packages-confine`): `off` (default), `auto`, or `on`.
    #[serde(rename = "packages-confine")]
    pub packages_confine: Option<crate::packages::PackagesConfine>,
    /// Fail the pack if any of these libraries (by soname) is staged (`--deny`).
    #[serde(default)]
    pub deny: Vec<String>,
    /// Fail the pack if any of these libraries (by soname) is absent (`--require`).
    #[serde(default)]
    pub require: Vec<String>,
    /// Sign the pushed image with cosign (needs a push target).
    #[serde(default)]
    pub sign: bool,
    /// Attach a signed record of the source to the pushed image (`--provenance`; needs `sign`, a push
    /// target and a program from a source).
    #[serde(default)]
    pub provenance: bool,
    /// Push by digest only, with no tag (`--push-untagged`; needs a push target).
    #[serde(default, rename = "push-untagged")]
    pub push_untagged: bool,
    /// Also push the SBOM in the form that Docker Hub and docker scout read (`--push-docker-sbom`;
    /// needs a push target and `sbom`).
    #[serde(default, rename = "push-docker-sbom")]
    pub push_docker_sbom: bool,
    /// Push target registry reference.
    pub push: Option<String>,
    /// Fail the pack if the packed image (staged rootfs) exceeds this size, e.g. `"12MB"`.
    #[serde(rename = "max-size")]
    pub max_size: Option<String>,
    /// Container engine for the default load + smoke-run: `docker` (default), `podman`, or
    /// `nerdctl`. Ignored by the daemonless sinks.
    pub runtime: Option<crate::image::Runtime>,
    /// A program to fetch and pack instead of `binary` (`pack <ecosystem> <source>`).
    pub fetch: Option<Fetch>,
    /// Commands to run before and after the pack (`[hooks]`).
    #[serde(default)]
    pub hooks: Hooks,
    /// Named profiles — `[profile.<name>]` sections that layer over the base config. A profile
    /// reuses this type, so every key works in both places, and `Config::load` rejects a nested
    /// profile table (`reject_nested_profiles`) that this shape would otherwise accept.
    #[serde(default)]
    pub profile: HashMap<String, Config>,
}

/// The `[fetch]` table: the program to fetch, given as on the command line,
/// `pack <ecosystem> <source>`. Those two keys are required, so the table says what it packs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Fetch {
    /// `go` or `github`.
    pub ecosystem: crate::fetch::Ecosystem,
    /// The source spec, such as `github.com/owner/repo/cmd/tool@v1.2.3` for `go` and
    /// `owner/repo@v1.2.3` for `github`.
    pub source: String,
    /// The platform to build for, `linux/amd64` or `linux/arm64` (`--platform`). Default: this
    /// host's. `go` only. A string, so that a wrong value is a usage error and not a broken file.
    pub platform: Option<String>,
    /// Build with cgo on (`--cgo`). `go` only.
    #[serde(default)]
    pub cgo: bool,
    /// Confine the build with Landlock, with or without `cgo` (`--cgo-confine`). `go` only.
    #[serde(default, rename = "cgo-confine")]
    pub cgo_confine: bool,
    /// Folders that the confined build can read too (`--cgo-confine-read`; needs `cgo-confine`).
    /// `go` only.
    #[serde(default, rename = "cgo-confine-read")]
    pub cgo_confine_read: Vec<PathBuf>,
    /// The release file to download (`--asset`). `github` only.
    pub asset: Option<String>,
    /// The program's path in the release file, when that is an archive (`--asset-member`).
    /// `github` only.
    #[serde(rename = "asset-member")]
    pub asset_member: Option<String>,
    /// The SHA-256 of the release file (`--sha256`). `github` only.
    pub sha256: Option<String>,
    /// The exact identity of the release file's signer (`--asset-certificate-identity`).
    /// `github` only.
    #[serde(rename = "asset-certificate-identity")]
    pub asset_certificate_identity: Option<String>,
    /// A pattern for that identity (`--asset-certificate-identity-regexp`). `github` only.
    #[serde(rename = "asset-certificate-identity-regexp")]
    pub asset_certificate_identity_regexp: Option<String>,
    /// The issuer of the signer's certificate (`--asset-certificate-oidc-issuer`). `github` only.
    #[serde(rename = "asset-certificate-oidc-issuer")]
    pub asset_certificate_oidc_issuer: Option<String>,
    /// The GitHub repository whose workflow run made the signature in `asset-bundle`
    /// (`--asset-certificate-github-workflow-repository`). `github` only.
    #[serde(rename = "asset-certificate-github-workflow-repository")]
    pub asset_certificate_github_workflow_repository: Option<String>,
    /// The release file that holds the signature (`--asset-bundle`). `github` only.
    #[serde(rename = "asset-bundle")]
    pub asset_bundle: Option<String>,
    /// Check GitHub's attestation of the release file instead (`--asset-attestation`). `github` only.
    #[serde(default, rename = "asset-attestation")]
    pub asset_attestation: bool,
}

/// The `[hooks]` table: the user's own commands, each an argv run with no shell.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hooks {
    /// Run in order before the pack reads the binary.
    #[serde(default)]
    pub pre_pack: Vec<Vec<String>>,
    /// Run in order after the image is delivered, when the pack succeeded.
    #[serde(default)]
    pub post_pack: Vec<Vec<String>>,
    /// The time limit for each command, in seconds (default 600).
    pub timeout_secs: Option<u64>,
    /// `false` turns the hooks off, so a profile can turn off the base's.
    pub enabled: Option<bool>,
}

// toml's own text for `err`: a position and a quoted line of the file, then the message. It has
// several lines on purpose, so only the file's own text is escaped, and an honest error prints as
// toml wrote it. A tab in the quoted line, and the CR of a CRLF file at its end, are honest.
fn parse_error(err: &toml::de::Error) -> String {
    use crate::display::{breaks_a_line, escape_for_display, escape_if_line_breaking};
    let text = err.to_string();
    // A text that does not end with the message is escaped as the quoted line is.
    let (quote, message) = text
        .strip_suffix('\n')
        .and_then(|text| text.strip_suffix(err.message()))
        .map_or((text.as_str(), String::new()), |quote| {
            (
                quote,
                format!("{}\n", escape_if_line_breaking(err.message())),
            )
        });
    let mut shown = String::new();
    let mut chars = quote.chars().peekable();
    while let Some(c) = chars.next() {
        let honest = matches!(c, '\n' | '\t') || (c == '\r' && chars.peek() == Some(&'\n'));
        if breaks_a_line(c) && !honest {
            shown.push_str(&escape_for_display(c.encode_utf8(&mut [0; 4])));
        } else {
            shown.push(c);
        }
    }
    shown + &message
}

impl Config {
    /// Read and parse a config file. A missing file or a syntax error is a clear
    /// error, never a panic.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, is not TOML with only known keys and valid values, or
    /// nests profiles.
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", crate::display::printable(path)))?;
        let cfg: Config = toml::from_str(&text)
            .map_err(|e| anyhow!(parse_error(&e)))
            .with_context(|| format!("parsing config {}", crate::display::printable(path)))?;
        cfg.reject_nested_profiles(path)?;
        Ok(cfg)
    }

    /// `[profile.a.profile.b]` parses, because a profile has the same shape as the base config,
    /// but no `--profile` value can reach it. Reject it rather than drop its keys silently.
    fn reject_nested_profiles(&self, path: &Path) -> Result<()> {
        use crate::display::escape_if_line_breaking as shown;
        // Every nested table at any depth, by full path, with its inner name.
        fn walk<'a>(cfg: &'a Config, prefix: &str, out: &mut Vec<(String, &'a str)>) {
            let mut names: Vec<&String> = cfg.profile.keys().collect();
            names.sort();
            for name in names {
                let path = format!("{prefix}.profile.{}", shown(name));
                let table = &cfg.profile[name];
                // A table with no keys of its own that only parents a deeper one is implicit
                // (the user wrote the deeper header), so it gets no advice of its own.
                let implicit = !table.profile.is_empty()
                    && (Config {
                        profile: HashMap::new(),
                        ..table.clone()
                    }) == Config::default();
                if !implicit {
                    out.push((path.clone(), name.as_str()));
                }
                walk(table, &path, out);
            }
        }
        let mut tops: Vec<&String> = self.profile.keys().collect();
        tops.sort();
        let mut nested: Vec<(String, &str)> = Vec::new();
        for top in tops {
            walk(
                &self.profile[top],
                &format!("profile.{}", shown(top)),
                &mut nested,
            );
        }
        if nested.is_empty() {
            return Ok(());
        }
        // Name every nested table, so one edit fixes the whole file.
        let fix = |inner: &str| {
            let shared = nested.iter().filter(|(_, i)| *i == inner).count() > 1;
            let merge = self.profile.contains_key(inner);
            let inner = shown(inner);
            if merge {
                format!("merge its keys into the existing [profile.{inner}]")
            } else if shared {
                format!(
                    "merge their keys into one top-level [profile.{inner}], \
                     because other nested tables share that name"
                )
            } else {
                format!(
                    "move it to a top-level [profile.{inner}] table \
                     and repeat the keys it relied on"
                )
            }
        };
        let found: Vec<String> = nested.iter().map(|(p, _)| format!("[{p}]")).collect();
        if let [(_, inner)] = nested.as_slice() {
            let advice = fix(inner);
            let advice = advice[..1].to_uppercase() + &advice[1..];
            bail!(
                "{}: {} is not allowed: profiles cannot nest. {advice}",
                crate::display::printable(path),
                found[0]
            )
        }
        let fixes: Vec<String> = nested
            .iter()
            .map(|(p, i)| format!("[{p}]: {}", fix(i)))
            .collect();
        bail!(
            "{}: {} are not allowed: profiles cannot nest. Fix each one: {}",
            crate::display::printable(path),
            found.join(", "),
            fixes.join("; ")
        )
    }

    /// Layer the named profile over this base config and return the result. Unknown name is a
    /// clear error. Profiles *augment*: booleans OR, `Option`s prefer the profile, non-empty
    /// vectors replace — the same "flags win" semantics the CLI uses over the file, so a
    /// profile adds to the base but cannot unset a base boolean.
    ///
    /// # Errors
    ///
    /// Fails when the config has no profile `name`.
    pub fn select_profile(self, name: &str) -> Result<Config> {
        let Some(profile) = self.profile.get(name).cloned() else {
            use crate::display::escape_if_line_breaking as shown;
            let mut names: Vec<&String> = self.profile.keys().collect();
            names.sort();
            bail!(
                "unknown --profile '{}'; defined profiles: {}",
                shown(name),
                if names.is_empty() {
                    "(none)".to_string()
                } else {
                    names
                        .iter()
                        .map(|s| shown(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        };
        Ok(self.layer(profile))
    }

    // Layer `over` on top of `self` (over wins where it sets a value).
    fn layer(self, over: Config) -> Config {
        Config {
            binary: over.binary.or(self.binary),
            entrypoint: over.entrypoint.or(self.entrypoint),
            cmd: over.cmd.or_base(self.cmd),
            env: over.env.or_base(self.env),
            workdir: over.workdir.or(self.workdir),
            user: over.user.or(self.user),
            label: over.label.or_base(self.label),
            healthcheck: over.healthcheck.or_base(self.healthcheck),
            strip: self.strip || over.strip,
            upx: self.upx || over.upx,
            smoke: self.smoke || over.smoke,
            sbom: self.sbom || over.sbom,
            sbom_file: over.sbom_file.or(self.sbom_file),
            sbom_format: over.sbom_format.or(self.sbom_format),
            scan: self.scan || over.scan,
            scan_fail_on: over.scan_fail_on.or(self.scan_fail_on),
            ca_certs: self.ca_certs || over.ca_certs,
            tz: self.tz || over.tz,
            init: self.init || over.init,
            tmp: self.tmp || over.tmp,
            add_file: over.add_file.or_base(self.add_file),
            add_binary: over.add_binary.or_base(self.add_binary),
            locale: over.locale.or_base(self.locale),
            symlinks: over.symlinks.or(self.symlinks),
            include: over.include.or_base(self.include),
            sysroot: over.sysroot.or(self.sysroot),
            sysroot_image: over.sysroot_image.or(self.sysroot_image),
            nss: over.nss.or_base(self.nss),
            packages: over.packages.or_base(self.packages),
            packages_confine: over.packages_confine.or(self.packages_confine),
            deny: over.deny.or_base(self.deny),
            require: over.require.or_base(self.require),
            sign: self.sign || over.sign,
            provenance: self.provenance || over.provenance,
            push_untagged: self.push_untagged || over.push_untagged,
            push_docker_sbom: self.push_docker_sbom || over.push_docker_sbom,
            push: over.push.or(self.push),
            max_size: over.max_size.or(self.max_size),
            runtime: over.runtime.or(self.runtime),
            // A profile's table replaces the base's whole, since its keys go together.
            fetch: over.fetch.or(self.fetch),
            // Each key on its own, as for the top-level keys. An empty list keeps the base's,
            // so `enabled = false` is how a profile turns the base's hooks off.
            hooks: Hooks {
                pre_pack: over.hooks.pre_pack.or_base(self.hooks.pre_pack),
                post_pack: over.hooks.post_pack.or_base(self.hooks.post_pack),
                timeout_secs: over.hooks.timeout_secs.or(self.hooks.timeout_secs),
                enabled: over.hooks.enabled.or(self.hooks.enabled),
            },
            profile: HashMap::new(), // the effective config no longer carries nested profiles
        }
    }
}

/// The list rule for a profile over the base and a CLI flag over the file: a non-empty list
/// replaces the base list whole, and an empty one keeps it. A method on the overriding list, so
/// a call reads `over.or_base(base)`, as `Option::or` does.
pub(crate) trait OrBase {
    fn or_base(self, base: Self) -> Self;
}

impl<T> OrBase for Vec<T> {
    fn or_base(self, base: Self) -> Self {
        if self.is_empty() {
            base
        } else {
            self
        }
    }
}

#[cfg(test)]
// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping, and the lib build without cfg(test) still checks production code.
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn parses_a_full_config() {
        let cfg: Config = toml::from_str(
            r#"
            binary = "/usr/bin/tool"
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
            init = true
            tmp = true
            add-file = ["./app.conf:/etc/app.conf", "/etc/motd"]
            add-binary = ["/usr/bin/bash:/bin/bash"]
            locale = ["en_US.UTF-8"]
            symlinks = "preserve"
            include = ["libfoo.so"]
            sysroot = "/srv/glibc-root"
            nss = ["files", "dns"]
            packages = ["report", "sbom", "image"]
            packages-confine = "auto"
            deny = ["libssl.so.3"]
            require = ["libc.so.6"]
            sign = true
            provenance = true
            push-untagged = true
            push-docker-sbom = true
            push = "ghcr.io/me/tool:latest"
            max-size = "12MB"
            runtime = "podman"
        "#,
        )
        .unwrap();
        assert_eq!(cfg.binary, Some(PathBuf::from("/usr/bin/tool")));
        assert_eq!(cfg.cmd, vec!["--serve".to_string()]);
        assert!(cfg.strip && cfg.upx && cfg.smoke && cfg.sbom && cfg.sign && cfg.scan);
        assert!(cfg.push_untagged && cfg.push_docker_sbom && cfg.provenance);
        assert_eq!(cfg.sbom_file, Some(PathBuf::from("out.json")));
        assert_eq!(cfg.sbom_format, Some(SbomFormat::SpdxJson));
        assert_eq!(cfg.scan_fail_on, Some(Severity::High));
        assert!(cfg.ca_certs && cfg.tz && cfg.init && cfg.tmp);
        assert_eq!(cfg.packages.len(), 3);
        assert_eq!(
            cfg.packages_confine,
            Some(crate::packages::PackagesConfine::Auto)
        );
        assert_eq!(
            cfg.add_file,
            vec![
                "./app.conf:/etc/app.conf".to_string(),
                "/etc/motd".to_string()
            ]
        );
        assert_eq!(cfg.add_binary, vec!["/usr/bin/bash:/bin/bash".to_string()]);
        assert_eq!(cfg.locale, vec!["en_US.UTF-8".to_string()]);
        assert_eq!(cfg.symlinks, Some(crate::stager::SymlinkMode::Preserve));
        assert_eq!(cfg.include, vec!["libfoo.so".to_string()]);
        assert_eq!(cfg.sysroot, Some(PathBuf::from("/srv/glibc-root")));
        assert_eq!(
            cfg.nss,
            vec![
                crate::stager::NssModule::Files,
                crate::stager::NssModule::Dns
            ]
        );
        assert_eq!(cfg.deny, vec!["libssl.so.3".to_string()]);
        assert_eq!(cfg.require, vec!["libc.so.6".to_string()]);
        assert_eq!(cfg.push.as_deref(), Some("ghcr.io/me/tool:latest"));
        assert_eq!(cfg.max_size.as_deref(), Some("12MB"));
        assert_eq!(cfg.runtime, Some(crate::image::Runtime::Podman));
        assert_eq!(cfg.label, vec!["role=api".to_string()]);
        assert_eq!(
            cfg.healthcheck,
            vec!["/usr/bin/tool".to_string(), "--health".to_string()]
        );
    }

    #[test]
    fn empty_config_is_all_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = toml::from_str::<Config>("bogus_key = 1").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown field"), "got: {msg}");
        assert!(msg.contains("bogus_key"), "got: {msg}");
    }

    #[test]
    fn only_a_line_breaking_character_changes_a_parse_error() {
        let error = |text: &str| toml::from_str::<Config>(text).unwrap_err();
        for honest in [
            "\tbogus\t= \"it's\" # \\ é",
            "strip = true\r\nbogus = 1\r\n",
            "\"it's \\\"q\\\"\" = 1",
            "strip = \"\"\"a\nb\"\"\"",
            "x = [1,",
            "[fetch]\nsource = \"x\"",
        ] {
            let err = error(honest);
            assert_eq!(parse_error(&err), err.to_string(), "{honest:?}");
        }
        // A key is decoded in the message, and raw in the quoted line.
        let text = parse_error(&error("\"a\\nb\" = 1 # it's\u{202e}"));
        assert!(
            text.starts_with(
                "TOML parse error at line 1, column 1\n  |\n\
                 1 | \"a\\nb\" = 1 # it's\\u{202e}\n  | ^^^^^^\n\
                 unknown field `a\\nb`, expected one of `binary`"
            ),
            "{text:?}"
        );
        assert!(text.ends_with("`profile`\n"), "{text:?}");
        let text = parse_error(&error("user = \"a\rb\""));
        assert!(text.contains("1 | user = \"a\\rb\"\n"), "{text:?}");
        // Without its input, toml names the keys after the message.
        for (config, keys) in [
            ("user = 1", "in `user`\n"),
            (
                "[profile.\"a\\u001bb\"]\nuser = 1",
                "in `profile.a\\u{1b}b.user`\n",
            ),
        ] {
            let mut err = error(config);
            err.set_input(None);
            let message = "invalid type: integer `1`, expected a string\n";
            assert_eq!(parse_error(&err), format!("{message}{keys}"));
        }
    }

    #[test]
    fn missing_file_is_a_clear_error() {
        let err = Config::load(Path::new("/nonexistent/scratchsmith.toml")).unwrap_err();
        assert!(err.to_string().contains("reading config"));
    }

    #[test]
    fn a_nested_profile_is_rejected_with_the_fix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scratchsmith.toml");
        std::fs::write(
            &path,
            "[profile.release]\nstrip = true\n\n[profile.release.profile.signed]\nsign = true\n",
        )
        .unwrap();
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("[profile.release.profile.signed]"), "{err}");
        assert!(err.contains("top-level [profile.signed]"), "{err}");
        assert!(err.contains(" is not allowed"), "{err}");
        assert!(err.contains(". Move it to a top-level"), "{err}");
        // A flat file still loads.
        std::fs::write(&path, "[profile.release]\nstrip = true\n").unwrap();
        assert!(Config::load(&path).is_ok());
    }

    #[test]
    fn every_nested_profile_is_named_in_one_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scratchsmith.toml");
        std::fs::write(
            &path,
            "[profile.b.profile.y]\nstrip = true\n\n[profile.a.profile.x]\nsign = true\n",
        )
        .unwrap();
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(
            err.contains("[profile.a.profile.x], [profile.b.profile.y]"),
            "{err}"
        );
        assert!(err.contains("are not allowed"), "{err}");
    }

    fn nested_error(toml: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scratchsmith.toml");
        std::fs::write(&path, toml).unwrap();
        Config::load(&path).unwrap_err().to_string()
    }

    #[test]
    fn a_table_nested_at_depth_three_is_named_by_its_full_path() {
        let err = nested_error("[profile.a.profile.b.profile.c]\nsign = true\n");
        assert!(err.contains("[profile.a.profile.b.profile.c]"), "{err}");
        assert!(err.contains("top-level [profile.c]"), "{err}");
        // The middle table has no keys and no header of its own: it gets no advice.
        assert!(!err.contains("[profile.a.profile.b]"), "{err}");
        assert!(!err.contains("[profile.b]"), "{err}");
        // A middle table with its own keys is a real table and is named.
        let err = nested_error(
            "[profile.a.profile.b]\nsign = true\n\n[profile.a.profile.b.profile.c]\nstrip = true\n",
        );
        assert!(err.contains("[profile.a.profile.b],"), "{err}");
        assert!(err.contains("top-level [profile.b]"), "{err}");
    }

    #[test]
    fn several_nested_tables_get_plural_wording() {
        let err = nested_error("[profile.a.profile.x]\n\n[profile.b.profile.y]\n");
        assert!(err.contains("are not allowed"), "{err}");
        assert!(!err.contains(" is not allowed"), "{err}");
    }

    #[test]
    fn an_inner_name_that_is_a_profile_gets_merge_advice() {
        let err = nested_error("[profile.b]\nstrip = true\n\n[profile.a.profile.b]\nsign = true\n");
        assert!(
            err.contains("erge its keys into the existing [profile.b]"),
            "{err}"
        );
        let err = nested_error("[profile.a.profile.a]\nsign = true\n");
        assert!(
            err.contains("erge its keys into the existing [profile.a]"),
            "{err}"
        );
        // Two nested tables that share an inner name also need a merge.
        let err = nested_error("[profile.a.profile.x]\n\n[profile.b.profile.x]\n");
        assert!(
            err.contains("merge their keys into one top-level [profile.x]"),
            "{err}"
        );
    }

    #[test]
    fn a_profile_layers_over_the_base() {
        let base: Config = toml::from_str(
            r#"
            binary = "/usr/bin/app"
            [profile.ci]
            strip = true
            sbom = true
            sign = true
            push = "ghcr.io/me/app:latest"
        "#,
        )
        .unwrap();
        let ci = base.clone().select_profile("ci").unwrap();
        // Profile options apply...
        assert!(ci.strip && ci.sbom && ci.sign);
        assert_eq!(ci.push.as_deref(), Some("ghcr.io/me/app:latest"));
        // ...and the base carries through (binary was only set at the top level).
        assert_eq!(ci.binary, Some(PathBuf::from("/usr/bin/app")));
        // The base config itself is unchanged without a profile.
        assert!(!base.strip);
    }

    #[test]
    fn a_profile_overrides_nss() {
        // A non-empty `nss` in the profile replaces the base's (`over.nss.or_base(self.nss)`).
        let base: Config = toml::from_str(
            r#"
            binary = "/usr/bin/app"
            nss = ["files", "dns"]
            [profile.min]
            nss = ["files"]
        "#,
        )
        .unwrap();
        let min = base.select_profile("min").unwrap();
        assert_eq!(min.nss, vec![crate::stager::NssModule::Files]);
    }

    #[test]
    fn a_profile_overrides_packages_and_an_empty_one_keeps_the_base() {
        use crate::packages::PackagesOutput;
        let base: Config = toml::from_str(
            r#"
            binary = "/usr/bin/app"
            packages = ["report", "sbom"]
            [profile.baked]
            packages = ["image"]
            [profile.plain]
            strip = true
        "#,
        )
        .unwrap();
        let baked = base.clone().select_profile("baked").unwrap();
        assert_eq!(baked.packages, vec![PackagesOutput::Image]);
        // A profile that does not mention the key leaves the base's value in place.
        let plain = base.select_profile("plain").unwrap();
        assert_eq!(
            plain.packages,
            vec![PackagesOutput::Report, PackagesOutput::Sbom]
        );
        // An unknown output is a typo, and fails the parse like any other bad value.
        assert!(toml::from_str::<Config>(r#"packages = ["everywhere"]"#).is_err());
    }

    #[test]
    fn a_non_empty_list_replaces_the_base_and_an_empty_one_keeps_it() {
        assert_eq!(vec!["over"].or_base(vec!["base"]), vec!["over"]);
        assert_eq!(Vec::<&str>::new().or_base(vec!["base"]), vec!["base"]);
    }

    #[test]
    fn a_profile_hooks_list_replaces_the_base() {
        let cfg: Config = toml::from_str(
            r#"
            [hooks]
            pre-pack = [["make"]]
            post-pack = [["./notify.sh"]]

            [profile.ci.hooks]
            pre-pack = [["true"]]
            post-pack = [["./upload.sh"]]
        "#,
        )
        .unwrap();
        let ci = cfg.select_profile("ci").unwrap().hooks;
        assert_eq!(ci.pre_pack, vec![vec!["true".to_string()]]);
        assert_eq!(ci.post_pack, vec![vec!["./upload.sh".to_string()]]);
    }

    #[test]
    fn a_profile_deny_and_require_replace_the_base_and_empty_ones_keep_it() {
        let cfg: Config = toml::from_str(
            r#"
            deny = ["libssl.so.3"]
            require = ["libc.so.6"]
            [profile.strict]
            deny = ["libcrypto.so.3"]
            require = ["libm.so.6"]
            [profile.plain]
            strip = true
        "#,
        )
        .unwrap();
        let strict = cfg.clone().select_profile("strict").unwrap();
        assert_eq!(strict.deny, ["libcrypto.so.3"]);
        assert_eq!(strict.require, ["libm.so.6"]);
        let plain = cfg.select_profile("plain").unwrap();
        assert_eq!(plain.deny, ["libssl.so.3"]);
        assert_eq!(plain.require, ["libc.so.6"]);
    }

    #[test]
    fn every_list_key_of_a_profile_replaces_the_base_and_an_empty_one_keeps_it() {
        // Each list key of `layer` with a base value and a different profile value.
        type Key = (&'static str, &'static str, &'static str);
        const KEYS: [Key; 14] = [
            ("cmd", r#"["--base"]"#, r#"["--over"]"#),
            ("env", r#"["A=base"]"#, r#"["A=over"]"#),
            ("label", r#"["role=base"]"#, r#"["role=over"]"#),
            ("healthcheck", r#"["/base"]"#, r#"["/over"]"#),
            ("add-file", r#"["./base:/base"]"#, r#"["./over:/over"]"#),
            (
                "add-binary",
                r#"["/bin/base:/base"]"#,
                r#"["/bin/over:/over"]"#,
            ),
            ("locale", r#"["en_US.UTF-8"]"#, r#"["C.UTF-8"]"#),
            ("include", r#"["libbase.so"]"#, r#"["libover.so"]"#),
            ("nss", r#"["files", "dns"]"#, r#"["files"]"#),
            ("packages", r#"["report"]"#, r#"["image"]"#),
            ("deny", r#"["libbase.so"]"#, r#"["libover.so"]"#),
            ("require", r#"["libbase.so"]"#, r#"["libover.so"]"#),
            ("hooks.pre-pack", r#"[["base"]]"#, r#"[["over"]]"#),
            ("hooks.post-pack", r#"[["base"]]"#, r#"[["over"]]"#),
        ];
        let body = |value: fn(&Key) -> &'static str| {
            KEYS.iter().fold(String::new(), |mut body, k| {
                writeln!(body, "{} = {}", k.0, value(k)).unwrap();
                body
            })
        };
        let (base_body, over_body) = (body(|k| k.1), body(|k| k.2));
        let base: Config = toml::from_str(&base_body).unwrap();
        let over: Config = toml::from_str(&over_body).unwrap();
        let file: Config = toml::from_str(&format!(
            "{base_body}[profile.over]\n{over_body}[profile.empty]\n{}",
            body(|_| "[]")
        ))
        .unwrap();
        // Only list keys are set, so the layered config is the profile's or the base's whole.
        assert_eq!(file.clone().select_profile("over").unwrap(), over);
        assert_eq!(file.select_profile("empty").unwrap(), base);
    }

    #[test]
    fn unknown_profile_is_a_clear_error() {
        let cfg: Config = toml::from_str("[profile.ci]\nstrip = true\n").unwrap();
        let err = cfg.select_profile("prod").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("prod") && msg.contains("ci"), "got: {msg}");
        // With no profiles defined at all, the message says so rather than listing nothing.
        let err = Config::default().select_profile("prod").unwrap_err();
        assert!(err.to_string().contains("(none)"), "got: {err}");
    }

    #[test]
    fn a_fetch_table_parses_and_a_profile_replaces_it_whole() {
        let cfg: Config = toml::from_str(
            r#"
            [fetch]
            ecosystem = "go"
            source = "github.com/o/r@v1.0.0"
            cgo = true

            [profile.next.fetch]
            ecosystem = "go"
            source = "github.com/o/r@v1.1.0"
        "#,
        )
        .unwrap();
        let base = cfg.fetch.clone().unwrap();
        assert_eq!(base.ecosystem, crate::fetch::Ecosystem::Go);
        assert_eq!(base.source, "github.com/o/r@v1.0.0");
        let next = cfg.clone().select_profile("next").unwrap().fetch.unwrap();
        assert_eq!(next.source, "github.com/o/r@v1.1.0");
        // The profile's table replaces the base one whole, so its unset `cgo` is off.
        assert!(base.cgo);
        assert!(!next.cgo);
        let release: Config = toml::from_str(
            "[fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\nasset = \"a.tgz\"\n\
             asset-member = \"bin/a\"\nsha256 = \"00\"",
        )
        .unwrap();
        let release = release.fetch.unwrap();
        assert_eq!(release.ecosystem, crate::fetch::Ecosystem::Github);
        assert_eq!(release.asset.as_deref(), Some("a.tgz"));
        assert_eq!(release.asset_member.as_deref(), Some("bin/a"));
        assert_eq!(release.sha256.as_deref(), Some("00"));
        // Dotted keys are the same table, as the configuration page writes them.
        let dotted: Config =
            toml::from_str("fetch.ecosystem = \"go\"\nfetch.source = \"a.com/b@v1.0.0\"").unwrap();
        assert_eq!(dotted.fetch.unwrap().source, "a.com/b@v1.0.0");
        for bad in [
            "[fetch]\nsource = \"a.com/b@v1.0.0\"",
            "[fetch]\necosystem = \"go\"",
            "[fetch]\necosystem = \"cargo\"\nsource = \"x\"",
            "[fetch]\necosystem = \"go\"\nsource = \"a.com/b@v1.0.0\"\ncgo = \"yes\"",
            "[fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\nsha256 = 1",
            "[fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\nasset-attestation = \"yes\"",
            "[fetch]\necosystem = \"github\"\nsource = \"o/r@v1\"\nasset-bundle = true",
        ] {
            assert!(toml::from_str::<Config>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_hooks_table_parses_and_a_profile_layers_each_key() {
        let cfg: Config = toml::from_str(
            r#"
            [hooks]
            pre-pack = [["go", "build", "-o", "app", "."], ["true"]]
            post-pack = [["./notify.sh"]]
            timeout-secs = 60

            [profile.quiet.hooks]
            enabled = false

            [profile.slow.hooks]
            timeout-secs = 900
            post-pack = []
        "#,
        )
        .unwrap();
        assert_eq!(cfg.hooks.pre_pack.len(), 2);
        assert_eq!(cfg.hooks.pre_pack[0][0], "go");
        assert_eq!(cfg.hooks.timeout_secs, Some(60));
        assert_eq!(cfg.hooks.enabled, None);
        let quiet = cfg.clone().select_profile("quiet").unwrap().hooks;
        assert_eq!(quiet.enabled, Some(false));
        assert_eq!(quiet.pre_pack, cfg.hooks.pre_pack);
        // An empty list keeps the base's, as for every list key.
        let slow = cfg.clone().select_profile("slow").unwrap().hooks;
        assert_eq!(slow.timeout_secs, Some(900));
        assert_eq!(slow.post_pack, cfg.hooks.post_pack);
        for bad in [
            "[hooks]\npre-pack = [\"true\"]",
            "[hooks]\npre-pack = \"true\"",
            "[hooks]\ntimeout-secs = -1",
            "[hooks]\ntimeout-secs = 1.5",
            "[hooks]\nenabled = \"no\"",
            "[hooks]\npre_pack = [[\"true\"]]",
        ] {
            assert!(toml::from_str::<Config>(bad).is_err(), "{bad}");
        }
    }

    // The `scratchsmith.toml` contract: the JSON Schema of what serde reads, against its
    // golden. See `check_schema_goldens` for the failure and the regen.
    #[test]
    fn config_schema_golden_matches() {
        let schema = schemars::schema_for!(Config);
        crate::test_support::check_schema_goldens(vec![(
            "config.schema.json",
            serde_json::to_value(schema).unwrap(),
        )]);
    }
}
