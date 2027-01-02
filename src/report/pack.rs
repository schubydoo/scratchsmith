//! The `pack` report, with the time that each phase took.

use super::{shown, TextReport};
use crate::stager::SizeReport;
use crate::supplychain::ScanSummary;
use serde::Serialize;
use std::fmt::Write as _; // a write to a String cannot fail, so its result is dropped

/// Wall-clock time spent in each phase of a pack, in whole milliseconds. JSON only: it is for
/// a CI job that wants to see where a slow pack went, or to turn the phases into trace spans.
///
/// A phase that did not run is `null`, never `0`, so "skipped" and "too fast to measure" stay
/// apart. The phases are measured one after another, so they add up to less than
/// `total_ms`; the rest is the work between them, and the pull of `--sysroot-image`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Timings {
    /// Fetching the program (`pack github`), or building it too (`pack go`). `null` for a
    /// binary on disk.
    pub fetch_ms: Option<u64>,
    /// Reading the ELF and resolving its dependency graph.
    pub resolve_ms: u64,
    /// Building the rootfs: libraries, loader, NSS, runtime extras, added files, locales,
    /// strip and UPX, the package lookup (`--packages`), and the copy into `--output`.
    pub stage_ms: u64,
    /// Generating the SBOM (`--sbom`).
    pub sbom_ms: Option<u64>,
    /// The vulnerability scan (`--scan`).
    pub scan_ms: Option<u64>,
    /// Building the image and handing it to the sink: the load, the archive write, or the
    /// push. `null` for `--no-build`, which builds no image.
    pub deliver_ms: Option<u64>,
    /// The smoke-run (`--smoke`).
    pub smoke_ms: Option<u64>,
    /// Signing, and attesting the SBOM and the provenance record (`--sign`).
    pub sign_ms: Option<u64>,
    /// The whole pack, from the first read of the binary to the finished report. For a
    /// fetched program, from the start of the fetch.
    pub total_ms: u64,
}

/// What `--push-docker-sbom` pushed, by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DockerSbom {
    /// The index of the image and its SBOM, which the tag names, if there is one. `--sign` signs it.
    pub index: String,
    /// The image alone, with the digest that it has without the option.
    pub image: String,
}

/// The outcome of a pack, emitted as text or JSON. Fields are stable so the JSON can
/// gate CI.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PackReport {
    /// Image tag when an image was built (loaded into the container engine).
    pub tag: Option<String>,
    /// Path of the OCI archive when `--oci-archive` was used (daemonless).
    pub archive: Option<String>,
    /// The pushed image reference when `--push` was used (daemonless).
    pub pushed: Option<String>,
    /// Staging directory when `-n -o` was used instead of building an image.
    pub staged_dir: Option<String>,
    /// Entrypoint path inside the image.
    pub entrypoint: String,
    /// The dynamic loader the image carries, at the path the kernel will exec (`PT_INTERP`).
    /// `None` exactly when the ELF carries no `PT_INTERP`, which is the case for a static
    /// binary. That is NOT the same as "not dynamic": `ElfInfo::linking` calls an object with
    /// `DT_NEEDED` entries and no interpreter dynamic, so a shared object reports `None` here
    /// while its libraries still ship. Recorded so a build can assert which loader shipped
    /// without unpacking the image.
    pub interpreter: Option<String>,
    /// The C library the binary loads through: `glibc` or `musl`, from its `PT_INTERP`.
    /// `None` exactly when `interpreter` is `None`.
    pub libc: Option<crate::resolver::Libc>,
    /// The root the libraries were read under (`--sysroot`), `/` when unset. A library under
    /// it sits in the image at its path without this prefix.
    pub sysroot: String,
    /// The image given to `--sysroot-image`, or null. `sysroot` is then the temporary directory that
    /// held its root, which is gone after the pack.
    pub sysroot_image: Option<String>,
    /// Per-file and total payload sizes.
    pub size: SizeReport,
    /// Best-effort include warnings (e.g. an absent NSS module).
    pub warnings: Vec<String>,
    /// Smoke-run result: `Some(true)` if it passed, also with a warning that the program did
    /// not start, may not have run or probably crashed. `None` if not run.
    pub smoke_ok: Option<bool>,
    /// The smoke run passed with a warning that the program did not start, may not have run or
    /// probably crashed. Only for the text report: `smoke_ok` stays true.
    #[serde(skip)]
    pub smoke_start_unproven: bool,
    /// Path of the generated SBOM, if `--sbom` was requested.
    pub sbom: Option<String>,
    /// Vulnerability counts by severity, if `--scan` was requested.
    pub scan: Option<ScanSummary>,
    /// The signed by-digest reference, if `--sign` signed the pushed image.
    pub signed: Option<String>,
    /// The index and the image in it, if `--push-docker-sbom` pushed the SBOM in Docker's form.
    pub docker_sbom: Option<DockerSbom>,
    /// Time per phase. Not shown in the text report.
    pub timings: Timings,
    /// The distribution packages that own the bundled files (`--packages report`, on by
    /// default). `None` is "not reported": the output is off, the host has no dpkg or rpm
    /// database (see `apk_packages`), or the lookup failed. An empty list is an answer: the
    /// package manager was asked and owns none of them. Not shown in the text report.
    pub packages: Option<Vec<crate::packages::Package>>,
    /// The same for a host, a `--sysroot` root or an image with an apk database, where `packages` is
    /// `None`. `None` for any other.
    pub apk_packages: Option<Vec<crate::packages::Package>>,
    /// Where a fetched program came from (`pack go`, `pack github`). `None` for a binary on disk.
    pub source: Option<crate::fetch::SourceReport>,
}

// The digest in `registry/repo@digest`.
fn digest_in(reference: &str) -> std::borrow::Cow<'_, str> {
    shown(reference.rsplit_once('@').map_or(reference, |(_, d)| d))
}

// What a fetched program is, where it came from and who signed it.
fn source_lines(source: &crate::fetch::SourceReport) -> String {
    let spec = shown(&source.spec);
    if let Some(asset) = &source.asset {
        let member = source
            .asset_member
            .as_ref()
            .map_or_else(String::new, |member| format!("{} in ", shown(member)));
        let digest = source.digest.as_deref().unwrap_or_default();
        let mut out = format!(
            "downloaded {member}{} from {spec} ({})\n",
            shown(asset),
            shown(digest)
        );
        if let Some(signer) = &source.signer {
            let by = if signer.identity_is_regexp {
                "an identity that matches"
            } else {
                "the identity"
            };
            let attested = source.verified.iter().any(|v| v == "github-attestation");
            let did = if attested { "attested" } else { "signed" };
            let _ = writeln!(out, "  {did} by {by} {}", shown(&signer.identity));
            let _ = writeln!(out, "  issued by {}", shown(&signer.issuer));
            if let Some(repository) = &signer.github_workflow_repository {
                let _ = writeln!(out, "  from a workflow run of {}", shown(repository));
            }
            out.push_str(if attested {
                "note: this proves which workflow attested the release file. It does not prove that the \
                 workflow built it, that it is from this tag, or that it is safe.\n"
            } else {
                "note: this proves who signed the release file. It does not prove who built it.\n"
            });
        }
        return out;
    }
    let builder = match source.builder.strip_prefix("host:") {
        Some(go) => format!("{go} on this host"),
        None => source.builder.clone(),
    };
    // Without this line, nobody sees that a forgotten --cgo gave a program without cgo.
    let confined = if source.confinement.is_some() && source.cgo == Some(false) {
        "  confined build, cgo off\n"
    } else {
        ""
    };
    format!(
        "built {spec} (module {}) with {}\n{confined}",
        shown(&source.name),
        shown(&builder)
    )
}

impl TextReport for PackReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            // Builders escape what they quote; this keeps a raw one from breaking the line.
            let w = crate::display::escape_if_line_breaking(w);
            let _ = writeln!(out, "warning: {w}");
        }
        // The loader is the one staged file whose path the kernel, not scratchsmith, chose.
        // Naming it makes a pack self-documenting; an ELF with no PT_INTERP has none to name.
        if let Some(interp) = &self.interpreter {
            let _ = writeln!(
                out,
                "loader {}",
                crate::display::escape_if_line_breaking(interp)
            );
        }
        // The paths below can hold any character. The checks on the source spec, the tag and the
        // references keep a line break out of those, but nothing here enforces that.
        if let Some(source) = &self.source {
            out.push_str(&source_lines(source));
        }
        out.push_str("payload size:\n");
        let _ = writeln!(out, "{}", self.size);
        if let Some(tag) = &self.tag {
            let _ = writeln!(out, "loaded image {}", shown(tag));
        }
        if let Some(archive) = &self.archive {
            let _ = writeln!(out, "wrote OCI archive {}", shown(archive));
        }
        if let Some(reference) = &self.pushed {
            let _ = writeln!(out, "pushed {}", shown(reference));
        }
        if let Some(DockerSbom { index, image }) = &self.docker_sbom {
            // `--push-untagged` makes no tag.
            let names = if self.pushed.as_ref() == Some(index) {
                "the index is"
            } else {
                "the tag names the index"
            };
            let _ = writeln!(
                out,
                "pushed the SBOM in Docker's form: {names} {}, the image is {}",
                digest_in(index),
                digest_in(image)
            );
        }
        if let Some(dir) = &self.staged_dir {
            let _ = writeln!(out, "staged to {}", shown(dir));
        }
        if let Some(sbom) = &self.sbom {
            let _ = writeln!(out, "sbom: {}", shown(sbom));
        }
        if let Some(scan) = &self.scan {
            let _ = writeln!(
                out,
                "vulnerabilities: {} total (critical={}, high={}, medium={}, low={}, \
                 negligible={}, unknown={})",
                scan.total,
                scan.critical,
                scan.high,
                scan.medium,
                scan.low,
                scan.negligible,
                scan.unknown
            );
        }
        if let Some(signed) = &self.signed {
            let _ = writeln!(out, "signed {}", shown(signed));
        }
        if self.smoke_ok == Some(true) {
            out.push_str(if self.smoke_start_unproven {
                "smoke-run: the program did not start, may not have started or probably crashed, see the warning on standard error\n"
            } else {
                "smoke-run ok: the binary starts inside the image\n"
            });
        }
        out.trim_end().to_string()
    }
}

#[cfg(test)]
mod tests;
