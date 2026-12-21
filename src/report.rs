//! Render the size + security report as text or JSON (`--format json` for CI gates).

use crate::stager::SizeReport;
use crate::supplychain::ScanSummary;
use anyhow::{bail, Context, Result};
use serde::Serialize;

/// Parse a human size like `10MB`, `512KiB`, `2.5G`, or a bare byte count into bytes.
/// Decimal units (K/M/G) are powers of 1000; binary units (Ki/Mi/Gi) are powers of 1024.
/// Used for `--max-size` and the `max-size` config key.
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let num: f64 = num.parse().with_context(|| {
        format!("invalid size '{s}': expected a number, optionally with a unit")
    })?;
    let mult: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1_024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => 1_048_576.0,
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => 1_073_741_824.0,
        other => bail!("invalid size unit '{other}' in '{s}' (use B, KB/MB/GB, or KiB/MiB/GiB)"),
    };
    // A leading '-' is the split point (a non-digit), so `num` parses empty and errors
    // above — a negative value can never reach here, so no explicit non-negative guard.
    Ok((num * mult) as u64)
}

/// Format a byte count as a human-readable decimal size (e.g. `8.4 MB`) for messages.
pub fn human_size(bytes: u64) -> String {
    for (unit, div) in [("GB", 1_000_000_000u64), ("MB", 1_000_000), ("KB", 1_000)] {
        if bytes >= div {
            return format!("{:.1} {unit}", bytes as f64 / div as f64);
        }
    }
    format!("{bytes} B")
}

/// Wall-clock time spent in each phase of a pack, in whole milliseconds. JSON only: it is for
/// a CI job that wants to see where a slow pack went, or to turn the phases into trace spans.
///
/// A phase that did not run is `null`, never `0`, so "skipped" and "too fast to measure" stay
/// apart. The phases are measured one after another, so they add up to a little less than
/// `total_ms`; the rest is the work between them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Timings {
    /// Fetching and building the program (`pack go`). `null` for a binary on disk.
    pub fetch_ms: Option<u64>,
    /// Reading the ELF and resolving its dependency graph.
    pub resolve_ms: u64,
    /// Building the rootfs: libraries, loader, NSS, runtime extras, added files, locales,
    /// strip and UPX, and the package lookup (`--packages`).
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
    /// Signing, and attesting the SBOM (`--sign`).
    pub sign_ms: Option<u64>,
    /// The whole pack, from the first read of the binary to the finished report. For a
    /// fetched program, from the start of the fetch.
    pub total_ms: u64,
}

/// A report a subcommand prints with `--format text`; `--format json` serializes it.
pub trait TextReport {
    /// The `--format text` rendering. An impl must escape every untrusted name it shows:
    /// the caller prints the result as it is.
    fn to_text(&self) -> String;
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
    /// Per-file and total payload sizes.
    pub size: SizeReport,
    /// Best-effort include warnings (e.g. an absent NSS module).
    pub warnings: Vec<String>,
    /// Smoke-run result: `Some(true)` if started, `None` if not run.
    pub smoke_ok: Option<bool>,
    /// Path of the generated SBOM, if `--sbom` was requested.
    pub sbom: Option<String>,
    /// Vulnerability counts by severity, if `--scan` was requested.
    pub scan: Option<ScanSummary>,
    /// The signed by-digest reference, if `--sign` signed the pushed image.
    pub signed: Option<String>,
    /// Time per phase. Not shown in the text report.
    pub timings: Timings,
    /// The distribution packages that own the bundled files (`--packages report`, on by
    /// default). `None` is "not reported": the output is off, the host has no dpkg or rpm
    /// database, or the lookup failed. An empty list is an answer: the package manager was
    /// asked and owns none of them. Not shown in the text report.
    pub packages: Option<Vec<crate::packages::Package>>,
    /// Where a fetched program came from (`pack go`). `None` for a binary on disk.
    pub source: Option<crate::fetch::SourceReport>,
}

impl TextReport for PackReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            // Builders escape what they quote; this keeps a raw one from breaking the line.
            let w = crate::display::escape_if_line_breaking(w);
            out.push_str(&format!("warning: {w}\n"));
        }
        // The loader is the one staged file whose path the kernel, not scratchsmith, chose.
        // Naming it makes a pack self-documenting; an ELF with no PT_INTERP has none to name.
        if let Some(interp) = &self.interpreter {
            out.push_str(&format!(
                "loader {}\n",
                crate::display::escape_if_line_breaking(interp)
            ));
        }
        if let Some(source) = &self.source {
            let builder = match source.builder.strip_prefix("host:") {
                Some(go) => format!("{go} on this host"),
                None => source.builder.clone(),
            };
            out.push_str(&format!(
                "built {} (module {}) with {builder}\n",
                source.spec, source.name
            ));
        }
        out.push_str("payload size:\n");
        out.push_str(&format!("{}\n", self.size));
        if let Some(tag) = &self.tag {
            out.push_str(&format!("loaded image {tag}\n"));
        }
        if let Some(archive) = &self.archive {
            out.push_str(&format!("wrote OCI archive {archive}\n"));
        }
        if let Some(reference) = &self.pushed {
            out.push_str(&format!("pushed {reference}\n"));
        }
        if let Some(dir) = &self.staged_dir {
            out.push_str(&format!("staged to {dir}\n"));
        }
        if let Some(sbom) = &self.sbom {
            out.push_str(&format!("sbom: {sbom}\n"));
        }
        if let Some(scan) = &self.scan {
            out.push_str(&format!(
                "vulnerabilities: {} total (critical={}, high={}, medium={}, low={}, negligible={}, unknown={})\n",
                scan.total, scan.critical, scan.high, scan.medium, scan.low, scan.negligible, scan.unknown
            ));
        }
        if let Some(signed) = &self.signed {
            out.push_str(&format!("signed {signed}\n"));
        }
        if self.smoke_ok == Some(true) {
            out.push_str("smoke-run ok: the binary starts inside the image\n");
        }
        out.trim_end().to_string()
    }
}

/// One per-arch child listed in a pushed image index.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct IndexManifest {
    /// The source reference the user supplied.
    pub source: String,
    /// The detected platform, e.g. `linux/amd64`.
    pub platform: String,
    /// The child manifest's digest (`sha256:…`).
    pub digest: String,
}

/// The outcome of assembling a multi-arch image index (`index` subcommand). Fields are
/// stable so the JSON can gate CI, like `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct IndexReport {
    /// The index reference that was pushed (the target tag).
    pub pushed: String,
    /// The per-arch children assembled into the index, in input order.
    pub manifests: Vec<IndexManifest>,
    /// The signed by-digest reference, if `--sign` signed the pushed index.
    pub signed: Option<String>,
    /// Warnings about the push, as `pack` reports them (a registry that named another digest).
    pub warnings: Vec<String>,
}

impl TextReport for IndexReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        let mut out = String::new();
        for w in &self.warnings {
            // Builders escape what they quote; this keeps a raw one from breaking the line.
            let w = crate::display::escape_if_line_breaking(w);
            out.push_str(&format!("warning: {w}\n"));
        }
        out.push_str(&format!("pushed index {}\n", self.pushed));
        for m in &self.manifests {
            // The platform comes from a registry-served config blob: escaped if it holds a
            // character that breaks a line, or it could forge one here.
            out.push_str(&format!(
                "  {} {} ({})\n",
                crate::display::escape_if_line_breaking(&m.platform),
                m.digest,
                m.source
            ));
        }
        if let Some(signed) = &self.signed {
            out.push_str(&format!("signed {signed}\n"));
        }
        out.trim_end().to_string()
    }
}

/// The outcome of a passing `verify`. A failing check prints no report: the error and the
/// exit code carry it. Fields are a contract, like `IndexReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct VerifyReport {
    /// The image reference as given.
    pub requested: String,
    /// The by-digest reference that cosign checked.
    pub image: String,
    /// Whether that digest is an image or an image index.
    pub kind: crate::registry::ManifestKind,
    /// The identity, or the identity pattern, that the signer had to match.
    pub identity: String,
    /// Whether `identity` is a pattern (`--certificate-identity-regexp`).
    pub identity_is_regexp: bool,
    /// The OIDC issuer that the signer's certificate had to name.
    pub issuer: String,
    /// The signature check passed. Always true in a report.
    pub signature: bool,
    /// The attestation type checked with `--sbom`, such as `cyclonedx`.
    pub attestation: Option<String>,
    /// The digest the tag in `requested` pointed to, when a tag was given. Text only.
    #[serde(skip)]
    pub tag_digest: Option<String>,
}

impl TextReport for VerifyReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        // The identity and the issuer are free text from the command line, which a CI job can
        // fill from an input it did not write. oci-client parsed the two references and checked
        // the digest, so those hold no control character, but nothing here enforces that.
        let mut out = format!("verified signature: {}\n", shown(&self.image));
        if self.identity_is_regexp {
            out.push_str(&format!(
                "  signed by an identity that matches {}\n",
                shown(&self.identity)
            ));
        } else {
            out.push_str(&format!(
                "  signed by the identity {}\n",
                shown(&self.identity)
            ));
        }
        out.push_str(&format!("  issued by {}\n", shown(&self.issuer)));
        if let Some(kind) = &self.attestation {
            // Trusted: one of scratchsmith's own words (`SbomFormat::cosign_predicate_type`).
            out.push_str(&format!(
                "verified attestation: {kind} SBOM, same identity and issuer\n"
            ));
        }
        out.push_str(
            "note: this proves who signed this image digest. It does not prove that the image \
             is safe, or that the SBOM is complete.\n",
        );
        if let Some(digest) = &self.tag_digest {
            out.push_str(&format!(
                "note: {} is a tag. It pointed to {} when verify ran. A tag can move, so pin \
                 the digest.\n",
                shown(&self.requested),
                shown(digest)
            ));
        }
        if self.kind == crate::registry::ManifestKind::Index {
            out.push_str(
                "note: this checked the signature on the index. It did not check the images \
                 that the index lists.\n",
            );
        }
        out.trim_end().to_string()
    }
}

/// The `lint --format json` report. Its fields are a v2 contract, like `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LintReport {
    /// The binary's path as given on the command line (lossy UTF-8).
    pub binary: String,
    pub hardening: crate::lint::Hardening,
    /// The `--fail-on` gates asked for, in their flag spelling, each once, in the order given.
    pub fail_on: Vec<String>,
    /// The gates in `fail_on` this binary fails, same spelling and order. Empty on a pass.
    pub violations: Vec<String>,
    /// The C library the binary loads through: `glibc`, `musl`, or `None` with no `PT_INTERP`.
    pub libc: Option<crate::resolver::Libc>,
    /// Whether `hardening.fortify` was read from the binary. `false` for musl, whose
    /// fortify-headers leave no symbol, so `fortify` is `false` there whatever the build did.
    pub fortify_detectable: bool,
}

impl TextReport for LintReport {
    /// Human-readable rendering (the `--format text` output): one row per check.
    fn to_text(&self) -> String {
        crate::lint::text(&self.hardening, self.fortify_detectable)
    }
}

/// One object in a dependency graph (`graph` subcommand): a resolved file plus the
/// objects it directly needs, referenced by real path so every edge resolves to a node.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DepNode {
    /// The object's real path — its unique id in the graph.
    pub id: String,
    /// Display name: the soname the loader searched for, or the binary's file name (root).
    pub name: String,
    /// Real paths of the objects this node directly needs (child ids). Every entry is a
    /// node id, so no edge dangles.
    pub needs: Vec<String>,
    /// Sonames this node needs that did not resolve.
    pub missing: Vec<String>,
}

/// A binary's resolved dependency graph (`graph` subcommand). An adjacency list keyed by
/// real path: `to_text` walks the edges into a tree, marking a repeat with `(*)` so
/// diamonds and cycles terminate. Fields are stable so the JSON can gate CI, like
/// `PackReport`.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DepGraphReport {
    /// The root object's id (the binary's real path).
    pub root: String,
    /// The PT_INTERP loader's image path, if the binary is dynamic.
    pub interpreter: Option<String>,
    /// The C library the root loads through: `glibc` or `musl`. `None` with no PT_INTERP.
    pub libc: Option<crate::resolver::Libc>,
    /// The root the libraries were read under (`--sysroot`), `/` when unset. Node ids are
    /// paths read under it.
    pub sysroot: String,
    /// The root first, then every resolved object, one entry per real path.
    pub nodes: Vec<DepNode>,
    /// Every soname that could not be resolved (deduplicated) — the image would be broken.
    pub missing: Vec<String>,
}

impl TextReport for DepGraphReport {
    /// Human-readable rendering (the `--format text` output): an indented tree. An object
    /// already shown is printed once more as `(*)` and not expanded, so a diamond (an
    /// object needed by two parents) or a cycle terminates.
    fn to_text(&self) -> String {
        let by_id: std::collections::HashMap<&str, &DepNode> =
            self.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        let mut out = String::new();
        if let Some(root) = by_id.get(self.root.as_str()) {
            // A fixed word starts the line, so the binary's file name cannot start one, where
            // the runner would read a workflow command in it (TASK-432).
            out.push_str(&format!(
                "binary: {} ({})\n",
                shown(&root.name),
                shown(&root.id)
            ));
            let mut seen = std::collections::HashSet::new();
            seen.insert(root.id.as_str());
            render_children(root, &by_id, &mut seen, "", &mut out);
        }
        if let Some(interp) = &self.interpreter {
            out.push_str(&format!(
                "interpreter: {}\n",
                crate::display::escape_if_line_breaking(interp)
            ));
        }
        out.trim_end().to_string()
    }
}

// An untrusted value for a report line. Names, ids and the interpreter in the graph tree come
// out of the packed binary and its search paths, so a line break in one would forge a line of
// the tree.
fn shown(text: &str) -> std::borrow::Cow<'_, str> {
    crate::display::escape_if_line_breaking(text)
}

// Render `node`'s children as an indented subtree: resolved `needs` first, then the
// unresolved `missing` sonames. `seen` guards repeats: an object shown before is printed
// as `(*)` and not expanded, so diamonds and cycles terminate.
fn render_children<'a>(
    node: &'a DepNode,
    by_id: &std::collections::HashMap<&'a str, &'a DepNode>,
    seen: &mut std::collections::HashSet<&'a str>,
    prefix: &str,
    out: &mut String,
) {
    let total = node.needs.len() + node.missing.len();
    let mut idx = 0usize;
    for child_id in &node.needs {
        idx += 1;
        let (last, glyph) = branch(idx, total);
        let child_prefix = if last { "    " } else { "│   " };
        if let Some(child) = by_id.get(child_id.as_str()) {
            if seen.contains(child_id.as_str()) {
                out.push_str(&format!("{prefix}{glyph}{} (*)\n", shown(&child.name)));
            } else {
                out.push_str(&format!(
                    "{prefix}{glyph}{} ({})\n",
                    shown(&child.name),
                    shown(&child.id)
                ));
                seen.insert(child.id.as_str());
                render_children(child, by_id, seen, &format!("{prefix}{child_prefix}"), out);
            }
        }
    }
    for soname in &node.missing {
        idx += 1;
        let (_, glyph) = branch(idx, total);
        // A raw DT_NEEDED string from the binary: escaped, or it could forge a line here.
        out.push_str(&format!(
            "{prefix}{glyph}{} (missing)\n",
            crate::display::escape_for_display(soname)
        ));
    }
}

// Whether child `idx` (1-based) of `total` is the last, and its tree glyph.
fn branch(idx: usize, total: usize) -> (bool, &'static str) {
    let last = idx == total;
    (last, if last { "└── " } else { "├── " })
}

/// One file in a directory diff (`diff` subcommand): its path relative to the rootfs root
/// and its size in bytes.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffFile {
    pub path: String,
    pub size: u64,
}

/// A path in both trees whose permission bits differ, as four octal digits (`0755`).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffMode {
    pub path: String,
    pub before: String,
    pub after: String,
}

/// The difference between two staged rootfs directories (`diff` subcommand): the files
/// added, removed, and changed, the files and directories whose mode changed, the empty
/// directories in only one tree, plus each side's total file size. Fields are stable so the
/// JSON can gate CI.
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DiffReport {
    /// Files present in the second tree but not the first.
    pub added: Vec<DiffFile>,
    /// Files present in the first tree but not the second.
    pub removed: Vec<DiffFile>,
    /// Paths in both trees whose contents differ.
    pub changed: Vec<String>,
    /// Regular files and directories in both trees whose permission bits differ.
    pub mode_changed: Vec<DiffMode>,
    /// Empty directories present in the second tree but not the first.
    pub dirs_added: Vec<String>,
    /// Empty directories present in the first tree but not the second.
    pub dirs_removed: Vec<String>,
    /// Total regular-file bytes in the first tree.
    pub size_before: u64,
    /// Total regular-file bytes in the second tree.
    pub size_after: u64,
}

impl DiffReport {
    /// Whether the two trees differ at all — the signal for `diff --exit-code`.
    pub fn has_changes(&self) -> bool {
        !self.added.is_empty()
            || !self.removed.is_empty()
            || !self.changed.is_empty()
            || !self.mode_changed.is_empty()
            || !self.dirs_added.is_empty()
            || !self.dirs_removed.is_empty()
    }
}

impl TextReport for DiffReport {
    /// Human-readable rendering (the `--format text` output): `+` added, `-` removed,
    /// `~` changed or a mode change, `+ dir/` or `- dir/` an empty directory, then the size
    /// delta.
    fn to_text(&self) -> String {
        let mut out = String::new();
        if !self.has_changes() {
            out.push_str("no changes\n");
        }
        // A path is an on-disk name, chosen by whoever built the tree (an unpacked image's
        // tar headers): escaped if it holds a character that breaks a line, or it could
        // forge one here.
        for f in &self.added {
            out.push_str(&format!(
                "+ {} ({})\n",
                crate::display::escape_if_line_breaking(&f.path),
                human_size(f.size)
            ));
        }
        for f in &self.removed {
            out.push_str(&format!(
                "- {} ({})\n",
                crate::display::escape_if_line_breaking(&f.path),
                human_size(f.size)
            ));
        }
        for path in &self.changed {
            out.push_str(&format!(
                "~ {}\n",
                crate::display::escape_if_line_breaking(path)
            ));
        }
        for m in &self.mode_changed {
            out.push_str(&format!(
                "~ {} (mode {} -> {})\n",
                crate::display::escape_if_line_breaking(&m.path),
                m.before,
                m.after
            ));
        }
        for path in &self.dirs_added {
            out.push_str(&format!(
                "+ {}/ (empty directory)\n",
                crate::display::escape_if_line_breaking(path)
            ));
        }
        for path in &self.dirs_removed {
            out.push_str(&format!(
                "- {}/ (empty directory)\n",
                crate::display::escape_if_line_breaking(path)
            ));
        }
        let delta = self.size_after as i64 - self.size_before as i64;
        let sign = if delta >= 0 { "+" } else { "-" };
        out.push_str(&format!(
            "size: {} -> {} ({sign}{})",
            human_size(self.size_before),
            human_size(self.size_after),
            human_size(delta.unsigned_abs())
        ));
        out
    }
}

/// The outcome of extracting an OCI image archive (`unpack` subcommand): where it came
/// from, where it landed, and how much. Fields are stable so the JSON can gate CI.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct UnpackReport {
    /// The OCI archive that was extracted.
    pub source: String,
    /// The directory it was extracted into.
    pub dir: String,
    /// How many layers were applied.
    pub layers: usize,
    /// How many files and symlinks were written.
    pub files: usize,
    /// Image paths that carried a setuid or setgid bit, which `unpack` cleared on disk.
    pub stripped_setid: Vec<String>,
    /// Lines for stderr, such as an index with more than one manifest. Not in the JSON.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

impl TextReport for UnpackReport {
    /// Human-readable rendering (the `--format text` output).
    fn to_text(&self) -> String {
        // Both paths come from the command line, but a script can take the archive's name from
        // a download or a glob, so neither is trusted to hold no line break.
        format!(
            "unpacked {} layer{} ({} files) from {} into {}",
            self.layers,
            if self.layers == 1 { "" } else { "s" },
            self.files,
            shown(&self.source),
            shown(&self.dir)
        )
    }
}

/// A report that `cli::emit` may print. Only `json_reports!` implements it, so a report with no
/// schema golden does not compile there.
pub(crate) trait JsonReport: TextReport + Serialize {}

// Each `--format json` report and the golden of its JSON Schema, `tests/<golden>`.
macro_rules! json_reports {
    ($($report:ty => $golden:literal,)+) => {
        $(impl JsonReport for $report {})+

        #[cfg(test)]
        fn report_schemas() -> Vec<(&'static str, serde_json::Value)> {
            vec![$(($golden, tests::schema::<$report>()),)+]
        }
    };
}

json_reports! {
    PackReport => "pack_report.schema.json",
    IndexReport => "index_report.schema.json",
    VerifyReport => "verify_report.schema.json",
    LintReport => "lint_report.schema.json",
    DepGraphReport => "graph_report.schema.json",
    DiffReport => "diff_report.schema.json",
    UnpackReport => "unpack_report.schema.json",
}

#[cfg(test)]
mod tests {
    use super::*;

    // An object's keys, sorted: the `--format json` key-set tests pin these.
    fn sorted_keys(v: &serde_json::Value) -> Vec<String> {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    }

    fn node(id: &str, name: &str, needs: &[&str], missing: &[&str]) -> DepNode {
        DepNode {
            id: id.into(),
            name: name.into(),
            needs: needs.iter().map(|s| s.to_string()).collect(),
            missing: missing.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn dep_graph_text_renders_diamond_and_missing() {
        // app -> libA -> libC and app -> libB -> libC (a diamond), plus a missing dep.
        let report = DepGraphReport {
            sysroot: "/".into(),
            root: "/app".into(),
            interpreter: Some("/lib64/ld.so".into()),
            libc: Some(crate::resolver::Libc::Glibc),
            nodes: vec![
                node("/app", "app", &["/libA", "/libB"], &["libghost.so"]),
                node("/libA", "libA.so", &["/libC"], &[]),
                node("/libB", "libB.so", &["/libC"], &[]),
                node("/libC", "libC.so", &[], &[]),
            ],
            missing: vec!["libghost.so".into()],
        };
        let text = report.to_text();
        assert!(text.starts_with("binary: app (/app)\n"), "{text}");
        // libC is expanded under its first parent, then marked a repeat under the second.
        assert!(text.contains("libC.so (/libC)"), "{text}");
        assert!(text.contains("libC.so (*)"), "diamond not marked: {text}");
        assert!(text.contains("libghost.so (missing)"), "{text}");
        // The exact tree: glyphs, nesting and the last child.
        let tree: Vec<&str> = text.lines().filter(|l| l.contains("── ")).collect();
        assert_eq!(
            tree,
            [
                "├── libA.so (/libA)",
                "│   └── libC.so (/libC)",
                "├── libB.so (/libB)",
                "│   └── libC.so (*)",
                "└── libghost.so (missing)",
            ],
            "{text}"
        );

        assert!(text.contains("interpreter: /lib64/ld.so"), "{text}");

        // A soname is a raw string out of the binary. One with a newline and a terminal
        // escape must stay on its own line of the tree, as text.
        let forged = DepGraphReport {
            sysroot: "/".into(),
            root: "/app".into(),
            interpreter: None,
            libc: None,
            nodes: vec![node("/app", "app", &[], &["libx.so\nerror: forged\x1b[2J"])],
            missing: vec!["libx.so\nerror: forged\x1b[2J".into()],
        };
        let forged_text = forged.to_text();
        assert_eq!(
            forged_text.lines().count(),
            2,
            "one line for app, one for the soname: {forged_text}"
        );
        assert!(!forged_text.contains('\x1b'), "{forged_text:?}");
        assert!(
            forged_text.contains("libx.so\\nerror: forged\\u{1b}[2J (missing)"),
            "{forged_text}"
        );
    }

    #[test]
    fn dep_graph_text_escapes_resolved_names_ids_and_the_interpreter() {
        // A resolved soname, its on-disk path and PT_INTERP are all raw strings out of the
        // binary or the host tree; none may break a line of the tree.
        const EVIL: &str = "x\nerror: forged\x1b[2J";
        let report = DepGraphReport {
            sysroot: "/".into(),
            root: format!("/app{EVIL}"),
            interpreter: Some(format!("/lib64/ld{EVIL}")),
            libc: Some(crate::resolver::Libc::Glibc),
            nodes: vec![
                node(
                    &format!("/app{EVIL}"),
                    &format!("app{EVIL}"),
                    &[&format!("/lib{EVIL}")],
                    &[],
                ),
                node(&format!("/lib{EVIL}"), &format!("libx.so{EVIL}"), &[], &[]),
            ],
            missing: vec![],
        };
        let text = report.to_text();
        assert_eq!(text.lines().count(), 3, "root, child, interpreter: {text}");
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(
            text.contains("libx.sox\\nerror: forged\\u{1b}[2J"),
            "{text}"
        );
        assert!(text.contains("interpreter: /lib64/ldx\\n"), "{text}");
    }

    #[test]
    fn dep_graph_text_terminates_on_cycle() {
        // app -> libA -> libB -> libA. The `(*)` guard must break the cycle.
        let report = DepGraphReport {
            sysroot: "/".into(),
            root: "/app".into(),
            interpreter: None,
            libc: None,
            nodes: vec![
                node("/app", "app", &["/libA"], &[]),
                node("/libA", "libA.so", &["/libB"], &[]),
                node("/libB", "libB.so", &["/libA"], &[]),
            ],
            missing: vec![],
        };
        let text = report.to_text();
        assert!(
            text.contains("libA.so (/libA)") && text.contains("libB.so (/libB)"),
            "{text}"
        );
        assert!(text.contains("libA.so (*)"), "cycle not marked: {text}");
    }

    #[test]
    fn dep_graph_json_schema_is_stable() {
        let report = DepGraphReport {
            sysroot: "/".into(),
            root: "/app".into(),
            interpreter: Some("/lib64/ld.so".into()),
            libc: Some(crate::resolver::Libc::Glibc),
            nodes: vec![
                node("/app", "app", &["/lib/libc.so.6"], &[]),
                node("/lib/libc.so.6", "libc.so.6", &[], &[]),
            ],
            missing: vec!["libx.so".into()],
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(v["root"], "/app");
        assert_eq!(v["interpreter"], "/lib64/ld.so");
        assert_eq!(v["missing"][0], "libx.so");
        assert_eq!(v["nodes"][0]["id"], "/app");
        assert_eq!(v["nodes"][0]["name"], "app");
        assert_eq!(v["nodes"][0]["needs"][0], "/lib/libc.so.6");
        assert!(v["nodes"][0]["missing"].as_array().unwrap().is_empty());

        // Pin the key sets too, not just the values: the value assertions above catch a
        // rename or a removal, but an ADDED field would pass them silently.
        assert_eq!(
            sorted_keys(&v),
            ["interpreter", "libc", "missing", "nodes", "root", "sysroot"]
        );
        assert_eq!(v["libc"], "glibc");
        // Always present, `/` when no `--sysroot` was given, so a reader can map paths.
        assert_eq!(v["sysroot"], "/");
        assert_eq!(
            sorted_keys(&v["nodes"][0]),
            ["id", "missing", "name", "needs"]
        );

        // `interpreter` is an Option, so whether its key appears depends on a serde attribute
        // rather than on the struct alone, and a static binary has no PT_INTERP. Adding
        // skip_serializing_if later would drop the key from that output while the Some case
        // above kept passing, so pin the None case to the same four keys.
        let static_binary = DepGraphReport {
            sysroot: "/".into(),
            root: "/app".into(),
            interpreter: None,
            libc: None,
            nodes: vec![node("/app", "app", &[], &[])],
            missing: vec![],
        };
        let v = serde_json::to_value(&static_binary).unwrap();
        assert_eq!(
            sorted_keys(&v),
            ["interpreter", "libc", "missing", "nodes", "root", "sysroot"]
        );
        assert!(v["interpreter"].is_null() && v["libc"].is_null(), "{v}");
    }

    #[test]
    fn diff_report_text_and_json() {
        let report = DiffReport {
            added: vec![DiffFile {
                path: "lib/libnew.so.1".into(),
                size: 10,
            }],
            removed: vec![DiffFile {
                path: "lib/libgone.so.1".into(),
                size: 4,
            }],
            changed: vec!["bin/app".into()],
            size_before: 100,
            size_after: 200,
            ..Default::default()
        };
        assert!(report.has_changes());
        let text = report.to_text();
        assert!(text.contains("+ lib/libnew.so.1"), "{text}");
        assert!(text.contains("- lib/libgone.so.1"), "{text}");
        assert!(text.contains("~ bin/app"), "{text}");
        assert!(text.contains("size:") && text.contains("(+"), "{text}");

        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(v["added"][0]["path"], "lib/libnew.so.1");
        assert_eq!(v["added"][0]["size"], 10);
        assert_eq!(v["removed"][0]["path"], "lib/libgone.so.1");
        assert_eq!(v["changed"][0], "bin/app");
        assert_eq!(v["size_before"], 100);
        assert_eq!(v["size_after"], 200);
    }

    #[test]
    fn diff_report_no_changes_text() {
        let report = DiffReport {
            added: vec![],
            removed: vec![],
            changed: vec![],
            size_before: 5,
            size_after: 5,
            ..Default::default()
        };
        assert!(!report.has_changes());
        assert!(report.to_text().contains("no changes"));
    }

    use crate::display::breaks_a_line;

    #[test]
    fn diff_report_text_escapes_crafted_file_names() {
        // A path is an on-disk name, and after `unpack` of an image someone else built, its
        // tar headers chose it. One with a newline, a carriage return, a terminal escape, a
        // line separator or a bidi isolate must stay on its own line of the report, as text.
        let forged = "lib/x\nerror: forged\r\x1b[2J\u{2028}\u{2067}y";
        let report = DiffReport {
            added: vec![DiffFile {
                path: forged.into(),
                size: 10,
            }],
            removed: vec![DiffFile {
                path: forged.into(),
                size: 4,
            }],
            changed: vec![forged.into()],
            size_before: 4,
            size_after: 10,
            ..Default::default()
        };
        let text = report.to_text();
        assert!(
            text.lines().all(|l| !l.chars().any(breaks_a_line)),
            "{text:?}"
        );
        let shown = "lib/x\\nerror: forged\\r\\u{1b}[2J\\u{2028}\\u{2067}y";
        assert_eq!(
            text,
            format!("+ {shown} (10 B)\n- {shown} (4 B)\n~ {shown}\nsize: 4 B -> 10 B (+6 B)")
        );

        // The JSON keeps the real name: serde escapes it, and a consumer needs the bytes.
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["added"][0]["path"], forged);
        assert_eq!(v["removed"][0]["path"], forged);
        assert_eq!(v["changed"][0], forged);
    }

    #[test]
    fn diff_and_index_text_print_ordinary_names_unchanged() {
        // The escaping must leave what an honest name holds alone, byte for byte.
        let diff = DiffReport {
            added: vec![DiffFile {
                path: "usr/lib/x86_64-linux-gnu/libssl.so.3".into(),
                size: 10,
            }],
            removed: vec![DiffFile {
                path: "usr/share/fonts/DejaVu Sans-Bold_1.2+x.ttf".into(),
                size: 4,
            }],
            changed: vec!["usr/share/locale/fr/café.mo".into()],
            size_before: 1_500_000,
            size_after: 1_499_000,
            ..Default::default()
        };
        assert_eq!(
            diff.to_text(),
            "+ usr/lib/x86_64-linux-gnu/libssl.so.3 (10 B)\n\
             - usr/share/fonts/DejaVu Sans-Bold_1.2+x.ttf (4 B)\n\
             ~ usr/share/locale/fr/café.mo\n\
             size: 1.5 MB -> 1.5 MB (-1.0 KB)"
        );

        let index = IndexReport {
            pushed: "ghcr.io/you/app:1.0".into(),
            manifests: vec![
                IndexManifest {
                    source: "ghcr.io/you/app:1.0-amd64".into(),
                    platform: "linux/amd64".into(),
                    digest: "sha256:aaa".into(),
                },
                IndexManifest {
                    source: "ghcr.io/you/app:1.0-armv7".into(),
                    platform: "linux/arm/v7".into(),
                    digest: "sha256:bbb".into(),
                },
            ],
            signed: Some("ghcr.io/you/app@sha256:idx".into()),
            warnings: vec![],
        };
        assert_eq!(
            index.to_text(),
            "pushed index ghcr.io/you/app:1.0\n  \
             linux/amd64 sha256:aaa (ghcr.io/you/app:1.0-amd64)\n  \
             linux/arm/v7 sha256:bbb (ghcr.io/you/app:1.0-armv7)\n\
             signed ghcr.io/you/app@sha256:idx"
        );

        // Nor may it touch a character that cannot break a line, though `escape_debug` alone
        // would: a quote, a backslash, a no-break or zero-width space, a leading combining
        // mark, or the RLM a Hebrew name can carry.
        for name in [
            "usr/share/doc/O'Reilly.txt",
            "srv/quote\"d.txt",
            "srv/back\\slash",
            "srv/no\u{a0}break",
            "srv/zero\u{200b}width",
            "\u{301}leading-mark",
            "srv/\u{5e9}\u{5dc}\u{5d5}\u{5dd}\u{200f}.txt",
        ] {
            let diff = DiffReport {
                added: vec![DiffFile {
                    path: name.into(),
                    size: 10,
                }],
                removed: vec![DiffFile {
                    path: name.into(),
                    size: 4,
                }],
                changed: vec![name.into()],
                size_before: 4,
                size_after: 10,
                ..Default::default()
            };
            assert_eq!(
                diff.to_text(),
                format!("+ {name} (10 B)\n- {name} (4 B)\n~ {name}\nsize: 4 B -> 10 B (+6 B)")
            );
            let index = IndexReport {
                pushed: "ghcr.io/you/app:1.0".into(),
                manifests: vec![IndexManifest {
                    source: "ghcr.io/you/app:1.0-amd64".into(),
                    platform: name.into(),
                    digest: "sha256:aaa".into(),
                }],
                signed: None,
                warnings: vec![],
            };
            assert_eq!(
                index.to_text(),
                format!(
                    "pushed index ghcr.io/you/app:1.0\n  \
                     {name} sha256:aaa (ghcr.io/you/app:1.0-amd64)"
                )
            );
        }
    }

    #[test]
    fn an_escaped_name_reads_as_a_raw_one_the_tree_could_hold() {
        // Escaping only what breaks a line leaves one collision: a real newline reads `\n`,
        // and so does a name holding a backslash and an `n`, printed as it is. Accepted, not
        // marked: the escaped text is itself a name the hostile tree could have used, so it
        // prints no line the tree could not already print, and a visual collision is there
        // anyway (a zero-width space). The JSON keeps the two apart.
        let hostile = "lib/a\nb";
        let honest = "lib/a\\nb";
        let report = |path: &str| DiffReport {
            added: vec![DiffFile {
                path: path.into(),
                size: 1,
            }],
            removed: vec![],
            changed: vec![],
            size_before: 0,
            size_after: 1,
            ..Default::default()
        };
        assert_eq!(report(hostile).to_text(), report(honest).to_text());
        let shown = crate::display::escape_if_line_breaking(hostile);
        assert_eq!(report(&shown).to_text(), report(hostile).to_text());

        let json = |path| serde_json::to_value(report(path)).unwrap();
        assert_eq!(json(hostile)["added"][0]["path"], hostile);
        assert_eq!(json(honest)["added"][0]["path"], honest);
    }

    fn sample_report() -> PackReport {
        PackReport {
            sysroot: "/".into(),
            source: None,
            tag: Some("scratchsmith/app:packed".into()),
            archive: None,
            pushed: None,
            staged_dir: None,
            entrypoint: "/opt/app".into(),
            interpreter: Some("/lib64/ld-linux-x86-64.so.2".into()),
            libc: Some(crate::resolver::Libc::Glibc),
            size: SizeReport {
                entries: vec![],
                total_before: 200,
                total_after: 123,
                stripped: true,
                upx: false,
            },
            warnings: vec!["NSS module not found: libnss_dns.so.2".into()],
            smoke_ok: Some(true),
            sbom: Some("sbom.json".into()),
            scan: None,
            signed: None,
            timings: Timings::default(),
            packages: None,
        }
    }

    fn sample_source() -> crate::fetch::SourceReport {
        crate::fetch::SourceReport {
            ecosystem: crate::fetch::Ecosystem::Go,
            spec: "example.com/hello/cmd/hi@v1.0.0".into(),
            name: "example.com/hello".into(),
            version: "v1.0.0".into(),
            digest: Some("h1:abc=".into()),
            builder: "host:go1.24.7".into(),
            verified: vec!["go-sumdb".into()],
        }
    }

    #[test]
    fn the_text_report_names_what_was_built() {
        let mut r = sample_report();
        r.source = Some(sample_source());
        assert!(
            r.to_text().contains(
                "built example.com/hello/cmd/hi@v1.0.0 (module example.com/hello) with go1.24.7 \
                 on this host\n"
            ),
            "{}",
            r.to_text()
        );
    }

    #[test]
    fn json_report_has_stable_fields() {
        let json = serde_json::to_value(sample_report()).unwrap();
        assert_eq!(json["tag"], "scratchsmith/app:packed");
        assert_eq!(json["entrypoint"], "/opt/app");
        assert_eq!(json["size"]["total_after"], 123);
        assert_eq!(json["size"]["stripped"], true);
        assert!(json["staged_dir"].is_null());
        assert!(json["warnings"].is_array());
        assert_eq!(json["smoke_ok"], true);
    }

    #[test]
    fn json_report_schema_is_stable() {
        // The `--format json` output is a SemVer-covered contract as of v1.0: CI gates
        // consume these fields. This pins the exact top-level key set and the `size`/`scan`
        // sub-objects, so adding, removing, or renaming a field is a deliberate breaking
        // change caught here — never a silent schema drift for consumers.
        let mut r = sample_report();
        r.scan = Some(ScanSummary::default());
        // A populated entry so the `size.entries[]` sub-schema is pinned too, not just
        // the empty vec — a rename of a SizeEntry field must break this test.
        r.size.entries = vec![crate::stager::SizeEntry {
            path: "/opt/app".into(),
            before: 100,
            after: 50,
        }];
        let json = serde_json::to_value(&r).unwrap();

        assert_eq!(
            sorted_keys(&json),
            [
                "archive",
                "entrypoint",
                "interpreter",
                "libc",
                "packages",
                "pushed",
                "sbom",
                "scan",
                "signed",
                "size",
                "smoke_ok",
                "source",
                "staged_dir",
                "sysroot",
                "tag",
                "timings",
                "warnings",
            ]
        );
        // `packages` is null in the sample; its element shape is pinned from the type.
        let package = serde_json::to_value(crate::packages::Package {
            name: "libc6".into(),
            version: "2.41-12".into(),
            arch: "amd64".into(),
            source: "glibc".into(),
            kind: "deb",
            files: vec!["/usr/lib/x86_64-linux-gnu/libc.so.6".into()],
        })
        .unwrap();
        assert_eq!(
            sorted_keys(&package),
            ["arch", "files", "name", "source", "type", "version"]
        );
        // `source` is null in the sample too (a file was packed); a built program's is pinned
        // from the type, with the values a consumer matches on.
        let source = serde_json::to_value(sample_source()).unwrap();
        assert_eq!(
            sorted_keys(&source),
            [
                "builder",
                "digest",
                "ecosystem",
                "name",
                "spec",
                "verified",
                "version",
            ]
        );
        assert_eq!(source["ecosystem"], "go");
        assert_eq!(source["verified"], serde_json::json!(["go-sumdb"]));
        assert_eq!(
            sorted_keys(&json["timings"]),
            [
                "deliver_ms",
                "fetch_ms",
                "resolve_ms",
                "sbom_ms",
                "scan_ms",
                "sign_ms",
                "smoke_ms",
                "stage_ms",
                "total_ms",
            ]
        );
        assert_eq!(
            sorted_keys(&json["size"]),
            ["entries", "stripped", "total_after", "total_before", "upx"]
        );
        assert_eq!(
            sorted_keys(&json["size"]["entries"][0]),
            ["after", "before", "path"]
        );
        assert_eq!(
            sorted_keys(&json["scan"]),
            [
                "critical",
                "high",
                "low",
                "medium",
                "negligible",
                "total",
                "unknown"
            ]
        );
    }

    #[test]
    fn text_report_renders_the_key_lines() {
        let text = sample_report().to_text();
        assert!(text.contains("warning: NSS module not found"));
        assert!(text.contains("loaded image scratchsmith/app:packed"));
        assert!(text.contains("smoke-run ok"));
        assert!(text.contains("200 -> 123"));
        assert!(text.contains("loader /lib64/ld-linux-x86-64.so.2"));
    }

    #[test]
    fn an_elf_with_no_pt_interp_reports_no_loader() {
        // No PT_INTERP means no loader to name, which is the static-binary case and also a
        // shared object. The JSON says null rather than an empty string, and the text says
        // nothing at all.
        let mut r = sample_report();
        r.interpreter = None;
        assert!(!r.to_text().contains("loader"));
        let json = serde_json::to_value(&r).unwrap();
        assert!(json["interpreter"].is_null());
    }

    #[test]
    fn text_report_escapes_the_loader_path() {
        // PT_INTERP is a raw string out of the packed binary.
        let mut report = sample_report();
        report.interpreter = Some("/lib64/ld.so\nerror: forged\x1b[2J".into());
        let text = report.to_text();
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(
            text.contains("loader /lib64/ld.so\\nerror: forged\\u{1b}[2J"),
            "{text}"
        );
    }

    #[test]
    fn text_report_renders_a_pushed_reference() {
        let report = PackReport {
            pushed: Some("ghcr.io/you/app:latest".into()),
            ..sample_report()
        };
        assert!(report.to_text().contains("pushed ghcr.io/you/app:latest"));
    }

    #[test]
    fn text_and_json_report_a_signed_digest() {
        let mut report = sample_report();
        report.signed = Some("ghcr.io/you/app@sha256:abc".into());
        assert!(report
            .to_text()
            .contains("signed ghcr.io/you/app@sha256:abc"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["signed"], "ghcr.io/you/app@sha256:abc");
    }

    #[test]
    fn text_and_json_report_vulnerability_counts() {
        let mut report = sample_report();
        report.scan = Some(crate::supplychain::ScanSummary {
            critical: 1,
            high: 2,
            medium: 0,
            low: 3,
            negligible: 0,
            unknown: 1,
            total: 7,
        });
        let text = report.to_text();
        assert!(text.contains("vulnerabilities: 7 total"));
        assert!(text.contains("critical=1, high=2"));
        // The breakdown includes unknown so the parts reconcile with the total (1+2+0+3+0+1 = 7).
        assert!(text.contains("negligible=0, unknown=1"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["scan"]["total"], 7);
        assert_eq!(json["scan"]["critical"], 1);
        assert_eq!(json["scan"]["unknown"], 1);
    }

    #[test]
    fn parse_size_handles_bytes_decimal_and_binary_units() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("10MB").unwrap(), 10_000_000);
        assert_eq!(parse_size("10MiB").unwrap(), 10_485_760);
        assert_eq!(parse_size("2.5MB").unwrap(), 2_500_000);
        assert_eq!(parse_size("512KiB").unwrap(), 524_288);
        assert_eq!(parse_size(" 1G ").unwrap(), 1_000_000_000);
        assert_eq!(parse_size("100b").unwrap(), 100);
    }

    #[test]
    fn parse_size_rejects_junk() {
        assert!(parse_size("abc").is_err());
        assert!(parse_size("10furlongs").is_err());
        assert!(parse_size("-5MB").is_err());
    }

    #[test]
    fn human_size_picks_a_readable_unit() {
        assert_eq!(human_size(8_400_000), "8.4 MB");
        assert_eq!(human_size(1_500_000_000), "1.5 GB");
        assert_eq!(human_size(2_048), "2.0 KB");
        assert_eq!(human_size(512), "512 B");
    }

    #[test]
    fn text_report_renders_a_staged_dir() {
        let report = PackReport {
            staged_dir: Some("/out/rootfs".into()),
            ..sample_report()
        };
        assert!(report.to_text().contains("staged to /out/rootfs"));
    }

    #[test]
    fn index_report_renders_text_and_json() {
        let report = IndexReport {
            pushed: "ghcr.io/you/app:1.0".into(),
            manifests: vec![
                IndexManifest {
                    source: "ghcr.io/you/app:1.0-amd64".into(),
                    platform: "linux/amd64".into(),
                    digest: "sha256:aaa".into(),
                },
                IndexManifest {
                    source: "ghcr.io/you/app:1.0-arm64".into(),
                    platform: "linux/arm64".into(),
                    digest: "sha256:bbb".into(),
                },
            ],
            signed: Some("ghcr.io/you/app@sha256:idx".into()),
            warnings: vec![],
        };
        let text = report.to_text();
        assert!(text.contains("pushed index ghcr.io/you/app:1.0"));
        assert!(text.contains("linux/amd64 sha256:aaa (ghcr.io/you/app:1.0-amd64)"));
        assert!(text.contains("signed ghcr.io/you/app@sha256:idx"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["pushed"], "ghcr.io/you/app:1.0");
        assert_eq!(json["manifests"][1]["platform"], "linux/arm64");
        assert_eq!(json["signed"], "ghcr.io/you/app@sha256:idx");
    }

    #[test]
    fn index_report_text_escapes_a_crafted_platform() {
        // The platform is os/arch/variant out of a config blob the registry served. One with
        // a newline, a carriage return, a terminal escape, a line separator or a bidi
        // isolate must stay on its own line of the report, as text.
        let forged = "linux/amd64\nsigned evil\r\x1b[2J\u{2028}\u{2067}";
        let report = IndexReport {
            pushed: "ghcr.io/you/app:1.0".into(),
            manifests: vec![IndexManifest {
                source: "ghcr.io/you/app:1.0-amd64".into(),
                platform: forged.into(),
                digest: "sha256:aaa".into(),
            }],
            signed: None,
            warnings: vec![],
        };
        let text = report.to_text();
        assert!(
            text.lines().all(|l| !l.chars().any(breaks_a_line)),
            "{text:?}"
        );
        assert_eq!(
            text,
            "pushed index ghcr.io/you/app:1.0\n  \
             linux/amd64\\nsigned evil\\r\\u{1b}[2J\\u{2028}\\u{2067} \
             sha256:aaa (ghcr.io/you/app:1.0-amd64)"
        );

        // The JSON keeps the real value, as the graph report does.
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["manifests"][0]["platform"], forged);
    }

    #[test]
    fn a_raw_warning_cannot_break_a_text_report_line() {
        // TASK-338 (F45). A warning builder that quotes an untrusted path raw would let it
        // forge a line of the report; the text report escapes any such warning whole.
        let forged = "--add-file: /etc/x links to a\nerror: forged\x1b[2J";
        let mut pack = sample_report();
        pack.warnings = vec![forged.into(), "an honest warning".into()];
        let index = IndexReport {
            pushed: "ghcr.io/you/app:1.0".into(),
            manifests: vec![],
            signed: None,
            warnings: vec![forged.into()],
        };
        for text in [pack.to_text(), index.to_text()] {
            assert!(
                text.lines().all(|l| !l.chars().any(breaks_a_line)),
                "{text:?}"
            );
            assert!(
                text.contains("warning: --add-file: /etc/x links to a\\nerror: forged\\u{1b}[2J\n"),
                "{text:?}"
            );
        }
        assert!(pack.to_text().contains("warning: an honest warning\n"));
        // The JSON keeps the value as it is.
        let v = serde_json::to_value(&pack).unwrap();
        assert_eq!(v["warnings"][0], forged);
    }

    #[test]
    fn index_report_schema_is_stable() {
        // The `index --format json` output is a SemVer-covered contract (v1.1): CI can gate
        // on it. Pin the top-level key set and the `manifests[]` sub-schema so any add,
        // remove, or rename is a deliberate change caught here, never silent drift.
        let report = IndexReport {
            pushed: "reg/app:1".into(),
            manifests: vec![IndexManifest {
                source: "reg/app:1-amd64".into(),
                platform: "linux/amd64".into(),
                digest: "sha256:aaa".into(),
            }],
            signed: None,
            warnings: vec![],
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            sorted_keys(&json),
            ["manifests", "pushed", "signed", "warnings"]
        );
        assert_eq!(
            sorted_keys(&json["manifests"][0]),
            ["digest", "platform", "source"]
        );
    }

    #[test]
    fn verify_report_schema_is_stable() {
        // `verify --format json` is a contract (v2.3): pin the key set, so an added, removed
        // or renamed field is caught here. The text-only tag digest stays out of it.
        let report = VerifyReport {
            requested: "reg/app:1".into(),
            image: "reg/app@sha256:aaa".into(),
            kind: crate::registry::ManifestKind::Image,
            identity: "^https://github\\.com/you/".into(),
            identity_is_regexp: true,
            issuer: "https://token.actions.githubusercontent.com".into(),
            signature: true,
            attestation: Some("cyclonedx".into()),
            tag_digest: Some("sha256:aaa".into()),
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            sorted_keys(&json),
            [
                "attestation",
                "identity",
                "identity_is_regexp",
                "image",
                "issuer",
                "kind",
                "requested",
                "signature"
            ]
        );
        assert_eq!(json["kind"], "image");
        let index = VerifyReport {
            kind: crate::registry::ManifestKind::Index,
            ..report
        };
        assert_eq!(serde_json::to_value(&index).unwrap()["kind"], "index");
    }

    #[test]
    fn verify_text_names_an_exact_identity() {
        let report = VerifyReport {
            requested: "reg/app@sha256:aaa".into(),
            image: "reg/app@sha256:aaa".into(),
            kind: crate::registry::ManifestKind::Image,
            identity: "me@example.com".into(),
            identity_is_regexp: false,
            issuer: "https://accounts.google.com".into(),
            signature: true,
            attestation: None,
            tag_digest: None,
        };
        assert_eq!(
            report.to_text(),
            "verified signature: reg/app@sha256:aaa\n  signed by the identity me@example.com\n  \
             issued by https://accounts.google.com\nnote: this proves who signed this image \
             digest. It does not prove that the image is safe, or that the SBOM is complete."
        );
    }

    #[test]
    fn verify_and_unpack_text_escape_every_untrusted_value() {
        // One different value per field, so a field that stays raw or goes missing is named.
        let evil = |field: &str| format!("{field}\nerror: forged\x1b[2J\u{202e}");
        let verify = |identity_is_regexp| {
            VerifyReport {
                requested: evil("requested"),
                image: evil("image"),
                kind: crate::registry::ManifestKind::Image,
                identity: evil("identity"),
                identity_is_regexp,
                issuer: evil("issuer"),
                signature: true,
                attestation: None,
                tag_digest: Some(evil("digest")),
            }
            .to_text()
        };
        let verify_fields = ["requested", "image", "identity", "issuer", "digest"];
        let unpack = UnpackReport {
            source: evil("source"),
            dir: evil("dir"),
            layers: 1,
            files: 1,
            stripped_setid: vec![],
            warnings: vec![],
        }
        .to_text();
        for (text, lines, fields) in [
            (verify(false), 5, &verify_fields[..]),
            (verify(true), 5, &verify_fields[..]),
            (unpack, 1, &["source", "dir"][..]),
        ] {
            assert_eq!(text.lines().count(), lines, "{text:?}");
            for field in fields {
                let shown = format!("{field}\\nerror: forged\\u{{1b}}[2J\\u{{202e}}");
                assert!(text.contains(&shown), "{field}: {text:?}");
            }
            for line in text.lines() {
                assert!(!line.chars().any(crate::display::breaks_a_line), "{line:?}");
            }
        }
    }

    #[test]
    fn lint_report_schema_is_stable() {
        // `lint --format json` is a contract (v2.1): pin the top-level and `hardening` key
        // sets, so an added, removed or renamed field is caught here.
        let report = LintReport {
            binary: "./app".into(),
            hardening: crate::lint::Hardening {
                pie: true,
                relro: crate::lint::Relro::Full,
                nx: true,
                canary: true,
                fortify: false,
            },
            fail_on: vec!["no-fortify".into()],
            violations: vec!["no-fortify".into()],
            libc: Some(crate::resolver::Libc::Glibc),
            fortify_detectable: true,
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            sorted_keys(&json),
            [
                "binary",
                "fail_on",
                "fortify_detectable",
                "hardening",
                "libc",
                "violations"
            ]
        );
        assert_eq!(json["libc"], "glibc");
        assert_eq!(
            sorted_keys(&json["hardening"]),
            ["canary", "fortify", "nx", "pie", "relro"]
        );
        assert_eq!(json["hardening"]["relro"], "full");
    }

    #[test]
    fn diff_report_schema_is_stable() {
        // The `diff --format json` output is a SemVer-covered contract (v1.2): CI gates on it
        // alongside `--exit-code`. Pin the top-level key set and the `added[]`/`removed[]`
        // sub-schema, so an added, removed, or renamed field is caught here, never silent drift.
        let report = DiffReport {
            added: vec![DiffFile {
                path: "lib/libnew.so.1".into(),
                size: 10,
            }],
            removed: vec![DiffFile {
                path: "lib/libgone.so.1".into(),
                size: 4,
            }],
            changed: vec!["bin/app".into()],
            size_before: 100,
            size_after: 200,
            ..Default::default()
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            sorted_keys(&json),
            [
                "added",
                "changed",
                "dirs_added",
                "dirs_removed",
                "mode_changed",
                "removed",
                "size_after",
                "size_before"
            ]
        );
        assert_eq!(sorted_keys(&json["added"][0]), ["path", "size"]);
        assert_eq!(sorted_keys(&json["removed"][0]), ["path", "size"]);
        let with_mode = DiffReport {
            mode_changed: vec![DiffMode {
                path: "bin/app".into(),
                before: "0755".into(),
                after: "0644".into(),
            }],
            ..Default::default()
        };
        let json = serde_json::to_value(&with_mode).unwrap();
        assert_eq!(
            sorted_keys(&json["mode_changed"][0]),
            ["after", "before", "path"]
        );
    }

    #[test]
    fn diff_report_text_shows_modes_and_empty_directories() {
        let report = DiffReport {
            mode_changed: vec![DiffMode {
                path: "bin/app".into(),
                before: "0755".into(),
                after: "0644".into(),
            }],
            dirs_added: vec!["tmp".into()],
            dirs_removed: vec!["var/old".into()],
            ..Default::default()
        };
        assert!(report.has_changes());
        assert_eq!(
            report.to_text(),
            "~ bin/app (mode 0755 -> 0644)\n+ tmp/ (empty directory)\n- var/old/ (empty directory)\nsize: 0 B -> 0 B (+0 B)"
        );
    }

    #[test]
    fn unpack_report_schema_is_stable() {
        // The `unpack --format json` output is a SemVer-covered contract (v1.2). Pin the exact
        // key set so an auditor scripting against an image it did not build cannot break on a
        // silent rename.
        let report = UnpackReport {
            source: "app.tar".into(),
            dir: "/tmp/rootfs".into(),
            layers: 2,
            files: 17,
            stripped_setid: vec!["/usr/bin/su".into()],
            warnings: vec!["not in the JSON".into()],
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            sorted_keys(&json),
            ["dir", "files", "layers", "source", "stripped_setid"]
        );
    }

    // The `--format json` contract: each report's JSON Schema, as serde writes it, against
    // its golden. See `check_schema_goldens` for the failure and the regen. The list is
    // `json_reports!`.
    #[test]
    fn report_schema_goldens_match() {
        crate::test_support::check_schema_goldens(report_schemas());
    }

    pub(super) fn schema<T: schemars::JsonSchema>() -> serde_json::Value {
        let generator = schemars::generate::SchemaSettings::default()
            .for_serialize()
            .into_generator();
        serde_json::to_value(generator.into_root_schema_for::<T>()).unwrap()
    }

    // schemars writes a unit enum three ways, by which variants have a doc comment. The
    // goldens must not see the difference.
    #[test]
    fn a_schema_enum_reads_the_same_whatever_its_doc_comments() {
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        enum NoneDocumented {
            C,
            A,
            B,
        }
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        enum OneDocumented {
            C,
            /// Documented.
            A,
            B,
        }
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        enum AllDocumented {
            /// Documented.
            C,
            /// Documented.
            A,
            /// Documented.
            B,
        }
        let raw = [
            serde_json::to_value(schemars::schema_for!(NoneDocumented)).unwrap(),
            serde_json::to_value(schemars::schema_for!(OneDocumented)).unwrap(),
            serde_json::to_value(schemars::schema_for!(AllDocumented)).unwrap(),
        ];
        // The three shapes the fold handles, so the test cannot pass on one shape alone.
        assert!(raw[0].get("enum").is_some(), "{}", raw[0]);
        assert!(raw[1]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i.get("enum").is_some()));
        assert!(raw[2]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i.get("const").is_some()));
        for mut schema in raw {
            crate::test_support::normalize(&mut schema);
            assert_eq!(
                schema,
                serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "enum": ["A", "B", "C"],
                    "type": "string",
                })
            );
        }
    }
}
