//! Coverage-audit helper (not run by default). Replays each fuzz target's on-disk corpus
//! through its real entry point so `cargo llvm-cov` reports what the fuzzers reach, scoped to
//! our own source (llvm-cov excludes dependencies by default — unlike the `ClusterFuzzLite`
//! HTML, which lists every linked crate). The tests are `#[ignore]`d so a normal `cargo test`
//! or CI run skips them (a fresh checkout has no `fuzz/corpus`).
//!
//! Grow a corpus, then read it. Run cargo-fuzz from `fuzz/` (see `fuzz/README.md`) and the
//! replay from the repo root, which reads the relative `fuzz/corpus`:
//!   `cd fuzz && cargo +nightly fuzz run parse_elf_info -- -max_total_time=60`
//!   `cd .. && cargo llvm-cov --test fuzz_corpus_replay -- --ignored`
//!
//! Only the byte-in targets are replayable here; `resolve_graph`, `unpack_structured`,
//! `ld_cache`, `pack_sysroot`, `walk_in_root`, `stage_files` and `github_archive` take
//! `Arbitrary`-structured input, so measure those with `cargo +nightly fuzz coverage` (also from
//! `fuzz/`).

// Tests may call the clippy.toml-banned methods: their fixtures need no owner-only dir or
// display escaping.
#![allow(clippy::disallowed_methods)]

use scratchsmith::fetch::github::{NamedIn, Options, Request};
use std::fs;
use std::path::Path;

#[path = "common/registry_oracle.rs"]
mod registry_oracle;

#[path = "common/image_json_oracle.rs"]
mod image_json_oracle;

fn corpus(name: &str) -> Vec<Vec<u8>> {
    fs::read_dir(Path::new("fuzz/corpus").join(name))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read(e.path()).ok())
        .collect()
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_parse_elf_info() {
    for b in corpus("parse_elf_info") {
        let _ = scratchsmith::resolver::parse_elf_info(&b);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_analyze_hardening() {
    for b in corpus("analyze_hardening") {
        let _ = scratchsmith::lint::postures_from_bytes(&b);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_unpack() {
    let tmp = tempfile::tempdir().unwrap();
    for (i, b) in corpus("unpack").into_iter().enumerate() {
        let archive = tmp.path().join(format!("a{i}.tar"));
        if fs::write(&archive, &b).is_ok() {
            let _ = scratchsmith::unpack::run(&archive, &tmp.path().join(format!("d{i}")));
        }
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_registry_parse() {
    for b in corpus("registry_parse") {
        registry_oracle::compare(&b);
        image_json_oracle::compare(&b);
        let _ = scratchsmith::registry::one_image_index(&b);
        let _ = scratchsmith::registry::select_token(&b, "fuzz");
        let _ = scratchsmith::registry::image_for(&b, &"linux/amd64".parse().unwrap());
        let _ = scratchsmith::registry::image_blobs(&b);
        let _ = scratchsmith::supplychain::require_signature(&b);
        let _ = scratchsmith::provenance::read(&b);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_registry_text() {
    for b in corpus("registry_text") {
        let _ = scratchsmith::registry::shown(&String::from_utf8_lossy(&b));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_trace_log() {
    for b in corpus("trace_log") {
        // The first four bytes are the target's chunk sizes.
        let log = b.get(4..).unwrap_or_default();
        let _ = scratchsmith::supplychain::read_trace_log(log, Path::new("/t/.tmpAb"));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_grype_config() {
    for b in corpus("grype_config") {
        // The first byte is the target's pick. No asserts.
        let (pick, text) = b.split_first().unwrap_or((&0, &[]));
        let kind = ["yaml", "json", "toml"][usize::from(pick % 3)];
        let _ = scratchsmith::supplychain::project_threshold(kind, &String::from_utf8_lossy(text));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_rpm_headers() {
    for b in corpus("rpm_headers") {
        let _ = scratchsmith::rpm::header_names(&b);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_rpm_rows() {
    for b in corpus("rpm_rows") {
        let _ = scratchsmith::rpm::row_fields(&String::from_utf8_lossy(&b));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_dpkg_output() {
    for b in corpus("dpkg_output") {
        let _ = scratchsmith::packages::parse_dpkg_output(&String::from_utf8_lossy(&b));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_apk_installed() {
    for b in corpus("apk_installed") {
        // Any path does: the target asks for files of the text itself.
        let asked = [&b"/lib/a"[..]];
        let _ = scratchsmith::packages::apk::parse_installed(&b, &asked, &["a"]);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_glibc_versions() {
    for b in corpus("glibc_versions") {
        if let Ok(versions) = scratchsmith::resolver::symbol_versions(&b) {
            for (_, version) in &versions.needed {
                let _ = scratchsmith::resolver::glibc_release(version);
            }
            for version in &versions.defined {
                let _ = scratchsmith::resolver::glibc_release(version);
            }
        }
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_source_spec() {
    for b in corpus("source_spec") {
        let _ = scratchsmith::fetch::parse_source_spec(&String::from_utf8_lossy(&b));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_go_build_info() {
    for b in corpus("go_build_info") {
        let _ = scratchsmith::fetch::parse_build_info(&String::from_utf8_lossy(&b));
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_github_spec() {
    for b in corpus("github_spec") {
        // The split of the target, with a file name and a good hash where the input has none. No
        // asserts.
        let text = String::from_utf8_lossy(&b);
        let mut parts = text.split('\0');
        let spec = parts.next().unwrap_or_default();
        let asset = parts.next().unwrap_or("tool");
        let member = parts.next().filter(|member| !member.is_empty());
        let sha256 = parts.next().filter(|hash| !hash.is_empty());
        let pattern = parts.next().filter(|pattern| !pattern.is_empty());
        let bundle = parts.next().unwrap_or("tool.sigstore.json");
        let version = parts.next().unwrap_or_default();
        let repository = parts.next().filter(|_| pattern.is_some());
        let options = Options {
            certificate_github_workflow_repository: repository.map(Into::into),
            asset: Some(asset.into()),
            member: member.map(Into::into),
            sha256: Some(sha256.map_or_else(|| "0".repeat(64), Into::into)),
            certificate_identity_regexp: pattern.map(Into::into),
            certificate_oidc_issuer: pattern.map(|_| "https://issuer.example".into()),
            bundle: pattern.map(|_| bundle.into()),
            ..Options::default()
        };
        if let Ok(request) = Request::new(spec, options, NamedIn::Config) {
            let _ = request.check_cosign_version(version.as_bytes());
        }
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_github_release() {
    for b in corpus("github_release") {
        if let Ok(release) = scratchsmith::fetch::github::parse_release(&b) {
            let _ = release.asset("tool");
            let spec = scratchsmith::fetch::github::parse_release_spec("Owner/repo@v1").unwrap();
            let _ = release.repository(&spec);
        }
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_github_bundle() {
    for b in corpus("github_bundle") {
        let _ = scratchsmith::fetch::github::require_file_signature(&b);
    }
}

#[test]
#[ignore = "coverage audit; needs a grown fuzz/corpus"]
fn replay_github_attestations() {
    for b in corpus("github_attestations") {
        let Some((form, data)) = b.split_first() else {
            continue;
        };
        // The target packs the other two forms first.
        let _ = match form % 4 {
            0 => scratchsmith::fetch::github::parse_attestations(data).map(|_| ()),
            1 => scratchsmith::fetch::github::provenance_bundle(data).map(|_| ()),
            _ => Ok(()),
        };
    }
}
