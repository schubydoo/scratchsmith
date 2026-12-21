# Scratchsmith — agent guide

Daemonless supply-chain packager. It takes a prebuilt **dynamic glibc or musl** Linux ELF
(musl on x86_64 only), or builds a Go program from its module first (`pack go`, cgo off unless
`--cgo`), and produces a minimal, non-root `FROM scratch` OCI image with an SBOM
and an ELF-hardening lint. With `--push --sign` it also signs the image with cosign. Rust
CLI. See `README.md` for the product story and `CONTRIBUTING.md` for the flow.

## Critical commands

- **Test**: `cargo nextest run` (or `cargo test`). Docker integration tests pack `/usr/bin/id`.
- **Lint gates (all required in CI)**: `cargo fmt --all --check` · `cargo clippy --all-targets --all-features -- -D warnings` · `cargo deny check` · `typos`.
- **Workflow lint** (after a change to a workflow or a composite action, including the root `action.yml`): `uvx --from arbitre==3.1.0 arbitre --strict-exit --shellcheck shellcheck`. CI runs it in `security.yml` and adds `--online=strict`.
- **Coverage**: `cargo llvm-cov --fail-under-lines 90`. Patch target 80%. Run **`/patch-coverage`** before every PR push. NOTE: `cargo llvm-cov --lib` badly understates `pack.rs` (~13% vs ~92%) because it skips the integration tests. Trust the codecov patch number.
- **musl-static build**: `cargo zigbuild --target x86_64-unknown-linux-musl` checks the link (what CI's `build (static musl)` job runs; needs `cargo-zigbuild` + `ziglang`). The byte-reproducible shipped artifact comes from `scripts/build-release-binary.sh x86_64-unknown-linux-musl` (see `REPRODUCE.md`).
- **MSRV**: 1.96. The `msrv` CI job builds with `toolchain: 1.96.0`. Release binaries use the toolchain pinned in `.github/actions/release-build/action.yml`.

## Architecture map

- `src/resolver.rs`: `ld.so`-faithful dependency resolution (RPATH/RUNPATH/`$ORIGIN`, interpreter, sonames), with a separate backend that follows musl's loader rules. `--sysroot` reads everything under a root (`canonical_in`). Never scrapes host `ldd`/cache.
- `src/stager.rs`: copies interpreter + libs, recreates soname symlinks, regenerates `ld.so.cache` (dynamic glibc only, by the host's `ldconfig`, or `src/ldcache.rs` for a foreign-arch `--sysroot` pack; musl gets an `ld-musl-*.path` file when needed), stages glibc NSS/passwd (musl gets passwd and group only).
- `src/image.rs`: reproducible layer/config, plus the container-engine load (`--runtime` docker/podman/nerdctl) and `write_oci_archive`.
- `src/registry.rs`: daemonless `--push`, the `index` subcommand (multi-arch image index) and `verify`'s digest lookup via `oci-client`. Docker-config auth includes the identity-token OAuth2 exchange.
- `src/pack.rs`: orchestration. Delivery goes through a `Sink` enum (`Rootfs`/`EngineLoad`/`OciArchive`/`Push`).
- `src/supplychain.rs`: SBOM (syft), scan (grype) + image signing/attestation and `verify`'s checks (cosign), shelled out.
- `src/packages.rs` + `src/rpm.rs`: `--packages`, which package owns each bundled file (dpkg, rpm), and the records for the SBOM and the image.
- `src/watch.rs`: `pack --watch`.
- `src/hooks.rs`: `[hooks]`, the user's commands before and after `pack`, run through `proc::run_streaming`.
- `src/fetch.rs`: `pack go`, which builds a Go program with the host's `go install` before the pack. `src/proc.rs` runs a child in its own process group, streams its output to stderr (through the hook filter for a hook), and kills the group at a time limit. It forwards SIGINT, SIGTERM, SIGHUP and SIGQUIT to the running child's group. A child that leads no group (`cosign sign`/`attest`) gets only a forwarded SIGTERM or SIGHUP, since the terminal already sent it SIGINT or SIGQUIT. After a 2 s grace it sends SIGKILL, then ends by the signal. Its `own_group`/`dies_with_scratchsmith`/`wait_within` also run `src/supplychain.rs`'s tools. `src/doctor.rs`'s version probes use `own_group`, `spawn_watched`, `try_reap`/`reap` and `kill_group`. `src/rpm.rs` runs `rpmdb --exportdb` in a group of its own by `process_group(0)`, with no parent-death SIGKILL (the Berkeley DB lock risk), and uses `spawn_watched`, `wait_within`, `reap`, `kill_group` and `read_tail_into`.
- `src/actions.rs`: under GitHub Actions, rewrites workflow commands in scratchsmith's output and its children's (a hook keeps a line-start `::add-mask::`), and writes whole lines under one lock. There, a command's failed write to stdout exits 1 (a usage error stays 2). clap's `--help`, `--version` and parse-error output is not covered. An archive on stdout or stderr (`--oci-archive /dev/stdout`) goes past the filter through `raw_output`: exact to a regular file or the null device, and to any other stream only until the first workflow command, which fails the pack (decision-126).
- `src/verbose.rs`: the global `--verbose` decision lines (used by the resolver, the stager and the registry push).
- `src/display.rs`: the escaping helpers for untrusted names in output (`printable`, `escape_for_display`, `breaks_a_line`, `escape_if_line_breaking`), the main defense against forged output lines.
- `src/error.rs`: `UsageError` (a command-line refusal that `main` exits 2 for), `usage` and `is_usage`. A leaf module, so the core modules raise it without depending on `cli`, which re-exports it.
- `src/tempdir.rs`: `private_tempdir`, the owner-only (0700) temporary directory whatever the umask, the fix for TASK-327, 359 and 377. Its own module, so the fix has one place to audit. `rpm`, `fetch`, `pack` and `image` use it.
- `src/test_support.rs`: `skip_required`/`skip_optional`, the only allowed test skips, and the CI strict-skip gate. It also holds `ended` (a stopped process is gone) and the `required!`/`optional!` probe macros for unit tests. Its `check_schema_goldens` compares the contract's JSON Schema goldens.
- `src/platform.rs`: the `os/arch[/variant]` value of `unpack --platform`, and the Docker OS/arch/variant alias table (`normalized`) that `unpack`'s `manifest.json` cross-check uses too.
- `src/{graph,diff,unpack,verify}.rs`: the `graph`, `diff`, `unpack` and `verify` subcommands. `unpack` reads untrusted image layers.
- `src/{cli,lint,doctor,report,config}.rs` · `tests/`: integration tests.

## Hard rules

- **IMPORTANT: Every change is a PR.** Never commit to `main`. Squash-merge, use a **conventional PR title**, and **resolve every review thread** (the ruleset blocks merge otherwise). An internal-only PR (CI, **refactor**, tests, non-user-facing docs) needs no `.changeset/*.md` fragment, and gets the `no-changelog` label instead. The list matches `CONTRIBUTING.md`, which leads. A refactor that touches `src/` still counts as internal-only, which is exactly what that label is for.
- **YOU MUST keep the musl-static build working**: TLS is **rustls + aws-lc-rs only, never OpenSSL or native-tls**. Add a networking dep only with oci-client's exact TLS feature. Then check the build with `cargo zigbuild` (musl).
- **IMPORTANT: never Renovate-bump the MSRV.** To raise it, change these together: `Cargo.toml` `rust-version`, the `msrv` CI job (its `toolchain:`, `name:` and comments), and the README badge and its release-notes link, plus the MSRV named in `CONTRIBUTING.md`, `docs/installation.md`, `.github/claude-review-instructions.md` and this file, and the comments in `.clusterfuzzlite/build.sh`, whose `coverage_nightly` pin must stay at or above the MSRV. Never raise it through a CI dep bump.
- **Never hand-edit `CHANGELOG.md`**. knope generates it from `.changeset/*.md` fragments, one per user-facing change. A `.changeset/README.md` aborts `prepare-release`.
- **Release footgun (shipped v0.1.4 by mistake): `knope-prepare` runs on every push to `main` without the override**. To cut a release with `override_version`, merge the release PR **alone**. Any other merge in between re-runs prep and downgrades it. The `release-pinned` label now guards this. Re-dispatch to change a pinned PR. If the two `tests/*.usage.kdl` specs differ on the release PR, the `usage diff` job fails. That catches a pinned PR that missed a later CLI merge.
- If `audit · deny` CI fails with a RustSec advisory-db **fetch** error, that is a transient flake. Run `gh run rerun <id> --failed`. It is not a real advisory.
- **Use `command grep` for repo-wide or negative searches**. The shimmed `grep` silently skips gitignored paths (`scratch/`, `.claude/`), so a plain `grep` cannot prove a negative. The `@claude review` agent is the exception: its workflow refuses every shell command outside its exact list, so it searches with the Grep and Glob tools. A CI checkout has no gitignored paths.
- **`clippy.toml` bans the folder-making `tempfile` calls and `escape_debug`** (`str::` and `char::`). Only `private_tempdir`, `escape_for_display`, the unit test modules, the integration test crates and the fuzz targets carry its commented `#[allow(clippy::disallowed_methods)]`. Never add that allow to another production item. Use `crate::tempdir` or `crate::display` instead.
- All GitHub Actions are **SHA-pinned** (enforced). Renovate auto-merges github-actions minor/patch/digest. Its rules live in the shared `schubydoo/renovate-config` preset, not here.
- **Fuzz the untrusted-input boundary.** Some `pub fn` items consume untrusted external bytes, such as `resolver::parse_elf_info`, `lint::hardening_from_bytes`, `resolver::resolve_with`, `rpm::header_names`, `packages::parse_dpkg_output`, `ldcache::parse` and `fetch::parse_source_spec`. A new one gets a fuzz target added or extended under `fuzz/fuzz_targets/` in the **same PR**. Put token literals in a `fuzz/<target>.dict` for code that branches on specific strings. `fuzz/` is a workspace member outside `default-members`: it shares `Cargo.lock`, but the main build never compiles it. So the required **`fuzz harness check`** job (`cargo check` on it) is what catches a fuzz target broken by an API change. Run cargo-fuzz from `fuzz/` (see `fuzz/README.md`). The weekly `cflite_cron` report tracks reach. Do not gate on the percentage, because it drifts with the corpus.
- **Do not silently break the v1.0 contract** (`COMPATIBILITY.md`). The stable surfaces are the CLI flags and positionals (names/shorts/defaults/`multiple`/enum values), `scratchsmith.toml` keys, `--format json` fields, the hook environment (`SCRATCHSMITH_BINARY`, `SCRATCHSMITH_REPORT`), and exit codes. In a **minor/patch** these change **additively only**. These are **major** changes: removing or renaming a flag or key, dropping a short, changing a default, tightening validation, or removing an enum value. A flag that becomes newly required is **major** too. A **major** change starts with a **deprecation**. Keep the old surface working, warn on **stderr**, and leave the exit code unchanged. Hold that deprecation for at least the rest of the major line, then remove the surface in the next major. The security exception lets a minor or patch refuse input that is the attack itself, or a flag combination whose gate passes what it never checked, with no deprecation cycle. It covers only input that no working image depends on (for the flag combination, no working gate). The changelog lists each use under **Security**, and `docs/deprecations.md` names it (see `COMPATIBILITY.md`). `COMPATIBILITY.md` allows one more exception: a minor or patch can turn a wrong exit `0` into exit `1`. A wrong exit `0` is a run in which an operation scratchsmith attempted failed, and the run dropped the error and exited `0`. It also did not deliver what the command line asked for (its output, image, push or signature), and nothing told the user. Output that did not reach its reader, a closed pipe included, counts as not delivered. A documented tolerance, or one announced by a warning (a best-effort default, a warn-and-continue, a fallback), is behavior: to make it fail is a major change. Input that was accepted and is now refused is tightened validation, never this rule. A change between two non-zero codes is never this rule either. A crash is not an exit code, so making one exit `1` needs no exception and is not a use of this rule. Each use needs a fix changeset that names the old and the new code, and a History entry in `COMPATIBILITY.md`, which has the full rule. The **`cli_surface`** golden test flags most surface changes, but not a new clap `conflicts_with` rule or a lost `global`. The required **`usage diff`** CI job compares `tests/scratchsmith.usage.kdl` with `tests/scratchsmith.released.usage.kdl`, the spec of the last release. It fails on a breaking change, those two included. `tests/usage_spec.rs` keeps the first file current. It leaves help text out, so a help edit needs no `BLESS=1`. knope's prepare-release copies the current spec over the released one. Neither check sees a default set in code or a clap `requires` rule, so check those by hand. The schema golden unit tests, `report_schema_goldens_match` and `config_schema_golden_matches`, compare the JSON Schema of each `--format json` report and of `scratchsmith.toml` with `tests/*.schema.json` (`BLESS=1 cargo test --lib schema_golden`). `tests/docs_coverage.rs` fails when a new flag, config key or action input/output reaches no doc, so document it in the same PR. A needed `BLESS=1` regen is the cue to check that the change is not breaking. The Rust **library API is not a contract**. The `cargo-semver-checks` CI job runs only on the release PR, for information only, and the maintainer's release preflight reads its log.

## Workflow preferences

- **Surgical changes**: touch only what the task needs, match surrounding style, minimal diffs for small fixes.
- **Check before reporting**: read `git log`, `gh`, or the code itself. A status line in a doc is a cache, not truth. If tests fail, say so.
- Deferred todos go in the `scratch/` backlog. **Do not open GitHub issues unasked**.
- That `scratch/` backlog is the maintainer's local Backlog.md plan of record. It is gitignored, so a fresh clone has none. Contributors report bugs and ideas in GitHub issues, but an agent still opens no issue unasked. Never run `backlog init`, because it rewrites `AGENTS.md` and `CLAUDE.md`.
- Code comments: terse, explain the non-obvious *why*, then stop.

## What NOT to include here

Per-release state, open-PR status, and one-off task notes belong in the maintainer's scratch notes, not this file. No file-by-file dumps or generated API docs (link instead). Do not restate things an agent learns in-session.

<!-- BACKLOG.MD GUIDELINES START -->
<!-- backlog.md-instructions-version: 2.0.0 -->
## Backlog.md

This project uses Backlog.md for tasks (plans, acceptance criteria, Q&A), drafts, milestones, docs and project decisions.

- `backlog agent-instructions` — Start here for Backlog work.
- `backlog <command> --help` — Commands and options (record changes via CLI only).
<!-- BACKLOG.MD GUIDELINES END -->
