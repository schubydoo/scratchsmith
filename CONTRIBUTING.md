# Contributing to Scratchsmith

Thanks for your interest! Scratchsmith is a Rust CLI that packs a prebuilt **dynamic
glibc or musl Linux** ELF binary (plus its resolved shared libraries), or a Go program it builds
from its module (`pack go`), into a minimal `FROM scratch` OCI image. This guide covers how to
propose changes.

Report bugs and request features through the [issue tracker][issues] first. For a bug,
use the Bug Report template. For an idea, use the Feature Request template.

[issues]: https://github.com/schubydoo/scratchsmith/issues

## Scope

Scratchsmith deliberately targets prebuilt **dynamic** binaries: glibc, and musl/Alpine on
x86_64. With `--sysroot`, it packs an x86_64 or aarch64 glibc binary on a host of the other
architecture, from a root of the binary's own. `pack go` also builds a Go program from its
module, with cgo off (on with `--cgo`), and packs it. It does **not** pack musl binaries for
other architectures or from a `--sysroot`, or build programs from source beyond that one Go
path. Please check a proposal against that scope.

## Development setup

You need a stable Rust toolchain (the crate builds on MSRV **1.96**). **One** external tool is
required for `cargo test` to pass. The suite *fails* (not skips) without it:

- **`ldconfig`** (glibc `libc-bin`): the glibc stager/pack tests regenerate the loader cache
  and bail without it. It is normally already present on any glibc system, so this rarely
  bites. A stripped container image is one place it can be missing. A musl pack never calls
  it, since musl reads no loader cache.

On your own machine, everything else is optional. If the tool is absent, these tests **skip**
and `cargo test` still passes:

- a C compiler (`cc`) and `musl-gcc`: build the resolver / lint / musl fixtures
- Docker: the end-to-end pack/run tests
- `strip` (binutils): the `--strip` test
- `upx`: the compression tests
- `cosign` with `sign --signing-config`: the test that signs a pushed image with a local key
- `tini`: the `--init` tests. With `tini` absent, a companion test instead checks that
  `--init` *fails loudly*.
- `jq`: the test of the documented comparison of two `unpack` reports
- unprivileged user namespaces (`unshare -r`): the differential pack-and-run tests, and with a
  pid namespace (`unshare -Urpf --mount-proc`) the signal test of scratchsmith as PID 1
- `go`: the `pack go` build tests in `tests/pack_go.rs` (the `--cgo` one also needs `cc`), and the
  comparison with Go's pattern match in `src/fetch.rs`, which also reads Go's source
- a kernel `openat2` that answers (Linux 5.6 or later, not blocked by seccomp): the `unpack`
  fast-path tests, and the resolver tests that compare its in-root walk with `openat2`

**In CI, some of those stop being optional.** A skipped test is recorded as a pass. A runner
that loses a tool then reports a green suite having run nothing.

These are strict in CI:

- a `cosign` with `sign --signing-config`
- `cc`, `go`, and from `musl-tools`: `musl-gcc`, musl's loader at `/lib` and its `libc.so`
- `strip`, `upx`, Docker, `getent`, `jq`, `localedef`, `mkfifo`, `setsid`, `sleep`, `syft`,
  `unshare -r` and `unshare -Urpf --mount-proc`
- the binaries `/usr/bin/id`, `/usr/bin/bash` and `/usr/bin/touch`, and a host `libc.so.6`
- a dpkg database (`dpkg-query` with `/var/lib/dpkg/status`)
- the arm64 cross compiler `aarch64-linux-gnu-gcc` (`gcc-aarch64-linux-gnu`) and `qemu-aarch64`
  (`qemu-user`)
- a non-root user
- a tmpfs at `/dev/shm`
- the CA bundle at `/etc/ssl/certs/ca-certificates.crt`
- `libnss_files.so.2` beside the host libc
- the `docker buildx` plugin
- `/etc/debian_version` (from `base-files`)
- the host timezone at `/etc/localtime`
- a kernel `openat2` that answers (Linux 5.6 or later, not blocked by seccomp)
- a `/proc/<pid>/wchan` that names what a process waits for

A missing one **fails** the
test instead of skipping it. The workflow installs or guarantees all of them, so a miss there
is a broken runner. If the `CI` environment variable holds anything other than an opt-out word,
the strict gate turns on. The opt-out words are `0`, `false`, `no`, `off` and the empty string,
in any case.

`tini`, `busybox`, the `registry:2` pull, Docker's containerd image store, the host locale
sources and the host's `os-release` stay optional everywhere. So do the other host libraries that
some tests borrow, such as `libz.so.1` and `libm.so.6`. The x86_64-only `$PLATFORM` CPU-name test
skips on other architectures. `skopeo` is optional in the PR suite, but the ignored distro-image
tests (below) fail without it when the strict gate is on.

If your own machine has `CI` set for an unrelated reason, set `SCRATCHSMITH_NO_CI_GATE=1` to
get the local behavior back. That variable reads by the same opt-out words, so an empty value
does not turn the gate off. The gate lives in `src/test_support.rs`, which the unit tests,
`tests/common` and the golden tests share.

The `--sbom` test is a special case. It runs with `syft` and without it. With `syft` present,
the test asserts success. With `syft` absent, it asserts a clean "missing syft must fail"
error. On your own machine the suite is green either way. The `--packages` tests that write a real
SBOM need `syft`, so in CI a missing `syft` fails them.

`tests/differential.rs` uses the real glibc loader as the reference. It compiles random library
layouts with `cc`, packs each one, and runs the packed rootfs in a chroot. If `pack` exits 0, the
program must start. Every PR that is ready for review runs 64 fixed cases, and the nightly
`differential.yml` workflow runs thousands from a new seed. A failure prints the seed of each
broken case. To repeat one, set `SCRATCHSMITH_DIFF_SEED=<seed>` and `SCRATCHSMITH_DIFF_CASES=1`.

`tests/differential_musl.rs` does the same for musl, with `musl-gcc` and musl's own loader as the
reference. Its layouts reach the musl rules that real Alpine programs almost never use, such as
an inherited RUNPATH, an object with both RPATH and RUNPATH (musl reads only RUNPATH), a libc
alias like `libpthread.so.0`, and a search path dropped for a `$LIB` token. On each case that
musl runs, `graph` must also resolve exactly the files that `ld-musl-x86_64.so.1 --list` maps.
The nightly workflow sweeps it too, and the same two variables repeat a case.

The three `a_root_from_a_distro_image` tests in `tests/pack.rs` follow the distro-image recipes in
`docs/usage.md`. They need `skopeo` and the network, and one needs `gcc-aarch64-linux-gnu`, so they
are ignored in the PR suite. `distro-image.yml` runs them weekly and on a PR that changes
`tests/pack.rs` or the workflow itself. Run them by hand with
`cargo test --test pack -- --ignored a_root_from_a_distro_image`.

`arm64.yml` packs and runs images on a native arm64 runner each week. On a PR, arm64
programs run only under qemu, in `tests/cross_arch.rs`. So if you change arm64 behavior, ask a
maintainer for a run of `arm64.yml`.

```sh
git clone https://github.com/schubydoo/scratchsmith
cd scratchsmith
cargo build
cargo test            # ldconfig required; other tool-specific tests skip if absent
                      # (in CI they fail instead — see above)
cargo run -- doctor   # shows which external tools are present
```

## The invariants

A change that breaks one of these is wrong, even with every test green:

- **Fail loud, never silently.** A missing library/loader, a musl binary on an architecture
  other than x86_64, glibc and musl mixed in one image, or a missing external tool exits
  non-zero with a fix hint. It is never a silent skip that ships a broken image.
- **Determinism over host-trust.** Resolution emulates the binary's loader, glibc's `ld.so` or
  musl's. It never scrapes host `ldd` / `ld.so.cache` / `LD_LIBRARY_PATH`.
- **Non-root + reproducible by default.** Images default to a non-root user, and layers are
  built deterministically.
- **Do not overstate.** Docs must not claim a capability the code does not have.
- **Do not break the contract silently.** The CLI flags and positionals, `scratchsmith.toml`
  keys, `--format json` fields, the `[hooks]` environment variables, the GitHub Action's inputs
  and outputs, and exit codes are SemVer-stable within a major version. Change them
  additively in a minor. A removal, rename, or default change is a **major** change, and it
  first goes through the deprecation cycle (keep it working, warn on stderr). Two narrow
  exceptions need no deprecation cycle in a minor or patch. The security exception refuses input
  that is the attack itself, or a flag combination whose gate passes what it never checked, that
  no working image or gate depends on. The fix of a wrong exit `0` turns that exit `0` into exit
  `1`. Neither allows a removal, a rename or a changed default. See
  **[COMPATIBILITY.md](COMPATIBILITY.md)** for both.

## Making a change

1. **Branch from `main`.** All PRs target `main`. Use a short prefixed name
   (`feat/…`, `fix/…`, `docs/…`, `ci/…`). External contributors: **fork** the repo and
   branch there. You do not have push access here. The `no-changelog` label needs
   triage rights, so a maintainer applies it for you.
2. **Keep it green** before pushing:
   ```sh
   cargo fmt --all --check
   cargo clippy --all-targets --all-features -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --document-private-items
   cargo test --all-features
   typos                 # spelling; false positives go in _typos.toml
   cargo deny check      # licenses/advisories
   # when you change a workflow or a composite action (CI adds --online=strict):
   uvx --from arbitre==3.1.0 arbitre --strict-exit --shellcheck shellcheck
   ```
   `Cargo.toml` turns on the `clippy::pedantic` lints for the main crate, and `fuzz/Cargo.toml`
   for the fuzz targets, so clippy fails on a new hit. Fix the hit if you can. If the code is
   better as it is, put `#[allow(clippy::<lint>)]` on that one item, with the reason in a comment
   beside or above it.
   CI runs all of these plus an MSRV build, coverage (**≥ 90%** lines), and `cargo audit`. It
   also builds the static musl binary, runs ShellCheck on `install.sh` and installs the latest
   release with it through curl and through wget, tests that it refuses a missing or bad
   signature bundle, runs clippy on the fuzz targets (see `fuzz/README.md`), tests the shell
   completions, and packs and runs three real third-party tools
   (`pack real tools`). `pack on Alpine (musl)` runs the static binary in Alpine, checks its
   graphs against musl's loader, and packs and runs curl with `--ca-certs`. It rejects a
   hand-rolled test skip: use `skip_required` or `skip_optional` from `src/test_support.rs` (or the
   `required!`/`optional!` macros in unit tests). The secret scan, workflow lint (arbitre) and
   CodeQL gates run too.
   Each job that sets up Rust uses the version that builds the release, pinned in
   `.github/actions/release-build/action.yml`. The exceptions are the MSRV build, the weekly
   `rust-stable-canary.yml` on the newest stable Rust, and the fuzzing builds on nightly. A new
   workflow needs a `setup-rust-toolchain` step with the same value.
   `scripts/check_rust_toolchains.py` fails on another value, but it cannot see a job that runs
   cargo with no such step, on the Rust of the runner.
   A new file under `src/` needs a component in `codecov.yml`, unless its folder is listed there.
   `scripts/check_codecov_components.py` checks this.
   `scripts/check_doc_lists.py` compares lists in the docs with the code, such as the
   architecture map in `AGENTS.md`. `scripts/check_markdown_links.py` checks the links in the
   Markdown files that lead to a file or heading of this repository, and
   `scripts/check_changesets.py` checks the changesets. Where a script cannot be sure, it only
   warns. Any other fault fails the `lint` job.
   Two scripts only print, for you to judge: `scripts/removed_names.py` lists the places that still
   name a function, type or constant (Rust or Python) or a Rust module that your branch removed.
   `scripts/prose_words.py` counts the net words of prose that your
   branch adds.
   On a draft PR, only the PR title, changeset note, secret scan, workflow lint and CodeQL
   checks run. `ci required checks passed` fails on a draft on purpose. Mark
   the PR ready for review to start the rest of CI.
   `tests/docs_coverage.rs` fails when a long flag, a `scratchsmith.toml` key, or an action
   input or output reaches no doc. Document it in the same PR (see the test for where).
   `tests/cli_surface.rs` and `tests/usage_spec.rs` pin the CLI surface in golden files. After a
   reviewed CLI change, regenerate both with `BLESS=1 cargo test --test cli_surface --test usage_spec`.
   Neither golden records help text, so a help edit needs no regen.
   The JSON Schemas of the `--format json` reports and of `scratchsmith.toml` are goldens too,
   `tests/*.schema.json`. After a reviewed report or config change, regenerate them with
   `BLESS=1 cargo test --lib schema_golden`. Doc comments are not in them. A new `--format json`
   report (a new `emit` call) gets a line in `json_reports!` in `src/report.rs`, and does not
   compile without one. Under `CI`, each golden check refuses `BLESS`.
   The `usage diff (CLI contract)` job compares the regenerated `tests/scratchsmith.usage.kdl`
   with the spec of the last release and fails on a breaking change. Such a change needs the
   deprecation cycle in [COMPATIBILITY.md](COMPATIBILITY.md). The removal at the end of that
   cycle, in a major, and a security-exception refusal land with a re-baseline in the same PR: copy
   `tests/scratchsmith.usage.kdl` over `tests/scratchsmith.released.usage.kdl`. The job then
   prints a warning that the released spec changed, and the maintainer reviews it.
   The job also compares the inputs and outputs of `action.yml` with `tests/action.released.yml`,
   under the same rules. There, a re-baseline copies `action.yml` over the released file.
   After a usage version bump, regenerate `tests/scratchsmith.usage.kdl` with
   `BLESS=1 cargo test --test usage_spec`. Then regenerate the released spec from the last tag.
   Export the tag to a temporary worktree. Copy the current `Cargo.toml`, `Cargo.lock`,
   `src/test_support.rs` and `tests/usage_spec.rs` into it, and run
   `BLESS=1 cargo test --test usage_spec usage_spec_matches_the_golden` there. Then copy its
   `tests/scratchsmith.usage.kdl` over `tests/scratchsmith.released.usage.kdl`.
3. **Add a changeset** for any user-facing change (see below).
4. Open the PR and fill in the template.

## Conventional PR titles

The repo **squash-merges**, so the PR **title** becomes the commit subject. It must
follow [Conventional Commits][cc], and CI enforces that. Allowed types: `feat`, `fix`,
`perf`, `security`, `revert`, `docs`, `chore`, `ci`, `build`, `test`, `refactor`,
`style`. Example: `feat: add --sbom-format spdx-json`.

[cc]: https://www.conventionalcommits.org

## Changesets (release notes)

Releases are **changesets-only**, driven by [knope][knope]: every user-facing change
ships a `.changeset/*.md` fragment, and those fragments (not commit messages) drive both
the version bump and `CHANGELOG.md`.

```sh
knope document-change    # scaffolds .changeset/<slug>.md
```

…or hand-write a fragment with front-matter `default: patch|minor|major|perf|security|deprecated`
and a one-line summary as a heading. A `major` fragment bumps the major version, so read
[COMPATIBILITY.md](COMPATIBILITY.md) before you write one. A deprecation ships two fragments:
one `minor` for the warning that it adds, and one `deprecated` for the notice.

Internal-only PRs (CI, refactor, tests, docs with no behavior change) need no fragment.
A docs-only PR needs none even when users read those docs (`README.md`, `docs/`). Apply the
**`no-changelog`** label instead. Never hand-edit `CHANGELOG.md`. It is generated.

> Releases are **live** (the `KNOPE_ENABLED` flow is on). The `chore: prepare release …` PR
> picks up a merged fragment, and that fragment ships once the PR merges. The check for a
> missing fragment is **advisory**: a non-blocking sticky-comment nudge. Add a fragment anyway,
> because fragments are the source of truth for the version bump and `CHANGELOG.md`. A malformed
> fragment fails the `lint` job.

[knope]: https://knope.tech

## Review

Every PR that is ready for review runs CI (a draft runs only the checks listed under
"Keep it green"). To request a second-opinion pass, comment `@claude review`
(maintainer-only). Merge does **not** require an approving review
(`required_approving_review_count: 0`, because this is a solo project). Merge **does**
require all review threads resolved and the required checks green. Be kind, and see the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the project's
[MIT License](LICENSE) (inbound = outbound).
