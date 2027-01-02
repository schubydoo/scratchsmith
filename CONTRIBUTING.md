# Contributing to Scratchsmith

Thanks for your interest! Scratchsmith is a Rust CLI that packs a prebuilt **dynamic glibc or
musl Linux** ELF binary (plus its resolved shared libraries), a Go program it builds from its
module (`pack go`), or a GitHub release file (`pack github`), into a minimal `FROM scratch` OCI
image. This guide covers how to propose changes.

For a small fix, open a pull request directly. You need no issue. For a new feature or a larger change,
open an issue in the [issue tracker][issues] first, with the Feature Request template. To report a bug
that you do not fix yourself, use the Bug Report template.

[issues]: https://github.com/schubydoo/scratchsmith/issues

## Scope

Scratchsmith deliberately targets prebuilt **dynamic** binaries: glibc, and musl/Alpine on
x86_64 and arm64. With `--sysroot`, it packs an x86_64 or aarch64 binary on a host of the other
architecture, from a root of the binary's own. `pack go` also builds a Go program from its
module, with cgo off (on with `--cgo`), and packs it, and `pack github` packs a GitHub
release file. It does **not** pack dynamic musl binaries for other architectures,
or build programs from source beyond that one Go path. Please check a proposal against that scope.

## Development setup

You need Linux, the current stable Rust, a C compiler (`cc`) and `ldconfig`. A glibc system normally
has `ldconfig`. The crate builds on Rust **1.96** (the MSRV) and later, but run the tests on the
current stable.

To send a change, fork the repository on GitHub first. Then clone your fork:

```sh
git clone https://github.com/<your-name>/scratchsmith
cd scratchsmith
cargo build
cargo test            # a test whose optional tool is missing is skipped
cargo run -- doctor   # shows which external tools you have
```

The tests need `cc`, `ldconfig`, `kill`, `bash` and the coreutils. A normal glibc Linux system with a C compiler
has them. Docker, `musl-gcc`, `strip`, `upx`, `cosign`, `syft` and most other tools are optional
([Tools for the tests](#tools-for-the-tests)). If the variable `CI` is set on your machine, a missing optional
tool can fail its test. See [Tests in CI](#tests-in-ci).

### Where the code is

| You want to change | Start here | Tests |
|---|---|---|
| A flag or a subcommand | `src/cli.rs` | `tests/cli.rs`, and the golden file of `tests/cli_surface.rs` |
| A key of `scratchsmith.toml` | `src/config.rs` | unit tests in the same file |
| The steps of a pack and their order | `src/pack.rs`, `src/pack/` | `tests/pack.rs`, `tests/cli.rs` |
| Which libraries the image gets | `src/resolver.rs` (shared parts, and glibc's search path entries), `src/resolver/glibc.rs`, `src/resolver/musl.rs`, `src/resolver/elf_info.rs` (what one ELF declares), `src/resolver/ld_conf.rs` (the folders of a root's `ld.so.conf`), `src/resolver/root.rs` (reads inside a `--sysroot` root) | `src/resolver/tests.rs`, `src/resolver/musl/tests.rs`, `tests/fixtures.rs` |
| How files get into the image | `src/stager.rs` | `src/stager/tests.rs`, `tests/stager.rs` |
| The image, its archive, and the load into Docker, podman or nerdctl | `src/image.rs` | unit tests in the same file, `tests/pack.rs` |
| Push, `index` and the registry login | `src/registry.rs`, `src/registry/session.rs` (login and transport), `src/registry/fields.rs` (the fields that `index` and `verify` read of a manifest or config), `src/registry/docker_sbom.rs` (an index of one image with its SBOM, as buildx pushes it), `src/registry/pull.rs` (image pull for `--sysroot-image`) | `src/registry/tests.rs`, `src/registry/session/tests.rs`, `src/registry/pull/tests.rs`, `src/registry/docker_sbom/tests.rs`, `tests/registry_parse.rs`, `tests/pack_push_mock.rs`, `tests/pack_sysroot_image.rs` |
| SBOM, scan and signature | `src/supplychain.rs` | unit tests in the same file, `tests/cli.rs`, `tests/pack_push_mock.rs` |
| The provenance record | `src/provenance.rs` | `src/provenance/tests.rs`, `tests/pack_go.rs`, `tests/pack_github.rs`, `tests/verify.rs`, `tests/pack.rs` |

`--strip` is an example. Its flag is the field `strip` in `src/cli.rs`, and its key is the field
`strip` in `src/config.rs`. `merge_pack_options` in `src/cli.rs` joins the two. `src/pack.rs` reads the
result, and `strip_program` in `src/pack/target.rs` chooses the `strip` program. `strip_all` in
`src/stager.rs` runs it. `strip_reduces_payload_size` in `tests/stager.rs` tests it. For another flag, search
`src/` for its field, such as `max_size` for `--max-size`.

The [architecture map in AGENTS.md](AGENTS.md#architecture-map) has an entry for each file.

### Tools for the tests

`cargo test` *fails* (not skips) without **`ldconfig`** (glibc `libc-bin`). The glibc stager and pack
tests regenerate the loader cache with it. A stripped container image is one place where it can be
missing. A musl pack never calls it, since musl reads no loader cache.

In such an image, the program `kill` (package `procps`) can be missing too, and a few tests fail
without it. A few also fail without `bash` or the coreutils, such as `mkfifo` and `timeout`. `cc` is always
needed. If tests fail with `Too many open files`, run `ulimit -n 4096` in the same shell first.

On your own machine, the tools in this list are optional. If one is absent, its tests **skip** and
`cargo test` still passes. The same holds for most of the others that [CI needs](#tests-in-ci), such as
`openssl` and the arm64 cross compiler:

- `musl-gcc`: builds the musl fixtures
- a static libc (`libc.a`, in `libc6-dev` on Debian): most tests of a dynamic tini
- Docker: the end-to-end pack/run tests
- `strip` (binutils): the `--strip` test
- `upx`: the compression tests
- `cosign` with `sign --signing-config`: the test that signs a pushed image with a local key. From cosign
  2.6 on, also the test that checks a real GitHub attestation
- `tini`: the `--init` tests. With `tini` absent, a companion test instead checks that
  `--init` *fails loudly*.
- `jq`: the test of the documented comparison of two `unpack` reports
- `grype`, with its database: the tests of a real scan in `src/pack/view.rs` and `src/pack/readable.rs`
- unprivileged user namespaces (`unshare -r`): the differential pack-and-run tests, the
  namespace part of a test in `src/confine.rs`, and with a pid namespace
  (`unshare -Urpf --mount-proc`) the signal tests of scratchsmith as PID 1, and with a
  mount (`unshare -rm`) the device test of `diff`
- `go`: the `pack go` build tests in `tests/pack_go.rs` (the `--cgo` ones also need `cc`, and the
  confined ones and `src/confine.rs` need Landlock from Linux 6.7), and the comparisons with Go
  in `src/fetch.rs`, which also read Go's source
- Landlock (Linux 6.7 or later): the tests of `--packages-confine`
- a kernel `openat2` that answers (Linux 5.6 or later, not blocked by seccomp): the `unpack`
  fast-path tests, the resolver tests that compare its in-root walk with `openat2`, and the test
  of a deep tree in `src/pack/output.rs`

### Tests in CI

You need this section only if a test fails in CI, if `CI` is set on your machine, or if you change a
workflow.

A skipped test is recorded as a pass. If a runner loses a tool, its tests are skipped, and the suite is still
green. So in CI, a missing tool from the list below **fails** the test instead of skipping it. This is
the strict gate. The workflow installs or guarantees everything on the list, so a miss there is a broken
runner.

<details>
<summary>What must be present in CI</summary>

- a `cosign` with `sign --signing-config` and `verify-blob-attestation --digest`
- `cc` with a static libc (`libc.a`), `go`, and from `musl-tools`: `musl-gcc`, musl's loader at `/lib` and its `libc.so`
- `strip`, `upx`, Docker, `getent`, `jq`, `localedef`, `mkfifo`, `openssl`, `setsid`, `skopeo`, `sleep`,
  `syft`, `timeout`, `unshare -r`, `unshare -Urpf --mount-proc` and a `ramfs` mount under `unshare -rm`
- the binaries `/usr/bin/id`, `/usr/bin/bash` and `/usr/bin/touch`, and a host `libc.so.6`
- a dpkg database (`dpkg-query` with `/var/lib/dpkg/status`)
- the arm64 cross compiler `aarch64-linux-gnu-gcc` (`gcc-aarch64-linux-gnu`) and `qemu-aarch64`
  (`qemu-user`)
- a non-root user that is in a second group
- a temporary directory with POSIX ACLs
- a tmpfs at `/dev/shm`
- the CA bundle at `/etc/ssl/certs/ca-certificates.crt`
- `libnss_files.so.2` beside the host libc
- the `docker buildx` plugin
- `/etc/debian_version` (from `base-files`)
- the host timezone at `/etc/localtime`
- a kernel `openat2` that answers (Linux 5.6 or later, not blocked by seccomp)
- a `/proc/<pid>/wchan` that names what a process waits for
- Landlock with TCP rules (Linux 6.7 or later)

</details>

Some things stay optional everywhere, such as `tini`, `busybox`, the `registry:2` pull,
Docker's containerd image store, the host locale sources and the host's `os-release`. So do the other
host libraries that some tests borrow, such as `libz.so.1` and `libm.so.6`. The x86_64-only
`$PLATFORM` CPU-name test skips on other architectures.

`grype` is optional in the suite jobs, because its database is a large download. The required job
`pack real tools` has both, and runs the tests in `src/pack/view.rs` and `src/pack/readable.rs` with
`SCRATCHSMITH_TEST_NO_SKIP=1`. With that variable, each test that skips fails, for an optional tool too.

The strict gate is on if `CI` is set to anything except `0`, `false`, `no`, `off` or an empty value,
in upper or lower case. If `CI` is set on your machine for another reason, set
`SCRATCHSMITH_NO_CI_GATE=1` to turn the gate off. The gate lives in `src/test_support.rs`, which the
unit tests, `tests/common` and the golden tests share.

The `--sbom` test is a special case. It runs with `syft` and without it. With `syft` present,
the test asserts success. With `syft` absent, it asserts a clean "missing syft must fail"
error. On your own machine the suite is green either way. The other tests that write a real
SBOM, such as those of `--packages` and of kept links, need `syft`, so in CI a missing `syft` fails them.

<details>
<summary>The differential tests, which compare with the real loaders</summary>

`tests/differential.rs` uses the real glibc loader as the reference. It compiles random library
layouts with `cc`, packs each one, and runs the packed rootfs in a chroot. If `pack` exits 0, the
program must start. Every PR that changes code and is ready for review runs 64 fixed cases, and the nightly
`differential.yml` workflow runs thousands from a new seed. A failure prints the seed of each
broken case. To repeat one, set `SCRATCHSMITH_DIFF_SEED=<seed>` and `SCRATCHSMITH_DIFF_CASES=1`.
A second test there does the same for a plugin that a program opens with `dlopen`, added with `--include`
or `--add-binary`. The program must print the same in the image as on the host. With
`SCRATCHSMITH_DIFF_OLD` set to the absolute path of an older binary, the test also fails if `pack` now
refuses a plugin with extra added copies that the older binary packs into a working image.

`tests/differential_musl.rs` does the same for musl, with `musl-gcc` and musl's own loader as the
reference. Its layouts reach the musl rules that real Alpine programs almost never use, such as
an inherited RUNPATH, an object with both RPATH and RUNPATH (musl reads only RUNPATH), a libc
alias like `libpthread.so.0`, and a search path dropped for a `$LIB` token. On each case that
musl runs, `graph` must also resolve exactly the files that `ld-musl-x86_64.so.1 --list` maps.
The nightly workflow sweeps it too, and the same two variables repeat a case.

</details>

The three `a_root_from_a_distro_image` tests in `tests/pack.rs` follow the distro-image recipes in
`docs/platforms.md`. They need `skopeo` and the network, and one needs `gcc-aarch64-linux-gnu`, so
they are ignored in the PR suite. `distro-image.yml` runs them weekly and on a PR that changes
`tests/pack.rs` or the workflow itself. Run them by hand with
`cargo test --test pack -- --ignored a_root_from_a_distro_image`.

`arm64.yml` packs and runs images on a native arm64 runner each week. It has the only run of a packed
arm64 musl program, in Alpine. On a PR, arm64 glibc programs run under qemu, in `tests/cross_arch.rs`.
For arm64 musl, a PR has only tests with crafted files, and a pack from an Alpine root that does not run
the image. So if you change arm64 behavior, ask a maintainer for a run of `arm64.yml`.

## The invariants

A change that breaks one of these is wrong, even with every test green:

- **Fail loud, never silently.** A missing library/loader, a dynamic musl binary on an architecture
  other than x86_64 and arm64, glibc and musl mixed in one image, or a missing external tool exits
  non-zero with a fix hint. It is never a silent skip that ships a broken image.
- **Determinism over host-trust.** Resolution emulates the binary's loader, glibc's `ld.so` or
  musl's. It never scrapes host `ldd` / `ld.so.cache` / `LD_LIBRARY_PATH`.
- **Non-root + reproducible by default.** Images default to a non-root user, and layers are
  built deterministically.
- **Do not overstate.** Docs must not claim a capability the code does not have.
- **Do not break the contract silently.** The CLI flags and positionals, `scratchsmith.toml`
  keys, `--format json` fields, the `[hooks]` environment variables, the GitHub Action's inputs
  and outputs, and exit codes are SemVer-stable within a major version. Change them
  additively in a minor. A removal, rename, or default change is a **major** change, as is a report field that
  changes its type or meaning or becomes `null`. It first goes through the deprecation cycle (keep it working, warn on stderr). Two narrow
  exceptions need no cycle. See
  [The two exceptions to the deprecation cycle](#the-two-exceptions-to-the-deprecation-cycle).

## Making a change

1. **Fork the repo and branch from `main`.** All PRs target `main`. Use a short prefixed name
   (`feat/…`, `fix/…`, `docs/…`, `ci/…`). A maintainer branches in this repo, with no fork.
2. **Add a test** that fails without your change, if you change code. The table in
   [Where the code is](#where-the-code-is) names the test files.
3. **Run these checks** before you push:

   ```sh
   cargo fmt --all --check
   cargo clippy --all-targets --all-features -- -D warnings
   cargo test
   ```

   CI also runs the checks below. Run them too, or wait for CI:

   ```sh
   RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --document-private-items
   cargo install --locked typos-cli cargo-deny   # once
   typos                 # spelling; false positives go in _typos.toml
   cargo deny check      # licenses/advisories
   # when you change a workflow or a composite action (CI adds --online=strict).
   # It needs uv and ShellCheck:
   uvx --from arbitre==3.1.0 arbitre --strict-exit --shellcheck shellcheck
   ```

   Some changes need one more step. See [Extra steps for some changes](#extra-steps-for-some-changes).
4. **Add a changeset** for any user-facing change (see [Changesets](#changesets-release-notes)).
5. **Open the PR** and fill in the template. Give it a title in the form of Conventional Commits, such as
   `fix: name the missing file`, because CI checks it. See [Conventional PR titles](#conventional-pr-titles).

### Extra steps for some changes

| You change | Do this in the same PR | What fails without it |
|---|---|---|
| A long flag, a `scratchsmith.toml` key, or an action input or output | Document it: a flag in `README.md` or on a page in `docs/`, a key in `docs/configuration.md`, an action input or output in `docs/github-action.md`. | `tests/docs_coverage.rs` |
| A flag or a subcommand, its default or its choices (the CLI surface) | Check that you meant the change. Then run `BLESS=1 cargo test --test cli_surface --test usage_spec`, which writes the golden files again. A golden file is a stored copy of the expected output. An edit of help text needs no new golden files. A breaking change also needs [the contract section](#the-contract-with-the-last-release). | `tests/cli_surface.rs`, `tests/usage_spec.rs` |
| A `--format json` report, `scratchsmith.toml` or the record of `pack --provenance` | Check that you meant the change. Then run `BLESS=1 cargo test --lib schema_golden`, which writes the JSON Schemas again, `tests/*.schema.json`. An edit of doc comments needs no new schemas. A breaking change needs the cycle in [COMPATIBILITY.md](COMPATIBILITY.md). In the provenance record, a removed or changed field needs a new `buildType` instead. | the schema golden tests |
| A new `--format json` report (a new `emit` call) | Add a line to `json_reports!` in `src/report.rs`. | the build |
| A new file under `src/` | Add a component to `codecov.yml`, unless the file's folder is listed there. | `scripts/check_codecov_components.py` |
| A test that can skip | Use `skip_required` or `skip_optional` from `src/test_support.rs`, or `required!` and `optional!` in unit tests. | the check for hand-rolled skips |
| A Rust test that reads a file outside `tests/`, such as a page in `docs/` | Add it to the `repo-file-tests` job in `ci.yml`, which runs [for a PR without code](#what-a-pr-without-code-skips). | `scripts/ci_scope.py --check`, if the test names the path with `CARGO_MANIFEST_DIR` or `include_str!("../`. Otherwise nothing. |
| A new workflow that runs cargo | Add a `setup-rust-toolchain` step with [the Rust version of the release](#rust-versions-in-ci). | Nothing, if the step is missing. A wrong version fails `scripts/check_rust_toolchains.py`. |

When the strict CI gate is on (see [Tests in CI](#tests-in-ci)), each golden check
refuses `BLESS`.

Two scripts only print, for you to judge:

- `scripts/removed_names.py` lists the places that still name a function, type or constant (Rust or
  Python) or a Rust module that your branch removed.
- `scripts/prose_words.py` counts the net words of prose that your branch adds.

### Clippy lints

`Cargo.toml` turns on the `clippy::pedantic` lints for the main crate, and `fuzz/Cargo.toml` for the
fuzz targets, so clippy fails on a new hit. Fix the hit if you can. If the code is better as it is,
put `#[allow(clippy::<lint>)]` on that one item, with the reason in a comment beside or above it.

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

Write the file by hand. Give it any name that ends in `.md`, except `README.md`:

```markdown
---
default: patch
---

#### `pack` names the missing file in its error

Before, the error named only the directory.
```

`default` is `patch`, `minor`, `major`, `perf`, `security` or `deprecated`. The heading is a one-line
summary. If you have knope, `knope document-change` makes the file for you.

A `major` fragment bumps the major version, so read [COMPATIBILITY.md](COMPATIBILITY.md) before you
write one. A deprecation ships two fragments: one `minor` for the warning that it adds, and one
`deprecated` for the notice.

Internal-only PRs (CI, refactor, tests, docs with no behavior change) need no fragment.
A docs-only PR needs none even when users read those docs (`README.md`, `docs/`). Such a PR gets the
**`no-changelog`** label instead. It needs triage rights, so a maintainer adds it for you. Never
hand-edit `CHANGELOG.md`. It is generated.

If the changeset is missing, a bot comments on the PR but does not block it. Add one anyway, because the
changesets decide the next version and the text of `CHANGELOG.md`. A malformed changeset fails the `lint` job.
A merged changeset ships when the next `chore: prepare release …` PR is merged.

[knope]: https://knope.tech

## Review

Every PR that is ready for review runs CI. A PR without code runs only
[a part of it](#what-a-pr-without-code-skips), and a draft only the checks listed under
[Draft PRs](#draft-prs). To request a second-opinion pass, comment `@claude review`
(maintainer-only). The maintainer reads your PR and merges it. Before the merge, all review threads must be
resolved and the required checks green. Be kind, and see the
[Code of Conduct](CODE_OF_CONDUCT.md).

## CI and the contract

You need this part only if a check fails in CI, or if you change the contract or a workflow.

### What CI adds

For a PR that changes code, CI runs all the checks of step 3 in [Making a change](#making-a-change), and
also these:

- an MSRV build, coverage (**≥ 90%** of lines) and `cargo audit`
- the build of the static musl binary
- ShellCheck on `install.sh` and `scripts/*.sh`
- an install of the latest release with `install.sh` through curl and through wget, and a test that
  it refuses a missing or bad signature bundle
- the check of the release tarballs, on a published release and on tampered copies of it
- the unit tests of the Python scripts: `python3 -m unittest discover -s scripts`
- clippy on the fuzz targets (see `fuzz/README.md`)
- a test of the shell completions
- `pack real tools`: packs and runs three real third-party tools, scans with the real `grype`, and runs
  the unit tests that need it
- `pack on Alpine (musl)`: runs the static binary in Alpine, compares its graphs with musl's loader,
  and packs and runs curl with `--ca-certs`. It also packs curl from Alpine roots with `--sysroot`, for
  amd64 and arm64, and runs the amd64 image
- the secret scan and CodeQL
- `scripts/check_doc_lists.py`: compares lists in the docs with the code, such as the architecture
  map in `AGENTS.md`, and checks that each security case has its row and its line, and each
  new row its changeset
- `scripts/check_markdown_links.py`: checks the links in the Markdown files that lead to a file or
  heading of this repository, and that no old anchor in `scripts/docs_anchors.txt` is lost
- `scripts/check_changesets.py`: checks the changesets
- `scripts/check_output_writes.py`: checks that each write to `$GITHUB_OUTPUT` or `$GITHUB_ENV` is
  fixed text, stands between two lines of a random marker, or has a `# safe-output: <reason>` comment
  above it. It does not judge the reason, so a reviewer must

Where one of the scripts cannot be sure, it only warns. The exception is `check_output_writes.py`, which
fails on a write that it cannot read. Any other fault fails the `lint` job.

### What a PR without code skips

A PR that changes only files such as docs, the Homebrew formula or a workflow other than `ci.yml` cannot
change the program. For it, CI skips the jobs that build, test and audit the program, the check of the
release tarballs, and clippy, rustfmt and rustdoc. It still runs the scripts, the spell check, the
`install.sh` and `usage diff (CLI contract)` jobs, and the Rust tests that read such files (the
`repo-file-tests` job).

`scripts/ci_scope.py` holds the list of those files. Every other path counts as code. So do `ci.yml`, the
local actions and `scripts/`. If the script fails, `ci required checks passed` fails too.

### Draft PRs

On a draft PR, only the PR title, changeset note, secret scan, workflow lint and CodeQL checks run.
`ci required checks passed` fails on a draft on purpose. Mark the PR ready for review to start the
rest of CI.

### Rust versions in CI

Each job that sets up Rust uses the version that builds the release, pinned in
`.github/actions/release-build/action.yml`. The exceptions are the MSRV build, the weekly
`rust-stable-canary.yml` on the newest stable Rust, and the fuzzing builds on nightly.
`scripts/check_rust_toolchains.py` fails on another value. It cannot see a job that runs cargo with
no `setup-rust-toolchain` step, on the Rust of the runner.

### The contract with the last release

The `usage diff (CLI contract)` job compares `tests/scratchsmith.usage.kdl` with the spec of the last
release, `tests/scratchsmith.released.usage.kdl`. It also compares the inputs and outputs of
`action.yml` with `tests/action.released.yml`. It fails on a breaking change. Such a change needs the
deprecation cycle in [COMPATIBILITY.md](COMPATIBILITY.md).

Normally only the release PR changes the two released files. You change them by hand (a re-baseline)
in two cases:

- **A breaking change that is allowed:** the removal at the end of a deprecation cycle, in a major, or
  a change under the security exception. In the same PR, copy `tests/scratchsmith.usage.kdl` over
  `tests/scratchsmith.released.usage.kdl`, or `action.yml` over `tests/action.released.yml`. The job
  then prints a warning that the released file changed, and the maintainer reviews it.
- **A new version of `usage`** (`usage-lib` in `Cargo.toml`, `USAGE_VERSION` in `ci.yml`): a spec from
  another version can read as a false break.
  1. To regenerate `tests/scratchsmith.usage.kdl`, run `BLESS=1 cargo test --test usage_spec`.
  2. To regenerate the released spec, export the last release tag to a temporary worktree.
  3. Copy the current `Cargo.toml`, `Cargo.lock`, `src/test_support.rs` and `tests/usage_spec.rs`
     into it.
  4. Run `BLESS=1 cargo test --test usage_spec usage_spec_matches_the_golden` there.
  5. Copy its `tests/scratchsmith.usage.kdl` over `tests/scratchsmith.released.usage.kdl`.

### What guards the contract

[COMPATIBILITY.md](COMPATIBILITY.md) has the rules. Tests and CI jobs guard each surface, so most breaking
changes fail a check. That failure is the cue to either fix the regression or make it a deliberate,
reviewed major change. Each check has gaps, and the maintainer reviews those by hand:

- **CLI surface**: a golden snapshot of the whole flag tree, `tests/cli_surface.rs` →
  `tests/cli_surface.txt`. Any surface change fails until the golden is regenerated
  (`BLESS=1 cargo test --test cli_surface`). The golden records clap defaults only. A default
  that the code sets, such as the `--packages` default, does not change the golden, so review
  such a change by hand. It also does not record clap's `requires` and `conflicts_with` rules or
  a flag's `global` setting. The usage spec in the next item records a conflict and `global`, so its
  CI job catches a new conflict or a lost `global`. A new `requires` rule changes neither file. It
  tightens validation, so review it by hand. The golden also lists the ecosystem words of `pack`,
  and `each_ecosystem_word_is_the_same_on_the_command_line_in_the_config_and_in_the_report` checks
  that each word reads the same in all three places.
- **CLI surface against the last release**: `tests/usage_spec.rs` keeps the
  [usage](https://usage.jdx.dev) spec of the CLI in `tests/scratchsmith.usage.kdl`. The spec leaves
  help text out, because help is not part of the contract. The required `usage diff (CLI contract)` CI
  job [compares it with the last release](#the-contract-with-the-last-release). It fails
  when a PR removes a flag, a spelling, a short, a choice or a subcommand. It also fails on a
  changed clap default, a newly required flag, a new conflict, or a flag that is no longer
  global. The spec does not record clap's `requires` rules or a default that the code sets, so review
  those by hand.
- **Config keys**: `parses_a_full_config` exercises every top-level key,
  `a_fetch_table_parses_and_a_profile_replaces_it_whole` and
  `a_hooks_table_parses_and_a_profile_layers_each_key` cover the `[fetch]` and `[hooks]` tables,
  `a_profile_layers_over_the_base` and its siblings cover the `[profile.<name>]` tables, and
  `#[serde(deny_unknown_fields)]` rejects a renamed/removed key. `config_schema_golden_matches`
  compares the JSON Schema of the whole file (each key and its type) with
  `tests/config.schema.json`. It pins a serde default only where schemars can write it: for
  `nss`, `packages`, `hooks` and `profile` it pins only that the key is optional.
- **`--format json`**: `json_report_schema_is_stable`, `index_report_schema_is_stable`,
  `verify_report_schema_is_stable`, `dep_graph_json_schema_is_stable`,
  `diff_report_schema_is_stable`, `unpack_report_schema_is_stable`, and
  `lint_report_schema_is_stable` pin the exact key sets. `report_schema_goldens_match`
  compares the JSON Schema of each report (each field and its type) with
  `tests/<name>_report.schema.json`. After a reviewed change, regenerate the schema goldens
  with `BLESS=1 cargo test --lib schema_golden`. In the schema, a package's `type` and
  `verify`'s `attestation` are plain strings, and `source.verified` is a list of strings. So a
  change of their values does not change the golden. The golden also does not see a field that holds something
  else than the docs say, or a new case in which a nullable field is `null`. Other tests pin only some of these
  cases. Review such changes by hand.
- **Hook environment**: `hook_variable_names_are_stable` pins the two names, and
  `hooks_run_around_the_pack_and_keep_stdout_the_report` in `tests/hooks.rs` checks what each
  holds. For a program from a source, the `a_post_pack_hook_gets_*` tests in `tests/pack_go.rs` and
  `tests/pack_github.rs` do.
- **GitHub Action**: the `usage diff (CLI contract)` CI job also runs
  `scripts/check_action_contract.py`. It compares `action.yml` with `tests/action.released.yml`,
  the `action.yml` of the last release. It fails on a removed or renamed input or output, a changed
  default, or a newly required input. Each release PR copies `action.yml` over the released file.
  A break that lands on purpose does the same, under the rule for the released spec above. The
  check reads only the `default:` in the file. It does not see a default that the action's script
  sets, such as the release that an empty `version` means. It also does not see which values an
  input accepts, or what an input means or an output holds. Review those by hand.
- **Exit codes**: the exit-code tests in `tests/cli.rs` pin `0` / `2` / `1`.
  `post_parse_usage_refusals_exit_2` covers the refusals made after the parse, and the musl
  refusals and the `verify` refusals have their own tests in `tests/fixtures.rs` and
  `tests/verify.rs`. The `pack go` refusals are pinned by
  `a_source_that_is_not_exact_exits_2_on_the_command_line_and_in_the_config` and
  `other_refusals_exit_2_before_any_build` in `tests/pack_go.rs`, the `pack github` refusals by
  `refusals_exit_2_before_any_request` in `tests/pack_github.rs`, and the `[hooks]` refusals by
  `bad_values_and_conflicts_exit_2_before_anything_runs` in `tests/hooks.rs`. The failed writes to
  standard output under Actions are pinned by `doctor_exits_1_on_a_full_stdout_under_actions`,
  `doctor_exits_1_under_actions_when_stdout_and_stderr_are_full` and
  `doctor_exits_1_on_a_closed_stdout_pipe_under_actions` in `tests/cli.rs`, and by
  `a_failed_stdout_write_exits_1_and_a_usage_error_keeps_2` in `src/actions.rs`. Outside Actions,
  they are pinned by `doctor_exits_1_on_a_full_stdout`,
  `doctor_exits_1_on_a_closed_stdout_pipe`, `completions_and_a_report_exit_1_on_a_full_stdout` and
  `a_report_to_a_read_only_stdout_exits_1_and_to_a_closed_one_exits_0` in `tests/cli.rs`.
- **Library API**: a non-blocking `cargo-semver-checks` CI job runs only on the release PR. It
  surfaces `pub`-API changes as a heads-up, and the maintainer's release preflight reads its
  log. It is not a gate, because the library is out of contract.
- **The rules themselves**: a PR that changes `COMPATIBILITY.md` fails the `usage diff (CLI contract)` CI
  job until it has the label `contract-change`. Only the maintainer sets that label, after approving
  the exact text, and then runs the job again. The label approves only the text that the PR had when it
  was set. If a later push changes the file, the job fails until the maintainer removes the label and
  sets it again. The approved text is the one of the last push before the label, so a push that the
  maintainer did not see yet counts too. GitHub lets everyone with triage rights set a label, so
  the check cannot prove who set it. A PR can also change the check itself, so review a change of that
  job by hand. The check does not see the special cases of the exit codes in `docs/reference.md`, which
  are part of the contract too, so review an edit there with the same care.

### The two exceptions to the deprecation cycle

The [security exception](COMPATIBILITY.md#the-security-exception) and the
[fix of a wrong exit `0`](COMPATIBILITY.md#the-fix-of-a-wrong-exit-0) need no deprecation cycle in a minor or
patch. The security exception needs the maintainer's approval, and asks for:

- a `security` changeset that names any new exit code and links to the case, with
  `https://schubydoo.github.io/scratchsmith/latest/security-changes/#<anchor>`
- the case in `docs/security-changes.md`, in the form of the others. Leave out "What to do" only if there
  is nothing to do. If the title has a `--flag`, give the `<details>` line an `id`.
- a row in the table there, with the version of the next release: a patch, or a minor if a `minor` changeset
  waits in `.changeset/`
- one line under "All cases" in `docs/deprecations.md`
- a row under "Upgrade within 2.x" there, if the case can stop a job with ordinary input

If you add to a case that is already on the page, add the changeset and a new row, and update the text of the
case and its "Changed in" line.

Each use of the fix of a wrong exit `0` needs a `patch` changeset that names the old and the new code,
and an entry in [History of the exit codes](docs/reference.md#history-of-the-exit-codes).

A fix of what the image holds, or of what `pack` finds in it, can change the result of a gate such as
`--max-size` or `--scan-fail-on`. That is no contract break. But its changeset names the effect, and it gets
a row under "Upgrade within 2.x" in `docs/deprecations.md`, if ordinary input can hit it.

## License

By contributing, you agree that your contributions are licensed under the project's
[MIT License](LICENSE) (inbound = outbound).
