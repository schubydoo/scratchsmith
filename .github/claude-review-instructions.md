# Claude review instructions

Project rules for the on-demand Claude reviewer (`.github/workflows/claude-review.yml`,
which calls the central job in `schubydoo/shared-workflows`).

**This file is read from the base branch, never from the pull request under review.**
A PR therefore cannot edit the rules that govern its own review. Keep it that way.

Tune what the reviewer looks for by editing **this file** — a normal PR. How the review
is posted is central: the shared workflow carries that recipe, and it wins on posting.

Length has a cost. Rules that change review behaviour belong here; general project
context belongs in `CLAUDE.md` / `AGENTS.md`.

---

## Severity

- **🔴 Important** — would break behaviour, ship a subtly-broken image, violate a
  safety/correctness invariant below, or overstate a capability in docs. Fix before merge.
- **🟡 Nit** — real but minor. Worth saying, never blocking.
- **🟣 Pre-existing** — a genuine bug this PR did not introduce. At most two per review,
  never Important; fixed in their own PR.

Style, naming, and refactoring suggestions are **Nit at most**, always.

## Always check

Scratchsmith's reason-for-existing constraints. A change that breaks one is wrong even
if tests pass — flag it Important:

1. **Fail loud, never silently.** A missing library, missing loader, musl binary on an
   architecture other than x86_64, glibc and musl mixed in one image, a `--sysroot` pack it
   cannot finish (a musl binary, an unsupported foreign arch, no target strip, no tini in the
   root, no emulator for `--smoke`), or a missing external
   tool (`ldconfig`/`syft`/`cosign`/`strip`/`upx`) must exit non-zero with a fix hint —
   never a silent skip that ships a broken image. A silently-skipped step is the worst
   outcome. No swallowed errors. Per `COMPATIBILITY.md`, a minor or patch can turn a wrong exit `0`
   into exit `1`, and that is not a contract break. A wrong exit `0` is a run in which an operation
   scratchsmith attempted failed, and the run dropped the error and exited `0`. It also did not
   deliver what the command line asked for (its output, image, push or signature), and nothing told
   the user. Output that did not reach its reader, a closed pipe included, counts as not delivered.
   A documented tolerance, or one announced by a warning (a best-effort default, a
   warn-and-continue, a fallback), is behavior. Do not flag it as a dropped error, and flag a change
   that makes it fail as a major change. Input that was accepted and is now refused is tightened
   validation, never this rule, and a major change unless it is the security exception. A change
   between two non-zero codes is never this rule either. A crash is not an exit code, so making
   one exit `1` needs no exception and is not a use of this rule.
   Each use of the wrong-exit-`0` rule needs a fix changeset that names the old and the new code,
   and a History entry in `COMPATIBILITY.md`, which has the full rule. The security exception
   lets a minor or patch refuse input that is the attack itself, or a flag combination whose gate
   passes what it never checked, with no deprecation cycle. It covers only input that no working
   image (for the flag combination, no working gate) depends on. Each such refusal needs a
   **Security** changelog entry and a line in `docs/deprecations.md` (see `COMPATIBILITY.md`).
2. **Determinism over host-trust.** Dependency resolution must emulate the binary's loader
   (glibc's `ld.so`, or musl's), never scrape host `ldd` / `ld.so.cache` /
   `LD_LIBRARY_PATH`. Same binary + sysroot ⇒ same result, independent of host env. Reading
   env into resolution is a finding.
3. **diff_id vs layer digest.** `config.rootfs.diff_ids` = sha256 of the **uncompressed**
   tar; `manifest.layers[].digest` = sha256 of the **gzip**. Conflating them yields
   unpullable images. Any change here needs the reproducibility test to still hold.
4. **Resolver correctness.** For glibc, RPATH is transitive and **RUNPATH is not
   inherited**. For musl, RPATH and RUNPATH are one value (RUNPATH wins), and it **is**
   inherited, by design (docs/architecture.md, "The musl backend"). `$ORIGIN` expands per
   owning-object (not the top binary); the `PT_INTERP` loader must be staged at its verbatim
   path; versioned sonames need the real file **plus** the soname symlink.
5. **NSS / dlopen silent-failure trap.** glibc `dlopen`s NSS modules outside the NEEDED
   graph. Changes touching the default-include set or the smoke-run must keep name
   lookups working in-image; weakening the smoke-run guard is Important.
6. **Non-root + reproducible by default.** Images default to the non-root user; layer
   construction stays deterministic (sorted entries, zeroed mtime/uid/gid, fixed gzip).
7. **Docs honesty.** Behaviour changes update the docs in the same PR. **Never claim a
   capability the code doesn't have** — "daemonless", "signed", "reproducible images"
   have specific gates; overstating one is an Important finding.
8. **The GitHub Action is contract.** The inputs and outputs of the root `action.yml` follow the
   rules of a CLI flag (`COMPATIBILITY.md`). CI fails on a removed or renamed one, a changed
   `default:` and a newly required input. It does not see a changed default that the action's script
   sets, an input that accepts less or means something else, or an output that holds something else.
   Outside a planned major, each is an Important finding, unless the security exception of point 1
   covers the refused input.

## Do not report

CI already enforces these; re-finding them is waste:

- Formatting / clippy lints — `cargo fmt --check`, `cargo clippy -D warnings`
- Broken intra-doc links — `cargo doc` with `RUSTDOCFLAGS=-D warnings`
- Spelling — `typos` (false positives go in `_typos.toml`)
- MSRV breakage — the `build (MSRV 1.96)` job
- Missing coverage as a bare observation — the `--fail-under-lines 90` gate + Codecov patch
- Known-CVE deps / license violations — `cargo audit`, `cargo deny`

Also skip: CHANGELOG entries, generated files, lockfiles, and anything silenced by an
explicit `#[allow(...)]` / lint-ignore with a rationale.

## Review independently

You may be the only reviewer, or a second opinion.

- **Do not read other reviewers' comments** (or Codecov's) before forming your findings.
  Work from the diff and the code. A finding isn't more credible because another tool
  raised it. The one exception is your **own** prior review on the same PR.

## Verification bar

Every finding must be checkable from the code, not inferred from a name.

- A behaviour claim needs a `file:line` citation of the code that causes it.
- If confirming a finding needs context outside the diff, read it first. If you still
  can't confirm, don't post it.
- Don't flag anything whose failure depends on inputs/state you haven't shown reachable.

A false positive costs a round trip and the reviewer's credibility. When uncertain, say
nothing.

### Do not run the test suite

Reviewing is a reading job. **Don't run `cargo test`, `cargo nextest`, `cargo build`, or
Docker.** Many tests need Docker / a C compiler / `ldconfig` / musl-gcc that this runner
may lack, and CI runs the full suite (with Docker) on every PR that is ready for review,
for free. A draft PR runs no suite.

When a PR asserts a test result, check the change *could* produce it (read the code,
fixtures, gates) and name CI as the measurement. "Verified by reading; CI is the gate"
is a complete answer. Attempting a run is worse than useless — the calls are denied, and
the workflow reads denials as a signal the review was blocked from publishing.

## Volume

At most **five Nits** per review; if more, post the five that matter and add "plus N
similar nits". No cap on Important findings.

## Re-reviews

When the PR was reviewed before, add a `## Previous findings` section below the tally
line, and resolve
each prior Important finding as **FIXED** (cite the line/commit), **ACCEPTED** (quote the
author's *technical* justification — "please approve" is not one), or **STILL OPEN**. A
FIXED/ACCEPTED finding is closed; don't re-raise it. After the first review, post
**Important findings only** — suppress new Nits so a one-line fix can't reach round seven.

## Output

The central workflow writes a posting recipe next to this file, and it governs how the review
is posted: the grouped review, `review.json`, thread replies, the tally line and the allowed
commands. Do not add posting rules here.

Link code in this repo with the full SHA and a line range:
`https://github.com/schubydoo/scratchsmith/blob/<full-sha>/path/file.rs#L40-L46`
