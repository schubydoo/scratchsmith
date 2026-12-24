# Compatibility & deprecation policy

Scratchsmith follows [Semantic Versioning](https://semver.org/) for every release. You can
drive it from a script, a GitHub Action, or an on-prem CI pipeline. This document is the
promise you rely on there. It states two things: **what stays stable across a minor/patch
upgrade, and how we change it**.

## What is a stable contract (frozen within a major version)

A breaking change to any of these requires a new **major** version. This page is the full list.
[Architecture → Stability](docs/architecture.md#stability) has a short summary.

- **CLI surface**: the names and meaning of `pack` / `lint` / `doctor` / `index` / `verify` /
  `graph` / `diff` / `unpack` flags and positionals, and the top-level `--completions` and
  `--verbose`.
  The contract also covers their short aliases, their defaults, and whether they take a value
  or are repeatable. It covers the accepted **enum values** too (for example
  `--sbom-format cyclonedx-json`, `--scan-fail-on high`), and the ecosystem word of
  `pack <ecosystem> <source>`, which is `go` or `github`. What `pack go --cgo-confine` stops can
  grow in a minor release, so a build that needs more than the documented access can stop working.
- **`scratchsmith.toml`**: the config keys and their types, and the accepted values of a key
  that takes a fixed set, such as `[fetch] ecosystem = "go"`.
- **`--format json`**: the field names and types of the `pack`, `index`, `verify`, `graph`,
  `diff`, `unpack`, and `lint` reports (the schema CI gates consume). A field added in a minor
  joins the contract when it ships, as `libc` did in the `pack`, `graph` and `lint` reports, and
  `fortify_detectable` in the `lint` report. `libc` is `"glibc"`, `"musl"` or null, and a new
  value would be an additive enum value. The `verify` report's `kind` is `"image"` or
  `"index"`, held to the same rule. v2.5 added the `pack` report's `source` object (null for a
  file) and `timings.fetch_ms`. `source.ecosystem` is `"go"` or `"github"`, and `source.verified`
  lists `"go-sumdb"`, `"user-sha256"` or nothing, each an enum held to the same rule.
- **Hook environment**: the variables a `[hooks]` command gets beside scratchsmith's own
  environment, `SCRATCHSMITH_BINARY` (the absolute path of the binary to pack) and
  `SCRATCHSMITH_REPORT` (a file with the `pack` report as JSON, for `post-pack`), and what
  they hold.
- **GitHub Action** (from v2.7): the names and meaning of the inputs of the root `action.yml`, which
  of them are required, their defaults and accepted values, and the names of the outputs and what
  each one holds. The rules for a flag hold for an input. The CLI contract covers what you put in
  `args`. `version` keeps its form (a tag or `latest`), but which releases the action accepts
  follows the security exception below. The action passes a new CLI flag by default only to a
  release that has it. The `report` output follows the rule for `--format json`.
- **Exit codes**:
    - `0` on success.
    - `2` on a usage error, which is any refusal of the command line. That is an argument-parse
      error from clap, or a refusal made after the parse. Examples are `--watch --format json`,
      `pack` with no binary, and a config value that conflicts with a flag.
    - `1` on any other failure, such as a failed pack.
    - A failed write of a command's output to standard output is a failure too, under GitHub Actions
      or not. scratchsmith then prints `error: writing stdout failed: <reason>` on standard error and
      exits `1`. Both come at the end of the command, so a push still completes.
        - Outside Actions, `pack --watch` prints the line after each round whose report it could not
          write, and goes on. Under Actions, it does not print the line while it watches. A watch
          ended by Ctrl-C ends by that signal (or, as PID 1, its `128`+n exit).
        - An archive written to standard output (`pack --oci-archive /dev/stdout`) is the exception.
          A failed write of it fails the pack at once with `error: writing the OCI archive ...`, and
          the exit is still `1`.
        - A run that already exits `2` for a usage error still exits `2`.
        - A write to a closed pipe counts too: after `head` exits, the next write into `| head`
          fails.
        - clap's own text (`--help`, `--version` and a parse error) is not covered and keeps its own
          exit code.
        - Outside GitHub Actions, from 2.6.5, a run with standard output open only for reading
          (`1< file`) exits `1` with `error: writing stdout failed:`. That covers
          `pack --oci-archive /dev/stdout 1< file` too. It still writes the whole archive to the
          file, but its report is lost, so it exits `1`. A closed standard output
          (`>&-`) still exits `0`, because the program then starts with `/dev/null` there.
        - Under GitHub Actions, the wait at the end for scratchsmith's own output filter: from 2.6.5,
          scratchsmith waits for as long as a slow reader takes. A process that scratchsmith started
          can still hold the stream open. If it does, the wait ends after 5 seconds with no progress,
          or at once when the filter can tell that it gets text from that process. After the 5
          seconds, the filter can still hold the start of a last line of standard output with no line
          break. Such a run exits `1` with an error. When the wait ends on
          the other process's text, the run reports nothing, because the filter cannot tell whose
          text the held line is. The same loss on standard error keeps the exit code and gets a
          warning, unless the run prints the error for standard output. For a hook's output, that
          holds also when the wait ended on the other process's text.
        - A failed write of a message to standard error does not change the exit code, under GitHub
          Actions or not.
    - `pack --smoke --runtime nerdctl`: from 2.7.0, a run that nerdctl ends with exit code `1` exits
      `1` if nerdctl's messages show that the container never started.
    - Config files: for `scratchsmith.toml` the `0`/`1`/`2` rule holds. A value that parses and is then
      refused exits `2`, for example a `label` with no `=`. A file that cannot be read or parsed
      exits `1`, for example a value of the wrong type or an unknown key. A nested
      `[profile.a.profile.b]` table is refused when the file loads, so it exits `1` too.

  The exceptions (the [history](#history-of-the-exit-codes) is below):
    - Signals: a run ended by a signal sent to scratchsmith (not a crash's own SIGABRT) still
      ends by that signal. New: as PID 1 of a pid namespace, where the kernel drops that
      signal, it exits `128` plus the signal number, once a tool or hook has started. This is
      outside the `0`/`1`/`2` contract, and additive.
    - Ecosystem word exception: one command-line refusal exits `1`. If no file named `go` exists,
      `pack go` with no source exits `1`, and `github` works the same way. A file of that name can
      be packed, so this counts as a missing file.

### History of the exit codes

<details>
<summary>Before 2.0.0: a refusal made after the parse</summary>

Before 2.0.0, a refusal made after the parse exited `1`. That change is a 2.0.0 break. It had no
deprecation cycle, because 1.x promised only a non-zero code for these refusals. The 2.0.0 migration
notes in [docs/deprecations.md](docs/deprecations.md) list it.

</details>

<details>
<summary>2.6.0 to 2.6.3, under GitHub Actions: a failed write to standard output</summary>

In 2.6.0 to 2.6.3, under GitHub Actions, a failed write of a command's output to standard output did
not fail the run. When scratchsmith wrote nothing more, the run exited `0`, and the output was lost.
When it wrote again, the run aborted (SIGABRT, which a shell reports as `134`). That abort was a
crash, not an exit code the contract promises. From 2.6.4 both cases exit `1`. That covers a closed
pipe too. In a step with `pipefail`, such as `shell: bash`, `scratchsmith ... | head` or `| grep -q`
passed before when scratchsmith wrote nothing after the failed write, as with an output small enough
to fit in the pipe of scratchsmith's own output filter. Such a step now fails. Only the exit-`0` case
shipped as a fix under the wrong-exit-`0` rule.

</details>

<details>
<summary>Up to 2.6.4, outside GitHub Actions: a failed write to standard output</summary>

Up to 2.6.4, outside Actions, a failed write of a command's output to standard output ended the run
with a panic, which in a release binary aborts the process (SIGABRT, which a shell reports as `134`).
That abort was a crash, not an exit code the contract promises.

</details>

<details>
<summary>2.6.0 to 2.6.4, under GitHub Actions: a slow reader of the output</summary>

In 2.6.0 to 2.6.4, under GitHub Actions, scratchsmith waited at most 5 seconds at the end for its
output filter to write the rest of the output. A reader slower than that lost the rest, and the run
still exited `0`. From 2.6.5, the wait follows the rule in the list above, and a run that loses the
start of a last line of standard output after the 5 seconds exits `1`, where it exited `0`. This
shipped as a fix under the wrong-exit-`0` rule.

</details>

<details>
<summary>Up to 2.6.4, outside GitHub Actions: standard output open only for reading</summary>

Up to 2.6.4, outside GitHub Actions, a run whose standard output was open only for reading
(`1< file`) lost its output and still exited `0`. `pack --oci-archive /dev/stdout 1< file` lost only
its report. From 2.6.5, such a run exits `1`. This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details>
<summary>Up to 2.6.5: a smoke run whose container nerdctl never started</summary>

Up to 2.6.5, `pack --smoke --runtime nerdctl` could print `smoke-run ok` and exit `0` although
nerdctl never started the container, as with `--user` and a name that the image does not have.
nerdctl exits `1` for its own failure, and scratchsmith read that as the program's exit code. From
2.7.0, the rule in the list above holds, and such a run exits `1`. This shipped as a fix under the
wrong-exit-`0` rule.

</details>

## What is *not* a contract (can change in any release)

- **The Rust library API.** The `scratchsmith` crate exposes `pub` items so its own tests can
  reach them. It is **not** a supported library. Do not depend on `scratchsmith::…` as an API.
  Drive the CLI instead. (A `cargo-semver-checks` CI job runs only on the release PR. It
  surfaces `pub`-API changes for information only, never as a gate.)
- Human-readable text: help wording, warnings, log output, `doctor`'s phrasing, error messages,
  and the text reports (`--format text`), such as the `graph` tree.
- The exact bytes of the produced image. Layers stay reproducible for identical inputs, but
  that is a property, not a frozen API.

## Classifying a change

| Change | Bump | Rule |
|--------|------|------|
| **Additive**: a new flag, subcommand, optional config key, JSON field, Action output, or optional Action input | **minor** | Never breaks anyone. Ship it. |
| **Deprecation**: mark something as going away *while keeping it working* | **minor** | The warning is itself additive. It is the on-ramp to a removal. |
| **Breaking**: remove/rename a flag, config key, or Action input or output, drop a short alias, or change a default. Also breaking: make a flag or Action input newly required, tighten validation, remove/rename a JSON field, remove an enum value, change what an Action output holds, or change an exit code | **major only** | Never in a minor/patch, except the wrong-exit-`0` fix below and the security exception. A crash is not an exit code, so making a crash exit `1` changes no exit code. What `pack go --cgo-confine` stops is not under this rule (see **CLI surface** above). |
| **Fix of a wrong exit `0`**: a run in which scratchsmith itself met an error, dropped it and exited `0`, and that did not deliver what was asked, with no word to the user | **minor or patch** | Exit `0` promises success. See the rule below. |

Neither the fix of a wrong exit `0` nor the security exception allows a removal or a rename on any
stable surface (such as a subcommand, flag, positional, short alias, enum value, config key, JSON
field, hook variable, or Action input or output), or a changed default.

### The fix of a wrong exit `0`

A wrong exit `0` is a bug, not a contract. In such a run, an operation that scratchsmith attempted
returned an error. The run dropped that error and exited `0`. A minor or patch can make such a run
exit `1`. The rule applies only when the run did not deliver what the command line asked for, such
as its output, image, push or signature. Output that did not reach its reader, a closed pipe
included, counts as not delivered. It also applies only when nothing told the user. A documented
tolerance, or one announced by a warning, is behavior, not a dropped error. Examples are a
best-effort default, a warn-and-continue and a fallback, such as the default `sbom` that turns off
when the package records fail, with a warning unless the cause is rpm 4.11. To make such a run
fail is a major change. The rule does not cover input that scratchsmith accepted and now refuses.
That is tightened validation and a major change, or the security exception. It does not cover a
change between two non-zero codes. A crash, such as an abort by SIGABRT, is not an exit code that
the contract promises. So making a crash exit `1` needs no exception, and it is not a use of this
rule. Each use needs a `patch` changeset that names the old and the new code, and a History entry
under the exit codes.

## The deprecation cycle

We do **not** remove things out from under you. Anything on the way out first goes through a
deprecation cycle:

1. **In a minor release**, the old flag / config key / behavior keeps working exactly as before.
   Using it prints a single line to **stderr**:
   ```
   warning: --old-flag is deprecated; use --new-flag instead. It will be removed in 3.0.
   ```
   The **exit code is unchanged**. A deprecated-but-successful run still exits `0`.
   A deprecated Action input warns in the job log, through its `deprecationMessage` or a warning
   line of the action. An Action output cannot warn, so only the docs and the changelog announce it.
2. The deprecation is announced in the **CHANGELOG**, in a **Deprecated** section, and listed in a
   **Deprecations** section of the docs, with the migration path.
3. It stays for a real window: **at minimum the rest of the current major line.**
4. It is removed only in the **next major version**, called out in the migration notes.

**Why stderr, never stdout:** stdout is the machine contract (`--format json`, the piped pack
report). A warning on stdout corrupts a JSON parse or a downstream pipe. Warnings go to
stderr, which never breaks a consumer.

**Defaults are special:** a default value cannot be cleanly "deprecated". **A changed default
is always a major change.** A notice can come first, but the change still waits for the next major.

### The security exception

**Security exceptions:** some input is the attack itself, such as an ELF that names a host
secret as a library to copy into the image. A minor/patch can refuse that input without a
deprecation cycle. The changelog lists each one under **Security**, and
[Deprecations](docs/deprecations.md) names what changed. We use this only for input that no
working image depends on. An example is an ELF with more than 65536 `DT_SONAME` entries to
check. Such a file is refused, so the soname check keeps a fixed amount of memory. Another is a
library that `pack go --cgo` finds through the temporary directory of its build, such as in
`/tmp/lib`: every local user can put one there, and the build never does. The same
holds for a flag combination whose gate passes what it never checked, such as `--upx` with
`--scan-fail-on` on a Go program: no working gate depends on it. It also holds for a
`--scan-fail-on` gate when grype's own log shows that it could not unpack an archive, or copy
another file of the image, in `$TMPDIR`, or when `pack` cannot make a staged file readable for
grype: the gate never checked that file. And it holds for a
configuration file of syft or grype in the directory where `pack` runs, except `.grype.*` and
`.syft.*` in your home directory: with it, the project under test decided what its own gate counts.
The same goes for a link named `sbom.json` there, which led the default SBOM to a file that the user
did not name. The same rule lets a
minor or patch make a result safe in place of a refusal, with a warning and the same exit code,
where the result itself is the hazard: `pack --no-build` clears the setuid, setgid and sticky bits
of the files it stages, because each staged file belongs to the user who packs. A deployed tree that
needs such a bit must set it again.

## How this is enforced

Each surface is guarded by a test that lands with this policy, and the library API by an
informational CI job. A breaking change fails a check rather than landing silently. That
failure is the cue to either fix the regression or make it a deliberate, reviewed major
change:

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
  [usage](https://usage.jdx.dev) spec of the CLI in `tests/scratchsmith.usage.kdl`
  (`BLESS=1 cargo test --test usage_spec` after a reviewed change). The spec leaves help text
  out, because help is not part of the contract, so a help edit needs no regen. The required
  `usage diff (CLI contract)` CI job runs `usage diff --breaking` from
  `tests/scratchsmith.released.usage.kdl`, the spec of the last release, to that file. It fails
  when a PR removes a flag, a spelling, a short, a choice or a subcommand. It also fails on a
  changed clap default, a newly required flag, a new conflict, or a flag that is no longer
  global. Each release PR copies the current spec over the released one. The spec does not
  record clap's `requires` rules or a default that the code sets, so review those by hand.
  A planned removal at a major (the end of a deprecation cycle) and a security-exception
  refusal are the two breaks that land on purpose. Such a PR re-baselines the released spec:
  it copies `tests/scratchsmith.usage.kdl` over `tests/scratchsmith.released.usage.kdl`, and
  the maintainer reviews that change. On any PR but the release PR, the job prints a warning
  when the released spec changes, and that warning marks the re-baseline for review.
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
  change of their values does not change the golden. Review such a change by hand.
- **Hook environment**: `hook_variable_names_are_stable` pins the two names, and
  `hooks_run_around_the_pack_and_keep_stdout_the_report` in `tests/hooks.rs` checks what each
  holds.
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

## Reporting a compatibility regression

If an upgrade within a major version breaks a documented CLI flag, config key, JSON field, Action
input or output, or exit code, that is a bug. Please
[open an issue](https://github.com/schubydoo/scratchsmith/issues) with the failing invocation
and the versions involved.

## Breaking changes in 2.0.0

<details>
<summary>What changed, and which changes had no warning</summary>

Each item below warned on stderr before 2.0, from the release that the Deprecations page names,
with five exceptions:

- The `--no-build` output directory that cannot be listed had no warning.
- An `--include` file that is not a regular file and starts like an ELF had no warning.
- A program or an `--include` library at a package record path had no warning.
- A `DT_NEEDED` library that `ldconfig` does not cache in a directory whose name holds `:` had
  no warning.
- The last item of the list below changed an exit code with no warning.

The [Deprecations](docs/deprecations.md) page lists what to write instead.

- A library that sits only in an inherited `RPATH` directory, needed by an object that has
  `RUNPATH`, is now reported as missing. `pack` and `graph` fail, as the loader does.
- A nested `[profile.a.profile.b]` table in `scratchsmith.toml` is now an error, with exit code 1.
  Before, scratchsmith warned and ignored the table. Move it to a top-level `[profile.b]` table.
- `--label NAME` and `--env NAME` with no `=` are now a usage error, with exit code 2. Before,
  they warned and packed anyway. Write `NAME=value`, or `NAME=` for an empty value.
- A `label` or `env` entry with no `=` in `scratchsmith.toml` is now a usage error, with exit code 2.
  Write each entry as `NAME=value`.
- The default `--packages` selection (the `packages` key) is now `report,sbom`, not `report`. In
  1.9, scratchsmith warned when `--sbom` or `--scan` ran with no `--packages` value on a host with
  a dpkg or rpm database. Now the SBOM and the scan see the packages, and a `--scan-fail-on` gate
  can find more. Write `--packages report` for the 1.x result.
- `pack --no-build --output DIR` into a `DIR` that is not empty is now an error, with exit code 1.
  The error comes before any file is staged. Before, scratchsmith warned and merged into the old
  tree. Use a new or empty directory. A `DIR` that scratchsmith cannot list is now an error too,
  because it cannot prove that the directory is empty. 1.x did not warn for it and packed into it.
- `$PLATFORM` in an `RPATH` or `RUNPATH` entry, on an architecture other than `x86_64` or
  `aarch64`, is now an error. `pack` and `graph` exit with code 1. Before, scratchsmith warned and
  searched the path with the token removed. Write the directory name in the path.
- A program interpreter (`PT_INTERP`) that starts like an ELF and cannot be parsed is now an
  error, with exit code 1. Before, `pack` and `graph` warned and went on. Replace the damaged
  loader with an intact copy.
- A library that starts like an ELF and cannot be parsed is now an error, with exit code 1.
  Before, `pack` and `graph` warned and kept it, and the libraries that it needs did not reach
  the image. Replace the damaged file with an intact copy. An `--include` file that is not a
  regular file, such as a FIFO, and starts like an ELF now fails `graph` too. 1.x did not warn
  for it.
- The packed program or an `--include` library can be at a package record path on the host, such
  as `/var/lib/dpkg/status.d/libc6`. An explicit `image` in `--packages`, or an explicit `sbom`
  with `--sbom` or `--scan`, then fails, with exit code 1. Before, the pack exited 0, but the record replaced the file,
  and with `sbom` the pack then deleted it. 1.x did not warn for it. Remove `sbom` and `image`
  from `--packages`, or move the file on the host.
- A library that the program or a library needs (`DT_NEEDED`) can sit only in a directory whose
  name holds `:`, such as `x:y` from `RUNPATH` `$ORIGIN/x:y`. If `ldconfig` does not cache it
  under the needed name, it is now missing. An `--include` file there still stages as in 1.x.
  `ldconfig` caches a name that starts with `lib` or `ld-` and holds `.so`. It also caches a name
  that starts with `ld.so.` or `ld64.so.`. The library's soname must be that name, or absent.
  `pack` and `graph` fail with exit code 1 and a `note:` line. Before, the pack exited 0, and the
  image exited 127 at start. 1.x did not warn for it. Move the library to a directory with no `:`
  in its name.
- A command line that scratchsmith refuses only after the parse now exits 2, not 1. Examples are
  `--watch --format json`, `pack` with no binary, and one `--add-file` image path given twice.
  This had no warning before 2.0. A script that tests for exactly `1` must also accept `2`.

</details>
