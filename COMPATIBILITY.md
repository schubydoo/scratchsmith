# Compatibility & deprecation policy

Scratchsmith follows [Semantic Versioning](https://semver.org/) for every release. You can
drive it from a script, a GitHub Action, or an on-prem CI pipeline. This page is the
promise you rely on there: **what stays stable across a minor/patch upgrade, and how we change it**.

This page has only the rules. For the names and values that they cover, see
[Reference](docs/reference.md), [Configuration](docs/configuration.md) and
[GitHub Action](docs/github-action.md).

## What is a stable contract (frozen within a major version)

A breaking change to any of these requires a new **major** version. No other surface is covered.

- **CLI surface**: the names and meaning of all subcommands, flags and positionals, apart from clap's
  own `help`, `--help` and `--version`. The contract also covers their short aliases, their defaults,
  whether they take a value or are repeatable, and the accepted values of a flag or positional that
  takes a fixed set, and the ecosystem words of `pack <ecosystem> <source>`. What
  `pack go --cgo-confine` and `pack --packages-confine` stop can grow in a minor release, so a build or a
  package tool that needs more than the documented access can stop working.
- **`scratchsmith.toml`**: the config keys and their types, and the accepted values of a key that takes
  a fixed set.
- **`--format json`**: the field names and types of every report, and what the docs say each field
  holds. A field that is never null does not become null. A bug fix can correct a value that does not
  match the docs. A script must expect three things from a minor release:
    - **A new field.** Ignore a field that you do not know. A new field joins the contract when it ships.
    - **A new value in a field that the docs mark as open to new values.** Expect a value that you do not
      know there. A field gets that mark only in the release that adds the field.
    - **A value from something new that you use**: a new accepted value of a flag, a config key or an
      Action input, such as the name of a new `--fail-on` gate in `violations`. Only a run that uses that
      value gets it.

  Any other field that holds one of a fixed set of words gets no new word within a major version.
- **Hook environment**: the variables that a `[hooks]` command gets beside scratchsmith's own
  environment, and what they hold. [Hooks](docs/ci.md#run-your-own-steps-before-and-after-a-pack) has
  their names. A minor release can add a variable, and its name starts with `SCRATCHSMITH_`.
- **GitHub Action** (from v2.7): the names and meaning of the inputs of the root `action.yml`, which
  of them are required, their defaults and accepted values, and the names of the outputs and what each
  one holds.
  The rules for a flag hold for an input. The CLI contract covers what you put in `args`. `version`
  keeps its form (a tag or `latest`), but which releases the action accepts follows the security
  exception below. The action passes a new CLI flag by default only to a release that has it. The
  `report` output follows the rule for `--format json`.
- **Exit codes**: the rules below.

### Exit codes

- `0` on success.
- `2` on a usage error, which is any refusal of the command line. That is an argument-parse error from
  clap, or a refusal made after the parse, such as a config value that conflicts with a flag.
- `1` on any other failure, such as a failed pack, or a gate that fails (`lint --fail-on`,
  `diff --exit-code`).
- In `scratchsmith.toml`, a value that loads and is then refused exits `2`, such as a `label` with no
  `=`. A file that does not load exits `1`: it cannot be read or parsed, or it has an unknown key, a
  value of the wrong type, a word that the key does not take, or a nested profile.
- A failed write of a command's output to standard output is a failure too, and exits `1`. A closed
  pipe counts, as in `| head`. The command still finishes first, so a push completes. The exception is
  an archive on standard output: a failed write of it fails the pack at once.

The exceptions:

- A run ended by a signal sent to scratchsmith ends by that signal. As PID 1 of a pid namespace, where
  the kernel drops that signal, it exits `128` plus the signal number, once a tool or hook has started.
  This is outside the `0`/`1`/`2` contract.
- `pack --watch` goes on after a later pack that fails, and after a round whose report it could not
  write.
- A run that exits `2` still exits `2` if a write fails too. If the text of `--help` or `--version`
  cannot be written, the run still exits `0`, and a parse error still exits `2`.
- A closed standard output (`>&-`) does not count as a failed write. The output is dropped, and the
  exit code stays the same.
- A failed write of a message to standard error does not change the exit code.
- An ecosystem word with no source, such as `pack go`, exits `1` if no file has that name. A file of
  that name can be packed, so this counts as a missing file. A refusal that comes before that check
  still exits `2`, such as a parse error or `--cgo` with no source.

[Exit codes](docs/reference.md#exit-codes) in the reference, with its subsections, lists the special
cases, and <a id="history-of-the-exit-codes"></a>[History of the exit codes](docs/reference.md#history-of-the-exit-codes)
the fixes. A special case there is part of the contract, and changes only under the rules of this page.

## What is *not* a contract (can change in any release)

- **The Rust library API.** The `scratchsmith` crate exposes `pub` items so its own tests can
  reach them. It is **not** a supported library. Do not depend on `scratchsmith::…` as an API.
  Drive the CLI instead.
- Human-readable text: help wording, warnings, log output, `doctor`'s phrasing, error messages,
  and the text reports (`--format text`), such as the `graph` tree.
- The exact bytes of the produced image. Layers stay reproducible for identical inputs, but
  that is a property, not a frozen API.

## Classifying a change

| Change | Bump | Rule |
|--------|------|------|
| **Additive**: a new flag, subcommand, optional config key, JSON field, hook variable, accepted value of a flag, config key or Action input, new value of a JSON field that is marked as open, Action output, or optional Action input | **minor** | Never breaks anyone. Ship it. |
| **Deprecation**: mark something as going away *while keeping it working* | **minor** | The warning is itself additive. It is the on-ramp to a removal. |
| **Breaking**: remove/rename a subcommand, flag, positional, config key, hook variable, or Action input or output, drop a short alias, or change a default. Also breaking: make a flag or Action input newly required, tighten validation, remove/rename a JSON field, change its type or what the docs say it holds, or let it become null, remove an enum value, change what an Action output holds, or change an exit code | **major only** | Never in a minor/patch, except the wrong-exit-`0` fix below and the security exception. A crash is not an exit code, so making a crash exit `1` changes no exit code. What `pack go --cgo-confine` and `pack --packages-confine` stop is not under this rule (see **CLI surface** above). |
| **Fix of a wrong exit `0`**: a run in which scratchsmith itself met an error, dropped it and exited `0`, and that did not deliver what was asked, with no word to the user | **minor or patch** | Exit `0` promises success. See the rule below. |

Neither the fix of a wrong exit `0` nor the security exception allows a removal or a rename on any
stable surface (such as a subcommand, flag, positional, short alias, enum value, config key, JSON
field, hook variable, or Action input or output), or a changed default.

A bug fix, also in a patch, can correct what the image holds or what `pack` finds in it. A gate on
that content, such as `--deny`, `--require`, `--max-size` or `--scan-fail-on`, can then give another
result. The rule of the gate stays the same, so this is not a changed exit code. The changelog names
the effect.

### The fix of a wrong exit `0`

For you, this means: a minor or patch release can make a run exit `1` that exited `0` before, if
scratchsmith met an error in that run, did not tell you, and did not deliver what you asked for.

Such a run is a bug, not a contract. The rule applies only if all three hold:

- An operation that scratchsmith attempted returned an error, and the run still exited `0`.
- The run did not deliver what the command line asked for, such as its output, image, push or
  signature. Output that did not reach its reader, a closed pipe included, counts as not delivered.
- Nothing told the user. If the docs say that `scratchsmith` goes on after such an error, or a warning
  says so in the run, that is behavior. To make such a run fail is a major change.

The rule does not cover input that scratchsmith accepted and now refuses. That is tightened validation
and a major change, or the security exception. It does not cover a change between two non-zero codes.
[History of the exit codes](docs/reference.md#history-of-the-exit-codes) lists each use.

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

**Why stderr, never stdout:** scripts read stdout (`--format json`, or an archive). So warnings go to
stderr.

**Defaults are special:** a default value cannot be cleanly "deprecated". **A changed default
is always a major change.** A notice can come first, but the change still waits for the next major.

### The security exception

**Security exceptions:** a minor or patch can change behavior without a deprecation cycle to close a
security hole, in these four ways only:

1. **Refuse input that is the attack itself**, that scratchsmith cannot tell from the attack, or that
   goes past a limit on size, count or time that stops the attack. If this can also refuse valid
   input, that input must be rare, and the entry in Security changes names it, with a way around it
   if there is one.
2. **Fail a gate that would pass what it did not check**, such as a `--scan-fail-on` gate when grype
   could not read a file.
3. **Stop using a file that the user did not name** and that the project under test can supply, such
   as a configuration file of syft or grype, or a link at the default `sbom.json`.
4. **Make a result safe** that is itself the hazard, such as the setuid bits in a `--no-build` tree.

Ways 3 and 4 can reach a working setup, so `pack` warns and names the way back or the fix. Every use
needs the maintainer's approval, a `security` changeset that names any new exit code, and an entry in
[Security changes](docs/security-changes.md). [Deprecations](docs/deprecations.md#all-cases) lists all
cases.

## How this is enforced

Tests and CI jobs guard each surface, so most breaking changes fail a check. The maintainer reviews by
hand what no check sees.
[What guards the contract](CONTRIBUTING.md#what-guards-the-contract) names the checks and their gaps.

## Reporting a compatibility regression

If an upgrade within a major version breaks anything in
[the list of stable contracts](#what-is-a-stable-contract-frozen-within-a-major-version), that is a
bug. Please
[open an issue](https://github.com/schubydoo/scratchsmith/issues) with the failing invocation
and the versions involved.

<a id="breaking-changes-in-200"></a>The breaking changes in 2.0.0 are in
[Removed in 2.0.0](docs/deprecations.md#removed-in-200).
