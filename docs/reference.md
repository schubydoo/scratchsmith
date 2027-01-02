# Reference

This page has the details behind the other pages: what a script can rely on, the JSON report of `pack`,
the exit codes, the messages, the tools that scratchsmith runs, the registry connections and the temporary directories.

Some sections are closed at first. Select the title of a section to open it.

## For scripts

Check the exit code first, and then parse standard output. `0` is success, `2` is a refused command
line, and `1` is any other failure ([Exit codes](#exit-codes)). With exit `2`, no command prints a
report. With exit `1`, it depends on the command:

| Command and its JSON fields | Exit `1` can mean | Is the report on standard output with exit `1`? |
|---|---|---|
| [`pack`](#the-pack-json-report) | The pack failed, or a gate such as `--max-size`, `--deny`, `--scan-fail-on` or `--smoke` failed | No. Only after a failed `post-pack` hook: yes |
| [`lint`](check-image.md#check-the-hardening-of-a-binary) | The binary fails a `--fail-on` gate, or `lint` could not read it or refused it | Yes if a gate failed. No if the file could not be read or was refused |
| [`graph`](inspect.md#the-graph-json-report) | A library is missing, or `graph` could not read the binary or refused it | Yes if a library is missing. No if the file could not be read or was refused |
| [`diff`](inspect.md#the-diff-json-report) | With `--exit-code`, the directories differ. Or `diff` could not run | Yes if they differ. No if `diff` could not run |
| [`verify`](verifying.md#the-verify-json-report) | A check failed or could not run | No |
| [`unpack`](inspect.md#the-unpack-json-report) | The archive could not be unpacked or was refused | No |
| [`index`](platforms.md#the-index-json-report) | The index could not be made, pushed or signed | No |

- A failed gate exits `1`, the same as an error. For `lint`, `diff` and `graph`, standard output tells
  them apart. For `pack` and `verify`, only the text on standard error does, and that text can change
  in any release. [Security gates in CI](check-image.md#security-gates-in-ci) lists the gates.
- Without `--exit-code`, `diff` exits `0` when the directories differ. With it, `diff` also exits `0`
  if only FIFOs, sockets or devices differ, [until 3.0](deprecations.md#diff-special-files).
- `pack --sign` and `index --sign` can fail after the push. The image or index is then in the registry,
  and no report is printed. The error says that it is not signed, or which attestation failed, that of
  the SBOM or of the [provenance record](provenance.md).
- Each command also exits `1` if it cannot write its report to standard output. The report is then lost
  or cut off. See [When output cannot be written](#when-output-cannot-be-written).
- `pack --oci-archive /dev/stdout` writes the archive to standard output, and then the report.
- The reports of `pack`, `graph` and `index` have a list `warnings`. The other commands print warnings
  only to standard error. A warning is text for people, so do not compare it with a fixed text.
- The report of `graph` also has a list [`notes`](inspect.md#the-graph-json-report) (from 2.8). A note is
  no warning, so a job that fails on any warning can leave the notes out.
- A hook gets its data in [two variables](ci.md#the-variables-that-a-hook-gets).

This section describes what the commands do now.
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) says what stays
the same between releases. Five of its rules matter for a script:

- A minor or patch release can make a run fail that exited `0` before. It does so to
  [fix a wrong exit `0`](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-fix-of-a-wrong-exit-0)
  (the run then exits `1`) or to
  [close a security hole](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-security-exception)
  (`1` or `2`). `pack go --cgo-confine` and `pack --packages-confine` can also stop more in a minor
  release. A bug fix can correct what the image holds or what `pack` finds in it, and then a gate on it,
  such as `--max-size` or `--scan-fail-on`, can give another result.
  [Upgrade within 2.x](deprecations.md#upgrade-within-2x) lists the likely cases.
- A field of a report keeps its name, its type and the meaning that these pages give it. A field that is never
  `null` does not become `null`. A bug fix can correct a value that does not match these pages.
- A minor release can add a field to a report. Ignore a field that you do not know.
- A minor release can add a new value to a field that these pages mark as **open to new values**. There,
  expect a value that you do not know. The marked fields are `libc` (`pack`, `graph` and `lint`), `kind`
  and the `build_type` and `builder` of `provenance` (`verify`), `source.ecosystem`, `source.verified` and `type` in `apk_packages` (`pack`), and `field` in
  `escaped_paths` and `kind` in `special_files` (`diff`).
- A new value of a flag, such as a new `--fail-on` gate, can appear in the report, as in `violations`, but only
  if you use that value.

## The `pack` JSON report

`pack --format json` prints one object with these fields:

- `tag`, `archive`, `pushed`, `staged_dir`: where the image went. The one for the sink you used
  is set and the others are null: the loaded image tag, the `--oci-archive` path, the `--push`
  reference, or the `--no-build` directory.
  `pushed` holds the reference as you gave it, or with
  [`--push-untagged`](usage.md#push-without-a-tag) the one with the digest. After a push with a tag, only
  `signed` and `docker_sbom` have the digest, so it needs `--sign` or `--push-docker-sbom`.
- `entrypoint`: the packed binary's real path in the image, after symlinks
  (`/usr/local/bin/<name>` for a program from a source). It does not change with `--entrypoint` or
  `--init`.
- `interpreter`: the path of the loader in the image, such as `/lib64/ld-linux-x86-64.so.2`. The binary's
  `PT_INTERP` entry names it. It is null for a binary with no such entry, such as a static one.
- `libc`: the C library behind that loader: `"glibc"`, `"musl"`, or null with no loader. This field is
  **[open to new values](#for-scripts)**.
- `sysroot`: the directory that the libraries were read under. It is `/` unless
  [`--sysroot`](platforms.md#pack-against-a-sysroot) or `--sysroot-image` is set.
- `sysroot_image`: from 2.12. The image given to [`--sysroot-image`](platforms.md#a-root-from-a-distro-image),
  or null. `sysroot` is then the temporary directory that held its root, which is gone after the pack.
- `size`: `entries` (each with `path`, `before` and `after` in bytes), `total_before`,
  `total_after`, and the booleans `stripped` and `upx`. It covers the ELF payload: the binary,
  the loader, the libraries and the NSS modules. The libraries of an `--add-binary` program and of a
  dynamic tini are included, and the added program itself is not.
- `warnings`: a list of warning lines. **An empty list does not mean that there was no warning.** Some go only to
  standard error, such as:
    - those of a `--smoke` run
    - those about the `--output` directory
    - the one about too little room for syft and grype
    - some deprecations
    - those of the library search, such as for a library of another architecture or a path that cannot be
      read. As for [`graph`](inspect.md#the-graph-json-report), standard error gets about 256 KiB of
      the warnings about one thing, and then a line with the number of the others. No field of this report holds
      the others

    [Paths in the lines are escaped](#how-scratchsmith-escapes-a-path-in-its-messages), so a file or link name
    cannot forge a line or change the terminal.

- `smoke_ok`: `true` after a passing `--smoke`, also when a warning says that the program did not
  start, may not have run or probably crashed, otherwise null.
- `sbom`: the SBOM path with `--sbom`, otherwise null.
- `scan`: with `--scan`, the finding counts `critical`, `high`, `medium`, `low`, `negligible`,
  `unknown` and `total`. Otherwise null.
- `signed`: the by-digest reference that `--sign` signed, otherwise null.
- `docker_sbom` (from 2.12): with [`--push-docker-sbom`](usage.md#push-the-sbom-for-docker), two by-digest
  references: `index`, which the tag names if there is one and `--sign` signs, and `image`, the image in it. Otherwise null.
- `packages`: the packages that own the bundled files. It is an empty list if no package owns one, and null if it
  is not reported, for example on a host with no dpkg or rpm database. See
  [The `packages` list in the JSON report](check-image.md#the-packages-list-in-the-json-report).
- `apk_packages` (from 2.12): [the same list](check-image.md#apk-packages) for an apk database, such as Alpine's.
  `packages` is null there. Otherwise null. Its `type` is `"apk"`, **[open to new values](#for-scripts)**.
- `source` (from 2.5): with `pack go`, `pack github` or `[fetch]`, an object that says where the program came
  from. Otherwise null. [Its fields](#source-fields) are below.
- `timings`: the time that each phase of the pack took, in milliseconds. Use it to find the slow part of a
  pack in CI, or to turn the phases into the spans of a build trace.

To check a field in a job, use `jq`. This command fails if the image has another loader:

```sh
scratchsmith pack --format json ./app | jq -e '.interpreter == "/lib64/ld-linux-x86-64.so.2"'
```

<a id="source-fields"></a>The fields of `source`:

| Field | With `go` | With `github` |
|---|---|---|
| `ecosystem` | `"go"` | `"github"` |
| `spec` | The source as given | The same |
| `name` | The module | The repository |
| `version` | The version of the module | The tag of the release |
| `asset` | null | The name of the release file |
| `asset_member` | null | The path of the program in the archive, or null |
| `digest` | The `h1:` hash of the module, or null | The `sha256:` hash of the file |
| `builder` | `host:` and the Go version that built it | `"none"` |
| `verified` | `["go-sumdb"]` if the Go checksum database checked the module that you named, else an empty list | `["user-sha256"]`. From 2.8, `"cosign-identity"` comes after it if cosign checked [the signer](pack-go.md#check-who-signed-the-file). From 2.11, `"github-attestation"` comes after it if cosign checked [GitHub's attestation](pack-go.md#check-githubs-attestation-of-the-file) |
| `signer` (from 2.8) | null | After that check of the signer, an object with the fields below, else null |
| `cgo` (from 2.8) | `true` or `false`: whether the build had cgo on | null |
| `confinement` (from 2.8) | With `--cgo-confine`, an object with the fields below, else null | null |

- `ecosystem` and `verified` are **[open to new values](#for-scripts)**. Test if `verified` has a value, and do
  not compare the whole list.
- `signer` has `identity`, `identity_is_regexp` (`true` if `identity` is a pattern) and `issuer`, as you gave them. If
  you gave no issuer with `--asset-attestation`, `issuer` is that of GitHub Actions,
  `https://token.actions.githubusercontent.com`. With `"github-attestation"`, `signer` names the
  signer of the attestation, which is the workflow that attested the file. From 2.12, `signer` also has
  `github_workflow_repository`, with [the same meaning as in `verify`](verifying.md#the-verify-json-report).
- `confinement` has `landlock`, the version of
  [the Landlock rules that confined the build](pack-go.md#what-the-kernel-adds), such as `6`, and `extra_read`, the
  real paths of the `--cgo-confine-read` folders.

<details markdown="1">
<summary markdown="block">

### The `timings` object: the time of each phase

</summary>

```sh
scratchsmith pack --format json --sbom --oci-archive app.tar ./app | jq .timings
```

```json
{
  "fetch_ms": null,
  "resolve_ms": 19,
  "stage_ms": 9,
  "sbom_ms": 1569,
  "scan_ms": null,
  "deliver_ms": 734,
  "smoke_ms": null,
  "sign_ms": null,
  "total_ms": 2332
}
```

| Field | Phase |
|---|---|
| `fetch_ms` | From 2.5: build or download the program (`pack go`, `pack github` or `[fetch]`), with the check of its signer |
| `resolve_ms` | Read the binary and resolve its libraries |
| `stage_ms` | Build the root filesystem: libraries, loader, NSS modules (the plugins glibc uses to look up names), extras, added files, locales, strip and UPX, the package lookup, and the copy into `--output` |
| `sbom_ms` | Generate the SBOM (`--sbom`) |
| `scan_ms` | Scan for vulnerabilities (`--scan`) |
| `deliver_ms` | Build the image and load it, write the archive, or push it |
| `smoke_ms` | Smoke-run the image (`--smoke`) |
| `sign_ms` | Sign the image and attest the SBOM and the [provenance record](provenance.md) (`--sign`) |
| `total_ms` | The whole pack, from the first read of the binary, or from the start of the fetch, to the finished report. Hook run time is not counted. The pull of `--sysroot-image` counts only here |

A phase that did not run is `null`. With `--no-build`, `deliver_ms` is `null`, because no image
is built. Without `--sysroot-image`, the phases add up to a little less than `total_ms`. The text report does not show the
timings.

</details>

## Exit codes

`0` is success. `2` is a usage error: scratchsmith refused the command line, or a value that it could parse in
`scratchsmith.toml`, such as a label with no `=`. `1` is any other failure. That includes a `scratchsmith.toml`
that does not load, such as one with an unknown key or a value of the wrong type.
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#exit-codes) has
the full rule and its exceptions. The sections below have the special cases, which are part of the
same contract. [History of the exit codes](#history-of-the-exit-codes) has the fixes.

### When output cannot be written

If a command cannot write its output to standard output, scratchsmith prints `error: writing stdout
failed:` with the reason on standard error and exits `1`, under GitHub Actions or not. A full disk is
one cause. The line and the exit code come at the end of the command, so a `--push` still completes.

A write to a closed pipe fails too. When `head` (or `grep -q`) exits before scratchsmith ends its
output, scratchsmith exits `1`. When the pipe takes the whole output before `head` exits, no write
fails, so scratchsmith exits `0`.

These cases differ:

- **An archive on standard output** (`pack --oci-archive /dev/stdout`): a failed write of the archive
  fails the pack at once, with `error: writing the OCI archive /dev/stdout:` and the reason. The exit
  code is still `1`.
- **Standard output open only for reading** (`1< file`): outside GitHub Actions, from 2.6.5, the run
  exits `1` with `error: writing stdout failed:`. That covers `pack --oci-archive /dev/stdout 1< file`
  too. It still writes the whole archive to the file, but its report is lost, so it exits `1`.
- **A closed standard output** (`>&-`): scratchsmith drops the output, and the exit code stays the same.
  The program then starts with `/dev/null` there, so no write fails.
- **[`pack --watch`](ci.md#pack-again-on-every-change)**: outside GitHub Actions, it prints the line after
  each round whose report it could not write, and goes on. Under GitHub Actions, it does not print the
  line while it watches. A watch ended by Ctrl-C [ends by that signal](#a-run-ended-by-a-signal).
- **A usage error** still exits `2`.
- **The text of `--help`, `--version` and a parse error** is not covered. If it cannot be written, the exit
  code is still `0` for `--help` and `--version`, and `2` for a parse error.
- **A message to standard error** that scratchsmith cannot write is lost, and the exit code does not
  change, under GitHub Actions or not.

<details markdown="1">
<summary markdown="block">

### The end of the output under GitHub Actions

</summary>

Under GitHub Actions, scratchsmith's output goes through [its own output filter](ci.md#in-ci). From 2.6.5,
at the end of the run, scratchsmith waits until the filter has written everything, however slow the
reader is. When a signal ends the run, [the wait is short](#how-scratchsmith-passes-a-signal-on-to-a-running-tool).

A process that scratchsmith started can still hold the stream open. The wait then ends after 5 seconds
with no progress, or at once when the filter can tell that it gets text from that process. The filter
can then still hold the start of a last line that has no line break. That text is lost:

- On standard output, after the 5 seconds: the run exits `1` with an error.
- On standard error, after the 5 seconds: the exit code stays the same. scratchsmith prints a warning,
  unless it prints the error for standard output.
- When the wait ended on the other process's text: scratchsmith reports nothing, because the filter
  cannot tell whose text it is. A hook's output is the exception. A loss there keeps the exit code and
  gets the warning in this case too, unless scratchsmith prints the error for standard output.

</details>

### A run ended by a signal

A run ended by a signal sent to scratchsmith ends by that signal. As PID 1 of a pid namespace, as in a
container, the kernel drops that signal. There, scratchsmith exits `128` plus the signal number, such as
`143` for SIGTERM, once a tool or hook has started, or `pack github` has checked its file. This is
outside the `0`/`1`/`2` contract.

A crash of scratchsmith's own, such as an abort by SIGABRT, is not such a run. It is not an exit code
that the contract promises. From 2.8.0, a release binary also aborts if a calculation overflows an
integer, so that it does not go on with the wrapped number. A shell reports the abort as `134`. In a
container where scratchsmith is the main process, the code can be another one, such as `139`. An overflow
is a bug in scratchsmith, so please [report it](https://github.com/schubydoo/scratchsmith/issues), or
[privately](https://github.com/schubydoo/scratchsmith/blob/main/SECURITY.md) if a file that you do not trust
causes it.

[How scratchsmith passes a signal on to a running tool](#how-scratchsmith-passes-a-signal-on-to-a-running-tool)
says what the running tool gets.

### A smoke run whose container never started

<a id="a-smoke-run-that-nerdctl-ends-with-exit-code-1"></a>
`pack --smoke` exits `1` if the engine says that the container never started. nerdctl has this rule from
2.7.0, docker and podman from 2.7.7. Two cases only warn: a run that ends with exit code `125`,
[until 3.0](deprecations.md#smoke-exit-125), and a container that has not started after 15 seconds.
[Smoke-run the image](check-image.md#smoke-run-the-image) has the other results of a smoke run.

### An empty or invalid signer in `verify`

`verify` exits `1`, not `2`, if `--certificate-identity` or `--certificate-oidc-issuer` is empty, or if
the `--certificate-identity-regexp` pattern is not a valid regular expression. A pattern that is empty
or does not start with `^` exits `2`. So does a run that also has a bad image reference, a
`--certificate-github-workflow-repository` that is not `OWNER/REPO`, or `--sbom` or
`--provenance` on an image index that `pack --push-docker-sbom` did not push. In 3.0, an empty value and a
pattern with an unmatched `)` [exit `2` too](deprecations.md#an-exit-code-that-changes-in-30).

## History of the exit codes

These releases changed an exit code or fixed one. The "wrong-exit-`0` rule" is
[the fix of a wrong exit `0`](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-fix-of-a-wrong-exit-0)
in COMPATIBILITY.md.

<details markdown="1">
<summary markdown="block">

### Before 2.0.0: a refusal made after the parse

</summary>

Before 2.0.0, a refusal made after the parse exited `1`. That change is a 2.0.0 break. It had no
deprecation cycle, because 1.x promised only a non-zero code for these refusals. The 2.0.0 migration
notes in [Removed in 2.0.0](deprecations.md#removed-in-200) list it.

</details>

<details markdown="1">
<summary markdown="block">

### 2.6.0 to 2.6.3, under GitHub Actions: a failed write to standard output

</summary>

In 2.6.0 to 2.6.3, under GitHub Actions, a failed write of a command's output to standard output did
not fail the run. When scratchsmith wrote nothing more, the run exited `0`, and the output was lost.
When it wrote again, the run crashed (SIGABRT, which a shell reports as `134`). From 2.6.4 both cases
exit `1`, also for a closed pipe. So a step with `pipefail`, such as `shell: bash`, that pipes
scratchsmith into `head` or `grep -q` can now fail. Only the exit-`0` case shipped as a fix under the
wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.6.4, outside GitHub Actions: a failed write to standard output

</summary>

Up to 2.6.4, outside Actions, a failed write of a command's output to standard output ended the run
with a panic, which in a release binary aborts the process (SIGABRT, which a shell reports as `134`).
That abort was a crash, not an exit code the contract promises.

</details>

<details markdown="1">
<summary markdown="block">

### 2.6.0 to 2.6.4, under GitHub Actions: a slow reader of the output

</summary>

In 2.6.0 to 2.6.4, under GitHub Actions, scratchsmith waited at most 5 seconds at the end for its
output filter to write the rest of the output. A reader slower than that lost the rest, and the run
still exited `0`. From 2.6.5, the wait follows the rule in
[The end of the output under GitHub Actions](#the-end-of-the-output-under-github-actions), and a run
that loses the start of a last line of standard output after the 5 seconds exits `1`, where it exited
`0`. This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.6.4, outside GitHub Actions: standard output open only for reading

</summary>

Up to 2.6.4, outside GitHub Actions, a run whose standard output was open only for reading
(`1< file`) lost its output and still exited `0`. `pack --oci-archive /dev/stdout 1< file` lost only
its report. From 2.6.5, such a run exits `1`. This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.6.5: a smoke run whose container nerdctl never started

</summary>

Up to 2.6.5, `pack --smoke --runtime nerdctl` could print `smoke-run ok` and exit `0` although
nerdctl never started the container, as with `--user` and a name that the image does not have.
nerdctl exits `1` for its own failure, and scratchsmith read that as the program's exit code. From
2.7.0, [the rule above](#a-smoke-run-whose-container-never-started) holds, and such a run exits `1`.
This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### 2.7.1 to 2.7.3: a FIFO that `graph` refuses

</summary>

In 2.7.1 to 2.7.3, `graph` warned and exited `0` when a FIFO named with `--include` gave more than
256 MiB or a damaged ELF. From 2.7.4 it exits `1`, as in 2.0.0 to 2.7.0.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.7.6: a smoke run whose program never started

</summary>

Up to 2.7.6, `pack --smoke` could print `smoke-run ok` and exit `0` in these cases, although the program
never started. From 2.7.7, they exit `1`:

- docker or podman says that the container never started, before the 15 second limit, and its command
  did not end with code `125`
- the kernel refused the entrypoint with `exec format error`, in an image for the host's architecture. Some
  cases exit `1` only [from 2.12.0](#up-to-2110-a-smoke-run-whose-program-the-kernel-refused)
- glibc's loader refused a library version, and more than 64 KiB of other messages followed

This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.7.7: a dpkg lookup that failed with exit code 1

</summary>

Up to 2.7.7, `pack` with `--packages image`, or with `--packages sbom` and `--sbom` or `--scan`, could
exit `0` with an empty package list and no warning, although `dpkg-query` had failed with an error of its
own and exit code 1. dpkg uses that code for a file that no package owns too. From 2.8.0, scratchsmith also
[reads dpkg's message](check-image.md#hosts-with-no-package-database), and such a run exits `1`. The default
selection and `--packages report` still exit `0`, now with a warning. This shipped as a fix under the
wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.9.2: a library that could not be read for the loader cache

</summary>

Up to 2.9.2, `pack` could exit `0` with no message although a read of a staged library, or of its
directory, had failed, for example because of a disk error. The check of the library's soname then
skipped it, or it got no soname link, and with a loader for another architecture no entry in
`ld.so.cache`. From 2.9.3, `pack` names the file and exits `1`. A file that you have no permission to
read is still skipped, because `ldconfig` cannot read it either. This shipped as a fix under the
wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.9.3: a package database that could not be read

</summary>

Up to 2.9.3, `pack` with `--packages image`, or with `--packages sbom` and `--sbom` or `--scan`, could
exit `0` with no message although an error, for example of the disk, hid a package database. One example is a
dpkg database beside an rpm one that `rpm` could read. The packages of the hidden one were then missing. From
2.9.4, `pack` names the path and the error, and exits `1`. The default selection and `--packages report` still
exit `0`, now with a warning. Each error counts, also "too many open files", except for a missing path, no
permission, a name that is too long and links that form a loop. A hidden rpm database beside a dpkg one that
`pack` reads changes nothing, because `pack` then reads only the dpkg one.
This shipped as a fix under the wrong-exit-`0` rule.

</details>

<details markdown="1">
<summary markdown="block">

### Up to 2.11.0: a smoke run whose program the kernel refused

</summary>

Up to 2.11.0, `pack --smoke` could print `smoke-run ok` and exit `0` in these cases, although the kernel
refused the program with `Exec format error`. From 2.12.0, they exit `1`:

- for the host's architecture, podman with crun, and an `--entrypoint` that is a bare name or a relative path
- for the host's architecture, `--init` with a tini that was built with musl, such as the `tini-static` of Alpine
- on a busy host, for any architecture, the engine's command still runs after the 15 seconds, but the engine says
  that the container has ended with an error

Such a run still exits `0` in 2.x in these cases, each with a warning:

- The pack gave any warning before the run, other than `no NSS modules staged` for a static program.
- The engine gives no clear answer whether the container started, or says after the 15 seconds that it has not.
- The run exits `125`, and the engine does not say that the container started.

If the engine still reports the container as running after the 15 seconds, the run passes as `smoke-run ok`,
with no warning, because a program that runs can print such a line itself.
With any other exit code, a container that never started exits `1`.
This shipped as a fix under the wrong-exit-`0` rule.

</details>

## How scratchsmith escapes a path in its messages

scratchsmith escapes every path that it quotes in its own errors and warnings. This includes a
path you typed, such as an `--output` directory, an `--oci-archive` file, a config file, a binary
that is not there, or the archive and directory of `unpack`.

The `warnings` list in `--format json` holds the same escaped text. A script that looks for a path there
must look for the escaped form. The other words of a warning can change in any release. The text report
also escapes any whole warning line that still holds a character that breaks or reorders a line.

<details markdown="1">
<summary markdown="block">

### The escapes and the exceptions

</summary>

The escapes are:

- a newline shows as `\n`
- a tab shows as `\t`
- an escape character shows as `\u{1b}`
- a quote, apostrophe or backslash shows as `\"`, `\'` or `\\`, also in an honest name such as
  `/opt/John's app`
- bytes that are not UTF-8 show as `�`
- a carriage return shows as `\r`
- any other control character, or an invisible format character such as a bidi mark, shows as
  `\u{…}`, for example `\u{202e}`

Some errors end with `at path` and a path in double quotes, often of a temporary file. There, an
apostrophe shows as it is, and a byte that is not UTF-8 shows as `\xFF`, for example.

The text reports, such as those of `pack`, `index`, `unpack` and `verify`, escape a path, a
reference, an identity or an issuer only when it holds a character that breaks or reorders a line.
So do most errors about a value that you typed, that the config file holds or that Go reported. An
error that puts the value in double quotes also escapes a quote or a backslash in it. An error about
the file itself, such as one that cannot be read, escapes its path as in the list above.

</details>

## Tools that some flags need

| For | You need |
|---|---|
| Loading the image (the default) and `--smoke` | Docker, podman or nerdctl, whichever `--runtime` names |
| `--smoke` for another architecture | Also [an emulator](platforms.md#pack-for-another-architecture), unless the host's CPU runs the program itself, as with `386` on amd64 |
| A dynamic glibc program | `ldconfig`, but not for an image of another architecture, and not with `--sysroot-image` or [a `--sysroot` other than `/`](platforms.md#pack-against-a-sysroot) on an x86_64 or arm64 host |
| A static program, if `--include`, `--add-binary` or a dynamic glibc tini brings libraries | `ldconfig`, as above |
| `--sbom` | syft |
| `--scan`, `--scan-fail-on` | grype |
| `--sign`, `verify` | cosign |
| `--provenance` of `pack` and `verify` | cosign 2.2.1 or later |
| `pack github` with [a check of the signer](pack-go.md#check-who-signed-the-file) or [of GitHub's attestation](pack-go.md#check-githubs-attestation-of-the-file) | cosign 2.6 or later |
| `--strip` | `strip`. For a program of another architecture, its own, such as `aarch64-linux-gnu-strip`, or `llvm-strip` |
| `--upx` | upx |
| `--init` | [tini](configure-image.md#add-an-init) |
| `--locale` | `localedef` and the glibc locale sources, only if the host has no [directory for the locale](configure-image.md#stage-a-locale) |
| `--packages` | `dpkg-query` or `rpm`. On an rpm host, [the package records](check-image.md#the-package-records-for-the-sbom-and-the-image) also need `rpmdb`. An apk host needs no tool |
| `--packages-confine` | Also Linux 6.7 or later with Landlock on. Without it, `on` fails, and `auto` warns and goes on |
| `pack go` | Go |
| `pack go --cgo` | Also a C compiler: `gcc`, or the one that `CC` names |
| `pack go --cgo-confine` | Also Linux 6.7 or later with Landlock on |

`lint`, `graph`, `diff`, `unpack`, and `index` without `--sign` need none of these.

If the tool for `--sbom`, `--scan`, `--scan-fail-on`, `--sign`, `--strip` or `--upx` is missing, the pack fails
with exit `1`. With `--sign`, nothing is pushed then. One case exits `2`: `--strip` for a program of another
architecture, with `--sysroot-image` or a `--sysroot` other than `/`.

`scratchsmith doctor` shows which of these programs your host has. It does not check the emulator,
Landlock, a `strip` for another architecture or a compiler that `CC` names.

## The tools that scratchsmith runs

syft, grype, cosign and ldconfig each have a time limit: syft 15 minutes, grype 30 minutes, cosign
10 minutes (1 minute for the question for [its Go version](pack-go.md#check-who-signed-the-file)), and
ldconfig 5 minutes. A run past its limit is stopped, and the pack fails with an
error that names the tool and the limit. For `pack github` with `--asset-bundle`, cosign can run twice to check
[the repository of the signature](pack-go.md#the-repository-of-a-signature), and each run has the whole limit.
So can `verify` for [the repository of the signer](verifying.md#the-repository-of-the-signer), with up to three runs
with `--sbom` or `--provenance`, and four with both.
For the files of
[a dynamic tini](configure-image.md#add-an-init), `ldconfig` past its limit only warns.
For syft, grype, ldconfig and the cosign checks of `verify` and `pack github` (`cosign verify`,
`cosign verify-attestation`, `cosign verify-blob` and `cosign verify-blob-attestation`), the stop also ends every process in the tool's
process group.
`cosign sign` and `cosign attest` share the terminal, so the stop ends only cosign itself.
grype's limit leaves room for its first run, which downloads its vulnerability database.

With `--sysroot`, the `--packages` lookup has
[limits](security-changes.md#sysroot-package-lookup-past-its-limit) too.

syft and grype run with `-vvv` and a private folder in `$TMPDIR` as their `TMPDIR`, if scratchsmith
can make one. It [reads that log](check-image.md#files-that-syft-and-grype-copy-to-tmpdir).

If the tool fails or reaches its time limit, scratchsmith quotes only warnings, errors and the first
lines of a crash of the tool from the log. A file name with a line break can make the rest of another
entry look like an error, but such an entry holds file names, not the configuration.

A log file that you set in the configuration of syft or grype gets the whole log. It holds file
names and that configuration, which can include a secret, such as a database URL with a password.

<details markdown="1">
<summary markdown="block">

### How scratchsmith passes a signal on to a running tool

</summary>

If scratchsmith ends early, most running tools end too. syft, grype, ldconfig, the cosign checks of
`verify` and `pack github`, `rpmdb` (for the rpm package records), `rpm` and `dpkg-query` on the copy
of a `--sysroot` root's database, the `go install` of `pack go` and each hook run in a process group of
their own. So a terminal's Ctrl-C does not reach them directly.

The following runs do not end with scratchsmith: `strip`, `upx`, `localedef`, the engine's load without
`--smoke`, `rpm` and `dpkg-query` on the host's own database, a registry's credential helper, and short checks such as
`go env`. They share its process group, so a signal from the terminal, such as Ctrl-C or Ctrl-\, reaches
them, but scratchsmith passes none on.

scratchsmith passes four signals on: SIGINT (Ctrl-C), SIGTERM, SIGHUP (a closed terminal or a
dropped ssh session) and SIGQUIT. It sends the same signal to the tool and to every process in its
process group. They get 2 seconds to clean up and end. Then scratchsmith kills what is left with
SIGKILL, also a tool that still cannot start then, such as one on a network mount that does not
answer. It takes up to 2 seconds to remove
[some of its temporary directories](#temporary-directories), and waits up to 2 seconds more until its
reader has taken the last output. Then it ends by the signal it got. A second Ctrl-C or SIGTERM in that time changes nothing.

`cosign sign` and `cosign attest` share the process group of scratchsmith, so a terminal's Ctrl-C
or Ctrl-\ reaches them and the processes they started directly. scratchsmith passes only a SIGTERM
or a SIGHUP on to them, and only to cosign itself. They get the same 2 seconds. A SIGINT or SIGQUIT
that `kill` sends to scratchsmith alone does not reach them, so cosign gets SIGKILL after the
2 seconds.

The container engine's command of a `--smoke` run shares the process group too, and gets the same
signals and the same 2 seconds. So does the engine's `load` before such a run. The container belongs to
the engine, so scratchsmith then removes it with `rm -f`, and the image's second name with `rmi`,
before it ends. If one of these two commands cannot start within 2 seconds, scratchsmith stops it, and what
it removes can stay.

Ctrl-Z is not passed on. It pauses scratchsmith and the tools in its process group, such as
`cosign sign` or `strip`. The container of a `--smoke` run goes on, and its program can get the
Ctrl-Z from the engine. A tool in a process group of its own runs on. But a tool whose output
scratchsmith reads, such as grype, waits once it has printed a lot. Every time limit goes on in the
pause, and a tool that still runs past its limit is stopped as soon as you resume scratchsmith.

A signal that scratchsmith starts with as ignored, as a background job of a shell does with
SIGINT, stays ignored.

Cancelling a GitHub Actions run stops the step's shell, not scratchsmith. scratchsmith and the tool
go on until they finish, unless the runner's end-of-job cleanup stops them first.

If scratchsmith gets SIGKILL, it can pass nothing on. The kernel kills each tool, except the
runs above that do not end with scratchsmith. A process that a killed tool started runs on until it finishes. The kernel does not kill `rpmdb --exportdb` on the
host's own database, by design: a SIGKILL with no SIGTERM first can leave stale Berkeley DB locks.
It ends on its next write to the closed pipe, or runs on until it finishes. The kernel does not
kill the engine's command of a `--smoke` run or the `load` before it, and nothing removes the container. Its name starts
with `scratchsmith-smoke-`, so `docker ps -a --filter name=scratchsmith-smoke-` finds it, and
`docker rm -f` with that name removes it. The image can keep its second name too:
`docker images localhost/scratchsmith-smoke` finds it, and `docker rmi` with that name and tag removes it.

scratchsmith can be PID 1 in a container, as in the toolbox image started by `docker run` without
`--init`. There the kernel does not let it end by its own signal. Once a tool or hook has started,
or `pack github` has checked its file, it exits with 128 plus the signal number instead, so 130 for
SIGINT and 143 for SIGTERM. Ctrl-Z does nothing there.

</details>

<details markdown="1">
<summary markdown="block">

### How an error quotes the messages of a tool

</summary>

These tools quote their messages in the error when they fail:

- syft, grype, `cosign version`, `cosign verify`, `cosign verify-attestation`, `cosign verify-blob` and
  `cosign verify-blob-attestation`
- `strip`, `upx`, `ldconfig` and `localedef`
- `dpkg-query`, `rpm` and `rpmdb`
- the engine's `load`
- `go env` and `go version -m` for `pack go`, and `go install -n`, the download before a build with
  `--cgo-confine`

A failed `--smoke` run quotes the container's messages the same way, and so does a warning about how the
run ended. The quote follows these
rules:

- It holds the last 20 lines of the messages. For syft and grype, these are the
  [warnings, errors and a crash](#the-tools-that-scratchsmith-runs).
- For syft, grype, `ldconfig`, `cosign version`, `cosign verify`, `cosign verify-attestation`,
  `cosign verify-blob`, `cosign verify-blob-attestation` or `go install -n` stopped at its time limit, it holds the last 10 lines.
- One line stays on the error's own line. Two or more lines go on lines of their own behind `|`.
- Each line is cut at 512 bytes.
- A line that holds a character that breaks or reorders a line is escaped. So a tool's output,
  or text a registry or a packed binary gave it, cannot pass for a line of scratchsmith's own.

`cosign sign` and `cosign attest` are the exception, because keyless signing shows a login link and
can ask for a code. scratchsmith shows their messages as they come, also a prompt without a line
end, and their error says that their messages are above. Every line goes behind `|`, and none is left
out. So text that a registry gave cosign cannot pass for a line of scratchsmith's own either:

- A character that breaks or reorders a line, such as an escape character or a carriage return, is
  escaped, but not a tab. Bytes that are not UTF-8 show as `�`.
- A line of more than about 21 KiB goes on in a new line behind `|`.
- In GitHub Actions, a line shows once it is complete, and a workflow command in it is rewritten.

The output of `go install` in `pack go` follows the same rules.

For the quote in an error, scratchsmith keeps only the last 64 KiB of the messages. When there were
more lines than it quotes, the first quoted line reads `…(N earlier lines)`. A cut line ends in
`…(+N bytes)`, and a tool that printed nothing shows `(no messages)`. A `--packages` lookup that
fails with only a warning puts the tool's lines on one line, separated by ` | `.

</details>

## Registry connections

[Push to a registry](usage.md#push-to-a-registry) has the login from the Docker configuration, the
anonymous access and the plain HTTP rule.

`--push`, `index` and `verify` use these time limits:

- Connection: each try to connect to a registry or token host ends after 30 seconds. With no stored
  login, a command tries a silent registry up to three times, so it gives up after up to about
  90 seconds. The error names the endpoint.
  [Logins and token servers](#logins-and-token-servers) says when the command goes on instead.
- Token exchange: if the token host sends nothing for 60 seconds, the token exchange for a login
  fails. So does the request for an anonymous token at a token server on another host, except at Docker
  Hub.
- Registry requests: 2.x has no limit on the time of a whole request, so a large layer can take long. A
  registry that takes a request and never answers keeps the command waiting. The one exception is
  the first request with a stored login: after 60 seconds without an answer, the command fails.
- Silent registry: except for that first request with a stored login and the token exchanges above, when a
  request has moved no data in either direction for 60 seconds, a warning names the server that is
  silent. The command goes on waiting while the connection is up, and its exit code does not change. That
  also holds if the registry stops reading an upload. If the same request stays silent, the warning comes
  again after 2, 4 and 8 minutes, and so on. After 30 minutes, one more warning
  says that [3.0 ends such a request](deprecations.md#stalled-registry-request) with exit code `1`. To stop,
  press Ctrl-C. The time starts again when the system takes more of the upload, or when a part of the
  answer comes. scratchsmith does not see what the system still has to send, and a large layer usually
  goes up in many requests of up to 4 MiB. So on a slow connection, an upload that still moves can give the 60-second warning
  several times.
- Lost connection: a short network outage does not end a request. If the network does not come back, the
  command exits `1`. That takes about 1 minute if the registry had received all that was sent, or else about
  15 to 30 minutes, as in most uploads. The longer time comes from the TCP settings of the host, such as
  `net.ipv4.tcp_retries2`. To stop a push sooner in CI, put a time limit on the command, such as
  `timeout 10m scratchsmith pack ...`.

The pull of `--sysroot-image` has the same limits for a connection and a token. But if the registry sends
nothing for 60 seconds during a request, the pull ends with exit code `1`. Without a login for the registry,
one that is silent from the start gets a warning first, and the pull ends after about 2 minutes. A manifest
or image config can have up to 4 MiB.

`index` and `verify` read a manifest of up to 16 MiB (16777216 bytes) from a registry, and `index` an image
config of up to 16 MiB. For a larger one, the command exits `1`, and the error names which one and the limit.
A [source of `index` that is an index of one image](platforms.md#multi-arch-images) can have up to 64 KiB and
list up to 16 attestation manifests. Each of those and the manifest of the image can have up to 4 MiB. Past
that, it is refused as any other index.
The answer to an upload or to the push of a manifest can have any size. `unpack` has a
[lower limit](inspect.md#the-limits-of-unpack) of 4 MiB for these files in an archive. See
[Security changes](security-changes.md#a-manifest-or-image-config-over-16-mib-from-a-registry).

If the host has no CA certificate store that works, such as a minimal container, `--push`,
`--sysroot-image`, `index` and `verify` use the Mozilla root certificates built into scratchsmith. They print a
warning when they do. To use your own certificates, set `SSL_CERT_FILE`. `pack github` follows the
same rules. The
[`:toolbox` image](ci.md#run-pack-in-a-container-the-toolbox-image) sets `SSL_CERT_FILE` to its own
certificates, so scratchsmith does not use the built-in ones there.

`--push`, `--sysroot-image`, `index`, `verify` and `pack github` use the proxy that `HTTPS_PROXY` names, or `ALL_PROXY` if that
is not set. For a registry on plain `http`, which is one [on your own
machine](usage.md#a-registry-on-your-own-machine), `HTTP_PROXY` or `ALL_PROXY` counts. So a local test registry
can fail when one of them is set. To reach a host without the proxy, put it in `NO_PROXY`, such as
`NO_PROXY=localhost,127.0.0.1`. The names in lowercase work too. A `socks5://` proxy does not work.

<details markdown="1">
<summary markdown="block">

### Logins and token servers

</summary>

Read this only if you run your own registry, or if an error names a realm or a token server. For a
`401` or `403`, start with [Troubleshooting](usage.md#push-401).

A realm is the token server that a registry names for logins. A login stored as an identity
token (`identitytoken` in the Docker config) is exchanged for an access token at that realm. A
username and password are exchanged there too, if the registry asks for a token, as Docker Hub and
GHCR do.

scratchsmith sends an identity token or a password only to an `https` realm, or to a loopback `http`
realm for a local registry. A loopback address, such as `localhost`, points back to your own host.
scratchsmith follows no redirect from the realm. If the realm breaks one of these rules, the error names
the realm that the registry sent. If the registry is your own, configure its token service to advertise
an `https` realm. You can also run a local test registry at `127.0.0.1`.

scratchsmith reads the realm from the registry's Bearer challenge by RFC 7235, as oci-client
does. If a login fails for a challenge with a hidden or repeated realm, see
[Security changes](security-changes.md#a-registry-login-challenge-with-a-hidden-or-repeated-realm).

Before scratchsmith uses a stored login, scratchsmith asks the registry's `/v2/` address for the
challenge, without the login. scratchsmith follows up to 10 redirects there, until an answer holds a
challenge. If a registry with `https` redirects to a plain `http` address, scratchsmith does not ask that
address, and the command fails with exit code 1. Make the registry, or the proxy before it, redirect to
`https`. The last answer decides what happens to the login, and no later answer sends the login to
another address:

- A Bearer challenge: the token exchange, even if the registry offers Basic too. If a local registry
  redirected through an `http` address that is not a loopback one, the command fails with exit code 1.
- Another challenge, such as Basic: the registry itself gets the username and password, as Basic
  auth.
- No challenge: scratchsmith goes on without the username and password. If the command then fails
  with a `401`, configure the registry to answer `/v2/` with a `WWW-Authenticate` header. With
  `--verbose`, a line says that the login is not used.

An identity token needs a Bearer challenge. Without one, the command fails with exit code 1.

A try fails on a 429 or 5xx answer with no challenge, on a redirect to an address that gives no
answer, and, after the first try, on a registry that gives no answer. scratchsmith then asks again, up
to three times, with pauses of 3.25 seconds in all, plus the time of each try. If a 429 or 5xx answer
asks for a longer pause in seconds with a `Retry-After` header, that pause is as long as the header
asks, up to 10 seconds. scratchsmith does not ask again if the certificate is not trusted, or if a
redirect leads to an address that is not `http` or `https`.

If the last try fails with a username and password, scratchsmith prints a warning and goes on without
them. Except at Docker Hub, scratchsmith then asks `/v2/` once more, to see where to get an anonymous
token.

A registry can redirect any later request, for example to a blob store. scratchsmith follows up to 10
redirects. The login, or the token that scratchsmith got for the login, goes along only while the
redirects stay at the scheme, host and port of the registry. The first
redirect to another address drops the login for the rest of that request. See [Security changes](security-changes.md#login-after-a-second-redirect).

For these requests, scratchsmith does not follow a redirect from a registry with `https` to a plain `http`
address, also not to one on your own host:

- An upload, the push of a manifest or an index, the read of a manifest by its tag, and each read for
  `--sysroot-image`: the command fails with exit code 1.
- The check if the registry has a blob: scratchsmith uploads the blob.

In two cases, scratchsmith still uses a plain `http` address of a registry with `https`, with a warning:
a redirect of a read by digest for `index` or `verify`, and an address that the registry names for an upload.
[3.0 refuses both](deprecations.md#https-registry-http-address).

A registry at `localhost`, `127.0.0.1` or `::1` has `http` itself, so it can redirect these requests to any
`http` address. See [Security changes](security-changes.md#an-https-registry-that-leads-to-a-plain-http-address).

Without a login, for a registry other than Docker Hub, scratchsmith asks `/v2/` for the token server too. If
that server is on another host than the registry, scratchsmith asks it for an anonymous token. For a
registry with `https`, scratchsmith sends these requests, and each redirect of them, only to `https`
addresses. The host can be any, also one in your own network. If scratchsmith refuses an address, or the
request for the token fails, scratchsmith prints a warning with the reason and goes on without a token. The
command then fails only if the registry needs one.

At Docker Hub, or a token server at the registry's own address, there is no such warning about the token
server. The command fails only if the registry needs a token and gets none from that server, for example
because it refuses or redirects to plain `http`.

If the token exchange fails, the command fails with exit code 1. The exception is a username and
password whose realm scratchsmith found only behind a redirect of `/v2/` or after a failed try. Then
scratchsmith prints a warning and goes on without them, unless the realm answered with a redirect.

A token can expire during a long push. If the registry refuses a token with a `401`, scratchsmith gets a new
one the same way as the first, from the same token server and with the same login or none. It then sends
that request once more, with the new token. If there is no new token, a warning or the error gives the
reason, and scratchsmith does not go on without the login.

A failed exchange shows at most the first 1 KiB of the token host's answer, escaped. Any other
error that quotes a registry's answer, from `--push`, `index` or `verify`, shows the answer the same
way.

These errors and warnings show a full URL, such as `https://…`, without its query, its fragment and its
user info. The query of a signed storage address is a short-lived credential. An address without a
scheme, such as `host/path?key=value`, or a percent-encoded one loses only its query. The query starts
at a `?` with a `=` after it in the same word, and ends before the next space, `"`, `<` or `>`. This
covers scratchsmith's own messages. A message of cosign that scratchsmith passes on keeps its URLs as
cosign wrote them.

scratchsmith reads at most 1 MiB of a token server's answer. With a larger answer, the token exchange
fails. For an anonymous token at Docker Hub, or at a token server at the registry's own address, the limit
is 16 MiB.

</details>

## Temporary directories

`graph --sysroot-image` puts the download and the root of the image in directories under `$TMPDIR` (or
`/tmp`). `pack` puts these files there: the staged image or `--no-build`
rootfs, the archive it hands the engine, the default `sbom.json` or the SBOM for a pipe until it is whole (beside its path, if the pack stages in the output
directory and it can), the SBOM and the provenance record that `--sign` attests, the SBOM that `--push-docker-sbom` pushes, the rpm database for `--packages`, the copy of the package
database under `--sysroot`, the download and the root of `--sysroot-image`, what syft and grype unpack or copy, the release file and its signature, or its attestations,
while cosign checks them for `pack github`, and the program of `pack go` or `pack github`. Only your
user can open them (mode 0700, and 0600 for the archive), whatever your umask. If there is no room for
the rootfs, a `--no-build` pack
[stages it in the output directory](usage.md#stage-a-rootfs-directory-and-build-no-image). If `$TMPDIR`
cannot take the copy of the package database, that copy goes to
[another place](platforms.md#packages-from-the-database-of-the-root). The program of
`pack go` or `pack github` must fit under `$TMPDIR`, beside what the build or the download needs
there, or the pack exits `1`.

With a kept link, [the tree that syft and grype read](check-image.md#links-in-the-sbom-and-the-scan) is a `.tmp*`
directory in the private folder of the stage. If the pack stages in the output directory itself, it is
`DIR/.tmp*`, or in `/var/tmp` or `/tmp` if other users can write to `DIR`. If a place cannot hold each
file and link, `pack` tries the next one. For a private stage, the next places are `$TMPDIR`, `/var/tmp`
and `/tmp`. For a stage in `DIR`, they are `/var/tmp` and `/tmp`. The tree is gone when the two tools
end, but it can stay behind if a signal ends scratchsmith while one of them runs, or if `pack` cannot
remove it, which is a warning. You can remove it.

`pack github` also keeps the release file there, up to 500 MB, until it has taken the program out,
so both must fit at once.
That file has no name, so it is gone when scratchsmith ends, however it ends.
With [the check of the signer](pack-go.md#check-who-signed-the-file), there must also be room for a second
copy of the release file while cosign runs, but not with `--asset-attestation`. That copy has a name, in `scratchsmith-signature-*`, and it is
gone before the program is taken out.

If SIGINT, SIGTERM, SIGHUP or SIGQUIT ends scratchsmith, it first removes the directory of the
program (`scratchsmith-go-*` or `scratchsmith-github-*`), `scratchsmith-signature-*`, the download and the
root of `--sysroot-image` (`scratchsmith-pull-*` and `scratchsmith-root-*`), and the two
directories of the `--packages` lookup: the copy of the package database, `scratchsmith-db-*`, and the
rpm database of the records. It has 2 seconds for that, and up to 1 of them can go to the wait for a
killed tool to end. What it cannot remove in that time stays, and all of them stay after
another signal, such as SIGKILL. The other directories can stay behind after any signal, and so can an
`--output` directory that is empty, partly filled, or complete but not yet scanned, or a `.tmp*` file
or directory beside the SBOM. Remove the output directory before you pack again. A
`scratchsmith-github-*` that stayed holds up to 2 GB, and the two directories of `--sysroot-image` can be
[larger](platforms.md#a-root-from-a-distro-image). A copy of a package
database that stayed can also be in
[one of the other places](platforms.md#packages-from-the-database-of-the-root). You can remove that copy and the
directories under `$TMPDIR` too.
