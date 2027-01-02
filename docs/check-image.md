<a id="supply-chain-output-smoke-run-and-size-gates"></a>

# Check the image: SBOM, scan, smoke run and gates

These recipes write an SBOM, strip and smoke-run the image, and fail the build on a vulnerability
or on the size:

```sh
scratchsmith pack --sbom --strip --smoke ./app        # SBOM + stripped + auto smoke-run
scratchsmith pack --sbom --sbom-format spdx-json --sbom-file bom.spdx.json ./app   # SPDX SBOM, custom path
scratchsmith pack --packages sbom --scan-fail-on high ./app   # grype vuln scan; fail the build on a high+ CVE
scratchsmith pack --strip --max-size 8MB ./app        # fail the build if the staged image exceeds 8 MB
```

To set up all gates for a CI job, see [Security gates in CI](#security-gates-in-ci). In the scan recipe,
`--packages sbom` needs a [package database](#hosts-with-no-package-database) on the host, in the
`--sysroot` root or in the image of `--sysroot-image`. Without this flag, the gate can pass
[without a check of the libc](#what-the-scan-gate-can-miss).
[Limit the size of the image](configure-image.md#limit-the-size-of-the-image) has the units of `--max-size`.

Some sections are closed at first. Select the title of a section to open it.

Other sections hold the related rules:

- [Sign the pushed image](usage.md#sign-the-pushed-image) shows how to sign the image and attach the SBOM
  as a signed attestation.
- [The tools that scratchsmith runs](reference.md#the-tools-that-scratchsmith-runs) has the time limits of
  syft, grype, cosign and `ldconfig`, what a signal does to a running tool, and how an error quotes their
  messages.
- [How scratchsmith escapes a path in its messages](reference.md#how-scratchsmith-escapes-a-path-in-its-messages)
  has the escapes in errors and warnings.
- [Push to a registry](usage.md#push-to-a-registry) and [Registry connections](reference.md#registry-connections) have
  the login rules of `--push`, `index` and `verify`.
- [The `pack` JSON report](reference.md#the-pack-json-report) lists the fields of the report, such as `sbom`,
  `scan`, `smoke_ok` and `size`.

## Write an SBOM

`--sbom` lists what `syft` finds in the image, such as distribution packages and Go modules. It needs
`syft`:

```sh
scratchsmith pack --sbom ./app
```

Without `--sbom-file`, the SBOM goes to `sbom.json` in the directory where you run `pack`:

- If `sbom.json` is already there as a normal file, `pack` overwrites it.
- If it is a symlink, `pack` replaces the link with a new file and prints a warning.

The SBOM can leave out a file that no package owns, such as your own C or Rust program. No option adds
it. A Go program is listed with its modules, but not with `--upx`. On a host with no
[package database](#hosts-with-no-package-database), or with `--packages report` or `none`, it names
[almost none of the libraries](#name-the-packages-behind-the-bundled-files).

The subject of the SBOM is the file name of the program in the image, such as `app`. For `pack go` and
`pack github`, it is the module or repository with its version. To give your own program another
name, set `SYFT_SOURCE_NAME`, or `source.name` in [a configuration file of syft](#the-configuration-of-syft-and-grype)
that applies. Files normally have their path in the image, not the one where `pack` staged them. But
with syft's `source.base-path` (`SYFT_SOURCE_BASE_PATH`), the SBOM can still name that directory. Then
`--push-docker-sbom` exits `1`, and so does `--no-build`, unless it
[stages in the output directory itself](usage.md#stage-a-rootfs-directory-and-build-no-image). So remove the
setting for such a pack.

To show the packages on Docker Hub, [push the SBOM for Docker](usage.md#push-the-sbom-for-docker) too.

The default format is CycloneDX. For SPDX, pass `--sbom-format spdx-json`. If `--symlinks` keeps a link of an
added file, see [Links in the SBOM and the scan](#links-in-the-sbom-and-the-scan).

## Security gates in CI

Install `syft`, `grype` and, for `--sign`, `cosign`, and log in to the registry. Then run this script:

```sh
set -e    # stop at the first command that fails
scratchsmith lint --fail-on no-pie --fail-on no-relro --fail-on no-nx ./app
scratchsmith pack \
  --sbom \
  --packages sbom \
  --scan-fail-on high \
  --deny libssl.so.1.1 \
  --max-size 50M \
  --push ghcr.io/you/app:1.0 --sign \
  ./app
```

Do not join the two commands with `&&`. `set -e` ignores a failure before `&&`. So if more lines follow these two
commands, the job can pass with a failed `lint`.

On your own machine, save the script in a file and run it with `bash`, because `set -e` can close your shell. To
try the gates with no registry, replace the whole `--push ... --sign \` line with
`--oci-archive app.oci.tar \`. Keep the backslash at its end.

To see a gate fail, run a pack that cannot pass:

```sh
scratchsmith pack --max-size 1KB --oci-archive app.oci.tar ./app
echo $?
```

It writes no archive, and prints an error such as this one and then `1`:

```text
error: packed image is 2.3 MB, over the --max-size limit of 1.0 KB
```

For the scan gate, use `--scan-fail-on negligible`, which fails on every finding. With no finding, it passes.

| Gate | It fails if |
|---|---|
| [`lint --fail-on`](#check-the-hardening-of-a-binary) | the program lacks a hardening feature that you name |
| [`pack --scan-fail-on high`](#scan-for-vulnerabilities) | grype finds a vulnerability of severity high or critical. The flag also turns the scan on |
| [`pack --deny`](#gate-on-libraries) | the image holds a library with that file name or soname |
| [`pack --require`](#gate-on-libraries) | the image does not hold that library. One that only a dynamic tini needs does not count |
| [`pack --max-size`](configure-image.md#limit-the-size-of-the-image) | the image is larger |
| [`pack --smoke`](#smoke-run-the-image) | the program does not start. It exits `2` with `--push`, `--oci-archive` or `--no-build`, so run a pack with `--smoke` and without `--push` first |

- **Keep `--packages sbom`.** With it, the pack fails if the host has no package database, or if the lookup fails.
  Up to 2.11.0, it failed on each apk host, such as Alpine. Without it, the scan gate can pass without a check
  of the libc. The flag does not catch every damaged rpm database. See
  [What the scan gate can miss](#what-the-scan-gate-can-miss). With `--format json`, write
  `--packages report,sbom` to keep the list `packages` (or `apk_packages`) in the report.
- **The exception is a static program on a host with no package database.** Leave out `--packages sbom`
  there. The image has no library to look up, but the pack would still fail.
- **`no-relro` accepts partial RELRO.** To require full RELRO, use `--fail-on partial-relro`.

Which `lint` gates to use depends on the program:

| Program | Values of `--fail-on` |
|---|---|
| Dynamic, but not Go | `no-pie`, `no-relro`, `no-nx` |
| Go with cgo | only `no-nx`. Built with `-buildmode=pie`: also `no-pie` and `no-relro` |
| Go, built with `CGO_ENABLED=0 go build` | only `no-nx`. The program is not PIE and has no RELRO |
| Static musl PIE, such as a default Rust musl build for x86_64 | `no-pie`, `no-nx` |
| Other static musl program, such as a default Rust musl build for arm64 | only `no-nx` |
| Static glibc PIE | `no-pie`, `no-relro`, `no-nx` |
| Other static glibc program | `no-relro`, `no-nx` |

Do not use a RELRO gate for a static musl program. It can pass today, but nothing protects the program, whatever
the linker flags are, and the gate [will fail in 3.0](deprecations.md#lint-gate-static-relro). For RELRO, link
dynamically, or statically with glibc 2.31 or later.

The gate `partial-relro` fails unless the program has full RELRO. For full RELRO, also link with `-z now`, and
link a static glibc program as a static PIE.

- **A failed gate exits `1`.** The gates of `pack`, except `--smoke`, run before the delivery. So a pack
  that fails one of them loads, writes and pushes no image. `--smoke` runs after the load, so the image
  stays in the engine.
- **Files can stay behind.** After a failed scan gate, `sbom.json` is there. With `--no-build`, a part
  of the output directory can be there.
- **A `pack` that fails a gate prints no report** on standard output. `lint` prints its report first,
  then fails.

In the GitHub Action, use the inputs `scan-fail-on`, `deny`, `require`, `max-size` and `smoke` (see
[Inputs](github-action.md#inputs)). [Security gates in GitHub Actions](#security-gates-in-github-actions)
has the steps.

### List the findings

`pack` prints only the number of findings for each severity. The libraries of the host count too, also
findings that have no fix yet. To see the findings, write the files of the image to a new directory and
scan it:

```sh
scratchsmith pack --no-build --packages image -o rootfs ./app
grype dir:./rootfs
```

`--packages image` puts the package records into the directory, so that grype can name the packages. It
needs a host with a [package database](#hosts-with-no-package-database), and fails on another one. A grype
that you run by hand reads
the `.grype.yaml` of the directory where you run it, and
[the gate does not](#the-configuration-of-syft-and-grype). So the two lists can differ.

### Accept a finding that has no fix

The gate also fails on a finding that the distribution does not fix. In the list of grype, `FIXED IN` then
shows `(won't fix)` or is empty. If a fix exists, update the host and pack again. If there is none, and you
accept the risk, name the finding in a file, such as `grype-accepted.yaml`:

```yaml
ignore:
  # Say here why you accept it, and until when.
  - vulnerability: CVE-2026-146837
    package:
      name: libc6
```

Give the file to grype with `GRYPE_CONFIG`:

```sh
GRYPE_CONFIG=grype-accepted.yaml scratchsmith pack --scan-fail-on high ./app
```

The gate still fails on every other finding. Name each finding on its own. A rule for all findings with no
fix, such as `fix-state: wont-fix`, also hides the next one. Have changes to this file reviewed like code.

For this run, `GRYPE_CONFIG` replaces your own `~/.grype.yaml` and a `.grype.yaml` of the project. The
`fail-on-severity` of those files then does not count, so pass `--scan-fail-on`.

### Security gates in GitHub Actions

A GitHub-hosted runner has no syft and no grype. Put these steps after your build. To push and sign, use
them in the workflow of [Push to GHCR and sign](github-action.md#push-to-ghcr-and-sign), in place of its
scratchsmith step. For the gates alone, leave out the `args` line:

```yaml
- uses: anchore/sbom-action/download-syft@<sha>    # pin it, as with every action
- uses: anchore/scan-action/download-grype@<sha>
  id: grype
- name: Put grype on the PATH
  env:
    GRYPE_CMD: ${{ steps.grype.outputs.cmd }}
  run: dirname "$GRYPE_CMD" >> "$GITHUB_PATH"
- uses: sigstore/cosign-installer@<sha>    # so that install.sh also checks the signature of the release
- name: Check the hardening
  run: |
    curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/v<ver>/install.sh \
      | VERSION=v<ver> BIN_DIR="$RUNNER_TEMP/scratchsmith" bash
    "$RUNNER_TEMP/scratchsmith/scratchsmith" lint \
      --fail-on no-pie --fail-on no-relro --fail-on no-nx ./dist/app
- uses: schubydoo/scratchsmith@v<ver>    # with a commit SHA, add `version: v<ver>` under `with`
  id: pack
  # env:                                   # only if you accept findings
  #   GRYPE_CONFIG: grype-accepted.yaml    # the file must be in your repository
  with:
    binary: ./dist/app
    sbom: true
    scan-fail-on: high
    packages: report,sbom                  # fail if the packages cannot be read
    max-size: 50MB
    args: --push ghcr.io/you/app:${{ github.ref_name }} --sign
```

- For a Go program built with `CGO_ENABLED=0`, use only `--fail-on no-nx`. For a static musl program, leave
  out `--fail-on no-relro`, and also `--fail-on no-pie` if it is not PIE.
- The action has no input for `lint` and does not put scratchsmith on the `PATH`, so the job installs it for
  that step.
- The shell commands of these steps were tested on their own. The whole workflow was not run.

### What the scan gate can miss

- All packages of the distribution, on a host with no package database, or with `--packages report` or `none`.
  The scan does not see the libc or OpenSSL as packages then, so the gate can pass. See
  [Name the packages behind the bundled files](#name-the-packages-behind-the-bundled-files).
- The same packages, if the host has a dpkg or rpm database but `pack` cannot use it:
    - The host has no tool that reads it, and `pack` reads no apk database.
    - The tool fails, or `pack` cannot make the package records, for example because an `--add-file` is at
      their path.
    - `rpm` names no package, because [the database is damaged](#hosts-with-no-package-database).
    - An I/O error, such as one of the disk, hides the database. Beside an apk database, this does not count
      for an rpm one that has no tool here.
    - The database is behind a link that leads out of the `--sysroot` root, and `pack` reads no apk database.
    - `pack` reads only the rpm one of two databases, and `rpm` names no package, not even for the C library.

    This is [deprecated](deprecations.md#gate-without-package-records): 3.0 fails a pack with a gate.

    If you set `--packages sbom`, as in [the script above](#security-gates-in-ci), the pack already fails in these
    cases and on a host with no database. Two cases still pass with a warning: an rpm database in which `rpm` can
    name no package, and the rpm one of two databases.

- The packages of an apk database, as on Alpine, if `pack` cannot read it or make its records, and
  those of a dpkg or rpm database beside it that has no tool here or is behind such a link. The pack only
  warns, unless you set `--packages sbom`.
- The packages of a dpkg database, if there is an rpm database too and `pack` can read only that one, because
  `dpkg-query` is missing or a link leads the dpkg database out of the `--sysroot` root. If `rpm` names a package,
  the pack only warns, also in 3.0.
- A library that no package of the host owns, if grype does not know its file.
- A program that `--upx` compressed. The gate refuses that for a Go program. For other programs, it is
  [deprecated](configure-image.md#compress-with-upx).
- Findings that your own grype configuration ignores.
- Packages in a damaged archive, package database, kernel module or GGUF file. The report warns if
  grype [logs that it cannot read it](#files-that-syft-and-grype-copy-to-tmpdir).

## Scan for vulnerabilities

`--scan` has grype scan the packed files, with or without `--sbom`. grype reads which functions
each Go program links, and it drops a Go vulnerability whose affected functions are not in the
program. An SBOM in CycloneDX or SPDX cannot carry those functions. So if you scan an `--sbom`
file later with `grype sbom:`, it counts every known vulnerability in the Go version and modules,
mostly in code the program never links, and grype warns that it may report false positives.

`--scan-fail-on` turns the scan on, and fails the pack on a finding at or above the severity you
give: `negligible`, `low`, `medium`, `high` or `critical`. `negligible` blocks every finding, also
one that grype cannot rank. The other levels ignore a finding that grype cannot rank.

The scan cannot see everything, and the gate normally fails if grype had to leave out a file for lack of room in
[`$TMPDIR`](#files-that-syft-and-grype-copy-to-tmpdir). Read
[What the scan gate can miss](#what-the-scan-gate-can-miss) before you trust a pass.

<details markdown="1">
<summary markdown="block">

### Files that syft and grype copy to `$TMPDIR`

</summary>

syft and grype unpack archives, such as a jar, in `$TMPDIR`. They also copy some other files of the
image there, such as the package database of an RPM system. They leave out a file that does not fit,
and still exit 0. So `pack` warns before they run if there is less room than four more copies of the
tree and 16 MiB.

It also looks in their log for a file that they could not unpack or copy there, or read back, because of
the room or for any other reason, such as a missing or read-only `$TMPDIR`. If grype left out such a
file, a pack with `--scan-fail-on` fails with exit code 1. Without that gate, the report has a warning
instead. For syft it is always a warning, because only grype decides the gate.

Both tools also leave out packages in a damaged archive, RPM database, kernel module or GGUF file. If
they log that they cannot read it, the report has a warning, and the gate does not fail.

The log of the current syft and grype does not show a failed copy of a Nix database
(`nix/var/nix/db/db.sqlite`, in any directory of the image). So a pack with `--scan-fail-on`
[exits `1`](security-changes.md#a-nix-database-that-does-not-fit-in-tmpdir) before grype starts if the
database is larger than the room in `$TMPDIR`, or if nothing can be written there.
If a tool finds no Nix package, `pack` lets it read the databases once more. For grype, the gate also
fails if `pack` cannot copy a database for that run, or if the run finds packages, fails or loses a file.
Else the report only warns.

If an I/O error, such as one of the disk, can hide such a database from `pack`, the gate
[fails too](security-changes.md#nix-database-that-an-io-error-can-hide). With `--scan` and no gate, the report
warns.

grype writes the update of its vulnerability database to `$TMPDIR` too. If it cannot, it uses the
database it has, which can be older. The report then has a warning, and the gate does not fail for
that. With no database, as on a first run, or with one that is too old for grype, grype fails, and
so does the pack.

The report also has a warning if syft or grype could not write another temporary file, such as a Go
module that syft downloads for its license.

The pack cannot see a loss in these cases:

- Your syft or grype is a script that changes `TMPDIR`, or runs in a container without it.
- A damaged archive still reads as a valid one, as some jars that are cut short do.
- A Nix database is lost in both runs for lack of room.

</details>

### Files without owner read access

A staged file keeps the read, write and execute bits of its source. If they give the owner no read
access, as in mode `0055`, syft and grype would leave the file out. So `pack` gives the owner that
access while the two tools run, and then sets the mode back. A pack changes the mode in the
`--output` directory only if it
[stages in that directory itself](usage.md#stage-a-rootfs-directory-and-build-no-image). If such a pack is
killed while a tool runs, the file keeps the added read access.

If `pack` cannot make a file readable, as without a mounted `/proc`, a pack with `--scan-fail-on`
fails with exit code 1. Without that gate, the report has a warning that names the first such file and
counts the others. That is deprecated since 2.8.0: 3.0 fails the pack.

An image pack (an archive, a load into an engine or a push) by a user who is not root still fails on
such a file when it builds the layer, so give the owner of the source file read access.

### Links in the SBOM and the scan

You need this section only if [`--symlinks`](configure-image.md#keep-a-symlink-as-a-symlink) keeps an
`--add-file` link. syft and grype then read such a link as the image reads it, so it does not lead to a
file of the host. For that, they read a second tree of the staged files. Its
files are hard links, or copies where a hard link is not possible, such as on another file system, and
each of its links leads where the image's own link leads. The delivered image and `--output` tree do
not hold it. [Temporary directories](reference.md#temporary-directories) says where it is.

If no place can hold each file and link, because a path is too long or there is no room for a copy, the
tools read the staged files as they are. The report then warns that the SBOM and the scan can list
files that the image does not hold. It names the first file or link that did not fit, or the directory
that `pack` could not use, if there is one. A pack with `--scan-fail-on` goes on too, and its gate can
count findings of the host. That is deprecated since 2.8.0: 3.0 fails the pack, with or
without a gate.

If the value of a kept link has a `..` part, the tools can also miss files of the image, such as one
behind `/x/l/../dpkg` where `/x/l` is another kept link. So a pack with `--scan-fail-on` then fails with
exit code 1, and without that gate the warning says it. Give the file or link that did not fit a
shorter path in the image, set `TMPDIR` to a writable directory with room for two copies of the rootfs,
or use a link with no `..` in its value.

### The configuration of syft and grype

To fail on findings, pass `--scan-fail-on`. You need no grype file.

syft and grype do not read a `.grype.yaml`, a `.syft/config.yaml` or a similar file in the directory
where you run `pack`, because it can belong to a project that you do not trust. A warning names a file that
is left out. Only one value of it still counts: the `fail-on-severity` of a grype file.

With `--scan` or `--scan-fail-on`, these limits can fail the pack:

| The limit comes from | Fails on a finding | Fails if grype could not read a file of the image |
|---|---|---|
| `--scan-fail-on` | yes | yes |
| `fail-on-severity` in the project's grype file | yes | yes |
| `GRYPE_FAIL_ON_SEVERITY`, a file named in `GRYPE_CONFIG`, or your own configuration, such as `~/.grype.yaml` | yes | not yet: this is [deprecated](deprecations.md#own-limit-missed-file), and 3.0 fails the pack |

- The project's `fail-on-severity` does not turn the scan on. With `--scan`, it gates like the same value
  of `--scan-fail-on`. If you pass both, the stricter of the two wins.
- If `GRYPE_FAIL_ON_SEVERITY` is set, it replaces the project's value, also when it is empty.
- In YAML, write the key once, on a line of its own at the top level, such as `fail-on-severity: high`. If
  `pack` finds the key in another form, or cannot read the file, it exits `1`. It does not see a key
  written with escapes.
- If grype started in that directory and can read a configuration that is new there when it ends, the gate
  [fails](security-changes.md#a-project-entry-that-grype-reads-in-place-of-the-image). With a limit of grype's
  own, that is [deprecated](deprecations.md#own-limit-missed-file).
- If the scan [cannot see the packages](#what-the-scan-gate-can-miss), each of these limits counts as a scan
  gate, and gives the same warning or [deprecation](deprecations.md#gate-without-package-records). A limit
  of grype's own does so, and gives the warning of the last column, only if grype reports it.
- The last column also holds for a file that grype could miss
  [behind a kept link](#links-in-the-sbom-and-the-scan). To fail on such a file now, pass `--scan-fail-on`.

To use a file that is left out, for a project that you trust, set the variable of the tool,
`GRYPE_CONFIG` or `SYFT_CONFIG`:

```sh
GRYPE_CONFIG=.grype.yaml scratchsmith pack --scan-fail-on high ./app
```

The tool then reads only the files in that variable, not your own `~/.grype.yaml`, `~/.syft.yaml` or
the ones in an XDG configuration directory. It starts in the directory where you run `pack`. So a
relative path inside such a file starts there, in the project, also when you set the variable for every
project.

When the tools start in the directory where you run `pack`, a shim of a version manager, such as mise or
asdf, starts the program that the files of the project choose, as for any command there. For a project that
you do not trust, put the real programs first in `PATH`.

<details markdown="1">
<summary markdown="block">

### Where syft and grype start: version managers and relative paths

</summary>

syft and grype start in the directory where you run `pack`. They start in a private folder in `$TMPDIR`
instead (or in `/`, if there can be none) if that directory has an entry whose name starts with `.syft` or
`.grype`, in upper or lower case, or one named `dir:`, or if `pack` cannot list it. That includes your home
directory, if it holds a `.grype.yaml` or `.syft.yaml`. Such a file there still applies, but a
`.syft/config.yaml` does not. If you set the variable of a tool, that tool starts in the directory where
you run `pack`. If grype could then read an entry of that directory in place of the image, a pack with a scan
[exits `1`](security-changes.md#a-project-entry-that-grype-reads-in-place-of-the-image).

A relative path in a variable of the tools always starts at the directory where you run `pack`. When the
tools start in the private folder, some other things change:

- A shim of a version manager does not find the `.tool-versions` or similar file of your project, and the
  pack can exit `1`. Set `SYFT_CONFIG` and `GRYPE_CONFIG`, or put the real programs first in `PATH`.
- A relative path inside a configuration file that you did not name, such as `log.file` in
  `~/.grype.yaml`, starts at the private folder, which is gone after the run, and the pack can exit
  `1`. Write an absolute path there, or name the file in the variable.
- If the path of the directory where you run `pack` has a `:`, a relative entry in `PATH`, `GOPATH` or
  `SSL_CERT_DIR` needs a mounted `/proc`. If it has a comma, so does one in `GRYPE_VEX_DOCUMENTS`.
- If syft starts in `/`, its search for licenses does not find the `vendor` directory where you run
  `pack`.

</details>

## Name the packages behind the bundled files

Scratchsmith copies libraries from the build host into the image. The host knows which package owns each of them,
and `--packages` records that. By default, on a host with a dpkg or rpm database and the tool that reads it,
`--sbom` and `--scan` see these packages. From 2.12, they also do on a host with an apk database, such as
Alpine or the `:toolbox` image, which needs no tool. With rpm 4.11, as on CentOS 7 and Amazon Linux 2,
[they do not](#when-the-package-records-cannot-be-written). The image itself gets no package records by default. So a scanner that
reads only the finished image sees almost none of them, unless you pack with `--packages report,sbom,image`.

`--packages` takes a comma-separated list of the places the data goes:

| Value | Where the data goes |
|---|---|
| `report` | A `packages` list in the `--format json` report, or `apk_packages` on an apk host |
| `sbom` | The SBOM (`--sbom`) names the packages, and the scan (`--scan`) sees them |
| `image` | The package records stay in the image, for any scanner that reads the image |
| `none` | Nowhere. Scratchsmith looks nothing up. `none` must be the only value |

The default is `report,sbom`. The default changes no image. Before 2.0 the default was
`report`. To keep that result, set `--packages report`.

`sbom` needs a reader. If neither `--sbom` nor `--scan` is on, nothing reads the records.
Scratchsmith then turns that output off and skips its lookup. If you set `sbom` yourself, the
pack prints a warning. The default `sbom` goes quietly. The pack does not fail.

The text report does not show the list. So a pack with the text report, and with no `--packages`
value and no `packages` key, drops the `report` output. It then runs the lookup only for `--sbom`
or `--scan`. To fill the list with the text report, name the outputs on the command line or in
the configuration file.

```sh
scratchsmith pack --format json ./app | jq .packages       # default: the report
scratchsmith pack --sbom --scan ./app                      # default: the SBOM and scan see them
scratchsmith pack --packages report,sbom,image --push ghcr.io/you/app:1.0 ./app
scratchsmith pack --packages none ./app                    # look nothing up
```

The `sbom` output can make a scan gate fail. With `sbom`, the scan sees packages such as glibc
and openssl that it did not see before. A pipeline that runs `--scan --scan-fail-on high` can
pass with `--packages report` and fail with the default. The vulnerabilities were in the image
before. The scan did not see them.

<details markdown="1" id="the-report">
<summary markdown="block">

### The `packages` list in the JSON report

</summary>

Each entry names one package and the files in the image that it owns:

```json
{
  "name": "libc6",
  "version": "2.41-12+deb13u4",
  "arch": "amd64",
  "source": "glibc",
  "type": "deb",
  "files": [
    "/lib64/ld-linux-x86-64.so.2",
    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/usr/lib/x86_64-linux-gnu/libc.so.6"
  ]
}
```

- `source` is the source package, which is the name that security advisories use. (It is not
  the report's top-level `source`.)
- `type` is `deb` on a dpkg host and `rpm` on an rpm host.
- <a id="apk-packages"></a>On an apk host, the list is in `apk_packages` (from 2.12), and `packages` is `null`.
  `type` is `apk` there, **[open to new values](reference.md#for-scripts)**, and `arch` can be empty. To read
  the list on any host, use `jq '.packages // .apk_packages'`.
- On an rpm host, `version` is the version and the release with a hyphen between them, such as
  `2.34-83.el9.7`. If the package has an epoch, the epoch and a colon come first.
- `files` are paths in the image. The loader is listed at two paths in this example. The
  interpreter path holds the one copy, and the other path is a relative symlink to it.
- The lookup covers the binary, the libraries that it needs, the loader, and the NSS modules.
  It also covers the files from `--tz`, `--init`, `--add-file` and `--add-binary`.
- If `--symlinks` staged an `--add-file` entry as a link, that entry is not in the list. A link
  carries none of the package's content.
- The `--ca-certs` bundle is a special case. A Debian host generates that file, so no package
  owns its path there. Scratchsmith names the `ca-certificates` package for it, on an rpm host
  too, because the bundle comes from that package. This one entry is a convention and not a lookup.
  On an apk host, it is used only if no package owns the bundle. On Alpine, `ca-certificates-bundle` does.
  With `--sysroot`, only a bundle read from the root gets this entry.
- A locale from `--locale` is not in the list.
- A file that no package owns, such as a binary that you built, is not in the list.
- On a dpkg host, a file whose host path contains `*`, `?`, `[` or `\` is not in the list.
  `dpkg-query` reads those characters as a pattern, so scratchsmith does not ask about that
  path, and it prints a warning that names the file.
- If `dpkg-query` gives no usable name or architecture for an owner, or a name with a character such as
  `_`, the pack warns, with the same exit code. The list, the SBOM and the scan then miss that package.
- Scratchsmith asks which package owns the path. It does not compare the file's contents with
  the package's. If a file on the host was replaced by hand, the report still names the package.

The `packages` and `apk_packages` fields are always in the JSON report. At most one is a list. The value tells
you what scratchsmith knows:

| Value | Meaning |
|---|---|
| A list with entries | The host named these owners |
| An empty list | The host was asked, and no package owns a bundled file, or a warning names the owner that is left out |
| `null` | Not reported: the `report` output is off, the host has no database for this field, or the lookup failed |

</details>

<details markdown="1" id="the-sbom-and-the-image">
<summary markdown="block">

### The package records for the SBOM and the image

</summary>

For the `sbom` and `image` outputs, scratchsmith writes records that scanners already read, and
copies the host's `/etc/os-release` (the root's with [`--sysroot`](platforms.md#pack-against-a-sysroot)). Syft,
grype and other scanners read both. The scanner needs `os-release` to know the distribution.
Without it, a scanner cannot match a package to an advisory.

The records depend on the package manager of the build host, or of the root with `--sysroot`:

| Host | Records |
|---|---|
| dpkg (Debian, Ubuntu and their relatives) | One text file for each package, under `/var/lib/dpkg/status.d/` |
| rpm (Fedora, RHEL and their relatives) | One rpm database that holds only the owning packages, at the path that this host's `rpm` uses. With `--sysroot`, it is at `/var/lib/rpm` unless that path is `/usr/lib/sysimage/rpm` |
| apk (Alpine, Wolfi), from 2.12 | One text file, `/lib/apk/db/installed`, with the owning packages and no list of their files. If `/lib` is a link in the image, it is under `/usr/lib` |

- With `sbom`, those files are in the staged tree only while the SBOM and the scan run. The
  image does not contain them.
- An SBOM in CycloneDX can list these files as components, by the path that they have in the staged tree, such
  as `/var/lib/dpkg/status.d/libc6`.
- With `image`, they stay, and they count toward `--max-size`. Your image then has an
  `/etc/os-release` that names the build host's distribution. If you add your own
  `/etc/os-release` with `--add-file`, scratchsmith keeps yours. An SBOM of that image names
  the packages too, because the records are in the tree that syft reads.
- On an rpm host, the database is about half a megabyte for a small program. The dpkg and
  apk records are a few kilobytes.
- On an rpm host that keeps its database in the Berkeley DB format, an image with the records
  is not reproducible. Rocky Linux 8 and the rest of the RHEL 8 family are such hosts. rpm
  writes different bytes each time it builds that database, so two packs of the same program
  give two digests. The pack prints a warning. The `report` and `sbom` outputs are not
  affected.

</details>

<details markdown="1">
<summary markdown="block">

### When the package records cannot be written

</summary>

- The records need an rpm that has `rpmdb --exportdb`. rpm 4.11, on CentOS 7 and Amazon
  Linux 2, does not have it. On those hosts `report` works and the `image` output fails. If
  `--sbom` or `--scan` is on, a `sbom` that you set fails too. The default `sbom` turns off
  quietly there, but with a scan gate it prints a
  [deprecation](deprecations.md#gate-without-package-records), as for any other failure of the records. The
  report still names the packages, and the SBOM and the scan see none.
- If `rpmdb --exportdb` ends its output but has not exited 5 seconds later, scratchsmith stops
  it, and the records fail.
- If `rpmdb --exportdb` exits but a process that it started keeps its output or its messages
  open, scratchsmith waits 2 seconds, kills rpmdb's process group, and goes on with what rpmdb
  printed. If a process that left the group still holds the output, the records fail.
- If the records fail for another reason than rpm 4.11, `image` or a `sbom` that you set fails the pack.
  The default `sbom` turns off with a warning that names the cause, and the pack goes on. The SBOM then
  has no package records, and the scan does not see the packages.
- Some packs write no records: `--packages report`, or the default without `--sbom` or `--scan`.
  Then scratchsmith asks dpkg or rpm only which package owns each file, and reads no package
  records. So a record that the database cannot give does not empty the list of the report.
- If the pack stages a file, a link or a directory at a path that a record needs, scratchsmith
  keeps it and does not replace or remove it. It can be a file that you add with `--add-file`.
  When the host keeps the program or a library at that path, it can be that file too. A
  `sbom` or `image` that you set then fails the pack, and the error says which output to
  remove. The default `sbom` leaves the records out and prints a warning, and the pack goes
  on. The SBOM and the scan then see no package records.
- On an apk host, the default only warns, whatever is in the way of the records, also with a scan gate. The
  next two points are for dpkg and rpm.
- For a link or a file in place of `/etc` or of a directory that leads to the records, the default gives the
  same warning. But if the scan has a [limit](#the-configuration-of-syft-and-grype), also one of grype's own,
  the pack exits `1`. It also does if grype does not report whether it has a limit. To scan without the
  packages, set `--packages report`.
- With `--sysroot`, a scan with a limit goes on in some of these cases, and prints the
  [deprecation](deprecations.md#gate-without-package-records). It does if the root's rpm database is at another
  path than this host's `rpm` uses. For the rpm records, it also does if the host's path is neither
  `/var/lib/rpm` nor `/usr/lib/sysimage/rpm`, as on Ubuntu.

</details>

<details markdown="1">
<summary markdown="block">

### Hosts with no package database

</summary>

`--packages` works on a host with a dpkg, rpm or (from 2.12) apk database. With
[`--sysroot`](platforms.md#pack-against-a-sysroot), it reads the database under the root instead. What
happens without one depends on what you asked for:

| You set | Result on a host with none of them |
|---|---|
| Nothing (the default) | `packages` is `null`, and the SBOM and the scan see no packages. No warning, with one exception: a link in a `--sysroot` root that leads to [a database that only this host has](platforms.md#packages-from-the-database-of-the-root) |
| `--packages report` | `packages` and `apk_packages` are `null`, with a warning |
| `--packages` with `image` | The pack fails. Scratchsmith does not ship an image without the data that you asked for |
| `--packages` with `sbom`, and `--sbom` or `--scan` | The pack fails. Scratchsmith does not ship an SBOM without the data that you asked for |
| `--packages` with `sbom`, and neither `--sbom` nor `--scan` | The pack works and warns. Nothing reads the records, so scratchsmith does not ask for them |

A host or a root can have a dpkg and an rpm database. If this host has no `dpkg-query`, scratchsmith reads only the rpm
one. The pack then warns, with the same exit code, because the report, the SBOM and the scan can miss the
dpkg packages. With `dpkg-query`, it reads the dpkg database in place of the rpm one.

It reads an apk database only if it can read neither of these. If a dpkg or rpm one is there too, the default
and `report` warn in the same way, and an explicit `sbom` or `image` fails.

An I/O error, such as one of the disk, can hide a database. The default and `report` then warn, and an
explicit `sbom` or `image` fails as above. This also holds for a hidden dpkg database if scratchsmith reads
the rpm one. If it reads the dpkg one, a hidden rpm database changes nothing.

With a scan gate, some of these cases are [deprecated](#what-the-scan-gate-can-miss), but not an I/O error that hides
an apk database, or beside one an rpm database that has no tool here.

An apk lookup fails if the database is empty, damaged or larger than 64 MiB. The default and `report` then
warn, also with a scan gate, and an explicit `sbom` or `image` fails as above.

A dpkg lookup can fail too. The default and `report` then warn, and `packages` is `null`. With a scan
gate, the default also prints a [deprecation](deprecations.md#gate-without-package-records). An explicit
`sbom` or `image` fails as above. `dpkg-query` exits with code 1 if no package owns one of the files, and
with code 2 for a fatal error. But a wrapper script, or another program named `dpkg-query`, can exit with
code 1 for an error of its own. So at code 1, scratchsmith reads the messages:

- If dpkg itself says that it found nothing for some of what was asked, and answers for the rest, the
  lookup goes on, also with other messages beside it.
- With no message at all, as from a wrapper that hides them, the lookup goes on.
- Otherwise the lookup fails, and the warning or the error quotes the messages.

An rpm database can be damaged, or in a format that this host's `rpm` does not know:

- If `rpm` finds the package that provides `rpm` but can name no package, the pack warns, also for an
  explicit `sbom` or `image`, and goes on with what `rpm` answers for each file. If it then names no
  package, a pack with a scan gate also prints a [deprecation](deprecations.md#gate-without-package-records),
  except with `--packages report`.
- Otherwise, if `rpm` ends with an error and names no package, or makes a new database beside the old
  one because it does not know the format, the lookup fails. The default and `report` then warn, and
  an explicit `sbom` or `image` fails as above.
- `rpm` reads some damaged databases as empty, with no error. An empty database counts as none.
  Scratchsmith cannot tell the two apart, so the default prints no warning, also with a scan gate.
- The pack also warns, with the same exit code, if `rpm` gives no usable answer for a file, gives no
  name for a package, or finds no owner for any file although it was asked about the C library.
  Packages can then be missing from the report, the SBOM or the scan.

If scratchsmith needs the records for one of those outputs and cannot write them, the pack
also fails.

`scratchsmith doctor` tells you before you pack. On an rpm host that cannot write the records,
the `rpm` row starts with `warn` and names the outputs that fail.

</details>

## Smoke-run the image

`--smoke` runs the image once, as built: the entrypoint with the default `--cmd` arguments, and
no input on standard input. So choose `--cmd` defaults that are safe to run once at pack time.

These results fail the pack, because the binary did not start:

- a library or the loader is missing
- the loader refused to start without a library version (glibc's `version 'GLIBC_2.38' not found`).
  A `weak version` in that message does not stop the program, so it does not count.
- for musl, a symbol that no loaded library defines
- the runtime did not exec the entrypoint, or the kernel refused it or the program behind `--init`
  (`exec format error`). After a warning of this pack, three of these cases only warn until 3.0, as described
  below.
- the engine says that the container never started. If the run exits with code 125, this only warns
  until 3.0, as described below.
- the run exits with code 126 or 127, which shells use for a command that did not run

Scratchsmith reads a loader failure from standard error, at any exit code. So the pack also fails if the program
starts but prints a message such as `cannot open shared object file` there. A missing optional plugin can
cause this.

If the run prints no such message, these runs pass:

- an app that starts and exits with an error code other than 126 or 127. Exit codes `132` to `136`, `139` and
  `159` usually mean that the program crashed. The loader can crash too, before the program's own code runs.
  So a warning on standard error names the signal and quotes the container's messages, and the text report does
  not say `smoke-run ok`.
- a binary still running after 15 seconds, which counts as started. The engine then kills it with
  SIGKILL, so it cannot clean up.
- a run after which the engine gives no clear answer whether the container started, for example
  because its daemon stopped, or whose container had not started after the 15 seconds. The program may
  not have run, so a warning on standard error quotes the engine's messages, and the text report does
  not say `smoke-run ok`.

On a busy host, the kernel can refuse the program, but the engine's command has not ended after the 15 seconds.
From 2.12.0, the pack fails then too, if the engine says that the container has ended with an error. If the engine
does not say that the container started, the pack passes, and the warning says that the program did not start.

The run uses a second, random name for the image, `localhost/scratchsmith-smoke:<id>`, so it tests the
image of this pack. But two programs with the same file name still share the name
`scratchsmith/<name>:packed`, and it stays with the image that was loaded last. So give the files
different names if you pack them at the same time.

The engine gets `--pull=never`, so it does not ask a registry about the image. An engine too old for that
option runs without it, and can ask one.

Scratchsmith removes the container and the second name after the run, also when the run fails or when
[a signal ends scratchsmith](reference.md#how-scratchsmith-passes-a-signal-on-to-a-running-tool). Each
removal can take 30 seconds, or 10 seconds after a signal. If one fails, a warning on
standard error gives the command to run. After a signal, there is no such warning.

`--smoke` needs the default load sink. With `--no-build`, `--oci-archive` or `--push` (or a
`push` key in the configuration file), it is a usage error, exit code 2. An image for
another architecture runs under an emulator, unless the host's CPU runs the program itself, as with
`386` on amd64. [Pack for another architecture](platforms.md#pack-for-another-architecture) explains it.

Three smoke runs pass with a deprecation warning on standard error, and 3.0 fails the pack for them:

- The run exits with code 125, and the engine does not say that the container started. docker and
  podman use that code for most failures of their own. The warning quotes the engine's messages. A
  program that starts and exits 125 itself passes with no warning.
- The pack already warned that the binary, an `--add-binary` file or a staged library will not
  start, because the image lacks a library version, or lacks, on every CPU, a library needed by a
  name with a `$` token. Since 2.8.0, a warning that a program cannot start because the image's loader
  does not find a library counts too. The program can start, but that object will not. If the kernel refused
  the program, neither starts.
- The kernel refused the program in one of the
  [three cases that fail since 2.12.0](reference.md#up-to-2110-a-smoke-run-whose-program-the-kernel-refused), and this
  pack gave any other warning before the run. Only the line that a static program gets, `no NSS modules staged`,
  does not count. The warning quotes the refusal, and the text report does not say `smoke-run ok`.

## Check the hardening of a binary

`lint` reports the ELF hardening of a binary. With `--fail-on`, it is a gate for CI:

```sh
scratchsmith lint --fail-on no-pie --fail-on no-relro ./app   # hardening gate for CI
scratchsmith lint --format json --fail-on no-fortify ./app     # the same report as JSON
```

`lint --format json` prints one object:

| Field | Meaning |
|---|---|
| `binary` | The path as given |
| `hardening` | `pie`, `nx`, `canary` and `fortify` as booleans, and `relro` as `"full"`, `"partial"` or `"none"` |
| `libc` | `"glibc"`, `"musl"`, or null for a binary with no loader. **[Open to new values](reference.md#for-scripts)** |
| `canary_detectable` | `false` for a [static program](#a-static-program), where `canary` cannot be checked. New in 2.11.0 |
| `fortify_detectable` | `false` for a musl binary and, since 2.11.0, for a static program, where `fortify` cannot be checked |
| `fail_on` | The gates asked for, each once, in the order given and in the spelling of `--fail-on` |
| `violations` | The gates in `fail_on` that this binary fails, in the same spelling and order. So a CI script can feed one back to the flag |

The report prints in full before a failing gate exits `1`. The six gates are:

| Gate | Fails when |
|---|---|
| `no-pie` | the binary is not PIE. A shared library is not PIE either |
| `no-relro` | it has no RELRO entry, or one that [protects no page](security-changes.md#a-binary-whose-relro-entry-protects-no-page) |
| `partial-relro` | its RELRO is not full (so it also fails with no RELRO) |
| `no-nx` | it has no `PT_GNU_STACK` entry, or any of them marks the stack executable, even one before a clean last entry |
| `no-canary` | it names no stack-protector guard. It cannot check a [static program](#a-static-program) |
| `no-fortify` | it names no `*_chk` function. It cannot check a static program |

`lint` reads `canary` and `fortify` only from the names in the dynamic symbol table. Any name there that
ends in `_chk` counts. A gate that passes only through a symbol that the binary defines itself is
[deprecated](deprecations.md#lint-gate-own-symbol).

`lint` reports PIE for a program with the `DF_1_PIE` flag. An older linker, such as gold 2.29, does not set it.
So since 2.11.0, a file without the flag counts as PIE too if all of these are true:

- Its ELF type is `DYN`. A program that is not PIE has the type `EXEC`.
- It names a loader.
- It has a `DT_DEBUG` entry, which linkers write only for programs.

A static PIE names no loader, so without the flag `lint` still reports no PIE for it.

`lint` judges RELRO for pages of 4 KiB, so a kernel with larger pages can protect less. It also reports
RELRO that nothing applies, for static glibc before 2.31, and
[until 3.0](deprecations.md#lint-gate-static-relro) for a static musl program.

`lint` refuses a binary that [the loader can read in another
way](security-changes.md#an-elf-that-the-loader-can-read-in-another-way): it prints no report and exits `1`.
For arm64, it does not check what only musl's loader reads in another way. `pack` and `graph` refuse such a
file for an arm64 musl program.

### A static program

A static program takes no symbol from a library, so `lint` cannot see if it has a canary or fortified calls.
The text report shows `unknown (a static program takes no symbol from a library)` for both, and
`canary_detectable` and `fortify_detectable` are `false`. `canary` and `fortify` are `false` too, unless the
program has such a symbol itself. Without one, `--fail-on no-canary` and `--fail-on no-fortify` fail each static
program, and `lint` warns on standard error that they cannot be checked. Do not use these two gates for a static
program.

`lint` takes a binary that names no loader and needs no library for a static program if it has a fixed address
or the `DF_1_PIE` flag. A static PIE without the flag shows `no` for both, as a shared library would.

### A musl program

musl's `fortify-headers` check in inline code and leave no `*_chk` symbol, so for a dynamic musl binary the
text report shows `Fortify: unknown (musl's fortify-headers leave no symbol)`, `fortify` is `false` without such a symbol, and `fortify_detectable` is `false`. `--fail-on no-fortify` cannot
be checked there, so it fails a musl binary that has no `*_chk` symbol: `lint` warns on standard error
that the gate cannot be checked, prints the report and exits `1`. A `*_chk` symbol of the program itself
still passes the gate, which is [deprecated](deprecations.md#lint-gate-own-symbol). The
other gates work for a dynamic musl binary as for glibc.

## Gate on libraries

To enforce a library policy in CI, fail the pack on a forbidden library or a missing required
one:

```sh
scratchsmith pack --deny libssl.so.3 ./app        # fail if OpenSSL is staged
scratchsmith pack --require libseccomp.so.2 ./app  # fail if seccomp is missing
```

Both flags repeat and match exactly. The resolved libraries, the loader, the NSS modules and the
shared libraries added with `--add-binary` are all in scope. `--deny` also covers the files that come
with [a dynamic tini](configure-image.md#add-an-init), and `--require` does not. A library matches by
each of these names, also if no file in the image has that name:

- each soname it was asked for
- the last part of a soname that is a path
- the soname that the library records for itself (`DT_SONAME`)
- its file name

So a binary that names `libssl.so.3` by a path or by another link is still caught by
`--deny libssl.so.3`. Read the library names from `scratchsmith graph`. The NSS modules, the
libraries of an `--add-binary` program and the files of a dynamic tini are not in `graph`, so read
those from the pack report. The same keys work in `scratchsmith.toml` as `deny` and `require`.
