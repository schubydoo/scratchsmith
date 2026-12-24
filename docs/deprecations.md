# Deprecations

Scratchsmith keeps its contract in
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md).
Only a major version can change it, except for the security exceptions that
[Refused without a deprecation cycle](#refused-without-a-deprecation-cycle) lists, and the fix of
a wrong exit `0` that COMPATIBILITY.md's
[rule](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-fix-of-a-wrong-exit-0)
allows. Nothing else on it disappears without notice. This page lists everything on the way out,
and what you write instead.

This page has four lists, one for each kind of change:

- [Deprecated input shapes](#deprecated-input-shapes): these warn now, and the next major version
  refuses them or changes their result. When a run prints a deprecation warning, look here.
- [Tolerances](#tolerances-ending-in-20): these also change only in a major version. None is
  listed now.
- [Refused without a deprecation cycle](#refused-without-a-deprecation-cycle): what a minor or
  patch release refuses, stops using or makes safe under the security exception. When a command
  fails, or gives another result, after an upgrade to a minor or patch release, look here first. Such
  a release can also turn a wrong exit `0` into exit `1`. The exit code history in
  [COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#history-of-the-exit-codes)
  lists those cases.
- [Removed in 2.0.0](#removed-in-200): what version 2.0.0 changed after its deprecation cycle
  ended, and five changes in 2.0.0 with no warning first. When a command fails, or gives another
  result, after the upgrade from 1.x, look here first, and then in the list above.

Most cases have a section that is closed at first. Select its title to open it. The tables stay
open.

## Deprecated input shapes

A deprecated input shape still works. Scratchsmith accepts it, prints a warning to
standard error, and exits with the same code as before. The table says what 3.0 does instead.

Version 2.0.0 removed the 1.x deprecations, and the list [Removed in 2.0.0](#removed-in-200)
names each one. This table shows the input shapes that are deprecated now.

| Input | Warned since | In 3.0 | Write this instead |
|---|---|---|---|
| [A digest in the `--push` reference](#push-digest) (or the `push` key), such as `ghcr.io/owner/app@sha256:…` | 2.1.0 | Refused | A tag, such as `ghcr.io/owner/app:1.0`, or the repository alone with `--push-untagged` |
| [A `diff` argument that is not a directory](#diff-file-argument), such as `diff a.tar b.tar` | 2.1.0 | Refused | Two rootfs directories, such as from `pack --no-build --output` or `unpack` |
| [An `index --sign` source named by a tag](#index-sign-tag-source), such as `ghcr.io/owner/app:1.0-amd64` | 2.6.0 | Refused | The source by digest, such as `ghcr.io/owner/app@sha256:…`, which `pack --push --sign` reports as `signed`, or as `pushed` with `--push-untagged` |
| [An empty uid in `--user`](#user-empty-uid) or the `user` key, such as `--user ""` or `--user :1000`, or one of only whitespace, such as `--user " "` | 2.6.0 | Refused | A uid, such as `65532`, or no `user` at all for the non-root default |
| [A `--smoke` run that exits with code 125](#smoke-exit-125) when the container did not start, or when the engine gives no clear answer | 2.6.0 | Fails the pack | Read the engine's messages in the warning and fix what kept it from running the image. A program that itself exits 125 needs no change |
| [A `--smoke` run after the pack warned that a file will not start](#smoke-version-gap), such as an `--add-binary` file | 2.6.0 (glibc version), 2.7.0 (libstdc++ or libgcc_s version, library name with a `$` token) | Fails the pack | Do what the warning says, or leave out the object that it names |
| [`--upx` (or `upx = true`) with `--sbom` or `--scan`](#upx-with-sbom-or-scan) (or the `sbom` and `scan` keys), and with `--scan-fail-on` (or `scan-fail-on`) for a program that is not Go | 2.6.0 | Refused | Drop `--upx`, or write the SBOM and run the scan from a second pack without `--upx`. That SBOM lists the uncompressed program, and the image you ship has another digest |
| [A binary path that is a link to a file of another name](#linked-name-entrypoint), such as `/usr/bin/id` to `/bin/busybox`, with no `--entrypoint` (or `entrypoint` key). Not a versioned name, such as `python3` for `python3.13`, or a link to the same name in another directory | 2.7.0 | The default entrypoint becomes the path you name, not the real path | `--entrypoint` with the real path, such as `--entrypoint /bin/busybox`, to keep the 2.x result |
| [An `--oci-archive` path such as `/dev/fd/3` after `3>&1`](#oci-archive-other-path), in GitHub Actions, that leads to standard output or standard error, when that stream is not a file or `/dev/null` | 2.7.0 | Checked as `/dev/stdout` is, so text that the runner reads as a workflow command fails the pack | A file path |
| [An `--output` directory that another user can change](#output-staged-in-place), when the pack cannot stage in `$TMPDIR` | 2.7.0 | Refused | `TMPDIR` set to a writable directory that syft and grype can read, and [enough room](usage.md#stage-a-rootfs-directory-and-build-no-image) there and in the output directory |
| [A program with a relative loader path](#relative-loader-path) | 2.7.0 | Refused | `-Wl,--dynamic-linker=` with an absolute path |
| [A relative `--include` path with `pack go`](#go-relative-include) (or in the `include` key), such as `--include ../../lib/libplugin.so`, which is read from the temporary directory of the build | 2.7.0 | Read from `/usr/local/bin` | The absolute path that the warning names, or with `--sysroot` and a file from outside the root, the absolute path of a copy in the root |
| [An `--add-file` or `--add-binary` source under `--sysroot` with no `DST`](#sysroot-source-no-dst) (or such a config entry), such as `--sysroot /srv/root --add-file /srv/root/etc/app.conf` | 2.7.0 | Lands at `/etc/app.conf` | `/srv/root/etc/app.conf:/etc/app.conf` |

Each row has a section below that explains the problem with the input.

<details markdown="1" id="push-digest">
<summary markdown="block">

### A digest in the `--push` reference: the push fails unless it is the image's own digest

</summary>

A registry stores a manifest only under that manifest's own digest. A push to any other digest
fails at the registry, and nobody knows the right digest before the image is built. With
`--sign`, scratchsmith already signs the image by the digest that the push stored. Through
2.0.3, a push to a digest could also crash scratchsmith when the registry answered without a
`Location` header, as AWS ECR does. That crash is fixed, and the push still goes to the digest.

</details>

<details markdown="1" id="diff-file-argument">
<summary markdown="block">

### A `diff` argument that is not a directory: `diff` reads a file as an empty tree

</summary>

`diff` compares two directory trees. It reads a file argument as an empty tree, so
`diff --exit-code a.tar b.tar` prints no changes and exits 0 for two different archives. Through
2.0.3 it did so with no warning. To compare two OCI archives, `unpack` each one into a directory
and compare those.

</details>

<details markdown="1" id="index-sign-tag-source">
<summary markdown="block">

### An `index --sign` source named by a tag: the signature may vouch for a swapped image

</summary>

`index` reads each source's digest from the registry once, and the index lists that digest. For a
tag source, that is whatever image the tag named at that moment, so `index --sign` vouches for an
image that someone with push access to the tag may have swapped in after you pushed it. A source by
digest names the image itself. The warning names the digest each tag resolved to, so you can
compare it with the one your `pack --push` reported.

</details>

<details markdown="1" id="user-empty-uid">
<summary markdown="block">

### An empty uid in `--user`: the image runs as root, or does not start

</summary>

An empty uid is not the non-root default. The image's config keeps the empty value, and the
container runtime runs it as uid 0. The pack warns that the image runs as root, as for
`--user 0`. A uid of only whitespace is no uid either. Docker looks it up as a user name in the
image's passwd, finds none, and does not start the container, so the pack does not call it root.

</details>

<details markdown="1" id="smoke-exit-125">
<summary markdown="block">

### A `--smoke` run that exits with code 125: the engine does not say that the program started

</summary>

docker and podman exit with code 125 for most failures of their own. A program can also
exit 125 itself, and the code alone cannot tell the two apart. Since 2.7.0, scratchsmith asks the
engine whether the container started. If it did, the 125 is the program's own: the smoke run
passes with no warning, in 3.0 too. If it did not, or if the engine gives no clear answer,
scratchsmith warns, and 3.0 fails the pack.

</details>

<details markdown="1" id="smoke-version-gap">
<summary markdown="block">

### A `--smoke` run after a warning that a file will not start: the pack only warns

</summary>

`pack` warns that a file will not start when the image lacks one of these:

- a glibc, libstdc++ or libgcc_s version that the file needs, and not only weakly
- every file that the loader can open for a needed name with `$ORIGIN`, `$LIB` or `$PLATFORM`, if
  `pack` found the library at the name as written, for example in a directory that is itself named
  `$ORIGIN`

If that file is the program that the smoke run starts, or a library that it loads at the start, the
pack [already fails](#smoke-run-whose-loader-refused-a-library-version), because the loader refuses it.
Otherwise, a smoke run that passes only warns until 3.0. That can be an `--add-binary` file, an
`--include` library, or the binary itself when `--entrypoint` starts another program.

</details>

<details markdown="1" id="upx-with-sbom-or-scan">
<summary markdown="block">

### `--upx` with `--sbom` or `--scan`: the SBOM and the scan may miss modules or crates

</summary>

syft and grype read the program that the image ships. After `--upx`, that is the compressed
program, and they may not find what it was built from inside it: a Go program's module list, or
the crate list that `cargo auditable` writes into a Rust program. The SBOM can then leave those
out, and the scan never counts their vulnerabilities. For a Go program the gate pair is already
refused (see
[`--upx` with `--scan-fail-on` on a Go program](#upx-with-scan-fail-on-on-a-go-program)), except for a
`fail-on-severity` in the grype file of a project, which only warns until 3.0. For a
Rust program built with `cargo auditable`, the gate still runs until 3.0, and it may miss crates.
Drop `--upx` for such a program now.

</details>

<details markdown="1" id="linked-name-entrypoint">
<summary markdown="block">

### A binary path that is a link to another name: the program runs as the wrong name

</summary>

In 3.0, the default entrypoint for a link that `pack` warns about becomes the path you name, and the
image keeps that path as a link to the binary. Any other link keeps the real path.
[Usage](usage.md#image-metadata-and-entrypoint) explains the problem and has the rules of the
warning.

- To keep the 2.x result in 3.0, set the real path: `--entrypoint /bin/busybox`.
- To get the 3.0 result now, set `--symlinks copy-unsafe --entrypoint /usr/bin/id`.

Either one stops the warning.

</details>

<details markdown="1" id="oci-archive-other-path">
<summary markdown="block">

### An `--oci-archive` path such as `/dev/fd/3` in GitHub Actions: the archive skips the check

</summary>

In GitHub Actions, scratchsmith checks an archive that it writes to `/dev/stdout` or `/dev/stderr`
(see [An archive on a stream in GitHub Actions](usage.md#an-archive-on-a-stream-in-github-actions)).
After `3>&1`, `/dev/fd/3` leads to the same stream but skips that check. If the stream is the
runner's log, a workflow command in the archive, for example in a label, acts on the job. Until 3.0,
the pack writes the archive as before, and then prints the warning on standard error. After `3>&2`,
that is the same stream, so it holds the archive and then the warning.

</details>

<details markdown="1" id="output-staged-in-place">
<summary markdown="block">

### An `--output` directory that another user can change: the pack may stage in it

</summary>

When `pack --no-build` cannot use a [private folder](usage.md#stage-a-rootfs-directory-and-build-no-image),
such as when a tool cannot work on the tree there, it stages in the output directory. Then another
user can [change the tree during the pack](#output-directory-that-changes-while-pack-runs), if the
directory belongs to them, its mode or default ACL lets them write there, or they can move it or a
link on the way to it.

</details>

<details markdown="1" id="relative-loader-path">
<summary markdown="block">

### A relative loader path: the result depends on the current directory

</summary>

The kernel reads such a path (`PT_INTERP`) from the working directory of the program, and
scratchsmith from the directory you run it in. `pack` also warns when `--workdir` keeps the program
from starting.

</details>

<details markdown="1" id="go-relative-include">
<summary markdown="block">

### A relative `--include` path with `pack go`: it is read from a directory with a random name

</summary>

`--include` reads a relative path from the directory of the binary. `pack go` builds the program in
a new directory under `$TMPDIR`, or `/tmp`, so `../../lib/libplugin.so` is `/tmp/lib/libplugin.so` by
default. Every local user can put a file there. 2.x still reads the path only there, with or without
`--cgo`, and warns when it names a file. A path that names the program itself does nothing. 3.0
reads the path from `/usr/local/bin`, the program's directory in the image, as `pack github` does.

An absolute path has the same meaning in 2.x and 3.0. With `--sysroot`, it is read under the root,
so first copy a file from outside the root into it. For a file that is already in the root, the
absolute path puts the library only at its path in the root. Unless `$TMPDIR` is in the root too, the
relative path also gives the image a link at the library's path on the host.

</details>

<details markdown="1" id="sysroot-source-no-dst">
<summary markdown="block">

### A source under `--sysroot` with no `DST`: the image gets a path of the build host

</summary>

With the command in the table, the file lands at `/srv/root/etc/app.conf` in the image, where no
program looks for it.

One kind of program needs the path with the prefix, for
[its `$ORIGIN`](usage.md#add-a-program-with-its-libraries). A library that a program loads from such a
path needs it too. If `pack` sees such a need, the warning says to set the `DST` to that path. Any
other `DST` with the prefix gets a plain warning, and 3.0 does not move the file.

`pack` does not see every use of a file. Examples are a library that a program loads with `dlopen` or
finds through `LD_LIBRARY_PATH`, and a file that a script opens. So any other advice starts with "If
nothing in the image opens it at this path". If something does, set the `DST` to the path with the
prefix.

Otherwise, if the image already holds the path without the prefix, as it holds its own `/etc/passwd`,
choose another `DST` or leave the entry out.

</details>

<a id="tolerances-ending-in-20"></a>

## Tolerances

A tolerance is different from a deprecated input shape. It is input that Scratchsmith accepts but
cannot use in full, so the result can be an image with a part absent. The next major version
reports it as an error. Until then, each tolerance prints one warning line to standard error, and
the exit code stays the same.

No tolerance is listed now. Version 2.0.0 ended the 1.x tolerances, and the list
[Removed in 2.0.0](#removed-in-200) names each one.

## Refused without a deprecation cycle

Some changes close a security hole, so they do not wait for a major version. The
[security exception](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-security-exception)
in COMPATIBILITY.md lets a minor or patch release refuse input that is the attack itself, that
scratchsmith cannot tell from the attack, or that goes past a limit that stops the attack. It also lets
one fail a gate that would pass what it did not check, stop using a file that the user did not name, or
make a result safe that is itself the hazard. Each case below says what the old versions did, and what
scratchsmith does now. If a refusal can also hit rare valid input, the case names that input, and a way
around the refusal if there is one. The cases are in eight groups, by what the case is about:

| Group | Commands | The cases are about |
|---|---|---|
| [The binary, its libraries and the NSS modules](#the-binary-its-libraries-and-the-nss-modules) | `pack`, `graph`, `lint` | The file at a library, loader or NSS module name, a FIFO named with `--include`, the names in an ELF, a soname, a file that changes while `pack` runs, a library beside the temporary directory of a Go build, an executable stack, a line break in the name of a library directory, a binary whose first bytes declare another layout than the one it loads by |
| [A sysroot](#a-sysroot) | `pack`, `graph` | A path under `--sysroot` that leads out of the root, and for `pack` a package database that does so, cannot be listed or cannot be copied |
| [Other flags of `pack`](#other-flags-of-pack) | `pack` | `--smoke`, the names that `--deny` and `--require` match, `--upx` with `--scan-fail-on`, `--scan-fail-on` with a file that grype could not unpack, copy or read, or could miss behind a kept link, a configuration of syft or grype in the directory where `pack` runs, a link at the default SBOM path, `--sign` with a cosign that cannot read the private folder, `--oci-archive` to a stream in GitHub Actions, an `--output` directory that changes while `pack` runs, and a setuid, setgid or sticky file in a `--no-build` rootfs |
| [A registry login](#a-registry-login) | `pack --push`, `index`, `verify` | The realm (the token server of a registry) that gets an identity token or a password, a redirect to another address, and with `--sign`, a registry that reports another digest than the one pushed |
| [The checks of `verify`](#the-checks-of-verify) | `verify` | An image with an attestation and no signature, an identity pattern with an alternative that is not anchored |
| [The archive that `unpack` reads](#the-archive-that-unpack-reads) | `unpack` | `index.json`, `manifest.json`, `repositories`, two images for one platform, one name for two images, JSON keys, tar headers, links, a compressed archive, size limits, an archive that changes |
| [The layers that `unpack` applies](#the-layers-that-unpack-applies) | `unpack` | Compression, the diff IDs in the image config, tar entries, PAX records, whiteouts, limits on size and count |
| [A scratchsmith release](#a-scratchsmith-release) | The GitHub Action, `install.sh` | The signature on `checksums.txt` |

## Removed in 2.0.0

This list shows what version 2.0.0 changed. Most inputs in it now fail, and one gets a new
default.

The list also shows five changes in 2.0.0 with no warning first:

- the [exit code of a refused command line](#a-command-line-refused-after-the-parse-exits-2)
- an [output directory that cannot be listed](#an-output-directory-that-cannot-be-listed)
- an `--include` file that is not a regular file
- a program or a library at a package record path
- a `DT_NEEDED` library (a library that an ELF lists as needed) in a directory whose name holds `:`

Four of the five have "Not warned" in the column "Warned since". The `--include` file is in the
row of the library that cannot be parsed.

| Input | Warned since | Now | Write this instead |
|---|---|---|---|
| `--label NAME` with no `=` | 1.5.0 | A usage error, exit code 2 | `--label NAME=value`, or `--label NAME=` for an empty value |
| `--env NAME` with no `=` | 1.5.0 | A usage error, exit code 2 | `--env NAME=value`, or `--env NAME=` for an empty value |
| A `label` or `env` entry with no `=` in `scratchsmith.toml` | 1.5.0 | A usage error, exit code 2 | `"NAME=value"`, or `"NAME="` for an empty value |
| A nested `[profile.a.profile.b]` table | 1.5.0 | An error. `pack` exits `1` | A top-level `[profile.b]` table, with the keys it relied on repeated |
| `--packages` (the `packages` key) with no value | 1.9.0 | The default is `report,sbom`, so `--sbom` and `--scan` see the packages and a `--scan-fail-on` gate can find more | `--packages report` (or `packages = ["report"]`) for the 1.x result |
| [A command line refused after the parse](#a-command-line-refused-after-the-parse-exits-2), such as `--watch --format json` | Not warned | A usage error, exit code 2. 1.x exited 1 | Fix the command line. A script that tests for exactly `1` must also accept `2` |
| `pack --no-build --output DIR` into a `DIR` that is not empty | 1.6.0 | An error before any file is staged. `pack` exits `1` | A new or empty directory, or `rm -rf DIR` first |
| `pack --no-build --output DIR` into [a `DIR` that cannot be listed](#an-output-directory-that-cannot-be-listed) | Not warned | An error. `pack` exits `1` | A directory that you can read, or a new one |
| A library that starts like an ELF and cannot be parsed | 1.6.0 | An error. `pack` and `graph` exit `1` and name the file. 1.x did not warn for a file that is not a regular file, such as a FIFO named with `--include`. `graph` now fails on it with no earlier warning. `pack` already refused it in 1.x | Replace the damaged file with an intact copy |
| A program interpreter (`PT_INTERP`) that starts like an ELF and cannot be parsed | 1.8.0 | An error. `pack` and `graph` exit `1` and name the file | Replace the damaged loader with an intact copy |
| [A library found only through an inherited `RPATH`](#a-library-found-only-through-an-inherited-rpath), by an object that has `RUNPATH` | 1.6.0 | Reported as missing, and `pack` and `graph` fail | Give that object the directory in its own `RUNPATH` |
| [`$PLATFORM` in a search path](#platform-with-no-value), on an architecture with no value for it | 1.6.0 | An error. `pack` and `graph` exit `1` and name the file that holds the search path | Write the directory name in the path |
| A `DT_NEEDED` library only in a directory whose name holds `:`, which `ldconfig` does not cache | Not warned | Missing. `pack` and `graph` exit `1`, and a `note:` line names the directory. 1.x exited 0, and the image exited 127 at start. An `--include` file there still stages | Move the library to a directory with no `:` in its name |
| The program or an `--include` library at a package record path on the host. This applies to an explicit `image` in `--packages`, or an explicit `sbom` with `--sbom` or `--scan` | Not warned | An error. `pack` exits `1` and names the path. 1.x exited 0, and the record replaced the file | Remove `sbom` and `image` from `--packages`, or move the file on the host |

Four rows have a section below with more detail.

<details markdown="1">
<summary markdown="block">

### A command line refused after the parse exits 2

</summary>

Scratchsmith refuses some command lines only after the parse, because the refusal needs a
second flag or the config. Examples are `--watch --format json`, `pack` with no binary, and one
`--add-file` image path given twice. In 1.x these refusals exited `1`, the code for a failed
pack, and printed no warning about a change. In 2.0.0 they exit `2`, the same code as an
argument-parse error. This change had no deprecation cycle, because the 1.x contract promised
only a non-zero code for these refusals. A script that tests for exactly `1` must also accept
`2`.

</details>

<details markdown="1">
<summary markdown="block">

### An output directory that cannot be listed

</summary>

`pack --no-build --output DIR` checks that `DIR` is empty. In 1.x the check skipped a `DIR`
that it had no permission to list, so it printed no warning and packed into it. Version 2.0.0
refuses that `DIR`, because it cannot prove that the directory is empty. This change had no
warning before 2.0. Give the pack a directory that you can read, or a new one.

</details>

<details markdown="1">
<summary markdown="block">

### A library found only through an inherited `RPATH`

</summary>

An `RPATH` is inherited: a library that the program loads also searches the program's `RPATH`.
A library that has its own `RUNPATH` does not search any inherited `RPATH` for the libraries
that it needs. Scratchsmith now applies that rule with no fallback, so the library is missing,
as it is for the loader. A `note:` line on stderr names the directory and the library that
needs the file. To fix it, link the library that needs the file with a `RUNPATH` that holds the
directory:

```console
$ cc -shared -fPIC -Wl,--enable-new-dtags -Wl,-rpath,/opt/app/lib -o libmid.so mid.c -lleaf
```

</details>

<details markdown="1">
<summary markdown="block">

### `$PLATFORM` with no value

</summary>

A library search path is an `RPATH` or a `RUNPATH` entry in the binary, or in a library that the
binary needs. It can contain the token `$PLATFORM`, and the loader replaces that token with the
name of the processor type. Scratchsmith knows that name for `x86_64` and `aarch64` only.

On any other architecture, the token has no value. Through 1.9, scratchsmith removed the token
and searched what was left, so `/opt/app/lib/$PLATFORM` became the parent directory
`/opt/app/lib/`. A library with the same name in that directory then shipped in place of the
correct one. Now `pack` and `graph` stop with exit `1` where 1.x warned, and the error names the
file that holds the search path. A search path that the loader never reads still passes, for
example an `RPATH` in a file that also has `RUNPATH`. When you link that file, write the
directory name in the search path and do not use the token:

```console
$ cc -Wl,-rpath,/opt/app/lib/riscv64 -o myapp main.c
```

</details>
