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

To find a case by its version, open the list below.

<details markdown="1">
<summary markdown="block">

### The cases by version

</summary>

Each case names the last version with the old behavior, as in "Through 2.5.0". The release after
that version has the new behavior. If you skip releases, read each entry from the version that you
leave up to the last one before the version that you install. A case that changed in more than one
release is under each of them, with the part that changed.

- Through 1.7.2:
    - [A library or an NSS module that is not a regular file](#a-library-or-an-nss-module-that-is-not-a-regular-file):
      a library
    - [A file that is not an ELF, named by the binary, a library or an NSS module](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module):
      a file that the binary or a library names
    - [An ELF that the loader cannot load, named by the binary, a library or an NSS module](#an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module):
      a file that the binary or a library names
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the limits for an entry and for a pipe
- Through 2.0.0:
    - [A gzip layer of more than one member](#a-gzip-layer-of-more-than-one-member)
    - [A layer with data after its end, or cut short](#a-layer-with-data-after-its-end-or-cut-short)
    - [A sparse entry in a layer](#a-sparse-entry-in-a-layer)
    - [A malformed, repeated or empty PAX record in a layer](#a-malformed-repeated-or-empty-pax-record-in-a-layer):
      a malformed record
- Through 2.0.1:
    - [An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers](#an-image-whose-layers-decompress-past-16-gib-in-all):
      the 16 GiB limit
- Through 2.0.2:
    - [An identity token sent to an `http` realm, or across a redirect](#an-identity-token-sent-to-an-http-realm-or-across-a-redirect)
    - [An OCI archive with two `index.json` files, or a name image tools read another way](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way):
      two entries named `index.json`, or `index.json` and `./index.json`
    - [A whiteout that climbs above the image root](#a-whiteout-that-climbs-above-the-image-root)
- Through 2.5.0:
    - [A library or an NSS module that is not a regular file](#a-library-or-an-nss-module-that-is-not-a-regular-file):
      an NSS module
    - [A file that is not an ELF, named by the binary, a library or an NSS module](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module):
      an NSS module
    - [An ELF that the loader cannot load, named by the binary, a library or an NSS module](#an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module):
      an NSS module
    - [An ELF whose names exceed what any loader opens](#an-elf-whose-names-exceed-what-any-loader-opens)
    - [A library whose soname has a `..` part](#soname-with-a-dot-dot-part)
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      a library, the loader or an included file that is swapped
    - [A binary whose later `PT_GNU_STACK` entry makes the stack executable](#a-binary-whose-later-pt_gnu_stack-entry-makes-the-stack-executable)
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      a path that took the host's walk
    - [A `--sysroot` package database that links out of the root or cannot be listed](#sysroot-package-database)
    - [A `--smoke` run whose loader refused a library version](#smoke-run-whose-loader-refused-a-library-version)
    - [A library on `--deny` that ships under another name](#denied-library-under-another-name)
    - [`--upx` with `--scan-fail-on` on a Go program](#upx-with-scan-fail-on-on-a-go-program)
    - [A registry password sent to an `http` realm, or across a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect)
    - [An OCI archive with two `index.json` files, or a name image tools read another way](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way):
      the other names for the same file, and the other refused entries
    - [An OCI archive whose `manifest.json` names another image](#an-oci-archive-whose-manifestjson-names-another-image)
    - [Image JSON with a key in another case, or a key given twice](#image-json-with-a-key-in-another-case-or-a-key-given-twice)
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the 1 MiB limit in the archive itself, and what counts toward the limit of a pipe
    - [A layer whose bytes are compressed another way than its media type says](#a-layer-whose-bytes-are-compressed-another-way-than-its-media-type-says)
    - [A malformed, repeated or empty PAX record in a layer](#a-malformed-repeated-or-empty-pax-record-in-a-layer):
      a repeated or empty record, or a wrong `size`
    - [A layer entry that a container runtime reads another way](#a-layer-entry-that-a-container-runtime-reads-another-way):
      every entry in its list
    - [A whiteout or entry that runtimes place differently](#a-whiteout-or-entry-that-runtimes-place-differently)
    - [An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers](#an-image-whose-layers-decompress-past-16-gib-in-all):
      what each listing of a layer counts, and the limit of 500 layers
    - [An image that makes more files, or longer paths, than any image holds](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds):
      the limits in its list
- Through 2.6.0:
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      a link swapped in after the walk
    - [A registry password sent to an `http` realm, or across a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect):
      a Bearer challenge on one header line with a Basic one
    - [An OCI archive with two images for one platform under two names](#an-oci-archive-with-two-images-for-one-platform-under-two-names)
- Through 2.6.1:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the checks that read each library again
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      the walk without `openat2`, and a kept link
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the blobs that `unpack` held in memory
- Through 2.6.2:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      a file written in place
    - [A registry login challenge with a hidden or repeated realm](#a-registry-login-challenge-with-a-hidden-or-repeated-realm)
    - [An image index, manifest or config over 4 MiB](#an-image-index-manifest-or-config-over-4-mib)
    - [An archive file that changes while `unpack` runs](#an-archive-file-that-changes-while-unpack-runs)
- Through 2.6.3:
    - [An ELF with more than 65536 `DT_SONAME` entries to check](#an-elf-with-more-than-65536-dt_soname-entries-to-check)
- Through 2.6.4:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the binary and each `--add-binary` file
    - [An OCI archive with a workflow command, written to a stream in GitHub Actions](#an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions):
      from 2.6.0 only
- Through 2.6.5:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the check of the NSS modules
    - [A library found through the temporary directory of a Go build](#library-through-the-directory-of-a-go-build)
    - [A `checksums.txt` signed from another branch than `main`](#checksums-signed-from-another-branch)
    - [`--scan-fail-on` with a file that grype could not unpack or copy](#scan-fail-on-file-not-checked)
    - [An `--output` directory that something else changes while `pack` runs](#output-directory-that-changes-while-pack-runs)
    - [An OCI archive with a PAX global header after an extension header](#an-oci-archive-with-a-pax-global-header-after-an-extension-header)
    - [A PAX global header between an extension header and its entry](#a-pax-global-header-between-an-extension-header-and-its-entry)
- Through 2.7.0:
    - [An OCI archive with two `index.json` files, or a name image tools read another way](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way):
      an entry beneath a link, links that take more than 64 MiB of memory, and a `repositories` file
      without a `manifest.json`
    - [An OCI archive whose tar headers `docker load` reads another way](#an-oci-archive-whose-tar-headers-docker-load-reads-another-way)
    - [A layer entry that a container runtime reads another way](#a-layer-entry-that-a-container-runtime-reads-another-way):
      a zero byte in a name or in a link's target
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the 1 MiB limit inside a layer
    - [An image that makes more files, or longer paths, than any image holds](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds):
      a path that names more than 1,024 parent directories, and more than 256 MiB of paths in a layer
    - [A registry password sent to an `http` realm, or across a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect):
      a Bearer challenge that the first answer of `/v2/` does not name
    - [A `--sysroot` package database that links out of the root or cannot be listed](#sysroot-package-database):
      a FIFO, a socket or a device in place of a database file that the tool reads, a database of more
      than 4 GiB, and a copy for which no private place is usable
- Through 2.7.1:
    - [A setuid, setgid or sticky file in a `--no-build` rootfs](#setuid-file-in-a-no-build-rootfs)
    - [An OCI archive whose `manifest.json` names another image](#an-oci-archive-whose-manifestjson-names-another-image):
      an applied image whose config names another platform than `index.json` does, and one name for
      two images in `index.json`
    - [Image JSON with a key in another case, or a key given twice](#image-json-with-a-key-in-another-case-or-a-key-given-twice):
      the `annotations` key, and an image config, which `unpack` read only for `--platform` or beside
      a `manifest.json`
    - [An image index, manifest or config over 4 MiB](#an-image-index-manifest-or-config-over-4-mib):
      an image config, in the same way
    - [An archive whose first bytes are compressed data](#an-archive-whose-first-bytes-are-compressed-data)
    - [A layer that the image config does not name](#a-layer-that-the-image-config-does-not-name)
    - [A library whose soname has a `..` part](#soname-with-a-dot-dot-part):
      a soname that only `ldconfig` of glibc 2.31 or later reads
    - [A library directory whose name holds a line break](#library-directory-with-a-line-break)
    - [A binary that loads by another layout than it declares](#a-binary-that-loads-by-another-layout-than-it-declares)
    - [A configuration of syft or grype in the directory where `pack` runs](#scanner-configuration-in-the-working-directory)
    - [A link at the default SBOM path](#link-at-the-default-sbom-path)
    - [A PAX global header whose name a runtime acts on](#a-pax-global-header-whose-name-a-runtime-acts-on)
    - [A hard link that differs from its AUFS file](#a-hard-link-that-differs-from-its-aufs-file)
    - [A character device with the number 0:0](#a-character-device-with-the-number-00)
    - [An image that makes more files, or longer paths, than any image holds](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds):
      the names of PAX global headers, in each limit on paths, and device, FIFO and AUFS file paths, in
      the 64 MiB of records
    - [`--sbom` or `--scan` with a file that its owner cannot read](#scan-file-without-owner-read)
    - [`--scan-fail-on` with a kept link that has a `..` in its value](#scan-with-a-dot-dot-link)
- Through 2.7.2:
    - [`--sbom --sign` with a cosign that cannot read the private folder](#sign-with-a-private-sbom)
    - [A login at an address behind a second redirect](#login-after-a-second-redirect)
    - [`--sign` when the registry's header names another digest](#sign-with-another-digest-in-the-header)
    - [An image with an attestation and no signature](#an-image-with-an-attestation-and-no-signature)
    - [An identity pattern with an alternative that is not anchored](#an-identity-pattern-with-an-alternative-that-is-not-anchored)

</details>

### The binary, its libraries and the NSS modules

These cases are about the files that scratchsmith reads for a binary: the binary itself, each
library that an ELF lists as needed (a `DT_NEEDED` entry), the loader, each file that you name with
`--include` or `--add-binary`, and the NSS modules that `pack` stages. NSS modules are the plugins
that glibc loads by name to look up users and hosts.

<details markdown="1">
<summary markdown="block">

#### A library or an NSS module that is not a regular file

</summary>

A `DT_NEEDED` name can resolve to a FIFO, a device, or a socket. Through 1.7.2, the read of a
FIFO waited forever for a writer, or read a writer's stream with no end. Now `pack` and `graph`
refuse such a library before they open it, and exit `1`. No library is a FIFO, so no working
image depends on one.

`pack` also stages the NSS modules from libc's directory
(`libnss_files.so.2`, `libnss_dns.so.2` and `libresolv.so.2`, as `--nss` selects). Through 2.5.0,
`pack` copied whatever sat at those names. Now a module that is not a regular file refuses the
pack in the same way. If the program needs no name lookups, leave the module out with `--nss`.

A FIFO that you name with `--include` is still read, so `graph --include <(cat libplugin.so)`
works. `pack` reads it too, but then it refuses to stage it, because it is not a regular file, and
exits `1`. Both commands open the FIFO and wait for a writer, as `cat` does. With no writer they
wait until you stop them, and that is accepted behavior.

Both commands read at most 256 MiB from a FIFO or device that you name with `--include`. If it gives
more, they refuse it and exit `1`. For a larger library, or to pack one, write it to a regular file and
name that.

</details>

<details markdown="1">
<summary markdown="block">

#### A file that is not an ELF, named by the binary, a library or an NSS module

</summary>

A `DT_NEEDED` entry in the binary or in a library names a file. The binary's program
interpreter (`PT_INTERP`) names a file too. Through 1.7.2, scratchsmith staged that file, and
it did not check that the file was an ELF. The name can point at any file on the host, such as
`~/.docker/config.json`, and that file shipped in the image.

Now `pack` and `graph` refuse such a file and exit `1`. The loader cannot start a binary that
needs it, so no working image depends on it. A data file that you name with `--include` still
stages. A library deeper in the tree that names the same file then resolves to that staged copy.

An NSS module's name can point at any host file in the same way, through a link at that name. Through
2.5.0, `pack` followed the link and staged the file. Now `pack` refuses an NSS module that is not an ELF
and exits `1`. glibc cannot load such a module, so name lookups through it never worked. If the program
needs none, leave the module out with `--nss`. `pack` also takes the NSS directory only from glibc's own
`libc.so.6`. Through 2.5.0, any library whose name began with `libc.so` could name it.

</details>

<details markdown="1">
<summary markdown="block">

#### An ELF that the loader cannot load, named by the binary, a library or an NSS module

</summary>

A `DT_NEEDED` entry names a file, and so does the program interpreter (`PT_INTERP`). The name
can point at a host file that is an ELF but not a library, such as a core dump. Through 1.7.2,
scratchsmith staged that file. A core dump holds the memory of a crashed process, which can
include secrets.

Now `pack` and `graph` refuse such a file and exit `1`. A library must be a shared object
(`ET_DYN`). glibc refuses any other type with "cannot dynamically load executable", so no
working image depends on one. A program interpreter must be `ET_DYN` or `ET_EXEC`, because the
kernel loads both.

An NSS module must be a shared object too, of libc's ELF class and machine, because glibc's
`dlopen` loads nothing else. Through 2.5.0, `pack` staged any file at a module's name. Now it
refuses any other ELF there and exits `1`. To pack a binary whose libc directory holds such a
file, leave the module out with `--nss`.

The library and interpreter check reads the ELF type only. A PIE executable is `ET_DYN` too,
so a name that points at one still stages it. A core dump, an object file (`ET_REL`), and an
executable built without PIE do not. A file that you name with `--include` stages as before.
If the binary itself also names that file, the refusal comes first.

</details>

<details markdown="1">
<summary markdown="block">

#### An ELF whose names exceed what any loader opens

</summary>

`pack` and `graph` copy the names an ELF holds: each `DT_NEEDED` library, its search paths,
its loader and its soname. `lint` copies them too, to tell glibc from musl. Every entry of a
crafted file can name one long string, so a 1 MiB file could make scratchsmith copy gigabytes.
Through 2.5.0, it did so with no limit.

Now `pack` and `graph` refuse an ELF, and exit `1`, when it has:

- a name over 4096 bytes
- more than 65536 names
- more than 1 MiB of names in all

A `DT_RPATH` or `DT_RUNPATH` value is a list of paths separated by `:`, so the 4096-byte limit
applies to each path in it, not to the whole list. No loader opens a library name or a path over
`PATH_MAX` (4096 bytes), and a real binary holds tens of names, so no working binary is refused.

The library version warning reads the version names under the same limits, and skips a file past
them. `lint` does not fail on such a file. It cannot tell the libc, so it reports the hardening
as for a glibc binary.

</details>

<details markdown="1" id="soname-with-a-dot-dot-part">
<summary markdown="block">

#### A library whose soname has a `..` part

</summary>

`ldconfig` builds the image's loader cache for a binary of the host's architecture. Through 2.7.1,
it also made a link named for each library's soname (`DT_SONAME`) next to the library. The soname
comes from the file. Through 2.5.0, a soname with a `..` part, such as `../../../bin/sh`, had
`ldconfig` make that link elsewhere in the image or, in a pack without root, outside the staging
directory, on the host. It could also replace a file there. From 2.6.0 through 2.7.1, `pack` refused
such a soname, but it did not see each one that `ldconfig` of glibc 2.31 or later reads from a
crafted file.

Now `pack` makes these links itself, only next to the library, and `ldconfig` makes none. Before that,
`pack` reads the soname of every ELF staged so far as each version of `ldconfig` does, refuses one with
a `..` part, and exits `1`. A file that `--add-file` or `--add-binary` names comes later, so it gets no
check, no link and no entry in the loader's cache. A build can also write such a soname with no harm
meant, when it passes the output path of the library, such as `../lib/libx.so`, to the linker as the
soname. `pack` cannot tell it from the attack. A soname that holds `/` with no `..` part, such as
`/opt/lib/libx.so.1`, still packs, and gets no link. The error names the file and its soname. It shows
at most the first 256 bytes of a long soname. Rebuild the library with a plain soname, leave the file
out of the image, or, if the program opens it by its path, add it and the libraries that it needs with
`--add-file`.

</details>

<details markdown="1" id="library-directory-with-a-line-break">
<summary markdown="block">

#### A library directory whose name holds a line break

</summary>

`pack` lists the library directories in the image's `/etc/ld.so.conf`, one per line, for the host's
`ldconfig`. For a musl image, it lists them in musl's search path file. Through 2.7.1, it wrote each
name as it was, so a name with a line break added lines of its own. `ldconfig` followed such a line:
it could run with no end, or fail the pack and, with glibc 2.36 or older, show text from a file of the
host in the error.

Now `pack` leaves such a directory out of both files, and warns if the loader may then miss a library
there. So a pack that failed in `ldconfig` on such a name can now succeed, with that warning.
Rename the directory.

`ldconfig` also has a limit of 5 minutes, and a run past it fails the pack with exit `1`. It takes less
than a second for the tree of an image, so a valid pack reaches the limit only on a very slow host or
disk. No option changes the limit. Pack again on a faster host, or with `TMPDIR` on a faster disk.

</details>

<details markdown="1">
<summary markdown="block">

#### An ELF with more than 65536 `DT_SONAME` entries to check

</summary>

The soname check of [A library whose soname has a `..` part](#soname-with-a-dot-dot-part)
reads every `DT_SONAME` entry of an ELF. Through 2.6.3, it held every dynamic entry and the start
of every name in memory, and a copy of the whole name it refused. A crafted file with a long
dynamic section, or a refused name that runs to the end of the file, made it hold more memory
than the file's size.

Now the check holds a fixed amount of memory. It copies at most the first 256 bytes of the name
it refuses. It counts the entries to check, once for each way that `ldconfig` reads the file.
Past 65536, `pack` refuses the file, names its path in the image, and exits `1`. A library has
one `DT_SONAME` entry, so no working library is refused.

</details>

<details markdown="1" id="a-library-loader-or-included-file-swapped-while-pack-runs">
<summary markdown="block">

#### A binary, library, loader or included file swapped or written in place while `pack` runs

</summary>

`pack` read each library, the loader and each `--include`d file twice: once to resolve the
binary's dependencies, and again to copy it into the image. Through 2.5.0, a link swapped in at
that path between the two reads shipped the file it named.

Held open: now `pack` holds each library, each `--include`d file and the loader open from the
first read and copies that open file, so a swap at the path changes nothing. An NSS module that
is also one of those libraries, such as `libresolv.so.2`, is copied from the same open file.

The binary: through 2.6.4, `pack` read the binary and each `--add-binary` file again by its path
for each check and for the copy. A file swapped in after the first read could ship without the
libraries it needs, and `pack` exited `0`. Now one read serves the checks and the copy, and `pack`
holds the file open, as it does a library. A file that the command names twice, such as the binary
also given as `--add-binary`, can get a read for each. `pack` also refuses a file that was written
in place after its read, by the same check as below.

Past 256 files: past 256 files held open at once, or fewer under a low `ulimit -n`, `pack` keeps
the SHA-256 of each file it reads instead. It refuses a copy whose bytes differ, with exit `1`.
Any other NSS module is copied from the file that its check read. Its copy must match the hash of
that read, so a change in place is refused the same way.

Written in place: holding the file open does not stop a write to that same file. Through 2.6.2,
a held file that was rewritten or truncated in place after the first read shipped as it was at
the copy. Now, when the number of bytes it copied or the file's modification time differs
from the first read, `pack` refuses the copy, names the file and exits `1`. This check misses
three writes: a rewrite to the same length within the granularity of the modification time, a
writer that sets the modification time back, and a write through a shared memory map whose time
update has not landed yet.

The checks: through 2.6.1, the `--deny` and `--require` check, the `--add-binary` libc check and
the library version check (glibc only) read each library again by its path. A swap after the walk
made them judge a file that did not ship. Now they use what the resolver read of each library, and the
library version check also its read of the loader. So a pack whose check passed on a swapped file
now gets the result of the file that ships. Through 2.6.5, the check of the NSS modules read libc
again too. With libc and the modules all swapped for files of another architecture, `pack` staged
modules that the shipped libc cannot load, and exited `0`. Now it refuses them with exit `1`.

A refused copy: a swap needs write access to the directory while `pack` runs, and a write in
place needs write access to the file. That can be someone else, or a build that is still writing
the file. No working pack depends on either. After a build that was still writing, pack again
once the write is done. The refused copy is removed, so an `--output` tree keeps no part of it.

</details>

<details markdown="1" id="library-through-the-directory-of-a-go-build">
<summary markdown="block">

#### A library found through the temporary directory of a Go build

</summary>

`pack go` builds the program in a new directory under `$TMPDIR`, or `/tmp`. With `--cgo`, a module
can set the program's library search path. Through 2.6.5, `pack` read `$ORIGIN` in that path, and a
relative path, from the directory of the build. So by default `$ORIGIN/../../lib` was `/tmp/lib`,
where every local user can put a library. `pack` staged that library with no warning and exited `0`,
and on glibc the image loaded it.

Now `pack` reads both from `/usr/local/bin`, the program's directory in the image, which is also what
the image's loader takes for `$ORIGIN`. So `$ORIGIN/../lib` is `/usr/local/lib`. A library that is
only in the old place is an unresolved dependency, and the pack exits `1`. A relative `--include`
path has [a deprecation](#go-relative-include) instead.

Go puts nothing but the program in that directory, so a library beside it is never part of the
build. If you put a library in `$TMPDIR/lib` yourself, install it in a directory that the search path
names from `/usr/local/bin`, or in a default library directory such as `/usr/lib`.

</details>

<details markdown="1">
<summary markdown="block">

#### A binary whose later `PT_GNU_STACK` entry makes the stack executable

</summary>

`lint --fail-on no-nx` fails a binary whose stack is executable. The `PT_GNU_STACK` entry says
whether it is, and the kernel and the loader honour the last entry when a binary has several.
Through 2.5.0, `lint` read only the first, so a binary whose first entry was clean and a later
one executable passed the gate, though its stack is executable when it runs.

Now `lint` reports NX only when the binary has a `PT_GNU_STACK` entry and none of them marks the
stack executable. Such a binary reports `nx: false` in `--format json` and fails
`--fail-on no-nx` with exit `1`. Linkers write a single `PT_GNU_STACK` entry, so no working gate
depends on the old reading.

</details>

<details markdown="1">
<summary markdown="block">

#### A binary that loads by another layout than it declares

</summary>

The first bytes of an ELF declare its layout: 32-bit or 64-bit, and the byte order. `lint` reads the
file by them, but a kernel can ignore them and use its own layout. Through 2.7.1, `lint` did not check
that the two agree. So for a crafted binary it could report hardening that the running program does
not have, and `--fail-on` passed.

Now `lint` refuses a binary that a kernel can load by a layout other than the declared one. It prints no
report and exits `1`, with or without `--fail-on`. It does not count a layout that names no loader and
has no loadable segment with an address or a size in memory, although a kernel can still start a process
for it. An x32 program, which is a 32-bit file for x86_64, gets its report as before. `lint` can also
refuse a genuine 64-bit file of about 12 GiB or more, if the offset of its section table happens to read
as fields of a 32-bit header. If it has debug info or symbols to remove, run `lint` on a stripped copy.

</details>

### A sysroot

These cases are about the root that you name with `--sysroot`.

<details markdown="1" id="sysroot-path-that-leads-out-of-the-root">
<summary markdown="block">

#### A `--sysroot` path that leads out of the root

</summary>

`--sysroot` reads the libraries and the loader as a chroot of the root sees them. Through
2.5.0, a few paths still took the host's walk:

- The binary, an `--add-binary` and an `--add-file` named under the root followed a link there
  through the host, so an absolute link or a `..` link in the root shipped a host file in the
  image.
- A `PT_INTERP` that was not an absolute path was read from the working directory.
- A `$ORIGIN` entry in a file at the top of the root, such as `$ORIGIN-x`, named a directory
  beside the root.

Now each one stays in the root, as `--include` already did:

- A link is followed as a chroot into the root follows it: an absolute link starts again at the
  root, and `..` stops there, so the root's own file ships. A binary or added file whose link
  names a file that the root does not have fails the pack with exit `1`, and so does such a
  binary in `graph`.
- A relative `PT_INTERP` is an unresolved dependency (exit `1`).
- `$ORIGIN` reads the root's own directory.

A root is a tree of the target system, where a link that names a host file is broken anyway. But a link
that you made by its host path, such as `/srv/root/app -> /srv/root/bin/app`, did pack before. Make it
relative, or name the real file. For a relative `PT_INTERP`, see
[A relative loader path](#relative-loader-path).

A link swapped in after the walk: through 2.6.0, `pack` and `graph` found the loader and each
library by that walk, and then the resolver opened the path through the host. A directory in the
root swapped for a link to a host directory between the two steps made that read take a host
file. Now the resolver's read stays inside the root. When the path is not there, the read fails
with exit `1`.

Without `openat2`: the resolver's read uses the kernel's `openat2` call. Where the kernel lacks
`openat2`, or a seccomp filter blocks it, scratchsmith does the same walk itself. Through 2.6.1,
that walk dropped a `.` part and a trailing `/` in a link value. Since 2.6.2, it reads them as
the kernel does, so a link such as `lib -> libc.so.6/` now fails, as with `openat2`.

The stager: as in 2.6.0, the stager copies the file that the resolver's read held open. Past 256
held files, or fewer under a low `ulimit -n`, it opens the path again inside the root, and it
refuses a copy whose SHA-256 differs from the read. The stager's other reads under the root stay
inside it too: the NSS modules, the locale files and each `--add-file` source. Since 2.6.2, so does
the read of an `--add-file` link that `--symlinks` keeps.

Who can do this: a swap in the root before one of these reads needs someone else who can write the
root while `pack` runs, so no working pack depends on it.

A kept link with no swap: through 2.6.1, scratchsmith also read a kept link through the host
with no swap. This was the case for a kept link under a directory in the root that links to a
place the root lacks. Since 2.6.2, such a source fails the pack with exit `1`. A root is a tree
of the target system, where such a link is broken anyway.

</details>

<details markdown="1" id="sysroot-package-database">
<summary markdown="block">

#### A `--sysroot` package database that links out of the root or cannot be listed

</summary>

`--packages` under `--sysroot` asks this host's `dpkg-query` or `rpm` about the database under
the root. Through 2.5.0, the tool walked the database's links the host's way, so a link there
that led out of the root, or an absolute one, read the host's database or another host file,
and the host's packages could land in the report, the SBOM and the image.

Now scratchsmith refuses such a database before the tool runs. An explicit `sbom` or `image` in
`--packages` (or the `packages` key) fails the pack with exit `1`, as any failed lookup does, and
otherwise the pack warns and its report names no packages. A relative link that stays in the root,
such as Fedora's `var/lib/rpm -> ../../usr/lib/sysimage/rpm`, is read as before. The old reading
named the host's packages and not the root's, so no working image depends on it. Replace the link
with the file it names in the root, or pack with `--packages none`.

A database directory that scratchsmith cannot list, or a directory one level down in it, is
refused the same way, because the check cannot see a link there. dpkg and rpm install their
databases readable, so no working image depends on one that cannot be listed. Make the directory
readable, or pack with `--packages none`.

Through 2.7.0, the tool opened the database under the root in place. So a root could make the
host's rpm create files outside the root, and a FIFO at the name of a database file could hold the
pack forever. Now the tool reads [a private copy](usage.md#packages-from-the-database-of-the-root) of
the files that it needs. A FIFO, a socket or a device in place of a database file that the tool
reads is refused, also one that may be missing, such as an rpm index or dpkg's `triggers/File`. The
exit codes are the same. Files of more than 4 GiB in all are refused too. The `info/<package>.list`
file of a dpkg package is refused only when `dpkg-query` fails on it. dpkg and rpm write only
regular files there, and the database of a distro image takes tens of megabytes, so no working image
depends on such a database. Replace the file, or pack with `--packages none`. A FIFO, a socket or a
device at the name of another database format beside a real database, or at `rpmdb.sqlite-wal`, is
left out of the copy and not refused.

The lookup also fails if neither `$TMPDIR` nor
[another private place](usage.md#packages-from-the-database-of-the-root) can take the copy. Set
`TMPDIR` to a writable directory with room for it.

</details>

### Other flags of `pack`

These cases are about `--smoke`, about `--deny` and `--require`, about `--scan-fail-on` with `--upx` or
with a file that grype could not unpack, copy or read, or could miss behind a kept link, about a
configuration of syft or grype in the directory where `pack` runs, about a link at the default SBOM
path, about `--sign` with a cosign that cannot read the private folder, about `--oci-archive` to a
stream, and about the `--output` directory of `--no-build` and the files in it.

<details markdown="1" id="smoke-run-whose-loader-refused-a-library-version">
<summary markdown="block">

#### A `--smoke` run whose loader refused a library version

</summary>

`--smoke` fails the pack when the image could not start the binary. Through 2.5.0, it read a
missing library or loader as that, but not glibc's refusal of a library version, such as
`version 'GLIBC_2.38' not found`, or a version lookup error. The binary never started, and the
smoke run passed.

Now that refusal fails the pack with exit `1`, and the error quotes the loader's messages. Pack on
a host whose glibc, libstdc++ or libgcc_s has the version that the message names.

The check reads the error output of the container. So it also fails a program that runs well but prints
such a message itself, such as one that goes on without an optional plugin that the loader refused. Ship
the library version that the plugin needs, or pack without `--smoke`.

</details>

<details markdown="1" id="denied-library-under-another-name">
<summary markdown="block">

#### A library on `--deny` that ships under another name

</summary>

`--deny` fails the pack if a library on its list ships. Through 2.5.0, it knew each library only by
one name that the program or a library asked for, and by its file name. It did not check a shared
library that `--add-binary` adds. So a denied library could ship, and the pack exited `0`, when the
binary named it by a path or by another link, or when `--add-binary` added it.

Now `--deny` and `--require` match
[every name that a library has in the image](usage.md#gate-on-libraries), `--add-binary` libraries
included. A pack that ships a denied library exits `1`, and the error names the library. `--require`
can now pass where it failed before.

Only a pack that ships a library on your own `--deny` list fails. Build the program without that
library. If you accept the library, take its name off `--deny` or the `deny` key or Action input.

</details>

<details markdown="1" id="upx-with-scan-fail-on-on-a-go-program">
<summary markdown="block">

#### `--upx` with `--scan-fail-on` on a Go program

</summary>

`--scan-fail-on` fails the pack on a vulnerability that grype finds in the image. `--upx`
compresses only the packed program: the loader, the libraries and the NSS modules stay as they
were, and grype still reads them. A Go program keeps its module list inside the program, and
syft and grype cannot read it once `upx --best` has compressed it. The gate then passes a Go
program whose modules it never counted, and says nothing.

Through 2.5.0, the pack ran both. Now the pair is a usage error for a Go program and exits `2`,
from the flags or the `upx` and `scan-fail-on` keys. scratchsmith tells a Go program by the
build info that the Go linker writes into it, which syft reads too, and finds it in a stripped
program. `pack go` is refused before the build.

A gate on such a program never counted its modules, so no working gate depends on the pair.
scratchsmith refuses the pair only for a Go program: every Go program carries its module list,
and scratchsmith tells one by its build info. Most other programs carry no such list, so their
gate counts everything it can see, the uncompressed libraries included, and refusing the pair
in 2.x would break gates that work. They warn, as the table in
[Deprecated input shapes](#deprecated-input-shapes) says, and 3.0 refuses the pair. A Rust
program built with `cargo auditable` does carry its crate list, and the compression may hide it
from syft, so until 3.0 its gate may also miss crates. Drop `--upx` for such a program now.

</details>

<details markdown="1" id="scan-fail-on-file-not-checked">
<summary markdown="block">

#### `--scan-fail-on` with a file that grype could not unpack or copy

</summary>

grype leaves out an archive that it cannot unpack
[in `$TMPDIR`](usage.md#files-that-syft-and-grype-copy-to-tmpdir), or another file of the image that
it cannot copy there, such as the package database of an RPM system. It still exits 0. Through
2.6.5, `--scan-fail-on` then passed an image with a vulnerable library in it, in a file that the
gate never checked. Now the pack exits `1` if grype's log shows that. The log shows it for each file except a Nix database. This applies
when `$TMPDIR` has too little room, when it is missing or read-only with `--no-build`, or when
another error stops the write, such as a file size limit. Set `TMPDIR` to a writable directory with
more room.

</details>

<details markdown="1" id="scan-file-without-owner-read">
<summary markdown="block">

#### `--sbom` or `--scan` with a file that its owner cannot read

</summary>

A staged file keeps the read, write and execute bits of its source, which can give the owner no read
access, as in mode `0055`. Through 2.7.1, syft and grype left such a file out with no message, so the
SBOM did not list it and `--scan-fail-on` passed without a check of it. Now `pack` gives the owner
read access [while the two tools run](usage.md#files-without-owner-read-access), and then sets the
mode back. The gate can then fail on a finding in such a file. The mode of the delivered file does
not change.

If `pack` cannot make the file readable, a pack with `--scan-fail-on` exits `1`. Without that gate,
the report has a warning. Give the owner of the source file read access, or leave the file out.

</details>

<details markdown="1" id="scan-with-a-dot-dot-link">
<summary markdown="block">

#### `--scan-fail-on` with a kept link that has a `..` in its value

</summary>

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a
link. If its value has a `..` part after another kept link, such as `/x/l/../dpkg`, syft and grype did
not read it as the image does. Through 2.7.1, they could miss the files behind it, and
`--scan-fail-on` passed without a check of them. Now both tools read
[a second tree](usage.md#links-in-the-sbom-and-the-scan), in which each link leads where it leads in the
image. The gate can then fail on a finding in such a file.

If `pack` cannot make that tree and the value of a kept link has a `..` part, a pack with
`--scan-fail-on` exits `1`. Without that gate, the report has a warning. The message names the reason,
such as a path that is too long or no room for a copy. Give the file or link that did not fit a shorter
path in the image, set `TMPDIR` to a writable directory with room for two copies of the rootfs, or use
a link with no `..` in its value.

</details>

<details markdown="1" id="scanner-configuration-in-the-working-directory">
<summary markdown="block">

#### A configuration of syft or grype in the directory where `pack` runs

</summary>

Through 2.7.1, syft and grype read a configuration file, such as `.grype.yaml` or `.syft/config.yaml`,
from the directory where you run `pack`, so a project could change what `--scan-fail-on` and `--sbom`
report on it, and where the tools write their files. Now the tools do not read such a file. Only a
`.grype.yaml` or `.syft.yaml` in your home directory still applies. The gate can then fail on a finding
that the file left out. A warning names the file.

One value still counts: `pack` applies the `fail-on-severity` of a grype file as if you passed it to
`--scan-fail-on`, and the stricter of the two wins. So the pack also exits `1` on a file of the image that
grype could not read, where 2.7.1 only warned or said nothing. If `pack` finds the key in a form that it
does not read, or cannot read the configuration file, it exits `1` too. It does not see a key written
with escapes.

To use the file of a project that you trust, name it in `GRYPE_CONFIG` or `SYFT_CONFIG`. The tool then
starts in the directory where you run `pack`, as before. A relative path inside that file starts there
too, in the project, also when you set the variable for every project.

The tools start in the directory where you run `pack`, as before, if it has no entry whose name starts
with `.syft` or `.grype`, in upper or lower case, and none named `dir:`. With such an entry, or if
`pack` cannot list the directory, they start in a private folder. That includes a pack that you run in
your home directory, if it holds a `.grype.yaml` or `.syft.yaml`. Then these can make the pack exit `1`:

- A relative path inside a configuration file in your home directory or an XDG directory starts at the
  private folder. If the tool can still write there, the pack exits `0`, but a file such as a log is
  gone after the run, with no message. Write an absolute path there, or name that file in the variable.
- A shim of a version manager, such as mise or asdf, does not find the version that your project sets. Set
  the variable, or put the real program first in `PATH`.
- Another script in place of syft or grype starts there too, so it
  [must not pass on `$PWD`](usage.md#stage-a-rootfs-directory-and-build-no-image).

[The configuration of syft and grype](usage.md#the-configuration-of-syft-and-grype) says what still
applies.

</details>

<details markdown="1" id="link-at-the-default-sbom-path">
<summary markdown="block">

#### A link at the default SBOM path

</summary>

`--sbom` without a path writes `sbom.json` in the directory where you run `pack`. Through 2.7.1, it
followed a link of that name, and overwrote or created the file that the link leads to. Now a new file
takes the place of the link, and a warning says so. The pack exits `1` if it cannot replace the link,
because the directory takes no new file.

Anything else at that path gets the SBOM in place, as before:

- A file, also one that is a mount, keeps its mode and its place.
- A hard link stays one, so each other name of the file shows the SBOM too.
- A pipe or a device gets the text of the SBOM.

If you placed the link yourself, name it: `--sbom-file sbom.json` writes through it as before.

</details>

<details markdown="1" id="sign-with-a-private-sbom">
<summary markdown="block">

#### `--sbom --sign` with a cosign that cannot read the private folder

</summary>

Through 2.7.2, `pack --push --sbom --sign` gave cosign the file at the SBOM path after the push, so
whatever changed that file in the meantime also changed the signed attestation. Now cosign gets the
SBOM that `pack` made, from a [private folder](usage.md#temporary-directories) in `$TMPDIR` (or `/tmp`)
that only your user can open. The file at the SBOM path is written as before.

A cosign that runs on the host as your user needs no change. A script in place of cosign that starts a
container may not see that folder. Such a pack exited `0`, and now exits `1` after the push: the image
is pushed and signed, but its SBOM is not attested. The error names the folder that `$TMPDIR` stands
for. To fix it, do one of these:

- Mount `$TMPDIR` in the container of cosign, at the same path.
- Set `TMPDIR` to an existing folder that the container sees at the same path, such as one in the
  directory where you run `pack`.

With both, cosign must run in the container as your user or as a root that can read your files.

</details>

<details markdown="1">
<summary markdown="block">

#### An OCI archive with a workflow command, written to a stream in GitHub Actions

</summary>

In GitHub Actions, scratchsmith sends its output through a filter that changes workflow commands.
From 2.6.0 to 2.6.4, `pack --oci-archive /dev/stdout` (or `/dev/stderr`) sent the archive through
that filter too. When the archive held `##[`, or a line that starts with `::` after any leading
whitespace, the filter changed those bytes. The compressed layer can hold such bytes by chance,
about once in each 5 to 6 MiB of archive. So any image was at risk, and a big one more often. A
label that holds `##[` is one more example. The archive was then broken, and the pack still exited
`0`.

Now an archive at a path that opens the filter's pipe does not go through the filter. A stream that
the step sends to a file or to `/dev/null` gets the exact archive. Any other stream, such as a pipe,
can be the runner's log, where a workflow command in the archive acts on the job. So scratchsmith
checks the archive as it writes it. The write stops before the part that holds the first text that
the filter changes, and the pack fails with exit `1`. No working image depends on this case: from
2.6.0 to 2.6.4, the filter changed that text, so such an archive was always broken. Releases before
2.6.0 had no filter, so they wrote the exact archive, and a workflow command in it acted on the job.
So in GitHub Actions, an archive on a pipe suits only a very small image.

Before an archive at a path that opens the filter's pipe, the filter writes out the text that came
before it, unless the stream goes to `/dev/null`. A process that scratchsmith started can still hold
the stream open. The filter can then get text from that process, or get no text and write none for 5
seconds. Then the pack warns and writes the archive. If that process writes to the stream while the
archive goes out, the pack fails with exit `1`. Otherwise it exits `0`. From 2.6.0 to 2.6.4, such
text went into the middle of the archive, so that archive was always broken too. In GitHub Actions,
the dependable choice is a file path for `--oci-archive`.

</details>

<details markdown="1" id="output-directory-that-changes-while-pack-runs">
<summary markdown="block">

#### An `--output` directory that something else changes while `pack` runs

</summary>

Through 2.6.5, `pack --no-build --output DIR` staged in `DIR` itself. So another user who could write
to `DIR` could lead a write out of it, or swap the tree that `--scan-fail-on` reads. Now the pack
copies the finished tree into `DIR`. It exits `1` in these cases:

- an entry of another user is in `DIR`, or in a directory that the pack filled there
- another user [can change `DIR`](#output-staged-in-place), and something took a name that the pack
  copies, or replaced or removed an entry of the tree before the SBOM and the scan were done

`DIR` is empty when the pack starts, and a cache of syft or grype replaces no entry of the tree, so no
working pack depends on that.

If only you can change `DIR`, the pack only warns about a replaced or removed entry. It also warns
about any other entry of your own user, which stays in `DIR`. The usual cause is a cache that syft
or grype makes for `--sbom` or `--scan`, when `HOME`, `XDG_CACHE_HOME`, `GRYPE_DB_CACHE_DIR` or another
cache setting points into `DIR`. The SBOM and the scan do not cover such an entry. Another user who
can write to `DIR` can sometimes place a file of yours there, by a hard link or a rename, and it gets
the same warning. It changes nothing in the tree that the pack staged.

The pack knows an entry of another user by its owner. A network file system can show one owner for
several users, such as NFS with `all_squash` or `root_squash`, or CIFS and 9p with `uid=`. An entry of
such a user gets the warning.

The pack does not notice a change to the content of a file that it copied, or a change after it
looked. It can also miss an entry that your own user, or one that the file system shows as you,
replaced within about 10 ms, or on a file system that gives no birth time (the time at which a file
was made). When it [stages in `DIR` itself](#output-staged-in-place), it makes none of these checks.

</details>

<details markdown="1" id="setuid-file-in-a-no-build-rootfs">
<summary markdown="block">

#### A setuid, setgid or sticky file in a `--no-build` rootfs

</summary>

Through 2.7.1, `pack --no-build --output DIR` gave each staged file the full mode of its source. A
setuid program then became a setuid program that belongs to the user who packs, whoever owned the
source. Now the staged file gets only the read, write and execute bits. The pack prints a warning for
each file whose setuid, setgid or sticky bit it cleared, and the exit code is the same. This applies
to every file that `pack` copies: the program, the loader, the libraries, and the files of flags such
as `--add-file`. A failed pack that leaves a partial tree clears the bits too. The mode of the `--tmp`
directory is still `1777`.

An image never had these bits, because the image layer sets its own modes, so no image changes. A
pack run as root loses the bit too, and `diff` shows another mode for such a file between a tree kept
from 2.7.1 and a new one. If a program in a deployed tree needs a setuid or setgid bit, set its owner
and then its mode there, such as with `chown root:root` and `chmod u+s`.

</details>

### A registry login

These cases are about where `--push`, `index` and `verify` send a login from the Docker config. A
realm is the token server that a registry names for logins. The last case is about what the registry
answers to a push with `--sign`.

<details markdown="1">
<summary markdown="block">

#### An identity token sent to an `http` realm, or across a redirect

</summary>

A Docker config can hold a login as an identity token, a refresh token that `--push`, `index`
and `verify` exchange for an access token at the realm that the registry names. Through 2.0.2, the
exchange posted the refresh token to that realm over plain `http` too, and followed a redirect
from it with the token in the body. A registry, or anyone on the network path, could then read
the refresh token.

Now the realm must be `https`, and a redirect from it is refused, not followed. Either one makes
`--push`, `index` or `verify` fail with exit `1`. The one exception is an `http` realm on a loopback
address, for a registry at `localhost`, `127.0.0.1` or `::1`, which scratchsmith already reaches over
`http`. Hosted registries such as Docker Hub and GHCR name an `https` realm, and a local test registry
keeps working. A private registry whose token service has only `http`, or redirects, worked before and
is refused now. The error names the realm that the registry sent. Configure the token service to
advertise an `https` realm that answers with no redirect.

</details>

<details markdown="1">
<summary markdown="block">

#### A registry password sent to an `http` realm, or across a redirect

</summary>

A Docker config can hold a login as a username and password. At a registry that asks for a
token, as Docker Hub and GHCR do, `--push`, `index` and `verify` trade that login for a token at
the realm the registry names. Through 2.5.0, that trade sent the password to the realm over
plain `http` too, and followed a redirect from it. A registry, or anyone on the network path,
could then read the password.

Now the trade follows the
[identity-token rules](#an-identity-token-sent-to-an-http-realm-or-across-a-redirect): the realm must be `https`, or
`http` on a loopback address for a local registry, and a redirect from it is refused, not followed.
Either one fails the command with exit `1`. A registry that asks for Basic auth and not for a token
still gets the login directly. The identity-token case also says which
registries this refuses and what to do. For a local test registry, use `127.0.0.1`.

Through 2.6.0, scratchsmith missed a Bearer challenge that shared one header line with a Basic
one, such as `Basic realm="x", Bearer realm="http://..."`. It then passed the password to the
registry client, which sent it to that Bearer realm with no check. Now that realm is checked by
the same rules. An `http` realm there, or a redirect from it, fails the command with exit `1`.

Through 2.7.0, if the first answer of the registry's `/v2/` address named no Bearer challenge,
scratchsmith passed the password to the registry client. That client asked `/v2/` again, followed
redirects, and sent the password to the realm of a Bearer challenge there with no check. Now
scratchsmith follows the redirects itself, without the login, and
[asks again after a failed try](usage.md#logins-and-token-servers). If that leads to a Bearer
challenge, these fail the command with exit `1`:

- No realm, or a realm that is not a URL.
- A realm that is not `https`, other than an `http` one on a loopback address for a local registry.
- A redirect from the realm.
- A redirect of `/v2/` through an `http` address, other than a loopback one for a local registry, even
  if the realm is `https`: anyone on the network path could change the realm. 2.7.0 accepted this. Make
  the registry, or the proxy before it, redirect to `https`.

A later change of the registry's answer sends the password to no other address.

</details>

<details markdown="1">
<summary markdown="block">

#### A registry login challenge with a hidden or repeated realm

</summary>

With a login from the Docker config, at a registry that asks for a token, `--push`, `index` and
`verify` read the realm from the registry's Bearer challenges. The two versions read it in
different ways:

- Through 2.6.2, they took the first Bearer challenge that held the text `realm="` with a quote
  after it, and read from the first such text up to the next quote, with any backslash kept.
- Now they take the first Bearer challenge that has a `realm` parameter by RFC 7235. They match the
  key in any case, allow spaces around `=`, read an unquoted value, undo backslash escapes, and use
  the last value of a repeated key, as oci-client does. An unquoted value cannot hold `/` or `:`,
  so a realm URL still needs quotes. In a challenge that is not well-formed, they skip a parameter
  that does not parse. The skip runs from the start of that parameter to the next comma, space or
  tab outside quotes. They read the others, also one that no comma separates from the one before
  it.

When the two reads differ, the login now uses another realm, finds one where 2.6.2 found none, or
finds none. The realm check of the two cases above still applies: a realm that is `https`, or
`http` on a loopback address for a local registry, gets the login. So `Bearer realm="https://a",
realm="https://b"` now sends the login to `https://b`, where 2.6.2 sent it to `https://a`. If the
login finds no realm, or the realm is not a URL or fails that check, the command fails with exit
`1`. For example:

- `Bearer a=b/realm="https://r"`, `Bearer xrealm="https://r"` and `Bearer error="x
  realm="https://r""` have no `realm` parameter. The error says that the challenge has no realm.
- `Bearer xrealm="https://a", realm="http://b"` and `Bearer realm="https://a", REALM="http://b"`
  now give `http://b`, which fails, where 2.6.2 used `https://a`. The same holds for the first
  example when its `realm` parameter is in a later Bearer challenge. It holds for both examples
  when the last parameter is written `realm = "http://b"`.
- `Bearer realm="https://a\ b"` now gives `https://a b`, which is not a URL.

Two readers that find different realms in one challenge can send one login to two places, so
scratchsmith now reads a well-formed challenge as the registry client oci-client does. RFC 7235 allows
each parameter once in a challenge. So a challenge with a repeated `realm` is not well-formed, and RFC
7235 does not say which value a client uses. A client that reads a well-formed challenge by RFC 7235
finds the realm that scratchsmith now uses, and a text search can find another. So where the challenge
is well-formed, the new realm read fails the login only if such a client finds no realm, or finds one
that fails the realm check or is not a URL. 2.6.2 leaked nothing, because it checked the realm it used.
If the login fails at your own registry, configure it to send one well-formed Bearer challenge with one
`realm`.

</details>

<details markdown="1" id="login-after-a-second-redirect">
<summary markdown="block">

#### A login at an address behind a second redirect

</summary>

A registry can redirect a request of `--push`, `index` or `verify` to another address, such as a blob
store. Through 2.7.2, the login (the Basic login, or the token that scratchsmith got for a login) did
not go along with that redirect. But if that address redirected the request once more to itself, the
second request there had the login.

Now the first redirect to another scheme, host or port drops the login for the rest of that request,
and no later redirect brings it back, also not one that leads back to the registry. Redirects that
stay at the scheme, host and port of the registry keep it, and signed addresses of a blob store need
no login, so hosted registries work as before.

Two rare setups worked only with the old behavior. In the first, a registry name redirects to the real
registry at another address, which redirects once more, for example to add a `/`, and then asks for the
same login. In the second, the other address leads back to the registry, and the registry redirects once
more. The command now fails there with exit `1` and a `401` or `403`. For the first, name the real
registry in the image reference, and store the login for it with `docker login`. For the second,
configure the registry not to redirect to the other address.

</details>

<details markdown="1" id="sign-with-another-digest-in-the-header">
<summary markdown="block">

#### `--sign` when the registry's header names another digest

</summary>

A registry can name the digest of a pushed manifest in two headers of its answer: `Location` and
`Docker-Content-Digest`. `pack --push --sign` and `index --sign` refuse to sign if the registry names
another digest than the manifest that scratchsmith sent. Through 2.7.2, they read only the `Location`.
If just the `Docker-Content-Digest` header named another `sha256:` digest, they signed the digest that
scratchsmith sent and exited `0`.

Now they check that header too, and exit `1`. The image or index is pushed by then, but not signed. The
error names both digests. Without `--sign`, the push still exits `0`, with a warning that names both.

Only a broken or hostile registry, or a proxy before it that changes the manifest or the header, sends
another digest there. Correct the registry or the proxy, and push again.

</details>

### The checks of `verify`

These cases are about what `verify` accepts as a signature by the signer that you name.

<details markdown="1">
<summary markdown="block">

#### An image with an attestation and no signature

</summary>

`verify` checks the signature on an image with `cosign verify`. cosign 3 up to 3.1.5 also counts an
attestation there, such as an SBOM, so it reports success for an image that has an attestation by the
signer and no signature. Through 2.7.2, `verify` then exited `0` and reported a signature.

Now `verify` reads what cosign found and needs at least one image signature. Without one, or when it
cannot read cosign's output, it exits `1`. cosign 3.1.6 and later refuse such an image themselves. If
`verify` now fails for your image, sign its digest with `cosign sign`.

With cosign 3.0.x to 3.1.5, `verify` can also refuse a signed image, in two rare cases:

- The signature has the older form, as cosign 2 makes it, and the same signer added an attestation in
  the cosign 3 form, such as build provenance. cosign 3 then reads only the attestation, and 3.1.6 and
  later refuse the image too. Sign the digest again with cosign 3.
- cosign cannot convert one of the signer's attestations, and then names no type for anything it
  found. The error says so. Use cosign 3.1.6 or later.

</details>

<details markdown="1">
<summary markdown="block">

#### An identity pattern with an alternative that is not anchored

</summary>

A pattern for `--certificate-identity-regexp` must start with `^`, because cosign matches it
anywhere in the signer identity. But in `^a|b` the `^` belongs to the first alternative only. Through
2.7.2, `verify` passed the pattern to cosign as it was, so an identity with `b` anywhere in it passed
too, and `verify` exited `0`.

Now `verify` gives cosign the pattern as `^(?:^a|b)`, so each alternative matches only from the start
of the identity, for the signature and for the `--sbom` attestation. If no alternative does, `verify`
exits `1`. The report still shows the pattern that you gave. These patterns match as before:

- a pattern with no `|` outside a group, such as `^https://github\.com/you/app/` or `^(a|b)`
- one whose alternatives all start with `^`, such as `^a|^b`

The rare exception is a pattern that repeats its `^`, such as `^*b`, which had no anchor either. The
end stays open, as before. To close it, give each alternative its own `$`, or write `^(a|b)$`.

If you want an alternative to match further in, say so in the pattern. For example, write
`^https://github\.com/you/|^.*@example\.com$` in place of
`^https://github\.com/you/|@example\.com$`.

</details>

### The archive that `unpack` reads

These cases are about the archive itself: the image that its `index.json` and `manifest.json`
name, its JSON files, its tar headers, its first bytes, its size, and a change to it while `unpack`
runs.

<details markdown="1">
<summary markdown="block">

#### An OCI archive with a PAX global header after an extension header

</summary>

This is [the same case as in a layer](#a-pax-global-header-between-an-extension-header-and-its-entry),
among the entries of the archive itself. Through 2.6.5, `unpack` accepted such an archive, as
`docker load` does. Now it refuses the archive with the same error, and exits `1` before it
writes any file.

</details>

<details markdown="1">
<summary markdown="block">

#### An OCI archive with two `index.json` files, or a name image tools read another way

</summary>

An OCI archive holds one `index.json`, which names the image. A tar file can still hold two
entries with that name, or `index.json` and `./index.json`. Through 2.0.2, `unpack` kept the
last one and said nothing. Another tool that keeps the first would show a different image from
the same archive.

Now `unpack` refuses the archive and exits `1`. The error names the second entry as it is
stored. It refuses before it reads that entry. No OCI layout writer puts two `index.json`
files in one archive, so no working image has one.

Through 2.5.0, the check missed other names for the same file. A tool that extracts the archive
writes `/index.json`, `a/../index.json` and `index.json` to one place, so the last one names the
image there. `unpack` now reads each name as such a tool cleans it, so any two of them refuse the
archive, and so do two `manifest.json` files. It also refuses these entries:

- a name that climbs above the archive's root, which those tools refuse too
- a link, a directory or a sparse entry at `index.json`, `manifest.json` or a blob's name
- a link or file at `blobs/` or `blobs/sha256/`

A tool that follows one of the last two reads other bytes than the entry `unpack` verified. No
OCI layout writer stores any of these. But `tar --sparse` over a layout directory can store a sparse
entry for a blob. Write that archive again without `--sparse`.

Through 2.7.0, `unpack` skipped an entry beneath a link, such as `d/manifest.json` after a symlink
`d` to `.`. With the classic image store, `docker load` extracts the whole archive before it reads
`manifest.json`. It follows the link, so it could load another image than `unpack` showed. Now
`unpack` refuses an entry beneath a name that an earlier entry stores as a symlink or a hard link,
and exits `1` before it writes any file. An entry that replaces the link first, such as a directory
`d/`, ends that. A link with nothing beneath it still passes. No Docker version that we checked
(20.10, 25, 28 and 29) saves an entry beneath a link. `unpack` also refuses an archive whose links
take more than 64 MiB of memory, counted as the length of each name and 80 bytes more. No image
archive that we know of comes near that.

Through 2.7.0, `unpack` also ignored a `repositories` file in an archive with no `manifest.json`. For
such an archive, `docker load` of Docker 28 and older, with the classic image store, reads the image
format from before Docker 1.10 and ignores `index.json`. So it could load another image than `unpack`
showed. Now `unpack` refuses the archive and exits `1` before it writes any file. Without the
`repositories` file that load ends with an error, though it can leave an image without a tag in the
store. So an archive with neither file still unpacks. The OCI archives that we checked, from skopeo,
buildah, podman and BuildKit, have neither. `docker save` of Docker 25, 28 and 29 writes
`manifest.json` too.

</details>

<details markdown="1">
<summary markdown="block">

#### An OCI archive whose tar headers `docker load` reads another way

</summary>

`docker load` reads the archive with Go's tar library, which can give an entry another name than
`unpack` did. Through 2.7.0, an archive could hide a second `index.json` in that way: `unpack`
showed one image and exited `0`, and `docker load` loaded another.

Now `unpack` gives each entry of the archive the name that Go reads. It reads the PAX records of the
outer archive by their length, so an OCI archive from `tar --format=pax --xattrs` still unpacks when
the value of an attribute holds a newline. The exception is a value with a line that is itself a
whole `path`, `linkpath` or `size` record: `unpack` can still refuse that, as it did before. These
archives now exit `1` before `unpack` writes any file:

- One where Go reads a second `index.json` or `manifest.json`, or another entry that `unpack`
  refuses by its name. Go cuts a GNU long name at its first zero byte. It takes a PAX `path` that
  follows an empty line in another record's value, and takes no `path` from inside a value. It
  names a PAX sparse entry by its `GNU.sparse.name`.
- One with a PAX sparse entry at `index.json`, `manifest.json` or a blob's name, even if nothing
  uses that blob. `unpack` read it as a plain file, but Go puts zeros in its holes, so the two can
  read other bytes. A GNU sparse entry there was refused already.
- One with PAX sparse records on the `blobs/` or `blobs/sha256/` directory entry, on which
  `docker load` fails.
- One with an entry whose data ends at another place to Go, so that the two read different entries
  after it. The causes are a `size` record that only one of them reads, and an `isextended` byte of
  a GNU sparse entry that is neither `0` nor `1`.
- One with an entry that is not a directory, but whose name ends in `/` to Go only. Under the legacy
  empty type, Go makes it a directory and reads any data as further entries.
- One with a PAX header, other than a global one, that Go cannot split into records. `docker load`
  fails on it too.

No OCI layout writer that we know of stores any of these. The valid exceptions come from `tar` over a
layout directory: a sparse entry from `--sparse`, and an attribute value from `--xattrs` as above. Write
that archive again without the option.

</details>

<details markdown="1">
<summary markdown="block">

#### An archive whose first bytes are compressed data

</summary>

`docker load` decompresses an archive whose first bytes are gzip, zstd, bzip2 or xz data. Through
2.7.1, `unpack` read every archive as a plain tar. So a tar that starts with such bytes could show
`unpack` one image and `docker load` another.

Now `unpack` refuses an archive that starts with those bytes, from a file or a pipe, and exits `1`
before it writes any file. The first bytes of a plain archive are the name of its first entry, and
no image tool that we know of writes a name like that, so no working image depends on the old
reading. `unpack` never read a compressed archive, and still does not. Decompress it first, such as
with `gunzip app.oci.tar.gz`.

</details>

<details markdown="1">
<summary markdown="block">

#### An OCI archive whose `manifest.json` names another image

</summary>

`docker save` writes a Docker `manifest.json` beside the OCI layout, and `docker load` can read it
in place of `index.json`. Through 2.5.0, `unpack` read only `index.json`, so an archive whose
`manifest.json` named another image showed `unpack` one image and loaded another.

Now `unpack` refuses an archive whose `manifest.json` lists any of these, and exits `1`:

- an image that `index.json` does not list
- a second image for the same platform as the applied image
- a path that is not one of the archive's blobs

The platform comes from each image's config, which `docker load` reads. For the applied image, the
platform in `index.json` counts too since 2.7.2. The names are read as Docker reads them, so `x86_64` is
`amd64`. A host runs every variant of its arch up to its own, 386 images on amd64 and arm images on
arm64, so those count as one platform. A multi-platform archive whose `manifest.json` lists only some of
its images still unpacks. `docker save` writes both files from one image list, so `unpack` accepts the
`manifest.json` of an archive that `docker save` wrote from one image. It refuses a valid archive that
`docker save` wrote from two images for one platform. Save each image to its own archive.

Through 2.7.1, the config of the applied image could name another platform than `index.json`, or none,
and `manifest.json` a second image for the platform in `index.json`. `docker load` loaded that one.
Now `unpack` refuses that too. Without such a second image, the applied image still unpacks.

Through 2.7.1, `index.json` could also give one name to two images. `docker load` with the containerd
image store keeps only the last one. Now `unpack` refuses that too. The name is the
`io.containerd.image.name` annotation, or else `org.opencontainers.image.ref.name`. The writers that we
checked (`docker save` of Docker 29, BuildKit, skopeo and buildah) give each name to one image only. If
another tool gave one name to two images, give each its own name. One image listed twice under a name
still unpacks.

</details>

<details markdown="1">
<summary markdown="block">

#### An OCI archive with two images for one platform under two names

</summary>

Docker reads `x86_64` as `amd64`, `aarch64` as `arm64`, and other arch and OS aliases the same
way. Through 2.6.0, `unpack --platform` compared the names as written. So an archive with an
`amd64` image and an `x86_64` image gave `unpack` one image for `linux/amd64`, and Docker
two.

Now `unpack` reads the aliases as Docker does. It refuses such an archive for that platform and exits
`1`. The error names the images' digests. A build tool writes one image per platform, but an archive of
several images can hold two that Docker reads as one platform. Save the one that you want to its own
archive.

The same holds for variants and the OS. Through 2.6.0, `unpack --platform` compared variants
as written, filled in only the `arm64/v8` default, and found no image with no OS. Now it exits
`1` on an archive with two images that Docker reads as one platform, where 2.6.0 unpacked one
of them silently. Docker's reading follows the alias rules in
[Usage](usage.md#platform-names-aliases-variants-and-the-errors).
The rules cover the variant defaults `amd64/v1`, `arm64/v8` and `arm/v7`. They also cover
numeric variants, variant case, `armhf` and `armel`, and no OS as `linux`. For example,
`unpack` refuses these archives:

- a plain `arm` image beside an `arm/v7` image, for `--platform linux/arm/v7`
- an `amd64` image beside an `amd64/v1` image, for `--platform linux/amd64/v1`
- an image with no OS beside a `linux` image of the same arch

The flag reads the same way. `--platform linux/armhf/v6` now reads as `arm/v7`, so it also
matches `arm/v7` images. Through 2.6.0 it matched only an image labeled `armhf/v6`. In the same
way, `--platform linux/armel/v7` now reads as `arm/v6`.

An image that `unpack` now reads by its alias can also make a `--platform` with no variant
match two images. An example is an `armhf` image beside an `arm/v6` image, for
`--platform linux/arm`. Give the variant, such as `linux/arm/v7`, to pick one.

</details>

<details markdown="1">
<summary markdown="block">

#### Image JSON with a key in another case, or a key given twice

</summary>

Docker, containerd and skopeo read `index.json`, manifests and image configs with Go's JSON
library, which matches a key in any case. Through 2.5.0, `unpack` matched keys exactly, so a
manifest with both `layers` and `Layers` named one list of layers to `unpack` and another to a
runtime.

Now `unpack` refuses, and exits `1`, an index, manifest, descriptor, platform, image config or
`manifest.json` item that gives a key it reads in another case, or any key twice. Other objects,
such as labels and annotations, may hold any keys. Image tools write each key once, in its spec
case. Docker still runs an image from a tool that does not, and `unpack` has no way around the refusal.
If you build the image, write each key once, in its spec case.

Through 2.7.1, `unpack` did not read the `annotations` key of a descriptor, so it accepted that key in
another case. Now it refuses that too.

</details>

<details markdown="1">
<summary markdown="block">

#### An archive entry or a piped archive with no size limit

</summary>

Through 2.6.1, `unpack` held every blob of an image archive in memory. Through 1.7.2, a large
or sparse archive file let one entry fill memory, and an archive read from a pipe had no total
limit.

Now `unpack` refuses an entry larger than 2 GiB plus 2 MiB, and a pipe that yields more than
16 GiB in all, and exits `1`. A gzip layer that decompresses past 2 GiB was already refused, so
an uncompressed layer over 2 GiB is now refused too. An archive file on disk keeps its own size
as the total limit, so write a larger archive to a file and not to a pipe.

There is no way around the limit for one entry. `unpack` cannot read a layer over 2 GiB of either type,
and gzipping the layer does not help, because a gzip layer stops at the same limit.

Through 2.5.0, a GNU long name or long link, a PAX header, or a GNU sparse entry's chain of
extension blocks in the archive was read whole into memory before either limit counted it, and
headers and skipped entries did not count toward a pipe's 16 GiB. Now `unpack` refuses one of
those over 1 MiB, and counts every byte of its first read of the archive. An OCI layout's names
are a few hundred bytes, so no image archive holds one near the limit.

Through 2.7.0, the 1 MiB limit did not apply inside a layer. So an archive of 1 MiB, with one long
name of 1 GiB in a gzip layer, took 2 GiB of memory. Now `unpack` holds the layers to the same
limit, and refuses such a layer with exit `1` before it writes or deletes any file for that layer.
Linux opens no path over 4096 bytes, and Go's tar library, with which Docker extracts a layer, has
refused a name or PAX header over 1 MiB since Go 1.19.2, so no working image needs more.

</details>

<details markdown="1">
<summary markdown="block">

#### An image index, manifest or config over 4 MiB

</summary>

Through 2.6.2, `unpack` read `index.json`, `manifest.json` and each image index, manifest and
config blob whole into memory, up to the entry limit of 2 GiB plus 2 MiB. So an archive could
pad one of these files, or name a large layer as its manifest, and make `unpack` hold it all in
memory.

Now `unpack` refuses any of these over 4 MiB, and exits `1`. It stops reading the file at the limit, and
checks a blob's size before it reads the blob. The error names the file or the blob's digest, and the
limit. The `distribution` registry refuses a manifest or index over 4 MiB. An image config is far
smaller, but Docker runs an image with a larger one, such as one with very large labels. `unpack` has no
way around that refusal. An `index.json` or `manifest.json` takes a few hundred bytes for each image, so
it needs thousands of images in one archive to reach the limit. Save fewer images to one archive.

</details>

<details markdown="1">
<summary markdown="block">

#### An archive file that changes while `unpack` runs

</summary>

In 2.6.2, when `unpack` first read and verified a blob of an archive file, it copied the blob to a
temporary file and used that copy. Now, when it uses a blob, it reads it from the archive file
again and checks its digest again. If the blob changed, or the archive file now ends before the
blob does, `unpack` refuses it and exits `1`. It refuses a layer before it applies any of it, and
the layers before it are already applied. Only another writer that changes the archive while
`unpack` runs can cause this, so no working unpack depends on it. An archive from a pipe is read
once, as before.

</details>

### The layers that `unpack` applies

These cases are about the layers of the image: their compression, their digests in the image config,
their tar entries, their whiteouts (entries that delete a file from the layers below), and how much
they hold.

<details markdown="1">
<summary markdown="block">

#### A layer whose bytes are compressed another way than its media type says

</summary>

Docker and containerd pick a layer's decompression from its first bytes, not its media type.
Through 2.5.0, `unpack` went by the media type alone, so a blob that reads both as a tar and as
gzip, zstd, bzip2 or xz data showed `unpack` one tree and a runtime another.

Now `unpack` refuses, and exits `1`, a layer whose first bytes are a compression format that its
media type does not name. Docker would also misread a tar that starts with those bytes, so no
working image depends on the old reading.

</details>

<details markdown="1">
<summary markdown="block">

#### A layer that the image config does not name

</summary>

An image config lists the diff ID of each layer in `rootfs.diff_ids`. That is the digest of the layer
once decompressed. Docker does not read a layer from the archive when it already stores one with that
diff ID on the same lower layers. Through 2.7.1, `unpack` did not read this list, so it could show
another layer than the one that Docker runs.

Now `unpack` compares each layer with the list, and exits `1` for these:

- a layer whose diff ID differs from the one in the list. `unpack` refuses it before it applies any
  of it, and the layers before it are already applied
- a list that is not empty and has another length than the list of layers in the manifest
- a `diff_ids` that is not a list of strings
- a manifest that names no config, or a config that is not in the archive
- a config that starts with `{`, after any whitespace, and is not valid JSON
- `rootfs` or `diff_ids` in another case, or given twice

`unpack` now reads the config of every image that it applies, so the 4 MiB limit and the check of the
JSON keys apply to it without `--platform` too. If the list is wrong, or the config is missing or is not
valid JSON, Docker cannot run the image on a host that does not store the layer. So no image that runs
there depends on the old reading in these cases. Docker does run an image with a key in another case or
given twice, or with a larger config. But image tools write each key once, in its spec case, and such a
config is far below 4 MiB.

If the list is missing or empty and the image has layers, `unpack` still exits `0`, with a warning. An
OCI artifact that is not a container image, such as a Helm chart, has a config without the list. Docker
runs no image without the list. podman refuses an artifact such as a Helm chart, and runs an image
without the list with the layers of the archive. `unpack` gives the same warning for a config whose
first character, after any whitespace, is not `{`, such as plain text.

It still exits `1`, as before, if it cannot read the platform from such a config when it needs it. That
is with `--platform` when the index gives no platform. Beside a `manifest.json`, it exits `1` if the
config is not valid JSON.

</details>

<details markdown="1">
<summary markdown="block">

#### A gzip layer of more than one member

</summary>

A gzip layer can hold several gzip members, one after another, as `cat a.gz b.gz` writes.
Docker reads every member. Through 2.0.0, `unpack` read only the first, so a second member
could carry files that the image installs and the audit never showed.

Now `unpack` reads every member. Bytes after the last member that do not start another member
make `unpack` fail with exit `1`. Docker refuses those bytes too, so no working image has them.

</details>

<details markdown="1">
<summary markdown="block">

#### A layer with data after its end, or cut short

</summary>

A layer's tar ends with a block of zeros. Through 2.0.0, `unpack` stopped there and ignored what
followed. A reader that skips zero blocks would find entries hidden after it. `unpack` also
deleted a lower layer's files for a layer's whiteouts before it found that the layer was cut
short.

Now `unpack` refuses a layer with any byte other than zero after that block, and exits `1`. Zeros there
are only padding, and still pass. `cat a.tar b.tar` writes such data with no harm meant, and Go's tar
library, with which Docker reads a layer, stops before it. Join the two with `tar -A` instead. A layer
cut short inside an entry fails before `unpack` writes or deletes any file for that layer. The layers
before it are already applied.

</details>

<details markdown="1">
<summary markdown="block">

#### A sparse entry in a layer

</summary>

A sparse tar entry stores only part of a file, and the reader fills the holes with zeros. A
few header bytes can then claim a file of any size, and fill the disk. Through 2.0.0, `unpack`
wrote such an entry from a layer. It already refused a GNU one at `index.json` in the outer archive.

Now `unpack` refuses a sparse entry in a layer, in GNU or PAX form, and exits `1`. It refuses
the layer before it writes any file from it. Docker and BuildKit write layers with Go's tar
library, which cannot write a sparse entry. Another tool can use a tar from `tar --sparse` as a layer,
and Docker reads that. Write the tar again without `--sparse`.

</details>

<details markdown="1">
<summary markdown="block">

#### A malformed, repeated or empty PAX record in a layer

</summary>

A PAX record is a line in a tar header that holds extra details for the next entry, such as a
long name. Through 2.0.0, `unpack` skipped a record that it could not parse, and wrote the
entry anyway.

Now `unpack` refuses a layer with a malformed PAX record, and exits `1`. It refuses the layer
before it writes any file from it, and the error names the entry. Docker's tar reader refuses
such a record too, so no working image has one.

Through 2.5.0, `unpack` also read some well-formed records differently from Docker:

- It took the first of a repeated `path`, `linkpath` or `size`, where Docker takes the last.
- It used an empty `path` or `linkpath`, where Docker keeps the name in the tar header. An empty
  GNU long name or long link worked the same way, and before an entry named `.` it left that file
  out, as the image root.
- It ignored a `size` that is not a number, which Docker refuses.

The file then landed under another name or held other bytes than in the running container. Now `unpack`
refuses each of these, and a `size` that differs from a non-zero size in the tar header. Go's tar
writer, which Docker and BuildKit use, writes each record once and never empty. Docker still reads a
layer from another tool that repeats a record or leaves one empty. Build such a layer again with another
tool.

</details>

<details markdown="1">
<summary markdown="block">

#### A layer entry that a container runtime reads another way

</summary>

Docker and containerd read layers with Go's tar library. Through 2.5.0, `unpack` read some
entries another way, so the tree it wrote was not the image that runs:

- A directory, link, device or FIFO entry with a size. `unpack` skipped that many bytes as the
  entry's data. Go ignores the size and reads those bytes as further entries, which a runtime
  extracts and `unpack` never saw.
- A file entry whose name ends in `/`. `unpack` made an empty directory. Go writes the file, or,
  under the legacy empty type, makes a directory and reads any data as further entries.
- A header that is neither ustar nor GNU, such as an old v7 header. `unpack` extracted a long-name
  or PAX extension header as a file of its own.
- A PAX global header, which describes no file. `unpack` deleted the path it named.
- A name prefix that Go reads another way. Go reads 131 bytes of prefix from a star header, and
  the ustar prefix of an old GNU header whose access or change time does not parse, which Go
  before 1.8 wrote. `unpack` read 155 bytes and no prefix, so the file landed elsewhere.
- A mode with a leading NUL or in base-256 form, a negative one included. Go reads it, so a
  setuid bit takes effect in the container, but `unpack` could not read it and did not report the
  bit. A blank directory mode, which Go reads as 0, ended the layer midway.

Now `unpack` refuses a layer with any of these but the PAX global header, and exits `1` before
it writes or deletes any file for that layer. It skips a PAX global header, except
[one whose name a runtime acts on](#a-pax-global-header-whose-name-a-runtime-acts-on) or one
[between an extension header and its entry](#a-pax-global-header-between-an-extension-header-and-its-entry).
The same checks, but not that of the global header's name, apply to the entries of the OCI archive
itself. Docker's and BuildKit's tar writers emit none of the entries that this list refuses. A layer
from another tool can hold one and still run in Docker, such as a tar from `tar --format=v7`. `unpack`
refuses each old v7 header, also one that both read alike. Write the tar again in the GNU or PAX
format. A prefix or mode that both readers agree on, such as a GNU header whose times
parse, or a blank mode on an entry that is not a directory, still unpacks.

Through 2.7.0, `unpack` also kept a zero byte inside a GNU long name, where Go ends the name. So it
skipped an entry such as `usr/bin/evil`, a zero byte and `/.wh.` as a whiteout, and exited `0`,
where a runtime extracts `usr/bin/evil`. Now `unpack` refuses a layer with a zero byte in the name
of an entry or in the target of a link, and exits `1` before it writes or deletes any file for that
layer. The zero byte that ends a long name does not count. Go's tar library refuses such a name in a
PAX record, and its writer does not write one, so no working image has one.

</details>

<details markdown="1">
<summary markdown="block">

#### A PAX global header between an extension header and its entry

</summary>

An extension header (a PAX header, a GNU long name or a GNU long link) describes the entry after
it. Tar readers disagree when a PAX global header stands between the two. Docker drops the
extension header, but GNU tar and Python's `tarfile` apply it to the entry. So one layer can show
Docker one file name and show another name to a check that uses such a reader. Through 2.6.5,
`unpack` read it as Docker does and exited `0`.

Now `unpack` refuses the layer and exits `1` before it writes or deletes any file for that layer.
The error comes from the tar library:
`pax global extensions entry found between an extension entry and the member it describes`.
Docker still accepts such an image, and `unpack` has no way around the refusal. We found no tool that
writes one: we looked at archives from Docker, BuildKit, skopeo, Podman, GNU tar, Git, Go and Python.

</details>

<details markdown="1">
<summary markdown="block">

#### A PAX global header whose name a runtime acts on

</summary>

containerd, and so Docker with the containerd image store, acts on the name of a PAX global header,
or on its own `path` record. It makes the directory above, honors a whiteout marker, and deletes a
file of that name. Docker's classic image store does the same, except with native overlay storage.
From 2.6.0 through 2.7.1, `unpack` did not check the name, so its tree could hold files that the
container lacks.

Now `unpack` exits `1` if the name is a whiteout marker or the image root, has a `..` part, is in
use in the image, or cannot be looked up there. It does the same if the name lies in a directory:

- that cannot be looked up in the layers below
- that a whiteout of this layer covers and that has no entry of its own
- that is a symlink in a layer below, or a file there that this layer does not replace with a
  directory
- that this layer adds as a file or link
- that is absent and is the name of another such header

A header before every entry and whiteout of its layer is not compared with the files, directories and
links that the same layer adds, because a runtime acts on it before it writes any of them. It is still
compared with the layers below, the whiteouts of its layer and the other headers.

It also refuses a malformed header or one over 1 MiB, as Go does. Only a name in use through a link
of the same layer is found after the layer's first writes.

If the directory is only absent, `unpack` still exits `0`. It prints a warning that names the header
and the directory, because some container runtimes make that directory and `unpack` does not. It
prints none if the final tree has the directory, or something else in its place.

`git archive` writes its header first, with the name `pax_global_header`. It passes unless a layer below
has a file, directory or link of that name. Then archive the tree, as in `git archive 'HEAD^{tree}'`,
which writes no such header. GNU tar with `--pax-option=KEY=VALUE` writes its header
first too, and names it `$TMPDIR/GlobalHead.1`, in `/tmp` by default. So a layer from such a tar gets
that warning if the image has no `/tmp`. It is refused if a layer below has a file of that name, or has
`/tmp` as a symlink. Add `globexthdr.name=pax_global_header` to the options to avoid all three.

</details>

<details markdown="1">
<summary markdown="block">

#### A hard link that differs from its AUFS file

</summary>

Docker's old AUFS storage kept files with hard links in `.wh..wh.plnk` at the root of a layer. The
classic image store, except with native overlay storage, finds such a file by the last part of its
name and makes each hard link to it a separate file with its content, mode and owner. Through 2.7.1,
`unpack` used the mode and owner of the last link, so it could report a program as plain that is
setuid in the container.

Now `unpack` refuses a hard link to such a file, and exits `1`, if the link gives another mode or owner,
or leads to the file by another name, or if another entry took the file's place or the last part of its
name. AUFS stored the links as one file, so the entries of a layer that it wrote agree, and it still
unpacks. We know of no other tool that writes these links. The layer's whiteouts and earlier entries are
already applied when `unpack` exits.

</details>

<details markdown="1">
<summary markdown="block">

#### A character device with the number 0:0

</summary>

Overlay storage marks a deleted file with a character device 0:0, so Docker hides the lower file at the
path of such an entry. Through 2.7.1, `unpack` wrote an empty file there and said nothing. Now it exits
`1` before it writes or deletes any file for that layer. It compares the bits that the kernel keeps. No
driver uses 0:0. But a tar of the upper directory of an overlay mount holds such a device for each
deleted file. In a layer, write a `.wh.<name>` marker in its place.

</details>

<details markdown="1">
<summary markdown="block">

#### A whiteout that climbs above the image root

</summary>

A whiteout marker is a layer entry named `.wh.<name>`, which deletes `<name>` from the layers
below. Through 2.0.2, `unpack` skipped a marker whose path had a `..` part, and applied the rest
of the layer. That missed a marker like `etc/../etc/.wh.keep`, which Docker cleans to
`etc/.wh.keep` and honors, so the unpacked tree kept a file that the image deletes.

Now `unpack` cleans the marker's path as Docker does, and deletes what it names. A rooted path
stops at `/`, so `/../etc/.wh.keep` deletes `etc/keep`. A relative path whose `..` climbs
above the root, such as `../.wh.x`, makes `unpack` refuse the layer and exit `1`. It refuses
the layer before it writes or deletes any file for it. Docker refuses that marker too, so no
working image has one.

</details>

<details markdown="1">
<summary markdown="block">

#### A whiteout or entry that runtimes place differently

</summary>

Through 2.5.0, `unpack` also placed some whiteouts and entries where a runtime does not:

- A marker whose name is not UTF-8 was extracted as a file, and the file it names stayed. Now
  `unpack` honors it, as Docker does.
- An opaque marker at the image root (`.wh..wh..opq`) cleared every lower layer, which an overlay
  runtime keeps. An overlay runtime stacks each layer as its own directory.
- A marker and an entry for the same path, or beneath it, in one layer. Runtimes disagree on
  whether the lower files stay.
- A marker beneath a file or symlink that the same layer adds, even when the layer also adds a
  directory at that path, was applied before the layer's own entries existed.
- An entry or marker beneath a symlink from a lower layer, such as Debian's `var/run -> /run`,
  followed the link. A runtime that extracts each layer on its own, as Docker's and containerd's
  overlay storage do, makes a directory over the link instead. That includes an entry that
  reaches the lower link by way of a symlink the same layer adds, such as `y -> var/run` and
  then `y/app.pid`, or a hard link to the lower link.

Now `unpack` refuses a layer with any of the last four, and exits `1` before it writes or
deletes any file for it. Runtimes disagree on each, so no tree is the image that runs.

The one exception to that order is an entry that reaches a lower link through the layer's own
symlink, or through a hard link to the lower link. `unpack` finds that only as it writes the
layer. So the whiteouts and earlier entries of the layer are already applied to the target when
it exits `1`.

Docker and BuildKit record a layer from the paths that changed. Those paths are never beneath a symlink
and never both deleted and present, so no image they build holds one of these cases. A tool that builds
a layer without the layers below can write an entry beneath a lower symlink. Put the file at the target
of the link, such as `run/app.pid` for `var/run/app.pid`. `unpack` has no way around the other cases.

A layer can still write beneath a path that it replaces itself earlier in the layer. Examples are
a directory over the link of a lower layer, or a symlink of its own that leads through no link of
a lower layer. Every runtime places these the same way. A directory that the layer adds over a
lower directory does not count. It merges with the lower one and keeps a link that lies beneath
it.

</details>

<details markdown="1" id="an-image-whose-layers-decompress-past-16-gib-in-all">
<summary markdown="block">

#### An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers

</summary>

Each layer stops at 2 GiB once decompressed, but a manifest can list the same layer many
times. Through 2.0.1, one small gzip layer listed N times decompressed N times, and `unpack`
wrote up to N times 2 GiB to the target.

Now `unpack` refuses an image whose layers hold more than 16 GiB in all once decompressed, and
exits `1`. A layer listed twice counts twice, and an uncompressed layer counts at its own size.
The error names the limit. The layers before the one that crosses it are already applied. A valid
image can be that large, and `unpack` has no way around the limit.

Through 2.5.0, a gzip layer that decompressed to almost nothing counted almost nothing, though
`unpack` read all of it again for each listing. Now each listing counts at least the layer's
stored size, and `unpack` refuses a manifest of more than 500 layers before it writes anything.
Overlay mounts stop near 500 layers, so no runtime runs such an image.

</details>

<details markdown="1">
<summary markdown="block">

#### An image that makes more files, or longer paths, than any image holds

</summary>

Through 2.5.0, the byte limits of `unpack` did not bound how many files and directories it
made, so a small archive could fill the target filesystem's inodes. A symlink also added its
target to the path that `unpack` keeps for each setuid file and restricted directory, so a small
layer could make those records many times its size.

Now `unpack` refuses these, and exits `1`:

- an image whose layers make more than 4,000,000 files, directories and links in all, counting
  the parent directories that each entry's path makes
- an entry path over 64 KiB, before or after its symlinks resolve
- an entry whose path makes more than 1,024 parent directories
- setuid, setgid, restricted directory, device, FIFO and AUFS file paths, hard link names, and the
  names of PAX global headers to warn about, with their directories and 160 bytes for each, over
  64 MiB in all

A layer whose entries alone pass the first limit is refused before it changes anything. `unpack` has no
way around these limits, also for a valid image that goes over one.

Through 2.7.0, the limit of 1,024 counted only the directories that `unpack` had to make, after a
check that copied the path of each directory above an entry. So an archive of 10 KiB with one very
deep path took more than 1 GiB of memory. Now `unpack` also refuses a layer in which the path of an
entry, a whiteout or a PAX global header names more than 1,024 parent directories, even when they
exist already. It exits `1` before it writes or deletes any file for that layer. No image that we
know of nests directories near that deep.

Through 2.7.0, nothing bounded the paths of one layer in all, and `unpack` holds them in memory. So
an archive of 2.3 MiB with 16,000 paths of 64 KiB took more than 1 GiB. Now `unpack` refuses a layer
whose paths, whiteouts and PAX global header names included, take more than 256 MiB in all, in the
same way. A layer of 2.6 million files with paths of 100 bytes stays under that limit.

Through 2.7.1, the limits on paths did not count the names of PAX global headers, and the 64 MiB did
not count device, FIFO and AUFS file paths.

</details>

### A scratchsmith release

<details markdown="1" id="checksums-signed-from-another-branch">
<summary markdown="block">

#### A `checksums.txt` signed from another branch than `main`

</summary>

Through 2.6.5, the GitHub Action and `install.sh` (where cosign is installed) accepted a
`checksums.txt` that the release workflow signed on any branch. Now they refuse one that was not
signed on `main`. Every release so far was signed there, so no working install depends on another
branch.

</details>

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
