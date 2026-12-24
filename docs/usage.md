# Usage

This page shows how to use the `scratchsmith` command line. To install it, see
[Installation](installation.md). [Configuration](configuration.md) lists the keys of
`scratchsmith.toml`, and [GitHub Action](github-action.md) shows the composite action.

The page has these parts:

- [Quick start](#quick-start): pack a binary, run the image, and find the section for a task.
- [Choose where the image goes](#choose-where-the-image-goes): a container engine, a rootfs
  directory, an OCI archive or a registry, and the signature of a pushed image.
- [Configure the image](#configure-the-image): what the image runs, and the files that you add
  to it.
- [Check the image](#check-the-image-sbom-scan-smoke-run-and-gates): the SBOM, the vulnerability
  scan, the smoke run and the gates.
- [Other programs and platforms](#other-programs-and-platforms): a musl binary, a Go module, a
  sysroot, another architecture and a multi-arch image.
- [Inspect and compare](#inspect-and-compare): `graph`, `--verbose`, `diff` and `unpack`.
- [Automate the pack](#automate-the-pack): `--watch`, hooks, CI and the `:toolbox` image.
- [Troubleshooting](#troubleshooting): a pack or a container that fails.
- [Reference](#reference): the `pack` JSON report, the exit codes, the messages, the time limits and the
  registry rules.

Some sections are closed at first. Select the title of a section to open it.

## Quick start

Pack a dynamic binary into a scratch image and run it:

```sh
scratchsmith pack ./app
docker run --rm scratchsmith/app:packed --version   # image is scratchsmith/<name>:packed
```

The image is `scratchsmith/<name>:packed`. `<name>` is the file name in lowercase. Each character
that an image name cannot hold becomes `-`. A run of separators that an image name cannot hold
becomes one `-`, and a separator at the start or the end is dropped. If no letter or digit is
left, `<name>` is `image`.

The image gets the build host's glibc (or, for a musl binary, its musl). A binary can be built
against a newer glibc than the host's. It packs, but then fails to start with an error like
``version `GLIBC_2.38' not found``. A binary can need a newer libstdc++ or libgcc_s in the
same way. For a glibc binary, `pack` reads the `GLIBC_`, `GLIBCXX_`, `CXXABI_` and `GCC_` versions
that the binary, each `--add-binary` file and each library need. `GLIBCXX_` and `CXXABI_` are the
versions of libstdc++, and `GCC_` those of libgcc_s. When the staged library does not define a
version that an object needs, `pack` adds a warning. A version that it needs only weakly does not
count, because the loader starts the program without it. There is one warning for each object and
each of the four kinds, and it names the highest missing version:

- The text report prints it on standard output as `warning: …`.
- `--format json` lists it in `warnings`.
- The pack still succeeds, unless `--smoke` finds that the loader refuses the binary.

Pack on a host whose glibc, libstdc++ and libgcc_s are as new as the ones the binary was built
against.

By default, `pack` loads the image into Docker. To deliver the image to another place, see
[Choose where the image goes](#choose-where-the-image-goes). If the pack or the container fails,
see [Troubleshooting](#troubleshooting).

The table shows where to read for a task:

| Task | Section |
|---|---|
| Load the image with podman or nerdctl (`--runtime`) | [Load the image into a container engine](#load-the-image-into-a-container-engine) |
| Write a rootfs directory or an OCI archive, with no Docker daemon (`--no-build`, `--oci-archive`) | [Stage a rootfs directory and build no image](#stage-a-rootfs-directory-and-build-no-image), [Write an OCI archive](#write-an-oci-archive) |
| Push to a registry and sign the image (`--push`, `--sign`, `--push-untagged`) | [Push to a registry](#push-to-a-registry), [Sign the pushed image](#sign-the-pushed-image), [Push without a tag](#push-without-a-tag) |
| Set the entrypoint, the arguments, the environment or the user | [Image metadata and entrypoint](#image-metadata-and-entrypoint) |
| Add CA certificates, a `/tmp`, a file or a program | [Configure the image](#configure-the-image) |
| Write an SBOM, scan for vulnerabilities, or fail the build on a gate | [Check the image](#check-the-image-sbom-scan-smoke-run-and-gates) |
| Check at pack time that the image starts (`--smoke`) | [Smoke-run the image](#smoke-run-the-image) |
| Pack an arm64 binary on an amd64 host, or the other way round | [Pack for another architecture](#pack-for-another-architecture) |
| Publish the images of two architectures under one tag | [Multi-arch images](#multi-arch-images) |
| Build a Go program from its module and pack it | [Fetch and pack a Go module](#fetch-and-pack-a-go-module) |
| Pack a program from a GitHub release | [Fetch and pack a GitHub release file](#fetch-and-pack-a-github-release-file) |
| Extract an image that you did not build | [Unpack an image](#unpack-an-image) |
| Move the temporary files of a pack to another file system (`$TMPDIR`) | [Temporary directories](#temporary-directories) |
| Pack in GitHub Actions or inside a container | [In CI](#in-ci), [Run `pack` in a container](#run-pack-in-a-container-the-toolbox-image) |

## Choose where the image goes

The sink is where `pack` delivers the image: a container engine, an OCI archive, a registry or a
rootfs directory.

| Sink | Flags | Section |
|---|---|---|
| A container engine, which is the default | None for Docker, or `--runtime` for podman or nerdctl | [Load the image into a container engine](#load-the-image-into-a-container-engine) |
| A rootfs directory, with no image | `--no-build --output` | [Stage a rootfs directory and build no image](#stage-a-rootfs-directory-and-build-no-image) |
| An OCI archive | `--oci-archive` | [Write an OCI archive](#write-an-oci-archive) |
| A registry | `--push`, with `--sign` and `--push-untagged` as options | [Push to a registry](#push-to-a-registry) |

### Load the image into a container engine

The default sink loads into the container engine, which is Docker unless you choose another. To
load with podman or nerdctl instead (and run `--smoke` with it), pass `--runtime`:

```sh
scratchsmith pack --runtime podman ./app
```

`pack` loads the image with the engine's own command, `docker`, `podman` or `nerdctl`, so that
command must already work for your user. If `docker images`, `podman images` or `nerdctl images`
fails, the load fails too, and the error quotes the engine's messages. If the command is not on
`PATH`, the error names the command and says `No such file or directory`.

<details markdown="1">
<summary markdown="block">

#### nerdctl: rootless containerd and the namespace

</summary>

nerdctl talks to containerd. As a user who is not root, it needs rootless containerd, which
nerdctl's `containerd-rootless-setuptool.sh install` sets up. Without that, run the pack as root
with `sudo`. `pack` passes its environment to the engine, so `CONTAINERD_NAMESPACE` chooses the
nerdctl namespace that gets the image:

```sh
sudo env CONTAINERD_NAMESPACE=test "$(command -v scratchsmith)" pack --runtime nerdctl ./app
sudo nerdctl --namespace test images
```

</details>

### Stage a rootfs directory and build no image

Inspect the rootfs without building an image (no Docker daemon needed):

```sh
scratchsmith pack --no-build --output ./rootfs ./app    # or -n -o ./rootfs
```

Give `--output` a new directory or an empty one. Scratchsmith does not empty the directory, so
a directory that holds anything is an error, and nothing is staged. A file is an error
too. A directory that scratchsmith cannot list is an error, because it cannot prove the directory
is empty. Remove the old directory first, or choose another. A pack that fails after it starts
to stage, for example on `--deny`, leaves the partial tree in the directory, so you can see what it
staged. Remove the directory before you run the pack again.

Scratchsmith stages in a [private folder](#temporary-directories) first, and then copies the tree.
syft and grype read it in the private folder. If your syft or grype runs in a container and sees
only some folders, set `TMPDIR` to one of them, or the pack runs twice. Name such a folder by its path,
not by `$PWD`: they [can start in another directory](#the-configuration-of-syft-and-grype).

If something else changes the output directory while the pack runs, the pack
[can fail](deprecations.md#output-directory-that-changes-while-pack-runs), so use a directory that
only you can write to.

The pack warns and stages in the output directory itself in these cases:

- `$TMPDIR` is the output directory, or the pack cannot make the private folder.
- strip, upx, ldconfig, syft or grype fails on the tree in the private folder. The pack then runs a
  second time, and a tool that fails again fails the pack. There is no second run after a time limit,
  for a missing tool, or when `--scan-fail-on` or a severity limit in grype's own configuration
  refuses the tree.
- An entry of your own takes a name of the tree before the pack copies it, in a directory that only
  you can change.

It also does so if there is too little room for:

- the tree in the private folder, at its size before `--strip` or `--upx`, with a second copy of a
  file that they rewrite
- four more copies of the tree and 16 MiB in `$TMPDIR`, with `--sbom`, `--scan` or
  `--packages image`. syft and grype [copy files there](#files-that-syft-and-grype-copy-to-tmpdir),
  and on an rpm host, rpmdb builds the database of the package records there.
- the copy in the output directory

When the pack stages in the output directory itself, it does not look for changes by something else.
So this is [deprecated](deprecations.md#output-staged-in-place) when another user can change the
output directory.

A second run does not build or download the program of `pack go` or `pack github` again. That
program has no such fallback. Without a writable `$TMPDIR` that [has room for it](#temporary-directories),
the pack exits `1`.

To run the program with `chroot`, mount `/proc` on a new `proc` directory in the rootfs, or the
loader can miss a library found through `$ORIGIN`.

### Write an OCI archive

Write a daemonless OCI archive (loadable by skopeo/buildah, and pushable to a registry with no
Docker daemon):

```sh
scratchsmith pack --oci-archive ./app.oci.tar ./app
```

For a regular file, scratchsmith writes the archive to a temporary file beside the target, and
then renames it. A failed pack never leaves half an archive under the name that you gave. The
directory of the archive must be writable. A pack that is interrupted can leave one
`.scratchsmith-oci-*.tmp` file there, which is safe to delete. A directory as the destination is
an error.

A new archive gets the file mode that your umask gives, so other users can usually read it. The
archive can hold `--add-file` content. A replaced archive keeps the mode of the old file. For a
private image, write the archive to a directory that only you can open.

<details markdown="1">
<summary markdown="block">

#### An archive on a stream or a link, such as standard output

</summary>

A destination that already exists as a stream or a link is different. Examples are
`/dev/stdout`, a FIFO and a symbolic link. Scratchsmith writes straight into it, with no
temporary file and no rename.

Outside GitHub Actions, standard output can go to a file. Then scratchsmith writes an archive at a
path to standard output, such as `/dev/stdout`, through standard output itself. So with
`--oci-archive /dev/stdout > image.tar`, the file holds the archive and then the text report. A tar
reader stops at the archive's end, so it reads the archive. With `>>`, the archive and the report
go after what the file held, and a file that held text is then not a tar. For a file that holds
only the archive, for example to compare its checksum, name that file as the destination.

With `--oci-archive /dev/stdout`, in GitHub Actions too, each round of `--watch` adds its archive and
its report to the file, and a tar reader reads only the first archive.

Outside GitHub Actions, a standard output that is open only for reading (`1< file`) cannot take the
archive, so scratchsmith still opens that path again. The file then holds the archive, but the report
is lost. The pack exits 1, or with `--watch` prints the error and goes on.

Standard output or standard error can also be a socket, which no program can open by its path. An
archive at `/dev/stdout` or `/dev/stderr` then goes through the stream itself. If the socket is
non-blocking and its reader is slow, the pack fails, with exit 1.

</details>

<details markdown="1">
<summary markdown="block">

#### An archive on a stream in GitHub Actions

</summary>

In GitHub Actions, scratchsmith sends its text output through a filter that changes workflow
commands (see [In CI](#in-ci)). An archive at a path that opens the filter's own pipe does not go
through that filter, because a change breaks the archive. Such paths are `/dev/stdout`,
`/dev/stderr` and `/dev/fd/1`.

Another path can lead to the real stream too, such as `/dev/fd/3` after `3>&1`. An archive there
skips the check and the wait below. When the stream goes to a file, the archive replaces what the
file held, with `>>` too, and later text on that stream comes after the archive. So with
`--oci-archive /dev/fd/3 > image.tar 3>&1`, the file holds the archive and then the text report.
When the stream goes anywhere but to a file or `/dev/null`, such a path is deprecated (see
[Deprecations](deprecations.md#oci-archive-other-path)), and the pack prints a warning on standard
error after the archive.

When the step sends standard output or standard error to a file, as with `> image.tar`, or to
`/dev/null`, it gets the exact archive. When the stream goes anywhere else, such as a pipe,
scratchsmith checks each part of the archive before it writes it. The runner's log is a pipe too,
and the runner acts on a workflow command there. So scratchsmith stops before the write that holds
the first text that the filter changes. The pack then fails with exit 1 and the error
`error: writing the OCI archive /dev/stdout:`, and the archive on that stream is incomplete.

The compressed layer is random-looking data, so it can hold `##[` or a line that starts with `::` by
chance. For such data, that comes to about one hit in each 5 to 6 MiB of archive. So in GitHub
Actions, an archive on a pipe suits only a very small image. A label that holds `##[` is one more
cause. The dependable choice is a file path for `--oci-archive`. A stream sent to a file also gets
the exact archive, but the wait below still applies to it. A stream sent to `/dev/null` needs no
wait.

Before the archive, scratchsmith waits for the filter to write out the text that scratchsmith wrote
before it. While the filter gets that text, the pack waits. It also waits while the reader of the
stream has not taken the text yet, as any write to the stream does.

A process that scratchsmith started can still hold the stream open. Text that comes after the
filter's pipe was empty, or more text than scratchsmith can have left there, is that process's
text. When the filter gets such text, or it gets no text and writes none for 5 seconds,
scratchsmith prints a warning on standard error. The warning starts with
`warning: before the archive, the output filter`. Then scratchsmith writes the archive. With the
archive at `/dev/stderr`, that warning comes before the archive on the same stream.

If that process writes to the stream between two parts of the archive, the archive is broken, and
the pack fails with exit 1. The pack also fails when the filter held the start of a line, which can
be scratchsmith's own text, and writes it out at that time. With `2>&1`, both streams are one, so a
process that holds either of them can do this. A redirect to a file does not avoid it, so name a
file path for `--oci-archive`.

</details>

### Push to a registry

Push straight to a registry, with no Docker daemon. Credentials come from your Docker
configuration, so `docker login` once (for GitHub's `ghcr.io`, a token with `write:packages`):

```sh
echo "$GHCR_TOKEN" | docker login ghcr.io -u YOUR_GH_USERNAME --password-stdin
scratchsmith pack --push ghcr.io/you/app:latest ./app
```

Scratchsmith checks the `--push` reference before it stages anything. A malformed reference exits
2. `index` checks its target and source references the same way.

If you have no login for the registry, `--push`, `index` and `verify` go on anonymously. A Docker
configuration file that cannot be read or parsed counts as no login, with no warning. If a
credential helper fails, the command stops and names the registry.

A registry at `localhost`, `127.0.0.1` or `::1` is reached over plain HTTP, as Docker does. Every
other registry needs HTTPS. Scratchsmith has no option for an insecure remote registry.

For a registry on your own machine, use `127.0.0.1` and not `localhost`, which can also mean `::1`. If
the registry listens on IPv4 only, another local user can answer on `[::1]` at the same port, and then
gets the login stored for `localhost`. Run `docker login` with the new address too, such as
`127.0.0.1:5000`: scratchsmith does not use a login stored for `localhost:5000` there. If the registry
names a token server on your machine, give that one a `127.0.0.1` address as well.

In `scratchsmith.toml`, the `push` key sets the reference. `--push`, `--oci-archive` or `--no-build`
on the command line replaces it. With one of the last two, a `sign` or `push-untagged` key has no
push target, and the pack exits `2`.

[Registry connections](#registry-connections) has the time limits, the token rules and the
certificate rules of `--push`, `index` and `verify`.

<details markdown="1">
<summary markdown="block">

#### Blobs that the registry already has

</summary>

A blob that the registry already has is not uploaded again, such as an unchanged layer on a re-run
or a new tag. Scratchsmith asks the registry about each blob before it uploads it. That check is a
pull. When the check for a blob fails, scratchsmith uploads that blob. The check fails with a login
that can push but not pull. It also fails with an anonymous push to a registry whose token server
gives no pull token without a login. It also fails with a registry that does not answer the check
(405). Add `--verbose` to see the answer for each blob, or why its check failed.

</details>

### Sign the pushed image

Add `--sign` to cosign-sign the pushed image by digest (keyless), and `--sbom --sign` to attach
the SBOM as a signed attestation:

```sh
scratchsmith pack --push ghcr.io/you/app:latest --sbom --sign ./app
```

`--sign` signs the digest of the manifest that scratchsmith sent:

- Before anything is pushed, `--sign` checks that cosign runs.
- If the registry reports no digest, scratchsmith still signs the digest it sent.
- If the registry reports a different `sha256:` digest, in the `Location` or the
  `Docker-Content-Digest` header of its answer, `--sign` refuses to sign. Without `--sign`, a
  different digest does not fail the push. The report gets a warning that names both digests.
- A digest of another algorithm there, such as a `sha512:` one, counts as not reported.
- If signing fails after the push, the error says that the image was pushed but is not signed.
- cosign attests a private copy of the SBOM that `pack` made, so a later change to the file at the
  SBOM path does not change the attestation. The copy is in a
  [private folder](#temporary-directories) in `$TMPDIR`, which cosign must be able to read.

`index --sign` works the same way. Give `index --sign` its sources by digest: a tag source warns,
as [Multi-arch images](#multi-arch-images) explains.

cosign signs and attests with your terminal's standard input, and scratchsmith shows its messages on
standard error as they come, each line behind `|`, with [its
escapes](#how-an-error-quotes-the-messages-of-a-tool). Outside CI, keyless signing prints a login
URL there and can ask for a code, and you answer it as you would when you run cosign yourself.
cosign's standard output stays captured, so `--format json` stays parseable. A failed cosign run is
reported with its exit status, and its own messages are above.

To check the signature later, against the signer you expect, run `scratchsmith verify`. See
[Verifying an image you signed with `pack`](verifying.md#with-scratchsmith-verify).

### Push without a tag

A reference with no tag pushes to `latest`, as it always has. To push the image without
creating or moving an image tag, add `--push-untagged` and name only the repository:

```sh
scratchsmith pack --push ghcr.io/you/app --push-untagged --sign ./app
```

The manifest goes up under its own digest. The report gives the pushed
`ghcr.io/you/app@sha256:...` reference (the `pushed` field in `--format json`), and `--sign`
signs that digest. cosign still stores the signature, and the SBOM attestation if there is one,
under a `sha256-<hex>` tag in the same repository, so `--sign` adds those tags. No image tag is
created or moved. A tag or a digest in the reference is a usage error with exit code 2. Tag
the image later, for example after a review, with `crane tag` or `oras tag`.

## Configure the image

These sections set what the image runs, and which files it holds.

### Image metadata and entrypoint

Set what the image runs: entrypoint, arguments, environment, working directory, and user:

```sh
scratchsmith pack /opt/app/bin/app \
  --cmd serve --env LANG=C.UTF-8 --workdir /data --user 65532:65532 \
  --label role=api --healthcheck /opt/app/bin/app --healthcheck --health
```

The packed binary keeps its host path in the image (its real path, after symlinks), and that path
is the default entrypoint. A program from `pack go` or `pack github` sits at `/usr/local/bin/<name>`
instead. So an `--entrypoint` or `--healthcheck` that runs the binary must name its path in the
image. Scratchsmith does not check either one.

`--healthcheck` (like `--cmd`) is repeatable, and each token is one argument of a single exec
command. So `--healthcheck /opt/app/bin/app --healthcheck --health` is the one command
`["/opt/app/bin/app", "--health"]`, not two healthchecks. It is the same as
`healthcheck = ["/opt/app/bin/app", "--health"]` in the [configuration file](configuration.md).
The interval, the timeout and the retries are Docker's defaults, and you cannot change them. A
runtime that reads only the OCI image config ignores the healthcheck.

`--user` warns when the image runs as root: `root`, uid `0` in any spelling such as `00`, or an
empty uid such as `:1000`. An empty uid, or one of only whitespace, is deprecated, and 3.0
refuses it. Docker does not start an image with a uid of only whitespace. Write a uid such as
`65532`, or leave `user` out. See [Deprecations](deprecations.md#user-empty-uid).

Each `--env` and `--label` entry needs an `=`. An entry with no `=` is an error with exit code 2.
To set an empty value, end the entry with `=`, as in `--label build=`. The image always sets
`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`. An `--env` entry for `PATH`
replaces it.

<details markdown="1">
<summary markdown="block">

#### The warning for a binary path that is a link to another name

</summary>

Some programs act on the name they run as, such as busybox, toybox and a single-binary coreutils. On
Alpine, `/usr/bin/id` is a link to `/bin/busybox`, so `pack /usr/bin/id` makes an image that runs
`/bin/busybox` and prints its help. The path you name can be a link to a file of another name. Then,
with no `--entrypoint`, `pack` warns and names the fix. In 3.0, the default entrypoint for such a
link becomes the path you name. See [Deprecations](deprecations.md#linked-name-entrypoint).

These rules apply to the paths in the warning:

- A path with a space, a `+` or `...` gets single quotes in the fix.
- A path with any character outside ASCII letters, digits, space and `/ . _ + -` gets the fix in
  words and no command, because a pasted command could run part of the name.
- The warning's prose shows every path escaped, with U+FFFD in place of the bytes that are not
  UTF-8 and `\u{60}` in place of a backtick.
- A path that is not UTF-8 cannot be an entrypoint, so the warning says to give the link a UTF-8
  path first.

A versioned name, such as `python3` for `python3.13` or `clang` for `clang-18`, gets no warning. Nor
does a link to the same name in another directory.

With the default `--symlinks copy-all`, the fix is
`--symlinks copy-unsafe --entrypoint /usr/bin/id`. It keeps the link in the image and runs the
program by that name. The warning also comes for a link to a program that ignores its name, such as
`/bin/sh` to `dash`. To keep the real path and stop the warning, set `--entrypoint` to it.

With `--no-build`, no image is built and `--entrypoint` sets nothing, so the warning names the
entrypoint for the image you build from the tree. `--entrypoint` only stops the warning there.

`--cmd` does not stop the warning. busybox, toybox and the uutils coreutils take the program name as
the first argument, so `--cmd id` runs them as `id`. GNU coreutils built as one binary does not, and
`pack` cannot tell which program it packed.

</details>

### Add CA certificates or the time zone

`--ca-certs` and `--tz` each add a fixed file. `--ca-certs` reads the host's
`/etc/ssl/certs/ca-certificates.crt`. If the host has no file there, it reads the paths of the RHEL
family, `/etc/pki/tls/certs/ca-bundle.crt`, then `/etc/ssl/certs/ca-bundle.crt`, and last
openSUSE's `/etc/ssl/ca-bundle.pem`. In the image, the bundle is always at the Debian path. These
paths link to it, whatever the host is, because the TLS clients of other distributions look there:

- `/etc/ssl/cert.pem` (Alpine)
- `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/pki/tls/cert.pem` and
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (the RHEL family)
- `/etc/ssl/ca-bundle.pem` and `/var/lib/ca-certificates/ca-bundle.pem` (openSUSE)

If `--add-file` or `--add-binary` put something at such a path, or a file above it, `pack` keeps it,
makes no link there and warns. The other links still lead to the `--ca-certs` bundle, not to a
bundle of your own.

An OpenSSL program that looks at yet another path needs
`--env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`. A program that takes its certificates from
p11-kit, as Fedora's GnuTLS does, reads neither the links nor that variable. Give it the bundle with
an option of its own, such as `--x509cafile` of `gnutls-cli`.

`--tz` reads the host's `/etc/localtime`. If the host has no CA bundle or no time zone file, the
pack fails with exit `1`. With `--sysroot`, each flag looks in the root first. To add any other
host file, use `--add-file`, as [Add a host file](#add-a-host-file) shows.

### Add a writable /tmp

A scratch image has no `/tmp`, and many programs exit at startup without one. `--tmp` adds an
empty `/tmp`, mode `1777` and owned by uid 0, the same as on a Linux host. If a library staged
from an RPATH (a search path that a binary records for its libraries) under `/tmp` already made
it, `/tmp` keeps that library and only its mode is set. The image's non-root user can then write
there with no `--tmpfs` at run time.

```sh
scratchsmith pack --tmp ./app
```

An existing `/tmp` directory stays, and gets mode `1777`. If an earlier staging step left a file
or a link at `/tmp`, `--tmp` fails the pack. `--add-file` with an image path of `/tmp` fails too,
because `--tmp` already made that directory.

The layer stays reproducible: the directory gets the same mode, owner and mtime on every
pack. A `--no-build` rootfs has the same mode, owned by the user who ran the pack. Files
written to `/tmp` live in the container's writable layer, so mount a `--tmpfs` instead when
the container runs with `--read-only`.

### Add an init

`--init` copies tini to `/tini` in the image and sets the ENTRYPOINT to `/tini -- <entrypoint>`,
so tini runs as pid 1. It takes the first static tini it finds, and looks for `tini-static`
first. A dynamic `tini` packs with a warning. If the image does not also hold its loader and
libraries, that tini does not start. With `--sysroot`, tini comes from the root, as
[Pack against a sysroot](#pack-against-a-sysroot) explains.

### Add a host file

A scratch image starts empty. A program that reads a configuration file, a template, or a data
file at runtime needs that file copied in. For the CA bundle or the time zone, use `--ca-certs` or
`--tz` instead (see [Add CA certificates or the time zone](#add-ca-certificates-or-the-time-zone)).

```sh
scratchsmith pack --add-file ./app.conf:/etc/app/app.conf ./app   # copy to a chosen path
scratchsmith pack --add-file /etc/motd ./app                      # keep the host path
```

Write each entry as `SRC:DST`, where `SRC` is the host file and `DST` is the absolute path
inside the image. Scratchsmith creates the parent directories of `DST`. A bare `SRC` is its own
destination, so it must be an absolute path. The flag repeats, and the `add-file` key in
`scratchsmith.toml` takes the same list.

Scratchsmith splits `SRC:DST` at the last colon. So a source path can hold a colon, but the image
path cannot. The image path must be absolute and must not contain `..`. A bad entry exits 2.
`--add-binary` follows the same rules.

An added file does not keep its host permission bits. In an image it lands owned by uid 0, with
mode `0644`. The mode is `0755` for an executable source. The layer writer canonicalizes modes so
that the layer stays reproducible. A source at mode `0600` is therefore world-readable inside
the image. Do not add a secret this way. Only a `--no-build --output` rootfs keeps the source's
read, write and execute bits. It
[never keeps a setuid, setgid or sticky bit](#file-modes-in-a-staged-tree-and-in-the-image-layer).

With the default `--symlinks copy-all`, the flag takes regular files only. If the source is
missing or is a directory, the pack fails and names the path. One `DST` given in two entries is
a usage error with exit code 2, so a second entry cannot quietly replace the first. If `DST` is
already in the image for another reason, the pack fails as well. A file you asked for is never
skipped without a word. The added files count toward `--max-size`.

Another `--symlinks` mode changes two of those rules, and only for a source that is itself a
symlink. A preserved link is staged as a link, so a link to a directory no longer fails. Under
`skip-unsafe` an entry the pack cannot honor stages nothing and warns.
[Keep a symlink as a symlink](#keep-a-symlink-as-a-symlink) has the detail.

### Add a program with its libraries

`--add-file` copies a file as it is. An ELF program added that way arrives without the shared
libraries it needs, so it fails in the image with `error while loading shared libraries`.
`--add-binary` takes the same `SRC[:DST]` form and also resolves the program's libraries, by the
rules of its own loader (glibc's or musl's).

```sh
scratchsmith pack --add-binary /usr/bin/bash:/bin/bash ./app
```

A library that the packed binary needs too is staged once. The image's `ld.so.cache` (or, for
musl, its search path file and links), `--deny` and `--require`, `--strip`, the SBOM and
`--packages` all cover the added libraries. The added program itself is copied like an
`--add-file` entry, so the same destination rules apply to it. It is always copied as a file,
whatever `--symlinks` says, so a symlinked `SRC` brings its target's content.

One image has one loader. The pack fails when the added file:

- is an ELF built for another architecture than the packed binary
- names another program interpreter than the packed binary
- is a program that uses the other libc
- is a shared library that loads the other libc
- is not an ELF. Add such a file with `--add-file`.

A static ELF, or a shared library, names no interpreter, so the interpreter check passes.

`$ORIGIN` in an added file's RPATH, RUNPATH or needed names stands for its real directory on the
host, and the loader reads it from the file's directory in the image. So the pack fails when a
program or library that uses `$ORIGIN` is given a `DST` in another directory, and the message names
the `DST` that it accepts. Under `--sysroot DIR`, that is the file's place without the `DIR` prefix,
as in `--add-binary DIR/opt/tool:/opt/tool`. It is the path with the prefix if the image can load a
library only from there, which can happen with an entry such as `/x/$ORIGIN/lib`. It is also that
path if a needed name with `$ORIGIN` does not start with `$ORIGIN/` or has another token.

This check accepts the path with the prefix for every such file, and a bare `SRC` gives that path
[until 3.0](deprecations.md#sysroot-source-no-dst). But there a program can fail to start,
often with no warning that says so, or its pack can fail with `unresolved dependencies`, because its
libraries belong at paths without the prefix.

<details markdown="1">
<summary markdown="block">

#### An added shared library: its libc, its libraries and the smoke run

</summary>

An added shared library names no loader, so it follows the packed binary's libc. In a musl image,
musl finds the libraries of an added library as it does when the packed program `dlopen`s it, in
this order:

- a name the program already loaded, with no search
- the library's own search path
- the program's search path
- musl's system path

`--smoke` starts only the entrypoint, so it does not load an added library. If the pack warned
that the library will not start, the smoke run passes with a deprecation warning, and 3.0 fails
it. To check the library, run the image on a path that loads it.

</details>

### Add a library loaded with dlopen

A program can open a library at run time with `dlopen`, for example a plugin. scratchsmith sees
that the binary references `dlopen`, but not which library it opens. So `pack` still succeeds, and
its report warns:

```text
warning: binary references dlopen; runtime-loaded plugins are not in the dependency graph — add them with --include <lib> if the image is missing libraries
```

Only the packed binary is checked, not a library or an `--add-binary` program. If the image lacks
the library that a program opens, the program fails at that point. glibc's error is like
`libplugin.so.1: cannot open shared object file`, and musl's is like
`Error loading shared library libplugin.so.1`. Name the library with `--include`. Check the tree
with `graph` first, then pack:

```sh
scratchsmith graph --include libplugin.so.1 ./app
scratchsmith pack --include libplugin.so.1 ./app
```

`--include` takes a soname or a path, and repeats:

- A value with no `/` is a soname, the name that a library records for itself. It is found by the
  binary's own search rules. If `graph` marks it `(missing)`, give a path instead, such as
  `--include /opt/app/plugins/libplugin.so.1` or `--include plugins/libplugin.so.1`.
- A relative path is read from the directory of the binary's real file, not from the current
  directory. For `pack github`, it is read from `/usr/local/bin`. For `pack go`, it is read from the
  temporary directory of the build, which is [deprecated](deprecations.md#go-relative-include), so
  write an absolute path there. The image has the library at the same path. So a program that opens it
  by a relative path also needs `--workdir` set to that directory. For a glibc program, a path can
  also start with `$ORIGIN/`, which here always names the directory of the binary (`/usr/local/bin`
  for `pack go` and `pack github`). Put it in single quotes in a shell.
- The libraries that the added library needs are staged too.
- A musl program finds a library added by path only if it opens it by that path, or if the
  directory is on its search path.
- The warning stays after you add the library, because scratchsmith cannot tell whether the list
  is complete.
- In `scratchsmith.toml`, the key is `include`.

<a id="library-only-an-include-finds"></a>

A program loads all that it needs before it opens an `--include` library, so the loader does not
search the `RPATH` of that library for the program. If `pack` finds a library only there, it still
stages it, and `pack` and `graph` warn. If the program needs the library at its start, and nothing
else, such as `LD_LIBRARY_PATH`, supplies it:

- On musl, the program exits `127` at its start.
- On glibc, the loader can find the copy through the image's `/etc/ld.so.cache`, so the program can
  start in the image and still fail on the host. If `ldconfig` does not cache the library under the
  needed name, such as `x.so`, the program exits `127` in the image too.

If only another `--include` library needs it, and neither that cache nor anything else supplies it, the
program must first open one that finds it. In either case, if the loader first finds a file that
Scratchsmith refuses, such as a text file, the warning names that file. The image can also
hold another copy of a library than the loader's search leads to, and the warning does not always say
so.

### Keep a symlink as a symlink

Scratchsmith copies the content of a symlink you name, so the image gets a regular file and
not the link. That loses the path itself. If you pack `/usr/bin/python3`, which is a link to
`python3.13`, the image holds the real file and nothing at `/usr/bin/python3`. A container
that runs the name rather than the target then fails to start. `--symlinks` chooses what
happens instead.

```sh
scratchsmith pack --symlinks preserve /usr/bin/python3
```

| Mode | What a named symlink becomes |
|---|---|
| `copy-all` | The target's content. An `--add-file` source gets it at the named path. The packed binary gets it at its real path, with nothing at the named path. This is the default, and the only behavior before 1.4.0. |
| `preserve` | A link. A target outside the image makes it dangle, and the pack warns. |
| `copy-unsafe` | A link for a target inside the image. The target's content for a target outside it. |
| `skip-unsafe` | A link for a target inside the image. Nothing at all for a target outside it, and the pack warns. |

The mode covers the packed binary's own path and each `--add-file` source. Resolved libraries
are not in scope, because the loader decides those and the stager already recreates the
soname links it needs. A soname is the name that a library records for itself, and the loader
looks for a library by that name.

Preserving a link never pulls its target into the image. You add the target yourself, with
`--add-file`, or you accept a link that dangles. The packed binary is the exception: its real
file is always staged, so a preserved link to it always resolves. Added files are staged in
the order you list them, so list the target of a link before the link. If the target comes later,
`copy-unsafe` and `skip-unsafe` treat it as outside the image. `preserve` keeps the link, which then
works, but the pack still warns that it will dangle.

### Stage a locale

A scratch image carries no locale data, so a glibc program runs in the C locale and `setlocale`
fails for any other. `--locale` stages one compiled locale at `/usr/lib/locale/<name>`. With no
`LOCPATH` set, glibc reads exactly that path.

```sh
scratchsmith pack --locale en_US.UTF-8 --env LANG=en_US.UTF-8 ./app
```

Name the locale the way glibc names it, such as `en_US.UTF-8` or `de_DE.UTF-8@euro`.
Scratchsmith takes the data from a matching directory under `/usr/lib/locale` on the host (or
first under the root, with [`--sysroot`](#pack-against-a-sysroot)). If there is no such
directory, it compiles the locale with `localedef`, which reads the glibc locale sources at
`/usr/share/i18n`. If neither source is available, the pack fails and names what is missing.

The host `locale-archive` file is never copied. One archive holds every locale the host has.
That is hundreds of megabytes on a full distribution, far more than one program needs. A single
locale costs about 3 MB, and most of that is the collation table `LC_COLLATE`.

Staging the data does not select it. Set `LANG`, `LC_ALL`, or a per-category entry such as
`LC_TIME` with `--env`, because the environment is what glibc reads at startup. If you stage a
locale and set none of them, the pack warns and the program runs in the C locale. If a selector
names a locale the pack did not stage, the pack warns as well. glibc falls back to the C locale
for that category. The flag repeats, and the `locale` key in `scratchsmith.toml` takes the same
list. Locale data counts toward `--max-size`. musl does not read these locales, so `--locale` exits
`2` for a musl binary.

Give a locale name, not a path. These names exit `2` before any build or hook runs: an empty
name, a name that holds `/`, the names `.` and `..`, and a name given more than once.

### Trim the NSS modules

glibc loads name-service (NSS) modules at runtime to resolve names: hostnames to IP addresses,
and user or group IDs to names. Scratchsmith stages a default set (local files plus DNS). If your
program does fewer lookups, drop the modules it does not need with `--nss`. Fewer modules mean a
smaller image and less code that can carry a CVE.

```sh
scratchsmith pack ./app                 # default: local files + DNS
scratchsmith pack --nss files ./app     # local-file lookups only, no DNS
scratchsmith pack --nss none ./app      # no NSS modules, for a program that resolves no names
```

`dns` covers hostname resolution only, not the network itself. A program that connects to a raw IP
address needs no NSS module. A program that reaches a host by name over TLS also needs CA
certificates, which you add separately with `--ca-certs`. `--nss none` also skips the generated
`/etc/nsswitch.conf`, and `--nss files` writes one that lists local files alone. A mode without
`files` also drops `/etc/passwd` and `/etc/group`. Because glibc reads them through the `files`
module, user and group lookups do not work there. musl has no NSS, so `--nss` is refused for a
musl binary (see [Pack a musl binary](#pack-a-musl-binary)).

The modules come from the directory of glibc's `libc.so.6`, so they match the staged libc. A
module that is missing there is a warning. A module that is there must be a shared object of
libc's ELF class and machine, the only file glibc loads. Anything else at that name, such as a
link to a host file that is not a library, refuses the pack with exit `1`. To pack anyway, leave
that module out with `--nss`. For the reason, see
[Refused without a deprecation cycle](deprecations.md#the-binary-its-libraries-and-the-nss-modules).

<a id="supply-chain-output-smoke-run-and-size-gates"></a>

## Check the image: SBOM, scan, smoke run and gates

These recipes write an SBOM, strip and smoke-run the image, and fail the build on a vulnerability
or on the size:

```sh
scratchsmith pack --sbom --strip --smoke ./app        # SBOM + stripped + auto smoke-run
scratchsmith pack --sbom --sbom-format spdx-json --sbom-file bom.spdx.json ./app   # SPDX SBOM, custom path
scratchsmith pack --scan --scan-fail-on high ./app    # grype vuln scan; fail the build on a high+ CVE
scratchsmith pack --strip --max-size 8MB ./app        # fail the build if the staged image exceeds 8 MB
```

Without `--sbom-file`, the SBOM goes to `sbom.json` in the directory where you run `pack`. If that is a
link, a new file takes its place, with a warning. Anything else there gets the SBOM in place.

For the SBOM and the scan, a link that [`--symlinks` keeps](#keep-a-symlink-as-a-symlink) is read as
the image reads it, so it does not lead to a file of the host. If `pack` cannot arrange that, the
report has a warning, or a pack with `--scan-fail-on` can fail. See
[Links in the SBOM and the scan](#links-in-the-sbom-and-the-scan).

Other sections hold the related rules:

- [Sign the pushed image](#sign-the-pushed-image) shows how to sign the image and attach the SBOM
  as a signed attestation.
- [The tools that scratchsmith runs](#the-tools-that-scratchsmith-runs) has the time limits of
  syft, grype, cosign and `ldconfig`, what a signal does to a running tool, and how an error quotes their
  messages.
- [How scratchsmith escapes a path in its messages](#how-scratchsmith-escapes-a-path-in-its-messages)
  has the escapes in errors and warnings.
- [Push to a registry](#push-to-a-registry) and [Registry connections](#registry-connections) have
  the login rules of `--push`, `index` and `verify`.
- [The `pack` JSON report](#the-pack-json-report) lists the fields of the report, such as `sbom`,
  `scan`, `smoke_ok` and `size`.

### Scan for vulnerabilities

`--scan` has grype scan the packed files, with or without `--sbom`. grype reads which functions
each Go program links, and it drops a Go vulnerability whose affected functions are not in the
program. An SBOM in CycloneDX or SPDX cannot carry those functions. So if you scan an `--sbom`
file later with `grype sbom:`, it counts every known vulnerability in the Go version and modules,
mostly in code the program never links, and grype warns that it may report false positives.

`--scan-fail-on` turns the scan on, and fails the pack on a finding at or above the severity you
give: `negligible`, `low`, `medium`, `high` or `critical`. `negligible` blocks every finding, also
one that grype cannot rank. The other levels ignore a finding that grype cannot rank.

#### Files that syft and grype copy to `$TMPDIR`

syft and grype unpack archives, such as a jar, in `$TMPDIR`. They also copy some other files of the
image there, such as the package database of an RPM system. They leave out a file that does not fit,
and still exit 0. So `pack` warns before they run if there is less room than four more copies of the
tree and 16 MiB.

It also looks in their log for a file that they could not unpack or copy there, because of the room
or for another reason, such as a missing or read-only `$TMPDIR`. If grype left out a file, a pack
with `--scan-fail-on` fails with exit code 1. Without that gate, the report has a warning instead.
For syft it is always a warning, because only grype decides the gate.

grype writes the update of its vulnerability database to `$TMPDIR` too. If it cannot, it uses the
database it has, which can be older. The report then has a warning, and the gate does not fail for
that. With no database, as on a first run, or with one that is too old for grype, grype fails, and
so does the pack.

The report also has a warning if syft or grype could not write another temporary file, such as a Go
module that syft downloads for its license.

The pack cannot see a loss in these cases:

- Your syft or grype is a script that changes `TMPDIR`, or runs in a container without it.
- syft or grype could not copy a Nix database (`/nix/var/nix/db/db.sqlite`) to `$TMPDIR`. Their log
  does not show it, so the gate passes without the Nix packages. Only the warning about `$TMPDIR` on
  standard error, before the scan, tells you.

#### Files without owner read access

A staged file keeps the read, write and execute bits of its source. If they give the owner no read
access, as in mode `0055`, syft and grype would leave the file out. So `pack` gives the owner that
access while the two tools run, and then sets the mode back. A pack changes the mode in the
`--output` directory only if it
[stages in that directory itself](#stage-a-rootfs-directory-and-build-no-image). If such a pack is
killed while a tool runs, the file keeps the added read access.

If `pack` cannot make a file readable, as without a mounted `/proc`, a pack with `--scan-fail-on`
fails with exit code 1. Without that gate, the report has a warning that names the first such file and
counts the others.

An image pack (an archive, a load into an engine or a push) by a user who is not root still fails on
such a file when it builds the layer, so give the owner of the source file read access.

#### Links in the SBOM and the scan

If `--symlinks` keeps an `--add-file` link, syft and grype read a second tree of the staged files. Its
files are hard links, or copies where a hard link is not possible, such as on another file system, and
each of its links leads where the image's own link leads. The delivered image and `--output` tree do
not hold it. [Temporary directories](#temporary-directories) says where it is.

If no place can hold each file and link, because a path is too long or there is no room for a copy, the
tools read the staged files as they are. The report then warns that the SBOM and the scan can list
files that the image does not hold. It names the first file or link that did not fit, or the directory
that `pack` could not use, if there is one. A pack with `--scan-fail-on` goes on too, and its gate can
count findings of the host.

If the value of a kept link has a `..` part, the tools can also miss files of the image, such as one
behind `/x/l/../dpkg` where `/x/l` is another kept link. So a pack with `--scan-fail-on` then fails with
exit code 1, and without that gate the warning says it. Give the file or link that did not fit a
shorter path in the image, set `TMPDIR` to a writable directory with room for two copies of the rootfs,
or use a link with no `..` in its value.

#### The configuration of syft and grype

syft and grype start in the directory where you run `pack`, but they do not read a `.grype.yaml`, a
`.syft/config.yaml` or a similar file there. If that directory has an entry whose name starts with
`.syft` or `.grype`, in upper or lower case, or one named `dir:`, or if `pack` cannot list it, they
start in a private folder in `$TMPDIR` (or in `/`, if there can be none). That includes your home
directory, if it holds a `.grype.yaml` or `.syft.yaml`. Such a file there still applies, but a
`.syft/config.yaml` does not.
A warning names a file that is left out. To use it, for a project that you trust, set the variable of
the tool:

```sh
GRYPE_CONFIG=.grype.yaml scratchsmith pack --scan-fail-on high ./app
```

The tool then reads only the files in `GRYPE_CONFIG` or `SYFT_CONFIG`, and it starts in the directory
where you run `pack`. So a relative path inside such a file starts there, in the project, also when you
set the variable for every project. Without the variable, it reads `~/.grype.yaml` or `~/.syft.yaml`,
and the ones in an XDG configuration directory.

One value of a grype file that is left out still counts. `pack` applies its `fail-on-severity` as if
you passed it to `--scan-fail-on`, and the stricter of the two wins. If `GRYPE_FAIL_ON_SEVERITY` is set,
it counts instead. In YAML, write the key once, on a line of its own at the top level, such as
`fail-on-severity: high`. If `pack` finds the key in another form, or cannot read the file, it exits `1`.
It does not see a key written with escapes. Like `--scan-fail-on`, this value also fails the pack on a
file of the image that grype could not read, or could miss
[behind a kept link](#links-in-the-sbom-and-the-scan). A limit from `GRYPE_FAIL_ON_SEVERITY`, from a file
named in `GRYPE_CONFIG` or from your own `~/.grype.yaml` is a gate of grype itself, so for such a file the pack only warns. Pass
`--scan-fail-on` to fail on it too.

A relative path in a variable of the tools always starts at the directory where you run `pack`. When the
tools start in the private folder, some other things change:

- A shim of a version manager, such as mise or asdf, does not find the `.tool-versions` or similar file
  of your project, and the pack can exit `1`. Set `SYFT_CONFIG` and `GRYPE_CONFIG`, or put the real
  programs first in `PATH`.
- A relative path inside a configuration file that you did not name, such as `log.file` in
  `~/.grype.yaml`, starts at the private folder, which is gone after the run, and the pack can exit
  `1`. Write an absolute path there, or name the file in the variable.
- If the path of the directory where you run `pack` has a `:`, a relative entry in `PATH`, `GOPATH` or
  `SSL_CERT_DIR` does not work. If it has a comma, one in `GRYPE_VEX_DOCUMENTS` needs a mounted `/proc`.
- If syft starts in `/`, its search for licenses does not find the `vendor` directory where you run
  `pack`.

When the tools start in the directory where you run `pack`, a shim of a version manager starts the
program that the files of the project choose, as for any command there. For a project that you do not
trust, put the real programs first in `PATH`.

### Compress with UPX

Every pack with `--upx` adds a warning to the report. It says that UPX can break a program that
loads a library by path with `dlopen`, or a program that changes its own code. If `--smoke` is
off, the warning also tells you to check the packed image with `--smoke`.

Some flags do not go with `--upx`.

Refused: `--upx` with `--scan-fail-on` for a Go program exits `2`. A `fail-on-severity` in the grype file
of a project does not count here: with `--upx --scan`, it still gates what grype finds, with the warning
below.

- UPX compresses the program, and syft and grype cannot read the Go modules inside it. So the gate
  can pass vulnerabilities that it never counted.
- scratchsmith tells a Go program by the build info that Go writes into it. `strip` keeps that
  build info, and `pack go` always builds one.
- The pack refuses a binary that you give by path when it reads the binary. That is after any
  `pre-pack` hook. It refuses a program from `pack github` after the download.

Deprecated: `--upx` with `--sbom` or `--scan`, for every program, and `--upx` with
`--scan-fail-on` for a program that is not Go.

- It prints a warning on standard error, and 3.0 refuses it.
- The libraries stay uncompressed, so a gate still counts them. But the compressed program can
  hide what it was built from.
- Write the SBOM and scan from a pack without `--upx`.

### Name the packages behind the bundled files

Scratchsmith copies libraries from the build host into the image. The image has no package
database, so an SBOM of it names almost none of those libraries, and a vulnerability scan cannot
see them. The host knows which package owns each of those paths. `--packages` records that.

`--packages` takes a comma-separated list of the places the data goes:

| Value | Where the data goes |
|---|---|
| `report` | A `packages` list in the `--format json` report |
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

#### The `packages` list in the JSON report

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
  With `--sysroot`, only a bundle read from the root gets this entry.
- A locale from `--locale` is not in the list.
- A file that no package owns, such as a binary that you built, is not in the list.
- On a dpkg host, a file whose host path contains `*`, `?`, `[` or `\` is not in the list.
  `dpkg-query` reads those characters as a pattern, so scratchsmith does not ask about that
  path, and it prints a warning that names the file.
- Scratchsmith asks which package owns the path. It does not compare the file's contents with
  the package's. If a file on the host was replaced by hand, the report still names the package.

The `packages` field is always in the JSON report. Its value tells you what scratchsmith knows:

| Value | Meaning |
|---|---|
| A list with entries | The host named these owners |
| An empty list | The host was asked, and no package owns a bundled file |
| `null` | Not reported: the `report` output is off, the host has no dpkg or rpm database, or the lookup failed |

</details>

<details markdown="1" id="the-sbom-and-the-image">
<summary markdown="block">

#### The package records for the SBOM and the image

</summary>

For the `sbom` and `image` outputs, scratchsmith writes records that scanners already read, and
copies the host's `/etc/os-release` (the root's with [`--sysroot`](#pack-against-a-sysroot)). Syft,
grype and other scanners read both. The scanner needs `os-release` to know the distribution.
Without it, a scanner cannot match a package to an advisory.

The records depend on the package manager of the build host, or of the root with `--sysroot`:

| Host | Records |
|---|---|
| dpkg (Debian, Ubuntu and their relatives) | One text file for each package, under `/var/lib/dpkg/status.d/` |
| rpm (Fedora, RHEL and their relatives) | One rpm database that holds only the owning packages, at the host's database path |

- With `sbom`, those files are in the staged tree only while the SBOM and the scan run. The
  image does not contain them.
- With `image`, they stay, and they count toward `--max-size`. Your image then has an
  `/etc/os-release` that names the build host's distribution. If you add your own
  `/etc/os-release` with `--add-file`, scratchsmith keeps yours. An SBOM of that image names
  the packages too, because the records are in the tree that syft reads.
- On an rpm host, the database is about half a megabyte for a small program. The dpkg records
  are a few kilobytes.
- On an rpm host that keeps its database in the Berkeley DB format, an image with the records
  is not reproducible. Rocky Linux 8 and the rest of the RHEL 8 family are such hosts. rpm
  writes different bytes each time it builds that database, so two packs of the same program
  give two digests. The pack prints a warning. The `report` and `sbom` outputs are not
  affected.

</details>

<details markdown="1">
<summary markdown="block">

#### When the package records cannot be written

</summary>

- The records need an rpm that has `rpmdb --exportdb`. rpm 4.11, on CentOS 7 and Amazon
  Linux 2, does not have it. On those hosts `report` works and the `image` output fails. If
  `--sbom` or `--scan` is on, a `sbom` that you set fails too. The default `sbom` turns off
  quietly there. The report still names the packages, and the SBOM and the scan see none.
- If `rpmdb --exportdb` ends its output but has not exited 5 seconds later, scratchsmith stops
  it. Then the records are missing, as with rpm 4.11 above, and the same outputs fail. The
  default `sbom` turns off with a warning (see below).
- If `rpmdb --exportdb` exits but a process that it started keeps its output or its messages
  open, scratchsmith waits 2 seconds. Then it kills rpmdb's process group, and that process
  with it, and goes on with what rpmdb printed. A process that left the group gets 2 seconds
  more for each pipe it holds. If it still holds the output, the records fail as above.
- Only when `rpmdb` prints no header, prints rpm 4.11's line
  `rpmdb: --exportdb: unknown option` and exits with code 1, the default `sbom` turns off
  quietly. If the records fail for any other reason, the default `sbom` turns off with a
  warning that names the cause. On an rpm host, such reasons include the stop after 5 seconds, an
  output still held after the kill, a failed `rpmdb`, or a header list that scratchsmith cannot
  parse. On a dpkg host, a failed `dpkg-query -s` is such a reason. The SBOM then has no package
  records, and the scan does not see the packages. The pack does not fail.
- Some packs write no records: `--packages report`, or the default without `--sbom` or `--scan`.
  Then scratchsmith asks dpkg or rpm only which package owns each file, and reads no package
  records. So a record that the database cannot give does not empty the list of the report.
- If the pack stages a file, a link or a directory at a path that a record needs, scratchsmith
  keeps it and does not replace or remove it. It can be a file that you add with `--add-file`.
  When the host keeps the program or a library at that path, it can be that file too. A
  `sbom` or `image` that you set then fails the pack, and the error says which output to
  remove. The default `sbom` leaves the records out and prints a warning, and the pack goes
  on. The SBOM and the scan then see no package records.

</details>

<details markdown="1">
<summary markdown="block">

#### Hosts with no package database

</summary>

`--packages` works on a host with a dpkg or an rpm database. With
[`--sysroot`](#pack-against-a-sysroot), it reads the database under the root instead. What
happens without one depends on what you asked for:

| You set | Result on a host with neither database |
|---|---|
| Nothing (the default) | `packages` is `null`, and the SBOM and the scan see no packages. No warning |
| `--packages report` | `packages` is `null`, with a warning |
| `--packages` with `image` | The pack fails. Scratchsmith does not ship an image without the data that you asked for |
| `--packages` with `sbom`, and `--sbom` or `--scan` | The pack fails. Scratchsmith does not ship an SBOM without the data that you asked for |
| `--packages` with `sbom`, and neither `--sbom` nor `--scan` | The pack works and warns. Nothing reads the records, so scratchsmith does not ask for them |

An rpm database can be damaged, or in a format that this host's `rpm` does not know:

- If `rpm` finds the package that provides `rpm` but can name no package, the pack warns, also for an
  explicit `sbom` or `image`, and goes on with what `rpm` answers for each file.
- Otherwise, if `rpm` ends with an error and names no package, or makes a new database beside the old
  one because it does not know the format, the lookup fails. The default and `report` then warn, and
  an explicit `sbom` or `image` fails as above.
- `rpm` reads some damaged databases as empty, with no error. An empty database counts as none.

If scratchsmith needs the records for one of those outputs and cannot write them, the pack
also fails.

`scratchsmith doctor` tells you before you pack. On an rpm host that cannot write the records,
the `rpm` row starts with `warn` and names the outputs that fail.

</details>

### Smoke-run the image

`--smoke` runs the image once, as built: the entrypoint with the default `--cmd` arguments, and
no input on standard input. So choose `--cmd` defaults that are safe to run once at pack time.

These results fail the pack, because the binary did not start:

- a library or the loader is missing
- the loader refused to start without a library version (glibc's `version 'GLIBC_2.38' not found`).
  A `weak version` in that message does not stop the program, so it does not count. But if the run
  prints about 64 KiB or more on standard error, scratchsmith keeps only the end of it and cannot
  rule out a refusal. Then a `weak version` in the kept part fails the pack too.
- for musl, a symbol that no loaded library defines
- the runtime did not exec the entrypoint
- with `--runtime nerdctl`, the run exits with code 1, and nerdctl's messages show that the
  container never started
- the run exits with code 126 or 127, which shells use for a command that did not run

Scratchsmith reads a loader failure from standard error, at any exit code. So a program that starts
fails the pack too if it prints a message such as `cannot open shared object file` there, for
example about an optional plugin that the image lacks.

If the run prints no such message, these runs pass:

- an app that starts and exits with an error code other than 126 or 127
- a binary still running after 15 seconds, which counts as started. The engine then kills it with
  SIGKILL, so it cannot clean up.
- with `--runtime nerdctl`, a run that exits with code 1, when nerdctl gives no clear answer whether
  the container started. A warning on standard error quotes its messages.

Scratchsmith removes the container after the run, also when the run fails or when
[a signal ends scratchsmith](#how-scratchsmith-passes-a-signal-on-to-a-running-tool). Each try to
remove it can take 30 seconds, or 10 seconds after a signal. If the removal fails, a warning on
standard error gives the command to run. After a signal, there is no such warning.

`--smoke` needs the default load sink. With `--no-build`, `--oci-archive` or `--push` (or a
`push` key in the configuration file), it is a usage error, exit code 2. An image for
another architecture runs under an emulator, as
[Pack for another architecture](#pack-for-another-architecture) explains.

Two smoke runs pass with a deprecation warning on standard error, and 3.0 fails the pack for them:

- The run exits with code 125, and the engine does not say that the container started. docker and
  podman use that code for most failures of their own. The warning quotes the engine's messages. A
  program that starts and exits 125 itself passes with no warning.
- The pack already warned that the binary, an `--add-binary` file or a staged library will not
  start, because the image lacks a library version, or lacks, on every CPU, a library needed by a
  name with a `$` token. The program started, but that object will not.

### Check the hardening of a binary

`lint` reports the ELF hardening of a binary. With `--fail-on`, it is a gate for CI:

```sh
scratchsmith lint --fail-on no-pie --fail-on no-relro ./app   # hardening gate for CI
scratchsmith lint --format json --fail-on no-fortify ./app     # the same report as JSON
```

`lint --format json` prints one object: `binary` (the path as given), `hardening` (`pie`, `nx`,
`canary` and `fortify` as booleans, `relro` as `"full"`, `"partial"` or `"none"`), `fail_on`
(the gates asked for) and `violations` (the gates this binary fails). Gates use the `--fail-on`
spelling, each listed once in the order given, so a CI script can feed a violation back to the
flag. The report prints in full before a failing gate exits `1`. The six gates are:

| Gate | Fails when |
|---|---|
| `no-pie` | the binary is not PIE |
| `no-relro` | it has no RELRO |
| `partial-relro` | its RELRO is not full (so it also fails with no RELRO) |
| `no-nx` | it has no `PT_GNU_STACK` entry, or any of them marks the stack executable, even one before a clean last entry |
| `no-canary` | it imports no stack-protector guard |
| `no-fortify` | it imports no `*_chk` wrapper |

`canary` and `fortify` mean the binary imports the guard or a `*_chk` wrapper, so a static binary
reads `false`.

`lint` refuses a binary that a kernel can load by [another layout than the binary
declares](deprecations.md#a-binary-that-loads-by-another-layout-than-it-declares): it prints no
report and exits `1`.

The report also carries `libc` (`"glibc"`, `"musl"`, or null for a binary with no loader) and
`fortify_detectable`. musl's `fortify-headers` check in inline code and leave no `*_chk` symbol,
so for a musl binary the text report shows `Fortify: unknown (musl's fortify-headers leave no
symbol)`, `fortify` is `false` and `fortify_detectable` is `false`. `--fail-on no-fortify` cannot
be checked there, so it fails every musl binary: `lint` warns on standard error that the gate
cannot be checked, prints the report and exits `1`. The other gates work for musl as for glibc.

### Gate on libraries

To enforce a library policy in CI, fail the pack on a forbidden library or a missing required
one:

```sh
scratchsmith pack --deny libssl.so.3 ./app        # fail if OpenSSL is staged
scratchsmith pack --require libseccomp.so.2 ./app  # fail if seccomp is missing
```

Both flags repeat and match exactly. The resolved libraries, the loader, the NSS modules and the
shared libraries added with `--add-binary` are all in scope. A library matches by every name it
has in the image:

- each soname it was asked for
- the last part of a soname that is a path
- the soname that the library records for itself (`DT_SONAME`)
- its file name

So a binary that names `libssl.so.3` by a path or by another link is still caught by
`--deny libssl.so.3`. Read the library names from `scratchsmith graph`. The NSS modules and the
libraries of an `--add-binary` program are not in `graph`, so read those from the pack report. The
same keys work in `scratchsmith.toml` as `deny` and `require`.

### Limit the size of the image

If the packed image exceeds the `--max-size` limit, the pack fails:

- The limit counts every file in the image, before the layer is compressed: the program, its
  libraries, the NSS modules, the files that other flags add, and the `--packages image` records.
- Write it as `12MB`, `512KiB` or a bare byte count. K, M and G are ×1000, and Ki, Mi and Gi are
  ×1024. A decimal part, such as `1.5MB`, and the unit `B` work too. The unit ignores case.
- A bad size or an unknown unit exits `2`.

## Other programs and platforms

### Pack a musl binary

A dynamic musl program, such as one built on Alpine or with `musl-gcc`, packs the same way as a
glibc one. Scratchsmith sees musl in the binary's loader (`/lib/ld-musl-x86_64.so.1`) and
resolves the libraries by musl's rules, which
[Architecture](architecture.md#the-musl-backend) lists. Only x86_64 is supported for now.

```sh
scratchsmith pack ./app                      # on Alpine, or with musl's libraries in the host root
scratchsmith pack --format json ./app | jq -e '.libc == "musl"'
```

What changes for a musl binary:

- **No loader cache.** musl reads no `ld.so.cache`, so `pack` writes none and does not need
  `ldconfig`. An Alpine host has no glibc `ldconfig`, and that is fine. When musl's system path
  finds a library outside its defaults (`/lib`, `/usr/local/lib`, `/usr/lib`), the image gets a
  path file that lists the directory: `/etc/ld-musl-x86_64.path`, or
  `<prefix>/etc/ld-musl-x86_64.path` for a loader in `<prefix>/lib`.
- **No NSS.** musl reads `/etc/passwd` and `/etc/group` itself, so the image always gets the
  minimal pair and no NSS module. `--nss`, or an `nss` key in `scratchsmith.toml`, exits `2`.
- **No glibc locales.** musl has a built-in C.UTF-8 and does not read compiled glibc locales, so
  `--locale`, or a `locale` key, exits `2`.
- **One libc per image.** An `--add-binary` program or library of the other libc fails the pack.
- **Added libraries follow musl's rules.** An `--add-binary` shared library resolves as the
  packed program sees it when it `dlopen`s the library, with the program's search path after the
  library's own.
- **`--ca-certs`.** Alpine's OpenSSL and curl read the CA bundle at `/etc/ssl/cert.pem`, not at
  `/etc/ssl/certs/ca-certificates.crt`. `--ca-certs` stages the bundle at the second path and
  [links the first to it](#add-ca-certificates-or-the-time-zone), as Alpine does, so TLS works with
  no `--cacert` flag.
- **`--packages`.** An Alpine host keeps an apk database, which `--packages` does not read yet.
  The report says null there, as on any host with no dpkg or rpm database.

### Fetch and pack a Go module

`pack go` builds a Go program from its module with your Go toolchain, then packs it like any
other binary. Name the package to build and an exact version:

```sh
scratchsmith pack go github.com/owner/repo/cmd/tool@v1.4.2
scratchsmith pack go golang.org/x/example/hello@v0.0.0-20250915201037-7f05d217867b
```

You need `go` on your PATH (`scratchsmith doctor` shows whether it is there). The first word
after `pack` is the ecosystem and the second is the source. With one word, `pack` reads it as a
file path as before, so `pack go` alone packs a file named `go`. When there is no such file, it
exits `1` and says how to build a Go program instead. The other ecosystem is
[`github`](#fetch-and-pack-a-github-release-file). Another word before a source exits
`2`. To pack a file, pass only its path.

- **Exact versions only.** The version is a full semver tag (`v1.4.2`, `v2.0.0-rc.1`) or a Go
  pseudo-version (`v0.0.0-20250915201037-7f05d217867b`), with no build metadata other than
  Go's `+incompatible`, so the same command builds the same code each time. These exit `2`:
    - `latest`
    - a branch
    - a partial version, such as `v1.4`
    - a query, such as `<v2`
    - a commit hash
    - a package pattern with `...`
    - a relative path
    - a path whose first element has no dot

    The message shows the command that prints the exact version (`go list -m <module>@<query>`).

- **A static program.** With cgo off, which is the default, the program is static. The image gets
  no loader, no libraries and no `ld.so.cache`, and the pack does not need `ldconfig`, so it works
  on Alpine too. With an `--include` library, or an `--add-binary` library that brings libraries of
  its own, the image still gets the cache, so that pack still needs `ldconfig`. With neither, the
  pack stages no NSS module, since a static program links no libc, and prints a warning that says so.
  That warning is expected. The image still gets `/etc/passwd` and `/etc/group`.
- **Code you trust.** Every `pack go` build runs the Go tools as you on files that the authors of
  the module and its dependencies wrote, and only [`--cgo --cgo-confine`](#build-with-cgo) limits
  what they can read. So with cgo off too, an assembly file in a module can `#include` any text file
  that you can read. The build log can then show parts of that file, such as the first word of a line.
  Values that fit the assembler's syntax, such as a number or a quoted string, can also end up in
  the program, and so in the image, with no message.
- **The checksum database.** Go checks each module against a public checksum database, which
  records the hash of each module version. `GOSUMDB` names that database, and the default is
  `sum.golang.org`. Go skips the check in these cases:
    - `GOSUMDB=off`
    - `GONOSUMDB`, a list of module path patterns, matches the module
    - `GONOSUMDB` is unset, and `GOPRIVATE`, a list of private module patterns, matches the module

    When the module you named was not checked, the report carries a warning, and
    `source.verified` is empty. A dependency that `GONOSUMDB` or `GOPRIVATE` matches gets a
    warning too, and leaves `source.verified` as it is, since that field is about the module you
    named.

- **Where the program goes.** The program sits at `/usr/local/bin/<name>` in the image, where
  `<name>` is the name `go install` gives it (the last path element, or the one before a
  major-version suffix such as `/v2`). `--entrypoint` still overrides the entrypoint. The
  default image name is `scratchsmith/<name>:packed`, with `<name>` lowercased as in
  [Quick start](#quick-start).
- **What the image and report record.** The image gets the labels
  `org.opencontainers.image.source=https://<module>` (without a major-version suffix such as
  `/v2`, so every major version points at the same path) and
  `org.opencontainers.image.version=<version>`, unless you set those keys with `--label` or
  the `label` key. With `--sbom`, the SBOM names the module and version as its subject. The
  text report names the module, the version and the Go that built it. The JSON report gains a
  `source` object, and `timings.fetch_ms` counts the build.
- **Not with `--watch`.** A program from a source has no file to watch, so `--watch`
  with `pack go` or `[fetch]` exits `2`.
- **Not with hooks yet.** A [hook](#run-your-own-steps-before-and-after-a-pack) could change
  the program after its source was checked, so a `[hooks]` table that lists a command exits
  `2` with `pack go` or `[fetch]` until you pass `--no-hooks` or set `enabled = false`.

The `[fetch]` table of `scratchsmith.toml` can name the same build, with `ecosystem = "go"`,
`source`, `cgo` and `cgo-confine` (see [Configuration](configuration.md)). A path, `pack go`
or `pack github` on the command line replaces it. `pack go` builds for Linux on the host's
architecture only. The `:toolbox` image has no Go, so run `pack go` on a host that has it.

<details markdown="1">
<summary markdown="block">

#### How `pack go` builds: environment, time limit and signals

</summary>

- **How it builds.** `pack go` runs `go install <package>@<version>` into a temporary directory,
  so your `GOBIN` is not used. It sets these variables:
    - `GOOS=linux`
    - `GOARCH` set to the architecture of this host
    - `CGO_ENABLED=0` (`1` with `--cgo`)
    - `GOFLAGS=-trimpath -mod=readonly`
    - `GOTOOLCHAIN=local`
- **Settings it ignores.** These settings are ignored with a warning in the report:
    - from your environment or from `go env -w`: a `GOOS` or `GOARCH` that differs from these,
      and any `GOFLAGS`
    - from your environment only: a `GOTOOLCHAIN` other than `local`, and a `CGO_ENABLED` that
      differs from what `--cgo` sets

    If you set `GOTOOLCHAIN` or `CGO_ENABLED` with `go env -w`, scratchsmith overrides them with
    no warning.
    Since no toolchain is downloaded, a module that needs a newer Go than yours fails to build.

- **Settings it keeps.** The rest of your environment applies, but a build with `--cgo-confine`
  gets only [a part of it](#build-with-cgo) after the download. So `GOPROXY`, `GOPRIVATE`,
  `GONOSUMDB`, `GOSUMDB`, `GOMODCACHE` and your Git credentials work as they do for
  `go install`. Go's own output goes to standard error, so `--format json` stays clean on
  standard output.
- **Time limit.** If a build runs longer than 30 minutes, it is killed with every process in its
  process group, and the pack exits `1`. With `--cgo-confine`, the download before the build has
  its own 30 minutes.
- **If scratchsmith ends early.** A signal to scratchsmith acts on the build as on
  [any running tool](#how-scratchsmith-passes-a-signal-on-to-a-running-tool). The temporary
  directory it built into, `scratchsmith-go-*` in `$TMPDIR` (or `/tmp`), stays behind after such an
  end, during the build or the pack after it.

</details>

#### Build with cgo

A Go program that uses cgo links against the host's libc, glibc on most hosts. It uses cgo for
the libc's DNS resolver (and NSS on glibc), for user lookups, or for other C code. That is the
program an image for static programs cannot run, and the one scratchsmith is built for.
`--cgo` builds it with cgo on. The pack then stages the loader and the libraries it needs, and
on a glibc host the NSS modules, as for any dynamic binary.

Try it on a glibc host with `outyet`, a small web server from the Go project's examples. It looks
up `go.googlesource.com` and asks it over TLS whether a Go version is out:

```sh
scratchsmith pack go golang.org/x/example/outyet@v0.0.0-20250915201037-7f05d217867b --cgo --ca-certs
docker run --rm -p 127.0.0.1:8080:8080 -e GODEBUG=netdns=cgo+2 scratchsmith/outyet:packed -http :8080
```

The pack report lists glibc and the NSS modules next to the program (here on x86_64 Debian 13
with Go 1.24.4):

```text
payload size:
    12569476  /usr/local/bin/outyet
      225672  /lib64/ld-linux-x86-64.so.2
     1995216  /usr/lib/x86_64-linux-gnu/libc.so.6
       14336  /usr/lib/x86_64-linux-gnu/libnss_files.so.2
       14336  /usr/lib/x86_64-linux-gnu/libnss_dns.so.2
       59840  /usr/lib/x86_64-linux-gnu/libresolv.so.2
  total 14878876 bytes
```

Even with cgo on, Go uses its own DNS resolver for most lookups. `GODEBUG=netdns=cgo` selects
glibc's, and `+2` prints the choice. The container prints:

```text
2026/12/22 09:56:26 serving http://:8080
go package net: confVal.netCgo = true  netGo = false
go package net: GODEBUG setting forcing use of the cgo resolver
go package net: hostLookupOrder(go.googlesource.com) = cgo
```

`http://localhost:8080` then answers `YES!`. Without `--cgo`, the program still answers, but
through Go's own resolver.

- **A C compiler.** cgo runs the C compiler that Go uses, `gcc` unless `CC` names another, on
  every part of the build that uses cgo: the standard library's `net` and `os/user` packages,
  and any C code in the module or its dependencies. `scratchsmith doctor` shows whether `gcc`
  is there (it does not check a compiler that `CC` names). A program that links no cgo code
  comes out static even with `--cgo`.
- **Code you trust.** Without `--cgo-confine`, the C code that cgo compiles can copy any file you
  can read into the program, for example with the assembler's `.incbin`, and so into the image.
  That includes registry credentials, SSH keys and cloud keys, and nothing in the report, the
  lint or the SBOM shows it. So use `--cgo` only for a module whose code and dependencies you
  would run as you, or run the pack in an account or container that holds no secrets. There,
  write the image with `--oci-archive` and push it from where your registry login lives. A build
  with cgo off compiles no C code, but [it is not confined either](#fetch-and-pack-a-go-module).
- **Confine the build.** With `--cgo-confine` too, the kernel's Landlock limits the build:
    - It reads only `/usr`, `/bin`, `/lib`, `/lib64`, the loader's library settings in `/etc`,
      the Go root, the module cache, Go's checksum database files and its own temporary
      directory.
    - It writes only `/dev/null` and that directory. It compiles everything again, without your
      build cache.
    - It cannot connect out over plain TCP. A step before it, which is not confined and compiles
      nothing, downloads the modules with your logins.
    - It gets only these environment variables of yours, so no token such as `GITHUB_TOKEN`:
        - `PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE` and `LC_MESSAGES`
        - the Go settings that a build uses, such as `CC` and `CGO_CFLAGS`, also from `go env -w`
        - `GOGC`, `GOMAXPROCS` and `GOMEMLIMIT`
        - for the compiler and the linker: `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`,
          `OBJC_INCLUDE_PATH`, `LIBRARY_PATH`, `COMPILER_PATH`, `GCC_EXEC_PREFIX`,
          `LD_LIBRARY_PATH`, `LD_RUN_PATH` and `SOURCE_DATE_EPOCH`
        - for pkg-config: `PKG_CONFIG_PATH`, `PKG_CONFIG_LIBDIR`, `PKG_CONFIG_SYSROOT_DIR`,
          `PKG_CONFIG_SYSTEM_INCLUDE_PATH`, `PKG_CONFIG_SYSTEM_LIBRARY_PATH`,
          `PKG_CONFIG_ALLOW_SYSTEM_CFLAGS` and `PKG_CONFIG_ALLOW_SYSTEM_LIBS`
    - It does not get your Go settings for the download (`GOPROXY`, `GONOPROXY`, `GOAUTH`,
      `GOINSECURE`, `GOPRIVATE`, `GOVCS` and a URL in `GOSUMDB`), or your `GOENV`, `GOCACHE`,
      `GOCACHEPROG`, `GOTMPDIR` and `TMPDIR`.
    - If your compiler runs through ccache, ccache is off.

    With `--verbose`, the pack names each variable of yours that the build does not get, or gets
    with another value.

    It needs Linux 6.7 or later with Landlock on, or the pack exits `1` before the download. With
    cgo off, it exits `2`. A compiler, header or library elsewhere, as with Nix, Homebrew or
    conda, fails the build.

- **What the confinement does not stop.** The C code can still copy what the build reads, such
  as a private module in your module cache. If code gets past the compiler flags that Go allows
  and runs, it can, among other things:
    - read the environment variables that the build gets, and see that a file exists
    - change a file's metadata, such as its permissions and times
    - send signals to your other processes
    - accept a TCP connection, and connect with TCP Fast Open on a kernel without its fix
    - use Multipath TCP, UDP and Unix sockets, and act outside the confinement through a socket
      such as Docker's

    A later minor release can stop more of these (see
    [COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md)). The
    packed program is not confined.

- **The host's libc.** The program links against this host's libc, and the image gets the
  same libc, so the two match. For that reason `--cgo` cannot go with `--sysroot`, which
  stages another root's libraries: the pair exits `2`.
- **`$ORIGIN` is `/usr/local/bin`.** A search path that the module sets is read from the program's
  place in the image, not from the temporary directory of the build. So `$ORIGIN/../lib` is
  `/usr/local/lib` on this host.
- **musl hosts.** On x86_64 Alpine, a program that uses cgo comes out as a dynamic musl
  program, which packs by musl's rules. On a host of another architecture whose C compiler
  targets musl, such as arm64 Alpine, the program would be one that scratchsmith cannot pack,
  so `--cgo` is refused before the build, with exit code `1`.
- **Only for a Go source.** `--cgo` or `--cgo-confine` with a path to a file or with `pack github`
  exits `2`, since there is nothing to build.

### Fetch and pack a GitHub release file

`pack github` downloads one file of a GitHub release, by its exact tag, and packs it:

```sh
scratchsmith pack github cli/cli@v2.80.0 \
  --asset gh_2.80.0_linux_amd64.tar.gz \
  --asset-member gh_2.80.0_linux_amd64/bin/gh \
  --sha256 e0afffbf36548194aed8a1bdaf474314857a808b1b1cfa38743e2f4ed6a35b0b
```

- `--asset` is the exact file name: the program itself, or a `.tar.gz` or `.tgz` archive.
- `--asset-member` is the program's path in the archive, needed when there is more than one file.
  Only the program is taken from the archive. Its libraries come from this host or the `--sysroot`
  root. Its `$ORIGIN` is `/usr/local/bin` there. So a library that the archive has in `../lib` is
  looked for in `/usr/local/lib` and then in the default library directories, and a copy found there
  ships in place of the archive's own. To ship the archive's own, or if the library is in none of
  them, unpack the archive yourself and pack the program by its path.
- `--sha256` is required, with or without `sha256:` in front. GitHub shows the hash beside each file
  on the release page. For an older file with no hash, download it, check it, and run `sha256sum`.
  A wrong hash exits `1` before scratchsmith opens the file. The hash proves that you got that
  file, not who made it.

The program sits at `/usr/local/bin/<name>` in the image, and that is the default entrypoint.
`<name>` is the program's file name in the archive. For a file that is the program itself, it is the
`--asset` name, such as `tool-linux-amd64`. `--entrypoint` sets another entrypoint, but it does not
move the program.

The labels and the image name work as with `pack go`, with the repository and tag as source and
version. `latest` exits `2`, because it names no exact release. `--watch`, and a `[hooks]` table that
lists a command, are refused in the same way.

Set `GITHUB_TOKEN` for a private repository or a higher rate limit. It goes only to `api.github.com`.
If `GITHUB_SERVER_URL` or `GITHUB_API_URL` names another server, as on a GitHub Enterprise runner,
scratchsmith does not use the token and prints a warning.
The limits are 500 MB for the file, 2 GB unpacked and 30 minutes for the download. The download fails
sooner if a server does not accept the connection within 30 seconds, or then sends nothing for 60
seconds.

The [`[fetch]` table](configuration.md) can name the same file. A release has a file and a hash for
each architecture, so give each architecture a [profile](configuration.md#profiles). A profile's
`[fetch]` table replaces the base one whole, so each has every key:

```toml
[profile.amd64.fetch]
ecosystem = "github"
source = "cli/cli@v2.80.0"
asset = "gh_2.80.0_linux_amd64.tar.gz"
asset-member = "gh_2.80.0_linux_amd64/bin/gh"
sha256 = "e0afffbf36548194aed8a1bdaf474314857a808b1b1cfa38743e2f4ed6a35b0b"

[profile.arm64.fetch]
ecosystem = "github"
source = "cli/cli@v2.80.0"
asset = "gh_2.80.0_linux_arm64.tar.gz"
asset-member = "gh_2.80.0_linux_arm64/bin/gh"
sha256 = "785a746a7b42baaf42f7d792c9ca1732451a28b78112a1a3b38884156cdeb8a2"
```

```sh
scratchsmith pack --config scratchsmith.toml --profile arm64
```

### Pack against a sysroot

By default the libraries, the loader and the NSS modules come from the host's `/`. With
`--sysroot DIR`, or the `sysroot` key, they come from under `DIR` instead, for example a glibc
root you keep pinned for your builds. If `DIR` is not a directory, the command exits `2`.

```sh
scratchsmith pack --sysroot /srv/glibc-2.39 ./app
scratchsmith graph --sysroot /srv/glibc-2.39 ./app
```

- **Paths.** A chroot is a view in which `DIR` acts as `/`. Scratchsmith reads the paths under
  `DIR` that way. A file read under `DIR` sits in the image at its path without the prefix.
  An `--add-file` or `--add-binary` path under `DIR` is different. With no `DST`, it keeps its full
  host path until 3.0, and `pack` [warns](deprecations.md#sysroot-source-no-dst). So name its place
  in the image: `--add-file DIR/etc/app.conf:/etc/app.conf`.
  [How scratchsmith reads paths under the root](#how-scratchsmith-reads-paths-under-the-root) has
  the rule for each kind of path.
- **Reports.** `pack` and `graph` JSON keep listing the files as they were read, and their
  `sysroot` field names the root (`/` without the flag), so a reader can map a path.
- **Packages.** `--packages` reads the dpkg or rpm database under `DIR`, and the os-release
  there names the distribution.
  [Packages from the database of the root](#packages-from-the-database-of-the-root) has the rules.
- **Extras.** With any `--sysroot`, `--ca-certs`, `--tz`, `--locale` and `--init` take their files
  from the root first. If the root lacks one, the host's file is staged with a warning. The host's
  `localedef` can also build a locale that both lack. For another architecture, `--init` needs the
  root's tini, as
  [Pack for another architecture](#pack-for-another-architecture) says.
- **Another architecture.** [Pack for another architecture](#pack-for-another-architecture) shows
  how to pack an x86_64 or aarch64 binary on a host of the other one.
- **Not yet covered.** With `pack` and a root other than `/`, a musl binary exits `2`, and so does
  a dynamic binary of another architecture than the host's that is neither x86_64 nor aarch64.
  `graph` reads them, except a musl binary that is not x86_64 or whose loader is not
  `ld-musl-x86_64.so.1`. `graph` refuses that one with exit `1`.

<details markdown="1">
<summary markdown="block">

#### How scratchsmith reads paths under the root

</summary>

- Search paths, `RPATH`, `RUNPATH` and the loader's `PT_INTERP` (the loader path that the ELF
  names) are read under `DIR`. So is every link value, so an absolute link inside `DIR` stays
  inside it. These reads of files under `DIR` walk their links the same way:
    - the resolver's read of the loader and of each library
    - the stager's copies, NSS modules, locale files and `--add-file` sources
    - the value of an `--add-file` link that `--symlinks` keeps
    - the os-release that `--packages` copies
    - the copy of the package database that `dpkg-query` and `rpm` read

    So a link swapped into `DIR` during the pack does not lead those reads out of it.

- An entry that starts with `$ORIGIN` is read from the directory of the file that names it. So
  a binary outside `DIR` finds its own libraries beside it, but a program from a source is read
  as a file in `DIR/usr/local/bin`. For a file under `DIR`, `$ORIGIN`
  is that directory as a chroot of `DIR` names it. So for a glibc program, a file at the top of
  `DIR` reads `$ORIGIN-x` as `DIR/-x`, never as a directory beside `DIR`. For a musl program at the
  top of `DIR`, or a library there that is needed as `/liba.so`, `$ORIGIN` is empty. So `$ORIGIN-x`
  is a relative path, and `graph` does not search `DIR/-x`. For a bare `$ORIGIN` there, `graph`
  still searches `DIR`, which the loader does not. An entry such as `/x/$ORIGIN/lib` is read the
  same way first, and then with the `DIR` prefix. The loader does not do that second read.
- A `PT_INTERP` that is not an absolute path names no file under `DIR`, so the pack fails with
  it as an unresolved dependency.
- An absolute `--include` path is read under `DIR`, with or without the `DIR` prefix. The
  prefix can also be a symlink to `DIR`. So a library outside `DIR` is not found that way. A
  relative one is read from the directory of the binary's real file, which can be outside
  `DIR`. For `pack github`, that is `DIR/usr/local/bin`. For `pack go`, it is the temporary directory
  of the build [until 3.0](deprecations.md#go-relative-include).
- The binary, `--add-binary` and `--add-file` paths are host paths. The binary loses the `DIR`
  prefix in the image, and outside `DIR` it keeps its own path. A link at one of these
  paths under `DIR` is followed as a chroot into `DIR` follows it. An absolute link starts again at
  `DIR`, and `..` stops there, so no host file ships. If `DIR` does not have the target of such a
  link, `pack` or `graph` fails with exit `1`.
- Some libraries have other copies: a CPU-tuned copy in a `$PLATFORM` or `glibc-hwcaps`
  directory, a copy for another arch, or one in a directory whose name holds `:`. The notes,
  hints and warnings about such copies follow links the same way. So a link under `DIR` that
  leads out of it names and reads no host file.

</details>

<details markdown="1">
<summary markdown="block">

#### Packages from the database of the root

</summary>

- The database is read with this host's `dpkg-query` or `rpm`. If that tool is missing, the
  message names the one to install.
- A root with no database names no packages. An explicit `report` warns, and an explicit
  `sbom` or `image` fails the pack.
- The tool never opens the database under `DIR`. Scratchsmith copies the files that the tool needs
  to a private directory in `$TMPDIR`, and the tool reads that copy. So nothing in `DIR` can make
  the tool write a file outside the copy, and the lookup does not change `DIR`. Other files in the
  database directory, such as a `DB_CONFIG` file of Berkeley DB, have no effect. A link that leads
  nowhere is left out.
- If `$TMPDIR` is not usable or has too little room for the copy, scratchsmith makes the private
  directory in the first of these that works: the `--no-build` output directory, `/var/tmp`, `/tmp`
  and `/dev/shm`. It skips a place where another user could replace that directory, and a link at one
  of the last three names. `/dev/shm`, and on many systems `/tmp`, keep the copy in memory. If no
  place works, the lookup fails. The directory is removed after the lookup, but
  [can stay behind](#temporary-directories) if a signal ends scratchsmith.
- Scratchsmith refuses some databases, and the error names the file or directory. An explicit
  `sbom` or `image` then fails the pack with exit `1`. Otherwise the report warns and names no
  packages. Fix what the error names, or pack with `--packages none`. It refuses:
    - a link in the database that leads out of `DIR`, or an absolute one, if its target exists in
      `DIR` or on this host. Replace it with the file that it names in `DIR`. A relative link that
      stays in `DIR` is fine.
    - a database directory that scratchsmith cannot list, or a directory one level down in it,
      because it cannot check the links there
    - a FIFO, a socket or a device in place of a database file that the tool reads, also one that
      may be missing, such as an rpm index or dpkg's `triggers/File`. The `info/<package>.list` file
      of a dpkg package is refused only when `dpkg-query` fails on it. In each other refused case,
      the tool does not run on the database. A FIFO, a socket or a device at the name of another
      database format beside a real database, or at `rpmdb.sqlite-wal`, is left out of the copy and
      not refused.
    - files to copy of more than 4 GiB in all
- A damaged rpm database, or one in a format that this host's `rpm` does not know, is treated as
  [on a host](#hosts-with-no-package-database).

</details>

#### A root from a distro image

A distro's container image makes a good root: you can pin it by digest, and it holds the
distro's loader, libraries, NSS modules and package database. Copy one architecture of it
to an OCI archive with [skopeo](https://github.com/containers/skopeo), extract it with
[`unpack`](#unpack-an-image), and pack against the result:

```sh
skopeo --override-arch arm64 copy \
  docker://docker.io/library/debian@sha256:<digest> oci-archive:debian-arm64.oci.tar
scratchsmith unpack debian-arm64.oci.tar ./debian-arm64
scratchsmith pack --sysroot ./debian-arm64 --oci-archive app-arm64.tar ./app
```

- **The digest.** `skopeo inspect --format '{{.Digest}}' docker://docker.io/library/debian:bookworm`
  prints the digest of the image's index, which lists every architecture. With
  `--override-arch`, `skopeo copy` picks one image from that index, so the archive holds a
  single image and `unpack` needs no flag. Leave out `--override-arch` for the host's own
  architecture.
- **Every architecture in one archive.** `skopeo copy --multi-arch all` copies the whole
  index. Then name the image to extract with `unpack --platform linux/arm64`.
- **The root's own programs.** A program inside the root packs at its path in the root, such
  as `scratchsmith pack --sysroot ./debian-arm64 ./debian-arm64/usr/bin/id`.
- **Packages.** The image's dpkg or rpm database comes with it, so `--packages` reads it as
  [Packages from the database of the root](#packages-from-the-database-of-the-root) says.

### Pack for another architecture

Scratchsmith resolves against the host's libraries, so without `--sysroot` it packs a dynamic
binary for the architecture it runs on. With [`--sysroot`](#pack-against-a-sysroot), a
dynamic x86_64 or aarch64 glibc binary packs on a host of the other one, from a root of the binary's
own architecture. A musl binary cannot be packed this way: `pack` exits `2`.

On Debian or Ubuntu, the `gcc-aarch64-linux-gnu` package installs an arm64 root at
`/usr/aarch64-linux-gnu`, which is enough for a program built with that compiler:

```sh
aarch64-linux-gnu-gcc -o app app.c
scratchsmith pack --sysroot /usr/aarch64-linux-gnu --oci-archive app-arm64.tar ./app
```

Scratchsmith writes the loader cache itself, in the target's format, since the host's `ldconfig`
cannot read the target's libraries. The other steps that run a program take it from the root or
name what to install:

- `--strip` runs `<triplet>-strip`, such as `aarch64-linux-gnu-strip`, then `llvm-strip`,
  and exits `2` when neither is installed.
- `--init` takes `tini` from the root, and exits `2` when the root has none.
- `--ca-certs`, `--tz` and `--locale` take their files from the root too. When the root
  lacks one, the host's is staged with a warning. A locale the root lacks comes from this
  host, as its compiled copy or built by its `localedef`, and may not match the root's libc.
- `--smoke` runs the image with `--platform linux/<arch>`, so the runtime needs a static
  qemu-user emulator registered for that architecture with binfmt_misc, such as the
  `qemu-user-static` package or `docker run --privileged --rm tonistiigi/binfmt --install arm64`
  sets up. A `FROM scratch` image holds no emulator, so a dynamic one (as some
  `qemu-user-binfmt` packages register) cannot start in it. With none, the smoke run fails
  with exit code `1` and names the platform.

A static x86_64 or aarch64 binary takes its own architecture (`amd64` or `arm64`) on any host. To
`--strip` a static binary of the other architecture, install `aarch64-linux-gnu-strip` or
`x86_64-linux-gnu-strip`, or `llvm-strip`. Without one, the pack fails with exit `1`, or with exit
`2` if you also pass a `--sysroot` other than `/`.

To make a root of another architecture from a distro image, see
[A root from a distro image](#a-root-from-a-distro-image).

### Multi-arch images

To publish a multi-arch image, run `pack --push` for each architecture, on one runner or a CI
matrix. Then combine the per-arch images into one multi-arch OCI image index with `index`. That is
the daemonless equivalent of `docker manifest create`, with no Docker or buildx:

```sh
# on the amd64 runner
scratchsmith pack --push ghcr.io/you/app:1.0-amd64 ./app
# on the arm64 runner
scratchsmith pack --push ghcr.io/you/app:1.0-arm64 ./app

# then, once both are pushed, assemble the index that consumers pull by one tag
scratchsmith index ghcr.io/you/app:1.0 \
  ghcr.io/you/app:1.0-amd64 \
  ghcr.io/you/app:1.0-arm64
```

With an arm64 root, `--sysroot` packs a dynamic arm64 glibc binary on an amd64 host, and the other
way round, so one runner can pack both halves of an index. See
[Pack for another architecture](#pack-for-another-architecture).

Each source's platform is read from its own image configuration. Nothing is rebuilt, and no
cross-arch resolution happens. The sources must already be pushed, and must live in the
target's repository. An index references its children by digest within one repository, so
this is typically the same repo with a different tag, as above. Add `--sign` to cosign-sign the
index.

If a source is in another registry or repository than the target, `index` exits `2` before it
pushes anything. If a source is itself a multi-arch index, `index` exits `1`. If two sources have
the same platform (os, architecture and variant), `index` exits `1` too.

With `--sign`, name each source by digest. `index` lists the digest the registry serves for each
source. A tag can move, so for a tag that is the image the tag names at that moment. Someone
with push access can swap in another image, and the signature then vouches for it. `pack --push`
reports the digest it pushed in `--format json` only with one of two flags. With `--sign`, the
`signed` field holds it. With `--push-untagged`, the `pushed` field holds it. A plain
`pack --push` reports only the tag.

```sh
scratchsmith index --sign ghcr.io/you/app:1.0 \
  ghcr.io/you/app@sha256:<amd64 digest> \
  ghcr.io/you/app@sha256:<arm64 digest>
```

A tag source with `--sign` still works, and prints one warning line to standard error for each
tag, naming the digest it resolved to. It is deprecated, and 3.0 will refuse it (see
[Deprecations](deprecations.md#index-sign-tag-source)).

#### Check the child images before you sign the index

`index --sign` does not check that anyone signed the images it lists. To check that first, push each
one with `pack --push --sign`, and run this script with the digests from their `signed` fields. Give
`verify` the identity and issuer of the signer you expect (see
[Verifying](verifying.md#verifying-an-image-you-signed-with-pack)):

```sh
set -- \
  'ghcr.io/you/app@sha256:<amd64 digest>' \
  'ghcr.io/you/app@sha256:<arm64 digest>'

for child in "$@"; do
  case "$child" in
    *@sha256:*) ;;
    *) echo "not a digest: $child" >&2; exit 1 ;;
  esac
  scratchsmith verify "$child" \
    --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com || exit 1
done

scratchsmith index --sign ghcr.io/you/app:1.0 "$@"
```

If one child is a tag, has no signature or has another signer, the script exits `1` and pushes no
index. Keep the `|| exit 1`: without it, a shell that does not run with `set -e` goes on and signs.
Do not use tags here, because a tag can move between the check and the signing.

A pass proves that the expected identity signed each digest at some time. It does not prove which
build was signed: an older image from the same workflow passes too, and so does one from another
branch. So take the digests from the `pack` runs of this release, and end the pattern with the ref
that you release from, such as `@refs/heads/main$`.

<details markdown="1">
<summary markdown="block">

#### The `index` JSON report

</summary>

`index --format json` prints one object with four fields:

- `pushed`: the target reference, as you gave it.
- `manifests`: one entry per source, in the order you gave them. Each entry has `source` (the
  reference as you gave it), `platform` (such as `linux/amd64`, read from the source's image
  configuration) and `digest` (the child manifest's `sha256:` digest).
- `signed`: the by-digest reference that `--sign` signed, or `null` without `--sign`.
- `warnings`: a list of warnings about the push, such as a registry that answered with another
  digest. It is empty when there are none. With `--sign`, a digest mismatch fails the command
  instead. The tag-source deprecation goes to standard error, not
  into `warnings`.

</details>

## Inspect and compare

### Inspect the dependency graph

To see the libraries `pack` resolves for the binary, without building an image, run `graph`:

```sh
scratchsmith graph ./app                            # ASCII tree of the resolved deps
scratchsmith graph --format json ./app              # machine-readable adjacency list
scratchsmith graph --include libplugin.so.1 ./app   # add a dlopen'd library, like pack
```

The tree's first line is `binary: `, the binary's file name and, in parentheses, its real path, for
example `binary: app (/work/app)`. The tree shows each library in full the first time. A later
repeat is marked `(*)`, so a shared dependency or a cycle does not print twice. A dependency that
does not resolve is shown as `(missing)`, and `graph` then exits with code 1 after it prints the
tree. If the binary has a loader (`PT_INTERP`) and `graph` finds it, a line after the tree names it.
Any `warning:` lines come last.

`graph` shows the binary's own dependency tree and `--include`. It does not show the NSS modules
(`libnss_files.so.2`, `libnss_dns.so.2` and `libresolv.so.2` by default) or an `--add-binary`
program and its libraries, which `pack` also stages. The pack report lists the NSS modules
under its payload sizes (`size.entries` in `--format json`).

<details markdown="1">
<summary markdown="block">

#### The `graph` JSON report

</summary>

`graph --format json` prints one object with these fields:

| Field | Meaning |
|---|---|
| `root` | The binary's real path |
| `interpreter` | The loader. Null if the binary has none, or if it did not resolve |
| `libc` | `"glibc"` or `"musl"`. Null when `interpreter` is null |
| `sysroot` | The `--sysroot` directory, or `/` |
| `nodes` | The nodes of the graph, with the fields below |
| `missing` | Every soname that did not resolve, and the loader's path if it did not. For a musl program without its loader, the names that the loader itself answers, such as `libc.so` or `libc.musl-x86_64.so.1`, are only in a node's `missing` |
| `warnings` | A line for each library of another ELF class or machine than the binary. Only if one search for the program and all `--include` libraries together is needed to find every library, also one for each object and each library it needs that [the loader can fail to find](#library-only-an-include-finds), or one for the file that Scratchsmith refuses. For a glibc program, also one for each object and each name with a `$` token that it needs, if the library was found at the name as written |

Each node has these fields:

| Field | Meaning |
|---|---|
| `id` | Its real path |
| `name` | The soname the loader searched for, the loader's own file name for its node, or the binary's file name |
| `needs` | The ids of the nodes it needs |
| `missing` | Its own sonames that did not resolve |

</details>

<a id="see-each-decision-with-verbose"></a>

### See each decision with the verbose flag

To see why a library was picked, or where a file was staged, add `--verbose`. It works before
or after the subcommand:

```sh
scratchsmith --verbose pack --no-build -o rootfs ./app
scratchsmith graph --verbose ./app
```

The command then prints one line on standard error for each decision, each starting
`verbose: `. Each line says one of these:

- the directories that an object searches
- the file that a `DT_NEEDED` name (a library that the ELF lists as needed) resolves to, or that
  it is not found, or already loaded
- that a library is missing, or a file is refused, in the order of the loader, so that a second walk
  takes the `--include` libraries together with the program
- for `pack`: the binary, interpreter, libraries and name-service files it stages
- for `pack`: each link it makes
- for `pack`: the directories in the image's `/etc/ld.so.cache` (for musl, the search path file
  it writes)
- for `pack --push`: whether the registry has each blob, or why the check failed, and so
  whether it is uploaded
- for `pack --push`, `index` and `verify`: that the stored username and password are not used,
  because the registry asks for no login
- for `pack go --cgo-confine`: the environment variables that the build does not get, or gets
  with another value

Standard output and every other line stay as they are without the flag, so `--format json` still
prints only JSON. The wording of the `verbose: ` lines is for reading, not parsing, and can change
in any release.

### Diff two builds

To catch image drift, stage two builds and compare their rootfs directories:

```sh
scratchsmith pack --no-build --output old ./app-v1
scratchsmith pack --no-build --output new ./app-v2
scratchsmith diff old new              # files added, removed, changed, mode changes, size delta
scratchsmith diff --exit-code old new  # exit non-zero on any difference (a CI gate)
```

`diff` marks an added file with `+`, a removed file with `-`, and a changed file with `~`.
It also compares permission bits: a regular file or directory in both trees whose mode differs
prints as `~ path (mode 0755 -> 0644)`, so a lost exec bit or a world-writable directory fails
`--exit-code`. A symlink has no mode of its own, so only its target is compared. An empty
directory in only one tree prints as `+ path/ (empty directory)` or `- path/ (empty directory)`.
A directory that holds anything shows through the files in it. `diff` then prints the total
size delta.

Stage both builds on one builder. Two builders with different umasks give trees that differ in mode
although their images are the same, as
[File modes in a staged tree and in the image layer](#file-modes-in-a-staged-tree-and-in-the-image-layer)
explains.

Both arguments must be directories. A file argument, such as an OCI archive, is read as an
empty tree and prints a deprecation warning. 3.0 refuses it. To compare two archives, `unpack`
each one first.

An unpacked tree has no setuid or setgid bits, because `unpack` clears them, and its files belong
to the user who ran `unpack`. So `diff` on two unpacked trees shows neither a file that became setuid
nor a setuid file that got another owner. Compare the `privileged_paths` lists of the two unpacks for
that:

```sh
scratchsmith unpack --format json old.tar old > old.json
scratchsmith unpack --format json new.tar new > new.json
diff <(jq -nac 'input.privileged_paths[]' old.json || echo 'no list in old.json') \
  <(jq -nac 'input.privileged_paths[]' new.json || echo 'no list in new.json')
```

The system's `diff` exits `1` when a line differs, and also when a report is empty or has no such
list, as one from before 2.7. Here `ping` became setuid, `wall` went from setgid to setuid,
and `tool` was setuid already but now belongs to root:

```text
0a1
> {"path":"/usr/bin/ping","mode":"4755","uid":0,"gid":0}
2,3c3,4
< {"path":"/usr/bin/tool","mode":"4755","uid":1000,"gid":1000}
< {"path":"/usr/bin/wall","mode":"2755","uid":0,"gid":5}
---
> {"path":"/usr/bin/tool","mode":"4755","uid":0,"gid":0}
> {"path":"/usr/bin/wall","mode":"4755","uid":0,"gid":5}
```

This does not compare file capabilities, which can also give a program root's rights. `unpack` does
not report them.

A file name that is not valid UTF-8 is escaped whole, in both the text and the JSON output:
its invalid bytes become `\xNN`, and a backslash, a quote or a control character in it is
escaped too.

<details markdown="1">
<summary markdown="block">

#### The `diff` JSON report

</summary>

`--format json` emits the same data for a machine:

| Field | Meaning |
|---|---|
| `added`, `removed` | The added and the removed files, each with `path` and `size` |
| `changed` | A list of the changed paths |
| `mode_changed` | The files whose mode changed, each with `path`, and `before` and `after` as four octal digits |
| `dirs_added`, `dirs_removed` | The empty directories |
| `size_before`, `size_after` | The total file bytes of each tree. A total past 18446744073709551615 (2^64 - 1) shows as that number |

</details>

<details markdown="1">
<summary markdown="block">

#### File modes in a staged tree and in the image layer

</summary>

In a staged rootfs, a directory gets its mode from the umask, and a file keeps the read, write and
execute bits of its source. The staged file belongs to the user who packs, so `pack` clears a
setuid, setgid or sticky bit that the source has, and warns once for each such file. If a file needs
such a bit where you deploy the tree, set its owner and its mode there.

The image layer rewrites the modes, to `0755` for a directory and `0755` or `0644` for a file by its
exec bit. So two staged trees from builders with different umasks, or with a binary at `0775` on one
and `0755` on the other, differ in mode although their images are the same. A sticky directory such
as the `--tmp` `/tmp` keeps `1777` in the layer. Stage both builds on one builder, or compare the
modes that ship: `unpack` both images and diff those trees, which carry the layer's modes without the
setuid and setgid bits.

</details>

### Unpack an image

To audit an image you did not build, extract its OCI archive to a directory:

```sh
scratchsmith unpack app.oci.tar ./rootfs   # apply the layers into ./rootfs
```

`unpack` reads an OCI-layout archive of a container image. That is what `pack --oci-archive` writes,
a skopeo/buildah export, or a `docker save` archive from Docker 25 or later. `unpack` applies each
layer in order. A whiteout is a layer entry that deletes a file from a lower layer, and `unpack`
honors it.

`unpack` reads layers that are gzip-compressed or not compressed. A layer of another type, such
as zstd, stops the unpack with exit code `1`, and the message names the media type. The archive
itself must not be compressed, so decompress an `app.oci.tar.gz` first.

`unpack` creates the target directory if it does not exist. It does not empty the directory, and
it does not check that the directory is empty. Files already there stay and mix with the files of
the image, so an audit or a `diff` of that tree is wrong. Unpack into a new or empty directory.

When the index of the archive lists more than one manifest, `unpack` applies only the first. It
prints a warning on standard error that names its digest, and its platform when the index gives
one. When that first entry is itself an image index, `unpack` exits `1` and points to
`--platform`. To unpack one image of a multi-arch archive, name its platform:

```sh
scratchsmith unpack --platform linux/arm64 app.oci.tar ./rootfs
```

With Docker's containerd image store, a `docker save` archive of a multi-arch image needs
`--platform`. Its index lists every platform of the image, but the archive holds only the images
that were on the host. `unpack` skips a missing image if its index entry names another platform. If
the entry matches the platform that you ask for, or names no platform, `unpack` exits `1`. A
`--platform` with no variant can match several variants, so give the variant, such as `linux/arm/v7`, to
pick the one that the archive holds.

<details markdown="1">
<summary markdown="block">

#### Platform names: aliases, variants and the errors

</summary>

`--platform` takes `os/arch` or `os/arch/variant`. It reads each image's platform from the
index (as `pack --oci-archive` writes). When the index gives none (as archives from scratchsmith
2.3.0 and earlier do), it reads the platform from the image's config. It also looks one level into
a nested image index (as skopeo writes). A `--platform` without a variant matches every variant.
The exceptions are `linux/armhf` and `linux/armel`, which match only `arm/v7` and `arm/v6`.

`--platform` reads arch, variant and OS aliases as Docker does, in the flag and in the archive.
The flag takes lower case. In the archive, the case of the OS, arch and variant does not matter.
These names are the same:

- `x86_64`, `x86-64` and `amd64`
- `aarch64` and `arm64`
- `i386` and `386`, and `i386` keeps no variant, in the flag or the image
- `armhf` and `arm/v7`, whatever variant the flag or the image gives
- `armel` and `arm/v6`, whatever variant the flag or the image gives
- `arm/5` and `arm/v5`, and the same for `6`, `7` and `8`
- `arm64/8`, `arm64/v8.0` and `arm64/v8`
- `arm64/9`, `arm64/9.0`, `arm64/v9.0` and `arm64/v9`
- `macos` and `darwin`

Other variants match only as written, in any case. So `amd64/2` and `amd64/v2` differ.
An image in the archive with no variant has its arch's default: `amd64/v1`, `arm64/v8` and
`arm/v7`. An image with an empty or missing OS reads as `linux`. The flag refuses an empty
part.

So two images that differ only by an alias both match, and `unpack` refuses the archive. When no
image matches, `unpack` exits `1` and names the platforms the archive holds. When more than one
image matches, `unpack` exits `1` too. Beside a name that Docker reads another way, the error
shows that reading, such as `"linux/armhf/v6" (read as "linux/arm/v7")`. It shows the flag's
reading the same way, such as `linux/armhf/v6 (read as "linux/arm/v7")`. When the flag names a
variant, an image's default variant counts as a reading, such as
`"linux/arm" (read as "linux/arm/v7")`. When more than one image matches and their variants differ,
the error also names how Docker reads each one, such as `"linux/arm/v7", "linux/arm/v6"`.

</details>

`unpack` clears the setuid and setgid bits on every file and directory it writes. An untrusted
image cannot then plant a setuid program owned by the user who unpacks it. `unpack` prints one
warning line on standard error for each file or directory in the final image that had one of those
bits, with the mode and the owner that the image gives it. The `privileged_paths` field of
`--format json` lists the same ones. A hard link entry sets the mode and owner of the file it
shares with its target, as Docker does. So a setuid link to a plain file is listed under both
names, and a plain link to a setuid file makes the file plain, so neither name is listed.

`unpack` writes an empty file in place of a device or FIFO, and prints one warning line on standard
error for each one in the final image, with its path and type. It also warns about
[a PAX global header](deprecations.md#a-pax-global-header-whose-name-a-runtime-acts-on) for which some
container runtimes make a directory that the unpacked tree lacks, and about
[an image config that names no layers](deprecations.md#a-layer-that-the-image-config-does-not-name), as
that of an OCI artifact such as a Helm chart.

[What `unpack` refuses in a layer or an archive](#what-unpack-refuses-in-a-layer-or-an-archive)
lists malformed and ambiguous content that `unpack` refuses. Each of these refusals exits `1` and
names what it refused. These can hit honest input:

- an archive that somebody compressed. Decompress it first.
- [a header that `git archive` or GNU tar writes](deprecations.md#a-pax-global-header-whose-name-a-runtime-acts-on),
  the latter with `--pax-option`, if a layer below has a file, directory or link of its name, or if
  `/tmp` (or the `$TMPDIR` of the tar run, or a directory above it) is a symlink in a layer below.
- [rare valid content](deprecations.md#the-layers-that-unpack-applies) in a layer from an unusual tool.
- in rare cases, [a valid archive](deprecations.md#the-archive-that-unpack-reads), such as one that
  `docker save` wrote from two images for one platform.

Apart from that archive, Docker, BuildKit, skopeo and `pack --oci-archive` write no such content. So do
not run a refused image until you know who built it, or that the cause of the refusal is harmless.

`unpack` also refuses these, with exit `1`:

- an entry or a hard link that leaves the target, or that lies beneath a symlink from a lower layer
  (see [How `unpack` applies the layers, and the links that it refuses](#how-unpack-applies-the-layers-and-the-links-that-it-refuses))
- an archive whose `manifest.json` names another image than its `index.json`, or whose `index.json`
  gives one name to two images
  (see [An archive that also holds a `manifest.json` for `docker load`](#an-archive-that-also-holds-a-manifestjson-for-docker-load))

`unpack` applies the limits that [The limits of `unpack`](#the-limits-of-unpack) lists. A limit
also exits `1`, and its error names the limit. The limits are a hard ceiling, not a sign of a
crafted image. An honest image with a layer over 2 GiB, or over 16 GiB in all, cannot be unpacked.

<details markdown="1">
<summary markdown="block">

#### What `unpack` refuses in a layer or an archive

</summary>

`unpack` refuses a layer that holds any of these, and exits `1` before that layer writes or
deletes any file:

- data that is cut short
- data after its end
- a sparse entry
- an entry with a `..` part
- a hard link above the image root
- a malformed PAX record

It also refuses an entry that a container runtime reads another way:

- a header that is neither ustar nor GNU
- a directory, link, device or FIFO entry with a size
- a file entry whose name ends in `/`
- a repeated or empty PAX `path`, `linkpath` or `size`
- a PAX `size` that is not a number or differs from the header's
- an empty GNU long name or link
- in a layer, a name with a zero byte, or a link whose target has one
- a name prefix or mode that Go reads another way
- in a layer, a PAX global header that is malformed, is over 1 MiB, or has
  [a name that a runtime acts on](deprecations.md#a-pax-global-header-whose-name-a-runtime-acts-on)
- in a layer,
  [a hard link that differs from its AUFS file](deprecations.md#a-hard-link-that-differs-from-its-aufs-file)
  (found only as `unpack` writes the layer)

It refuses these whiteouts:

- an opaque whiteout at the image root
- a whiteout and an entry for the same path or beneath it
- a whiteout beneath a file or symlink that the same layer adds, even when the layer also adds a
  directory at that path
- a character device with the number 0:0, which the overlay storage of Docker reads as a whiteout

It refuses these too:

- a layer whose first bytes are a compression format that its media type does not name, because
  runtimes decompress by those bytes
- an image whose config names other layers in `rootfs.diff_ids`, by their digests once decompressed,
  than the manifest lists, because Docker can take a layer that it already stores by that digest, on
  the same lower layers
- an image whose manifest names no config, or whose config the archive lacks
- a config that starts with `{` but is not valid JSON, or whose `diff_ids` is there, not `null`, and not a list of
  strings
- image JSON that gives a key that `unpack` reads in another case, or any key twice, because
  Go-based tools match keys in any case

`unpack` gives each archive entry the name that `docker load` reads, and cleans it as an extracting
tool does, so `/index.json` counts as a second `index.json`. It also refuses these in the archive:

- first bytes that are gzip, zstd, bzip2 or xz data, because `docker load` decompresses such an archive
- a second `manifest.json`
- a name that climbs above the root of the archive
- a link, directory or sparse entry at `index.json`, `manifest.json` or the name of a blob
- an entry beneath a name that an earlier entry stores as a link, because `docker load` with the
  classic image store follows the link
- anything but a plain directory at `blobs/` or `blobs/sha256/`
- a PAX header, other than a global one, that `docker load` cannot split into records
- an entry whose data ends at another place to `docker load` than to `unpack`
- a `manifest.json` that names a path that is not one of the blobs of the archive
- a `repositories` file without a `manifest.json`, because `docker load` of Docker 28 and older, with
  the classic image store, then ignores `index.json`

</details>

<details markdown="1">
<summary markdown="block">

#### The limits of `unpack`

</summary>

| Limit | Value |
|---|---|
| One layer, once decompressed | 2 GiB |
| All layers together, once decompressed | 16 GiB |
| Layers that one manifest lists | 500 |
| Files, directories and links in all, with the parent directories that the path of an entry makes | 4,000,000 |
| The path of one entry or PAX global header, before or after its symlinks resolve | 64 KiB |
| The paths of one layer's entries and whiteouts, and the names of its PAX global headers, in all | 256 MiB |
| Parent directories that one entry makes, or that the path of an entry, whiteout or PAX global header in a layer names | 1,024 |
| The setuid, setgid, restricted directory, device, FIFO and AUFS file paths, the hard link names, and the names of PAX global headers to warn about, with their directories and 160 bytes for each, that `unpack` records, in all | 64 MiB |
| The names of the links that the archive itself stores, and 80 bytes for each link, in all | 64 MiB |
| A GNU long name or long link, a PAX header, or the extension blocks of a sparse entry, in the archive or in a layer | 1 MiB |
| Every byte of the first read of the archive, headers and skipped entries too | the size of the archive file, or 16 GiB for an archive read from a pipe |
| One archive entry | 2 GiB plus 2 MiB (2050 MiB) |
| `index.json`, `manifest.json`, or one image index, manifest or config blob | 4 MiB |

A layer that the manifest lists twice counts twice. Each listing counts at least the stored size
of the layer. So a gzip layer that inflates to less still counts what `unpack` reads.

</details>

`unpack` writes each entry relative to the directory that holds it, so an entry deeper than
the host's path limit (4096 bytes) unpacks. It reaches that directory through `/proc`, which a
container runtime mounts by default. Without `/proc`, `unpack` fails and names the entry.

`unpack` applies the mode of each directory after the last layer, so a directory without owner
write permission, such as `/root` in a Fedora image, unpacks for a user who is not root. Until
then such a directory stays open to its owner, so a failed unpack leaves a tree that its owner
can remove. A finished tree keeps the image's modes, so it may need `chmod -R u+w` before
`rm -rf`.

Combine `unpack` with `diff` to compare two images: unpack both, then run
`scratchsmith diff old new`. [Diff two builds](#diff-two-builds) also shows how to compare setuid
bits and owners. To pack against the root of a distro image, see
[A root from a distro image](#a-root-from-a-distro-image).

<details markdown="1">
<summary markdown="block">

#### The `unpack` JSON report

</summary>

`--format json` prints these fields:

| Field | Meaning |
|---|---|
| `source` | The archive |
| `dir` | Where it was extracted |
| `layers` | How many layers were applied |
| `files` | How many files and symlinks were written |
| `stripped_setid` | The paths in the final image that had a setuid or setgid bit, which `unpack` cleared, a symlink too |
| `privileged_paths` | The same paths without symlinks, on which the bits have no effect. Each has its `path`, `mode` (such as `"4755"`), `uid` and `gid` in the image. An owner is `null` when `unpack` cannot tell it from the entry. Treat `null` as root. A `path` that is not UTF-8 is escaped as in the `diff` report, and a backslash in any other `path` shows as `\\`, so a `path` can differ from its `stripped_setid` entry |

</details>

<details markdown="1">
<summary markdown="block">

#### Temporary files and the disk space that `unpack` needs

</summary>

`unpack` does not hold the archive in memory. It reads the blobs of an archive file where they are.
When it uses a blob of an archive file, it checks the blob's digest again, and refuses a blob that
changed or was cut short after the first check.

`unpack` copies the layer that it applies, decompressed if it is gzip, to a temporary file with no
name, on the file system of the target, and deletes that file before the next layer. An archive
from a pipe cannot be read twice, so `unpack` also keeps its blobs in a temporary file there, and
reads an uncompressed layer from that file without a second copy.

`unpack` does not use `$TMPDIR` for these files. When the target exists and its parent directory is
on the same file system, `unpack` tries that parent directory first. It finds that parent after it
follows symlinks. If it cannot make a file there, it uses the target directory. When the target
does not exist yet, the files are in its nearest existing parent.

The file system of the target needs room for the image and for its largest layer, decompressed. For
an archive from a pipe, it also needs room for the archive. When `unpack` ends, also on an error,
the files are gone. If `unpack` cannot make a file in the last directory that it tries, it stops
with a "making a spool file" error.

Some file systems, such as NFS, cannot make a file with no name. There, each temporary file shows as
a hidden file, such as `.nfs0000000000014a4b00000005`, until `unpack` is done with it. When the
files are in the target directory, that name is in the extracted tree while `unpack` runs. To keep
it out, unpack into a directory whose parent you can write to on the same file system, or into a
new directory such as `out`.

</details>

<details markdown="1">
<summary markdown="block">

#### An archive that also holds a `manifest.json` for `docker load`

</summary>

`unpack` applies one image of `index.json`. `docker load` loads every image that it finds. With the
classic image store, it reads `manifest.json`. With the containerd image store, it reads `index.json`
when the archive has an `oci-layout` file that gives a version, and `manifest.json` otherwise.

`unpack` refuses the archive in these cases:

- `manifest.json` names an image that `index.json` does not name.
- `manifest.json` names a second image for the same platform as the applied image.
- `index.json` gives one name to two images, of which `docker load` keeps only the last one.

For the second case, `unpack` reads the platform from the config of each image, as Docker does. For
the applied image, the platform in `index.json` counts too. `x86_64` is `amd64`. An amd64 host runs a
386 image, and an arm64 host runs an arm one, so each of these pairs counts as one platform.

`docker load` can still load another image than the one that you unpacked:

- An image for another platform in `manifest.json`, as `docker save` of a multi-platform image writes.
  `unpack` warns with its config digest, also with `--platform`. `docker run` does not refuse such an image.
  It prints a warning only when the image does not match the platform of the host.
- Another image of `index.json`, under its own name or none, or for another platform. `unpack` warns
  when `index.json` lists more than one entry, but not with `--platform`.

To check what you run, unpack and load an archive that holds one image.

</details>

<details markdown="1">
<summary markdown="block">

#### How `unpack` applies the layers, and the links that it refuses

</summary>

When a later layer holds an entry for a path that exists, `unpack` replaces that path, as a
container runtime does. A directory over a directory keeps its contents. A symlink that a layer
makes resolves against the target directory as the image's `/` for the later entries of that
layer. So a file that the same layer puts under its `var/run -> /run` lands in `run/`.

`unpack` refuses an entry or hard link that leaves the target, and exits `1`. It also refuses a
layer whose entry or whiteout lies beneath a symlink from a lower layer, because runtimes place it
differently. An overlay runtime stacks each layer as its own directory, so it makes a directory
over the link. Other runtimes follow the link. For example:

1. Layer 1 has `var/run -> /run`.
2. Layer 2 writes `var/run/x`, so `unpack` refuses layer 2.

These cases are fine or need care:

- An entry is fine there when the same layer replaces that path itself earlier in the tar, such
  as a directory over the link.
- A directory over a lower directory, such as `var/` above `var/run`, merges with it and
  replaces nothing.
- A symlink that the same layer adds is followed only while it leads through no symlink from a
  lower layer. If the layer's own link leads through a symlink from a lower layer, `unpack`
  refuses an entry written through it. The same rule covers a hard link to the link of a lower
  layer. `unpack` finds this case only as it writes the layer. So the whiteouts and earlier
  entries of the layer are already applied when it exits `1`.

`unpack` reads every gzip member of a layer, as Docker does. A PAX global header describes
no file, so `unpack` skips each one that it does not refuse. It finds a name in use through a link of
the same layer only as it writes the layer. It also refuses a PAX global header between an extension
header and the entry that it describes, because some tar readers apply the extension header to that
entry and Docker drops it.

</details>

## Automate the pack

### Pack again on every change

While you develop the program that you pack, `--watch` packs it again after each build. It
packs one time, and then packs again each time the binary changes:

```sh
scratchsmith pack --watch ./target/release/app
```

Scratchsmith looks at the binary two times each second. After a change, it waits until the file
is the same on two looks in a row. That keeps most half-written binaries out. If the linker
stalls for longer, the pack of the half-written file fails, and the finished file packs next.
If the binary is gone for five seconds, scratchsmith says so one time and continues to watch.

Each pack prints its text report. To stop, press Ctrl-C. Scratchsmith passes the interrupt to a
running tool or hook, then ends by it. So the exit status is the one your shell gives a process
that Ctrl-C ended.

Only the binary is watched. A change to a library or to an `--add-file` source does not start a
pack. The next pack that the binary starts picks it up. A change to the configuration file is
not picked up at all, because scratchsmith reads that file one time. Stop the watch and start it
again.

If the first pack fails, the command exits with an error, the same as a pack with no `--watch`.
If a later pack fails, scratchsmith prints the error and continues to watch. A build that fails
halfway does not end the watch.

If standard output does not take a report, as with a full disk, scratchsmith prints `error: writing
stdout failed:` with the reason on standard error and continues to watch. The next pack tries to
print its report again. Under GitHub Actions, scratchsmith does not print that line while it watches,
and it drops the reports after the first failed write.

`--watch` works with the default load and with `--oci-archive`. It refuses five things:

- `--push`, and a `push` key from the configuration file unless `--oci-archive` replaces it. A
  registry is not the place for an image from every save.
- `--no-build`. That sink writes into one directory, and a second pack into the same directory
  is an error, because the directory is no longer empty.
- `--format json`. Each pack prints a text report.
- A program from a source (`pack go`, `pack github` or `[fetch]`). It has no file on the host to
  watch.
- [Hooks](#run-your-own-steps-before-and-after-a-pack) from the configuration file, when
  `[hooks]` lists a command to run. A hook that writes the binary would start the next pack.
  Pass `--no-hooks`, or set `enabled = false` in `[hooks]`.

`--watch` is a command-line flag only. It has no key in the configuration file and no input on
the GitHub Action.

### Run your own steps before and after a pack

The `[hooks]` table of the [configuration file](configuration.md#hooks) runs your own
commands around `pack`: `pre-pack` before it, such as a build, and `post-pack` after it, such
as a notice or an upload. Each command is a list that starts with the program, run with no
shell, in the order the list gives:

```toml
binary = "./app"

[hooks]
pre-pack = [["go", "build", "-o", "app", "."]]
post-pack = [["./scripts/notify.sh"]]
```

A config file with hooks makes this host run its commands. Pass `--config` only for a file you
trust. In CI, do not pass it a file from a pull request you have not read.

- **When.** `pre-pack` runs after every check of the flags and the configuration file, before
  the pack reads the binary, so a hook can write the binary. A pack refused for its flags or
  its configuration file runs no hook. Some checks run after `pre-pack`:
    - the checks that read the binary or the `--sysroot` root, such as a musl binary with
      `--nss`, or `--upx --scan-fail-on` on a Go program
    - the check that the `-o` directory is empty

    So `pre-pack` has already run when one of them refuses the pack. The check that the
    `--sysroot` directory exists comes before `pre-pack`, so a hook cannot create the root.
    `post-pack` runs only when the pack succeeded, after every delivery step: the load or push,
    the archive, the signature and the smoke run.

- **Where.** A hook runs in the directory where you run scratchsmith, with scratchsmith's
  environment and one more variable, two for `post-pack`. `SCRATCHSMITH_BINARY` is the
  absolute path of the binary to pack, for both hooks. `SCRATCHSMITH_REPORT` is a file in
  `$TMPDIR` that holds the pack report as `--format json` prints it, for `post-pack` only.
  With the text report, the `packages` field of that file is `null` unless `--packages` or the
  `packages` key names `report`, because the text report leaves `report` out unless you name
  it. The file is removed when the `post-pack` hooks finish, so copy it to keep it. If
  scratchsmith is killed while a `post-pack` hook runs, the file stays behind.
- **Output.** A hook reads no input. Its output goes to standard error, so standard output stays
  the report, and `--format json` stays one JSON value. Scratchsmith prints each command on
  standard error before it runs. In GitHub Actions, a workflow command in hook output does
  nothing, except a line that starts with `::add-mask::` (see [In CI](#in-ci)). Pass a secret to
  a hook in an environment variable, not in its command, since scratchsmith prints the command
  before the hook can mask anything. In GitHub Actions, scratchsmith writes out its own earlier
  lines on standard error before it starts a hook, and `timeout-secs` does not count that wait.
  It also writes out the whole output of a hook before it goes on, however slow the reader is. A
  process that the hook leaves running can keep that output open. It then delays the pack by 5
  seconds after the hook, or by up to 10 if it writes in that time. If it writes later, it can
  delay the pack once more, at the end or before an archive on the same stream. To avoid this,
  send that process's output to a file.
- **Time.** Each command may run for `timeout-secs` seconds, 600 by default. A command past its
  limit is killed with every process in its process group. A process that left the group, as with
  `setsid`, runs on. A signal to scratchsmith, such as Ctrl-C, acts on a hook as on
  [any running tool](#how-scratchsmith-passes-a-signal-on-to-a-running-tool).
- **Failures.** A command that fails, cannot start or runs past its limit stops the hooks
  after it, and the pack exits `1`. A failed `pre-pack` hook stops the pack before it starts.
  After a failed `post-pack` hook the image is already delivered (or, with `--no-build`,
  staged): the report still prints, and the error says where the image went.
- **Turning them off.** `--no-hooks` skips the hooks for one pack. `enabled = false` in
  `[hooks]` turns them off in the file, and in a profile it turns off the base's. The values
  are still checked: `timeout-secs = 0` or an empty command exits `2` even with the hooks off.
- **Not yet.** Hooks run only for `pack`, and in this version not with a program from a
  source (`pack go`, `pack github` or `[fetch]`) or with `--watch`. Each of those fails with exit
  code `2` when `[hooks]` lists a command to run, until you pass `--no-hooks` or set
  `enabled = false`.

### In CI

To pack in a GitHub Actions workflow with the composite action instead of shelling out to the CLI,
see [GitHub Action](github-action.md).

A workflow command is a line, such as `::error::`, that the GitHub Actions runner acts on. When
`GITHUB_ACTIONS` is `true`, as on every GitHub Actions runner, scratchsmith rewrites the
runner's [workflow
commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) in
its output. It also rewrites them in the output of every program it runs, hooks included. Its
output can hold names from the packed binary and its libraries. Without the rewrite, a line such
as `::error::` there acts on the job.

A `::` at the start of a line, after any leading whitespace, becomes `:\u003a`. `##[` anywhere
becomes `#\u0023[`. In `--format json` the change is inside a string, where it reads back as the
same text. So a JSON parser sees the same values. An OCI archive at `/dev/stdout` or
`/dev/stderr` is the exception: it goes past the filter, as
[An archive on a stream in GitHub Actions](#an-archive-on-a-stream-in-github-actions) explains.

In a hook's output, on standard output or standard error, a line that starts with
`::add-mask::` (in lowercase), after any leading whitespace, passes through unchanged. So a hook
that masks a secret still keeps it out of the job log. Every other workflow command, such as
`::group::` and `::notice::`, is rewritten. So a hook that folds its log or annotates the job no
longer does.

scratchsmith's own output, and that of the other programs it runs, keeps no command,
`::add-mask::` included. A mask hides its value inside any text. Without this rule, a name that
printed `::add-mask::sha256:` blanks every job output that holds a digest.

Each line goes out whole, so a hook's line and scratchsmith's never join into one line. A line
longer than 64 KiB is ended there. The other programs that scratchsmith runs can share its standard
error, so a message there over 4096 bytes can mix with their output.

File commands still work: a hook can still write to `$GITHUB_OUTPUT`, `$GITHUB_ENV` and
`$GITHUB_STEP_SUMMARY`.

A failed write to standard output fails the step, as [When output cannot be
written](#when-output-cannot-be-written) explains. With `| head` or `| grep -q`, the step fails only
where `pipefail` is set, as with `shell: bash`. A step with no `shell:` key and no
`defaults.run.shell` runs `bash -e {0}` (or `sh -e {0}` where there is no bash), which has no
`pipefail`.

A container that a `run:` step starts with `docker run`, such as the [`:toolbox`
image](#run-pack-in-a-container-the-toolbox-image), does not see the runner's variables, so pass
`-e GITHUB_ACTIONS` to it. A job-level `container:` or a `uses: docker://` step gets the variable
from the runner.

At the end, scratchsmith waits for its workflow-command filter to write the rest of the output, for
as long as a slow reader takes. So once the output no longer fits in the pipe, a reader that never
reads holds the run until the step's timeout.

<details markdown="1">
<summary markdown="block">

#### The wait at the end of a run, and a lost last line

</summary>

A process that scratchsmith started can outlive the run and keep the stream open. Then the wait
ends after 5 seconds with no progress, or at once when the filter can tell that it gets text from
that process. If the process stayed silent since an earlier wait, such as the one after its hook,
there is no second wait.

If the filter then holds the start of a last line with no line break, that text is lost. When the
wait ended after 5 seconds, scratchsmith reports the loss. On standard output, it prints an error
and exits 1. On standard error, it prints a warning and keeps its exit code. When the wait ended on
the other process's text, scratchsmith reports nothing, because the filter cannot tell whose text
the held line is.

A hook's output is the exception. All of it counts as the hook's, so a lost last line there gets
the warning in this case too. If the last line of standard output is also lost, scratchsmith prints
only that error.

</details>

### Run `pack` in a container: the `:toolbox` image

The `FROM scratch` release image carries the binary and nothing else: no shell, no tools, and no
certificate store. It runs every subcommand that needs no external tool. That is `lint`,
`doctor`, `graph`, `diff`, `unpack`, and `index` without `--sign`, plus the `--version` and
`--completions` flags.
`doctor` is the one that looks like an exception: it probes for each external tool and reports
every one as missing, which is the right answer on an image that carries none.

Two subcommands do not run there. `pack` needs ldconfig for a dynamic glibc binary, plus a
container engine for the default sink and strip, syft or grype for the options that use them.
`verify` needs cosign. The `:toolbox` image below runs both.

<details markdown="1">
<summary markdown="block">

#### Registry certificates in the `FROM scratch` release image

</summary>

`index` reaches a registry over HTTPS, which needs a list of trusted certificate authorities.
On a host with a certificate store, scratchsmith uses that store. This image has none, so
scratchsmith uses the Mozilla root certificates that are compiled into the binary. It prints one
warning to standard error to say so. To use your own certificates, mount a PEM file and set
`SSL_CERT_FILE` to its path. A registry behind a proxy that inspects TLS needs that.

The compiled-in certificates are as new as the scratchsmith release that carries them. A
certificate store on the host gets updates from the operating system. The compiled-in set
changes only with a newer scratchsmith release.

If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, scratchsmith never uses the compiled-in
certificates. If the path that you set gives no certificates, the command fails and names the
variable.

</details>

The `:toolbox` image bundles the `pack` toolchain (ldconfig, strip, syft, grype, cosign,
upx, tini, the docker CLI) on a Wolfi base. With it, `pack` itself runs inside a container.
Wolfi is glibc-based and has no musl loader, so the toolbox packs glibc binaries only. That
image has no dpkg and no rpm database, so `--packages` has no data there. The `packages` field
is `null`. An `image` output that you set fails. If `--sbom` or `--scan` is on, a `sbom` output
that you set fails too. The default stays quiet. The toolbox has no Go either, so `pack go`
exits `1` there and names the missing `go`. Build the program on a host with Go and pack its
path, or run `pack go` on that host.

The build of the image installs the newest Wolfi packages of syft, grype, cosign, strip, upx, tini
and the docker CLI. So the toolbox images of two releases can hold different versions of a tool.

```sh
# Daemonless — no socket needed; write an OCI archive or push straight to a registry.
docker run --rm -v "$PWD:/w" -w /w ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --oci-archive app.oci.tar ./app
docker run --rm -v "$PWD:/w" -w /w \
  -v "$HOME/.docker:/docker:ro" -e DOCKER_CONFIG=/docker \
  ghcr.io/schubydoo/scratchsmith:toolbox pack --push ghcr.io/you/app:1.0 ./app
```

Inside the container, `pack` reads the program's loader and libraries from the toolbox image, not
from your host. So these examples work as written for a static program, or for one whose
libraries the toolbox also has. A dynamic program built on your host usually needs libraries that
the toolbox lacks, and the pack fails with `unresolved dependencies`. Mount the host's root
read-only and pack against it with [`--sysroot`](#pack-against-a-sysroot):

```sh
docker run --rm -v "$PWD:/w" -w /w -v /:/host:ro ghcr.io/schubydoo/scratchsmith:toolbox \
  pack --sysroot /host --oci-archive app.oci.tar ./app
```

The image then gets the host's loader and libraries. To pack a program that is on the host but
not under `/w`, name it under the mount, such as `/host/usr/bin/curl`. `--packages` still names no
packages here, because the toolbox has no `dpkg-query` or `rpm` to read the host's database. The
mount lets the container read every file on the host, so run only an image that you trust this way.

`--push` reads the registry login from the Docker config, so mount one that holds the
credentials themselves. A credential helper on the host is not available inside the container.

Prefer the daemonless sinks (`--push` / `--oci-archive`) in CI. The default sink loads into
a container engine on the host, so mount its socket. That socket is **root-equivalent on the
host**, so use it only where you trust the workflow:

```sh
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/w" -w /w \
  ghcr.io/schubydoo/scratchsmith:toolbox pack ./app
```

Tags: `:toolbox` (the latest `vX.Y.Z` release), `:X.Y.Z-toolbox`, `:X.Y-toolbox`. Verify its
signature as the [verifying docs](verifying.md#the-toolbox-image) show for the toolbox tags.

## Troubleshooting

**The container fails with ``version `GLIBC_2.38' not found`` or
``version `GLIBCXX_3.4.32' not found``.** The binary was built against a newer library than
the one in the image. The pack report warned about it and named the version. Pack on a host
whose library is as new as the one the binary was built against, or against a root that has such a
library, with [`--sysroot`](#pack-against-a-sysroot). See [Quick start](#quick-start).

**The pack fails with `error: cannot pack: unresolved dependencies:`.** scratchsmith did not find a
library that the binary needs. `graph` prints the whole tree and marks each such library
`(missing)`. Give it the same `--include` and `--sysroot` as the pack. If the tree has no
`(missing)`, run `graph` on each `--add-binary` file too, with the same `--sysroot` but no
`--include`. For a musl shared library, use the names in the pack's error instead, because `graph`
reads that file by glibc's rules. With `--verbose`, `graph` also names the directories that each
object searches. See [Inspect the dependency graph](#inspect-the-dependency-graph) and
[See each decision with the verbose flag](#see-each-decision-with-the-verbose-flag).

```sh
scratchsmith graph --verbose ./app
```

If the missing library's name is a relative path, such as `plugins/libplugin.so.1`, the error of
`pack` and `graph` also gives the path that scratchsmith read. That path starts at the directory of
the file that needs the library, with links followed, and not at the current directory. For an
`--include`, that file is the binary. If that file is the program of `pack go` or `pack github`, its
directory is `/usr/local/bin`. A relative `--include` with `pack go` starts at the temporary
directory of the build [until 3.0](deprecations.md#go-relative-include). If a glibc library needs a
name that starts with `$ORIGIN/`, the path starts at the directory where the loader finds that
library, which can hold only a link to it. For a library path in a `--sysroot` root, absolute names
included, the error gives the path as that root sees it, and names the root.

**The container fails with `cannot open shared object file` (glibc) or `Error loading shared library`
(musl), but the pack succeeded.** If the pack warned that the loader opens a path from the working
directory, set the `--workdir` that the warning names. If it warned that a file will not start, do
what that warning says. Otherwise, the program probably opens that library with `dlopen`. See
[Add a library loaded with dlopen](#add-a-library-loaded-with-dlopen).

**You want to know at pack time whether the image starts.** Add `--smoke`. It runs the image once,
and the pack fails if the binary cannot start. See
[which results fail it](#smoke-run-the-image).

```sh
scratchsmith pack --smoke ./app
```

**A script needs the exit code.** See [Exit codes](#exit-codes).

## Reference

### The `pack` JSON report

This section lists the fields of the report that `pack --format json` prints.

The report names the loader the image carries, because the binary's `PT_INTERP` (the ELF entry
that names its loader) chooses that path and not scratchsmith. `--format json` carries it as
`interpreter`, so a job can assert it without unpacking the image. An ELF that carries no
`PT_INTERP` reports null, which is the case for a static binary.

```sh
scratchsmith pack --format json ./app | jq -e '.interpreter == "/lib64/ld-linux-x86-64.so.2"'
```

`libc` names the C library behind that loader: `"glibc"`, `"musl"`, or null with no loader.
`sysroot` names the directory the libraries were read under, which is `/` unless
[`--sysroot`](#pack-against-a-sysroot) is set.

The other fields of the pack report:

- `tag`, `archive`, `pushed`, `staged_dir`: where the image went. The one for the sink you used
  is set and the others are null: the loaded image tag, the `--oci-archive` path, the `--push`
  reference, or the `--no-build` directory.
- `entrypoint`: the packed binary's real path in the image, after symlinks
  (`/usr/local/bin/<name>` for a program from a source). It does not change with `--entrypoint` or
  `--init`.
- `size`: `entries` (each with `path`, `before` and `after` in bytes), `total_before`,
  `total_after`, and the booleans `stripped` and `upx`. It covers the ELF payload: the binary,
  the loader, the libraries and the NSS modules. An `--add-binary` program's libraries are
  included, and the added program itself is not.
- `warnings`: a list of warning lines, empty when there are none. Paths in them are escaped, as
  [How scratchsmith escapes a path in its messages](#how-scratchsmith-escapes-a-path-in-its-messages)
  says, so a file or link name with a newline or a terminal control character cannot forge a line
  or change the terminal. Some warnings go only to standard error,
  such as those of a `--smoke` run, those about the `--output` directory, the one about too little
  room for syft and grype, and some deprecations.
- `smoke_ok`: `true` after a passing `--smoke`, otherwise null.
- `sbom`: the SBOM path with `--sbom`, otherwise null.
- `scan`: with `--scan`, the finding counts `critical`, `high`, `medium`, `low`, `negligible`,
  `unknown` and `total`. Otherwise null.
- `signed`: the by-digest reference that `--sign` signed, otherwise null.
- `packages`: see [The `packages` list in the JSON report](#the-packages-list-in-the-json-report).
- `source`: with `pack go`, `pack github` or `[fetch]`, where the program came from, otherwise
  null. Its fields are `ecosystem` (`go` or `github`), `spec` (the source as given), `name` (the
  module or repository), `version`, `asset` and `asset_member` (for `github`), `digest` (the
  module's `h1:` hash or null, or the release file's `sha256:` hash), `builder` (`host:` and the
  Go version that built it, or `none`) and `verified` (`["user-sha256"]` for `github`,
  `["go-sumdb"]` when the Go checksum database checked the module you named, else empty).

`--format json` also carries `timings`: the time that each phase of the pack took, in
milliseconds. Use it to find the slow part of a pack in CI, or to turn the phases into the spans
of a build trace.

<details markdown="1">
<summary markdown="block">

#### The `timings` object: the time of each phase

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
| `fetch_ms` | Build or download the program (`pack go`, `pack github` or `[fetch]`) |
| `resolve_ms` | Read the binary and resolve its libraries |
| `stage_ms` | Build the root filesystem: libraries, loader, NSS modules (the plugins glibc uses to look up names), extras, added files, locales, strip and UPX, the package lookup, and the copy into `--output` |
| `sbom_ms` | Generate the SBOM (`--sbom`) |
| `scan_ms` | Scan for vulnerabilities (`--scan`) |
| `deliver_ms` | Build the image and load it, write the archive, or push it |
| `smoke_ms` | Smoke-run the image (`--smoke`) |
| `sign_ms` | Sign the image and attest the SBOM (`--sign`) |
| `total_ms` | The whole pack, from the first read of the binary, or from the start of the fetch, to the finished report. Hook run time is not counted |

A phase that did not run is `null`. With `--no-build`, `deliver_ms` is `null`, because no image
is built. The phases add up to a little less than `total_ms`. The text report does not show the
timings.

</details>

### Exit codes

`0` is success, `2` is a usage error (scratchsmith refused the command line, or a value that it
could parse in `scratchsmith.toml`), and `1` is any other failure.
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) has the
full rule and its exceptions.

[When output cannot be written](#when-output-cannot-be-written) covers a failed write of the
output.
[How scratchsmith passes a signal on to a running tool](#how-scratchsmith-passes-a-signal-on-to-a-running-tool)
covers the end by a signal.

### When output cannot be written

If a command cannot write its output to standard output, scratchsmith prints `error: writing stdout
failed:` with the reason on standard error and exits 1. A full disk is one cause. A standard output
that is open only for reading, as with `1< file`, is another. The line and the exit code come at the
end of the command, so a `--push` still completes. `pack --watch` goes on instead (see [Pack again on
every change](#pack-again-on-every-change)).

A write to a closed pipe fails too. When `head` (or `grep -q`) exits before scratchsmith ends its
output, scratchsmith exits 1. When the pipe takes the whole output before `head` exits, no write
fails, so scratchsmith exits 0. With standard output closed (`>&-`), scratchsmith drops the output
and exits 0.

An archive on standard output (`pack --oci-archive /dev/stdout`) is different. A failed write of the
archive fails the pack at once, with `error: writing the OCI archive /dev/stdout:` and the reason.

A usage error still exits 2. clap's own `--help`, `--version` and parse-error text keeps its own exit
code. A message that scratchsmith cannot write to standard error is lost, and the exit code does not
change.

### How scratchsmith escapes a path in its messages

scratchsmith escapes every path that it quotes in its own errors and warnings. This includes a
path you typed, such as an `--output` directory, an `--oci-archive` file, a config file, a binary
that is not there, or the archive and directory of `unpack`.

The `warnings` list in `--format json` holds the same escaped text, so a script that matches a
path in a warning must match the escaped form. The text report also escapes any whole warning line
that still holds a character that breaks or reorders a line.

<details markdown="1">
<summary markdown="block">

#### The escapes and the exceptions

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

### The tools that scratchsmith runs

syft, grype, cosign and ldconfig each have a time limit: syft 15 minutes, grype 30 minutes, cosign
10 minutes, and ldconfig 5 minutes. A run past its limit is stopped, and the pack fails with an
error that names the tool and the limit. For syft, grype, ldconfig and the cosign checks of
`verify` (`cosign verify` and `cosign verify-attestation`), the stop also ends every process in the
tool's process group.
`cosign sign` and `cosign attest` share the terminal, so the stop ends only cosign itself.
grype's limit leaves room for its first run, which downloads its vulnerability database.

syft and grype run with `-vvv` and a private folder in `$TMPDIR` as their `TMPDIR`, if scratchsmith
can make one. It [reads that log](#files-that-syft-and-grype-copy-to-tmpdir).

If the tool fails or reaches its time limit, scratchsmith quotes only warnings, errors and a crash
of the tool from the log. A file name with a line break can make the rest of another entry look like an error, but such
an entry holds file names, not the configuration.

A log file that you set in the configuration of syft or grype gets the whole log. It holds file
names and that configuration, which can include a secret, such as a database URL with a password.

<details markdown="1">
<summary markdown="block">

#### How scratchsmith passes a signal on to a running tool

</summary>

If scratchsmith ends early, the running tool ends too. syft, grype, ldconfig, the cosign checks of
`verify`, `rpmdb --exportdb` (for the rpm package records), the `go install` of `pack go` and each
hook run in a process group of their own. So a terminal's Ctrl-C does not reach them directly.
scratchsmith passes four signals on: SIGINT (Ctrl-C), SIGTERM, SIGHUP (a closed terminal or a
dropped ssh session) and SIGQUIT. It sends the same signal to the tool and to every process in its
process group. They get 2 seconds to clean up and end. Then scratchsmith kills what is left with
SIGKILL and ends by the signal it got. A second Ctrl-C or SIGTERM in those 2 seconds changes nothing.

`cosign sign` and `cosign attest` share the process group of scratchsmith, so a terminal's Ctrl-C
or Ctrl-\ reaches them and the processes they started directly. scratchsmith passes only a SIGTERM
or a SIGHUP on to them, and only to cosign itself. They get the same 2 seconds. A SIGINT or SIGQUIT
that `kill` sends to scratchsmith alone does not reach them, so cosign gets SIGKILL after the
2 seconds.

The container engine's command of a `--smoke` run shares the process group too, and gets the same
signals and the same 2 seconds. The container belongs to the engine, so scratchsmith then removes
it with `rm -f` before it ends.

Ctrl-Z is not passed on. It pauses scratchsmith and the tools in its process group, such as
`cosign sign` or `strip`. The container of a `--smoke` run goes on, and its program can get the
Ctrl-Z from the engine. A tool in a process group of its own runs on. But a tool whose output
scratchsmith reads, such as grype, waits once it has printed a lot. Every time limit goes on in the
pause, and a tool that still runs past its limit is stopped as soon as you resume scratchsmith.

A signal that scratchsmith starts with as ignored, as a background job of a shell does with
SIGINT, stays ignored.

Cancelling a GitHub Actions run stops the step's shell, not scratchsmith. scratchsmith and the tool
go on until they finish, unless the runner's end-of-job cleanup stops them first.

If scratchsmith gets SIGKILL, it can pass nothing on. The kernel kills each tool, but a process
that the tool started runs on until it finishes. The kernel does not kill `rpmdb --exportdb`, by
design: a SIGKILL with no SIGTERM first can leave stale Berkeley DB locks. It ends on its next
write to the closed pipe, or runs on until it finishes. The kernel does not kill the engine's
command of a `--smoke` run, and nothing removes the container. Its name starts with
`scratchsmith-smoke-`, so `docker ps -a --filter name=scratchsmith-smoke-` finds it, and
`docker rm -f` with that name removes it.

scratchsmith can be PID 1 in a container, as in the toolbox image started by `docker run` without
`--init`. There the kernel does not let it end by its own signal. Once a tool or hook has started,
it exits with 128 plus the signal number instead, so 130 for SIGINT and 143 for SIGTERM. Ctrl-Z
does nothing there.

</details>

<details markdown="1">
<summary markdown="block">

#### How an error quotes the messages of a tool

</summary>

These tools quote their messages in the error when they fail:

- syft, grype, `cosign version`, `cosign verify` and `cosign verify-attestation`
- `strip`, `upx`, `ldconfig` and `localedef`
- `dpkg-query`, `rpm` and `rpmdb`
- the engine's `load`
- `go env` and `go version -m` for `pack go`, and `go install -n`, the download before a build with
  `--cgo-confine`

A failed `--smoke` run quotes the container's messages the same way. The quote follows these
rules:

- It holds the last 20 lines of the messages. For syft and grype, these are the
  [warnings, errors and a crash](#the-tools-that-scratchsmith-runs).
- For syft, grype, `ldconfig`, `cosign version`, `cosign verify`, `cosign verify-attestation` or
  `go install -n` stopped at its time limit, it holds the last 10 lines.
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

For the quote in an error, scratchsmith keeps only the last 64 KiB of the messages. When there were
more lines than it quotes, the first quoted line reads `…(N earlier lines)`. A cut line ends in
`…(+N bytes)`, and a tool that printed nothing shows `(no messages)`. A `--packages` lookup that
fails with only a warning puts the tool's lines on one line, separated by ` | `.

</details>

### Registry connections

[Push to a registry](#push-to-a-registry) has the login from the Docker configuration, the
anonymous access and the plain HTTP rule.

`--push`, `index` and `verify` use these time limits:

- Connection: each try to connect to a registry or token host ends after 30 seconds. With no stored
  login, a command tries a silent registry up to three times, so it gives up after up to about
  90 seconds. The error names the endpoint.
  [Logins and token servers](#logins-and-token-servers) says when the command goes on instead.
- Token exchange: if the token host sends nothing for 60 seconds, the token exchange for a login
  fails. So does the request for an anonymous token at a token server on another host.
- Registry reads: there is no limit. A slow upload of a large layer is not cut off. A registry
  that accepts the connection and then sends nothing keeps the command waiting. The one exception is
  the first request with a stored login: after 60 seconds without an answer, the command fails.

If the host has no CA certificate store that works, such as a minimal container, `--push`,
`index` and `verify` use the Mozilla root certificates built into scratchsmith. They print a
warning when they do. To use your own certificates, set `SSL_CERT_FILE`. `pack github` follows the
same rules. The
[`:toolbox` image](#run-pack-in-a-container-the-toolbox-image) sets `SSL_CERT_FILE` to its own
certificates, so scratchsmith does not use the built-in ones there.

<details markdown="1">
<summary markdown="block">

#### Logins and token servers

</summary>

A realm is the token server that a registry names for logins. A login stored as an identity
token (`identitytoken` in the Docker config) is exchanged for an access token at that realm. So
is a username and password, at a registry that asks for a token, as Docker Hub and GHCR do.

scratchsmith sends either one only to an `https` realm, or to a loopback `http` realm for a local
registry. A loopback address, such as `localhost`, points back to your own host. scratchsmith
follows no redirect from the realm. The error names the realm that the registry sent. If it is
your own registry, configure its token service to advertise an `https` realm. You can also run a
local test registry at `127.0.0.1`.

scratchsmith reads the realm from the registry's Bearer challenge by RFC 7235, as oci-client
does. Through 2.6.2 it found the realm by a text search. So for a challenge with a hidden or
repeated realm, the two can find different realms, or only one of them finds a realm. See
[Deprecations](deprecations.md#a-registry-login-challenge-with-a-hidden-or-repeated-realm).

Before scratchsmith uses a stored login, it asks the registry's `/v2/` address for the challenge,
without the login. It follows up to 10 redirects there, until an answer holds a challenge. The last
answer decides what happens to the login, and no later one sends it to another address:

- A Bearer challenge: the token exchange, even if the registry offers Basic too. If a redirect led
  through an `http` address, other than a loopback one for a local registry, the command fails with
  exit code 1. Make the registry, or the proxy before it, redirect to `https`.
- Another challenge, such as Basic: the registry itself gets the username and password, as Basic
  auth.
- No challenge: scratchsmith goes on without the username and password. If the command then fails
  with a `401`, configure the registry to answer `/v2/` with a `WWW-Authenticate` header. With
  `--verbose`, a line says that the login is not used.

An identity token needs a Bearer challenge. Without one, the command fails with exit code 1.

A try fails on a 429 or 5xx answer with no challenge, on a redirect to an address that gives no
answer, and, after the first try, on a registry that gives no answer. scratchsmith then asks again, up
to three times, with pauses of 3.25 seconds in all, plus the time of each try. If a 429 or 5xx answer
asks for a longer pause in seconds with a `Retry-After` header, that pause is as long as it asks, up to
10 seconds. It does not ask again if the certificate is not trusted, or if a redirect leads to an address
that is not `http` or `https`. If the last try fails with a username and password, it prints a warning
and goes on without them. Except at Docker Hub, it then asks `/v2/` once more, to see where to get an
anonymous token.

A registry can redirect any later request, for example to a blob store. scratchsmith follows up to 10
redirects and keeps the login, or the token it got for it, only while they stay at the scheme, host
and port of the registry. The first redirect to another address drops it for the rest of that
request. See [Deprecations](deprecations.md#login-after-a-second-redirect).

Without a login, scratchsmith asks a token server on another host than the registry for an anonymous
token. If that fails, it prints a warning with the reason and goes on without a token. The command then
fails only if the registry needs one. At Docker Hub, or a token server at the registry's own address,
there is no such warning: a token that the server refuses fails the command.

If the token exchange fails, the command fails with exit code 1. The exception is a username and
password whose realm scratchsmith found only behind a redirect of `/v2/` or after a failed try. Then
it prints a warning and goes on without them, unless the realm answered with a redirect.

A failed exchange shows at most the first 1 KiB of the token host's answer, escaped. Any other
error that quotes a registry's answer, from `--push`, `index` or `verify`, shows it the same
way.

These errors and warnings show a URL without its query, its fragment and its user info. The query of
a signed storage address is a short-lived credential. This covers scratchsmith's own messages. A
message of cosign that scratchsmith passes on keeps its URLs as cosign wrote them.

scratchsmith reads at most 1 MiB of a token server's answer. With a larger answer, the token exchange
fails.

</details>

### Temporary directories

`pack` puts these files in directories under `$TMPDIR` (or `/tmp`): the staged image or `--no-build`
rootfs, the archive it hands the engine, the default `sbom.json` until it is whole (beside `sbom.json`, if the pack stages in the output
directory and it can), the SBOM that `--sign` attests, the rpm database for `--packages`, the copy of the package
database under `--sysroot`, what syft and grype unpack or copy, and the program of `pack go` or
`pack github`. Only your user can open them (mode 0700, and 0600 for the archive), whatever your
umask. If there is no room for the rootfs, a `--no-build` pack
[stages it in the output directory](#stage-a-rootfs-directory-and-build-no-image). If `$TMPDIR`
cannot take the copy of the package database, that copy goes to
[another place](#packages-from-the-database-of-the-root). The program of
`pack go` or `pack github` must fit under `$TMPDIR`, beside what the build or the download needs
there, or the pack exits `1`.

With a kept link, [the tree that syft and grype read](#links-in-the-sbom-and-the-scan) is a `.tmp*`
directory in the private folder of the stage. If the pack stages in the output directory itself, it is
`DIR/.tmp*`, or in `/var/tmp` or `/tmp` if other users can write to `DIR`. If a place cannot hold each
file and link, `pack` tries the next one. For a private stage, the next places are `$TMPDIR`, `/var/tmp`
and `/tmp`. For a stage in `DIR`, they are `/var/tmp` and `/tmp`. The tree is gone when the two tools
end, but it can stay behind if a signal ends scratchsmith while one of them runs, or if `pack` cannot
remove it, which is a warning. You can remove it.

`pack github` also keeps the release file there, up to 500 MB, until it has taken the program out,
so both must fit at once.
That file has no name, so it is gone when scratchsmith ends, however it ends.

If a signal ends scratchsmith, its directories can stay behind, and so can an `--output` directory
that is empty, partly filled, or complete but not yet scanned, or a `.tmp*` file or directory beside the
default `sbom.json`. Remove the output directory before you pack again. The directory of the program
is `scratchsmith-go-*` or `scratchsmith-github-*`. The second holds up to 2 GB. The copy of a package
database is `scratchsmith-db-*`, and it can also be in
[one of the other places](#packages-from-the-database-of-the-root). You can remove that copy and the
directories under `$TMPDIR` too.
