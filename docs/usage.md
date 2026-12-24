# Usage

This page shows how to use the `scratchsmith` command line. To install it, see
[Installation](installation.md). [Configuration](configuration.md) lists the keys of
`scratchsmith.toml`, and [GitHub Action](github-action.md) shows the composite action.

This page has the first two parts and Troubleshooting. Each other part has a page of its own:

- [Quick start](#quick-start): pack a binary, run the image, and find the section for a task.
- [Choose where the image goes](#choose-where-the-image-goes): a container engine, a rootfs
  directory, an OCI archive or a registry, and the signature of a pushed image.
- [Configure the image](configure-image.md): what the image runs, and the files that you add
  to it.
- [Check the image](check-image.md): the SBOM, the vulnerability
  scan, the smoke run and the gates.
- [Other programs and platforms](platforms.md): a musl binary, a [Go module](pack-go.md), a
  sysroot, another architecture and a multi-arch image.
- [Inspect and compare](inspect.md): `graph`, `--verbose`, `diff` and `unpack`.
- [Automate the pack](ci.md): `--watch`, hooks, CI and the `:toolbox` image.
- [Troubleshooting](#troubleshooting): a pack or a container that fails.
- [Reference](reference.md): the `pack` JSON report, the exit codes, the messages, the time limits and the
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
| Set the entrypoint, the arguments, the environment or the user | [Image metadata and entrypoint](configure-image.md#image-metadata-and-entrypoint) |
| Add CA certificates, a `/tmp`, a file or a program | [Configure the image](configure-image.md) |
| Write an SBOM, scan for vulnerabilities, or fail the build on a gate | [Check the image](check-image.md) |
| Check at pack time that the image starts (`--smoke`) | [Smoke-run the image](check-image.md#smoke-run-the-image) |
| Pack an arm64 binary on an amd64 host, or the other way round | [Pack for another architecture](platforms.md#pack-for-another-architecture) |
| Publish the images of two architectures under one tag | [Multi-arch images](platforms.md#multi-arch-images) |
| Build a Go program from its module and pack it | [Fetch and pack a Go module](pack-go.md#fetch-and-pack-a-go-module) |
| Pack a program from a GitHub release | [Fetch and pack a GitHub release file](pack-go.md#fetch-and-pack-a-github-release-file) |
| Extract an image that you did not build | [Unpack an image](inspect.md#unpack-an-image) |
| Move the temporary files of a pack to another file system (`$TMPDIR`) | [Temporary directories](reference.md#temporary-directories) |
| Pack in GitHub Actions or inside a container | [In CI](ci.md#in-ci), [Run `pack` in a container](ci.md#run-pack-in-a-container-the-toolbox-image) |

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

Scratchsmith stages in a [private folder](reference.md#temporary-directories) first, and then copies the tree.
syft and grype read it in the private folder. If your syft or grype runs in a container and sees
only some folders, set `TMPDIR` to one of them, or the pack runs twice. Name such a folder by its path,
not by `$PWD`: they [can start in another directory](check-image.md#the-configuration-of-syft-and-grype).

If something else changes the output directory while the pack runs, the pack
[can fail](security-changes.md#output-directory-that-changes-while-pack-runs), so use a directory that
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
  `--packages image`. syft and grype [copy files there](check-image.md#files-that-syft-and-grype-copy-to-tmpdir),
  and on an rpm host, rpmdb builds the database of the package records there.
- the copy in the output directory

When the pack stages in the output directory itself, it does not look for changes by something else.
So this is [deprecated](deprecations.md#output-staged-in-place) when another user can change the
output directory.

A second run does not build or download the program of `pack go` or `pack github` again. That
program has no such fallback. Without a writable `$TMPDIR` that [has room for it](reference.md#temporary-directories),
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

[Registry connections](reference.md#registry-connections) has the time limits, the token rules and the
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
  [private folder](reference.md#temporary-directories) in `$TMPDIR`, which cosign must be able to read.

`index --sign` works the same way. Give `index --sign` its sources by digest: a tag source warns,
as [Multi-arch images](platforms.md#multi-arch-images) explains.

cosign signs and attests with your terminal's standard input, and scratchsmith shows its messages on
standard error as they come, each line behind `|`, with [its
escapes](reference.md#how-an-error-quotes-the-messages-of-a-tool). Outside CI, keyless signing prints a login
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

## Troubleshooting

**The container fails with ``version `GLIBC_2.38' not found`` or
``version `GLIBCXX_3.4.32' not found``.** The binary was built against a newer library than
the one in the image. The pack report warned about it and named the version. Pack on a host
whose library is as new as the one the binary was built against, or against a root that has such a
library, with [`--sysroot`](platforms.md#pack-against-a-sysroot). See [Quick start](#quick-start).

**The pack fails with `error: cannot pack: unresolved dependencies:`.** scratchsmith did not find a
library that the binary needs. `graph` prints the whole tree and marks each such library
`(missing)`. Give it the same `--include` and `--sysroot` as the pack. If the tree has no
`(missing)`, run `graph` on each `--add-binary` file too, with the same `--sysroot` but no
`--include`. For a musl shared library, use the names in the pack's error instead, because `graph`
reads that file by glibc's rules. With `--verbose`, `graph` also names the directories that each
object searches. See [Inspect the dependency graph](inspect.md#inspect-the-dependency-graph) and
[See each decision with the verbose flag](inspect.md#see-each-decision-with-the-verbose-flag).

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
[Add a library loaded with dlopen](configure-image.md#add-a-library-loaded-with-dlopen).

**You want to know at pack time whether the image starts.** Add `--smoke`. It runs the image once,
and the pack fails if the binary cannot start. See
[which results fail it](check-image.md#smoke-run-the-image).

```sh
scratchsmith pack --smoke ./app
```

**A script needs the exit code.** See [Exit codes](reference.md#exit-codes).

## Moved sections

These sections were on this page before.

<div class="moved" markdown="1">

- <a id="an-archive-on-a-stream-in-github-actions"></a>[An archive on a stream in GitHub Actions](ci.md#an-archive-on-a-stream-in-github-actions)
- <a id="configure-the-image"></a>[Configure the image](configure-image.md)
- <a id="image-metadata-and-entrypoint"></a>[Image metadata and entrypoint](configure-image.md#image-metadata-and-entrypoint)
- <a id="the-warning-for-a-binary-path-that-is-a-link-to-another-name"></a>[The warning for a binary path that is a link to another name](configure-image.md#the-warning-for-a-binary-path-that-is-a-link-to-another-name)
- <a id="add-ca-certificates-or-the-time-zone"></a>[Add CA certificates or the time zone](configure-image.md#add-ca-certificates-or-the-time-zone)
- <a id="add-a-writable-tmp"></a>[Add a writable /tmp](configure-image.md#add-a-writable-tmp)
- <a id="add-an-init"></a>[Add an init](configure-image.md#add-an-init)
- <a id="add-a-host-file"></a>[Add a host file](configure-image.md#add-a-host-file)
- <a id="add-a-program-with-its-libraries"></a>[Add a program with its libraries](configure-image.md#add-a-program-with-its-libraries)
- <a id="an-added-shared-library-its-libc-its-libraries-and-the-smoke-run"></a>[An added shared library: its libc, its libraries and the smoke run](configure-image.md#an-added-shared-library-its-libc-its-libraries-and-the-smoke-run)
- <a id="add-a-library-loaded-with-dlopen"></a>[Add a library loaded with dlopen](configure-image.md#add-a-library-loaded-with-dlopen)
- <a id="library-only-an-include-finds"></a>[A library that only an `--include` file finds](configure-image.md#library-only-an-include-finds)
- <a id="keep-a-symlink-as-a-symlink"></a>[Keep a symlink as a symlink](configure-image.md#keep-a-symlink-as-a-symlink)
- <a id="stage-a-locale"></a>[Stage a locale](configure-image.md#stage-a-locale)
- <a id="trim-the-nss-modules"></a>[Trim the NSS modules](configure-image.md#trim-the-nss-modules)
- <a id="supply-chain-output-smoke-run-and-size-gates"></a><a id="check-the-image-sbom-scan-smoke-run-and-gates"></a>[Check the image: SBOM, scan, smoke run and gates](check-image.md)
- <a id="scan-for-vulnerabilities"></a>[Scan for vulnerabilities](check-image.md#scan-for-vulnerabilities)
- <a id="files-that-syft-and-grype-copy-to-tmpdir"></a>[Files that syft and grype copy to `$TMPDIR`](check-image.md#files-that-syft-and-grype-copy-to-tmpdir)
- <a id="files-without-owner-read-access"></a>[Files without owner read access](check-image.md#files-without-owner-read-access)
- <a id="links-in-the-sbom-and-the-scan"></a>[Links in the SBOM and the scan](check-image.md#links-in-the-sbom-and-the-scan)
- <a id="the-configuration-of-syft-and-grype"></a>[The configuration of syft and grype](check-image.md#the-configuration-of-syft-and-grype)
- <a id="compress-with-upx"></a>[Compress with UPX](configure-image.md#compress-with-upx)
- <a id="name-the-packages-behind-the-bundled-files"></a>[Name the packages behind the bundled files](check-image.md#name-the-packages-behind-the-bundled-files)
- <a id="the-report"></a><a id="the-packages-list-in-the-json-report"></a>[The `packages` list in the JSON report](check-image.md#the-report)
- <a id="the-sbom-and-the-image"></a><a id="the-package-records-for-the-sbom-and-the-image"></a>[The package records for the SBOM and the image](check-image.md#the-sbom-and-the-image)
- <a id="when-the-package-records-cannot-be-written"></a>[When the package records cannot be written](check-image.md#when-the-package-records-cannot-be-written)
- <a id="hosts-with-no-package-database"></a>[Hosts with no package database](check-image.md#hosts-with-no-package-database)
- <a id="smoke-run-the-image"></a>[Smoke-run the image](check-image.md#smoke-run-the-image)
- <a id="check-the-hardening-of-a-binary"></a>[Check the hardening of a binary](check-image.md#check-the-hardening-of-a-binary)
- <a id="gate-on-libraries"></a>[Gate on libraries](check-image.md#gate-on-libraries)
- <a id="limit-the-size-of-the-image"></a>[Limit the size of the image](configure-image.md#limit-the-size-of-the-image)
- <a id="other-programs-and-platforms"></a>[Other programs and platforms](platforms.md)
- <a id="pack-a-musl-binary"></a>[Pack a musl binary](platforms.md#pack-a-musl-binary)
- <a id="fetch-and-pack-a-go-module"></a>[Fetch and pack a Go module](pack-go.md#fetch-and-pack-a-go-module)
- <a id="how-pack-go-builds-environment-time-limit-and-signals"></a>[How `pack go` builds: environment, time limit and signals](pack-go.md#how-pack-go-builds-environment-time-limit-and-signals)
- <a id="build-with-cgo"></a>[Build with cgo](pack-go.md#build-with-cgo)
- <a id="fetch-and-pack-a-github-release-file"></a>[Fetch and pack a GitHub release file](pack-go.md#fetch-and-pack-a-github-release-file)
- <a id="pack-against-a-sysroot"></a>[Pack against a sysroot](platforms.md#pack-against-a-sysroot)
- <a id="how-scratchsmith-reads-paths-under-the-root"></a>[How scratchsmith reads paths under the root](platforms.md#how-scratchsmith-reads-paths-under-the-root)
- <a id="packages-from-the-database-of-the-root"></a>[Packages from the database of the root](platforms.md#packages-from-the-database-of-the-root)
- <a id="a-root-from-a-distro-image"></a>[A root from a distro image](platforms.md#a-root-from-a-distro-image)
- <a id="pack-for-another-architecture"></a>[Pack for another architecture](platforms.md#pack-for-another-architecture)
- <a id="multi-arch-images"></a>[Multi-arch images](platforms.md#multi-arch-images)
- <a id="check-the-child-images-before-you-sign-the-index"></a>[Check the child images before you sign the index](platforms.md#check-the-child-images-before-you-sign-the-index)
- <a id="the-index-json-report"></a>[The `index` JSON report](platforms.md#the-index-json-report)
- <a id="inspect-and-compare"></a>[Inspect and compare](inspect.md)
- <a id="inspect-the-dependency-graph"></a>[Inspect the dependency graph](inspect.md#inspect-the-dependency-graph)
- <a id="the-graph-json-report"></a>[The `graph` JSON report](inspect.md#the-graph-json-report)
- <a id="see-each-decision-with-verbose"></a><a id="see-each-decision-with-the-verbose-flag"></a>[See each decision with the verbose flag](inspect.md#see-each-decision-with-verbose)
- <a id="diff-two-builds"></a>[Diff two builds](inspect.md#diff-two-builds)
- <a id="the-diff-json-report"></a>[The `diff` JSON report](inspect.md#the-diff-json-report)
- <a id="file-modes-in-a-staged-tree-and-in-the-image-layer"></a>[File modes in a staged tree and in the image layer](inspect.md#file-modes-in-a-staged-tree-and-in-the-image-layer)
- <a id="unpack-an-image"></a>[Unpack an image](inspect.md#unpack-an-image)
- <a id="platform-names-aliases-variants-and-the-errors"></a>[Platform names: aliases, variants and the errors](inspect.md#platform-names-aliases-variants-and-the-errors)
- <a id="what-unpack-refuses-in-a-layer-or-an-archive"></a>[What `unpack` refuses in a layer or an archive](inspect.md#what-unpack-refuses-in-a-layer-or-an-archive)
- <a id="the-limits-of-unpack"></a>[The limits of `unpack`](inspect.md#the-limits-of-unpack)
- <a id="the-unpack-json-report"></a>[The `unpack` JSON report](inspect.md#the-unpack-json-report)
- <a id="temporary-files-and-the-disk-space-that-unpack-needs"></a>[Temporary files and the disk space that `unpack` needs](inspect.md#temporary-files-and-the-disk-space-that-unpack-needs)
- <a id="an-archive-that-also-holds-a-manifestjson-for-docker-load"></a>[An archive that also holds a `manifest.json` for `docker load`](inspect.md#an-archive-that-also-holds-a-manifestjson-for-docker-load)
- <a id="how-unpack-applies-the-layers-and-the-links-that-it-refuses"></a>[How `unpack` applies the layers, and the links that it refuses](inspect.md#how-unpack-applies-the-layers-and-the-links-that-it-refuses)
- <a id="automate-the-pack"></a>[Automate the pack](ci.md)
- <a id="pack-again-on-every-change"></a>[Pack again on every change](ci.md#pack-again-on-every-change)
- <a id="run-your-own-steps-before-and-after-a-pack"></a>[Run your own steps before and after a pack](ci.md#run-your-own-steps-before-and-after-a-pack)
- <a id="in-ci"></a>[In CI](ci.md#in-ci)
- <a id="the-wait-at-the-end-of-a-run-and-a-lost-last-line"></a>[The wait at the end of a run, and a lost last line](ci.md#the-wait-at-the-end-of-a-run-and-a-lost-last-line)
- <a id="run-pack-in-a-container-the-toolbox-image"></a>[Run `pack` in a container: the `:toolbox` image](ci.md#run-pack-in-a-container-the-toolbox-image)
- <a id="registry-certificates-in-the-from-scratch-release-image"></a>[Registry certificates in the `FROM scratch` release image](ci.md#registry-certificates-in-the-from-scratch-release-image)
- <a id="reference"></a>[Reference](reference.md)
- <a id="the-pack-json-report"></a>[The `pack` JSON report](reference.md#the-pack-json-report)
- <a id="the-timings-object-the-time-of-each-phase"></a>[The `timings` object: the time of each phase](reference.md#the-timings-object-the-time-of-each-phase)
- <a id="exit-codes"></a>[Exit codes](reference.md#exit-codes)
- <a id="when-output-cannot-be-written"></a>[When output cannot be written](reference.md#when-output-cannot-be-written)
- <a id="how-scratchsmith-escapes-a-path-in-its-messages"></a>[How scratchsmith escapes a path in its messages](reference.md#how-scratchsmith-escapes-a-path-in-its-messages)
- <a id="the-escapes-and-the-exceptions"></a>[The escapes and the exceptions](reference.md#the-escapes-and-the-exceptions)
- <a id="the-tools-that-scratchsmith-runs"></a>[The tools that scratchsmith runs](reference.md#the-tools-that-scratchsmith-runs)
- <a id="how-scratchsmith-passes-a-signal-on-to-a-running-tool"></a>[How scratchsmith passes a signal on to a running tool](reference.md#how-scratchsmith-passes-a-signal-on-to-a-running-tool)
- <a id="how-an-error-quotes-the-messages-of-a-tool"></a>[How an error quotes the messages of a tool](reference.md#how-an-error-quotes-the-messages-of-a-tool)
- <a id="registry-connections"></a>[Registry connections](reference.md#registry-connections)
- <a id="logins-and-token-servers"></a>[Logins and token servers](reference.md#logins-and-token-servers)
- <a id="temporary-directories"></a>[Temporary directories](reference.md#temporary-directories)

</div>
