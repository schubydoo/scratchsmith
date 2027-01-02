# Usage

This page shows how to pack a program and where the image can go. To install scratchsmith, see
[Installation](installation.md).

Some sections are closed at first. Select the title of a section to open it.

## Quick start

You need a compiled Linux program and a running Docker. Pack the program, and run the image:

```sh
scratchsmith pack ./app
docker run --rm scratchsmith/app:packed --version
```

The words after the image name are arguments for your program. If it has no `--version`, leave that
out. To try scratchsmith without a program of your own, pack `/usr/bin/id` and run
`scratchsmith/id:packed`.

The program sees a file of your host only with `-v`, and piped input only with `-i`. The program runs as user
`65532`, which must be able to read the file:

```sh
cat input.txt | docker run --rm -i -v "$PWD/data.json:/data.json" scratchsmith/app:packed /data.json
```

What you get:

- **The name.** The image is `scratchsmith/<name>:packed`. `<name>` is the file name in lowercase,
  with `-` for a character that an image name cannot hold. `pack` has no flag for another local
  name. Use `docker tag scratchsmith/app:packed you/app:1.0`, or push with `--push <reference>`.
- **The libraries.** They come from the host that runs `pack`. If the program runs on this host, you can
  normally pack it here. If the C or C++ libraries of the host (glibc, libstdc++, libgcc_s) are older than
  the ones that the program was built with, the container can fail with
  ``version `GLIBC_2.38' not found``.
- **The user.** The program runs as user `65532`, not as root.
- **Not in it.** The image has no shell, no CA certificates and no `/tmp`. Your configuration files
  and plugins are not in it. The table below shows how to add them. Besides the program and its
  libraries, the image has only small system files, such as `/etc/passwd`, and for glibc the modules
  for name lookups.

`pack` loads the image into Docker. To send it to another place, see
[Choose where the image goes](#choose-where-the-image-goes). If something fails, see
[Troubleshooting](#troubleshooting).

<details markdown="1">
<summary markdown="block">

#### The full rule for the image name

</summary>

`<name>` is the file name in lowercase. Each character that an image name cannot hold becomes `-`. A
run of separators that an image name cannot hold becomes one `-`, and a separator at the start or
the end is dropped. If no letter or digit is left, `<name>` is `image`.

</details>

### Find your task

| Task | Section |
|---|---|
| Add CA certificates, for a program that uses HTTPS (`--ca-certs`) | [Add CA certificates or the time zone](configure-image.md#add-ca-certificates-or-the-time-zone) |
| Add a file, a program or a `/tmp` | [Configure the image](configure-image.md) |
| Find and add a plugin that the program opens (`--include`) | [Add a library loaded with dlopen](configure-image.md#add-a-library-loaded-with-dlopen) |
| Set the entrypoint, the arguments, the environment or the user | [Image metadata and entrypoint](configure-image.md#image-metadata-and-entrypoint) |
| Keep the settings in a file | [Configuration](configuration.md) |
| Pack a service that listens on a port | [Pack a service](configuration.md#pack-a-service) |
| Make the image of a Rust, Go or other program smaller (`--strip`, `--upx`), or limit its size | [Make the image smaller](configure-image.md#make-the-image-smaller), [Limit the size of the image](configure-image.md#limit-the-size-of-the-image) |
| Load with podman or nerdctl (`--runtime`) | [Load the image into a container engine](#load-the-image-into-a-container-engine) |
| Write a directory or an archive, with no Docker (`--no-build`, `--oci-archive`) | [Stage a rootfs directory](#stage-a-rootfs-directory-and-build-no-image), [Write an OCI archive](#write-an-oci-archive) |
| Push and sign (`--push`, `--sign`, `--push-untagged`) | [Push to a registry](#push-to-a-registry), [Sign the pushed image](#sign-the-pushed-image), [Push without a tag](#push-without-a-tag) |
| Show the packages on Docker Hub and in docker scout (`--push-docker-sbom`) | [Push the SBOM for Docker](#push-the-sbom-for-docker) |
| Attach a signed record of the Go module or release file (`--provenance`) | [Provenance](provenance.md#attach-a-record) |
| Check that the image starts (`--smoke`) | [Smoke-run the image](check-image.md#smoke-run-the-image) |
| Write an SBOM, or scan the image | [Write an SBOM](check-image.md#write-an-sbom), [Scan for vulnerabilities](check-image.md#scan-for-vulnerabilities) |
| Fail a CI job on a vulnerability, a library or a size | [Security gates in CI](check-image.md#security-gates-in-ci) |
| Pack your own Go code | [Pack your own Go code](pack-go.md#pack-your-own-go-code) |
| Build a published Go module and pack it | [Fetch and pack a Go module](pack-go.md#fetch-and-pack-a-go-module) |
| Build a published Go module for arm64 on amd64, or the other way round | [Build for another platform](pack-go.md#build-for-another-platform) |
| Pack a program from a GitHub release | [Fetch and pack a GitHub release file](pack-go.md#fetch-and-pack-a-github-release-file) |
| Pack a program from Alpine | [Pack a musl binary](platforms.md#pack-a-musl-binary) |
| Pack for arm64 on amd64, or the other way round | [Pack for another architecture](platforms.md#pack-for-another-architecture) |
| Publish two architectures under one tag | [Multi-arch images](platforms.md#multi-arch-images) |
| See which libraries go into the image, or compare two builds | [Inspect and compare](inspect.md) |
| Look into an image that you did not build | [Unpack an image](inspect.md#unpack-an-image) |
| Pack in GitHub Actions | [GitHub Action](github-action.md), [Push to GHCR and sign](github-action.md#push-to-ghcr-and-sign) |
| Pack in GitLab CI, Jenkins or another CI system | [Other CI systems](ci.md#other-ci-systems-gitlab-ci-jenkins) |
| Pack in a container, pack again on each change, or run your own commands | [CI and automation](ci.md) |
| Read the JSON report or the exit code in a script | [Reference](reference.md) |
| Move the temporary files of a pack (`$TMPDIR`) | [Temporary directories](reference.md#temporary-directories) |

## Choose where the image goes

The sink is where `pack` delivers the image: a container engine, an OCI archive, a registry or a
rootfs directory.

| Sink | Flags | Section |
|---|---|---|
| A container engine, which is the default | None for Docker, or `--runtime` for podman or nerdctl | [Load the image into a container engine](#load-the-image-into-a-container-engine) |
| A rootfs directory, with no image | `--no-build --output` | [Stage a rootfs directory and build no image](#stage-a-rootfs-directory-and-build-no-image) |
| An OCI archive | `--oci-archive` | [Write an OCI archive](#write-an-oci-archive) |
| A registry | `--push`, with `--sign`, `--push-untagged` and `--push-docker-sbom` as options | [Push to a registry](#push-to-a-registry) |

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

Write the files of the image to a directory, with no Docker daemon:

```sh
scratchsmith pack --no-build --output ./rootfs ./app    # or -n -o ./rootfs
```

- **A new or empty directory.** Give `--output` one of these. Scratchsmith does not empty the directory. A directory that holds
  anything is an error, and nothing is staged. So is a file, or a directory that scratchsmith cannot
  list.
- **After a failed pack.** A pack that fails after it starts to stage, for example on `--deny`, leaves
  the partial tree in the directory, so you can see what it staged. Remove the directory before you
  run the pack again.
- **A directory that only you can write to.** If something else changes the output directory while
  the pack runs, the pack
  [can fail](security-changes.md#output-directory-that-changes-while-pack-runs). In some cases the pack
  works in the output directory itself, and then it does not look for such changes. That is
  [deprecated](deprecations.md#output-staged-in-place) when another user can change the directory.

To run the program with `chroot`, mount `/proc` on a new `proc` directory in the rootfs, or the
loader can miss a library found through `$ORIGIN`.

<details markdown="1">
<summary markdown="block">

#### The private folder, and when the pack stages in the output directory itself

</summary>

Scratchsmith stages in a [private folder](reference.md#temporary-directories) first, and then copies the tree.
syft and grype read it in the private folder. If your syft or grype runs in a container and sees
only some folders, set `TMPDIR` to one of them, or the pack runs twice. Name such a folder by its path,
not by `$PWD`: they [can start in another directory](check-image.md#the-configuration-of-syft-and-grype).
syft gets `dir:` and the path of the tree. grype gets the path with `--from dir`, and after a failure the
`dir:` form.

The pack warns and stages in the output directory itself in these cases:

- `$TMPDIR` is the output directory, or the pack cannot make the private folder.
- strip, upx, ldconfig, syft or grype fails on the tree in the private folder. The pack then runs a
  second time, and a tool that fails again fails the pack. If strip or ldconfig fails on the files of
  [a dynamic tini](configure-image.md#add-an-init), the pack only warns. There is no second run after a time limit,
  for a missing tool, or when `--scan-fail-on` or a severity limit in grype's own configuration
  refuses the tree.
- An entry of your own takes a name of the tree before the pack copies it, in a directory that neither
  another user nor your group can change.

It also does so if there is too little room for:

- the tree in the private folder, at its size before `--strip` or `--upx`, with a second copy of a
  file that they rewrite
- four more copies of the tree and 16 MiB in `$TMPDIR`, with `--sbom`, `--scan` or
  `--packages image`. syft and grype [copy files there](check-image.md#files-that-syft-and-grype-copy-to-tmpdir),
  and on an rpm host, rpmdb builds the database of the package records there.
- the copy in the output directory

A second run does not build or download the program of `pack go` or `pack github` again. The program
itself has no fallback to the output directory. Without a writable `$TMPDIR` that
[has room for it](reference.md#temporary-directories), the pack exits `1`.

</details>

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
archive can hold `--add-file` content. For a private image, write the archive to a directory that
only you can open.

A replaced archive keeps the permission bits, the group and the access ACL of the old file, also while
it is written. It gets no setuid, setgid or sticky bit, and no ACL from the directory. Its owner is that
of a new file. If `pack` cannot keep the group or the ACL, for example because you are not in the group,
the new archive has no ACL. Its group and all other users then both get only the permissions that all of
these had in the old file: its group, all other users, and each user and group that its ACL names. So `0644`
stays, and `0640` and `0604` become `0600`. If the ACL shut out one user, or `pack` cannot read it, only
the owner keeps access.

If this changes the bits, a warning names the archive, and the exit code is the same. To give access
again, set the bits with `chmod`. For one group only, first use `chgrp` to give the archive a group that
you are in. Later packs normally keep both.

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

Push straight to a registry, with no Docker daemon. Run `docker login` once, then push. For GitHub's
`ghcr.io`, log in with a token that has `write:packages`:

```sh
echo "$GHCR_TOKEN" | docker login ghcr.io -u YOUR_GH_USERNAME --password-stdin
scratchsmith pack --push ghcr.io/you/app:latest ./app
```

The login comes from your Docker configuration. In CI, you can write `config.json` yourself and set
`DOCKER_CONFIG` to its directory, as the [GitLab job](ci.md#gitlab-ci) does.

- With no login for the registry, `--push`, `--sysroot-image`, `index` and `verify` go on anonymously.
- A Docker configuration file that cannot be read or parsed counts as no login, with a warning. A missing
  one gives no warning.
- If a credential helper fails, the command stops and names the registry.
- A registry on another machine needs HTTPS. Scratchsmith has no option for an insecure remote registry.

Scratchsmith checks the `--push` reference before it stages anything. A malformed reference
exits 2. `index` checks its target and source references the same way.

In `scratchsmith.toml`, the `push` key sets the reference. `--push`, `--oci-archive` or `--no-build`
on the command line replaces it. With one of the last two, a `sign`, `push-untagged` or
`push-docker-sbom` key has no push target, and the pack exits `2`.

[Registry connections](reference.md#registry-connections) has the time limits, the token rules and the
certificate rules of `--push`, `index` and `verify`.

#### A registry on your own machine

A registry at `localhost`, `127.0.0.1` or `::1` is reached over plain HTTP, as Docker does. Any other
address needs HTTPS.

Use `127.0.0.1` and not `localhost`, which can also mean `::1`. If the registry listens on IPv4
only, another local user can answer on `[::1]` at the same port, and then gets the login stored for
`localhost`. Run `docker login` with the new address too, such as `127.0.0.1:5000`: scratchsmith does
not use a login stored for `localhost:5000` there. If the registry names a token server on your
machine, give that server a `127.0.0.1` address as well.

<details markdown="1">
<summary markdown="block">

#### Blobs that the registry already has

</summary>

Scratchsmith asks the registry about each blob before it uploads it. A blob that the registry already
has is not uploaded again, such as an unchanged layer on a re-run or a new tag.

That check is a pull. When the check for a blob fails, scratchsmith uploads that blob. The check
fails, for example, in these cases:

- The login can push but not pull.
- The push is anonymous, and the registry's token server gives no pull token without a login.
- The registry does not answer the check (405).
- A registry with `https` redirects the check to a plain `http` address.

Add `--verbose` to see the answer for each blob, or why its check failed.

</details>

### Sign the pushed image

Add `--sign` to sign the digest of the pushed image with cosign. This is keyless signing: on your own
machine, you log in with a browser. In [GitHub Actions](github-action.md#push-to-ghcr-and-sign) and on
[gitlab.com](ci.md#sign-the-image-on-gitlabcom), the job needs a token. Elsewhere,
[sign with your own key](ci.md#sign-with-your-own-key). Add `--sbom --sign` to attach the SBOM as a signed
attestation:

```sh
scratchsmith pack --push ghcr.io/you/app:latest --sbom --sign ./app
```

`--sign` signs the digest of the manifest that scratchsmith sent:

- Before anything is pushed, `--sign` checks that cosign runs, and with `--provenance` that it is 2.2.1 or later.
- If the registry reports no digest, scratchsmith still signs the digest it sent.
- If the registry reports a different `sha256:` digest, in the `Location` or the
  `Docker-Content-Digest` header of its answer, `--sign` refuses to sign. Without `--sign`, a
  different digest does not fail the push. The report gets a warning that names both digests.
- A digest of another algorithm there, such as a `sha512:` one, counts as not reported.
- If signing fails after the push, the error says that the image was pushed but is not signed.
- cosign attests a private copy of the SBOM that `pack` made, so a later change to the file at the
  SBOM path does not change the attestation. The copy is in a
  [private folder](reference.md#temporary-directories) in `$TMPDIR`, which cosign must be able to read.
- cosign gets your `COSIGN_*` variables, such as `COSIGN_KEY`, but not `COSIGN_UPLOAD`,
  `COSIGN_PAYLOAD` and `COSIGN_ATTACHMENT`, or for an attestation `COSIGN_NO_UPLOAD`.

With `pack go` and `pack github`, `--provenance` also attaches [a signed record of the source](provenance.md).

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
signs that digest. cosign still stores the signature, and any attestation,
under a `sha256-<hex>` tag in the same repository, so `--sign` adds those tags. No image tag is
created or moved. A tag or a digest in the reference is a usage error with exit code 2. Tag
the image later, for example after a review, with `crane tag` or `oras tag`.

### Push the SBOM for Docker

Docker Hub and docker scout read an SBOM only in the form that BuildKit gives it. To push that form too, add
`--push-docker-sbom` (from 2.12):

```sh
scratchsmith pack --push docker.io/you/app:1.0 --sbom --push-docker-sbom ./app
```

Use it to show the packages there. It proves nothing: anyone who can push to the repository can replace it. To
let others check the SBOM, add [`--sign`](#sign-the-pushed-image) too. The reference cannot name a digest.

- **The tag names an index** of the image and its SBOM. With `--push-untagged`, there is no tag, so use
  the digest of the index. `docker pull` takes the image from the index. `unpack` needs `--platform` for an
  archive of it.
- **The image keeps the digest** that it has without the option. For a service that takes no index, such as
  AWS Lambda, use `docker_sbom.image` of the [JSON report](reference.md#the-pack-json-report).
- **`--sign` signs the index** and attests the SBOM to it, and with `--provenance` the record. So give
  `verify` the tag or the digest of the index, not that of the image.
- **The same pack gives the same index.** Another version of syft or of a package can change the digest of the
  index, also if the image stays the same.

This SBOM is always SPDX, with a fixed time in it, and your own SBOM file does not change. The index goes to
the registry last, so if an upload before it fails, the tag stays as it was. If the registry refuses this kind
of manifest, the pack exits `1`. So does a pack with syft's `source.base-path`, if the SBOM then
[names a folder of the host](check-image.md#write-an-sbom).

## Troubleshooting

Find your message, or the nearest one.

### The pack fails

**`docker load failed`, or `running docker load (is the docker engine running?)`**

Read the end of the message, which gives the reason. Usually `pack` cannot reach Docker. Run
`docker images`. If that fails too, install or start Docker, or give your user access to it. To pack
without Docker, [write an OCI archive](#write-an-oci-archive) or
[push to a registry](#push-to-a-registry). For podman or nerdctl, pass
[`--runtime`](#load-the-image-into-a-container-engine).

**`not a valid ELF binary`**

The file is not a compiled Linux program. It is often a script. Run `file -L ./app`: a compiled program shows
`ELF` right after the file name, and a script shows the word `script`. Pack the compiled program.

<a id="unresolved-dependencies"></a>**`cannot pack: unresolved dependencies:`**

A library is not found: the program needs it, and `pack` does not see it. The program can still run on your
host, because `pack` does not read `LD_LIBRARY_PATH` or the host's `/etc/ld.so.cache`. `--include` does not
help here. It is for a library that the program opens later. If the missing name is the value of your own
`--include`, give the absolute path of that library instead.

If you build the program yourself, link it again with a search path. For a library beside the program:

```sh
gcc -o app main.o -L. -lfoo -Wl,-rpath,'$ORIGIN'
```

If you did not build the program:

- **A package has the library.** Install that package on the host. The library must be in a default
  directory: `/lib`, `/usr/lib`, `/lib64`, `/usr/lib64`, or the multiarch directory below `/lib` or
  `/usr/lib`, such as `/usr/lib/x86_64-linux-gnu`. For a glibc program, `/usr/local/lib` does not count.
  For a musl program, the defaults are `/lib`, `/usr/local/lib` and `/usr/lib`.
- **The program has its own library directory, and a start script sets `LD_LIBRARY_PATH`.** Write that
  directory into a copy of the program with `patchelf`, a separate tool. Install it first, for example with
  `apt-get install patchelf`. For the directory `lib` beside a glibc program:

    ```sh
    cp app app-packed
    patchelf --force-rpath --set-rpath '$ORIGIN/lib' app-packed
    scratchsmith pack ./app-packed
    ```

    Keep `--force-rpath`. Without it, the loader does not use the directory for a library that another
    library needs. `--set-rpath` replaces a search path that the program already has. The start script is
    not in the image, so set its other variables with `--env`.

    A program that checks its own file can refuse the changed copy. Then leave the program as it is, and
    copy its libraries into a default directory of the host that packs, such as `/usr/lib`. Do this in a
    container that you use only for the pack, so that your own system does not change. On Debian or Ubuntu, a
    library that the container also has in the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, is
    taken from there. Use that directory if the program needs its own copy.

- **A plugin that you added with `--include` needs the library.** A second `--include` for that library gives
  the same error. For a glibc program:
    1. Write the directory of that library into a copy of the program, as above.
    2. Run `graph` on the copy, with the same `--include`. If the library is no longer `(missing)`, pack the copy.
    3. If `graph` prints a note with `has RUNPATH`, the plugin has a search path of its own, and the copy does
       not help. Pack the original program in a container that you use only for the pack, and copy the library
       into a default directory there, such as `/usr/lib`. On Debian or Ubuntu, read the note on the multiarch
       directory in the bullet above.

- **You have a root directory with the library.** Pack the program against it, with
  [`--sysroot`](platforms.md#pack-against-a-sysroot) (for a musl program, from 2.12).

To see where `pack` looked, run `graph` with the same `--include` and `--sysroot` as the pack. It
marks each library that it did not find `(missing)`:

```sh
scratchsmith graph --verbose ./app
```

See [Inspect the dependency graph](inspect.md#inspect-the-dependency-graph) and
[See each decision with the verbose flag](inspect.md#see-each-decision-with-the-verbose-flag).

<details markdown="1">
<summary markdown="block">

#### Nothing is `(missing)` in `graph`, or the missing name is a path

</summary>

If the tree has no `(missing)`, run `graph` on each `--add-binary` file too, with the same
`--sysroot` but no `--include`. For a musl shared library, use the names in the pack's error
instead, because `graph` reads that file by glibc's rules.

If the missing library's name is a relative path, such as `plugins/libplugin.so.1`, the error of
`pack` and `graph` also gives the path that scratchsmith read. That path starts at the directory of
the file that needs the library, with links followed, and not at the current directory:

- For an `--include`, that file is the binary.
- If that file is the program of `pack go` or `pack github`, its directory is `/usr/local/bin`. A
  relative `--include` with `pack go` starts at the temporary directory of the build
  [until 3.0](deprecations.md#go-relative-include).
- If a glibc library needs a name that starts with `$ORIGIN/`, the path starts at the directory where
  the loader finds that library, which can hold only a link to it.
- For a library path in a `--sysroot` root, absolute names included, the error gives the path as that
  root sees it, and names the root.

</details>

<a id="push-401"></a>**A push fails with `401` or `403`**

1. Run [`docker login`](#push-to-a-registry) for the exact registry host in the reference, with its port if it
   has one.
2. Check that the token may write. GHCR needs `write:packages`.
3. If a script writes the Docker configuration, check `DOCKER_CONFIG`, and check that the file is
   valid JSON. A file that `pack` cannot read or parse counts as no login, with a warning.

If the push still fails, read the case that fits your job:

- **No Docker in the job.** List the hosts in the login file. This needs `jq`, which the GitLab example
  does not install.

    ```sh
    jq '{auths: (.auths // {} | keys), credsStore, credHelpers}' "${DOCKER_CONFIG:-$HOME/.docker}/config.json"
    ```

    If the job wrote the login into this file, as in the examples for
    [GitLab and Jenkins](ci.md#other-ci-systems-gitlab-ci-jenkins), the host of your reference must be in
    `auths`, with its port if it has one. For Docker Hub, the entry is `https://index.docker.io/v1/`. If
    `credsStore` or `credHelpers` is not null, the login can be in that helper and need not be in `auths`.

- **Docker on the host.** Test the stored login. Run `docker login <host>` again, with the same
  `DOCKER_CONFIG` as the pack:
    - It prints `Login Succeeded` and asks for nothing. Then the login is good, but it may have no right to
      push (step 2).
    - It asks for a user or a password, or it prints `cannot perform an interactive login from a non-TTY
      device`. Then the host has no stored login, or the registry refused it. Log in again.
- **Your own registry.** Run the push with `--verbose`. Look for a line that says `asks for no login at /v2/,
  so the stored login for it is not used`:
    - The line is there: configure the registry to answer `/v2/` with a `WWW-Authenticate` header.
    - The line is not there: check the login as in the first or second case. If it is good, or if the error
      names a realm, check that the registry follows the rules in
      [Logins and token servers](reference.md#logins-and-token-servers).

**The scan fails, or finds nothing**

See [Security gates in CI](check-image.md#security-gates-in-ci), which shows how to list the findings, and
for an empty result [Hosts with no package database](check-image.md#hosts-with-no-package-database).

**A script needs the exit code or the JSON report**

See [For scripts](reference.md#for-scripts) and [Exit codes](reference.md#exit-codes).

### The container does not start, or stops

**``version `GLIBC_2.38' not found`` or ``version `GLIBCXX_3.4.32' not found``**

The program was built against a newer library than the one in the image. The libraries in the image
come from the host that ran `pack`, or from the root that you named. Pack on a host whose libraries
are as new as the ones that the program was built with. Or pack against a newer root, with
[`--sysroot`](platforms.md#pack-against-a-sysroot) or, from 2.12,
[`--sysroot-image`](platforms.md#a-root-from-a-distro-image).

The pack already warned about this. The text report prints it on standard output as `warning: …`, and
`--format json` lists it in `warnings`. The pack still succeeds, unless `--smoke` finds that the
loader refuses the program.

<details markdown="1">
<summary markdown="block">

#### Which versions `pack` checks

</summary>

For a glibc program, `pack` reads the versions that the program, each `--add-binary` file and each
library need. It reads four kinds: `GLIBC_`, `GLIBCXX_` and `CXXABI_` (both of libstdc++), and `GCC_`
(of libgcc_s). When the library in the image does not define a needed version, `pack` prints one
warning for each object and each kind, with the highest missing version. If the image holds two copies
of a library, `pack` checks each object against the copy that it found for that object. The loader in the
image can take another one, and `pack` then warns if it can tell. A version that is needed only weakly
does not count, because the program starts without it.

</details>

**`cannot open shared object file` (glibc) or `Error loading shared library` (musl), but the pack
succeeded**

Read the warnings of the pack. If one names a fix, such as a `--workdir` to set, do what it says.

Otherwise the program probably opens the library while it runs. See
[Add a library loaded with dlopen](configure-image.md#add-a-library-loaded-with-dlopen).

**A host name is not found: `Name or service not known`, `Temporary failure in name resolution`,
`Name does not resolve`, `Could not resolve host` or `no such host`**

The image may have no module for DNS, or the container cannot reach a DNS server.

- Check `--nss`, and the key `nss` in `scratchsmith.toml`. They choose the
  [modules for name lookups](configure-image.md#trim-the-nss-modules). The value `files` leaves DNS
  out. Remove it, or write `--nss files,dns`, or `nss = ["files", "dns"]` in the file. If the program looks up
  users or groups, keep `files`.
- If `--nss` is not the cause, check the host name, and the network and the DNS server of the container. To
  test them without your image, run `docker run --rm busybox nslookup example.com`, with the same
  `--network` and `--dns` options.

A musl program uses no module for DNS, so skip the check of `--nss` for it. A Go program built without cgo needs
none either, but it reads the file that `--nss` writes, so do both checks.

**A certificate error, such as `curl: (77) error setting certificate file` or `x509: certificate
signed by unknown authority`**

The image has no CA certificates by default. Add
[`--ca-certs`](configure-image.md#add-ca-certificates-or-the-time-zone).

**`exec: "sh": executable file not found in $PATH`**

The image has no shell, so `docker exec … sh` and `--entrypoint sh` cannot work. Start the program
directly, with no `sh -c`.

**`Error opening terminal: xterm`**

A full-screen program needs a file that describes the terminal. On the host, it is normally
`/usr/share/terminfo/x/xterm` or `/lib/terminfo/x/xterm`. Add the one that exists, and run the image with `-it`:

```sh
scratchsmith pack --add-file /usr/share/terminfo/x/xterm /usr/bin/htop
docker run --rm -it scratchsmith/htop:packed
```

**The program starts, then stops with its own error**

A plugin, a configuration file or a data file is probably missing. If the error names a path, add that file. If
it does not, list the files that the program opens on the host, as in
[Find what the program opens](configure-image.md#find-what-the-program-opens), and add what the image lacks:

- a library with [`--include`](configure-image.md#add-a-library-loaded-with-dlopen)
- any other file with [`--add-file`](configure-image.md#add-a-host-file)
- a `/tmp` with [`--tmp`](configure-image.md#add-a-writable-tmp)

If `pack` warned that a program, or a library that it opens, loads another library than the one it found,
follow the fix in that warning.

If the program uses glibc and opens the library by its name, the loader can also show which library it looks
for in the image:

```sh
docker run --rm -e LD_DEBUG=libs scratchsmith/app:packed
```

Look for the last `find library=` before the error. In this shortened output, the loader looks for
`libplug.so.1` and tries each directory. Each real line starts with the process ID:

```text
find library=libplug.so.1 [0]; searching
 search cache=/etc/ld.so.cache
  trying file=/usr/lib/libplug.so.1
```

If the loader could load the library, a later line with `calling init:` names it. If there is no such line, the
library is missing, unless the error gives another reason, such as `undefined symbol`.
For a library that the program opens by a path, look for the path in its error or in the list from the host.
musl has no `LD_DEBUG`.

**`--smoke` passed, but the image does not work**

A pass normally means that the program started. A program that starts and then stops with its own
error usually still passes. Run the image and test what you need.

If the smoke run printed a warning, read it. It says when the program did
not start, may not have run or probably crashed. See [which results fail it](check-image.md#smoke-run-the-image).

**You want to know at pack time whether the image starts**

Add `--smoke`. It runs the image once, and the pack fails if the program cannot start:

```sh
scratchsmith pack --smoke ./app
```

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
- <a id="library-only-an-include-finds"></a>[A library that only an `--include` library finds](configure-image.md#library-only-an-include-finds)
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
- <a id="in-ci"></a>[Workflow commands in GitHub Actions](ci.md#in-ci)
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
