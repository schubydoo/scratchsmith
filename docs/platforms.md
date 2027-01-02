# Platforms

This page shows how to pack a musl program, how to take the libraries from another root than `/`, how to
pack for another architecture, and how to publish one image for several architectures.

Some sections are closed at first. Select the title of a section to open it.

## Pack a musl binary

A dynamic musl program, such as one built on Alpine or with `musl-gcc`, packs the same way as a
glibc one. Scratchsmith sees musl in the binary's loader (`/lib/ld-musl-x86_64.so.1`, or
`/lib/ld-musl-aarch64.so.1` on arm64) and resolves the libraries by musl's rules, which
[Architecture](architecture.md#the-musl-backend) lists. Only x86_64 and arm64 are supported, and arm64
needs scratchsmith v2.11.0 or later. The libraries come from the host, such as Alpine, or from 2.12 from a root
that you name with [`--sysroot`](#pack-against-a-sysroot) or
[`--sysroot-image`](#a-root-from-a-distro-image).

```sh
scratchsmith pack ./app                      # on Alpine, or with musl's libraries in the host root
scratchsmith pack --format json ./app | jq -e '.libc == "musl"'
```

What changes for a dynamic musl binary:

- **No loader cache.** musl reads no `ld.so.cache`, so `pack` writes none and does not need
  `ldconfig`. An Alpine host has no glibc `ldconfig`, and that is fine. By default, musl's system path
  is `/lib`, `/usr/local/lib`, `/usr/lib`. If the path on your host finds a library outside these, or in
  one of them that it searches before one that comes earlier here, the image gets a path file that keeps
  the order: `/etc/ld-musl-<arch>.path`, or
  `<prefix>/etc/ld-musl-<arch>.path` for a loader in `<prefix>/lib`. `<arch>` is `x86_64` or `aarch64`.
- **No NSS.** musl reads `/etc/passwd` and `/etc/group` itself, so the image always gets the
  minimal pair and no NSS module. `--nss`, or an `nss` key in `scratchsmith.toml`, exits `2`.
- **No glibc locales.** musl has a built-in C.UTF-8 and does not read compiled glibc locales, so
  `--locale`, or a `locale` key, exits `2`.
- **One libc per image.** An `--add-binary` program or library of the other libc fails the pack.
- **Added libraries follow musl's rules.** An `--add-binary` shared library resolves as the
  packed program sees it when it `dlopen`s the library, with the program's search path after the
  library's own. The image also gets what
  [an `--add-binary` program](configure-image.md#an-added-shared-library-its-libc-its-libraries-and-the-smoke-run)
  leads the library to.
- **`--ca-certs`.** Alpine's OpenSSL and curl read the CA bundle at `/etc/ssl/cert.pem`, not at
  `/etc/ssl/certs/ca-certificates.crt`. `--ca-certs` stages the bundle at the second path and
  [links the first to it](configure-image.md#add-ca-certificates-or-the-time-zone), as Alpine does, so TLS works with
  no `--cacert` flag.
- **`--packages`.** From 2.12, it reads Alpine's apk database. The JSON report lists the packages in
  [`apk_packages`](check-image.md#apk-packages), and `packages` is null.

## Pack against a sysroot

By default the libraries, the loader and the NSS modules come from the host's `/`. With
`--sysroot DIR`, or the `sysroot` key, they come from under `DIR` instead, for example a
root you keep pinned for your builds. From 2.12, that can be a musl root too, such as Alpine's. If `DIR`
is not a directory, the command exits `2`.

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
- <a id="the-folders-of-ld-so-conf"></a>**The folders of `ld.so.conf`.** From 2.12, a glibc program also gets a
  library from a folder that `/etc/ld.so.conf` under `DIR` names, such as `/usr/local/lib`. Scratchsmith
  reads the file as `ldconfig` does, with its `include` lines, and takes only a library that `ldconfig`
  would cache under the needed name. It looks there last, and only if a library is missing without these
  folders. If 2.11 found every library, the image stays the same. The root's loader looks there before its
  default directories. If it takes another file, `pack` and `graph` warn, because
  [3.0 follows the loader](deprecations.md#library-of-ld-so-conf). With `--sysroot`, a dynamic tini of
  `--init` gets no library from there. A file or folder that cannot be read, or is past a limit, such as
  1,000 files, 1,000 folders, or a total length of paths and links, gives a warning, and the pack goes on
  without it. So does a library there of more than 1.5 GiB, or one past 4 GiB in all of those that the image
  does not get. The image can then get the library from a later folder than the root's loader takes it from.
  The host's own file is never read.
- **A library that the loader misses.** A program can name a library or its directory by a path with
  the `DIR` prefix, which the image does not have. If the image's loader then finds no copy of the
  library, `pack` warns and names the `--add-file` to add. If the loader finds the copy of another
  program in the image instead, `pack` warns too. For a glibc program, it also gives both warnings
  without `--sysroot`.
- **Two files with one path in the image.** A library outside `DIR`, which a program outside it can
  find through `$ORIGIN`, and one under `DIR` can have the same path in the image. The image then holds
  only one of them. If they differ, `pack` warns and names both. The one under `DIR` can also be an NSS
  module, such as `libresolv.so.2`, which `pack` adds for name lookups. The module then stays, and the
  program gets it in place of its own library. [`--nss none`](configure-image.md#trim-the-nss-modules)
  leaves the modules out. The program, its loader, a link to a library and the link with the name that you
  gave `pack` can lose their path in the image in the same way. So can a library or the program to a file
  that `pack` writes itself: `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`,
  `/etc/ld.so.cache` or the [path file of musl's loader](#pack-a-musl-binary). If another file has the path
  in the end, and the two differ, `pack` warns and names both. The program can then fail to start.
- **Reports.** `pack` and `graph` JSON keep listing the files as they were read, and their
  `sysroot` field names the root (`/` without the flag), so a reader can map a path.
- **Packages.** `--packages` reads the dpkg, rpm or (from 2.12) apk database under `DIR`, and the os-release
  there names the distribution.
  [Packages from the database of the root](#packages-from-the-database-of-the-root) has the rules.
- **Extras.** With any `--sysroot`, `--ca-certs`, `--tz`, `--locale` and `--init` take their files
  from the root first. If the root lacks one, the host's file is staged with a warning. If an I/O error
  hides one, `pack` takes the next file that it finds, in the root first, and warns. The host's
  `localedef` can also build a locale that both lack. For another architecture, `--init` needs the
  root's tini, as
  [Pack for another architecture](#pack-for-another-architecture) says.
- **The loader cache.** On an x86_64 or arm64 host, `pack` writes the image's `ld.so.cache` itself, so
  the image does not depend on the `ldconfig` of the host, and the host needs none. In 2.11.0, `pack`
  still ran `ldconfig` if a library that `--include` names or a program needs comes from a
  `glibc-hwcaps` directory. Up to 2.10.0, it ran `ldconfig` for each glibc image of the host's
  architecture.
- **Another architecture.** [Pack for another architecture](#pack-for-another-architecture) shows
  how to pack an x86_64 or aarch64 binary on a host of the other one.
- **Not yet covered.** With `pack` and a root other than `/`, a dynamic binary of another architecture than
  the host's that is neither x86_64 nor aarch64 exits `2`. So does a musl binary that is neither x86_64 nor
  arm64, or whose loader is not `ld-musl-x86_64.so.1` or `ld-musl-aarch64.so.1`. `graph` refuses that musl
  binary with exit `1`, and reads the others. Up to 2.11.0, `pack` exited `2` for each dynamic musl binary.

<details markdown="1">
<summary markdown="block">

### How scratchsmith reads paths under the root

</summary>

- Search paths, `RPATH`, `RUNPATH` and the loader's `PT_INTERP` (the loader path that the ELF
  names) are read under `DIR`. So is every link value, so an absolute link inside `DIR` stays
  inside it. These reads of files under `DIR` walk their links the same way:
    - the resolver's read of the loader and of each library
    - the stager's copies, NSS modules, locale files and `--add-file` sources
    - the value of an `--add-file` link that `--symlinks` keeps
    - the os-release that `--packages` copies
    - the copy of the package database that `dpkg-query` and `rpm` read
    - the apk database

    So a link swapped into `DIR` during the pack does not lead those reads out of it.

- For a glibc program, a search path entry that goes on with `..` from a file, such as
  `/lib/libfoo.so.1/..`, is skipped, as `ld.so` does. If the program's libraries cannot all be found
  without it, `pack` and `graph` still read it as the folder of that file, with a warning. Through 2.7.6,
  they always read it that way. So the image can now hold another copy of a library, and a check such as
  `--deny` can fail for it.
- An entry that starts with `$ORIGIN` is read from the directory of the file that names it. So
  a binary outside `DIR` finds its own libraries beside it, but a program from a source is read
  as a file in `DIR/usr/local/bin`. For a musl program outside `DIR`, `pack` and `graph` also search that
  path under `DIR`, after the system directories. If a library is missing or refused in this order,
  they try the order of 2.9.4: under `DIR` first, and beside the program last. They keep that
  result, with a warning, only if it is better. For a file under `DIR`, `$ORIGIN`
  is that directory as a chroot of `DIR` names it. So for a glibc program, a file at the top of
  `DIR` reads `$ORIGIN-x` as `DIR/-x`, never as a directory beside `DIR`. For a musl program at the
  top of `DIR`, or a library there that is needed as `/liba.so`, `$ORIGIN` is empty. So `$ORIGIN-x`
  is a relative path, and they do not search `DIR/-x`. For a bare `$ORIGIN` there, they
  still search `DIR`, which the loader does not. An entry such as `/x/$ORIGIN/lib` is read the
  same way first, and then with the `DIR` prefix. The loader does not do that second read. For a musl
  program, `pack` and `graph` warn if no other entry, no default system directory and no other system directory
  that the program's libraries come from leads to a library found there.
- A `PT_INTERP` that is not an absolute path names no file under `DIR`, so the pack fails with
  it as an unresolved dependency. Until 3.0, one that is not UTF-8 only gets
  [a warning](deprecations.md#loader-path-that-the-kernel-cannot-use).
- An absolute `--include` path is read under `DIR`, with or without the `DIR` prefix. The
  prefix can also be a symlink to `DIR`. So a library outside `DIR` is not found that way. A
  relative one is read from the directory of the binary's real file, which can be outside
  `DIR`. For `pack github`, that is `DIR/usr/local/bin`. For `pack go`, it is the temporary directory
  of the build [until 3.0](deprecations.md#go-relative-include).
- For a program outside `DIR`, a relative `--include`, an `$ORIGIN` entry or a library needed by a
  relative path can lead through a link under `DIR`. If the path ends in `DIR` on the host, that file is
  taken. If not, the path is followed from the link under `DIR` on as in a chroot of `DIR`, so it leads
  to no host file.
- A glibc program outside `DIR` can find a library under `DIR` through a link of yours. For that library,
  `$ORIGIN` is the folder of the link. It takes a file outside `DIR` only from a folder that the program,
  or a library whose own file is outside `DIR`, searches or names in a path, or from the folder of an
  `--include` path that is relative or starts with `$ORIGIN/`. It finds
  [no other host file](security-changes.md#sysroot-path-that-leads-out-of-the-root).
- The binary, `--add-binary` and `--add-file` paths are host paths. The binary loses the `DIR`
  prefix in the image, and outside `DIR` it keeps its own path. A link under `DIR` on one of these
  paths is followed as a chroot into `DIR` follows it. An absolute link starts again at `DIR`, and
  `..` stops there, so no host file ships. If `DIR` does not have the target of such a link, `pack`
  or `graph` fails with exit `1`. The same holds if your own link leads to a link under `DIR`, unless
  your link ends in `DIR` on the host: then the path goes on from there.
- Some libraries have other copies: a CPU-tuned copy in a `$PLATFORM` or `glibc-hwcaps`
  directory, a copy for another arch, or one in a directory whose name holds `:`. The notes,
  hints and warnings about such copies follow links the same way. So a link under `DIR` that
  leads out of it names and reads no host file.

</details>

<details markdown="1">
<summary markdown="block">

### Packages from the database of the root

</summary>

- A dpkg or rpm database is read with this host's `dpkg-query` or `rpm`. If that tool is missing, the
  message names the one to install.
- An apk database, `/lib/apk/db/installed` under `DIR`, is read in place, up to 64 MiB. The rules below about
  the tool and the copy are not for it.
- An rpm database is read from the path that this host's `rpm` uses (in your home on Ubuntu), or
  else from `/var/lib/rpm` or `/usr/lib/sysimage/rpm` under `DIR`.
- A root with no database names no packages. An explicit `report` warns, and an explicit
  `sbom` or `image` fails the pack.
- The tool never opens the database under `DIR`. Scratchsmith copies the files that the tool needs
  to a private directory in `$TMPDIR`, and the tool reads that copy. So the lookup does not change
  `DIR`. The copy has no link that leads out of it and no `DB_CONFIG` file of Berkeley DB, so neither
  can send the tool to another file. A link that leads nowhere is left out. The copy protects only
  this: the tool still runs as your user, and reads the data of the database.
  [`--packages-confine`](#limit-where-the-package-tools-can-write) also limits where it can write.
- The lookup and the root's `os-release` have
  [limits](security-changes.md#sysroot-package-lookup-past-its-limit), such as 5 minutes for the lookup. Past a
  limit, the lookup or the records fail.
- If `$TMPDIR` is not usable or has too little room for the copy, scratchsmith makes the private
  directory in the first of these that works: the `--no-build` output directory, `/var/tmp`, `/tmp`
  and `/dev/shm`. It skips a place where another user could replace that directory, and a link at one
  of the last three names. `/dev/shm`, and on many systems `/tmp`, keep the copy in memory. If no
  place works, the lookup fails. The directory is removed after the lookup. If
  [a signal](reference.md#temporary-directories) such as Ctrl-C ends scratchsmith, scratchsmith
  has 2 seconds for the removal, and up to 1 of them can go to the wait for a killed tool to end. What
  it cannot remove in that time stays.
- Scratchsmith refuses some databases, and the error names the file or directory. An explicit
  `sbom` or `image` then fails the pack with exit `1`. Otherwise the report warns and names no
  packages. Fix what the error names, or pack with `--packages none`. It refuses:
    - a link in the database, or in place of the dpkg database directory, whose target exists on this
      host and not in `DIR`. Put the real file or directory in its place. An rpm database directory behind
      such a link counts as no database, and so does a dpkg `status` or a main rpm file that gets to such
      a target only through another link in `DIR`, to which an absolute link leads. The warning or error
      names the link, unless the root has another database whose tool this host does not
      have. If the pack reads an rpm database, it warns only about a link of the dpkg one. If it reads an apk
      database, the warning names the link in each case, and an explicit `sbom` or `image` fails for a link of
      either. With no other database, it names such a link of the apk database too. It also warns if
      another part of the dpkg database is behind such a chain. If only relative links lead to that other
      link, such as `status` to `../st` and that one to `/opt/st`, the database is refused.
      A link to a file in `DIR` is fine, also an absolute one since 2.8.0. If the database directory, or a
      directory in it, is behind such an absolute link, a link in it that leads nowhere is refused too.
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
  [on a host](check-image.md#hosts-with-no-package-database).

</details>

### Limit where the package tools can write

With `--packages-confine auto` or `on`, `dpkg-query`, `rpm` and `rpmdb` get a limit when they read the
root's database or make the image's package records. They can then create, write or delete files only in
a [private directory](#packages-from-the-database-of-the-root), and write to `/dev/null`. The kernel's
Landlock holds them to that. It needs Linux 6.7 or later, and some containers refuse it.

| Value | What it does |
|---|---|
| `off` | No such limit. The default until 3.0, which [changes it to `auto`](deprecations.md#packages-confine-default) |
| `auto` | The limit where it is possible. Elsewhere, `pack` warns with the reason and goes on without it |
| `on` | The limit, or exit `1` before the lookup if it is not possible |

- `auto` and `on` need a `--sysroot` other than `/`, or `--sysroot-image`. Without one, they exit `2`.
  With `--packages none`, or if nothing reads the packages, no tool runs, so they do nothing.
- The packages in the report, the SBOM and the image stay the same.
- Their `TMPDIR` is the private directory, and they cannot connect over plain TCP.
  [A newer kernel stops more](pack-go.md#what-the-kernel-adds), such as Unix sockets and UDP.
  A minor release of scratchsmith can stop more too.
- **What it does not stop.** The tools still get your environment variables, so also a token such as
  `GITHUB_TOKEN`. They can read every file that you can, change a file's metadata, such as its permissions,
  and before Linux 7.1 use Unix sockets, such as Docker's.
  The other gaps of [`--cgo-confine`](pack-go.md#build-with-cgo) apply too.
- If a tool cannot start under the limit after all, the lookup fails. It never runs without the limit.
  As without the option, a failed lookup fails the pack only if you asked for `sbom` or `image`.
- The limit is not possible if `LD_PRELOAD` is set, as under `fakeroot` or `faketime`, because that library
  can need more.
- If your `rpm` or `dpkg-query` is a script, it can fail under the limit, for example if it uses `sudo`,
  mounts something, makes a namespace or writes a log. Then use `--packages-confine off`.

### A root from a distro image

A distro's container image makes a good root: you can pin it by digest, and it holds the
distro's loader, libraries, NSS modules and package database. From 2.12, name it with
`--sysroot-image`, or the `sysroot-image` key:

```sh
scratchsmith pack --sysroot-image docker.io/library/debian@sha256:<digest> ./app
scratchsmith graph --sysroot-image docker.io/library/debian@sha256:<digest> ./app
```

Scratchsmith needs no container engine for that. Each run pulls the image, unpacks it into a private
directory under `$TMPDIR` and removes it at the end. The rules of [`--sysroot`](#pack-against-a-sysroot)
hold here too, but for the order of the search.

- **The order of the search.** It is that of the image's loader from the start: the folders of
  [`ld.so.conf`](#the-folders-of-ld-so-conf) come before the default directories, and
  [the entries that only Scratchsmith searches](architecture.md#entries-that-only-scratchsmith-searches)
  after them.
- **The digest.** Without one, the command exits `2`, because a tag moves. A tag beside it, as in
  `debian:bookworm@sha256:<digest>`, is not looked up. To get the digest, run
  `docker buildx imagetools inspect debian:bookworm`.
- **The architecture.** From a multi-arch image, scratchsmith takes the one for the binary, which can be x86_64
  or aarch64. For a musl program, name a musl image, such as Alpine's.
- **The pull.** It comes after the read of the binary and the `pre-pack` hook, and uses the
  [login for a push](usage.md#push-to-a-registry). If it fails, the command exits `1`.
- **Disk use.** `$TMPDIR` holds the packed layers and the unpacked image: about 112 MiB for `debian:13-slim`,
  about 1.2 GiB for `rust:1-slim-trixie`, and never more than about 48 GiB. With `--no-build`, it cannot be the
  output directory.
- **Refused images.** An image with a zstd layer, or of more than 16 GiB. For a larger one,
  [unpack it once](#unpack-the-image-once), with [`unpack --max-size`](inspect.md#unpack-an-image).
- **Files of the image.** `--add-file` and `--add-binary` cannot name one. A program copied out of the
  image loses the libraries that it finds through `$ORIGIN`, such as `libpython3.13.so.1.0` for
  `python3.13`. For both, [unpack the image once](#unpack-the-image-once).
- **Reports.** In the JSON, `sysroot_image` is the image as you named it, and `sysroot` the temporary
  directory, which is gone after the run.
- **Not with** `--sysroot`, [`--cgo`](pack-go.md#build-with-cgo) or `--watch` (exit `2`).

### Unpack the image once

For `--watch`, many packs or a program inside the image, keep the root. Copy one architecture of the image
to an OCI archive with [skopeo](https://github.com/containers/skopeo), extract it with
[`unpack`](inspect.md#unpack-an-image), and pack against the result:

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
- **Packages.** The image's package database comes with it, so `--packages` reads it as
  [Packages from the database of the root](#packages-from-the-database-of-the-root) says.

## Pack for another architecture

Scratchsmith resolves against the host's libraries, so by itself it packs a dynamic
binary for the architecture it runs on. With [`--sysroot`](#pack-against-a-sysroot) or
[`--sysroot-image`](#a-root-from-a-distro-image), a dynamic x86_64 or aarch64 binary packs on a host of the other one, from a root of the binary's
own architecture and libc. Up to 2.11.0, that was for glibc only.

On Debian or Ubuntu, the `gcc-aarch64-linux-gnu` package installs an arm64 root at
`/usr/aarch64-linux-gnu`, which is enough for a program built with that compiler:

```sh
aarch64-linux-gnu-gcc -o app app.c
scratchsmith pack --sysroot /usr/aarch64-linux-gnu --oci-archive app-arm64.tar ./app
```

For glibc, scratchsmith writes the loader cache itself, in the target's format, since the host's `ldconfig`
cannot read the target's libraries. The other steps that run a program take it from the root or
name what to install:

- `--strip` runs `<triplet>-strip`, such as `aarch64-linux-gnu-strip`, then `llvm-strip`,
  and exits `2` when neither is installed.
- `--init` takes `tini` from the root, and exits `2` when the root has none.
- `--ca-certs`, `--tz` and `--locale` take their files from the root too. When the root
  lacks one, the host's is staged with a warning. A locale the root lacks comes from this
  host, as its compiled copy or built by its `localedef`, and may not match the root's libc.
- `--smoke` runs the image with `--platform linux/<arch>`. Unless the host's CPU runs the program
  itself, as with `386` on amd64, the runtime needs a static qemu-user emulator registered for that
  architecture with binfmt_misc, such as the `qemu-user-static` package or `docker run --privileged --rm tonistiigi/binfmt --install arm64`
  sets up. A `FROM scratch` image holds no emulator, so a dynamic one (as some
  `qemu-user-binfmt` packages register) cannot start in it. With none, the smoke run fails
  with exit code `1` and names the platform. On a busy host, if the
  engine does not say that the container started, it [only warns](check-image.md#smoke-run-the-image).

With cgo off, `pack go` builds a static program, so it needs no root:
[`--platform`](pack-go.md#build-for-another-platform) names the other architecture.

To make a root of another architecture from a distro image, see
[A root from a distro image](#a-root-from-a-distro-image).

### The architecture of the image

The image is marked with the architecture of the program, on any host:

| Program | Mark |
|---|---|
| x86_64 | `amd64` |
| aarch64 | `arm64` |
| 32-bit x86 | `386` |
| 32-bit ARM, little-endian | `arm`, without a variant. Docker reads that as `arm/v7` |
| 64-bit RISC-V | `riscv64` |
| 64-bit POWER, little-endian | `ppc64le` |
| 64-bit s390x | `s390x` |
| Any other | The architecture of the host, with a warning |

A big-endian aarch64 program also gets the mark `arm64`, and so does a 32-bit one (ILP32). A normal arm64 host
cannot run either, so `pack` warns (from 2.12). It also warns about a big-endian x86_64 program.

Up to 2.10.0, a program for any architecture but x86_64 and aarch64 got the mark of the host, without a warning. So a
`386` program that you packed on an amd64 host now gives an image for `linux/386`, with a new digest. An
amd64 host still runs it, without an emulator. But `docker run --platform linux/amd64` refuses it: name
`linux/386`, or leave the option out.

### Strip a static program of another architecture

To `--strip` a static x86_64 or aarch64 binary on a host of the other architecture, install its own
strip, such as `aarch64-linux-gnu-strip`, or `llvm-strip`. For any other architecture, install
`llvm-strip`. Without one, the pack fails with exit `1`, or with exit `2` if you also pass `--sysroot-image` or a `--sysroot` other than `/`.

## Multi-arch images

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

With an arm64 root, `--sysroot` packs a dynamic arm64 binary on an amd64 host, and the other
way round, so one runner can pack both halves of an index. See
[Pack for another architecture](#pack-for-another-architecture).

For a published Go program, one runner can also build both halves, with
[`pack go --platform`](pack-go.md#build-for-another-platform) (from 2.11). Push each to a tag of its own, because
a second push to the same tag replaces the first:

```sh
scratchsmith pack go github.com/you/tool/cmd/tool@v1.4.2 --platform linux/amd64 --push ghcr.io/you/tool:1.4.2-amd64
scratchsmith pack go github.com/you/tool/cmd/tool@v1.4.2 --platform linux/arm64 --push ghcr.io/you/tool:1.4.2-arm64
scratchsmith index ghcr.io/you/tool:1.4.2 ghcr.io/you/tool:1.4.2-amd64 ghcr.io/you/tool:1.4.2-arm64
```

Each source's platform is read from its own image configuration. Nothing is rebuilt, and no
cross-arch resolution happens. The sources must already be pushed, and must live in the
target's repository. An index references its children by digest within one repository, so
this is typically the same repo with a different tag, as above. Add `--sign` to cosign-sign the
index.

If a source is in another registry or repository than the target, `index` exits `2` before it
pushes anything. If two sources have the same platform (os, architecture and variant), `index` exits
`1`.

A source can also be an index of exactly one image and its attestation manifests (from 2.12).
`docker buildx build --push` makes one for a single platform if it adds an SBOM (`--sbom=true`) or a
build record, which are in those manifests. The new index lists them too, so
`docker buildx imagetools inspect` still shows them. Name such a source by its tag or by the digest of
its index: with the digest of the image alone, they are left out. Scratchsmith does not check what they
say. For any other index as a source, `index` exits `1`.

With `--sign`, name each source by digest. `index` lists the digest the registry serves for each
source, and for [an index of one image](#multi-arch-images) what that index lists. A tag can move, so
for a tag that is the image the tag names at that moment. Someone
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

### Check the child images before you sign the index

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

### The `index` JSON report

</summary>

`index --format json` prints one object with four fields:

- `pushed`: the target reference, as you gave it.
- `manifests`: one entry per source, in the order you gave them. Each entry has `source` (the
  reference as you gave it), `platform` (such as `linux/amd64`, read from the source's image
  configuration) and `digest` (the `sha256:` digest of the image's manifest, also if the source is an
  index of that image).
- `signed`: the by-digest reference that `--sign` signed, or `null` without `--sign`.
- `warnings`: a list of warnings about the push, such as a registry that answered with another
  digest. It is empty when there are none. With `--sign`, a digest mismatch fails the command
  instead. The tag-source deprecation goes to standard error, not
  into `warnings`.

</details>
