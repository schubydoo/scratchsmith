# Changelog

All notable changes to Scratchsmith are documented here. This file is generated from
`.changeset/*.md` fragments by [knope](https://knope.tech) — do not hand-edit it.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
## 2.12.0 (2027-01-02)

### Features

#### `--packages` names the packages of Alpine and Wolfi ([#1425](https://github.com/schubydoo/scratchsmith/pull/1425))

With an apk database on the host, in the `--sysroot` root or in the image of `--sysroot-image`, `pack` now lists the package behind each bundled file in the new report field `apk_packages`. `packages` stays `null` there. An explicit `--packages image`, or `sbom` with `--sbom` or `--scan`, exited `1` there and now exits `0`, unless a package database cannot be read or the records cannot be written. By default, the SBOM and the scan see these packages too, so a gate such as `--scan-fail-on high` can find more and exit `1` in place of `0`, unless you set `--packages report`.

#### `pack` warns about an aarch64 program that an arm64 host cannot run ([#1409](https://github.com/schubydoo/scratchsmith/pull/1409))

The image of a big-endian or 32-bit (ILP32) aarch64 program is marked `arm64`, but a normal arm64 host cannot run it. `pack` now says so in a warning. It also warns about a big-endian x86_64 program, whose image is marked `amd64`. The mark and the exit code do not change.

#### `pack go --cgo-confine` packs only a regular file that the build wrote ([#1411](https://github.com/schubydoo/scratchsmith/pull/1411))

After a build with `--cgo-confine`, `pack go` now checks that the program is a regular file, and follows no link that the build left in place of the program or of a folder on the way to it. A pack that took a program through such a link exited `0` and now exits `1`. It then copies the program out of the folder of the build before it reads it, so what it checks is what it packs. An image of a normal build does not change.

#### `index` takes an image that buildx pushed with an SBOM or a build record ([#1426](https://github.com/schubydoo/scratchsmith/pull/1426))

With an SBOM or a build record, `docker buildx build --push` pushes an image of one platform as an index of that image and its attestation manifests. Up to 2.11.0, `index` exited `1` for such a source, and it now exits `0`. The new index lists those manifests too, so `docker buildx imagetools inspect` still shows the SBOM of each platform. Any other index as a source still exits `1`. See [Multi-arch images](https://schubydoo.github.io/scratchsmith/latest/platforms/#multi-arch-images).

#### `pack --provenance` attaches a signed record of the source ([#1433](https://github.com/schubydoo/scratchsmith/pull/1433))

With `pack go` or `pack github`, `--push` and `--sign`, the new flag `--provenance` (or `provenance = true` in `scratchsmith.toml`) attaches a SLSA v1 provenance record to the pushed image. It names the Go module or the GitHub release file that the program came from, with its hash if scratchsmith checked one. Whoever can read the image can read the record, also the path of a private module or repository. By default, cosign also sends it to Sigstore's public log, which keeps and shows only the signer's identity, the signature and hashes. It needs cosign 2.2.1 or later. See [Provenance](https://schubydoo.github.io/scratchsmith/latest/provenance/).

#### The reports of `verify` and `pack github` name the repository of the signer ([#1421](https://github.com/schubydoo/scratchsmith/pull/1421))

The JSON report of `verify`, and `source.signer` in that of `pack`, have the new field `github_workflow_repository`. It holds the GitHub repository that Scratchsmith had cosign check, and that cosign confirmed, else null. The text reports name that repository too.

#### A `--sysroot` image with a `glibc-hwcaps` library no longer depends on the `ldconfig` of the host ([#1418](https://github.com/schubydoo/scratchsmith/pull/1418))

If a library that a program needs or `--include` names is in a `glibc-hwcaps` directory, `pack --sysroot` still ran the host's `ldconfig`, so another glibc version on the host gave the image another digest. On x86_64 and arm64, `pack` now writes `/etc/ld.so.cache` of such an image itself too, with the same marks for the CPU levels as a current `ldconfig`. The digest of these images, for the host's own architecture, changes once, and the image can be a few KB larger, so a tight `--max-size` can fail. No other image changes.

#### Pack against the root of a distro image ([#1424](https://github.com/schubydoo/scratchsmith/pull/1424))

`pack` and `graph` take `--sysroot-image`, an image named with its digest, such as `docker.io/library/debian@sha256:...`. They pull it for the architecture of the program into `$TMPDIR`, without a container engine, read the libraries there as with `--sysroot`, and remove it after. The key `sysroot-image` and the Action input `sysroot-image` do the same. The JSON reports have the new field `sysroot_image`, which is null without the option.

#### `--sysroot` finds the libraries of `/etc/ld.so.conf` ([#1435](https://github.com/schubydoo/scratchsmith/pull/1435))

`pack` and `graph` now find a library of a glibc program in a folder that the root's `/etc/ld.so.conf` names, such as `/usr/local/lib`. Up to 2.11.0, such a pack ended with `unresolved dependencies`. With `--sysroot`, the image stays the same if 2.11.0 found every library, and a warning names one that the root's loader takes from such a folder instead: 3.0 will follow the loader. `--sysroot-image` follows the loader now.

#### `pack --sysroot` takes dynamic musl programs ([#1417](https://github.com/schubydoo/scratchsmith/pull/1417))

A dynamic musl program for x86_64 or arm64 now packs from a root such as Alpine's, also on a host of the other architecture. Up to 2.11.0, `pack` exited `2` for each one. `--nss` and `--locale` still exit `2` for a musl program. See [Pack against a sysroot](https://schubydoo.github.io/scratchsmith/latest/platforms/#pack-against-a-sysroot).

#### `unpack --max-size` unpacks an image of more than 16 GiB ([#1420](https://github.com/schubydoo/scratchsmith/pull/1420))

Up to 2.11.0, `unpack` exited `1` for an image whose layers hold more than 16 GiB once decompressed, with no way around it. `unpack --max-size 40GiB` now sets another limit, for an archive from a pipe too, and the error names the flag. The default stays 16 GiB, and a lower value is allowed. `unpack` can need [disk space](https://schubydoo.github.io/scratchsmith/latest/inspect/#temporary-files-and-the-disk-space-that-unpack-needs) of about twice the limit, or three times from a pipe, so raise it only for an image that you trust.

#### `unpack` warns if the mode of the image root can keep out a user who is not root ([#1415](https://github.com/schubydoo/scratchsmith/pull/1415))

If the last layer entry for the image root, such as `./`, has a mode such as `0700` or `0750`, `unpack` now prints one warning. Some container runtimes, such as podman 5.8.9 and 6.2, use that mode for `/`, and a user who is not root can then get `Permission denied`. Docker 29 ignores it, and 2.11.0 said nothing. The exit code and the JSON report do not change.

#### `verify --provenance` checks the record of `pack --provenance` ([#1433](https://github.com/schubydoo/scratchsmith/pull/1433))

With the new flag `--provenance`, `verify` has cosign check that the same signer attached a provenance record to the image, and reports the source, its hash if there is one, and the builder that the record names. It exits `1` if there is no such record, and `2` for an image index. The JSON report has the new field `provenance`, which is `null` without the flag. A record is a claim of the signer. See [Check a record](https://schubydoo.github.io/scratchsmith/latest/provenance/#check-a-record).

#### `verify` checks which repository signed an image ([#1421](https://github.com/schubydoo/scratchsmith/pull/1421))

Name the repository that the signature must come from with `--certificate-github-workflow-repository OWNER/REPO`. With `--sbom`, it must also be that of the attestation. If it is another one, `verify` exits `1`, and a value that is not `OWNER/REPO` exits `2`. Without the flag, if the issuer is that of GitHub Actions and cosign does not confirm the repository that the identity names, a new warning says so, and the exit code stays the same. See [The repository of the signer](https://schubydoo.github.io/scratchsmith/latest/verifying/#the-repository-of-the-signer).

### Fixes

#### `pack go --cgo-confine` starts your compiler only in the confined build ([#1436](https://github.com/schubydoo/scratchsmith/pull/1436))

With `--cgo-confine`, `go env` and the download before the build also started the compiler that `CC` names, and for a module with C++ or Fortran files those of `CXX` and `FC`. They ran with your whole environment and outside the confinement, to ask for the version and the flags that the compiler knows, and compiled no code of the module. Now they start none. Only with `--cgo` on a host that is neither x86_64 nor arm64, scratchsmith still asks the compiler with `-dumpmachine` if it targets musl.

#### The note on `glibc-hwcaps` copies is right if the image has one ([#1414](https://github.com/schubydoo/scratchsmith/pull/1414))

The note of `pack` and `graph` on a library with a `glibc-hwcaps` copy said that the image leaves these copies out, also if `--include` or the search path of a program brought one. It now says only that Scratchsmith takes the baseline build for the library that it names.

#### `pack` warns if the soname of an `--include` library leads to another file in the image ([#1438](https://github.com/schubydoo/scratchsmith/pull/1438))

A soname link such as `libv.so.1` can lead to another file in the image than on the host: to a newer version in the same directory, or to a library of the `--sysroot` root with the same path. A program that opens that name with `dlopen` then gets the other library. Up to 2.11.0, `pack` said nothing if only an `--include` with a path named the library. It now names both files. The image and the exit code do not change.

#### No wrong `--init` warning for a `386` program on an amd64 host ([#1409](https://github.com/schubydoo/scratchsmith/pull/1409))

`pack --init` warned that an amd64 tini will not start in the image of a static `386` program. An amd64 host runs both, so the warning is gone. The image does not change.

#### The locale warnings follow the rules of glibc ([#1414](https://github.com/schubydoo/scratchsmith/pull/1414))

With `--locale`, the pack no longer warns about a `LANG` or `LC_*` entry that glibc does not read, such as `LANG` if `LC_ALL` is set, or that leads glibc to the staged locale, such as `LANG=de_DE.UTF-8@euro` with `de_DE.UTF-8`. It now warns if glibc does not read the staged locale for the selected name, as `C.UTF-8` for `LANG=C.utf8`, and names the one to select. The warning for `C.UTF-8` without `--locale` now names the locale that `--locale` finds on this machine, so its advice also works on Debian 13 without the `locales` package.

#### A file with a short name packs at the longest path ([#1437](https://github.com/schubydoo/scratchsmith/pull/1437))

Linux takes a path of at most 4,095 bytes. A few bytes below that, `pack` exited `1` with `File name too long` for a file with a short name, because the longer temporary name that it writes first had no room. That could hit an `--add-file` or another file at such a path in the staged tree under `$TMPDIR`, an `--oci-archive` file, and the default `sbom.json` in place of a link. `pack` now takes a shorter temporary name there and exits `0`.

#### A musl program that needs a copy of musl's libc under another name starts in the image ([#1439](https://github.com/schubydoo/scratchsmith/pull/1439))

musl's loader opens such a copy, for example `libcopy.so`, and then uses itself in its place. `pack` left the copy out with no warning, so the program did not start in the image. The image now has a link to the loader at the path of the copy. A file of your own at that path stays. If a file with the name of the copy is somewhere else in the image, `pack` leaves the link out and warns.

#### A musl program that opens the loader through a symlink starts in the image ([#1441](https://github.com/schubydoo/scratchsmith/pull/1441))

If a program or a dynamic tini needs a library that is a symlink to musl's loader, by a path such as `/opt/b/libcopy.so` or in the real folder of the loader, `pack` could leave the symlink out with no warning. Then the program or `/tini` did not start in the image. The image now has the link. A file of your own at that path stays. If the image has the loader at another path than its real one and a file with the name of the link somewhere else, `pack` leaves the link out and warns.

#### A musl image searches its library directories in the order of the host ([#1439](https://github.com/schubydoo/scratchsmith/pull/1439))

`pack` sorted the directories in the `/etc/ld-musl-<arch>.path` of the image, and wrote no such file if the host's file only had `/lib`, `/usr/local/lib` and `/usr/lib` in another order. So if the image had two libraries with one name, the program could load another one than on the host. It now loads the same one. The digest of a musl image can change, if the host's order is not the one that `pack` wrote before. If one library file has two names in two directories, the image now has both names, unless another file in the image has the second one. `pack` then warns.

#### `pack --init` adds the libraries that a tini built with musl finds by its own search path ([#1439](https://github.com/schubydoo/scratchsmith/pull/1439))

If a dynamic tini built with musl, such as on Alpine, had a RUNPATH or RPATH that led to a library, `pack` only warned that musl's loader does not find it, and `/tini` did not start in the image. The same happened to a library in a directory that the `/etc/ld-musl-<arch>.path` of the image did not list, because it had only the directories of the program. `pack` now adds the loader and the libraries, and that file lists the directories of both. `--max-size`, `--deny` and `--scan-fail-on` cover them too, so such a gate can now fail.

#### A failed `--sign` no longer says that the image is not signed ([#1440](https://github.com/schubydoo/scratchsmith/pull/1440))

If cosign fails after the push, `pack --sign` and `index --sign` said that the image or index "was pushed, but it is not signed". That is wrong if an earlier run signed the same digest. The error now says that this pack, or this run of `index`, did not sign it. The exit code stays `1`.

#### `pack` warns about more files that lose their path in the image

If two files have one path in the image, only the last one stays. `pack` now also warns, and names both, if a file that it writes itself, such as `/etc/passwd` or `/etc/ld.so.cache`, replaces the program, a library or a link to one, if a library replaces the soname link of another one, and if a file of `--init`, `--tz` or `--ca-certs` replaces a library or a link to one. Up to 2.11.0, no warning said that the file was replaced. The image and the exit code do not change, and there is no warning if the two files are equal.

#### `--packages` reads the rpm database that it wrote more strictly ([#1436](https://github.com/schubydoo/scratchsmith/pull/1436))

For the rpm records in an image, `rpmdb` writes a small database in a private temporary folder, and `pack` copies it into the image. `pack` now reads that written copy through open folders and files, takes only regular files and follows no link there. The records in the image do not change.

#### The error on an SBOM with a private path names the right folder ([#1440](https://github.com/schubydoo/scratchsmith/pull/1440))

If syft writes the path of the pack's private folder into the SBOM in a form that scratchsmith does not know, `pack --no-build --sbom` fails. The error named the output directory as that private folder. It now names the private folder itself, whose name is in the SBOM. The exit code stays `1`.

#### The SBOM no longer names the temporary folder of the pack ([#1419](https://github.com/schubydoo/scratchsmith/pull/1419))

The SBOM of a program packed by path had the staging folder in `$TMPDIR` as its subject, such as `/tmp/.tmpAbC123/rootfs`, or with `--no-build` the output directory. With `--push --sign --sbom`, that path became public. The subject is now the file name of the program in the image, such as `app`, and each file in a CycloneDX SBOM has its path in the image, also for `pack go` and `pack github`. With syft's `source.base-path`, the SBOM can still name the folder. A name that you set for syft, in `SYFT_SOURCE_NAME` or as `source.name` in its configuration, still wins for a program packed by path, and now also with `--no-build`.

#### A Ctrl-C ends scratchsmith while a tool cannot start ([#1410](https://github.com/schubydoo/scratchsmith/pull/1410))

If the start of a tool hung, for example because the tool is on a network or FUSE mount that does not answer, a SIGINT, SIGTERM, SIGHUP or SIGQUIT did not end scratchsmith until the start went on. Such a tool now gets the same 2 seconds as a running one. Then scratchsmith kills it and ends by the signal. The engine's `rm -f` and `rmi` that remove the container and the image name of a `--smoke` run also get at most 2 seconds each to start.

#### `--smoke` fails if the kernel refused the program, also with crun and a musl-built tini ([#1423](https://github.com/schubydoo/scratchsmith/pull/1423))

`pack --smoke` could say that the binary starts and exit `0`, although the kernel had refused it with `Exec format error`. This happened with podman and crun for a bare or relative `--entrypoint`, and with `--init` and a tini built with musl. Both now exit `1`, and a failed smoke run also prints the other warnings of the pack. If the pack gave any warning before the run, other than `no NSS modules staged` for a static program, it still exits `0`, and a new warning quotes the refusal.

#### `pack --smoke` fails on a busy host too if the kernel refused the program ([#1427](https://github.com/schubydoo/scratchsmith/pull/1427))

On a busy host, docker's command can still run after the 15 seconds of the smoke run, although the kernel refused the program, such as an arm64 one with no emulator. `pack` then printed `smoke-run ok` and exited `0`. It now exits `1` and names the cause, unless the pack gave any warning before the run, other than `no NSS modules staged` for a static program. If docker does not say that the container started, `pack` still exits `0`, and the warning now names the cause.

#### The search for libraries remembers the links of a `--sysroot` root ([#1442](https://github.com/schubydoo/scratchsmith/pull/1442))

With `--sysroot`, `pack` and `graph` now remember where each link of the root leads during a search, in place of following it again for each entry of an `RPATH` or `RUNPATH`. The libraries that they find, the warnings and the exit codes stay the same.

#### The advice on a glibc that is too old fits `--sysroot` ([#1428](https://github.com/schubydoo/scratchsmith/pull/1428))

If the program needs a newer glibc or libstdc++ than the one in the `--sysroot` root, the warning of `pack` told you to pack on a newer host, which changes nothing there. It now tells you to pack against a newer root. Without `--sysroot`, the warning is the same as before.

#### `pack --init` gives the warnings about the loader cache that comes with a dynamic tini ([#1422](https://github.com/schubydoo/scratchsmith/pull/1422))

If a static program brings no other libraries into the image, a dynamic tini brings the loader, its libraries and `/etc/ld.so.cache`. `pack` then lost the warnings about that cache, such as the one on a library that tini has only from a `glibc-hwcaps` directory, which can crash on an older CPU. They are now in the report. The image and the exit code do not change.

#### `--init` no longer says that a tini is staged in place of itself ([#1414](https://github.com/schubydoo/scratchsmith/pull/1414))

If the only tini could not be read at first, the warning said that it cannot be read, so that same file is staged. That warning is gone. The one that names the read error stays.

### Deprecated

#### `verify` with a signature from another repository than the identity names ([#1421](https://github.com/schubydoo/scratchsmith/pull/1421))

If the issuer is that of GitHub Actions and cosign does not confirm the repository that the identity names, `verify` now prints a warning, and the exit code stays the same. 3.0 refuses the image. If another repository signs it, name that one with `--certificate-github-workflow-repository`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#verify-other-repository).

## 2.11.0 (2027-01-01)

### Features

#### `pack github` checks which repository signed a release file ([#1405](https://github.com/schubydoo/scratchsmith/pull/1405))

With `--asset-bundle`, name the repository that the signature must come from with `--asset-certificate-github-workflow-repository`, or the same key in `[fetch]`. If it comes from another one, the pack exits `1`. Without it, if the issuer is that of GitHub Actions and cosign does not confirm the repository of the release, a new warning says so, and the exit code stays the same. The identity of a shared workflow is the same for each repository that calls it: see [The repository of a signature](https://schubydoo.github.io/scratchsmith/latest/pack-go/#the-repository-of-a-signature).

#### A confined build cannot make a namespace on Linux 7.4 ([#1396](https://github.com/schubydoo/scratchsmith/pull/1396))

On Linux 7.4 or later, a build with `pack go --cgo-confine` can no longer make or join a namespace, such as a user namespace, also as root. The same holds for the package tools with `--packages-confine`. A build whose compiler needs a namespace, such as a wrapper that runs `unshare`, now exits `1` where it exited `0`: set `CC` to the compiler itself. On an older kernel nothing changes.

#### `pack go --cgo-confine` also confines a build with cgo off ([#1399](https://github.com/schubydoo/scratchsmith/pull/1399))

Without `--cgo`, `pack go --cgo-confine` (or `cgo-confine = true` in `[fetch]`) exited `2`. It now builds with cgo off and confines that build, so an assembly file in a module can no longer include a file outside the folders that the build can read. The text report then says `confined build, cgo off`. If a source on the command line replaces a `[fetch]` table, a new warning says so when that drops `cgo = true` from such a build, or `cgo-confine = true` from a build with cgo off.

#### `diff` names FIFOs, sockets and devices ([#1386](https://github.com/schubydoo/scratchsmith/pull/1386))

`diff` now lists each FIFO, socket or device that is in only one tree, or whose type or device number differs, in the text and in the new JSON field `special_files`. Up to 2.10.0, it skipped them and could print `no changes`. If nothing else differs, `--exit-code` still exits `0`, and a new warning says that 3.0 exits `1`.

#### `pack github` checks GitHub's attestation of a release file ([#1402](https://github.com/schubydoo/scratchsmith/pull/1402))

Use `--asset-attestation`, or `asset-attestation = true` in `[fetch]`, with `--asset-certificate-identity` or its pattern form. cosign 2.6 or later then checks that a workflow run of the repository that you named, with that identity, attested the file. If not, the pack exits `1`. The JSON report lists `github-attestation` in `source.verified`. The repository must be public when the file is built. See [Check GitHub's attestation of the file](https://schubydoo.github.io/scratchsmith/latest/pack-go/#check-githubs-attestation-of-the-file).

#### `pack` warns about a library name that leads to a `glibc-hwcaps` copy ([#1403](https://github.com/schubydoo/scratchsmith/pull/1403))

If the image's loader cache leads a CPU without the level to a copy from a `glibc-hwcaps` directory, or to no library, `pack` now warns with the library name and the path from that directory. A program that opens that name there can crash, or not find the library. Add a baseline copy with that name by `--include`, or leave the copy out. The exit code does not change.

#### The image of a 386, arm, riscv64, ppc64le or s390x program names its own architecture ([#1400](https://github.com/schubydoo/scratchsmith/pull/1400))

`pack` now marks such an image with the program's architecture, such as `386`. Up to 2.10.0, it got the mark of the host, such as `amd64`. So the image has a new digest, and `docker run --platform linux/amd64` refuses a `386` image: name `linux/386`, or leave the option out. For any other architecture but amd64 and arm64, the mark is still the host's, and `pack` now warns. With `--runtime nerdctl`, `pack` now also loads an arm64 image on an amd64 host and the other way round, which failed before. See [the list](https://schubydoo.github.io/scratchsmith/latest/platforms/#the-architecture-of-the-image).

#### `lint` recognizes a PIE of an older linker ([#1390](https://github.com/schubydoo/scratchsmith/pull/1390))

An older linker, such as gold 2.29 of Amazon Linux 2, does not set the `DF_1_PIE` flag, and `lint` reported `PIE: no` for its programs. It now also reports PIE for a file of ELF type `DYN` that names a loader and has a `DT_DEBUG` entry, so `lint --fail-on no-pie` goes from exit `1` to `0` for it. A static PIE without the flag still reads as no PIE.

#### `lint` shows `unknown` for the canary and fortify of a static program ([#1390](https://github.com/schubydoo/scratchsmith/pull/1390))

A static program takes no symbol from a library, so `lint` cannot check either, and `no` was a guess. The JSON report has the new field `canary_detectable`, which is `false` for such a program, and `fortify_detectable` is now `false` there too (it was `true`). `--fail-on no-canary` and `no-fortify` still exit `1` for it, unless it has such a symbol itself, and now warn that they cannot be checked.

#### `pack` takes dynamic musl programs for arm64 ([#1392](https://github.com/schubydoo/scratchsmith/pull/1392))

`pack` and `graph` now take a dynamic musl program for arm64, such as one built on arm64 Alpine, by the same rules as one for x86_64. `pack go --cgo` also works on arm64 Alpine. Up to 2.10.0, all three exited `1` for such a program, and now they exit `0` if every library is found. Other architectures, and `pack --sysroot` with a musl program, are still refused.

#### `pack go --platform` builds for the other architecture ([#1404](https://github.com/schubydoo/scratchsmith/pull/1404))

`pack go --platform linux/arm64` builds an arm64 program on an amd64 host and packs it in an image for arm64, and `linux/amd64` does the same on an arm64 host. The key is `platform` in `[fetch]`. It works with cgo off only: `--cgo` with another platform than the host's, and any other value, exit `2`. See [Build for another platform](https://schubydoo.github.io/scratchsmith/latest/pack-go/#build-for-another-platform).

#### `post-pack` hooks run with `pack go` and `pack github` ([#1398](https://github.com/schubydoo/scratchsmith/pull/1398))

A `[hooks]` table that lists only `post-pack` commands now works with `pack go`, `pack github` and `[fetch]`. Up to 2.10.0, such a pack exited `2`. The report file of the hook names the source, and `SCRATCHSMITH_BINARY` is a temporary file that is removed when the pack ends. A table with a `pre-pack` command still exits `2`, and the message now names `pre-pack`. See [Hooks](https://schubydoo.github.io/scratchsmith/latest/ci/#run-your-own-steps-before-and-after-a-pack).

#### `--smoke` warns if the program probably crashed ([#1389](https://github.com/schubydoo/scratchsmith/pull/1389))

If the smoke run exits with a code that usually means a crash (`132` to `136`, `139` or `159`), `pack --smoke` now warns, names the signal and quotes the container's messages. The text report then no longer says `smoke-run ok`. Up to 2.10.0, `pack` did not warn about the crash. The exit code stays `0`, and `smoke_ok` stays `true`.

#### A `--sysroot` image no longer depends on the `ldconfig` of the host ([#1406](https://github.com/schubydoo/scratchsmith/pull/1406))

For a glibc program of the host's architecture, `pack --sysroot` now writes `/etc/ld.so.cache` itself on x86_64 and arm64, so it also works on a host with no `ldconfig`. Up to 2.10.0, another glibc version on the host gave the image another digest. The digest of these images changes once, and an image can be a few KB larger, so a tight `--max-size` can now fail. If a library that a program needs or `--include` names is in a `glibc-hwcaps` directory, `pack` still runs `ldconfig`.

#### `unpack` takes a layer of up to 16 GiB ([#1401](https://github.com/schubydoo/scratchsmith/pull/1401))

Up to 2.10.0, `unpack` exited `1` for a layer of more than 2 GiB, which many machine-learning images have. It now exits `0` for one of up to 16 GiB, and the limit for all layers of an image together stays at 16 GiB. `unpack` [needs disk space](https://schubydoo.github.io/scratchsmith/latest/inspect/#temporary-files-and-the-disk-space-that-unpack-needs) for the image and for its largest layer: about 32 GiB at these limits, or about 48 GiB for an archive from a pipe, and more if it has many small files. If you unpack archives that you do not trust on a small disk, use a file system of its own or a quota.

#### Fail a script on a whiteout that container runtimes read in different ways ([#1387](https://github.com/schubydoo/scratchsmith/pull/1387))

The JSON report of `unpack` has a new field, `whiteouts_ambiguous`. It is `true` when `unpack` warns about such a whiteout, which 2.10.0 showed only on standard error. To fail on it, run `jq -e '.whiteouts_ambiguous == false'` on the report. The warning and the exit code do not change.

### Fixes

#### The loader cache of another architecture lists a library such as `plugin.so` ([#1406](https://github.com/schubydoo/scratchsmith/pull/1406))

In an image for another architecture than the host's, `/etc/ld.so.cache` left out a library whose soname is no usual library name, such as `plugin.so`, if a copy with that name was beside it. A program then did not find `plugin.so` by its name in a directory that the loader does not search by itself, such as `/opt/lib`. The cache now lists it, as `ldconfig` does.

#### A Ctrl-C ends scratchsmith by the signal each time ([#1395](https://github.com/schubydoo/scratchsmith/pull/1395))

A terminal sends a Ctrl-C to scratchsmith and also to `cosign sign`, `cosign attest`, `strip`, `upx`, `localedef` and the container engine's command. If such a tool ended first, scratchsmith could report it as failed and exit `1`, and did so often for the engine's `load` without `--smoke`. It now ends by SIGINT each time, as [documented](https://schubydoo.github.io/scratchsmith/latest/reference/#a-run-ended-by-a-signal). The same holds for a Ctrl-\ (SIGQUIT).

#### A `glibc-hwcaps` copy no longer hides the baseline copy of a library ([#1403](https://github.com/schubydoo/scratchsmith/pull/1403))

An image can have a library from a `glibc-hwcaps` directory, such as `glibc-hwcaps/x86-64-v4`, and its baseline copy from another directory, by `--include` or because a program needs it. If scratchsmith finds an order of the library directories for it, a program that opens the library by name now gets the baseline on a CPU without that level. With 2.10.0, it could get the other copy there and crash. A CPU with the level can now get the baseline where 2.10.0 gave it the faster copy. In such an image, `/etc/ld.so.conf` and `/etc/ld.so.cache` can change.

#### A registry that pauses for 30 seconds no longer ends a push ([#1393](https://github.com/schubydoo/scratchsmith/pull/1393))

`--push`, `index` and `verify` could fail with `Operation timed out (os error 110)` if the registry stopped reading an upload for 30 seconds, or if the network lost a packet or was down for a few seconds while the registry was silent. They now go on, with a warning after 60 seconds. A download of `pack github` gets through such an outage too, and still fails after 60 seconds without data. If the network goes down for good during an upload, the command now usually takes about 15 to 30 minutes to exit `1`.

#### `pack --init` warns of a library that does not fit a tini of the other ARM float type ([#1385](https://github.com/schubydoo/scratchsmith/pull/1385))

If a static 32-bit ARM program is hard-float and a dynamic tini is soft-float, or the other way round, `pack` now warns of a library that does not fit that tini. 2.10.0 left this warning out, and the one on a tini whose loader path probably leads to no loader. The warning on a library names 3.0 only if the library does not fit the program either. The image and the exit code do not change.

#### `unpack` warns of an entry for the image root that is not a directory ([#1394](https://github.com/schubydoo/scratchsmith/pull/1394))

If a layer has an entry such as `.` or `/.` that is a file, link, device or FIFO, `unpack` now prints one warning. Some container runtimes, such as podman 5.8.7 and 6.2, refuse that layer, and 2.10.0 said nothing. `unpack` still leaves the entry out, and the exit code and the JSON fields do not change.

### Deprecated

#### `--asset-bundle` with a signature from another repository ([#1405](https://github.com/schubydoo/scratchsmith/pull/1405))

If the issuer is that of GitHub Actions and the signature is not from the repository of the release, `pack github` goes on with a warning in 2.x. 3.0 refuses the file. If another repository signs it, name that one with `--asset-certificate-github-workflow-repository`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#asset-bundle-other-repository).

#### `diff --exit-code` with exit code 0 for special files ([#1386](https://github.com/schubydoo/scratchsmith/pull/1386))

If two trees differ only in FIFOs, sockets or devices, `diff --exit-code` exits `0` in 2.x. 3.0 exits `1`. If your gate must not see these files, remove them from both trees first. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#diff-special-files).

## 2.10.0 (2027-01-01)

### Features

#### The GitHub Action warns about a file name pattern in `args` ([#1366](https://github.com/schubydoo/scratchsmith/pull/1366))

If a `*`, `?` or `[...]` in the `args` input expands to file names on the runner, the Action now prints a warning. `pack` gets the same arguments as before.

#### Warnings for more files and layer entries that 3.0 refuses ([#1373](https://github.com/schubydoo/scratchsmith/pull/1373))

`pack`, `graph` and `unpack` now name 3.0 for more inputs that it refuses, with the same exit code as before. Up to 2.9.5, a library, an `--add-binary` file or a tini of `--init` that does not fit the byte order or ARM float type of the program gave no warning, or only one that says that Scratchsmith keeps the copy. A needed name that ends in `/` and a layer entry of an unknown tar type gave a warning that did not name 3.0.

#### A scan gate warns if a package database was not read ([#1372](https://github.com/schubydoo/scratchsmith/pull/1372))

With `--scan-fail-on` or another severity limit, `pack` now prints a deprecation warning in three more cases in which the scan can miss the packages. An I/O error hides the package database, the only one is behind a link out of the `--sysroot` root that gave no such warning before, such as one through another link, or `pack` read only the rpm one of two databases and `rpm` names no package, not even for the C library. The exit code does not change.

#### `pack github` takes more signer patterns if cosign was built with a release of Go from 1.26.0 on ([#1371](https://github.com/schubydoo/scratchsmith/pull/1371))

`--asset-certificate-identity-regexp` now takes a pattern such as `^([Bb]c|B)$`, with one letter in both cases in an alternative, if `cosign version --json` names such a release. With any other cosign, or none, such a pattern still exits `2` before the download, because an older Go may match another identity with it.

#### Warnings for a program that may not start through its loader path ([#1375](https://github.com/schubydoo/scratchsmith/pull/1375))

`pack` and `graph` now warn of a loader path with no NUL byte at its end, of a relative one that is not UTF-8, and of one that leads to a file that names a loader itself, so that is probably no loader. `pack` checks a tini of `--init` and an `--add-binary` file too. Up to 2.9.5, only a path that ends in `/` or `/.` with `--sysroot` gave a warning, and it did not name 3.0. The image and the exit code do not change.

#### `pack --scan` warns if a limit of grype's own passes a file that grype could not read ([#1372](https://github.com/schubydoo/scratchsmith/pull/1372))

If grype reports a `fail-on-severity` of its own configuration, such as one in `GRYPE_FAIL_ON_SEVERITY`, and the scan can miss a part of the image, such as a file that grype could not unpack or copy, `pack` now prints a deprecation warning. The exit code and the warning in the report do not change.

#### Warn when an `https` registry leads to plain `http` ([#1367](https://github.com/schubydoo/scratchsmith/pull/1367))

`pack --push`, `index` and `verify` now print a warning if a registry with `https` names a plain `http` address for an upload, or if a read by digest is redirected to one. They still use that address, with the same exit code.

#### `pack` warns about a relative `--workdir` ([#1370](https://github.com/schubydoo/scratchsmith/pull/1370))

`pack` with a relative path in `--workdir` or the `workdir` key, such as `--workdir data`, now prints one deprecation warning to standard error. Many container runtimes do not start such an image. The image and the exit code do not change.

#### A warning that names the 3.0 limit for a silent registry ([#1374](https://github.com/schubydoo/scratchsmith/pull/1374))

If a registry request of `--push`, `index` or `verify` moves no data in either direction for 30 minutes, a new warning says that 3.0 ends such a request with exit code 1. It comes beside the warnings that a silent registry already gives. The command still goes on waiting, with the same exit code.

#### `verify` warns about an exit code that changes in 3.0 ([#1369](https://github.com/schubydoo/scratchsmith/pull/1369))

When `verify` refuses an empty `--certificate-identity` or `--certificate-oidc-issuer`, or a pattern with an unmatched `)`, with exit code `1`, it now prints a warning first. The exit code does not change. With `--sbom`, another error can come first, and then there is no warning.

### Fixes

#### `unpack` reads the AWS Lambda base images ([#1376](https://github.com/schubydoo/scratchsmith/pull/1376))

The layers of these images, such as `public.ecr.aws/lambda/python:3.12`, have a directory entry with an empty name, which stands for the root of the image. `unpack` exited `1` with `its name is empty`, and now reads the entry as `./`, as Docker and podman do. An empty name still exits `1` on any other entry, after an empty GNU long name, or beside `./` or a second empty name in the same layer.

### Security

#### `unpack` refuses a layer that deletes or replaces a lower directory and then makes it again ([#1377](https://github.com/schubydoo/scratchsmith/pull/1377))

If a layer deletes a lower directory that is not empty, or replaces it with a file, link or device, and a later entry makes it a directory again, overlay storage can show the lower files and other runtimes leave them out. `unpack` now, as a security exception, exits `1` and names the entry. Through 2.9.5, it refused only an entry at or beneath the path that the whiteout names. For the other layers it exited `0` without those files, sometimes with a warning. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).

### Deprecated

#### A file name pattern in the `args` input of the GitHub Action ([#1366](https://github.com/schubydoo/scratchsmith/pull/1366))

The Action expands a `*`, `?` or `[...]` in `args` to the files that match on the runner. In 3.0, it passes the pattern to `pack` as written. Write the file names themselves. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#deprecated-input-shapes).

#### A scan gate when a package database was not read ([#1372](https://github.com/schubydoo/scratchsmith/pull/1372))

3.0 fails a pack with a scan gate if an I/O error hides the package database, or if the only one is behind a link out of the `--sysroot` root. Up to 2.9.5, `pack` warned only about some of these links. 3.0 also fails if a dpkg database is not read beside an rpm one and `rpm` names no package, not even for the C library. Fix the cause that the warning names, or set `--packages report`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records).

#### A file that does not fit the program, and an unknown tar type ([#1373](https://github.com/schubydoo/scratchsmith/pull/1373))

3.0 refuses [a library of another byte order or ARM float type](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-of-another-byte-order) than the program. It also refuses a program from `--add-binary` or a tini from `--init` of another byte order or, if it and the program are dynamic, of the other float type. With `--sysroot`, it also refuses [a needed name that ends in `/` after a file](https://schubydoo.github.io/scratchsmith/latest/deprecations/#needed-name-that-ends-in-a-slash). `unpack` refuses an image with [a layer entry of tar type `7` or of an unknown type](https://schubydoo.github.io/scratchsmith/latest/deprecations/#layer-entry-of-an-unknown-type). Each warning says what to change.

#### A loader path that the kernel cannot use ([#1375](https://github.com/schubydoo/scratchsmith/pull/1375))

3.0 refuses a program, or a tini from `--init`, with [a loader path that the kernel cannot use](https://schubydoo.github.io/scratchsmith/latest/deprecations/#loader-path-that-the-kernel-cannot-use). That is a path with no NUL byte at its end, a relative one that is not UTF-8 (it works only if the image has that loader), or, with `--sysroot`, one that ends in `/` or `/.`. Link the program with the absolute path of its loader. This also applies to an image that starts the loader itself.

#### A limit of grype's own when grype could not read a file of the image ([#1372](https://github.com/schubydoo/scratchsmith/pull/1372))

3.0 fails such a pack, as `--scan-fail-on` does already, also if an entry that grype can read as its configuration came into the directory of the pack during the scan. It counts a limit such as one in `GRYPE_FAIL_ON_SEVERITY`, in a file named in `GRYPE_CONFIG`, or in `~/.grype.yaml`, if grype reports it. Fix the cause that the warning names, such as a `TMPDIR` with too little room. A damaged archive still only warns, and so does a failed update of grype's database if grype can go on without it. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#own-limit-missed-file).

#### An `https` registry that leads an upload or a read by digest to plain `http` ([#1367](https://github.com/schubydoo/scratchsmith/pull/1367))

3.0 will refuse a plain `http` address that a registry with `https` names for an upload, and a redirect of a read by digest to one. Until then, each case prints one warning. Make the registry, or the proxy before it, name `https` addresses. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#https-registry-http-address).

#### A relative path in `--workdir` or the `workdir` key ([#1370](https://github.com/schubydoo/scratchsmith/pull/1370))

3.0 will refuse a relative working directory, such as `--workdir data`. Write an absolute path, such as `/data`. An empty value stays accepted. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#relative-workdir).

#### A registry request that moves no data for 30 minutes ([#1374](https://github.com/schubydoo/scratchsmith/pull/1374))

`--push`, `index` and `verify` can wait without end for a registry that goes silent. In 3.0, a request for which scratchsmith sees no data move in either direction for 30 minutes ends, and the command exits 1. The time starts again when the system takes more of an upload, or when a part of the answer comes. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#stalled-registry-request).

#### Exit code `1` of `verify` for an empty or invalid signer ([#1369](https://github.com/schubydoo/scratchsmith/pull/1369))

In 3.0, `verify` exits `2`, not `1`, if `--certificate-identity` or `--certificate-oidc-issuer` is empty, or if the `--certificate-identity-regexp` pattern has an unmatched `)`. A pattern that only cosign refuses still exits `1`. If a script reads the exit code, let it also take `2` as a failure. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-exit-code-that-changes-in-30).

## 2.9.5 (2026-12-31)

### Fixes

#### Warn if the image selects `C.UTF-8` without its data ([#1359](https://github.com/schubydoo/scratchsmith/pull/1359))

glibc needs data on disk for `C.UTF-8`, but `pack` took it for a built-in locale. With `--env LANG=C.UTF-8` or an `LC_` entry like it, `pack` now warns that a glibc program falls back to the C locale, also without any `--locale`. Add `--locale C.UTF-8` to stage the data. A musl program has this locale built in and gets no warning. The exit code is the same.

#### `graph --sysroot` shows the copy that musl loads for a program outside the root ([#1358](https://github.com/schubydoo/scratchsmith/pull/1358))

If a musl program outside the `--sysroot` directory finds a library through `$ORIGIN`, and that directory also has a copy, `graph` showed the copy under the directory. musl's loader takes the one beside the program when `$ORIGIN` comes first, and `graph` now shows that one. If a library is missing or refused in the loader's order and the order of 2.9.4 gives a better result, `graph` keeps that order and warns.

#### Name the I/O error if a file of a flag comes from another place ([#1359](https://github.com/schubydoo/scratchsmith/pull/1359))

If an I/O error, such as one of the disk, hid a file, `pack --init` took another tini and `--ca-certs` another bundle with no message, and `--nss` said that the module was not found. With `--sysroot`, `--ca-certs`, `--tz`, `--init` and `--locale` said that the root has no such file. Now the warning names the path and the error, and what `pack` takes instead: another file, or for `--locale` one that `localedef` compiles. An NSS module is left out, as before, and the exit codes stay the same.

#### Warn if another file replaces the program in the image ([#1364](https://github.com/schubydoo/scratchsmith/pull/1364))

With `--sysroot`, a library of the root can have the same path in the image as the packed program. If it replaces the program and the two differ, the program does not start from there, and `pack` now warns and names both. The same warning comes for the loader, for the link with the name that you gave, and for a program that tini of `--init` replaces. What the image holds does not change, and the exit code stays `0`.

#### Warn if an NSS module replaces a library in the image ([#1359](https://github.com/schubydoo/scratchsmith/pull/1359))

With `--sysroot`, a library outside the root can have the same path in the image as an NSS module of the root, such as `libresolv.so.2`. The module replaces the library, and the program can then fail to start. If the two differ, `pack` now names both. What the image holds does not change, and the exit code stays `0`.

#### List and count a replaced file once in the size report ([#1359](https://github.com/schubydoo/scratchsmith/pull/1359))

With `--sysroot`, a file from outside the root and one in it can have the same path in the image, which holds only one of them. The report of `pack` listed that path twice, and its totals counted the file twice. Now it lists and counts the path once. `--max-size` was right already, and what the image holds does not change.

#### `pack` warns past a library of another architecture ([#1358](https://github.com/schubydoo/scratchsmith/pull/1358))

glibc's loader skips a library of another architecture on the search path and looks further. The check for libraries that the image's loader does not find, or takes from another place, stopped at such a file, for example one from `--add-file`, so its warning was missing. It now goes on as the loader does, and the `--add-file` that it advises names a free place, if there is one. The exit code stays the same.

#### `unpack` uses less memory for a large image config or manifest ([#1361](https://github.com/schubydoo/scratchsmith/pull/1361))

`unpack` now keeps only the fields that it reads from `index.json`, `manifest.json`, an image manifest or an image config, not the whole file. A crafted 4 MiB config took over 500 MB of memory before, and now takes about 10 MB. A crafted list of many images or layers still takes more, up to about 270 MB in our tests. What `unpack` accepts and refuses does not change.

#### `unpack` warns about a layer that holds one path twice ([#1361](https://github.com/schubydoo/scratchsmith/pull/1361))

Podman, and Docker with the classic image store, refuse a layer with two entries for one path. `unpack` still lets the last entry win, and now warns about it. The files and the exit code stay as they were.

#### `unpack` warns about a directory mode that some container runtimes reset ([#1361](https://github.com/schubydoo/scratchsmith/pull/1361))

A later layer can hold a file or a whiteout in a directory of a lower layer and have no entry for that directory. Podman and Docker with the classic image store then show the directory with the mode `0755` on overlay storage, whatever mode the lower layer gives it. `unpack` keeps the mode of the lower layer, as before, and now prints one warning line. The exit code stays as it was.

#### Do not name a link if an I/O error hides a package database ([#1359](https://github.com/schubydoo/scratchsmith/pull/1359))

If an I/O error, such as one of the disk, hid a file of the package database in a `--sysroot` root, `pack` warned about the error. It also said that the path leads through a link to itself, and there is no such link. Now it names only the error. The exit code is the same.

## 2.9.4 (2026-12-29)

### Fixes

#### Judge rare cases of an added link as the kernel does ([#1336](https://github.com/schubydoo/scratchsmith/pull/1336))

A link that `--symlinks` keeps and that needs more than 40 links in one lookup now always gets the warning that it will dangle, and one that needs exactly 40 no longer does. With `skip-unsafe`, two entries can have one place in the image, one of them through a linked directory. Then `pack` could leave out another link that goes through that place and works. It now keeps that link, so a gate on the content of the image, such as `--scan-fail-on`, can give another result.

#### Take an `--include` library and `$LIB` that fit the program ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

For an `--include` name in a search path directory with `:` in its name, `pack` and `graph` took a copy for any CPU. They now go on to a copy that fits, as they do for the other libraries. The value of `$LIB` now also comes from a libc with the byte order and ARM float type of the program. If a library is then missing or refused, the picks of 2.9.3 stay, with a warning. The image can hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.

#### `--init` takes back only its own files ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

If the loader and libraries of a dynamic tini do not fit in the image, `pack` removes them again. When it staged in the `--output` directory itself, it also removed a file that another process had put there in that short time. It now removes only what it made.

#### The `--init` warning names the path of the other file ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

With a dynamic tini, `pack` warns if the image has another file with the name of one of tini's libraries. The warning now also gives the path of that file. If the image already has all that tini loads, it no longer says that `pack` did not add the files.

#### `install.sh` and the Action name a mirror from `cosign initialize` ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

With a Sigstore mirror from `cosign initialize --mirror` that does not work, or that serves another Sigstore, the signature check of a good release fails. `install.sh` and the GitHub Action now name the file that sets the mirror, and say how to leave it out. The check itself is the same.

#### Name the missing library when `pack` keeps a copy that the loader skips ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

If a program misses a library with the copies that the loader takes, `pack` and `graph` keep the copies of an older release and warn. The warning now names the missing library, or the file that Scratchsmith refuses and why. It lists at most 16 copies and says how many more there are.

#### Limit how much one kind of warning prints ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

Files with very many or very long entries could make `pack` and `graph` print hundreds of megabytes of warnings. Now stderr gets about 256 KiB of the lines about one thing, such as libraries of another architecture, and one more line says how many are left out. The warnings of a normal program do not change. In `graph --format json`, the fields `warnings` and `notes` still hold all of their own lines. No field of the `pack` report holds the lines that are left out.

#### The musl warning about a path that is too long gives the length that fits ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

If the path of a musl program is too long for its `$ORIGIN`, `pack` and `graph` advise an absolute directory. musl skips that one too if it is too long. The warning now gives the most bytes that it can have.

#### Warn about two libraries that the loader takes for one name ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

The loader reads the numbers in a library name by their value, so `lib1.so` and `lib01.so` are one name in `/etc/ld.so.cache`. If that cache lists both and they are different files, a program could get the wrong one with no warning. `pack` now warns and names them.

#### Do not copy `libresolv` twice with glibc before 2.34 ([#1336](https://github.com/schubydoo/scratchsmith/pull/1336))

On a host with such a glibc, or with a `--sysroot` root that has one, such as Ubuntu 18.04 or Amazon Linux 2, the image of a program that needs `libresolv` held that library twice, for example as `libresolv-2.27.so` and as `libresolv.so.2`. Now the second one is a link to the first. The image is about 100 KB smaller, and the size report and `--max-size` count the library once. So the digest of such an image changes.

#### Write a very deep tree to `--output` faster ([#1336](https://github.com/schubydoo/scratchsmith/pull/1336))

With `--no-build --output`, `pack` opened each directory again from the top, part by part, so the work grew with the square of the depth. An added file 1,400 directories deep took 3 million calls that open a file or directory, and now takes about 18,000. This needs Linux 5.6 or later. The files that `pack` writes and its warnings do not change.

#### `pack` warns of a second copy that comes from a hard link ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

If an `--add-binary` library is a hard link to a library that the image already has, the loader takes both for one file on the host, but the image gets two. `pack` now warns if a program can load both, as it does for a path through a link. The warning gives the `SRC` and the `DST` for one copy.

#### Warn if one library replaces another in the image ([#1336](https://github.com/schubydoo/scratchsmith/pull/1336))

With `--sysroot`, a library outside the root and one in it can have the same path in the image, which holds only one of them. If the two differ, `pack` now names the library that is not in the image and the one that replaced it. Before, it warned only about a program that loads the wrong library, and gave a reason that did not fit. That warning now gives the right one. What the image holds does not change.

#### `unpack` shows the first error if its cleanup fails too ([#1335](https://github.com/schubydoo/scratchsmith/pull/1335))

If `unpack` could not make the directory of a whiteout, and then could not undo its own changes there, it showed only the second error. It now shows the first one, which is the cause, and then the other. If a file of a lower layer kept a temporary name, the message gives that name. The exit code is the same.

#### Fail if an I/O error hides a package database that you asked for ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

If the disk or a network share gave an error for a package database, `pack` could take it for missing, for example a dpkg database beside an rpm one. With an explicit `--packages image`, or `--packages sbom` with `--sbom` or `--scan`, it then exited `0` with packages missing. It now exits `1` and names the path. Without the explicit option, it only warns.

#### Warn if a search path cannot be read ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

If the disk or a network share gave an error for a path, `pack` and `graph` took the file for missing and did not say so. The image could then lack a file or hold another copy. Now they print a warning with the path and the error, once for each kind of error. The exit code of `graph` does not change.

### Security

#### Fail the scan gate if an I/O error can hide a Nix database ([#1338](https://github.com/schubydoo/scratchsmith/pull/1338))

With `--scan-fail-on`, `pack` now, as a security exception, exits `1` if an I/O error can hide a Nix database of the image. Through 2.9.3, it exited `0`, and the scan could miss the packages of that database. With `--scan` and no gate, it only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#nix-database-that-an-io-error-can-hide).

## 2.9.3 (2026-12-29)

### Fixes

#### `doctor` looks for each tool where `pack` does ([#1325](https://github.com/schubydoo/scratchsmith/pull/1325))

`doctor` showed `ok` for a tool that is only in `/usr/sbin` or `/sbin` and not on `PATH`, but `pack` looks there only for `ldconfig` and failed. It also showed `ok` when the first `ldconfig` failed and a later one worked, but `pack` uses the first. Both now show `MISS`, and a first `ldconfig` that does not answer shows `warn`. The exit code of `doctor` is still `0`.

#### `pack go` and `pack github` remove the program's directory when a signal ends them ([#1325](https://github.com/schubydoo/scratchsmith/pull/1325))

If SIGINT (Ctrl-C), SIGTERM, SIGHUP or SIGQUIT ends `pack go` or `pack github`, scratchsmith now removes `scratchsmith-go-*` or `scratchsmith-github-*` from `$TMPDIR` first. Before, that directory stayed, and the second can hold up to 2 GB. scratchsmith has 2 seconds for the removal, and up to 1 of them can go to the wait for a killed build to end. What it cannot remove in that time stays, and so does the directory after a SIGKILL.

#### `pack` and `graph` skip a library of another byte order or ARM float type ([#1330](https://github.com/schubydoo/scratchsmith/pull/1330))

If the first copy of a library on a glibc program's search path had the other byte order or, on 32-bit ARM, the other float type (hard or soft), the search took it. It now goes on to a copy that fits, as the loader of Debian does. If there is no such copy, the first one stays. All the first copies stay if a library of the program is missing or refused with the copies that fit, and none is with the first ones. The image can then hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.

#### `pack` and `graph` skip a library for another CPU if RPATH or RUNPATH spells out a directory with `:` ([#1330](https://github.com/schubydoo/scratchsmith/pull/1330))

If an RPATH or RUNPATH spells out the `:` in the name of a directory, a library there loads only through the loader cache, and the loader takes from it only a library for its own CPU. If the copy there was for another CPU, it went into the image with a warning, even if a default directory had a good copy. The search now takes the good copy, unless a library of the program is missing or refused with the good copies, and none is with the first ones. The image can then hold another copy, so `--scan-fail-on`, `--max-size`, `--deny` or `--require` can give another result, and a copy whose soname has a `..` part fails the pack.

#### `pack go` reads a `GOPRIVATE` pattern with many stars fast ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

A pattern in `GOPRIVATE` or `GONOSUMDB` with many `*` could keep `pack go` busy for minutes. It now takes no noticeable time. The modules that a pattern matches stay the same.

#### `graph --sysroot` finds the libraries beside a musl program outside the root ([#1330](https://github.com/schubydoo/scratchsmith/pull/1330))

If a musl program outside the `--sysroot` directory finds a library through `$ORIGIN`, `graph` looked for it only under that directory, listed it as missing and exited `1`. It now also looks beside the program, as it already does for a glibc program. It looks there last, so a name that the search under the root finds keeps that copy.

#### Keep the text of `graph` small for a very deep chain of libraries ([#1329](https://github.com/schubydoo/scratchsmith/pull/1329))

The indentation of the `graph` text grew with the depth, so a chain of 8,000 libraries gave 129 MB. Now a tree has 64 levels at most, and what a library at the last level needs is in a new tree below, which starts with `continued: `. The text of a program with fewer levels does not change, and neither does `--format json`.

#### `pack` fails if it cannot read a library while it builds the loader cache ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

If a staged library or its directory could not be read, for example because of a disk error, `pack` left the library out of its checks or out of the loader cache, said nothing and exited `0`. It now names the file and exits `1`. A file that you have no permission to read is still skipped, as `ldconfig` does. See [History of the exit codes](https://schubydoo.github.io/scratchsmith/latest/reference/#history-of-the-exit-codes).

#### Find each library beside a name with a long number ([#1329](https://github.com/schubydoo/scratchsmith/pull/1329))

An image could fail to start with exit code 127, because the loader missed a library in `/etc/ld.so.cache`. The cause is a library name with a number above 2147483647, such as a hash or a time stamp, and it can also hide a library with an ordinary name. Now `pack` writes the cache for the search of the loader, with some entries more than once if needed, and warns if the loader still misses a library or takes another one in its place. The cache of an image without such a name does not change.

#### `--strip`, `--upx` and `--locale` work with an `--output` that starts with `-` ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

If `pack` cannot stage in `$TMPDIR`, it stages in the output directory. With a relative name such as `--output=-V3`, `strip`, `upx` and `localedef` then took the path for an option. `--strip` and `--upx` failed, and `--locale` could exit `0` with an empty locale directory. All three now work.

#### `pack --sysroot` warns about a package database link that leads out of the root ([#1326](https://github.com/schubydoo/scratchsmith/pull/1326))

In some `--sysroot` roots, a link in the package database leads to a file or directory that only this host has. For an rpm database directory, and for an absolute link that gets there through another link in the root, `pack` left the packages out and did not name the link. It now warns and names the link and its target, and the error of an explicit `--packages sbom` or `image` names them too. The exit code does not change.

#### `pack` warns about a dpkg database that it cannot read beside an rpm one ([#1326](https://github.com/schubydoo/scratchsmith/pull/1326))

If a host or a `--sysroot` root has a dpkg and an rpm database, and this host has no `dpkg-query`, `pack` reads only the rpm one. It now warns that the report, the SBOM and the scan can miss the dpkg packages. The exit code does not change. With `dpkg-query`, `pack` reads the dpkg database in place of the rpm one, as before.

#### A skipped `--add-file` link does not block the package records ([#1326](https://github.com/schubydoo/scratchsmith/pull/1326))

With `--symlinks skip-unsafe`, an `--add-file` link that `pack` left out could still block the package records, for example at `/etc/os-release`. So `--packages image`, and `--packages sbom` with `--sbom` or `--scan`, failed with exit `1`, and the default left the records out of the SBOM and the scan. `pack` now writes the records there, and these packs exit `0`. A scan gate can then find more, because it sees the packages.

#### The message of a failed `--scan-fail-on` gate counts the `unknown` findings ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

With `--scan-fail-on negligible`, a finding that grype could not rank fails the pack too. The message now ends with `unknown=` and their count. Before, it could say `1 finding(s)` and show only zeros.

#### `--smoke` passes a foreign program that only prints `exec format error` ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

If the image is for another architecture than the host, a program that printed `exec format error` failed the smoke run, also when it ran and exited `0`. Now the message counts only after an exit code other than `0`. An image that the host cannot run still fails.

#### `pack` and `graph` warn about a library or loader path that ends in `/` ([#1330](https://github.com/schubydoo/scratchsmith/pull/1330))

With `--sysroot`, a needed library or a loader path such as `/opt/lib/libfoo.so/` was found with no warning, but no loader or kernel opens a file by such a path. `pack` and `graph` now warn that the library cannot be opened, or that the program cannot start. The exit code stays `0`.

#### `pack --watch` sees a program swapped for one of the same size and time ([#1328](https://github.com/schubydoo/scratchsmith/pull/1328))

A `cp -p` or `mv` can put another build in place that has the same size and modification time. `--watch` missed it, and now packs it. For this, it reads the program once for each pack, and again if the file changed but its size and time did not.

### Security

#### `graph --sysroot` limits the search path file of musl's loader to 1 MiB ([#1330](https://github.com/schubydoo/scratchsmith/pull/1330))

For a musl program, `graph --sysroot` reads the root's `/etc/ld-musl-<arch>.path`. If the file holds more than 1 MiB before its first NUL byte, `graph` now exits `1` and names the file, as a security exception. Through 2.9.2 it had no limit. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-musl-path-file-past-its-limit).

## 2.9.2 (2026-12-28)

### Fixes

#### `verify` and `index` use less memory for a large manifest or config ([#1319](https://github.com/schubydoo/scratchsmith/pull/1319))

`verify` and `index` now keep only the fields that they read from a manifest or an image config, not the whole file. What they accept and refuse does not change.

#### Reproducing a release is not changed by another cargo-zigbuild build ([#1316](https://github.com/schubydoo/scratchsmith/pull/1316))

Up to 2.9.1, `scripts/build-release-binary.sh` shared cargo-zigbuild's cache folder with your other cargo-zigbuild builds. So one with another zig at the same time could change the linker, and with it the bytes of the binary. Each run now uses its own cache folder. The script also stops with an error if the binary does not name the linker of the zig that it printed.

#### `unpack` gives a file with a blank mode the mode `0000` ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

A file, FIFO or device whose tar entry has a blank mode field now gets the mode `0000`, as in Docker and podman. Before, it got the default mode of a new file. A user who is not root can no longer read such a file, so `diff` exits `1` for that tree and a scanner can miss the file: run `chmod -R u+r` on the tree first. We know of no tool that writes a blank mode.

#### `unpack` warns about a whiteout in a directory that the layer deletes ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

If a whiteout lies in a directory that an earlier whiteout of the same layer deletes, some container runtimes show that directory, empty, and others do not. `unpack` still leaves it out, as overlay storage does, and now prints its warning that runtimes can show other files. We know of no tool that writes such a layer.

#### `unpack` warns about a hard link that overlay storage cannot load ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

A hard link can lead to a file that only a lower layer holds, or through a symlink of a lower layer. `unpack` now warns that overlay storage, as Docker and podman normally use it, cannot load such a layer. The files, the report and the exit code stay as they were.

#### `unpack` warns about a tar type that Docker and podman refuse ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

A layer with an entry of tar type `7` or of an unknown type still unpacks with exit `0`, and `unpack` now warns that Docker and podman refuse that layer. The report now also lists the file capabilities of such an entry.

#### `unpack` gives a directory that no layer lists the mode `0755` ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

The parent of a file, or the directory of a whiteout, that the layers do not list now gets the mode `0755`, as in Docker and podman. Before, the umask of the user set it. With a umask other than `022`, `diff --exit-code` can now exit `1` for a new tree and one that an older version unpacked: unpack both images again. The target directory, and a directory that is already there, keep their mode.

### Security

#### A replaced `--oci-archive` keeps the group and ACL of the old file ([#1320](https://github.com/schubydoo/scratchsmith/pull/1320))

When `pack --oci-archive` replaces a file, the new archive now keeps its group and access ACL too. If `pack` cannot keep one of them, then, as a security exception, the archive has no ACL, and its group and all other users get only the permissions that all of these had in the old file: its group, all other users, and each user and group that its ACL names. So `0644` stays, and `0640` becomes `0600`. A warning names the archive if its permission bits change, and the exit code is the same. To give access again, use `chmod`, for one group only after `chgrp` ([Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file)).

#### `unpack` keeps the setuid and setgid bits of a file that a later layer links again ([#1322](https://github.com/schubydoo/scratchsmith/pull/1322))

If a link of a later layer changes the mode or owner of a file that has other names, `privileged_paths` now lists those names with every setuid and setgid bit that a container runtime can give them. An owner is `null` if runtimes can give the file those bits with different owners, and `unpack` prints a warning. No exit code changes. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-setuid-file-that-a-later-layer-links-again).

#### `verify` refuses an empty identity or issuer ([#1318](https://github.com/schubydoo/scratchsmith/pull/1318))

With cosign 1.x and `COSIGN_EXPERIMENTAL=1`, an empty `--certificate-identity` or `--certificate-oidc-issuer` skipped that comparison. So through 2.9.1, `scratchsmith verify` could exit `0` for another signer, for example with an unset CI variable. Now, as a security exception, it exits `1`. Set both values. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-empty-identity-or-issuer).

## 2.9.1 (2026-12-28)

### Fixes

#### The GitHub Action removes its temporary folder and keeps each output whole ([#1299](https://github.com/schubydoo/scratchsmith/pull/1299))

The Action now removes the folder of its download at the end of that step, also if the step fails, so a self-hosted runner does not collect them. Its `rootfs` output now holds the whole path when the name of the `output` directory has a line break.

#### Earlier and clearer checks in `verify`, registry logins and `pack github` ([#1302](https://github.com/schubydoo/scratchsmith/pull/1302))

Without `--sbom`, `verify` now refuses a pattern with an unmatched `)` before it asks the registry, still with exit `1`. A Docker configuration file that cannot be read or parsed still counts as no login, but `--push`, `index` and `verify` now warn about it. `pack --asset` with a file that is no archive now works over a `[fetch]` table that sets `asset-member`. An error about a wrong digest from a registry says so only once.

#### A warning about a silent registry, and a new token when one expires ([#1304](https://github.com/schubydoo/scratchsmith/pull/1304))

When a registry sends and takes no data for 60 seconds, `--push`, `index` and `verify` now print a warning that names it, and go on waiting as before. The exception is the first request with a stored login, which still fails after 60 seconds. A slow upload that still moves gives no warning. When a token expires during a long push, scratchsmith now gets a new one the same way and sends the refused request again, where the push failed with a `401` before.

### Security

#### More requests to an `https` registry stay on `https` ([#1303](https://github.com/schubydoo/scratchsmith/pull/1303))

Now, as a security exception, for an `https` registry, `--push`, `index` and `verify` do not follow a redirect of an upload, of a manifest push, of a manifest read by its tag or of the login check to a plain `http` address, and ask no `http` token server for an anonymous token. The command then exits `1`, where it could exit `0` before. Without a stored login, a refused login check or token server is only a warning, unless the registry needs the token. This can stop a registry behind a TLS proxy that still advertises `http`: make the registry or the proxy name `https` addresses. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-https-registry-that-leads-to-a-plain-http-address).

#### `index` and `verify` read at most 16 MiB of a manifest ([#1312](https://github.com/schubydoo/scratchsmith/pull/1312))

Now, as a security exception, `index` and `verify` exit `1` if a manifest from a registry is over 16 MiB, where they could exit `0` before. For `index`, the same limit holds for an image config. The error names which one and the limit. `--push`, `index` and `verify` also exit `1`, where they could exit `0`, if the registry needs an anonymous token and the answer with it is over 16 MiB, from Docker Hub's token server or one at the registry's own address. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-manifest-or-image-config-over-16-mib-from-a-registry).

## 2.9.0 (2026-12-28)

### Features

#### Limit the package tools in the GitHub Action ([#1285](https://github.com/schubydoo/scratchsmith/pull/1285))

The action has a new input, `packages-confine`. It sets `--packages-confine` for a pack with `sysroot`, which lets the tools that read the root's package database write only in a private directory. If the runner cannot do that, `on` fails the pack, and `auto` warns and goes on without the limit. The input needs scratchsmith v2.8.0 or later. Empty keeps the default, `off`.

### Fixes

#### Pack a program whose library names hold long numbers ([#1293](https://github.com/schubydoo/scratchsmith/pull/1293))

`pack` could crash with exit code 134 on a program with more than 20 libraries, where names hold a number above 2147483647, such as a hash or a time stamp. Now it writes the loader cache for them. In an image for another architecture than the host's, the loader also usually finds more of these libraries than before. The cache of an image without such names does not change.

#### Read the loader path of a program as the kernel does ([#1294](https://github.com/schubydoo/scratchsmith/pull/1294))

Some tools leave padding after the loader path in a program. The kernel ignores it, but `pack` and `graph` took it as part of the path and failed, and so did `lint` if the padding was not UTF-8. Now such a program packs and starts, if the path is absolute. Also, a glibc loader in a folder such as `/opt/ld-musl-tools` no longer counts as musl's, so `pack` and `graph` accept the program, and `lint` reports its fortify state instead of `unknown`.

#### Take the library that the loader of Debian and Ubuntu takes ([#1291](https://github.com/schubydoo/scratchsmith/pull/1291))

If a library was in more than one default directory, `pack` and `graph` took the copy in `/usr/lib64` first, then the one in `/usr/lib`, and the one in the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, last. On Debian and Ubuntu, also in a `--sysroot` root of them, they now take the multiarch copy first, as the loader there does, then `/usr/lib`, then `/usr/lib64`. The image of a program with such a library can now hold another copy of it, so a gate on its content, such as `--scan-fail-on`, can give another result. An image whose libraries each have only one copy in these directories stays the same.

#### Keep a private archive private while it is replaced ([#1289](https://github.com/schubydoo/scratchsmith/pull/1289))

When `--oci-archive` replaces an existing file, no other user can open the new archive before it has the permission bits of the old one. A setuid, setgid or sticky bit is not kept. A new archive still gets the mode that your umask gives.

#### `unpack` unpacks a hard link with a blank mode ([#1292](https://github.com/schubydoo/scratchsmith/pull/1292))

`unpack` failed on a layer with a hard link to a file if the link's own mode field was blank. By then, the whiteouts of that layer had already deleted their files. It now unpacks the layer and gives the linked file mode 0, as Docker and Podman do. A symlink with no target still exits `1`, but now before its layer writes or deletes any file.

## 2.8.0 (2026-12-27)

### Features

#### Keep an added link that works in the image ([#1274](https://github.com/schubydoo/scratchsmith/pull/1274))

`--symlinks copy-unsafe` and `skip-unsafe` judged a link of `--add-file` by the text of its target, so a link that works in the image could become a copy, be left out, or fail the pack, mostly with a `..` after another link. Now `pack` keeps such a link, or warns if it cannot. The program can then open another file, and `--scan-fail-on` or `--smoke` can fail a pack that passed before (exit `1`). In each mode that keeps links, `pack` now also warns about a kept link that leads to nothing because of a `/` after a file.

#### Warnings for what 3.0 refuses ([#1248](https://github.com/schubydoo/scratchsmith/pull/1248))

Some inputs that `pack`, `graph` and `lint` accept will fail in 3.0. They now say so on standard error, with the same exit code as before. Through 2.7.7, some of them gave a warning that did not name 3.0, and others gave none. The entries under Deprecated name each one.

#### Pack on when the package records have no place in the image ([#1258](https://github.com/schubydoo/scratchsmith/pull/1258))

If an `--add-file` or a kept link puts a file or a link at `/etc` or at a directory of the package records, such as `/var`, a pack with the default `--packages` and `--sbom` or `--scan` exited `1`. Now it warns, goes on without the package records and exits `0`, as it already did for some `--sysroot` roots. A pack that exited `1` still does with `--packages sbom` or `image`, and with a scan gate: `--scan-fail-on`, a limit in a project's grype file, or one of grype's own, such as `GRYPE_FAIL_ON_SEVERITY`. If grype does not report whether it has a limit, the pack exits `1` too.

#### Stop more in a confined cgo build on a newer kernel ([#1273](https://github.com/schubydoo/scratchsmith/pull/1273))

`pack go --cgo --cgo-confine` now uses the newer Landlock rules that the kernel has. From Linux 6.10 the build cannot send commands to devices other than `/dev/null`, from 6.12 it cannot send signals to your other processes or connect to their abstract Unix sockets, from 7.1 it cannot connect to other Unix sockets such as Docker's, and from 7.2 it cannot use UDP. A build that needs one of these, such as a compiler wrapper with a server on the host, now exits `1` where it exited `0`: set `CC` to the compiler itself. Before Linux 6.10 nothing changes.

#### Confine a cgo build whose compiler is outside the system folders ([#1266](https://github.com/schubydoo/scratchsmith/pull/1266))

`pack go --cgo --cgo-confine` has a new option, `--cgo-confine-read DIR` (repeatable, or the `cgo-confine-read` list in `[fetch]`). The confined build can also read that folder and run programs from it, such as a compiler in `/opt`, but cannot write there. The code that is built can copy anything in the folder into the image, so name the smallest one: `/`, `/dev`, `/proc` and the folder in `HOME`, or one above it, are refused with exit code 2.

#### Tell two paths with the same text apart in the `diff` report ([#1245](https://github.com/schubydoo/scratchsmith/pull/1245))

`diff` escapes a file name that is not valid UTF-8, so the byte `0xff` reads as `\xff`. A file whose real name has that text then got the same `path`. `diff --format json` has a new list, `escaped_paths`, that names each escaped path by its list (`field`) and its place there (`index`). A path that it does not name is the file name itself. The paths and the text output do not change.

#### Warn when a scan gate cannot see the packages of an apk database ([#1257](https://github.com/schubydoo/scratchsmith/pull/1257))

`--packages` cannot read the apk database of Alpine or Wolfi yet, so a scan gate such as `--scan-fail-on` passed there without a word about the packages that it did not see. With the default `--packages`, the report now has a warning for that, also for a `--sysroot` root. The exit code is the same. Set `--packages none` to pack without the warning.

#### Read the notes of `graph` in its JSON report ([#1245](https://github.com/schubydoo/scratchsmith/pull/1245))

`graph --format json` has a new list, `notes`, with the notes about the library search, such as one for a search path entry that the loader does not search. In 2.7.7, they were only on standard error, where `graph` still prints them. The list is empty when there are none, and the notes are not in `warnings`.

#### Start an image whose init is a dynamic tini ([#1269](https://github.com/schubydoo/scratchsmith/pull/1269))

If only a dynamic tini is found, `pack --init` now also stages the loader and the libraries of tini that the image lacks. In 2.7.7, such an image did not start if the program was static. The image grows by these files, so `--max-size`, `--deny` or `--scan-fail-on` can fail a pack that passed before. If `pack` cannot stage all of them, it adds none, and the warning now says why.

#### Read a `--sysroot` package database behind a link inside the root ([#1262](https://github.com/schubydoo/scratchsmith/pull/1262))

If the root's dpkg or rpm database, or a file of it, was behind an absolute link such as `/var/lib/dpkg/status -> /srv/status`, `pack` refused it. With an explicit `sbom` or `image` in `--packages` it exited `1`, and now it exits `0`. The default only warned and named no packages. Now it names them, so a scan gate such as `--scan-fail-on` can see more packages and fail.

#### Stop on an integer overflow in place of a wrong result ([#1246](https://github.com/schubydoo/scratchsmith/pull/1246))

If a calculation in scratchsmith overflowed an integer, the release binary went on with the wrong number. Now it stops with an error message that names the place in the code, and a shell usually reports exit code `134`. No input is known that causes this. If you see it, please report it as a bug.

#### Check who signed a GitHub release file before packing it ([#1256](https://github.com/schubydoo/scratchsmith/pull/1256))

`pack github` can check with cosign that a release file has a signature by the signer you expect. Name the signer with `--asset-certificate-identity` or `--asset-certificate-identity-regexp`, the issuer with `--asset-certificate-oidc-issuer`, and the signature file of the same release with `--asset-bundle`. If the check fails, the pack exits `1` before it unpacks anything. The JSON report names the signer in `source.signer`, and `source.verified` then also has `cosign-identity`.

#### See in the `pack` report if a cgo build was confined ([#1245](https://github.com/schubydoo/scratchsmith/pull/1245))

The `source` object of `pack --format json` has two new fields. `cgo` says if `pack go` built with cgo on, and is null for `pack github`. `confinement` is an object such as `{"landlock": 6, "extra_read": []}`, with the version of the Landlock rules in use, after a build with `--cgo-confine`, and null after any other. So a later step can refuse an image whose C code was compiled without the confinement. Such a build also happens with `--cgo` alone, when a source on the command line replaces a `[fetch]` table with `cgo-confine = true`.

#### Limit where the package tools can write with `--sysroot` ([#1255](https://github.com/schubydoo/scratchsmith/pull/1255))

`pack --packages-confine auto` (or the `packages-confine` key) limits `rpm`, `rpmdb` and `dpkg-query` when they read the root's package database: they can create, write or delete files only in a private directory. [The docs](https://schubydoo.github.io/scratchsmith/latest/platforms/#limit-where-the-package-tools-can-write) say what it does not stop. This needs Linux 6.7 or later. Where it is not possible, `auto` warns and goes on, and `on` exits `1`. A later minor release can stop more. The default is `off`, and [3.0 changes it to `auto`](https://schubydoo.github.io/scratchsmith/latest/deprecations/#packages-confine-default).

#### See the file capabilities of an image that you `unpack` ([#1259](https://github.com/schubydoo/scratchsmith/pull/1259))

`unpack` now prints a warning for each file in the final image that carries file capabilities, which can give a program root's rights without a setuid bit. The new `file_capabilities` list in its JSON report names each file with its capabilities, such as `cap_net_raw`, and `file_capabilities_complete` is `false` if that list can be wrong or incomplete. 2.7.7 said nothing about them. The exit code does not change.

### Fixes

#### Report a dpkg lookup that failed with exit code 1 ([#1251](https://github.com/schubydoo/scratchsmith/pull/1251))

If `dpkg-query` failed with exit code 1 and an error of its own, `pack` read that as "no package owns these files". It exited `0` with an empty package list and no warning. Now `--packages image`, or `--packages sbom` with `--sbom` or `--scan`, exits `1` with dpkg's message, where it exited `0`. The default selection and `--packages report` warn and still exit `0`.

#### Name the right library in the warning on another library ([#1282](https://github.com/schubydoo/scratchsmith/pull/1282))

If a library of `--add-binary` has a `DST` other than its own path, another library can take that path in the image through a soname link. `pack` could then warn that a program loads a library, "not" the same library, and only in some runs. Now each run gives the same warnings, and a warning on a program that really gets another library there names the `DST`. With `--sysroot`, a library of the host and one of the root with the same path in the image had the same fault, and there the warning gives the path of the lost one "on this machine". The image and the exit code are the same.

#### Leave no empty directories behind for a deleted one ([#1283](https://github.com/schubydoo/scratchsmith/pull/1283))

A layer can delete a directory that only its other whiteouts make, such as `a/.wh.b` with `a/b/c/.wh.x`. If the image had no directory `a`, `unpack` left the empty directories `a/b` and `a/b/c` behind. Now it does not make them, whichever of the two whiteouts comes first. No file was ever wrong, and we know of no tool that writes such a layer.

### Performance

#### Resolve a program with very many search paths or missing libraries faster ([#1249](https://github.com/schubydoo/scratchsmith/pull/1249))

`graph` and `pack` can take much less time for a program with very many search paths or missing libraries. The result is the same.

#### Resolve a program whose search paths go through many links faster ([#1260](https://github.com/schubydoo/scratchsmith/pull/1260))

`graph` and `pack` can take much less time for a program whose search paths, or needed names with a `/`, go through many symbolic links. The result is the same.

### Deprecated

#### A scan gate that cannot see the packages ([#1248](https://github.com/schubydoo/scratchsmith/pull/1248))

With the default `--packages` and a scan gate such as `--scan-fail-on`, 3.0 fails the pack if the package lookup or the package records fail, or if the tool that reads the package database is missing. It also fails the pack if `rpm` names no package from a damaged database, and then for `--packages sbom` and `image` too. Fix the cause that the warning names, or set `--packages report`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records).

#### An SBOM or a scan that can miss files or list files of the host ([#1248](https://github.com/schubydoo/scratchsmith/pull/1248))

With `--sbom` or `--scan`, 3.0 fails the pack if it [cannot make a file readable](https://schubydoo.github.io/scratchsmith/latest/check-image/#files-without-owner-read-access), or [cannot make the tree that syft and grype read](https://schubydoo.github.io/scratchsmith/latest/check-image/#links-in-the-sbom-and-the-scan) for a kept link. Give the owner read access to the source file. For a kept link, do what the warning says.

#### A library that the loader cannot load or find ([#1248](https://github.com/schubydoo/scratchsmith/pull/1248))

3.0 refuses [a library of another architecture](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-of-another-architecture), a program that cannot start because [only an `--include` library finds](https://schubydoo.github.io/scratchsmith/latest/deprecations/#start-library-of-an-include) one of its libraries, and [a library directory whose name holds a line break](https://schubydoo.github.io/scratchsmith/latest/security-changes/#library-directory-with-a-line-break). It also follows [musl's own search](https://schubydoo.github.io/scratchsmith/latest/architecture/#the-search-rules-of-musls-loader) for a musl program. Each warning says what to change.

#### A `lint` gate that can pass without the protection ([#1248](https://github.com/schubydoo/scratchsmith/pull/1248))

In 3.0, `--fail-on no-canary` and `--fail-on no-fortify` count only a symbol that the program takes from a library. If the program defines such a symbol itself, rename or remove it and build with that protection, or drop the gate. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#lint-gate-own-symbol).

#### A `lint` RELRO gate for a static musl program ([#1270](https://github.com/schubydoo/scratchsmith/pull/1270))

Nothing makes the RELRO range of a static musl program read-only, but `--fail-on no-relro` and `--fail-on partial-relro` can pass for it. They now print a warning, with the same exit code. In 3.0, `lint` reports no RELRO for a static program without glibc or Android's libc, so these gates fail. Drop them, link the program dynamically, or link it statically with glibc 2.31 or later. For `partial-relro`, also link with `-z now`, and a static program as a static PIE. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#lint-gate-static-relro).

#### A limit of grype's own when the scan cannot see the packages ([#1261](https://github.com/schubydoo/scratchsmith/pull/1261))

If grype reports a `fail-on-severity` of its own configuration, 3.0 also fails a `--scan` that cannot see the packages, as for [`--scan-fail-on`](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records). That is a limit such as one in `GRYPE_FAIL_ON_SEVERITY`, in a file named in `GRYPE_CONFIG`, or in `~/.grype.yaml`. The pack now prints a warning, with the same exit code. Fix the cause that the warning names, or set `--packages report`.

#### `--smoke` after a warning that a program cannot start ([#1253](https://github.com/schubydoo/scratchsmith/pull/1253))

`pack` warns that a program, such as an `--add-binary` one, cannot start when the image's loader does not find one of its libraries. With `--smoke`, the pack still passes if the run itself passes, but it now says on standard error that [3.0 will fail it](https://schubydoo.github.io/scratchsmith/latest/deprecations/#smoke-version-gap). To fix it, do what the warning says. A warning that a program cannot open a file does not count.

## 2.7.7 (2026-12-26)

### Fixes

#### GitHub Actions: a warning when the output filter cannot start ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

If the filter for workflow commands could not start, for example with too few file descriptors, scratchsmith went on without it and said nothing. Now it prints a warning. The exit code does not change.

#### GitHub Actions: a long string no longer breaks a JSON report ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

Under GitHub Actions, a report with a line longer than 64 KiB got a line break there, so the JSON did not parse and the run still exited `0`. Now the report stays whole.

#### GitHub Actions: a signal no longer cuts the last output ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

When a signal to scratchsmith, such as a SIGTERM, ended the run, the last output of a hook or a build could be lost. Now scratchsmith waits up to 2 seconds for it to be written.

#### Pack an `--add-binary` library that needs another one only by its soname ([#1240](https://github.com/schubydoo/scratchsmith/pull/1240))

If an added library needs another added one that no search finds, `pack` failed with `unresolved dependencies`. But a glibc program can often use both if it opens the needed one first. If `pack` finds such an order, the pack now works, and a warning names the library to open first. A musl image still fails, because musl does not look at the soname.

#### Name the path that blocks an `--add-binary` library ([#1240](https://github.com/schubydoo/scratchsmith/pull/1240))

A library that an added one loads can need it back from a path where the image cannot have a link, because another added file or link is in the way. For a musl program, and for a library that is needed by its path, `pack` said nothing. In another case it named the wrong path as the place of the library. Now a warning names the blocked path. Also, if several programs open an added library and get another copy of what it needs, there is now one warning in place of one for each program.

#### Warn about a second copy of an `--add-binary` library ([#1240](https://github.com/schubydoo/scratchsmith/pull/1240))

If you add a library through a linked directory, such as `/lib` on a host where that leads to `/usr/lib`, the image can hold it twice. A program can then load both copies, although the host has one file. `pack` now warns if it sees that a program in the image can do that, and names the `DST` that gives one copy.

#### Build with `CC=clang` and `--cgo-confine` on Fedora and Alpine ([#1235](https://github.com/schubydoo/scratchsmith/pull/1235))

There, clang reads its settings from `/etc/clang` or a versioned folder such as `/etc/clang23`, and fails if it cannot. Through 2.7.6, `pack go --cgo --cgo-confine` did not let it, so each such build failed. Now the confined build can also read these folders.

#### Warn about a dpkg package that `pack` leaves out ([#1235](https://github.com/schubydoo/scratchsmith/pull/1235))

The package that owns a file can have no architecture in the dpkg database, or a name with an unusual character such as `_`. Through 2.7.6, `pack` left it out of the report, the SBOM and the scan with no word about it. Now `pack` prints a warning, and the exit code stays the same.

#### `graph` prints the notes about the library search that `pack` prints ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

`pack` prints a note if it finds a library through a search path entry that the loader does not search, or if some CPUs load another copy of a library. Through 2.7.6, `graph` printed none of these. Now it prints them on standard error. Its report, also with `--format json`, is as before.

#### Name `TUF_MIRROR` or `TUF_ROOT` when the install cannot check the signature ([#1230](https://github.com/schubydoo/scratchsmith/pull/1230))

cosign gets Sigstore's trust roots through these variables. If one of them does not work or serves another Sigstore, `install.sh` and the GitHub Action refuse a good release. Through 2.7.6, `install.sh` then said only that the binary is possibly tampered with. Now both name the variable that is set. The check is as strict as before.

#### Know each name under which `ldconfig` caches a library ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

The image can load a library from a directory whose name holds `:`, or through some other search path entries, only from its `ld.so.cache`. Through 2.7.6, `pack` did not know that `ldconfig` also caches a link such as `libfoo.so` to `libfoo.so.1`. So it failed with `unresolved dependencies`, or a note said wrongly that the image cannot find the library. The note about a search path entry that `ld.so` does not search now also knows the names that `ldconfig` skips, such as `libfoo.so.dpkg-new`.

#### Find each library of a musl program in a directory that ignores case ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

After 10,000 lookups in one search path, the walk for a musl program compared a needed name with the names in each directory byte for byte. Through 2.7.6, it could then miss a library in a directory that ignores case, such as a macOS folder mounted in a container, and take another copy with no message. Now it looks up each name in such a directory, and on every file system except ext2 to ext4, XFS, Btrfs and tmpfs. A program with a very long search path can take some seconds longer there, such as on the overlay of a container.

#### Warn if the path of a musl program is too long for its search path ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

musl's loader ignores the whole search path of a program if that path holds `$ORIGIN` and the program's own path is longer than 511 bytes. So the packed program can fail to start. Through 2.7.6, `pack` and `graph` said nothing. Now they warn, and the exit code stays the same.

#### Name the memory limit of a package tool only if it was set ([#1235](https://github.com/schubydoo/scratchsmith/pull/1235))

With `--sysroot`, `pack` limits the memory of `rpm`, `rpmdb` and `dpkg-query`. If one failed, the error always named that limit, also when the system had refused it or your own limit was lower. Now the error names the limit only if the tool had it.

#### `pack` warns about a damaged RPM database, kernel module or GGUF file ([#1237](https://github.com/schubydoo/scratchsmith/pull/1237))

syft and grype leave out what is in such a file when they cannot read it, and exit `0`. When they report it in their log, the report of `pack` now has a warning, as for a damaged archive. The exit code does not change.

#### A process that cosign leaves running no longer holds up `pack` and `verify` ([#1237](https://github.com/schubydoo/scratchsmith/pull/1237))

If cosign started a process that kept its output open, such as a browser for the login, `pack --sign` and `verify` waited until that process ended. Now they go on at most about 2 seconds after each cosign run.

#### Fail `--smoke` when the program never started ([#1234](https://github.com/schubydoo/scratchsmith/pull/1234))

`pack --smoke` exited `0` in three cases in which the program never started, and now exits `1`: docker or podman says that the container never started (exit code 125 still only warns, but no longer prints `smoke-run ok`), the kernel refuses the entrypoint with `exec format error`, or glibc's loader refuses a library version and then prints more than 64 KiB. If the engine gives no clear answer, for example because its daemon stopped, or has not started the container after 15 seconds, `--smoke` now warns, does not print `smoke-run ok`, and still exits `0`.

#### Test the image of this pack with `--smoke` ([#1234](https://github.com/schubydoo/scratchsmith/pull/1234))

Two packs at the same time of programs with the same file name could test each other's image with `--smoke`. The smoke run now uses a second, random image name, and removes it afterwards. It also passes `--pull=never`, so an engine that knows this option asks no registry about the image.

#### Pass `--smoke` for a program with a weak version and much output ([#1234](https://github.com/schubydoo/scratchsmith/pull/1234))

`pack --smoke` failed for a program that started, if glibc's loader named a missing `weak version` and the program printed much on standard error. About 22 KB was enough if the text was not UTF-8. Such a run now passes.

#### Skip a search path entry that leads through a file under `--sysroot` ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

An RPATH or RUNPATH entry such as `/lib/libfoo.so.1/..` goes on with `..` from a file, and `ld.so` cannot open it. Through 2.7.6, `pack --sysroot` and `graph --sysroot` read it as the folder of the file, so the image could get another library than `ld.so` takes. Now they skip such an entry of a glibc program. If the program's libraries cannot all be found without the entry, they still search it, with a warning. Checks such as `--deny`, `--require`, `--max-size` and `--scan-fail-on` now judge the copy that `ld.so` takes, so a pack that exited `0` can now exit `1`. `pack` also exits `1` if that copy has a soname with a `..` part.

#### The `--sysroot` message about a file outside the root names a way that works ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

If a library in the root leads to a file outside it, the message said to add the directory to the `RUNPATH` of the program. An absolute path there is read under the root, so it did not help. Now the message says to add it as a path from `$ORIGIN`.

#### Show the search that counts in `--verbose` with `--sysroot` ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

If a library in the root needs a file outside it, scratchsmith can search more than once. Through 2.7.6, `--verbose` showed the first search, which could name another file than the result. Now it shows the one that the result comes from. An error no longer starts with a warning about a file outside the root that has nothing to do with it.

#### Name the packages of a `--sysroot` root whose rpm database is at another path ([#1235](https://github.com/schubydoo/scratchsmith/pull/1235))

Distributions keep the rpm database at different paths. Through 2.7.6, `pack` looked under the root only at the path that this host's `rpm` uses, so the report gave `null` for a Rocky Linux 9 root on a Fedora host, and for any rpm root on Ubuntu 24.04. The SBOM and the scan did not see the packages either. Now the report, the SBOM and the scan do, so a `--scan-fail-on` gate also checks them.

#### The text report of `unpack` counts entries ([#1236](https://github.com/schubydoo/scratchsmith/pull/1236))

The line `unpacked 2 layers (17 files)` counted directories and links too. It now says `17 entries`. The JSON report keeps its `files` field.

#### `unpack` makes the directory of a whiteout, as container runtimes do ([#1236](https://github.com/schubydoo/scratchsmith/pull/1236))

A layer can hold a whiteout in a directory that the image does not have. Container runtimes then make that directory, and through 2.7.6 `unpack` did not. Over a file of a lower layer, `unpack` exited `1` with `Not a directory`. Now it puts the directory in place of the file, as overlay storage does.

#### `unpack` warns about a whiteout that runtimes read in another way ([#1236](https://github.com/schubydoo/scratchsmith/pull/1236))

In a rare image, a whiteout comes after an entry that some container runtimes then delete and others keep. `unpack` keeps the file, and through 2.7.6 it said nothing. Now it prints one warning that names the whiteout. We know of no tool that writes such an image.

#### An error about an unreadable directory escapes its name ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

When `pack` could not read an entry of the staged files, the error quoted its path as it was. Now a character that breaks or reorders a line is escaped.

### Security

#### GitHub Actions: a command-line error holds no workflow command ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

An error about the command line, such as an unknown flag, repeats what was typed. Under GitHub Actions, that text did not pass the filter for workflow commands. Now it does, and the exit code is still `2`.

#### `pack go` escapes the output of the build ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

The output of `go install` can hold text from a module. Before, it reached the terminal as it was, so a module could send a terminal escape or print a line that looked like one of scratchsmith's. Now each line goes behind `|`, and a character that breaks or reorders a line is escaped. The output still comes live.

#### A JSON report shows no raw control character ([#1233](https://github.com/schubydoo/scratchsmith/pull/1233))

`--format json` and the report file of a `post-pack` hook printed DEL, the C1 controls and the Unicode characters that reorder a line as they were. Now each is a `\u` escape. A JSON parser reads the same values as before.

#### `--scan-fail-on` fails if a grype configuration is added during the scan ([#1237](https://github.com/schubydoo/scratchsmith/pull/1237))

If grype starts in the directory of the pack, it can read a configuration, such as `.grype.yaml`, that is added there during the scan, and that can hide findings. Now, as a security exception, a pack with `--scan-fail-on` exits `1` if such a file is new there when grype ends, where it exited `0` before. The same holds for an entry that a grype before 0.104 can read in place of the image. Other packs with `--scan` or `--sbom` warn. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).

#### `--scan-fail-on` fails if grype loses a Nix database ([#1237](https://github.com/schubydoo/scratchsmith/pull/1237))

grype reports no error if its copy of the Nix database of an image fails. Through 2.7.6, `--scan-fail-on` then passed if `$TMPDIR` was missing or not writable, or if a quota filled up during the scan. Now, as a security exception, the pack exits `1`, where it exited `0` before. If grype finds no Nix package in such an image, it runs a second time, and the pack also exits `1` if that run finds some, fails or loses a file. Without the gate, and for syft, `pack` only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-nix-database-that-does-not-fit-in-tmpdir).

#### `--scan-fail-on` fails if grype cannot read its own copy of a file ([#1237](https://github.com/schubydoo/scratchsmith/pull/1237))

grype copies some files of the image, such as an archive or an RPM database, to `$TMPDIR`. Through 2.7.6, `--scan-fail-on` could pass if grype could not read such a copy back, for example on a network file system that is gone. Now, as a security exception, the pack exits `1`, where it exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).

### Performance

#### Resolve programs with very long search paths faster ([#1238](https://github.com/schubydoo/scratchsmith/pull/1238))

A program with thousands of search path directories and hundreds of libraries could keep `graph` and `pack` busy for a minute or more. On ext4, XFS, Btrfs and tmpfs, most such programs now take a few seconds at most. A long chain of libraries that lead from a `--sysroot` root to folders outside it resolves about ten times faster.

#### `unpack` takes less memory and time for some crafted archives ([#1236](https://github.com/schubydoo/scratchsmith/pull/1236))

With `--platform`, an archive of many large image indexes or matching manifests could take over ten times its size in memory. Now `unpack` holds one of them at a time. Many whiteouts beneath a file at a deep path are also much faster.

## 2.7.6 (2026-12-26)

### Fixes

#### Pack an `--add-binary` library that the image already has ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

`--add-binary` failed with `is already in the image` if a program in the image also needs that library, or if another `--add-binary` library needs it. Now the image gets the library once, and the pack succeeds.

#### No false warning for an `--add-binary` library named through `/lib` ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

On most systems `/lib` is a link to `/usr/lib`. If you added a library as `/lib/…` and also one that needs it, `pack` through 2.7.5 warned that the loader can fail to load a library, although it was the file that you added. Now `pack` does not warn.

#### Find an `--add-binary` library that another library needs back by its soname ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

An added library can load a library that needs it back, by the name in its `DT_SONAME`. glibc has loaded the added library under that name, so it does not search for it. Through 2.7.5, `pack` did search. So it failed with `unresolved dependencies`, or it added a system library of the same name that the program does not use. `graph` also showed such a library as `(missing)`.

#### Link an `--add-binary` library to where another library looks for it ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

If a library that the added one loads needs it back, the loader can look for it at another path than the one you gave, for example when that path goes through a linked directory. Through 2.7.5, the image had no file there, so the added library failed to load, with no warning. Now `pack` makes a link there. If another file is at that path, `pack` warns that the loader can load both.

#### `pack` checks an `--add-binary` library for each program that can open it ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

A program finds the libraries of an `--add-binary` library through its own search path too. Through 2.7.5, a `--sysroot` pack checked such a library only as the packed program opens it. So it could warn about a library that another program opens without a fault, and it did not warn about an added program that can open one in the root but not in the image. Now the warning names such programs, at most three and then a count. `pack` also warns if a library that it needs has another version in the image than the one that `pack` found.

#### Keep the search path file of each `--add-binary` musl program ([#1223](https://github.com/schubydoo/scratchsmith/pull/1223))

A program can give its loader another name in memory than in its file, and musl then reads another search path file. Through 2.7.5, the image got only the file for the packed program, so an added program could fail to load a library, with no warning. Now the image gets a file for each name. A `--sysroot` pack also no longer warns about such a name of an added glibc program.

#### On an arm64 host, the loader cache has the right type for a 32-bit and a 64-bit library that share a soname ([#1220](https://github.com/schubydoo/scratchsmith/pull/1220))

If a 32-bit and a 64-bit library in one directory have the same soname, `ldconfig` records the type of the one that the file system lists first. Through 2.7.5, `pack` corrected that only on x86_64 hosts. Now it does so on arm64 hosts too, so the cache no longer depends on the order of the directory. On a host with glibc before 2.33, x86_64 too, the bytes of the cache no longer depend on that order either.

#### `pack` removes a very deep temporary tree ([#1219](https://github.com/schubydoo/scratchsmith/pull/1219))

If an image had more nested directories than the limit of open files allows, 1,024 on many systems, 2.7.5 left its temporary directory behind, usually with no message. Now `pack` removes it.

#### The warning for a failed package lookup says what misses the packages ([#1207](https://github.com/schubydoo/scratchsmith/pull/1207))

When the default `--packages` lookup fails, the warning now says what misses the packages: with `--sbom`, that the SBOM has no package records, and with `--scan`, that the scan did not see them. Before, it gave only the cause.

#### A signal during a package lookup leaves no private copy behind ([#1207](https://github.com/schubydoo/scratchsmith/pull/1207))

Through 2.7.5, a Ctrl-C or a SIGTERM during a `--packages` lookup could leave the private copy of the `--sysroot` package database, or the new rpm database, in `$TMPDIR`. Now `pack` removes both before it ends.

#### Find the libraries of an `--add-binary` library for each program of a musl image ([#1210](https://github.com/schubydoo/scratchsmith/pull/1210))

An `--add-binary` program can open an `--add-binary` library too, and musl then searches the search path of that program. In a musl image, `pack` did not look at the added programs, so the library could fail to load, or the pack failed with `unresolved dependencies`. Now the image also gets the copies that each added program leads to, and `--max-size` and `--scan-fail-on` judge them too.

#### Warn about a search path entry that is too long for musl ([#1210](https://github.com/schubydoo/scratchsmith/pull/1210))

musl skips an entry of a search path that is longer than 511 bytes together with the name of the library. `pack` and `graph` found a library behind such an entry and said nothing, but the program could not start. Now they warn if no shorter entry leads to the library. The exit code stays `0`.

#### No deprecation for an `--output` directory that a private parent directory protects ([#1206](https://github.com/schubydoo/scratchsmith/pull/1206))

When `pack --no-build` stages in the output directory itself, it prints a deprecation if another user can change that directory. It did so for each directory that its group can write to, which is the default with umask `002` on Fedora and RHEL. Now such a directory does not count if a directory above it is yours and closed to all others, such as a home directory of mode `700`. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-staged-in-place) has the details.

#### `pack --no-build` warns about a `--user` with no uid ([#1206](https://github.com/schubydoo/scratchsmith/pull/1206))

With `--no-build`, `pack` printed no deprecation for an empty uid in `--user`, such as `--user :1000`, or one of only whitespace. 3.0 will refuse such a value there too, so `pack` now prints the same line on standard error as for an image. The exit code stays the same.

#### `pack` warns when rpm gives no usable answer for a file ([#1207](https://github.com/schubydoo/scratchsmith/pull/1207))

With a damaged rpm database, rpm can skip a package, give no name for it, or find no owner for any file, and still report success. Through 2.7.5, the package could then be missing from the report, the SBOM or the scan with no word about it. Now `pack` prints a warning, and the exit code stays the same.

#### A crash of syft or grype is quoted from its start ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

When syft or grype ended by a signal such as `SIGABRT`, the error of `pack` said `(no messages)`. For another crash, it could quote only the end of a long dump. Now the error quotes the first lines, which name the cause.

#### A relative `PATH` entry works in a directory with a `:` in its path ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

When syft or grype starts in a private folder, `pack` rewrites relative paths in variables such as `PATH`. With a `:` in the path of the directory where you run `pack`, a relative entry in `PATH`, `GOPATH` or `SSL_CERT_DIR` did not work. Now it works if `/proc` is mounted. The warning about a configuration file that a tool does not read also says that naming one turns off your other ones.

#### `pack` warns about an archive that syft or grype cannot read ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

syft and grype leave out the packages in an archive that they cannot read, such as a jar with a wrong checksum, and exit `0`. This includes an archive inside another one. When they report such an archive in their log, the report of `pack` now has a warning about it, with `--sbom`, `--scan` and `--scan-fail-on`. The exit code does not change.

#### `pack --sysroot` handles a search path that spells the root's own path ([#1218](https://github.com/schubydoo/scratchsmith/pull/1218))

A program can hold the path of the `--sysroot` root on the host in its search path, such as `/build/root/opt/b`. The image has no such directory, so there the loader finds the library only through `ld.so.cache`. Through 2.7.5, `pack` did not count that, so if another program had its own copy of the library, this one could load that copy with no warning. Now the cache leads to the right copy if only one of the programs needs the cache. If both need it, one of them still gets the other's copy, which can be another program than through 2.7.5, and `pack` warns. The same holds for a program with `$ORIGIN` that `--add-binary` puts at its host path, prefix included.

#### `unpack` reads an image that replaces the directory of a hard link with a file ([#1219](https://github.com/schubydoo/scratchsmith/pull/1219))

If one layer made a hard link in a directory, and a later layer put a file in place of that directory, 2.7.5 wrote the files and then exited `1` with `Not a directory`. Now `unpack` finishes and exits `0`.

#### `unpack` warns about an attribute that makes fuse-overlayfs show other files ([#1219](https://github.com/schubydoo/scratchsmith/pull/1219))

The extended attribute `user.fuseoverlayfs.origin` names a path. If that is another path than that of its file, a container on fuse-overlayfs, which Podman can use, can hide or replace files that `unpack` writes. Now `unpack` prints one warning line, also for several such attributes. The unpacked files and the exit code are the same.

#### `unpack` reads an image where a build puts a directory in place of a symlink or file ([#1222](https://github.com/schubydoo/scratchsmith/pull/1222))

If a layer replaces a symlink or file of a lower layer with a directory, podman also writes a whiteout marker, `.wh..wh..opq`, in that directory. An example is a build that runs `rm /var/run && mkdir /var/run`. Now `unpack` reads such an image, where 2.7.5 exits `1`. The files that the old symlink led to stay as they are.

#### `pack` warns when a glibc program gets another library in the image than on the host ([#1220](https://github.com/schubydoo/scratchsmith/pull/1220))

An image does not keep every link of the host, so a library's name can lead to another version there. Through 2.7.5, `pack` warned only if the loader cache led to a copy in another directory. Now it also warns about another version in the same directory, and about a name that a search path entry of the program leads to. A pack of a glibc program from the host now also warns if the image's loader does not find a library at all, as a `--sysroot` pack does. The image and the exit codes stay the same.

### Security

#### A glibc program with a very long search path is searched quickly and in little memory ([#1218](https://github.com/schubydoo/scratchsmith/pull/1218))

`$ORIGIN` in the search path of a program or library can expand to a long text, and `pack` and `graph` made that text for every entry before the search. Through 2.7.5, a crafted program with a search path of 1 MB could take a minute and 3 GB of memory, and with `--sysroot` a short chain of crafted libraries took as long. Now they expand one entry at a time and look up each directory at most once for each search path, so the same files take a few seconds and less than 100 MB. This also holds for `pack --add-file` with `--sysroot`. `--verbose` now shows a repeated entry once, at most 64 directories, and only the start of a path of more than 4,096 bytes.

`pack` and `graph` also try a search path that holds a `:` whole, as one directory. With `--sysroot`, they now skip a path that expands to more than 4 MiB. If only such a path leads to a library, they exit `1`, as a security exception, where they exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-elf-whose-names-exceed-what-any-loader-opens).

ld.so expands an entry once, so a `$LIB`, `$PLATFORM` or `$ORIGIN` in the name of the object's own directory stays as it is. `pack` and `graph` now search that directory first. A library that only the old reading finds still ships, with a note.

#### `pack --no-build` checks the owner of each directory and link that it makes ([#1206](https://github.com/schubydoo/scratchsmith/pull/1206))

As a security exception, `pack --no-build` now also exits `1`, where it could exit `0` before, if a directory or link that it just made in the output directory belongs to another user. That happens if another user can write to that directory and changes it while `pack` runs. A pack into a directory that only you can change is not affected. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#output-directory-that-changes-while-pack-runs).

#### `--scan-fail-on` fails after any error that kept a file from the scan ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

Through 2.7.5, `--scan-fail-on` failed only for a list of common errors, such as a full disk, when grype could not copy a file of the image to `$TMPDIR`. After others, such as no free memory or a network file system that is gone, the gate passed a file that was not checked. Now, as a security exception, the pack exits `1` after any such error, where it exited `0` before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).

#### `--scan-fail-on` fails if a Nix database does not fit in `$TMPDIR` ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

grype copies the Nix database of an image to `$TMPDIR`, and reports no Nix package and no error if it does not fit. Through 2.7.5, `--scan-fail-on` then passed. Now, as a security exception, the pack exits `1`, where it exited `0` before, if the database is larger than the free room. Set `TMPDIR` to a directory with more room. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-nix-database-that-does-not-fit-in-tmpdir).

#### A file added to the project during a pack no longer changes a normal scan ([#1212](https://github.com/schubydoo/scratchsmith/pull/1212))

`pack` checks that the directory where grype starts has no entry that grype would read in place of the files of the image. Through 2.7.5, an entry added right after that check still counted, so a scan could report on other files. Now `pack` names the files to grype 0.104 or later in a form that such an entry does not change. Only after a failed run does it try the older form.

#### A library in the `--sysroot` root leads to no host file that only it names ([#1218](https://github.com/schubydoo/scratchsmith/pull/1218))

A program outside the root can find a library in the root through a link of yours. Through 2.7.5, the search path of that library could then lead `pack` and `graph` to a library of the host. Now such a library takes a file outside the root only from a folder that the program, or a library whose own file is outside the root, searches or names in a path. The folder of an `--include` path that is relative or starts with `$ORIGIN/` counts too. If another copy is found, a warning names both files. If not, `pack` and `graph` exit `1`, as a security exception, where they exited `0` before, and a hint says what to do. If your program searches the folder of its libraries, as with `$ORIGIN`, they are found as before. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-path-that-leads-out-of-the-root).

#### `--packages` with `--sysroot` has limits on time and size ([#1207](https://github.com/schubydoo/scratchsmith/pull/1207))

Through 2.7.5, a crafted package database under the root could hold `pack` forever, and an `os-release` of any size was read into memory and copied to the image. Now the lookup has a limit of 5 minutes, and limits on its memory and output, and `os-release` may have 1 MiB. As a security exception, an explicit `--packages sbom` or `--packages image` past a limit exits `1`, where the pack did not end or exited `0` before. The default only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-package-lookup-past-its-limit).

#### `unpack` guards file modes in a target that another user changes ([#1219](https://github.com/schubydoo/scratchsmith/pull/1219))

If another user of the machine changed the target directory while `unpack` ran, 2.7.5 could set the mode of an entry on a file or directory that is not from the image. As a security exception, `unpack` can now exit `1`, where it went on before, if another directory with something in it takes the place of one that it just made. A normal unpack is not affected. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-target-directory-that-another-user-changes-while-unpack-runs).

### Performance

#### Search long musl search paths faster ([#1210](https://github.com/schubydoo/scratchsmith/pull/1210))

`pack` and `graph` find the libraries of a musl program with a very long search path much faster.

#### `unpack` is fast with more kinds of very deep paths ([#1209](https://github.com/schubydoo/scratchsmith/pull/1209))

2.7.5 opened the directories of a path one by one if the path was longer than 4,096 bytes, or if it belonged to a whiteout, the target of a hard link or a PAX global header. An archive with 20,000 such files, whiteouts or hard links, each 1,000 directories deep, took 22 to 60 seconds. Now it takes 3 to 8 seconds on the same machine. The unpacked files and the refusals are the same.

#### `unpack --platform` takes less memory with long platform names ([#1209](https://github.com/schubydoo/scratchsmith/pull/1209))

With `--platform`, 2.7.5 held the platform of each image for the error message of a run with no match, so an archive of 25 images for other platforms, with names of 3 MiB, took about 160 MiB. Now `unpack` holds only what the message shows, and takes about 20 MiB. The message is the same.

## 2.7.5 (2026-12-26)

### Fixes

#### Find the libraries of an `--add-binary` library as glibc does ([#1191](https://github.com/schubydoo/scratchsmith/pull/1191))

When a program opens a library, glibc also searches the program's RPATH for what the library needs. `pack` did not do that for a library added with `--add-binary`, so it could ship the wrong copy of a library or fail with `unresolved dependencies`. Now it ships the copy that the real loader picks, or both if two programs need different ones, so an image that worked before only because it got the system's copy can now get the program's own copy, and `--max-size` and `--scan-fail-on` judge the new files. If no program leads the library to copies that load and that `pack` accepts, also by `--deny` and `--require`, `pack` ships the files of before and warns.

#### The `--add-binary` error for `$ORIGIN` gives a command only if it is safe to paste ([#1184](https://github.com/schubydoo/scratchsmith/pull/1184))

If an added program finds libraries through `$ORIGIN` and `DST` is in another directory, the error names the `--add-binary` value to use. That value is now quoted if a path in it holds a space. If a path holds any character other than an ASCII letter, a digit, a space or one of `/._+-`, the error names the paths in words and gives no command.

#### `pack` and `graph` warn about libraries that glibc loads through four rare ELF entries ([#1198](https://github.com/schubydoo/scratchsmith/pull/1198))

glibc's loader also loads the libraries that a program or library names in a `DT_FILTER` or `DT_AUXILIARY` entry and, from glibc 2.32 on, those that a program names in a `DT_AUDIT` or `DT_DEPAUDIT` entry. Through 2.7.4, `pack` and `graph` did not mention them, so an image could lack such a library with no word about it. Now both print a warning on stderr that names the file, the entry and the library, and says what the loader does. They still do not add the library, and the warning says when to name it with `--include`.

#### `lint` reports full RELRO for a file with only a `DT_BIND_NOW` entry ([#1193](https://github.com/schubydoo/scratchsmith/pull/1193))

glibc resolves every symbol at the start of a program that has a `DT_BIND_NOW` entry. Through 2.7.4, `lint` read only the two newer forms of this setting, in `DT_FLAGS` and `DT_FLAGS_1`, so it reported `RELRO: partial` for a file that has just the entry. Now it reports `RELRO: full`, and `--fail-on partial-relro` passes for such a file.

#### An ELF with many loader paths no longer takes a minute or more to check ([#1193](https://github.com/schubydoo/scratchsmith/pull/1193))

A crafted ELF can hold thousands of `PT_INTERP` entries that name one long path. Through 2.7.4, `pack`, `graph` and `lint` read the whole path again for each entry, so a file of 9 MB could take about a minute. Now the time grows only with the size of the file.

#### `pack` warns when syft or grype starts in a private folder ([#1190](https://github.com/schubydoo/scratchsmith/pull/1190))

syft and grype start in a private folder if the directory where you run `pack` holds an entry such as `.grype.yaml`. That can be your home directory. A log or another file that your own configuration names by a relative path could then be lost, with no message. Now a warning says so, if no other warning names a file that the tool does not read. Write an absolute path there, or name your configuration in `GRYPE_CONFIG` or `SYFT_CONFIG`.

#### A repeated search path and the loader's own name are read as the loader reads them ([#1193](https://github.com/schubydoo/scratchsmith/pull/1193))

If a file has more than one `DT_RPATH` or `DT_RUNPATH` list, glibc uses only the last one. Through 2.7.4, `pack` and `graph` searched the lists in order for a glibc program, so they could take another copy of a library than the loader does. Now they search the last list first, and an earlier one only for a library that nothing else finds. `pack` then prints a `note:`. The loader also reads its own name at the memory address of `PT_INTERP`, and `pack` and `graph` now read it there too, because the loader takes a needed library of that name for itself, and musl's loader finds its search path file by it.

#### `lint` and `pack` read each symbol name as the loader does ([#1193](https://github.com/schubydoo/scratchsmith/pull/1193))

The loader reads the name of a function up to its end, also where it lies past the declared size of the string table. Through 2.7.4, scratchsmith stopped at that size. So for a crafted file, `lint` could report `Canary: no` or `Fortify: no` for a program that has them, and `pack` could leave out its `dlopen` warning. Now both read the whole name, unless the file does not settle which bytes the loader finds there. Files from a normal linker give the same report as before.

#### `unpack` reads a layer with a newline in an attribute value ([#1192](https://github.com/schubydoo/scratchsmith/pull/1192))

From 2.0.1 through 2.7.4, `unpack` refused a layer whose PAX header holds a newline in a value, although Docker loads it. A binary `security.capability` value can hold that byte. Now `unpack` writes the same files as Docker. It still refuses the layer if the newline makes the two read another name, link target, size or sparse record.

#### Check library versions against the right copy ([#1191](https://github.com/schubydoo/scratchsmith/pull/1191))

An image can hold two copies of one library. The warning about a missing `GLIBC_`, `GLIBCXX_`, `CXXABI_` or `GCC_` version compared every program with only one of them, so it could warn about a good program or miss a broken one. Now each program and library is checked against the copy that the loader gives it.

### Security

#### An ELF whose program headers do not have the standard size is refused ([#1193](https://github.com/schubydoo/scratchsmith/pull/1193))

Through 2.7.4, scratchsmith ignored the size that an ELF header gives for a program header. musl's loader reads the program headers of a library by that size, so for a crafted library it could load another library than `graph` showed and `pack` staged. Now, as a security exception, `pack`, `graph` and `lint` exit `1` for a file that has program headers and gives them any size but the standard one, where they could exit `0`. Linkers do not write such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-the-loader-can-read-in-another-way).

#### A search path entry of a musl program that expands past 4096 bytes is skipped ([#1195](https://github.com/schubydoo/scratchsmith/pull/1195))

`$ORIGIN` in the search path of a musl program or library can expand to a text far longer than any path that Linux opens. Through 2.7.4, scratchsmith kept that text whole, so a crafted program could make `graph` and `pack` use over 1 GB of memory, and `graph --sysroot` could also take minutes. Now, as a security exception, both skip an entry that expands to more than 4096 bytes and go on with the next one, as musl's loader does. If only such an entry leads to a library, `graph --sysroot` reports it as missing and exits `1`, where it exited `0` before. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-whose-names-exceed-what-any-loader-opens).

#### `pack` refuses a project entry that grype could read in place of the image ([#1190](https://github.com/schubydoo/scratchsmith/pull/1190))

Through 2.7.4, with a file named in `GRYPE_CONFIG`, a `--no-build` pack that staged in the output directory itself, as with an unusable `$TMPDIR`, could let grype read an entry of the project in place of the files of the image. So `--scan-fail-on` could pass without a check of them. Now, as a security exception, such a pack with `--scan` or `--scan-fail-on` exits `1` if the project holds such an entry, where it could exit `0`, and the message names the entry. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).

#### `--sysroot` takes no host file through a link in the root, also beside the program ([#1184](https://github.com/schubydoo/scratchsmith/pull/1184))

Through 2.7.4, a relative `--include`, or a library that a program outside the `--sysroot` root finds through `$ORIGIN` or needs by a relative path, could go through a link in the root to a host file. `pack` (also `pack go`) and `graph` took that file. Now, as a security exception, they follow such a path from that link on as in a chroot of the root. If they do not find the library that way or, for `$ORIGIN`, in a later directory of the search, they exit `1`, where they exited `0` before. If you want the host's file, use a path that goes through no link in the root. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root).

#### `unpack` refuses a whiteout that names no file, and a path through a link in an AUFS directory ([#1197](https://github.com/schubydoo/scratchsmith/pull/1197))

Through 2.7.4, `unpack` could write another tree than some container runtimes for a layer that uses these special names. Now, as a security exception, it exits `1`, where it exited `0` before, for a whiteout named `.wh.`, `.wh..` or `.wh...`, and for an entry or hard link whose path leaves a directory such as `.wh..wh.plnk` through a link in it. We know of no tool that writes such a layer. Old images with files in the `.wh..wh.*` directories of Docker's AUFS storage still unpack, and a new warning names those directories, because some runtimes leave the files out. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).

#### `unpack` sets the mode of a directory without following a link ([#1200](https://github.com/schubydoo/scratchsmith/pull/1200))

Through 2.7.4, `unpack` set the mode of each directory by its path. Another local user who could write in the directory above could make it change the mode of a file or directory outside the output directory. Now it sets the mode on the directory that it opened, and never through a link. The unpacked tree is the same.

#### `unpack` refuses a layer with an overlay attribute that hides, replaces or deletes files ([#1201](https://github.com/schubydoo/scratchsmith/pull/1201))

Through 2.7.4, `unpack` ignored the extended attributes with which overlay storage hides, replaces or deletes files, so some container runtimes could show other files than the unpacked tree. Now, as a security exception, it exits `1`, where it exited `0` before, for a layer that sets one of eleven such attributes, for example `trusted.overlay.opaque` with a value that starts with `y`. Images with `user.overlay.origin`, which old Podman versions wrote, still unpack. [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently) has the list.

### Performance

#### `unpack` is much faster with many deep paths, and takes less memory with many files ([#1194](https://github.com/schubydoo/scratchsmith/pull/1194))

Through 2.7.4, `unpack` took about a minute for a small archive of 20,000 paths that name 1,000 directories in 2,000 bytes each, and about 560 MiB of memory for a layer of 4,000,000 short file names. Now it takes less than 10 seconds and about 95 MiB on the same machine. A layer whose paths would pass the limit of 4,000,000 files, directories and links is now normally refused before that layer writes or deletes anything. The limits themselves are the same.

#### `unpack --platform` is fast when many images share one config ([#1185](https://github.com/schubydoo/scratchsmith/pull/1185))

If the index gives no platform, `unpack --platform` reads it from the config of each image. Through 2.7.4, it read and parsed a config again for each image that names it, so an archive with 200 images and one large config took many seconds. Now it does so once for a config that images share. The image that it picks and the checks of the archive do not change.

## 2.7.4 (2026-12-25)

### Fixes

#### Reading an ELF file takes less memory ([#1166](https://github.com/schubydoo/scratchsmith/pull/1166))

A crafted ELF file could make `lint`, `graph` and `pack` take far more memory than its size. Now they need little more than the size of the file. A large file that is not an ELF, but that a name in the program leads to, is now refused after its first bytes and no longer read whole. The reports and the exit codes stay the same. The error for a damaged ELF can give its cause in other words.

#### `graph` exits `1` again for a FIFO that it refuses ([#1169](https://github.com/schubydoo/scratchsmith/pull/1169))

In 2.7.1 to 2.7.3, `graph` read a FIFO named with `--include` again if it gave more than 256 MiB or a damaged ELF, as in `graph --include <(cat big-file) PROGRAM`, and exited `0` with a warning. With a named FIFO, `graph` and `pack` could wait forever. Now both read it once and exit `1` with the reason, as in 2.0.0 to 2.7.0.

#### `install.sh` and the GitHub Action check the release also when `COSIGN_KEY` is set ([#1160](https://github.com/schubydoo/scratchsmith/pull/1160))

cosign reads its options from environment variables such as `COSIGN_KEY`. Through 2.7.3, a job that set one for its own signing could make `install.sh` and the GitHub Action refuse a good scratchsmith release, and `install.sh` said that the binary may be tampered with. Now both ignore the `COSIGN_` and `SIGSTORE_` variables when they check the release, except `COSIGN_TRUSTED_ROOT`, which a host without access to Sigstore needs. The rest of the job still sees them.

#### The loader finds a library in a directory whose name is not UTF-8 ([#1168](https://github.com/schubydoo/scratchsmith/pull/1168))

Through 2.7.3, if an image for the host's architecture had a library in such a directory, and glibc's loader looked for it in its cache, the program did not start: "cannot open shared object file". Now the loader cache holds the name of the directory as it is.

#### An image with two copies of a library loads the one that `pack` found ([#1168](https://github.com/schubydoo/scratchsmith/pull/1168))

If a glibc image holds two copies of a library, such as one that `--add-binary` brings, the packed program could load the other copy in the image than on the host. Now the loader cache leads each program that takes the library from it to the copy that `pack` found. If one cache cannot give each program its own copy, `pack` warns. If, on an x86_64 host, a 32-bit and a 64-bit library share a soname and a directory, the cache now names the type of the one that the soname link leads to, on every file system of `$TMPDIR`.

#### `pack` and `graph` warn if musl's loader reads `$ORIGIN` as another directory ([#1171](https://github.com/schubydoo/scratchsmith/pull/1171))

For a musl program at the top of `/`, such as `/app`, the loader reads `$ORIGIN` as empty, so it does not find a library beside the program. `pack` and `graph` find it, and now warn that the program can fail to load it. Write an absolute directory in the search path in place of `$ORIGIN`.

#### `pack` no longer waits 50 ms for `ldconfig` ([#1168](https://github.com/schubydoo/scratchsmith/pull/1168))

Since 2.7.2, a pack of a dynamic glibc program took about 50 ms longer than before, because scratchsmith looked only every 50 ms whether `ldconfig` had ended. Now a small pack takes about as long as with 2.7.0.

#### The warnings of `pack` about a link are true, and their advice works ([#1162](https://github.com/schubydoo/scratchsmith/pull/1162))

`pack` now warns that a link kept by `--symlinks` will dangle only if it leads to nothing in the finished image. In 2.7.3, `preserve` also warned about a link to a file that a later `--add-file` or `--add-binary` adds, and about some with a `..` in the target, and each mode that keeps links missed some that do dangle. When the binary is a link and `--add-file` or `--add-binary` puts a file at its path, the warning now says to leave out that entry, because the advised `--symlinks copy-unsafe` fails with it. If syft or grype fails after it started outside your project, the first warning of a `--no-build` pack now says so too, and not only the final error.

#### A long `DT_RPATH` over many libraries needs far less memory ([#1164](https://github.com/schubydoo/scratchsmith/pull/1164))

While `pack` and `graph` searched for the libraries of a program, they kept a copy of the inherited search path for each library: `DT_RPATH` for glibc, and `DT_RUNPATH` too for musl. With thousands of entries and thousands of libraries, that took gigabytes. Now the libraries share one list. The libraries found and the reports stay the same.

#### `--sign` no longer lets a cosign variable change what it signs or skip the upload ([#1170](https://github.com/schubydoo/scratchsmith/pull/1170))

`pack --push --sign` and `index --sign` now run cosign without `COSIGN_UPLOAD`, `COSIGN_PAYLOAD`, `COSIGN_ATTACHMENT` and, for the SBOM attestation, `COSIGN_NO_UPLOAD`. Through 2.7.3, a run with one of them could report a signature or an attestation that was not in the registry. `COSIGN_KEY` and the other variables still reach cosign.

#### `pack --sysroot` warns when the image's loader cannot find a library ([#1167](https://github.com/schubydoo/scratchsmith/pull/1167))

With `--sysroot DIR`, a program can look for a library at a path that the image does not have, for example because its RUNPATH or a needed name holds `DIR`, or because `--add-binary` keeps `DIR` in its place. Through 2.7.3, `pack` could exit `0` with no warning, and the program then failed to start. Now a warning names the program, the library and the `--add-file` that fixes it. The exit code does not change.

#### `unpack` built with Rust 1.96 to 1.98 unpacks a directory that its owner cannot read ([#1163](https://github.com/schubydoo/scratchsmith/pull/1163))

If you built scratchsmith with Rust 1.96, 1.97 or 1.98, `unpack` as a user who is not root failed with `failed to set mtime` and exit code `1` when a directory in the image gave its owner no read permission, such as mode `0311`. Now it unpacks such an image. The release binaries were not affected.

### Security

#### `pack`, `graph` and `lint` refuse an ELF that the loader can read in another way ([#1176](https://github.com/schubydoo/scratchsmith/pull/1176))

Through 2.7.3, scratchsmith could read a crafted ELF in another way than the kernel or the loader does, so the image and the report could miss what the program loads. Now, as a security exception, `pack`, `graph` and `lint` exit `1` for such a file, where they could exit `0`, also with `lint --fail-on`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-elf-that-the-loader-can-read-in-another-way).

#### `lint` reports RELRO only if its entry leaves a page to protect ([#1173](https://github.com/schubydoo/scratchsmith/pull/1173))

Through 2.7.3, `lint` reported RELRO for a binary with any `PT_GNU_RELRO` entry, even one whose range is empty or too small for the loader to protect a page. Now, as a security exception, it reads only the last entry and rounds both ends of its range down to a page, as the loaders of glibc and musl do. If no page is left, the report says `RELRO: none`, and `--fail-on no-relro` and `--fail-on partial-relro` exit `1`, where they could exit `0`. Linkers do not write such an entry. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-binary-whose-relro-entry-protects-no-page).

#### Registry errors also hide the query of an address without `https://` ([#1165](https://github.com/schubydoo/scratchsmith/pull/1165))

In 2.7.3, an error or warning of `--push`, `index` or `verify` left the query out of a full URL only. If a registry wrote a signed address without a scheme (`host/path?key=value`) or percent-encoded in its own text, the query stayed, for example in a CI log. Now scratchsmith leaves it out there too. A question mark with no `=` after it in the same word stays, so normal text reads as before.

#### The scan gate counts a file that grype lost in two more cases ([#1172](https://github.com/schubydoo/scratchsmith/pull/1172))

Through 2.7.3, a pack with `--scan-fail-on` could exit `0` although grype had not checked each file: when it failed on its own folder in `$TMPDIR` for a file whose path in the image starts with `/gomodule-` (only a warning), or when it could not copy an archive with a name of about 245 bytes or more (no message). Now, as a security exception, it exits `1`. Give such an archive a shorter name. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#scan-fail-on-file-not-checked).

#### `--sysroot` stays in the root when your own link leads to a link there ([#1175](https://github.com/schubydoo/scratchsmith/pull/1175))

Through 2.7.3, the path of the program, an `--add-binary` or an `--add-file` could lead through a link outside the `--sysroot` root to a link in the root. If that link led out of the root, `pack` and `graph` took the host's file. Now, as a security exception, they take the root's own file. If the root does not have it, they exit `1`, where they could exit `0` before. If you want the host's file, give its own path. An absolute `--include` through such a link is now found if the root has the file, where it was reported as missing. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root).

#### `verify` no longer lets a cosign variable replace what it checks ([#1170](https://github.com/schubydoo/scratchsmith/pull/1170))

Through 2.7.3, a cosign variable such as `COSIGN_KEY` or `COSIGN_CERTIFICATE_OIDC_ISSUER_REGEXP` could replace the identity, the issuer or the image that `scratchsmith verify` gives to cosign, and `verify` could exit `0` for a signer that cosign had not checked. Now, as a security exception, `verify` runs cosign without those variables, and exits `1` if the signer that you name did not sign the image. The settings for a private Sigstore, such as `COSIGN_TRUSTED_ROOT`, still work, and `COSIGN_OUTPUT=text` no longer makes `verify` fail. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#cosign-variable-in-verify).

## 2.7.3 (2026-12-24)

### Fixes

#### A broken registry answer no longer aborts `--push`, `index` or `verify` ([#1150](https://github.com/schubydoo/scratchsmith/pull/1150))

Up to 2.7.2, a token with a control character stopped `--push`, `index` and `verify` with an abort and exit code `134`. For `--push`, so did an upload address that is not a URL, if the registry sent it after it refused an upload in parts. Now they print an error and exit `1`. Also, when a registry has its token server on another host and that server refuses a request without a login, a warning now says why. Docker Hub is not affected.

#### `index` keeps a stored login, and a login check waits as long as the registry asks ([#1151](https://github.com/schubydoo/scratchsmith/pull/1151))

`index` no longer loses a username and password at a registry that asks for Basic auth first and for a token later. If a registry answers a login check with a 429 or 5xx and a `Retry-After` header, `--push`, `index` and `verify` now wait as long as it asks, up to 10 seconds. If the registry redirects the check to an address with a certificate that is not trusted, they no longer ask it four times. With `--verbose`, a line now says when a stored username and password are not used because the registry asks for no login.

#### The built-in registry certificates work without `/proc` ([#1150](https://github.com/schubydoo/scratchsmith/pull/1150))

On a host with no certificate store, `--push`, `index` and `verify` use the Mozilla root certificates built into scratchsmith. Up to 2.7.2, that failed where `/proc` is not mounted. Now it works there too.

### Security

#### `--sign` attests the SBOM that `pack` made ([#1146](https://github.com/schubydoo/scratchsmith/pull/1146))

Up to 2.7.2, `pack --push --sign --sbom` gave cosign the file at the SBOM path after the push, so a change to that file in the meantime also changed the signed attestation. Now cosign gets a private copy of the SBOM that `pack` made, for the default `sbom.json` and for `--sbom-file`. The file at the SBOM path is written as before. The copy is in a private folder in `$TMPDIR`. As a security exception, if your cosign runs in a container that cannot read that folder, the pack now exits `1` after the push, with the image signed but the SBOM not attested. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sign-with-a-private-sbom).

#### Registry errors no longer show the secret part of a URL ([#1151](https://github.com/schubydoo/scratchsmith/pull/1151))

A registry can send a transfer to a signed storage address, whose query is a short-lived credential. Up to 2.7.2, an error of `--push`, `index` or `verify` could show that query, for example in a CI log. Now scratchsmith's own errors and warnings show a URL without its query, fragment and user info, and cut each text from a registry or token server to 1 KiB, where some showed all of it. A URL in a message of cosign stays as cosign wrote it.

#### A registry login no longer comes back after a redirect to another address ([#1150](https://github.com/schubydoo/scratchsmith/pull/1150))

When a registry redirected a request to another address, `--push`, `index` and `verify` sent it there without the login. But through 2.7.2, a second redirect at that address got the login. Now, as a security exception, the first redirect to another scheme, host or port drops the login for the rest of the request. A registry name that redirects to another registry with one more redirect there, which then asks for the login, now fails with exit `1`: name that registry in the image reference. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#login-after-a-second-redirect).

#### `--sign` also checks the digest in the `Docker-Content-Digest` header ([#1150](https://github.com/schubydoo/scratchsmith/pull/1150))

Up to 2.7.2, `pack --push --sign` and `index --sign` compared the digest of the pushed manifest only with the one in the registry's `Location` header. Now, as a security exception, they also exit `1` without a signature when the `Docker-Content-Digest` header names another `sha256:` digest. A push without `--sign` only warns, and still exits `0`. A digest of another algorithm, such as a `sha512:` one, still counts as not reported. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sign-with-another-digest-in-the-header).

#### `--sign` escapes the messages of cosign ([#1147](https://github.com/schubydoo/scratchsmith/pull/1147))

Through 2.7.2, `pack --sign` and `index --sign` passed the messages of `cosign sign` and `cosign attest` to standard error as they were, with any text of the registry in them. Now each line goes behind `|`, a character that breaks or reorders a line, such as an escape character or a carriage return, is escaped, and a line of more than about 21 KiB is broken. In a terminal, the login link and the prompt for a code still show at once, and cosign still reads your answer. Exit codes stay the same.

#### `verify` anchors every alternative of an identity pattern ([#1149](https://github.com/schubydoo/scratchsmith/pull/1149))

In a `--certificate-identity-regexp` pattern such as `^a|b`, the `^` covered only the first alternative, so through 2.7.2 an identity with `b` anywhere in it passed, and `scratchsmith verify` exited `0`. Now, as a security exception, the whole pattern matches only from the start of the identity, and `verify` exits `1` if it does not. To match further in on purpose, write `^.*b`. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-identity-pattern-with-an-alternative-that-is-not-anchored).

#### `verify` needs a signature, not only an attestation ([#1149](https://github.com/schubydoo/scratchsmith/pull/1149))

cosign 3 up to 3.1.5 reports success for an image that has an attestation by the signer, such as an SBOM, and no signature. Through 2.7.2, `scratchsmith verify` then exited `0`. Now, as a security exception, it reads what cosign found and exits `1` if cosign reports no image signature. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-image-with-an-attestation-and-no-signature).

## 2.7.2 (2026-12-24)

### Fixes

#### `unpack` names each device and FIFO ([#1130](https://github.com/schubydoo/scratchsmith/pull/1130))

`unpack` writes an empty file in place of a device or a FIFO. Now it prints a warning with the path and type of each one in the final image. The exit code and the JSON report stay the same.

### Security

#### `--sbom` no longer writes its default `sbom.json` through a link ([#1128](https://github.com/schubydoo/scratchsmith/pull/1128))

Up to 2.7.1, `pack --sbom` without `--sbom-file` followed a link named `sbom.json` in the directory where it runs, and overwrote or created the file that the link leads to. Now, as a security exception, the SBOM takes the place of the link as a new file, and a warning says so. If the directory of the link takes no new file, the pack exits `1`. A mount, a hard link, a pipe or a device at that path still gets the SBOM in place. To write through the link as before, pass `--sbom-file sbom.json`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#link-at-the-default-sbom-path).

#### A line break in a directory name adds no line to the image's `ld.so.conf` ([#1126](https://github.com/schubydoo/scratchsmith/pull/1126))

Through 2.7.1, `pack` wrote the name of each library directory to `/etc/ld.so.conf` as it was. A name with a line break added lines that the host's `ldconfig` followed: the pack could stop responding or, with glibc 2.36 or older, show text from a file of the host in its error. Now `pack` leaves such a directory out of that file and of musl's search path file, and warns if the loader may miss a library there. So a pack that failed in `ldconfig` on such a name can now succeed, and an `ldconfig` run of more than 5 minutes now fails the pack with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-directory-with-a-line-break).

#### `lint` refuses a binary that loads by another layout than it declares ([#1127](https://github.com/schubydoo/scratchsmith/pull/1127))

The first bytes of an ELF declare its class (32-bit or 64-bit) and byte order, but a kernel can ignore them. Through 2.7.1, `lint` read a crafted binary only as declared, so `--fail-on` could pass for a program without that hardening. Now `lint` refuses such a binary with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-binary-that-loads-by-another-layout-than-it-declares).

#### `pack --no-build` clears the setuid, setgid and sticky bits of the files it stages ([#1122](https://github.com/schubydoo/scratchsmith/pull/1122))

Through 2.7.1, a file in the `--output` directory kept these bits of its source, but belonged to the user who ran `pack`. As a security exception, each staged file now gets only the read, write and execute bits, also when root packs, and `pack` warns once for each file whose bits it cleared. The exit code is the same, images do not change, and `--tmp` still makes `/tmp` with mode `1777`. If a file of a deployed tree needs such a bit, set its owner and mode there. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#setuid-file-in-a-no-build-rootfs).

#### The SBOM and the scan cover a file that its owner cannot read ([#1131](https://github.com/schubydoo/scratchsmith/pull/1131))

A staged file keeps the read, write and execute bits of its source. Through 2.7.1, syft and grype left out a file whose mode gives the owner no read access, such as `0055`, and `--scan-fail-on` passed without a check of it. Now `pack` makes such a file readable while the two tools run, and then sets its mode back, so a gate can fail on a finding in it. If `pack` cannot do that, as a security exception, a pack with `--scan-fail-on` exits `1`, and a pack with `--sbom` or `--scan` alone warns. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-file-without-owner-read).

#### The SBOM and the scan read a kept link as the image does ([#1134](https://github.com/schubydoo/scratchsmith/pull/1134))

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a link. Through 2.7.1, syft and grype could follow such a link to files of the host, so the SBOM and the scan could list packages that are not in the image. Now both read each link as the image does, in a second tree of the staged files. If `pack` cannot make that tree, both read the staged files as before, and the report has a warning. But if a kept link then has a `..` part in its value, grype can miss files of the image, so a pack with `--scan-fail-on` exits `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-with-a-dot-dot-link).

#### syft and grype read no configuration from the directory where `pack` runs ([#1128](https://github.com/schubydoo/scratchsmith/pull/1128))

Up to 2.7.1, a `.grype.yaml`, `.syft.yaml` or similar file in the directory where `pack` runs could change the result of `--scan-fail-on`, the SBOM, and where the tools write their files. Now, as a security exception, the tools read such a file only if `GRYPE_CONFIG` or `SYFT_CONFIG` names it or if it is the `.grype.yaml` or `.syft.yaml` of your home directory, and a warning names a file that is left out. Its `fail-on-severity` still counts like `--scan-fail-on`: the pack exits `1` on a finding that the file left out, on a file of the image that grype could not read, or if it cannot read that value. With an entry there whose name starts with `.syft` or `.grype`, the tools start in a private folder, so the pack can also exit `1` for a version manager's shim of a tool, or for a relative path inside a configuration in your home or XDG directory: see [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scanner-configuration-in-the-working-directory).

#### `pack` makes the soname links itself, only inside the image ([#1126](https://github.com/schubydoo/scratchsmith/pull/1126))

Through 2.7.1, the host's `ldconfig` made a link named for each library's soname. With glibc 2.31 or later, a crafted library could pass the soname check, and a pack without root then made a link, or replaced a file, outside the staging directory. Now `pack` makes these links next to each library, `ldconfig` makes none, and `pack` refuses such a library with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#soname-with-a-dot-dot-part).

#### `unpack` refuses two more archives that `docker load` reads as another image ([#1123](https://github.com/schubydoo/scratchsmith/pull/1123))

Through 2.7.1, a crafted OCI archive could still show `unpack` one image and load another. Now `unpack` exits `1` when `index.json` gives one name to two images. It also does so when `manifest.json` names a second image for the platform that `index.json` gives the applied one. It also refuses the key `annotations` in another case, such as `Annotations`, because Docker reads the name from it. When `manifest.json` names an image for another platform, as `docker save` of a multi-platform image writes, `unpack` now prints a warning with its config digest. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-whose-manifestjson-names-another-image).

#### `unpack` refuses an archive whose first bytes are compressed data ([#1125](https://github.com/schubydoo/scratchsmith/pull/1125))

`docker load` decompresses an archive whose first bytes are gzip, zstd, bzip2 or xz data. Through 2.7.1, `unpack` read such a file as a plain tar, so the two could read different images from it. Now `unpack` refuses such an archive, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-archive-whose-first-bytes-are-compressed-data).

#### `unpack` refuses a character device with the number 0:0 ([#1130](https://github.com/schubydoo/scratchsmith/pull/1130))

Overlay storage reads such a device as a deleted file, so Docker hides the lower file at that path. Up to 2.7.1, `unpack` wrote an empty file there and said nothing. Now it [refuses the layer](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-character-device-with-the-number-00) and exits `1`.

#### `unpack` refuses a PAX global header or an AUFS hard link that a runtime reads another way ([#1130](https://github.com/schubydoo/scratchsmith/pull/1130))

Up to 2.7.1, `unpack` ignored the name of a PAX global header in a layer, but containerd acts on it, so the tree could differ from the running container. Now `unpack` exits `1` if [that name changes the image](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-whose-name-a-runtime-acts-on), if the header is malformed or over 1 MiB, or if such names pass the limits on paths. A header at the start of a layer, as `git archive` and GNU tar write it, is not compared with that layer's own files, and an absent directory above the name only gets a warning. `unpack` also refuses [a hard link that differs from its AUFS file](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-hard-link-that-differs-from-its-aufs-file), and counts device, FIFO and AUFS file paths in its 64 MiB limit on records.

#### `unpack` refuses a layer that the image config does not name ([#1125](https://github.com/schubydoo/scratchsmith/pull/1125))

Through 2.7.1, `unpack` did not compare the layers of the archive with the digests in the image config, so it could show another layer than the one that Docker already stores and runs. Now it exits `1` if that list does not match the layers or is not a list of strings, or if the manifest names no config or one that the archive lacks. It also exits `1` if the config is over 4 MiB, starts with `{` but is not valid JSON, or has a key twice or in another case. A config that names no layers, as that of a Helm chart, [only gets a warning](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-layer-that-the-image-config-does-not-name).

## 2.7.1 (2026-12-23)

### Fixes

#### The warning about a library of another architecture is true for plugins and paths ([#1104](https://github.com/schubydoo/scratchsmith/pull/1104))

For a glibc program, `pack` and `graph` said "the image cannot start" also when only an `--include` library or an `--add-binary` file needed the library of another architecture. Now the warning says that the program cannot start only when the packed program, or an `--add-binary` program, needs that library at its own start. Otherwise it says that the program cannot open it. For a library that is named by a path, the warning now asks for a copy at that path, because the loader does not search for another one.

#### `graph --sysroot` reads a search path such as `/x/$ORIGIN/lib` as musl's loader does ([#1115](https://github.com/schubydoo/scratchsmith/pull/1115))

For a musl program, `graph` kept the `--sysroot` prefix inside such a path. So up to 2.7.0 it could report a library missing and exit `1`, although the program starts in that root. Now it reads `$ORIGIN` as the directory in the root, as `pack` and `graph` already do for a glibc program.

#### `pack` searches for the program's libraries before those of an `--include` library ([#1104](https://github.com/schubydoo/scratchsmith/pull/1104))

When an `--include` library and the program both needed a library, `pack` could search for what that library needs in the directories of the `--include` library. The image then held the wrong file: a musl program could exit `127`, and a glibc program with `DT_RPATH` could run with the wrong library. Now `pack` and `graph` resolve the program first and then each `--include` library alone, as the loader does. If only one search for the program and all `--include` libraries together finds every library, the pack still passes with the same libraries as before, and `pack` and `graph` now [warn](https://schubydoo.github.io/scratchsmith/latest/usage/#library-only-an-include-finds) about it.

#### `--packages` reads an rpm database that does not hold the `rpm` package ([#1107](https://github.com/schubydoo/scratchsmith/pull/1107))

Some images have the `rpm` package removed from their database. Up to 2.7.0, `--packages` took such a database for none, and by default the report, the SBOM and the scan saw no packages, with no warning. Now it names the packages that are there. An rpm database that this host's `rpm` fails on with an error, or whose format it does not know, now gives a warning by default too.

#### `unpack` reads each image config once when `manifest.json` names it many times ([#1111](https://github.com/schubydoo/scratchsmith/pull/1111))

Through 2.7.0, `unpack` read and parsed an image config again for each item of `manifest.json` that named it. A crafted archive of 8 MB could keep it busy for many minutes. Now it reads each config once for that check, with the same result.

### Security

#### A registry password goes only to a realm that scratchsmith checked ([#1108](https://github.com/schubydoo/scratchsmith/pull/1108))

Up to 2.7.0, a registry that redirected `/v2/`, or changed its answer there, could get a stored username and password sent to a realm that scratchsmith had not checked, also over plain `http`. Now `--push`, `index` and `verify` follow the redirect and check the realm themselves, and an identity token works behind such a redirect too. As a security exception, they exit 1 if the redirect leads to a Bearer challenge through an `http` address, or to one whose realm is missing, not `https`, or answers with a redirect. `http` on a loopback address still works for a local registry. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-registry-password-sent-to-an-http-realm-or-across-a-redirect).

#### `pack --sysroot` reads the package database from a private copy ([#1107](https://github.com/schubydoo/scratchsmith/pull/1107))

Up to 2.7.0, `--packages` ran this host's `rpm` or `dpkg-query` on the database under `--sysroot` in place. A root from someone else could make `rpm` create new files outside the root and the output, or make the pack hang. Now the tools read a private copy of the database files, and the lookup no longer changes the root. As a security exception, a FIFO, a socket or a device in place of a database file that the tool reads, or a database of more than 4 GiB, is refused: `pack` exits 1 for an explicit `sbom` or `image` in `--packages`, and otherwise warns and names no packages. The same happens if no private directory can take the copy. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-package-database).

#### `unpack` refuses an archive that `docker load` reads as another image ([#1111](https://github.com/schubydoo/scratchsmith/pull/1111))

Through 2.7.0, a crafted OCI archive could hide a second `index.json` in its tar headers, so `unpack` showed one image and `docker load` loaded another. A layer could hide a file from `unpack` in the same way, with a zero byte in its name. Now `unpack` reads the names in the archive as Docker does, and refuses such an archive or layer with exit `1`, as well as a PAX sparse entry at the name of `index.json`, `manifest.json` or a blob, which no layout writer that we know of stores. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-whose-tar-headers-docker-load-reads-another-way).

#### `unpack` refuses an archive with an entry beneath a link ([#1116](https://github.com/schubydoo/scratchsmith/pull/1116))

Through 2.7.0, a crafted OCI archive could hold a link and then a second `manifest.json` beneath it. `unpack` skipped that file, but `docker load` with the classic image store followed the link and loaded another image. Now `unpack` refuses such an archive, and one whose links take more than 64 MiB of memory, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way).

#### `unpack` refuses a layer that takes far more memory than its size ([#1111](https://github.com/schubydoo/scratchsmith/pull/1111))

Through 2.7.0, a crafted archive of 10 KiB, with one very deep path in a layer, made `unpack` take more than 1 GiB of memory. Now `unpack` refuses, with exit `1`, a layer with a path that names more than 1,024 parent directories, with more than 256 MiB of paths in all, or with a long name, long link or PAX header over 1 MiB. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds).

#### `unpack` refuses an archive with `repositories` and no `manifest.json` ([#1116](https://github.com/schubydoo/scratchsmith/pull/1116))

Through 2.7.0, a crafted OCI archive could also hold an image in the format from before Docker 1.10. `unpack` showed the image of `index.json`, but `docker load` of Docker 28 and older, with the classic image store, loaded the other one. Now `unpack` refuses such an archive, with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way).

## 2.7.0 (2026-12-23)

### Features

#### The inputs and outputs of the GitHub Action are part of the stable contract ([#1072](https://github.com/schubydoo/scratchsmith/pull/1072))

A breaking change to one, such as a removal or a changed default, now needs a major version. See [COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) for the rule and its exceptions.

#### `--ca-certs` works with the `curl` of Rocky, Fedora and openSUSE ([#1079](https://github.com/schubydoo/scratchsmith/pull/1079))

Up to 2.6.5, a `--ca-certs` image had the CA bundle only at `/etc/ssl/certs/ca-certificates.crt` and `/etc/ssl/cert.pem`. The `curl` of Rocky, Fedora and openSUSE looks at other paths, so its TLS connections failed. Now [these paths](https://schubydoo.github.io/scratchsmith/latest/usage/#add-ca-certificates-or-the-time-zone) link to the bundle too, so **each `--ca-certs` image gets a new digest**. If `--add-file` or `--add-binary` put a file at such a path or above it, `pack` keeps the file and warns.

#### `--ca-certs` finds the CA bundle of RHEL, Rocky, openSUSE and similar hosts ([#1040](https://github.com/schubydoo/scratchsmith/pull/1040))

Up to 2.6.5, `pack --ca-certs` read only `/etc/ssl/certs/ca-certificates.crt`, so it failed on Rocky Linux 9 and openSUSE. It now also looks at `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/certs/ca-bundle.crt`, then `/etc/ssl/ca-bundle.pem`. A `--sysroot` root of these families now gives its own bundle, not the host's. The path in the image stays the same.

#### The container images are also on Docker Hub ([#1086](https://github.com/schubydoo/scratchsmith/pull/1086))

Each release now also publishes the scratch image and the `:toolbox` image to `docker.io/scratchsmith/scratchsmith`. The tags and digests are the same as on GHCR, and the images are signed there with the same cosign identity. Up to 2.6.5, the images were only on GHCR, which does not change.

#### `pack go` warns about a relative `--include` path ([#1092](https://github.com/schubydoo/scratchsmith/pull/1092))

`pack go` reads a relative `--include` path from the temporary directory of the build, so `../../lib/libplugin.so` is `/tmp/lib/libplugin.so` by default. It now prints a deprecation warning that says what to write. The libraries in the image and the exit code do not change.

#### `graph` warns when the loader opens another file than it shows ([#1083](https://github.com/schubydoo/scratchsmith/pull/1083))

This happens for a library name with a `$` token that is found as written. `--format json` has a new `warnings` list.

#### `pack` warns when the packed libstdc++ or libgcc_s is too old for a binary ([#1036](https://github.com/schubydoo/scratchsmith/pull/1036))

A binary can need a `GLIBCXX_` or `CXXABI_` version that the host's libstdc++ does not define. It can also need a `GCC_` version that the host's libgcc_s does not define. Up to 2.6.5, such a glibc binary packed with no warning, and the container then failed to start. `pack` now warns as it does for glibc, and names the object, the library and the missing version. The exit code does not change.

#### `pack` says that 3.0 changes the default entrypoint for a link to another name ([#1036](https://github.com/schubydoo/scratchsmith/pull/1036))

On Alpine, `/usr/bin/id` is a link to `/bin/busybox`, so `pack /usr/bin/id` makes an image that runs `/bin/busybox`. `pack` has warned about that since 2.6.2. The warning now also says that in 3.0 the default entrypoint becomes the path you name. A deprecation line on standard error says the same. The image and the exit code do not change.

#### `--oci-archive` warns about an unchecked path to a stream in GitHub Actions ([#1045](https://github.com/schubydoo/scratchsmith/pull/1045))

In GitHub Actions, scratchsmith checks an archive on `/dev/stdout` or `/dev/stderr` for text that the runner would read as a workflow command. A path such as `/dev/fd/3` after `3>&1` leads to the same stream but skips that check. The pack now prints a deprecation warning on standard error after such an archive, and the archive and the exit code are unchanged. A stream that goes to a file or to `/dev/null` gets no warning.

#### `pack --output` warns when it cannot stage in a private folder ([#1084](https://github.com/schubydoo/scratchsmith/pull/1084))

`pack --no-build` now stages in `$TMPDIR` first, and syft and grype read the rootfs there. If the pack cannot use `$TMPDIR`, or a tool cannot work there, it stages in the `--output` directory, as in 2.6.5, and warns. So a syft or grype that sees only your project folder still works. If another user can change the `--output` directory, the warning says that 3.0 will refuse it.

#### `pack github` downloads and packs a program from a GitHub release ([#1092](https://github.com/schubydoo/scratchsmith/pull/1092))

`scratchsmith pack github <owner>/<repo>@<tag> --asset <NAME> --sha256 <HEX>` downloads one file of a GitHub release and packs the program in it. The file is the program itself or a `.tar.gz` archive, where `--asset-member <PATH>` names the program if there is more than one file. The hash is required, and it is checked before the file is opened. The `[fetch]` table takes the same names as keys, and the JSON report's `source` gains `asset` and `asset_member`.

#### `pack go --cgo-confine` limits what a cgo build can read ([#1081](https://github.com/schubydoo/scratchsmith/pull/1081))

The C code of a Go module can copy any file you can read into the image. With `--cgo --cgo-confine`, or `cgo-confine = true` in `[fetch]`, the build reads little more than the system's folders such as `/usr`, the Go root and the module cache. It writes only its own temporary directory and `/dev/null`, and cannot connect out over plain TCP. It gets few of your environment variables, so no `GITHUB_TOKEN` or cloud key. It needs Linux 6.7 or later with Landlock on, and exits `1` without it. See [Build with cgo](https://schubydoo.github.io/scratchsmith/latest/usage/#build-with-cgo) for what it does not stop.

#### `pack` and `graph` warn about a relative loader path ([#1083](https://github.com/schubydoo/scratchsmith/pull/1083))

scratchsmith reads such a path from the current directory. `pack` also warns when `--workdir` keeps the program from starting.

#### `--sbom` and `--scan` warn when `$TMPDIR` has too little room for syft and grype ([#1089](https://github.com/schubydoo/scratchsmith/pull/1089))

`pack` now warns before it runs syft or grype if `$TMPDIR` has [too little room](https://schubydoo.github.io/scratchsmith/latest/usage/#files-that-syft-and-grype-copy-to-tmpdir) for the files of the image that they unpack or copy there. It also warns in the report when the log of one of them shows that it could not unpack or copy such a file, or write a file of its own, such as the update of grype's vulnerability database. The exit code does not change, except when [`--scan-fail-on` fails](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-file-not-checked).

#### `--smoke` no longer warns when the program itself exits with code 125 ([#1056](https://github.com/schubydoo/scratchsmith/pull/1056))

docker and podman exit with code 125 for most failures of their own. So since 2.6.0, every `--smoke` run that exits 125 printed a deprecation warning. Now `pack` asks the engine whether the container started. If it did, the 125 is the program's own, and the run passes with no warning, in 3.0 too. If it did not, or if the engine gives no clear answer, the warning stays, and 3.0 will fail the pack.

#### `pack` warns when an added file keeps the `--sysroot` prefix in the image ([#1072](https://github.com/schubydoo/scratchsmith/pull/1072))

With `--sysroot DIR`, `--add-file DIR/etc/app.conf` lands at `DIR/etc/app.conf` in the image, and `--add-binary` does the same. `pack` now prints a deprecation warning that says what to write. A `DST` with the prefix gets a plain warning, unless `pack` sees that a program's `$ORIGIN` needs that path or that a program loads the library from there. It cannot see every use, such as `dlopen` or `LD_LIBRARY_PATH`, so the other warnings give their advice only for a file that nothing in the image opens at that path. The image and the exit code do not change.

#### `unpack` reports the mode and owner of each setuid or setgid file ([#1069](https://github.com/schubydoo/scratchsmith/pull/1069))

`unpack` clears the setuid and setgid bits, so `diff` on two unpacked images cannot show a file that became setuid. The new `privileged_paths` field of `unpack --format json` gives the path, mode, user ID and group ID of each such file in the image, and the warning on standard error shows them too. Compare the field of two unpacks to catch a file that changes from setgid to setuid, or a setuid file that now belongs to root. The [usage guide](https://schubydoo.github.io/scratchsmith/latest/usage/#diff-two-builds) has the command.

### Fixes

#### `--add-binary` names both C libraries when a musl library does not fit a glibc image ([#1057](https://github.com/schubydoo/scratchsmith/pull/1057))

A musl shared library in a glibc image failed the pack with an error about a `libc.so` that is not an ELF, or about an unresolved `libc.musl-x86_64.so.1`. The error now says that the library needs musl's C library, that the packed binary uses glibc, and that one image holds one libc. The exit code stays `1`.

#### `pack` names a bad binary by the path you typed ([#1051](https://github.com/schubydoo/scratchsmith/pull/1051))

In 2.6.5, an error about the binary or an `--add-binary` file that cannot be read or parsed showed its real path, such as `parsing /home/me/app/notes.txt as ELF`. It shows the path you typed again, such as `parsing ./notes.txt as ELF`. With a `--sysroot` other than `/`, it still shows the real path.

#### `diff` no longer shows a huge tree as a small one ([#1036](https://github.com/schubydoo/scratchsmith/pull/1036))

`diff` adds up the file sizes of each tree, and three sparse files can already claim more than 16 EiB. Up to 2.6.5, such a total wrapped around to a small number, in the text report and in the JSON report. The total now stops at 18446744073709551615 bytes, the largest value that `size_before` and `size_after` hold.

#### A default pack warns when the dpkg package records fail ([#1042](https://github.com/schubydoo/scratchsmith/pull/1042))

Through 2.6.5, when `dpkg-query -s` failed, the default `sbom` output turned off with no word. The SBOM then had no package records, and `--scan` did not see the packages. Now the pack prints a warning that names the cause. The exit code does not change.

#### Command-line and config parse errors escape control and bidi characters in the values they show ([#1050](https://github.com/schubydoo/scratchsmith/pull/1050))

An error about an unknown flag, a bad flag value or a bad `scratchsmith.toml` printed the value as given. A newline or a terminal escape in it could forge a line of output. Such a character is now escaped, also in the errors of `pack go` about the Go host. Any other value prints as before, and the exit codes stay the same.

#### `pack go` reads `GONOSUMDB` and `GOPRIVATE` patterns with spaces as Go does ([#1081](https://github.com/schubydoo/scratchsmith/pull/1081))

With `GONOSUMDB='a.com, b.com'`, Go checks `b.com` against the checksum database, because the space is part of the second pattern. Up to 2.6.5, `pack go` dropped the space, warned that nothing had checked `b.com`, and left `go-sumdb` out of `source.verified`. It now reads such a pattern, and one that ends in two slashes, as Go does. Remove the space if you want the module left unchecked.

#### `graph` warns about a library of another architecture ([#1087](https://github.com/schubydoo/scratchsmith/pull/1087))

`graph` listed a library of another ELF class or machine than the binary with no warning. It now prints the warning that `pack` prints, and `--format json` has it in the `warnings` list. The exit code does not change.

#### In GitHub Actions, the line that names a hook comes before the hook's output ([#1045](https://github.com/schubydoo/scratchsmith/pull/1045))

Scratchsmith prints `running the pre-pack hook [...]` before it runs a hook. In GitHub Actions, that line goes through one output filter and the hook's output through another, so the hook's first output could come first. Scratchsmith now waits until the line is out before it starts the hook.

#### JSON warnings escape control and bidi characters in the values they show ([#1081](https://github.com/schubydoo/scratchsmith/pull/1081))

The `warnings` list of `--format json` held some values as given: a locale name, an ignored `GOOS`, `GOARCH`, `GOFLAGS` or `GOTOOLCHAIN`, and the modules that the Go checksum database did not check. A newline or a terminal escape in such a value could forge a line when a script printed the warning. It is now escaped, as the text report already did. Any other value reads as before.

#### The warning about a musl library of another architecture says what musl does ([#1087](https://github.com/schubydoo/scratchsmith/pull/1087))

`pack` said that musl does not load such a library. That is true for a 32-bit library. musl does not check the machine, so a 64-bit library of another machine can stop the start, or load and crash the program. The warning now says so, and it no longer names the search path for a library that is named by path. It says that the program cannot start, not the image, and for a library that only a plugin needs, that the program cannot open it. The exit code does not change.

#### `--oci-archive /dev/fd/3 > image.tar 3>&1` keeps the archive whole in GitHub Actions ([#1045](https://github.com/schubydoo/scratchsmith/pull/1045))

Up to 2.6.5, in GitHub Actions, the text report overwrote the first bytes of an archive at another path to the file that `>` opened as standard output, such as `/dev/fd/3` or a symbolic link to the file. The archive still starts the file, and the report now comes after it. The same holds for later text on standard error when that stream goes to the file.

#### A library needed as `$ORIGIN/libx.so` is found ([#1051](https://github.com/schubydoo/scratchsmith/pull/1051))

In the name of a needed library, glibc's loader expands `$ORIGIN` to the directory of the file that names it. scratchsmith did not, so such a pack failed with `unresolved dependencies`. `pack` and `graph` now find the library, also for `--include '$ORIGIN/libx.so'`. If a name with `$ORIGIN`, `$LIB` or `$PLATFORM` is found as written, `pack` still takes that file. It warns that the program will not start, unless the image also has the file that the loader opens. musl's loader does not expand the name, so there the library is still missing, and a note says why.

#### As PID 1 in a container, scratchsmith stops as soon as its tools have ended ([#1057](https://github.com/schubydoo/scratchsmith/pull/1057))

When scratchsmith was PID 1 and got a SIGINT, SIGTERM, SIGHUP or SIGQUIT while a hook or a tool ran, it always waited the full 2 seconds if that tool left ended child processes behind. It now ends as soon as every process in the tool's process group has ended. A process that still runs keeps its 2 seconds, and the exit code stays 128 plus the signal number.

#### `--smoke` with nerdctl fails when the container never started ([#1066](https://github.com/schubydoo/scratchsmith/pull/1066))

With `--runtime nerdctl`, `pack --smoke` could print `smoke-run ok` although the program never ran, as with a `--user` name that the image does not have. nerdctl exits with code 1 for its own failure, and scratchsmith read that as the program's own exit code. Now `pack` asks nerdctl, and a run whose container never started exits 1, where it exited 0. If nerdctl gives no clear answer, the pack still passes, with a warning.

#### A signal during `--smoke` removes the container ([#1056](https://github.com/schubydoo/scratchsmith/pull/1056))

When a signal ended `pack --smoke`, the program could run on in its container. After a Ctrl-C, only a program that ignores it did. Now `pack` removes the container before it ends, which can take a few seconds. With podman, a program that still runs at the 15-second limit now gets SIGKILL at once, as with docker. Before, it got SIGTERM and up to 10 seconds to end. This also holds when the `docker` command is podman.

#### A signal stops scratchsmith while it waits for a tool that it killed ([#1057](https://github.com/schubydoo/scratchsmith/pull/1057))

After a time limit, scratchsmith kills the tool and waits for it to end. A killed process can take long to end, for example in a read from a hung network mount, and until then scratchsmith did not react to Ctrl-C or SIGTERM. It now ends by the signal after at most 2 seconds.

#### `--strip` says when the environment is too large to start `strip` ([#1040](https://github.com/schubydoo/scratchsmith/pull/1040))

With an environment just under the kernel's limit for one command, `pack --strip` failed with a hint to install binutils, although `strip` was there. The error now says that the environment is too large. `--upx` does the same. A missing tool still gets the install hint, and the exit code stays `1`.

#### Under `--sysroot`, `--add-binary` takes the image place of a program that uses `$ORIGIN` ([#1053](https://github.com/schubydoo/scratchsmith/pull/1053))

A program can find its libraries through `$ORIGIN`, the directory it sits in. Under `--sysroot DIR`, `pack` refused `--add-binary DIR/opt/tool:/opt/tool` for such a program. The error named the path with the `DIR` prefix, where the program can fail to start with exit code 127. `pack` now accepts the place without the prefix for most programs, and the error names the place that the `$ORIGIN` check accepts. The path with the prefix is still accepted.

#### `--sysroot` reads a search path such as `/x/$ORIGIN/lib` as the loader does ([#1083](https://github.com/schubydoo/scratchsmith/pull/1083))

For a glibc program, `pack` and `graph` kept the `--sysroot` prefix inside it, so they missed the library. It now ships in place of one of the same name that 2.6.5 took.

#### The message after a time limit names what scratchsmith stopped ([#1058](https://github.com/schubydoo/scratchsmith/pull/1058))

When a hook or the build of `pack go` ran past its time limit, the error said that scratchsmith stopped every process it started. A process that left the process group, as with `setsid`, ran on. The error now says that scratchsmith stopped every process in its process group.

#### `unpack` says when a variant in `--platform` picks an image that the archive holds ([#1057](https://github.com/schubydoo/scratchsmith/pull/1057))

With `--platform linux/arm`, an archive that lists an `arm/v6` image but holds only the `arm/v7` one fails, because the flag matches both. The error named only the missing image. It now also names the listed variants that the archive holds, and says to give the variant too. The exit code stays `1`.

#### `unpack` gives an empty directory the time of its entry ([#1065](https://github.com/schubydoo/scratchsmith/pull/1065))

In 2.6.5, every directory that `unpack` wrote had the time of the unpack. A directory now gets the modification time of its layer entry, as files do. A directory that a later entry is written into still shows the time of that write.

#### `unpack` reads a tar header whose checksum is a sum of signed bytes ([#1065](https://github.com/schubydoo/scratchsmith/pull/1065))

Some old tar programs summed the bytes of a header as signed numbers, which gives another checksum when a name is not ASCII. 2.6.5 refused such an archive or layer with `archive header checksum mismatch`. `unpack` now reads it, as Docker and GNU tar do.

#### A crafted library no longer makes the version check of `pack` run for a long time ([#1079](https://github.com/schubydoo/scratchsmith/pull/1079))

`pack` stops reading the symbol versions of a file after 65536 names. Up to 2.6.5, a version need with an unreadable version name did not count. So a crafted file of 1.4 MB kept `pack` busy for many seconds, and a larger file for longer. Now such a need counts.

#### A program that lacks only a weak version gets no warning and passes `--smoke` ([#1079](https://github.com/schubydoo/scratchsmith/pull/1079))

glibc's loader starts a program that lacks a library version it needs only weakly. The lld linker marks such versions, and Rust uses lld by default on x86_64 Linux. An example is a Rust program built on glibc 2.39 and packed on Rocky Linux 9. Up to 2.6.5, `pack` warned that such a program will not start, and from 2.6.0 `--smoke` failed the pack. Now it gives no warning and the smoke run passes.

### Security

#### `install.sh` and the GitHub Action accept only checksums signed from the `main` branch ([#1037](https://github.com/schubydoo/scratchsmith/pull/1037))

Through 2.6.5, the check of the signature on `checksums.txt` accepted the release workflow on any branch. So someone who can push a branch to the repository could probably sign a file that passes. Now the check accepts only the workflow on `main`, which signed every release so far. If you copied the `cosign verify-blob` command from [Verifying releases](https://schubydoo.github.io/scratchsmith/latest/verifying/), copy it again. The two `gh attestation verify` commands on that page also accept only `main` now, and they need `gh` 2.68.0 or newer.

#### `pack go --cgo` takes no library through its temporary directory ([#1092](https://github.com/schubydoo/scratchsmith/pull/1092))

Up to 2.6.5, `pack go --cgo` read `$ORIGIN` in the program's library search path from the temporary directory of the build. By default, `$ORIGIN/../../lib` was `/tmp/lib`, so another local user could put a library into the image with no warning. Now `$ORIGIN` is `/usr/local/bin`, the program's directory in the image, and as a security exception a pack that finds the library only in the old place exits 1, not 0. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-through-the-directory-of-a-go-build).

#### The NSS check and the loader cache use the libc and loader that ship ([#1040](https://github.com/schubydoo/scratchsmith/pull/1040))

Up to 2.6.5, `pack` read libc and the loader again by their paths for these two steps. With libc and the NSS modules all swapped for files of another architecture while `pack` ran, it staged modules that the shipped libc cannot load, and exited 0. As a security exception, `pack` now refuses such modules and exits 1. A swapped loader no longer gives the image a cache for the wrong architecture. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).

#### `pack --output` stages in a private folder ([#1084](https://github.com/schubydoo/scratchsmith/pull/1084))

Up to 2.6.5, another user who could write to the `--output` directory could make `pack --no-build` write outside it, or hide files from `--scan-fail-on`. Now the pack stages under `$TMPDIR` and then copies the result. As a security exception, it [exits 1](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-directory-that-changes-while-pack-runs), not 0, when it finds an entry of another user there, or sees that something takes, replaces or removes a name of the rootfs in a directory that another user can change. An entry of your own, such as a cache of syft, stays there with a warning.

#### `--scan-fail-on` fails when grype could not unpack or copy a file of the image ([#1089](https://github.com/schubydoo/scratchsmith/pull/1089))

grype unpacks archives, such as a jar, in `$TMPDIR`, and copies other files of the image there, such as the package database of an RPM system. When one does not fit, or, with `--no-build`, `$TMPDIR` is missing or read-only, it leaves the file out and exits 0, so up to 2.6.5 the gate could pass an image with a vulnerable library in it. Now, when grype's log shows this, `pack` [exits 1](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-file-not-checked) as a security exception, not 0. Set `TMPDIR` to a writable directory with more room.

#### `unpack` refuses a PAX global header between an extension header and its entry ([#1065](https://github.com/schubydoo/scratchsmith/pull/1065))

Tar readers disagree on such an archive or layer. Docker drops the extension header, but GNU tar and Python's `tarfile` apply it to the entry, so they can show another file name. Up to 2.6.5, `unpack` read it as Docker does and exited `0`. As a security exception, it now refuses it and exits `1`. We found no tool that writes one. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-pax-global-header-between-an-extension-header-and-its-entry).

### Deprecated

#### A relative `--include` path with `pack go` ([#1092](https://github.com/schubydoo/scratchsmith/pull/1092))

3.0 reads it from `/usr/local/bin`, the program's directory in the image, and not from the temporary directory of the build. Write the absolute path that the warning names. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#go-relative-include).

#### The real path as the default entrypoint for a link to another name ([#1036](https://github.com/schubydoo/scratchsmith/pull/1036))

When the path you name is a link to a file of another name, 3.0 makes that path the default entrypoint. A versioned name, such as `python3` for `python3.13`, and a link to the same name in another directory keep the 2.x default. To keep the 2.x result, set `--entrypoint` to the real path. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#linked-name-entrypoint) page has the detail.

#### An unchecked `--oci-archive` path to a stream in GitHub Actions ([#1045](https://github.com/schubydoo/scratchsmith/pull/1045))

3.0 checks an archive at a path such as `/dev/fd/3` after `3>&1` as it checks one at `/dev/stdout`, so a workflow command in it fails the pack. Name a file path for `--oci-archive`. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the detail.

#### An `--output` directory that another user can change, with no usable `$TMPDIR` ([#1084](https://github.com/schubydoo/scratchsmith/pull/1084))

3.0 refuses to stage in such a directory. Set `TMPDIR` to a writable directory that syft and grype can read, with [enough room](https://schubydoo.github.io/scratchsmith/latest/usage/#stage-a-rootfs-directory-and-build-no-image) there and in the output directory. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-staged-in-place) page has the detail.

#### A program with a relative loader path ([#1083](https://github.com/schubydoo/scratchsmith/pull/1083))

3.0 refuses it. Link the program with an absolute path. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#relative-loader-path).

#### A `--smoke` run after a libstdc++ version, libgcc_s version or `$` token warning ([#1036](https://github.com/schubydoo/scratchsmith/pull/1036))

A `--smoke` run that passes after `pack` warned of a missing libstdc++ or libgcc_s version is deprecated, and 3.0 will fail the pack. The same goes for a warning that the image lacks, on every CPU, a library needed by a name with a `$` token. A missing glibc version has had the same rule since 2.6.0. Do what the warning says. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#smoke-version-gap) page has the detail.

#### The `--sysroot` prefix in the image path of an added file ([#1072](https://github.com/schubydoo/scratchsmith/pull/1072))

With no `DST`, 3.0 puts `--add-file DIR/etc/app.conf` or `--add-binary DIR/opt/tool` at the path without `DIR`. To get that now, write `SRC:DST`.

## 2.6.5 (2026-12-22)

### Fixes

#### `diff` shows the right size change for very large trees ([#1009](https://github.com/schubydoo/scratchsmith/pull/1009))

The text report of `diff` ends with the change in total size. In 2.6.4, a change of 8 EiB or more, which two sparse files can make, had the wrong sign and the wrong amount. It is now right for totals below 16 EiB. This bug did not affect the two totals or the JSON report.

#### Text reports and more errors escape control and bidi characters in the values they show ([#996](https://github.com/schubydoo/scratchsmith/pull/996))

The text reports of `pack`, `unpack` and `verify` printed the paths, image references, identity and issuer as given, and `doctor` the version text of a tool. The errors about a locale, a size, an identity pattern, a profile, a required or denied library, or an `--add-file` or `--add-binary` value did the same. A newline or a terminal escape in one of them could forge a line of output. A value that holds a character that breaks or reorders a line is now escaped, and any other value, and `--format json`, print as before.

#### `--strip` and `--packages` work with a very large environment ([#992](https://github.com/schubydoo/scratchsmith/pull/992))

In 2.6.4, `pack --strip` could fail with `Argument list too long` when the environment took most of the system's limit for one command. With an environment of 128 KiB or more, the release binary also ran `dpkg-query` once for each path to look up packages, which could take many seconds. Now both size their calls from the real limit.

#### Each `--include` name of one library opens in the image ([#1002](https://github.com/schubydoo/scratchsmith/pull/1002))

With `libx.so` and `libx.so.1` both linking to one file, `--include libx.so.1 --include libx.so` put only the first name in the image. So `dlopen("libx.so")` failed there. The image now has each name that the loader looks for. This also covers two names that the binary and its libraries record for one file.

#### `--include plugins/libplugin.so.1` packs ([#1002](https://github.com/schubydoo/scratchsmith/pull/1002))

`pack` failed on a relative `--include` path such as `plugins/libplugin.so.1`, although `graph` accepted it. The path starts at the binary's directory, but scratchsmith put the link for it under the library's directory. The image now has the library at the path you named, for the flag and the `include` key.

The same fix covers a path through a symlink to another directory, and an absolute path with the `--sysroot` prefix. It also covers a library path with a directory in it that the binary itself records.

#### `--include` takes a path under a symlinked `--sysroot` ([#1010](https://github.com/schubydoo/scratchsmith/pull/1010))

With `--sysroot /srv/current`, where `/srv/current` is a symlink to the root, `--include /srv/current/usr/lib/libx.so` was reported as missing. `pack` and `graph` now find that library in the root, as they already did for the binary and the `--add-file` and `--add-binary` paths. Such a path never reads a file outside the root.

#### The error for a missing library path says which path was read ([#1012](https://github.com/schubydoo/scratchsmith/pull/1012))

`pack` and `graph` printed only the name of a relative library path that did not resolve. The error now also gives the path that scratchsmith read, and the file whose directory it started from. For a library path in a `--sysroot` root, absolute ones included, it names the root. The text for a plain library name and the `--format json` report stay the same.

#### `skopeo` reads an `--oci-archive` file as a normal user ([#1025](https://github.com/schubydoo/scratchsmith/pull/1025))

Up to 2.6.4, `skopeo copy oci-archive:app.tar ...` failed with `operation not permitted` unless it ran as root, because the archive had no entries for its two directories. The archive now has them. The image and its digest stay the same, but the archive file has other bytes.

#### `--oci-archive /dev/stdout` to a file keeps the archive whole ([#983](https://github.com/schubydoo/scratchsmith/pull/983))

Outside GitHub Actions, `pack --oci-archive /dev/stdout > image.tar` opened the file again at its start, so the text report then overwrote the first bytes of the archive. With `>>`, the file lost what it held. The archive now goes through standard output itself, so the file holds the archive and then the report. With `>>`, both go after what the file held.

#### `--oci-archive /dev/stdout` works when standard output is a socket ([#990](https://github.com/schubydoo/scratchsmith/pull/990))

Up to 2.6.4, outside GitHub Actions, `pack --oci-archive /dev/stdout` failed with `No such device or address` when standard output was a socket, because no program can open a socket by its path. The archive now goes through standard output itself. The same holds for `/dev/stderr`.

#### A standard output that is open only for reading exits 1 ([#990](https://github.com/schubydoo/scratchsmith/pull/990))

Up to 2.6.4, outside GitHub Actions, a run with its standard output open only for reading, as with `1< file`, lost its output and exited 0. Now scratchsmith prints `error: writing stdout failed:` on standard error and exits 1. `pack --oci-archive /dev/stdout 1< file` also goes from exit 0 to exit 1: the archive in the file is still whole, but the report is lost. A closed standard output (`>&-`) still exits 0.

#### Reproducing a release uses the zig on PATH ([#982](https://github.com/schubydoo/scratchsmith/pull/982))

cargo-zigbuild prefers the `ziglang` Python package over the zig on `PATH`. So on a host with that package, `scripts/build-release-binary.sh` could build different bytes with that package's zig. It printed the version of the zig on `PATH` all the same. The script now names the zig on `PATH` to cargo-zigbuild and prints the path and version of the zig in use. REPRODUCE.md names the trap.

#### In GitHub Actions, a slow reader gets all of a hook's output ([#995](https://github.com/schubydoo/scratchsmith/pull/995))

In 2.6.4 in GitHub Actions, scratchsmith waited at most 5 seconds after a hook for its output filter, so a slower reader of standard error could lose the rest with no message. Now scratchsmith waits for as long as the reader takes. A process that the hook left running can keep the hook's last line from ending. If that line is lost, scratchsmith prints a warning and keeps its exit code.

#### In GitHub Actions, a slow reader gets all of the output ([#978](https://github.com/schubydoo/scratchsmith/pull/978))

In 2.6.4 in GitHub Actions, scratchsmith waited at most 5 seconds at the end for its output filter, so a slower reader lost the rest of the output, and the run exited 0. Now scratchsmith waits for as long as the reader takes. A process that scratchsmith started can keep standard output open, so that a last line with no line break is not written. If that process stays silent for 5 seconds, the run now prints an error and exits 1, where it exited 0.

#### A failed write to standard error no longer aborts the run ([#990](https://github.com/schubydoo/scratchsmith/pull/990))

Up to 2.6.4, a failed write to standard error, as with a full disk or a closed pipe, could end scratchsmith with a panic (exit 134 in the release binary). Now the message is lost, and the exit code is the one that the run earned: 0, 1 or 2. In GitHub Actions, such a write also closed the pipe that a hook or a tool writes to, which could end that program. It now runs to its end.

#### A failed write to standard output exits 1 ([#980](https://github.com/schubydoo/scratchsmith/pull/980))

Up to 2.6.4, outside GitHub Actions, a failed write to standard output ended scratchsmith with a panic (exit 134 in the release binary). A full disk and a closed pipe, such as `| head` after `head` exits, both did this. Now scratchsmith prints `error: writing stdout failed:` with the reason on standard error and exits 1, as it already did under GitHub Actions. Outside Actions, `pack --watch` prints that line after each round whose report is lost, and goes on.

#### `unpack --platform` reads a `docker save` archive of a multi-arch image ([#1022](https://github.com/schubydoo/scratchsmith/pull/1022))

With Docker's containerd image store, `docker save` of a pulled multi-arch image lists every platform in its index but holds only the images that were on the host. Up to 2.6.4, `unpack --platform linux/amd64` failed on such an archive with `archive is missing blob`. It now skips a missing image if its index entry names another platform. If the platform that you ask for is the missing one, the error says so.

#### `pack` warns when the loader cannot open a relative library path ([#1002](https://github.com/schubydoo/scratchsmith/pull/1002))

A binary linked with `cc main.c ./libfoo.so` can record the path `./libfoo.so`, and the loader opens that path from the working directory. If the image has no such file there, the program does not start, and `pack` said nothing. When `pack` builds an image, it now warns about it and names the `--workdir` value to set.

### Security

#### `pack` checks and copies the binary and each `--add-binary` file from one read ([#1016](https://github.com/schubydoo/scratchsmith/pull/1016))

Up to 2.6.4, `pack` read the binary and each `--add-binary` file again by its path for its checks and for the copy, so a file swapped in while `pack` ran could ship without the libraries it needs, with exit 0. Now the checks and the copy use one read, so a file swapped in later changes nothing, or is refused when very many files are held open. As a security exception, `pack` also refuses a file that is written in place after that read, as by a build that still runs, and exits 1. A changed modification time is enough, so a `touch` during the pack is refused too. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails ([#976](https://github.com/schubydoo/scratchsmith/pull/976))

From 2.6.0 to 2.6.4 in GitHub Actions, the output filter changed command text in an archive at `/dev/stdout` or `/dev/stderr`, and the pack still exited 0. Now the archive goes out unchanged, but on a stream other than a file or `/dev/null`, text that the filter changes stops it, and the pack exits 1. If a process that scratchsmith started still holds a stream other than `/dev/null`, the pack warns, and it exits 1 when that process writes between two parts of the archive. A file path for `--oci-archive` avoids both failures.

## 2.6.4 (2026-12-20)

### Fixes

#### A failed write to standard output now fails the run under GitHub Actions ([#954](https://github.com/schubydoo/scratchsmith/pull/954))

Under GitHub Actions, when a write to standard output failed, for example on a full disk, scratchsmith could exit 0 and the output was lost. Now, when a command fails to write its output, it prints `error: writing stdout failed:` with the reason on standard error and exits 1. When `head` exits before scratchsmith ends its output, scratchsmith exits 1 the same way (when the pipe takes the whole output first, it exits 0), so a `pipefail` step that runs `scratchsmith ... | head` and passed on 2.6.3 can now fail. A usage error still exits 2. COMPATIBILITY.md now names this fix of a wrong exit 0 as allowed in a minor or patch.

#### The linked-name entrypoint warning fits `--no-build` ([#965](https://github.com/schubydoo/scratchsmith/pull/965))

Through 2.6.3, the warning for a binary named by a link said "the image runs" its real path. It said so under `--no-build --output` too, where no image is built. Now it names the staged entrypoint there. Its fix says to make the link the entrypoint of the image you build from the tree.

#### The rpm 4.11 hint needs rpm 4.11's exact line and exit code ([#968](https://github.com/schubydoo/scratchsmith/pull/968))

Through 2.6.3, any failed `rpmdb --exportdb` that printed no header got the hint that rpm 4.11 has no `--exportdb`. Now the hint needs the whole line `rpmdb: --exportdb: unknown option` and exit code 1, which is what rpm 4.11 gives.

#### A default pack warns when the rpm package records fail for a reason other than rpm 4.11 ([#958](https://github.com/schubydoo/scratchsmith/pull/958))

Through 2.6.3, a failure of the rpm package records turned the default `sbom` output off with no word. The SBOM then had no package records, and `--scan` did not see the packages. Now the pack prints a warning that names the cause. Such a cause is, for example, a header list that scratchsmith cannot parse or an `rpmdb` that does not exit. Only rpm 4.11, which has no `rpmdb --exportdb`, stays quiet, and the exit code does not change.

#### A pack no longer waits for a process that `rpmdb` leaves holding its pipes ([#967](https://github.com/schubydoo/scratchsmith/pull/967))

If a process that `rpmdb --exportdb` started kept its output or its messages open after `rpmdb` exited, 2.6.3 held the pack for the whole life of that process. Now `rpmdb` runs in a process group of its own, which also gets the signals that scratchsmith passes on, and 2 seconds after `rpmdb` exits, scratchsmith kills that group and goes on. If `rpmdb` failed, the error quotes what it said up to that point. If a process outside the group holds the output for more than about 4 seconds, the records now fail, where 2.6.3 waited for it.

#### The rpm records error says when `rpmdb` failed after scratchsmith's SIGTERM ([#968](https://github.com/schubydoo/scratchsmith/pull/968))

When `rpmdb --exportdb` prints something that is not a header list and runs on, scratchsmith sends it SIGTERM. If `rpmdb` caught the signal and exited with a code of its own, such as 1, the error through 2.6.3 did not say that scratchsmith had sent it SIGTERM. Now the error says that `rpmdb` failed after scratchsmith had sent it SIGTERM.

### Security

#### The linked-name warning gives no command for a name that cannot be pasted safely ([#965](https://github.com/schubydoo/scratchsmith/pull/965))

Through 2.6.3, a pasted fix from the linked-name warning could run part of a crafted name. Now only a path of ASCII letters, digits, space and / . _ + - gets a command, and any other path gets the fix in words.

#### The soname check holds a fixed amount of memory, and refuses an ELF with too many sonames ([#957](https://github.com/schubydoo/scratchsmith/pull/957))

Before `ldconfig` runs, `pack` reads the soname of every ELF in the image. Through 2.6.3, that check held every dynamic entry of a file and a copy of the whole name it refused, so a crafted library made it use more memory than the file's size. Now it holds a fixed amount, and it refuses a file with more than 65536 `DT_SONAME` entries to check with exit `1`. A library has one `DT_SONAME` entry.

## 2.6.3 (2026-12-18)

### Fixes

#### The action's `push` input packs with the docker runtime ([#913](https://github.com/schubydoo/scratchsmith/pull/913))

Through 2.6.2, the `push` input ran `docker tag` on the fixed tag `scratchsmith/<name>:packed`
when the runtime was podman or nerdctl, set by `--runtime` in `args` or by `runtime` in a
`--config` file. So it failed, or it pushed an older image that docker kept under that tag. Now,
when `push` is set, the action packs with `--runtime docker`, and `--runtime podman` or
`--runtime nerdctl` in `args` fails the step before the pack. On a runner where `docker` is the
podman-docker shim, drop `--runtime` from `args`.

#### The error for a soname with a `..` part shows at most 256 bytes of it ([#899](https://github.com/schubydoo/scratchsmith/pull/899))

Before the host's `ldconfig` runs, `pack` refuses any ELF in the image whose soname has a `..`
part. Through 2.6.2, that error printed the whole soname, and in a crafted file the soname can run
to the end of the file. Now the error shows the first 256 bytes of the soname and the number of
bytes it left out.

#### `--packages` handles a file list too long for one `dpkg-query` call ([#886](https://github.com/schubydoo/scratchsmith/pull/886))

Through 2.6.2, on a dpkg host the package lookup asked `dpkg-query -S` about every file in one call.
The list could pass the system's limit for arguments, and then that call failed with
`Argument list too long`. The pack then warned and named no packages. With `--packages image`, or
`--packages sbom` with `--sbom` or `--scan` on, it failed instead. Now scratchsmith splits such a
list over several `dpkg-query` calls, and the packages it names do not change.

#### The linked-name entrypoint warning quotes the path in its fix ([#902](https://github.com/schubydoo/scratchsmith/pull/902))

In 2.6.2, when the binary you packed was a link to a file of another name, the warning named the
fix `--symlinks copy-unsafe --entrypoint <path>`, or `--entrypoint <path>` when the image kept the
link, with the path as it was. If the path had a space or a quote, the fix failed when you pasted
it into a shell. Now, if the path needs quotes, the fix quotes it.

#### `--verbose` says why `--push` uploads a blob ([#901](https://github.com/schubydoo/scratchsmith/pull/901))

`pack --push` asks the registry for each blob before it uploads it, and skips a blob that the
registry already has. Through 2.6.2, a failed check uploaded the blob with no trace. A push with
a login that cannot pull, an anonymous push to a registry that gives no pull token without a
login, or a push to a registry that does not answer the check (405) never skipped a blob and gave
no reason. Now `--verbose` prints one line for each blob: whether the registry has it, or why the
check failed.

#### A registry login reads the Bearer challenge as RFC 7235 parameters ([#896](https://github.com/schubydoo/scratchsmith/pull/896))

Through 2.6.2, a registry login read a Bearer parameter by searching the challenge for the text
`realm="` or `service="`. Now it reads a well-formed challenge as RFC 7235 parameters, as the
registry client oci-client does. So spaces around `=`, any case of the key, escaped quotes and
unquoted values such as `service=ghcr.io` work. A repeated `service` gives its last value, as in
oci-client, where 2.6.2 gave the first. A malformed parameter, such as an unquoted realm URL,
hides the text up to the next comma, space or tab outside quotes, and the login reads on
from there. This also changes how a login finds the realm. See the Security entry "A registry
login no longer finds the realm by a text search" and
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).

#### `--packages` no longer waits forever for an `rpmdb` that ends its output but does not exit ([#893](https://github.com/schubydoo/scratchsmith/pull/893))

Through 2.6.2, the pack waited with no limit for an `rpmdb --exportdb` that ended its output but did
not exit. Now, if it has not exited 5 seconds after its output ends, scratchsmith stops it. A pack
that needs the package records then fails and says why: `--packages image`, or `--packages sbom`
with `--sbom` or `--scan` on. With the default `--packages`, the pack goes on without package
records in the SBOM. When `rpmdb` prints bytes that are no header list and fails, the error now
names both. Only an `rpmdb` that printed nothing on standard output now gets the rpm
4.11 hint.

#### `--strip` fails the pack when a failed strip call leaves a file behind ([#890](https://github.com/schubydoo/scratchsmith/pull/890))

In 2.6.2, when a batch strip call exited with an error code, scratchsmith ran strip again on each
file. A temporary file that the failed call left beside a target then shipped in the image. Now,
when a failed call leaves a new file beside a target, the pack fails with exit code `1` and names
that file. Through 2.6.1, which ran strip once for each file, any failed strip call failed the pack
with exit code `1`. So the exit code `0` of 2.6.2 here was a mistake, and this fix restores the
exit code of 2.6.1.

#### `unpack` no longer copies a whole archive file to disk ([#905](https://github.com/schubydoo/scratchsmith/pull/905))

`unpack` no longer needs disk room for a copy of an archive file. In 2.6.2, it copied every blob to
a temporary file, so a sparse archive took its full apparent size. Now it reads the blobs of an
archive file where they are, and its temporary files hold only the layer it applies. An archive
from a pipe keeps its blobs in a temporary file, as before.

#### `unpack` keeps its temporary files out of an existing target directory when it can ([#898](https://github.com/schubydoo/scratchsmith/pull/898))

In 2.6.2, when the target directory existed, `unpack` kept its temporary files in that directory.
Some file systems, such as NFS, cannot make a file with no name. There, each temporary file showed
as `.nfsXXXX` in the extracted tree while `unpack` ran. Now, when the parent directory of the target
is on the same file system, `unpack` tries it first. If it cannot make a file there, it uses the
target directory, as before.

### Security

#### `pack` refuses a library, loader or included file written in place while it runs ([#897](https://github.com/schubydoo/scratchsmith/pull/897))

Through 2.6.2, when a library, `--include`d file or the loader that `pack` held open was rewritten
or truncated in place after scratchsmith read it, it shipped with the changed bytes. Now `pack`
compares the number of bytes it copied and the file's modification time with that read. It refuses
a copy that differs, names the file and exits `1`. This is a security exception in
COMPATIBILITY.md, with no deprecation cycle.
See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).

#### A registry login no longer finds the realm by a text search ([#911](https://github.com/schubydoo/scratchsmith/pull/911))

Through 2.6.2, a registry login found the realm of a Bearer challenge by a text search for
`realm="` and used the first match. Now it reads the `realm` parameter by RFC 7235. When the two
reads differ, as they can for `Bearer xrealm="https://r"` or a repeated `realm`, the login finds
another realm, finds one where 2.6.2 found none, or finds none. A realm that is `https`, or `http`
on a loopback address for a local registry, gets the login. If the login finds no realm, or the
realm is not such a URL, it fails with exit `1`.
[PR 896](https://github.com/schubydoo/scratchsmith/pull/896) made this change. This is a security
exception in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-registry-login-challenge-with-a-hidden-or-repeated-realm).

#### `unpack` refuses an image index, manifest or config over 4 MiB ([#888](https://github.com/schubydoo/scratchsmith/pull/888))

Through 2.6.2, `unpack` read `index.json`, `manifest.json` and each image index, manifest and config
blob whole into memory. A crafted archive can make one of them cost up to 2 GiB plus 2 MiB of
memory. Now `unpack` refuses any of them over 4 MiB, names the file or blob and the limit, and exits
`1`. The `distribution` registry refuses a manifest over 4 MiB too, and an `index.json` or
`manifest.json` that large needs thousands of images in one archive. This is a security exception
in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-image-index-manifest-or-config-over-4-mib).

#### `unpack` refuses an archive file that changes while it runs ([#909](https://github.com/schubydoo/scratchsmith/pull/909))

In 2.6.2, `unpack` used its own copy of each blob of an archive file. Now, when it uses a blob of
an archive file, it reads the blob from the file again and checks its digest again. If the blob
changed, or the archive file now ends before the blob does, `unpack` refuses it and exits `1`.
[PR 905](https://github.com/schubydoo/scratchsmith/pull/905) added this check. 2.6.2 was not
affected, because a later change to the file did not reach its copy. This is a security exception
in COMPATIBILITY.md, with no deprecation cycle. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#an-archive-file-that-changes-while-unpack-runs).

## 2.6.2 (2026-12-16)

### Fixes

#### Without openat2, the `--sysroot` walk reads `.` and a trailing `/` as the kernel does ([#837](https://github.com/schubydoo/scratchsmith/pull/837))

Where openat2 is missing or blocked, scratchsmith walks a `--sysroot` path itself. Through
2.6.1, that walk dropped a `.` part and a trailing `/` in a link value, so a link such as
`lib -> libc.so.6/` opened the file. Now such a link fails, as it does with openat2.

#### `pack` warns when the binary is a link to a program of another name ([#833](https://github.com/schubydoo/scratchsmith/pull/833))

On Alpine, `/usr/bin/id` is a link to busybox, and the default entrypoint is the real path. So
the image runs busybox, which prints its help. If the path you name is a link to a file of
another name, `pack` now warns. The warning names the flags that run the program by that name.

### Security

#### `--deny`, `--require` and the libc checks judge the library that ships ([#831](https://github.com/schubydoo/scratchsmith/pull/831))

Through 2.6.1, these checks read each library again by its path after the dependency walk. A
link swapped in at that path made them judge another file than the one that `pack` copied. Now
they judge the bytes that the walk read, which are the bytes that ship. The glibc version check
judges the loader the same way. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-library-loader-or-included-file-swapped-while-pack-runs).

#### The soname check before `ldconfig` costs time linear in the library's size ([#832](https://github.com/schubydoo/scratchsmith/pull/832))

Before `ldconfig` runs, `pack` refuses a library whose soname has a `..` part. Through 2.6.1,
a crafted library with many soname entries into one long string made that check copy each
name in full. A 1 MiB file was able to cost about 16 GiB of memory. Now the check reads the
library in time linear in its size and copies only the name that it refuses.

#### Under `--sysroot`, a kept `--add-file` link is read inside the root ([#834](https://github.com/schubydoo/scratchsmith/pull/834))

Through 2.6.1, scratchsmith read a kept `--add-file` link (`--symlinks`) through the host.
When a directory in the root was a link to a place the root does not have, the image
carried a host link's value. A directory swapped for such a link during the pack did the same.
Now the link is read from its directory inside the root, and such a source fails the pack with
exit `1`.

### Performance

#### `--strip` runs `strip` once for all files ([#820](https://github.com/schubydoo/scratchsmith/pull/820))

Through 2.6.1, `--strip` started one `strip` process for each ELF file it stripped. Now one process
strips all of them, and a very long list is split over a few calls. If a call exits with an error,
`strip` runs again on each file, so the error still names the file. On a test host, `pack --strip` of
`ffmpeg`, with more than 200 libraries, went from about 840 ms to about 470 ms.

#### `diff` reads a file only when it needs to compare it ([#842](https://github.com/schubydoo/scratchsmith/pull/842))

Through 2.6.1, `diff` computed the SHA-256 of every file in both trees. Now, when both trees have
a file at the same size, `diff` compares its bytes and stops at the first difference. A file that
is in one tree only or that changed size is not read. On two 3 GB trees from the page cache,
`diff` went from about 3.4 s to about 0.6 s. The report does not change.

#### `index` fetches up to four sources at a time ([#841](https://github.com/schubydoo/scratchsmith/pull/841))

Through 2.6.1, `index` fetched each source image one after the other. Now it fetches up to four
at the same time. The index entries, the pushed digest and the first error still follow the
order of the sources. With six sources on ttl.sh, the median `index` run went from about 3.8 s
to about 2.0 s.

#### `--push` skips blobs that the registry already has ([#830](https://github.com/schubydoo/scratchsmith/pull/830))

Through 2.6.1, `--push` uploaded the layer and the config on every push. Now it asks the
registry first and uploads only a blob that the registry does not report. When the login can
also pull, a reproducible image pushed again to the same repository sends no layer bytes. In a
test, a repeated push of an `ffmpeg` image skipped a 97 MB layer upload.

#### `pack` reads each library once ([#831](https://github.com/schubydoo/scratchsmith/pull/831))

Through 2.6.1, `pack` read most libraries four times, and once more with `--deny` or
`--require`. Now the dependency walk reads each library once, and later checks use that read.
A test pack of `ffmpeg` (214 libraries) with `--deny` opened 219 library files in place of
1,064. Its stage step took 150 ms in place of 285 ms.

#### `--packages` asks `rpm` about several files at once ([#826](https://github.com/schubydoo/scratchsmith/pull/826))

On an rpm host, `--packages` now asks `rpm` about up to 8 files at the same time, not one at a
time. On rpm 4.11, which has no `rpmdb --exportdb`, the default `sbom` no longer asks `rpm` a
second time. On a Fedora 44 host, a report for 183 files went from about 1.8 s to about 0.25 s.
The packages, the SBOM and the image do not change.

#### A pack builds the image layer as a stream and uses less memory ([#815](https://github.com/schubydoo/scratchsmith/pull/815))

`pack` no longer holds the uncompressed layer and each whole file in memory. Only the
compressed layer stays in memory. For a pack with one 300 MB file that does not compress, peak
memory went down from about 598 MB to about 323 MB. The image bytes and digests do not change.

#### `unpack` finds each entry's parent directory with one system call ([#844](https://github.com/schubydoo/scratchsmith/pull/844))

Through 2.6.1, `unpack` opened the target directory again for each layer entry and then walked to
the entry's parent one directory at a time. Now it opens the target once per layer for its
entries, and opens a parent of existing directories with one `openat2` call. That call follows no
symlink, and any other case takes the old walk, so the refusals do not change. On a layer of
41,110 entries, `unpack` made about 66% fewer system calls and went from about 0.58 s to about
0.47 s.

#### `unpack` no longer holds the archive in memory ([#821](https://github.com/schubydoo/scratchsmith/pull/821))

Through 2.6.1, `unpack` held every blob of the archive in memory. Now it spools the blobs to one temporary file with no name, in the nearest existing directory at or above the target. That directory needs free disk space about the size of the archive, plus its largest decompressed layer. If you cannot write to it, `unpack` stops with a "making a spool file" error.

## 2.6.1 (2026-12-14)

### Fixes

#### SIGINT, SIGTERM, SIGHUP and SIGQUIT now reach a running hook or tool and its process group ([#811](https://github.com/schubydoo/scratchsmith/pull/811))

A SIGINT (Ctrl-C), SIGTERM, SIGHUP or SIGQUIT to scratchsmith now reaches a running hook, `go install` build, syft, grype or cosign check, and every process in its process group. They get 2 seconds to clean up before scratchsmith kills what is left. scratchsmith then ends by the same signal, so its exit status does not change. As PID 1 of a container (`docker run` without `--init`), once a tool or hook has started, it exits with 128 plus the signal number.

#### `doctor` no longer hangs on a tool that does not answer ([#807](https://github.com/schubydoo/scratchsmith/pull/807))

Each command that `doctor` runs (a version command, or `rpmdb --help`) now gets 5 seconds. A tool that does not answer in time is stopped, with every process in its group, and its row shows `warn` with the reason. Before, one stuck tool or wrapper on `PATH` held up the whole report with no output.

#### An identity token login works when the registry names Basic first ([#802](https://github.com/schubydoo/scratchsmith/pull/802))

A registry can offer more than one way to log in, such as Basic and Bearer. When the registry named Basic first, a login stored as a Docker identity token failed. Now scratchsmith finds the Bearer challenge in every header and runs the token exchange.

#### `--packages` no longer drops a package whose file path contains "diversion " ([#799](https://github.com/schubydoo/scratchsmith/pull/799))

A bundled file at a path such as `/opt/my diversion app/libfoo.so` lost its owning package. The package was missing from the report and the SBOM. Scratchsmith now skips only the real `dpkg` diversion lines, so the package is listed again.

#### A tool stopped at its time limit no longer leaves processes behind ([#805](https://github.com/schubydoo/scratchsmith/pull/805))

When syft, grype, `cosign verify` or `cosign verify-attestation` ran past its time limit, its helper processes kept running. Now the stop ends every process in the tool's process group, so a helper in that group no longer keeps the tool's last messages out of the error. When scratchsmith ends, every tool now ends too, `cosign sign` and `cosign attest` included.

#### `unpack` errors quote and bound the archive's entry names ([#806](https://github.com/schubydoo/scratchsmith/pull/806))

Six `unpack` refusals showed an entry name from the archive in full and without quotes. A hostile GNU long name of 1 MiB made one error line about 6 MiB long. A name was also able to fake scratchsmith's own words. Now these errors show the name in double quotes, cut at 8 KiB with a count of the bytes left out. The exit code does not change.

#### `unpack --platform` reads arch aliases as Docker does ([#801](https://github.com/schubydoo/scratchsmith/pull/801))

Some older archives spell the arch `x86_64`, and Docker reads that image as `linux/amd64`. `unpack --platform linux/amd64` found no image there. Now `unpack` reads the Docker aliases, such as `x86_64`, `aarch64` and `armhf` (`arm/v7`), in upper or lower case. An alias in the flag matches too, so `--platform linux/x86_64` finds an `amd64` image, but the flag still takes lower case.

#### `unpack --platform` finds a plain `arm` image and an image with no OS ([#810](https://github.com/schubydoo/scratchsmith/pull/810))

Docker reads an `arm` image with no variant as `arm/v7`, and an image with no OS as `linux`. In 2.6.0, `unpack --platform linux/arm/v7` missed a plain `arm` image, and every `--platform` missed an image with no OS. Now `unpack` reads them as Docker does, and an `amd64` image with no variant as `amd64/v1`. Variants match in any case, and for `arm` and `arm64`, `8` is the same as `v8`.

### Security

#### Refused: a registry password sent to an `http` address named next to Basic ([#802](https://github.com/schubydoo/scratchsmith/pull/802))

A registry can name Basic and Bearer on one header line. Before, scratchsmith missed the Bearer part, and the password went to its token address with no `https` check. Now that address is checked as any other. An `http` address there, or a redirect from it, fails `--push`, `index` or `verify` with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).

#### Under `--sysroot`, the resolver reads the loader and each library inside the root ([#809](https://github.com/schubydoo/scratchsmith/pull/809))

Through 2.6.0, the resolver found the loader and each library by a walk inside the root, then
opened them through the host. So a directory swapped for a link to a host directory after the
walk made it read a host file. Now that read keeps every link inside the root, through `openat2`
or, where it is blocked, the same walk in scratchsmith. The read of a binary under the root is
confined the same way.

#### Under `--sysroot`, the loader path is resolved once, inside the root ([#803](https://github.com/schubydoo/scratchsmith/pull/803))

With `--sysroot`, scratchsmith finds the program interpreter (`PT_INTERP`) inside the root.
Before, it then walked that path again by the host's rules for the read, the messages and the
staged path. Now it uses the one path that the in-root walk found for all of them.

#### Under `--sysroot`, the stager reads the NSS modules and its other copies inside the root ([#812](https://github.com/schubydoo/scratchsmith/pull/812))

Through 2.6.0, scratchsmith opened some files under `--sysroot` through the host: the NSS
modules, the locale files, each `--add-file` source, a library copied again past 256 held files,
and the root's os-release for `--packages`. A directory in the root swapped for a link to a host
directory during the pack made those opens read a host file. Now each of them stays inside the
root, as the resolver's reads do.

#### `unpack` refuses two images for one platform under two names ([#801](https://github.com/schubydoo/scratchsmith/pull/801))

An archive with an `amd64` image and an `x86_64` image showed `unpack --platform linux/amd64` one image, but Docker reads both as `linux/amd64`. Now `unpack` refuses such an archive, names the matching images, and exits `1`. This is a security exception in COMPATIBILITY.md, with no deprecation cycle. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.

#### `unpack` refuses two images that Docker reads as one platform ([#810](https://github.com/schubydoo/scratchsmith/pull/810))

`unpack` now exits `1` on an archive with two images that Docker reads as one platform, where 2.6.0 unpacked one of them silently. Examples are an `arm` image beside an `arm/v7` one, `amd64` beside `amd64/v1`, and no OS beside `linux`. The flag reads the same way, so `--platform linux/armhf/v6` now reads as `arm/v7` and `linux/armel/v7` as `arm/v6`, where 2.6.0 matched only an image labeled so. This is a security exception in COMPATIBILITY.md, with no deprecation cycle, and [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.

## 2.6.0 (2026-12-13)

### Features

#### Four command lines that worked in 2.5.0 now print a deprecation warning ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

Each of these still works and keeps its exit code, but prints a warning on standard error. 3.0 will refuse it or fail the pack:

- an empty uid, or a uid of only whitespace, in `--user` or the `user` key
- `index --sign` with a source named by a tag
- a `--smoke` run that exits 125, or that follows a library-version warning
- `--upx` with `--sbom` or `--scan`, or with `--scan-fail-on` for a program that is not Go

The Deprecated section below says what to do for each. Also, `--user` now warns that the image runs as root for any spelling of uid 0, such as `00`.

### Fixes

#### `install.sh` and the GitHub Action find the latest release without the GitHub API ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

Both used to ask the GitHub REST API for the latest release. On a busy runner or a shared network, that API's hourly limit sometimes failed the install. They now follow the github.com redirect to the latest tag, and the action no longer sends its `GITHUB_TOKEN` anywhere. You need to change nothing.

### Security

#### The docs say what a `pack go --cgo` build can read ([#728](https://github.com/schubydoo/scratchsmith/pull/728))

The C code that a `--cgo` build compiles can copy any file you can read into the image. scratchsmith does not confine that build. Use `--cgo` only for a module that you trust to run as yourself, or pack in an account that holds no secrets. See [Build with cgo](https://schubydoo.github.io/scratchsmith/usage/#build-with-cgo).

#### In GitHub Actions, scratchsmith's output can no longer run workflow commands ([#753](https://github.com/schubydoo/scratchsmith/pull/753))

Workflow commands are output lines, such as `::error::`, that make the GitHub runner act. When `GITHUB_ACTIONS` is `true`, scratchsmith now disarms them in its own output and in hook output. So a name from a packed binary cannot send one. A hook's `::add-mask::` line still works, but other commands from a hook, such as `::group::`, stop working. If you start scratchsmith with `docker run` in a job, pass `-e GITHUB_ACTIONS`. See [In CI](https://schubydoo.github.io/scratchsmith/usage/#in-ci).

On every host, the first line of the `graph` text output now starts with `binary: `, so a name from the binary cannot start that line. If a script reads `graph` text output, read `graph --format json` instead, which is unchanged.

#### `--deny` and `--require` match every name a library has in the image ([#741](https://github.com/schubydoo/scratchsmith/pull/741))

Before, a denied library still shipped when the binary named it by a path or by another link, or when `--add-binary` added it. Such a pack now fails with exit `1`, and a `--require` of an added library is now met. Only a pack that shipped a library on your own `--deny` list fails. See [Gate on libraries](https://schubydoo.github.io/scratchsmith/usage/#gate-on-libraries).

#### Names and tool messages are escaped in errors and warnings ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

Errors and warnings now escape file names, tool messages and registry answers. So none of them can forge a line of output or rewrite the terminal. A quote, apostrophe or backslash in a path now shows with a backslash, also in the `warnings` list of `--format json`. An error that quotes a tool, such as cosign, syft or a `--smoke` run, now shows only its last lines, each indented with `  | `. If a script matches a path or a tool message in an error or warning, match the new form.

#### The GHCR image check now names the exact release tag ([#747](https://github.com/schubydoo/scratchsmith/pull/747))

The `cosign verify` command in the docs used to accept a signature made at any tag. It now names the tag of the version you check, such as `v2.6.0`. If you saved the old command, copy the new one from [Verifying releases](https://schubydoo.github.io/scratchsmith/verifying/). The `:toolbox` tag now moves only for a full release, never for a pre-release.

#### `lint --fail-on no-nx` reads every `PT_GNU_STACK` entry ([#759](https://github.com/schubydoo/scratchsmith/pull/759))

A binary's `PT_GNU_STACK` entry says whether its stack can run code (NX). `lint` read only the first such entry, but the kernel uses the last. A binary whose later entry makes the stack executable now reports `nx: false` and fails `--fail-on no-nx` with exit `1`. Linkers write one entry, so normal binaries are not affected.

#### `pack` keeps its temporary files private to your user ([#717](https://github.com/schubydoo/scratchsmith/pull/717))

Other local users often had read access to the temporary directories of `pack`. They are now readable only by you (mode 0700), whatever your default file permissions. The archive that `pack` hands to the container engine is readable only by you, too. `--tmp` now sets the image's `/tmp` mode without following a link swapped in at that path.

#### Refused: crafted or swapped libraries in `pack` ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

`pack` now fails with exit `1` on files that no normal build makes:

- an ELF whose library names or search paths are longer, or more numerous, than any loader accepts
- a library whose soname has a `..` part, which made `ldconfig` write a link elsewhere in the image, or on the host with an older `ldconfig`
- an NSS module (a glibc lookup plugin) that is not a library for libc's machine, such as a link to a host file
- a library, the loader or an `--include` file that someone replaced at its path while `pack` ran

`graph` refuses the oversized ELF too, and `lint` stops reading its names at the same limit. If an NSS module is refused, leave it out with `--nss`, such as `--nss files`. If a soname is refused, rebuild the library with a plain soname. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).

#### Refused: sending a registry password over plain `http` ([#726](https://github.com/schubydoo/scratchsmith/pull/726))

Registries such as Docker Hub and GHCR trade your password for a token at an address they name. `--push`, `index` and `verify` now send it only to an `https` address, and never across a redirect. A registry on this machine (`localhost`) can still use `http`. Otherwise the command fails with exit `1` and names the address. If your own registry fails this way, set its token service to an `https` address.

#### Refused: a `--smoke` run in which the program never started ([#759](https://github.com/schubydoo/scratchsmith/pull/759))

`--smoke` used to pass a run in which glibc's loader refused a library version, such as `version 'GLIBC_2.38' not found`. The loader is the part of glibc that starts a program, so the program never ran. That run now fails the pack with exit `1` and quotes the loader's message. If you hit this, pack on a host whose glibc is at least the version named.

#### `--sysroot` no longer reaches host files through links in the root ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

Under `--sysroot`, every link in the root is now followed inside the root, as a chroot follows it. These cases now fail with exit `1`:

- a link at the binary, or at an `--add-binary` or `--add-file` source, whose target is not in the root (`graph` fails too)
- a relative `PT_INTERP`, the loader path written in the binary
- a package database that links out of the root, or that scratchsmith cannot list, with `sbom` or `image` in `--packages` (other `--packages` values warn)

If the database is refused, replace the link with the file it names, or make the directory readable. Otherwise, pack with `--packages none`. Also, a `$ORIGIN` in a file at the top of the root now names the root itself, not the directory beside it. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).

#### Refused: crafted archives in `unpack` ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

Before, a crafted archive made `unpack` show other files than the ones Docker or containerd run. `unpack` now refuses such an archive with exit `1`:

- metadata that image tools read as another image, such as a second `index.json` or a `manifest.json` that disagrees
- tar entries that runtimes read another way, such as a PAX field (an extra entry field) that is given twice or empty, or unusual modes
- whiteouts (deletion markers) or entries that runtimes place another way, such as a path beneath a lower layer's symlink
- archives past fixed limits, such as more than 500 layers

Archives that Docker, BuildKit, skopeo or `pack --oci-archive` write are not refused.

A hard link now takes its mode as Docker sets it. In the `unpack` report, `stripped_setid` (the files whose setuid bit was removed) now lists every name of such a file. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).

#### Refused: `--upx` with `--scan-fail-on` for a Go program ([#750](https://github.com/schubydoo/scratchsmith/pull/750))

A Go program stores its module list inside the binary, and UPX compression hides that list from grype. So a `--scan-fail-on` gate on such a pack never checked those modules. `pack` and `pack go` now refuse the pair for a Go program, with exit `2`. If you hit this, drop `--upx`, or run the gate on a pack without it.

### Performance

#### `--packages report` reads less from dpkg ([#759](https://github.com/schubydoo/scratchsmith/pull/759))

When the pack writes no package records, as with `--packages report`, scratchsmith no longer reads each package's full dpkg record. It asks dpkg only which package owns each file, and its version.

### Deprecated

#### A source named by a tag in `index --sign` ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

`index --sign` now warns for each source named by a tag, such as `ghcr.io/owner/app:1.0-amd64`. A tag can move after your push, so the signed index can name an image you did not push. Name each source by its digest instead, such as the `signed` value that `pack --push --sign --format json` reports. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).

#### A `--smoke` run that exits 125, or follows a library-version warning ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

`--smoke` still passes these two runs, but now prints a deprecation warning, and 3.0 will fail the pack:

- The run exits with code 125. If Docker, podman or nerdctl cannot run the image, they exit with this code.
- The pack warned that a file in the image needs a library version that the image does not have.

If you see either warning, fix the image or the engine before you move to 3.0. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).

#### `--upx` with `--sbom` or `--scan` ([#750](https://github.com/schubydoo/scratchsmith/pull/750))

`--upx` (or `upx = true`) with `--sbom`, `--scan` or `--scan-fail-on` now prints a deprecation warning. syft and grype read the compressed program, so they can miss what it was built from. For a Go program with `--scan-fail-on`, the pack is now refused instead (see Security). If you need an SBOM or a scan, pack without `--upx`.

#### An empty or blank uid in `--user` or the `user` key ([#786](https://github.com/schubydoo/scratchsmith/pull/786))

An empty uid now prints a deprecation warning, for example `--user ""` or `--user :1000`. A uid of only whitespace, such as `--user " "`, also prints it. The container runtime runs an empty uid as root, so it also gets the root warning. If you use one of these, write a uid such as `65532`, or leave `user` out for the non-root default. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#deprecated-input-shapes).

## 2.5.0 (2026-12-09)

### Features

#### Run your own commands before and after a pack with `[hooks]` ([#690](https://github.com/schubydoo/scratchsmith/pull/690))

A `[hooks]` table in `scratchsmith.toml` runs your own commands around `pack`, each an argv list run with no shell: `pre-pack` before the pack reads the binary, such as a build, and `post-pack` after the image is delivered, such as a notice. A hook gets `SCRATCHSMITH_BINARY`, the absolute path of the binary to pack, and a post-pack hook also gets `SCRATCHSMITH_REPORT`, a file with the pack report as JSON; hook output goes to standard error, and `timeout-secs` limits each command (600 seconds by default). `--no-hooks` skips the hooks for one pack and `enabled = false` turns them off in the file or a profile, and in this release a `[hooks]` table that lists a command exits `2` with `pack go`, `[fetch]` or `--watch`. A config file with hooks runs its commands on this host, so pass `--config` only for a file you trust.

#### `pack go` builds a Go program from its module and packs it ([#686](https://github.com/schubydoo/scratchsmith/pull/686))

`scratchsmith pack go <package>@<version>`, or a `[fetch]` table in `scratchsmith.toml`, builds the program with the host's `go install` and packs it like any other binary, at `/usr/local/bin/<name>`; the version must be exact, a semver tag or a Go pseudo-version, and anything else exits `2`. The build runs with cgo off, for Linux on the host's architecture, with `GOFLAGS=-trimpath -mod=readonly` and `GOTOOLCHAIN=local`; a `GOOS`, `GOARCH` or `GOFLAGS` of yours, or a `GOTOOLCHAIN` or `CGO_ENABLED=1` in your environment, is ignored with a warning, and a module the Go checksum database did not check gets a warning too. The image gets `org.opencontainers.image.source` and `org.opencontainers.image.version` labels unless you set them, the SBOM names the module and version, and the JSON report has a new `source` object and a `timings.fetch_ms` field (`null` for a file), which `timings.total_ms` now includes. `doctor` now checks for `go`, `pack go` alone still packs a file named `go`, and `--watch` and the GitHub Action do not build from a source.

#### `pack go --cgo` builds a Go program with cgo on ([#688](https://github.com/schubydoo/scratchsmith/pull/688))

`--cgo`, or `cgo = true` in the `[fetch]` table, builds the program with `CGO_ENABLED=1`, so a Go program that uses the libc's DNS resolver (and NSS on glibc), user lookups or other C code packs as a dynamic program linked against the host's libc, with its loader and libraries: on a glibc host a glibc binary with its NSS modules, and on an x86_64 musl host, such as Alpine, a musl binary. It needs the C compiler Go uses (`gcc` unless `CC` names another), and `doctor` now checks for `gcc`. `--cgo` with a file path, or with `--sysroot`, exits `2`, and when the C compiler targets musl on a host other than x86_64, such as arm64 Alpine, it is refused before the build with exit `1`, because scratchsmith packs musl on x86_64 only. Without `--cgo`, a `CGO_ENABLED=1` in your environment is still ignored with a warning; with it, `CGO_ENABLED=0` is.

### Fixes

#### `--scan` with `--sbom` no longer counts Go vulnerabilities in code the program does not link ([#705](https://github.com/schubydoo/scratchsmith/pull/705))

`--scan` with `--sbom` used to scan the SBOM, which cannot carry the functions a Go program links, so grype counted every known vulnerability in the Go version and modules, most of them in code the program does not link. `--scan` now scans the packed files with or without `--sbom`, as it already did without it, so both count the same and the SBOM is still written. With `--sbom`, a `--scan-fail-on` pack that failed only on vulnerabilities in code the program does not link may now pass. Scanning the saved SBOM later with `grype sbom:` still counts those.

#### A static binary packs on Alpine ([#702](https://github.com/schubydoo/scratchsmith/pull/702))

`pack` no longer builds an `ld.so.cache` for a static binary, which has no loader to read one, so it no longer runs `ldconfig` for it. On Alpine, where `ldconfig` is a stub that exits 1, a static binary, including a default `pack go` program, failed with `ldconfig failed:` and an empty reason; it now packs. A static image no longer carries `/etc/ld.so.conf` or `/etc/ld.so.cache`, and a dynamic glibc binary still gets both. The exception is a static binary packed with an `--add-binary` library that brings libraries of its own: that image still gets both files, so that pack still needs `ldconfig`.

## 2.4.0 (2026-12-04)

### Features

#### The GitHub Action gains a `sysroot` input ([#667](https://github.com/schubydoo/scratchsmith/pull/667))

The Action's new `sysroot` input passes `--sysroot`, so a CI job can pack against a pinned root, or pack an arm64 binary on an amd64 runner from an arm64 root such as `/usr/aarch64-linux-gnu`. Before, `--sysroot` went through the `args` input, which splits on whitespace, so a root path with a space could not work. Needs scratchsmith v2.4.0 or later.

#### `pack --sysroot` and `graph --sysroot` read the libraries under a root directory ([#663](https://github.com/schubydoo/scratchsmith/pull/663))

`--sysroot DIR`, or the `sysroot` key in `scratchsmith.toml`, reads the libraries, the loader and the NSS modules under `DIR` instead of the host's `/`, for example a glibc root kept pinned for your builds. Every link value is read inside `DIR`, so an absolute link there cannot reach a host file. A file read under `DIR` sits in the image at its path without the prefix. The `pack` and `graph` JSON reports have a new `sysroot` field, `/` when the flag is not set. `--packages` reads the dpkg or rpm database under `DIR`. An x86_64 or aarch64 binary packs on a host of the other architecture from a root of its own: scratchsmith writes the loader cache in the target's format, `--strip` uses the target's binutils strip or `llvm-strip`, `--init` takes the root's `tini`, and `--smoke` runs the image with `--platform linux/<arch>`, failing with exit code 1 and the platform named when the host has no emulator registered for it. With `pack`, a musl binary, or a dynamic binary of another architecture than the host's that is neither x86_64 nor aarch64, is refused with `--sysroot` and exit code 2. `--ca-certs`, `--tz` and `--locale` take their files from the root, and fall back to the host's with a warning.

#### `unpack --platform` picks one image of a multi-arch archive ([#661](https://github.com/schubydoo/scratchsmith/pull/661))

`scratchsmith unpack --platform linux/arm64 app.oci.tar ./rootfs` unpacks the image for that platform from an archive of several, such as a multi-arch image index. The platform is `os/arch` or `os/arch/variant`, read from the index or from each image's config, one nested index deep. With no match, `unpack` names the platforms the archive holds. Without the flag, `unpack` still applies the first image, with a warning, and a nested index now points to `--platform`.

### Fixes

#### `pack` notes a library's `glibc-hwcaps` copies ([#658](https://github.com/schubydoo/scratchsmith/pull/658))

glibc 2.33 and later load a copy from a `glibc-hwcaps/<level>` subdirectory, such as `glibc-hwcaps/x86-64-v3`, on a CPU that supports that level. Scratchsmith still stages the baseline copy, so the image runs on every CPU of its arch, and `pack` now says so in a note on stderr when such a copy exists. A library found only as such a copy stays missing, with a hint that says to put a baseline build on the search path.

#### The image architecture comes from the packed binary ([#662](https://github.com/schubydoo/scratchsmith/pull/662))

The image config's `architecture` is now taken from the packed ELF when it is x86_64 (`amd64`) or aarch64 (`arm64`), not from the host. Every image that packed before keeps its architecture, except one case: a static binary of the other of those two arches, such as a static aarch64 binary packed on an amd64 host, was stamped with the host's architecture and is now stamped with its own. Any other machine keeps the host's architecture, as before.

#### An `--add-binary` library in a musl image resolves by musl's rules ([#660](https://github.com/schubydoo/scratchsmith/pull/660))

A shared library added with `--add-binary` to a musl image used to have its own libraries resolved by glibc's search rules, with a note saying so. They now resolve as musl finds them when the packed program `dlopen`s the library: the library's search path, then the program's, then musl's system path, and a name the program already loaded needs no search. The note is gone.

#### `docker load` of an `--oci-archive` keeps the image name ([#669](https://github.com/schubydoo/scratchsmith/pull/669))

On Docker's containerd image store, an image loaded from an `--oci-archive` had no name, so `docker run scratchsmith/app:packed` failed. The archive now also carries the name in Docker's own form, `docker.io/scratchsmith/app:packed`, and names the image's platform. skopeo reads the archive as before. `podman load` now names the image `docker.io/...` instead of `localhost/...`, and the short name still runs.

## 2.3.0 (2026-11-28)

### Features

#### The GitHub Action gains `tmp` and `add-binary` inputs ([#614](https://github.com/schubydoo/scratchsmith/pull/614))

The Action passed `--tmp` and `--add-binary` only through its `args` input, which splits on whitespace, so an `--add-binary` path with a space could not work. The new `tmp` input adds the writable `/tmp`, and the new `add-binary` input takes one `SRC[:DST]` program per line, the same shape as `add-file`. Both need scratchsmith v2.1.0 or later.

#### `pack` and `graph` now support dynamic musl binaries ([#608](https://github.com/schubydoo/scratchsmith/pull/608))

`pack` used to refuse a dynamic musl program, such as one built on Alpine or with `musl-gcc`. It now resolves by musl's own loader rules and packs into a `FROM scratch` image that runs with no NSS and no `ld.so.cache`, on x86_64. `--nss` and `--locale` exit `2` for a musl binary, because musl has no NSS and reads no glibc locales. The `pack`, `graph` and `lint` JSON reports gain a `libc` field (`"glibc"`, `"musl"` or null), and `lint` gains `fortify_detectable`: musl's fortify-headers leave no symbol, so `lint --fail-on no-fortify` fails every musl binary and warns that the gate cannot be checked. One image holds one libc: `--add-binary` fails the pack for a program, or a shared library, that uses the other libc. An added shared library's own dependencies are still found by glibc's search rules, in a musl image too, and `pack` prints a note when that happens. Check such an image by running something that loads the library, because `--smoke` only starts the entrypoint.

#### New `verify` subcommand checks the signature that `--sign` made ([#615](https://github.com/schubydoo/scratchsmith/pull/615))

`scratchsmith verify <IMAGE>` checks an image's keyless cosign signature against the signer you expect, with cosign's own `--certificate-identity` or `--certificate-identity-regexp` and `--certificate-oidc-issuer`. `--sbom` also checks the SBOM attestation, of the type `--sbom-format` names. A tag is read once and cosign checks the digest it pointed to, which the report prints. An index that `index --sign` signed is checked by its own signature, and `--sbom` is refused for it. A pattern must start with `^`, since cosign matches it anywhere in the identity. It exits `0` when the checks pass, `1` when one fails, and `2` for a refused command line, and `--format json` prints the result for a CI gate. It needs cosign.

### Fixes

#### `--ca-certs` links `/etc/ssl/cert.pem` to the CA bundle ([#617](https://github.com/schubydoo/scratchsmith/pull/617))

`--ca-certs` now also stages `/etc/ssl/cert.pem` as a relative link to the bundle at `/etc/ssl/certs/ca-certificates.crt`, as Alpine does. Alpine's OpenSSL and curl read that path, so a packed musl program finds the bundle without being told where it is. Every `--ca-certs` image gains the link, glibc images included. A file that `--add-file` puts at `/etc/ssl/cert.pem` is kept, and no link is made.

#### `install.sh` accepts `VERSION` with or without the leading `v` ([#604](https://github.com/schubydoo/scratchsmith/pull/604))

`VERSION=2.2.0` used to look for a release tag named `2.2.0`, which does not exist, so the download failed. The installer now adds the `v` when it is missing, so `VERSION=2.2.0` and `VERSION=v2.2.0` install the same release, as the GitHub Action's `version` input already did.

## 2.2.0 (2026-11-26)

### Features

#### Release binaries are reproducible ([#596](https://github.com/schubydoo/scratchsmith/pull/596))

Each release binary can now be rebuilt from its tag, byte for byte. A CI job rebuilds both binaries for every release and compares them with the published ones, and `REPRODUCE.md` shows how to run the same check yourself. The release build now uses a pinned Rust toolchain and `--locked`, and it remaps the build machine's Cargo home out of the binary.

#### Release provenance is SLSA Build Level 3 ([#597](https://github.com/schubydoo/scratchsmith/pull/597))

The release binaries are now built and attested inside a reusable workflow, `release-binaries.yml`, so their SLSA provenance meets Build Level 3. `gh attestation verify` takes `--signer-workflow schubydoo/scratchsmith/.github/workflows/release-binaries.yml` to check that the provenance came from that workflow. `docs/verifying.md` has the full command.

### Fixes

#### `--sign` and `--push-untagged` take a `push` target from the config ([#600](https://github.com/schubydoo/scratchsmith/pull/600))

With `push` set in `scratchsmith.toml`, `pack --sign` and `pack --push-untagged` failed with exit 2 and asked for `--push`, though the config's `push` is the push target. They now use it, as the docs say. With no push target anywhere, both flags still fail with exit 2, and the message now says to drop the flag.

#### The docs show how to verify an image that `pack --sign` signed ([#594](https://github.com/schubydoo/scratchsmith/pull/594))

`docs/verifying.md` now has a `cosign verify` and `cosign verify-attestation` recipe for images that `pack --push --sign` signs and `--sbom --sign` attests. It names the identity and issuer to pass for a GitHub Actions signer and for a terminal signer, the `--type` for each SBOM format, and how to read the attested SBOM.

## 2.1.0 (2026-11-26)

### Features

#### `pack --add-binary` adds a program with its shared libraries ([#583](https://github.com/schubydoo/scratchsmith/pull/583))

`--add-file` copies an ELF program as a plain file, so a program added that way, such as a shell, failed in the image until each of its libraries was named with `--include`. The new `--add-binary SRC[:DST]` flag, or `add-binary` in `scratchsmith.toml`, copies the program and resolves its libraries with the same `ld.so` rules as the packed binary. A library both need is staged once, and `ld.so.cache`, the library policy, the SBOM and `--packages` cover the added libraries. The program is always copied as a file, whatever `--symlinks` says. An added ELF built for another architecture or loader fails the pack with a clear error, and so does one that finds its libraries through `$ORIGIN` but is given a `DST` outside its real directory.

#### `diff` warns when an argument is not a directory ([#575](https://github.com/schubydoo/scratchsmith/pull/575))

`diff` read a file argument, such as an OCI archive, as an empty tree, so two different files compared as no change and `--exit-code` passed. It now prints a deprecation warning on standard error for each such argument, and the exit code is unchanged. 3.0 refuses it. To compare two archives, `unpack` each one into a directory and compare those.

#### `diff` compares file modes and empty directories ([#574](https://github.com/schubydoo/scratchsmith/pull/574))

`diff` now reports a regular file or directory whose permission bits differ between the two trees, such as a lost exec bit or a world-writable directory, and an empty directory that is in only one tree. Before, it compared contents and symlink targets only, so `diff --exit-code` passed both. The JSON output gains three fields, `mode_changed`, `dirs_added` and `dirs_removed`. Existing fields are unchanged. A `pack --no-build --output` tree keeps the host's modes, which the image layer rewrites, so a drift gate that diffs two staged trees from builders with different umasks now fails on modes the images do not carry. Stage both builds on one builder, or `unpack` both images and diff those.

#### `pack` warns when the binary needs a newer glibc than the host's ([#580](https://github.com/schubydoo/scratchsmith/pull/580))

A binary built against a newer glibc than the build host's used to pack without a word, and then fail to start with `version 'GLIBC_2.38' not found`. `pack` now reads the `GLIBC_` symbol versions that the binary and each staged library need, and prints a warning on standard error for each object that needs a version the staged glibc does not define. The warning names the object, the version it needs and the newest version the staged libc defines. A version needed from an object that defines no versions is not checked, since `ld.so` accepts any version from it. The pack still succeeds, with the same exit code.

#### `lint --format json` prints the hardening report as JSON ([#585](https://github.com/schubydoo/scratchsmith/pull/585))

`lint` takes `--format json`, like `graph` and `diff`. It prints one object with the binary's path, its `hardening` checks (`relro` as `"full"`, `"partial"` or `"none"`), the `--fail-on` gates asked for, and the `violations` among them, in the `--fail-on` spelling. A failing gate still prints the whole report, then exits `1` as before. The text output is unchanged.

#### A digest in `--push` no longer crashes, and is deprecated ([#572](https://github.com/schubydoo/scratchsmith/pull/572))

`pack --push` with a reference that names a digest, such as `ghcr.io/owner/app@sha256:…`, crashed when the registry answered the manifest upload with no `Location` header, as AWS ECR does. The push now completes. A digest in the `--push` reference is deprecated: it prints one warning line on standard error, the exit code is unchanged, and 3.0 will refuse it. Push to a tag instead.

#### `pack --push-untagged` pushes an image by digest without touching an image tag ([#584](https://github.com/schubydoo/scratchsmith/pull/584))

`pack --push` with a reference that names no tag pushes to `latest`, and that is unchanged. The new `--push-untagged` flag, or `push-untagged = true` in `scratchsmith.toml`, pushes the manifest under its own digest and creates or moves no image tag. The `--push` reference then names only the repository. The report, and the `pushed` field of `--format json`, give the pushed `registry/repo@sha256:...` reference, and `--sign` signs that digest. cosign still stores the signature, and the SBOM attestation, under its own `sha256-<hex>` tags. A tag or a digest in the reference is a usage error.

#### `pack --tmp` adds a writable `/tmp` to the image ([#582](https://github.com/schubydoo/scratchsmith/pull/582))

A scratch image has no `/tmp`, and many programs exit at startup without one. The new `--tmp` flag, or `tmp = true` in `scratchsmith.toml`, stages an empty `/tmp` directory, mode `1777` and owned by uid 0, so the image's default non-root user can write there without a `--tmpfs` mount. It works for every sink and for `--no-build`, and the layer stays reproducible.

#### `--verbose` prints each resolution and staging decision ([#569](https://github.com/schubydoo/scratchsmith/pull/569))

A new global `--verbose` flag makes `pack` and `graph` print one `verbose: ` line on standard error for each decision: the directories each object searches, the file each `DT_NEEDED` name resolves to, and, for `pack`, the binary, interpreter, libraries and name-service files it stages, each link it makes, and the directories in the image's `/etc/ld.so.cache`. Without the flag, the output is unchanged.

### Fixes

#### `$LIB` in a search path now matches the host glibc ([#573](https://github.com/schubydoo/scratchsmith/pull/573))

An RPATH or RUNPATH entry that holds `$LIB`, such as `$ORIGIN/../$LIB`, now expands to the directory the host glibc uses for it: `lib/x86_64-linux-gnu` on Debian and Ubuntu, `lib64` on Fedora, `lib` on Arch. Before, it always expanded to `lib64` (`lib` for a 32-bit binary), so on Debian or Ubuntu `pack` and `graph` reported a library as missing that the program loads on the host, or staged a different copy from the one the loader uses. `lib64` (or `lib`) is still searched after the glibc value, so a library found there before still resolves. The one exception is a search path whose directory name holds a `:`, which is now tried whole with the glibc value only. `pack` prints a note on standard error for a library found only through `lib64` (or `lib`), because the image's loader does not search that directory and finds the library only through the image's `ld.so.cache`.

#### `unpack` extracts an entry whose path is longer than 4096 bytes ([#581](https://github.com/schubydoo/scratchsmith/pull/581))

`unpack` wrote each entry by its full path on the host, so an entry whose path under the target directory was longer than the host's limit (`PATH_MAX`, 4096 bytes on Linux) failed with `File name too long`. It now writes each entry relative to the directory that holds it, which it reaches through `/proc`, so a deep tree unpacks.

### Deprecated

#### A `diff` argument that is not a directory ([#575](https://github.com/schubydoo/scratchsmith/pull/575))

3.0 refuses a `diff` argument that is not a directory, such as `diff a.tar b.tar`. Pass two rootfs directories, or `unpack` each archive first. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the detail.

#### A digest in the `--push` reference ([#575](https://github.com/schubydoo/scratchsmith/pull/575))

3.0 refuses a digest in the `--push` reference or the `push` key, such as `ghcr.io/owner/app@sha256:…`. Push to a tag instead. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the detail.

## 2.0.3 (2026-11-26)

### Fixes

#### A Docker Hub login kept in a credential helper is found ([#561](https://github.com/schubydoo/scratchsmith/pull/561))

`--push` and `index` asked a `credsStore` or `credHelpers` helper for `docker.io`, but `docker login` stores the Docker Hub login under `https://index.docker.io/v1/`. The pass, secretservice, osxkeychain and wincred helpers match that key exactly, so they answered "not found", and the push went out anonymous. A Docker Hub reference now asks for `https://index.docker.io/v1/` first, then `docker.io`, so a login kept under either key is found.

### Security

#### The identity-token exchange sends the token only over https ([#563](https://github.com/schubydoo/scratchsmith/pull/563))

With an identity token in the Docker config, `--push` and `index` posted the refresh token to whatever realm the registry named, plain `http` included, and followed a redirect from it with the token in the body. The realm must now be `https`. The one exception is a loopback realm for a local registry. A redirect from the token endpoint is refused, not followed. A failed exchange used to print the token host's whole answer as it was. It now shows at most 1 KiB of it, with control characters escaped. A token response is read up to 1 MiB.

#### unpack refuses a layer with a `..` entry before its whiteouts run ([#567](https://github.com/schubydoo/scratchsmith/pull/567))

A layer entry with a `..` part, such as `etc/../../x`, or a hard link whose target climbs above the image root, such as `../x`, was refused, but only after that layer's whiteouts had already deleted files from the unpacked tree. `unpack` now checks those names in every entry of a layer before it applies any whiteout, so a layer refused for one of them leaves the tree as the layers below it made it. It still exits `1`.

#### unpack honors a whiteout whose path has a `..` part ([#564](https://github.com/schubydoo/scratchsmith/pull/564))

A whiteout marker such as `etc/../etc/.wh.keep` was skipped, so `etc/keep` stayed in the unpacked tree, while Docker deletes it. `unpack` now cleans the marker's path as Docker does and deletes what it names. A rooted `..` stops at `/`, so `/../etc/.wh.keep` deletes `etc/keep` too. A relative marker whose `..` climbs above the root, such as `../.wh.x`, is refused, as Docker refuses it: the layer is not applied, and `unpack` exits `1`.

#### `unpack` refuses an OCI archive with two `index.json` files ([#565](https://github.com/schubydoo/scratchsmith/pull/565))

An OCI archive that held two `index.json` entries (or `index.json` and `./index.json`) was unpacked from the last one, with no warning. Two tools reading the same archive could then show two different images. `unpack` now refuses the archive, names the second entry, and exits `1`.

## 2.0.2 (2026-11-25)

### Fixes

#### The image's ld.so.cache lists the NSS modules ([#538](https://github.com/schubydoo/scratchsmith/pull/538))

`pack` built the image's `ld.so.cache` before it staged the NSS modules, so the cache did not list them. glibc loads those modules by name, so a glibc that the binary reaches only through its RUNPATH could not find them in the image. The cache is now built after every library and NSS module is staged.

#### `--sign` shows cosign's keyless login prompt ([#554](https://github.com/schubydoo/scratchsmith/pull/554))

`pack --push --sign` and `index --sign` ran cosign with standard input closed and standard error captured. Outside CI, keyless signing prints a login URL on standard error and can read a code from standard input, so the prompt never showed and the run waited or failed. cosign now signs and attests with the terminal's standard input and standard error. Its standard output stays captured, so `--format json` is unchanged.

#### The loader is staged once on merged-/usr hosts ([#558](https://github.com/schubydoo/scratchsmith/pull/558))

On a merged-/usr host such as Debian or Ubuntu, the image held two copies of the dynamic loader: one at its `PT_INTERP` path (`/lib64/ld-linux-x86-64.so.2`) and one at its real path (`/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`). The second path is now a relative symlink to the first, which leaves one copy of the loader (about 230 KiB unpacked) out of the image. The payload report lists the loader once.

#### A library that two objects need now resolves like ld.so ([#530](https://github.com/schubydoo/scratchsmith/pull/530))

`pack` and `graph` failed with "unresolved dependencies" when a library was needed by the program and by another library, and only the program had a RUNPATH for it. The resolver now uses a library that is already loaded under that name, as the loader does. With a custom `PT_INTERP`, libc's dependency on the loader now resolves to that loader, so the image no longer gets a second, host copy of it.

#### $ORIGIN of a library found through a symlink names the symlink's directory ([#536](https://github.com/schubydoo/scratchsmith/pull/536))

When a search found a library through a symlink, the resolver expanded that library's `$ORIGIN` from the symlink's target, so `pack` and `graph` could report a dependency missing that the loader finds. It now expands `$ORIGIN` to the directory that holds the symlink, as `ld.so` does. The image still ships the real file, once.

#### `--push` and `index` stop waiting on a registry that never accepts the connection ([#556](https://github.com/schubydoo/scratchsmith/pull/556))

The registry clients had no connect timeout, so a registry or token host that never answered blocked `pack --push` and `index` with no output. A connect now fails after 30 seconds with an error that names the endpoint. The identity-token exchange also fails when the token host goes quiet for 60 seconds. The registry client gets no read timeout, so a slow upload of a large layer is not cut off, and a registry that accepts the connection and then sends nothing still keeps the command waiting.

#### The root-user warning is a report warning ([#544](https://github.com/schubydoo/scratchsmith/pull/544))

The warning for a root `--user` (`0`, `0:0` or `root`) was printed to stderr only, so a gate on the JSON report's `warnings` array missed it. It is now one of the report's warnings, and the text report still prints it.

#### --sign checks cosign before the push ([#535](https://github.com/schubydoo/scratchsmith/pull/535))

`pack --push --sign` and `index --sign` now check that cosign runs before they push anything, so a missing cosign no longer leaves a public image that is not signed. When the registry's answer names no digest, `--sign` now signs the digest of the manifest that scratchsmith sent, where it used to refuse. A digest that the registry names and that differs is still refused. If signing fails after the push, the error now says that the image was pushed but is not signed. If only the SBOM attestation fails, it says the image was signed but not attested.

#### The resolver skips a library of another ELF class or machine ([#551](https://github.com/schubydoo/scratchsmith/pull/551))

With RPATH `lib:lib64` and 32-bit copies in `lib`, the resolver staged the 32-bit library, and the image exited 127 while the pack exited 0. Like `ld.so`, it now skips a file of another class or machine than the binary and keeps searching. When every copy is of another arch, or the binary names the file by path, the file still stages as before, and a warning on stderr names it and says the image cannot load it. The exit code does not change.

#### --smoke reports only real loader failures, and ends at its limit ([#537](https://github.com/schubydoo/scratchsmith/pull/537))

`--smoke` failed the pack for any app whose error output held "no such file or directory", such as an app that could not find its own config file. It now counts that phrase only on the runtime's own line for an entrypoint it could not exec. A long-running entrypoint that ignores SIGTERM, such as a server running as PID 1, could also keep the smoke run waiting for good. The run now removes its container at the limit, so it ends and leaves no container behind.

#### --strip and the size report cover the NSS modules ([#541](https://github.com/schubydoo/scratchsmith/pull/541))

`--strip` left the staged NSS modules unstripped, and the size report did not list them, though they ship in the image. Both now include them. The size report totals grow by the size of the modules. With `--strip`, the image gets smaller, and so does the total that `--max-size` checks.

#### syft, grype and cosign get non-UTF-8 paths byte for byte ([#547](https://github.com/schubydoo/scratchsmith/pull/547))

A path with a byte that is not UTF-8 reached syft, grype and cosign with that byte replaced, so `--sbom` wrote the SBOM to another file and `--scan` read nothing. The tools now get the exact path. The report's `sbom` field still shows the path as text.

#### syft, grype and cosign runs have a time limit ([#555](https://github.com/schubydoo/scratchsmith/pull/555))

A stalled syft, grype or cosign blocked the pack with no output. Each run now has a limit: syft 15 minutes, grype 30 minutes, and cosign 10 minutes. A run past its limit is stopped, and the pack fails with an error that names the tool and the limit. grype's limit leaves room for the first run's database download.

#### unpack handles a deep directory tree ([#548](https://github.com/schubydoo/scratchsmith/pull/548))

unpack held one file descriptor per directory level while it walked or removed a tree, so a whiteout or an entry in a tree deeper than the open-file limit failed with "Too many open files". With a limit of 1024 that was at about 1020 levels. It now holds one directory open at a time, and a step back up checks that it reached the directory it left.

#### unpack follows the image's own symlinks inside the target ([#534](https://github.com/schubydoo/scratchsmith/pull/534))

`unpack` refused an image that wrote through an absolute symlink, such as a file under Debian's `var/run -> /run`, because it resolved the link against the host. It now resolves every symlink with the target directory as the image's `/`, so the file lands at `run/app.pid`. An entry, symlink or hard link that would climb out of the target is still refused.

#### unpack no longer fails on a read-only directory ([#532](https://github.com/schubydoo/scratchsmith/pull/532))

Run as a user who is not root, `unpack` failed with "Permission denied" when a layer held a directory without owner write permission, such as `/root` in Fedora and UBI images. It now keeps each such directory open to its owner while it extracts, and applies the image's mode after the last layer. A failed unpack leaves a tree that its owner can remove without `chmod`.

#### unpack applies a layer that replaces a hard link or changes a path's type ([#533](https://github.com/schubydoo/scratchsmith/pull/533))

`unpack` failed with "File exists" or "Is a directory" when a later layer wrote a hard link again or turned a directory into a symlink, which package upgrades and merged-`/usr` conversions do. It now replaces the existing path, as the OCI layer rules say, and a directory over a directory keeps its contents. A second `unpack` into the same directory works too.

#### `unpack` warns when an archive's index lists more than one manifest ([#553](https://github.com/schubydoo/scratchsmith/pull/553))

`unpack` applies only the first manifest of the archive's index. With more than one, it said nothing, so an audit of a multi-platform archive could pass for a platform it never read. It now prints a warning on stderr that names the digest of the manifest it applied, and its platform when the index gives one. The output on stdout and the exit code do not change.

#### The default image tag is valid for any binary name ([#542](https://github.com/schubydoo/scratchsmith/pull/542))

A binary named with a `+`, a space, a leading dot or a non-ASCII letter, like `c++filt`, gave a default tag `docker load` refused. Each character a tag can't hold now becomes `-`, and a leading or trailing separator is dropped, so `c++filt` is tagged `scratchsmith/c--filt:packed`. A UTF-8 name that already made a valid tag keeps it. A name that is not valid UTF-8 used to get `scratchsmith/image:packed`, and now gets a tag from its name, where the bytes that are not UTF-8 count as characters a tag can't hold.

#### A warning for --sbom-file or --sbom-format without --sbom ([#543](https://github.com/schubydoo/scratchsmith/pull/543))

`pack --sbom-file s.json` without `--sbom` wrote no SBOM and said nothing. The report's warnings now name each SBOM flag or config key that is set while `--sbom` is off. The exit code stays 0.

### Security

#### unpack honors a whiteout with an absolute path ([#550](https://github.com/schubydoo/scratchsmith/pull/550))

unpack extracted a file with an absolute path such as `/etc/secret`, but ignored a whiteout with one, so a later layer's `/etc/.wh.secret` left the file in the unpacked tree, though the image deletes it. A marker's leading `/` and `.` parts now drop, as an entry's do, and the deletion still runs inside the target.

#### `unpack` stops at 16 GiB of decompressed layers in all ([#552](https://github.com/schubydoo/scratchsmith/pull/552))

Each layer was capped at 2 GiB, but one small gzip layer that the manifest lists many times decompressed again for each listing, so `unpack` could write many times 2 GiB to the target. `unpack` now refuses an image whose layers hold more than 16 GiB in all once decompressed, and exits `1` with an error that names the limit. A layer listed twice counts twice.

## 2.0.1 (2026-11-25)

### Fixes

#### `diff` keeps file names that are not valid UTF-8 apart ([#512](https://github.com/schubydoo/scratchsmith/pull/512))

`diff` turned every file name into text before it compared the two trees, and each invalid
byte became the same replacement character. So two names that differed only in non-UTF-8
bytes, such as `x\xfe` and `x\xff`, counted as one file. A file added under such a name
gave `no changes`, and `diff --exit-code` passed. `diff` now compares the raw names, and
symlink targets too, and prints a non-UTF-8 name escaped, its invalid bytes as `\xNN`, in
both the text and the JSON output.

#### `doctor` finds an installed cosign and shows the real syft and grype versions ([#513](https://github.com/schubydoo/scratchsmith/pull/513))

`doctor` looked for every tool with `--version`, and cosign takes only `cosign version`, so
an installed cosign showed as `MISS`. The syft and grype rows showed `Application: syft`,
the first line of their output, in place of a version. `doctor` now asks each tool its own
version command, and shows the value of a `Version:` or `GitVersion:` line when the output
has one. It still exits 0 in every case.

#### `--init` prefers a static tini ([#506](https://github.com/schubydoo/scratchsmith/pull/506))

When both are installed, `--init` now stages the static `tini-static` instead of the dynamic
`tini`. A static tini needs nothing from the image to start. When only a dynamic tini is
found, the pack still succeeds and the report warns that it starts only if the image holds
its loader and libraries. `doctor` now checks the same places `--init` does, names the tini
a pack would stage, and warns when that tini is dynamic.

#### The musl rejection no longer names v1 ([#518](https://github.com/schubydoo/scratchsmith/pull/518))

`pack` refused a musl binary with "v1 targets glibc", which reads as stale after 2.0. It now
says "Scratchsmith packs glibc binaries only". The exit code does not change.

#### `pack` and `graph` point out copies under glibc's CPU names for `$PLATFORM` ([#517](https://github.com/schubydoo/scratchsmith/pull/517))

On x86_64, glibc reads `$PLATFORM` in an RPATH or RUNPATH entry as `haswell` or `xeon_phi` on
some Intel CPUs, and as `x86_64` everywhere else. Scratchsmith reads it as `x86_64`, as before.
A library refused as missing now gets a hint when a copy sits under one of those CPU names. When
a library ships but `ld.so` on such a CPU would load a CPU-specific copy instead, `pack` prints
one `note:` line on stderr saying the image leaves that copy out, and whether the image can
still load the shipped copy on such a CPU. Exit codes and the staged files do not change.

#### `pack` notes a search-path entry that `ld.so` does not search ([#516](https://github.com/schubydoo/scratchsmith/pull/516))

Three kinds of RPATH or RUNPATH entry resolve in Scratchsmith but not in `ld.so`: a wholly
empty string, a relative entry, and a name glued to a token such as `$ORIGINX` or `$ORIGIN_x`.
A library found only through one still packs, as before, and the image loads it through its
`ld.so.cache` when `ldconfig` caches it under the needed name. `pack` now prints one `note:` line
on stderr for each such entry. It names the entry and the libraries found through it, and says
which of them the cache does not list, so the image cannot load them. Exit codes, the resolution
and the staged files do not change.

#### A slash soname reached through a link names the real library ([#509](https://github.com/schubydoo/scratchsmith/pull/509))

When a `DT_NEEDED` entry holds a slash and a link on the host resolves it into another
directory, the soname link in the image now points at the staged library. Before, its value
was the library's bare file name, so the link dangled, or pointed at itself when both names
matched. Bare soname links do not change.

#### The `smoke` and `sign` refusals say where the key is set and what helps ([#514](https://github.com/schubydoo/scratchsmith/pull/514))

`pack --no-build` with `smoke = true` in the config told you to set `smoke = false` in the
profile. A profile can't turn off a boolean the base config sets, so that didn't work. A
config `sign = true` without a push target told you to set `push` in the config, but
`--oci-archive` or `--no-build` on the command line beats a config `push`. Both refusals now
name where the key is set: the config file, its `[profile.NAME]`, or both. The advice fits
that: remove the key there, drop `--no-build` and `-o`, or, for `sign`, drop the
command-line sink and pass `--push`.

#### `--strip` leaves a non-ELF `--include` alone ([#510](https://github.com/schubydoo/scratchsmith/pull/510))

A pack with `--strip` and an `--include` that is not an ELF, such as a plugin's data file,
failed with `strip: file format not recognized`. Strip now skips any staged file that is not
an ELF, so the pack succeeds and the data file ships byte-identical. The binary, the loader
and every ELF library are still stripped.

#### `--symlinks` handles a binary path that contains `..` ([#511](https://github.com/schubydoo/scratchsmith/pull/511))

`pack --symlinks preserve ../app`, and the same with `copy-unsafe` or `skip-unsafe`, failed
with `File exists`, because the `..` stayed in the image path and the link for the name landed
on the staged binary itself. A symlinked binary named through `..`, such as `../bin/app`, got a
link whose value counted the `..` as a directory and pointed past the binary. The parent
directory is now resolved the way the kernel walks it, so both pack, and the link points at the
staged binary. A binary path with no `..` stages exactly as before.

### Security

#### `unpack` reads every gzip member of a layer and refuses data after a layer's end ([#507](https://github.com/schubydoo/scratchsmith/pull/507))

`unpack` read only the first member of a gzip layer. Docker reads every member, so a second member could carry files that the image installs and `unpack` never showed. `unpack` now reads every member. It refuses a layer with bytes after its last gzip member, or with anything but zeros after its tar's end, and exits `1`. A layer cut short now fails before `unpack` writes or deletes any file for that layer. This is a security exception in COMPATIBILITY.md, with no deprecation cycle. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.

#### `unpack` refuses a sparse entry in a layer ([#507](https://github.com/schubydoo/scratchsmith/pull/507))

A sparse tar entry in a layer could claim a file of any size from a few header bytes, and `unpack` wrote it out, so a small image could fill the disk. `unpack` now refuses the layer, in GNU or PAX sparse form, before it writes any file from it, and exits `1`. No layer writer that Docker or BuildKit uses emits a sparse entry. A layer with a malformed PAX record is refused the same way, as Docker's tar reader refuses it. This is a security exception in COMPATIBILITY.md, with no deprecation cycle. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.

## 2.0.0 (2026-11-05)

### Breaking Changes

#### A needed library in a directory whose name holds `:` must be one that `ldconfig` caches ([#441](https://github.com/schubydoo/scratchsmith/pull/441))

A `DT_NEEDED` library found only in a directory such as `x:y`, from `RUNPATH` `$ORIGIN/x:y`, loads only through the image's `ld.so.cache`. If `ldconfig` skips it, as it skips `foo.so`, `pack` and `graph` now fail, where 1.9 packed an image that exited 127. An `--include` file there still stages as before.

#### A library that starts like an ELF and cannot be parsed now fails the run ([#427](https://github.com/schubydoo/scratchsmith/pull/427))

Since 1.6.0, `pack` and `graph` warned about a truncated or corrupt library and kept it. The libraries that it needs then did not reach the image. Now both commands fail with exit code 1 and name the file. Replace the damaged file with an intact copy. A file that you name with `--include` and that is not an ELF at all still stages as before.

#### A program interpreter that starts like an ELF and cannot be parsed now fails the run ([#433](https://github.com/schubydoo/scratchsmith/pull/433))

Since 1.8.0, `pack` and `graph` warned about a truncated or corrupt program interpreter
(`PT_INTERP`) and went on, and the image did not start. Now both commands fail with exit `1`
and name the file. Replace the damaged loader with an intact copy, for example by reinstalling
glibc.

#### The default `--packages` selection is now `report,sbom` ([#430](https://github.com/schubydoo/scratchsmith/pull/430))

With no `--packages` value, `--sbom` and `--scan` now see the distribution packages that own the bundled files, such as glibc. A `--scan-fail-on` gate can then fail a pack that passed on 1.9. To keep the 1.x result, set `--packages report` or `packages = ["report"]`. Nothing changes without `--sbom` or `--scan`, or on a host with no dpkg or rpm database.

#### A package record no longer replaces or removes a file that the pack staged ([#439](https://github.com/schubydoo/scratchsmith/pull/439))

The packed program or an `--include` library can sit on the host at a package record path, such as `/var/lib/dpkg/status.d/libc6`. In 1.x, an explicit `sbom` or `image` in `--packages` wrote the record over that file, and `sbom` then removed it, with exit code 0. Now an explicit `image`, or an explicit `sbom` with `--sbom` or `--scan`, fails the pack with exit code 1, and the file stays. With the default `--packages`, the pack leaves the records out and warns.

#### `pack --no-build --output DIR` refuses a directory that is not empty ([#431](https://github.com/schubydoo/scratchsmith/pull/431))

In 1.x, a `DIR` that held an earlier pack gave a warning, and the new pack merged into the old tree. Now the command stops with an error before it stages any file. If it cannot list `DIR`, it also stops, because it cannot prove that `DIR` is empty. Remove the old directory, or choose another one.

#### `--label` and `--env` now require `NAME=value` ([#425](https://github.com/schubydoo/scratchsmith/pull/425))

`scratchsmith pack --label build` and `--env LOG_LEVEL` used to warn and pack anyway, but now they fail with exit code 2. The `label` and `env` keys in `scratchsmith.toml` fail the same way. A config error names every bad entry, with its file and profile. To set an empty value on purpose, write the `=` and stop there: `--label build=`.

#### A nested profile table is now an error ([#424](https://github.com/schubydoo/scratchsmith/pull/424))

A `[profile.a.profile.b]` table in `scratchsmith.toml` now fails the pack with exit code 1. Through 1.9, scratchsmith warned and ignored the table, because no `--profile` value reaches it. The error names every nested table by its full path, and says how to fix each one. Move it to a top-level `[profile.b]` table, or merge its keys into the profile that already has that name.

#### `$PLATFORM` in a search path on an unnamed architecture now fails the run ([#432](https://github.com/schubydoo/scratchsmith/pull/432))

On RISC-V, for example, `$PLATFORM` has no value. Since 1.6.0, `pack` and `graph` warned about it in an `RPATH` or `RUNPATH`. They searched the path with the token removed, and so shipped a library from the parent directory. Now both commands fail with exit code 1. The error names the file to link again, with the directory name in place of the token.

#### A library found only through an inherited RPATH under RUNPATH is now missing ([#428](https://github.com/schubydoo/scratchsmith/pull/428))

A library with `RUNPATH` can need a file that sits only in a parent's `RPATH` directory. Since
1.6.0, scratchsmith staged that file with a warning. The loader never searches there, so 2.0 reports
that library as missing, and `pack` and `graph` fail. Give the library that needs the file a
`RUNPATH` that holds the directory, and pack again.

#### A refused command line exits 2 ([#429](https://github.com/schubydoo/scratchsmith/pull/429))

A command line that scratchsmith refuses after it parses the flags now exits `2`, the same code
as a parse error. Examples are `--watch --format json`, `--packages none,report`, `pack` with no
binary, and `smoke = true` in the config with `--no-build`. In 1.x these exited `1`, the code for
a failed pack. A script that checks for `1` on these refusals must now check for `2`.

### Fixes

#### `RPATH` and `RUNPATH` lists are searched entry by entry ([#437](https://github.com/schubydoo/scratchsmith/pull/437))

A search path with more than one directory, such as `-Wl,-rpath,/opt/none:$ORIGIN`, was read as one directory. `pack` and `graph` then reported a library as missing that the loader finds, and failed. Each `:` entry is now searched in order, as `ld.so` does, and `$ORIGIN` and `$PLATFORM` are checked in each entry. An empty entry is not searched, because it means the directory the program starts in.

## 1.9.0 (2026-10-29)

### Features

#### A pack whose SBOM 2.0 changes now warns ([#403](https://github.com/schubydoo/scratchsmith/pull/403))

For a pack with `--sbom` or `--scan` and no `--packages` value, `pack` prints one warning line
to standard error. It does so only on a host with a dpkg or rpm database. Scratchsmith 2.0 adds `sbom` to the
default `--packages`, so the SBOM and the scan will see the bundled packages. The run still
succeeds and the exit code does not change.

### Deprecated

#### The default `--packages` gains `sbom` in 2.0 ([#403](https://github.com/schubydoo/scratchsmith/pull/403))

Scratchsmith 2.0 changes the default `--packages` from `report` to `report,sbom`. A
`--scan-fail-on` gate can then find more in the bundled packages. To keep today's result, set
`--packages report`. The
[Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the detail.

## 1.8.0 (2026-10-24)

### Features

#### `unpack` reports the setuid and setgid bits it clears ([#353](https://github.com/schubydoo/scratchsmith/pull/353))

For each path in the final image that had a setuid or setgid bit, `unpack` prints a warning line on standard error. The new `stripped_setid` field of `--format json` lists the same paths.

### Fixes

#### `index` warns when the registry names another digest ([#369](https://github.com/schubydoo/scratchsmith/pull/369))

When the registry's answer names a digest other than the index just pushed, `index --sign` refuses to sign, but `index` without `--sign` said nothing. It now reports a warning, as `pack --push` does: a `warning:` line in the text output, and a new `warnings` array in `--format json`. The push and the exit code are unchanged.

#### `install.sh` says why a download failed ([#365](https://github.com/schubydoo/scratchsmith/pull/365))

With wget, `install.sh` hid the reason a download failed, so a missing release, a proxy and a dead network looked the same. It now prints wget's last error lines when a fetch fails, and stays quiet when it works. The cosign signature bundle download no longer hides its error with either tool, so a refusal over a missing bundle shows why the fetch failed.

#### `unpack` reads an OCI archive whose entries start with `./` ([#356](https://github.com/schubydoo/scratchsmith/pull/356))

`tar -cf img.tar .` inside an OCI layout directory stores `./index.json` and `./blobs/sha256/…`. `unpack` failed on such an archive with "archive has no index.json". It now reads those entries as the same files.

### Security

#### `unpack` and `diff` bound the memory they use on a hostile archive ([#344](https://github.com/schubydoo/scratchsmith/pull/344))

`unpack` read each entry of the outer OCI archive into memory. A small GNU sparse entry could expand to gigabytes of zeros and go around the decompression limit. Scratchsmith now skips entries it does not use, refuses a sparse entry that it must read, and reads no more than the archive's own size. `diff` now hashes files as a stream instead of loading each whole file.

#### `graph`, `pack`, `index` and `diff` escape the rest of their untrusted text ([#359](https://github.com/schubydoo/scratchsmith/pull/359))

Some output still printed text from a binary, an image or a registry without escaping it: the names, paths and interpreter in `graph` text output, the loader line and the size table in the `pack` text report, the duplicate-platform and multi-arch errors from `index`, and file-walk errors from `diff`. A line break or a terminal escape sequence in that text could forge output lines. Scratchsmith now escapes it. JSON output and exit codes do not change.

#### `diff`, `index` and the musl check escape control characters ([#340](https://github.com/schubydoo/scratchsmith/pull/340))

A file name in an image, a platform string from a registry, or a string in a musl binary can hold a newline or a terminal escape sequence. `diff` and `index` text output and the musl error printed that text raw, so it could forge report lines or drive the terminal. Scratchsmith now escapes those characters. JSON output and exit codes do not change.

#### `unpack` escapes archive text in its error messages ([#345](https://github.com/schubydoo/scratchsmith/pull/345))

`unpack` put text from the archive into its error messages raw: media types, digests, blob names, entry paths and the tar error. A hostile archive could then forge lines or send terminal escape sequences to standard error. Scratchsmith now escapes that text and caps each string at 8 KiB. Exit codes do not change.

#### `install.sh` stops when cosign is installed and the signature bundle is missing ([#348](https://github.com/schubydoo/scratchsmith/pull/348))

With cosign installed, `install.sh` warned and installed anyway when it could not fetch `checksums.txt.sigstore.json`. An attacker who swaps the tarball and the checksums can also withhold the bundle. The script now stops the install in that case. Set `INSECURE_ALLOW_MISSING_SIGNATURE=1` to install with the SHA-256 check only.

#### `pack` and `graph` stop reading a device after 256 MiB ([#339](https://github.com/schubydoo/scratchsmith/pull/339))

A `DT_NEEDED` entry can name a device such as `/dev/zero`, and the resolver read it until the host ran out of memory. Scratchsmith now stops after 256 MiB of a character or block device and exits `1` with an error that names the file.

#### `pack` and `graph` refuse a library or a loader that cannot load ([#360](https://github.com/schubydoo/scratchsmith/pull/360))

A `DT_NEEDED` entry or a program interpreter (`PT_INTERP`) can name any host file that is an ELF, such as a core dump, and scratchsmith copied that file into the image. Scratchsmith now refuses a library that is not a shared object (`ET_DYN`), and an interpreter that is not `ET_DYN` or `ET_EXEC`, and exits `1`. A PIE executable is `ET_DYN`, so this check does not refuse one.

#### `pack` and `graph` no longer hang on a FIFO ([#361](https://github.com/schubydoo/scratchsmith/pull/361))

A `DT_NEEDED` entry can name a FIFO, and the read of it waited forever for a writer, or read a writer's endless stream. Scratchsmith now refuses a library that is not a regular file before it opens it, and exits `1`. A FIFO that you name with `--include` no longer hangs `graph` after its read, stops at 256 MiB like a device, and `pack` refuses it at once, because it cannot be staged.

#### `pack` and `graph` refuse a non-ELF file named by the binary ([#338](https://github.com/schubydoo/scratchsmith/pull/338))

A `DT_NEEDED` entry or a program interpreter (`PT_INTERP`) can name any host file, such as `~/.docker/config.json`, and scratchsmith copied that file into the image. Scratchsmith now refuses a library that is not an ELF, and an interpreter that is not a regular ELF file, and exits `1`. A data file that you name with `--include` stages as before.

#### `--sign` signs the manifest digest that scratchsmith pushed ([#346](https://github.com/schubydoo/scratchsmith/pull/346))

`pack --push --sign` and `index --sign` signed the digest that the registry named in its `Location` header. A hostile or broken registry could name a different image, and scratchsmith then signed and attested that image. Scratchsmith now hashes the exact manifest bytes it uploads, signs that digest, and exits `1` when the registry names a different one. A push without `--sign` behaves as before.

#### `pack` keeps soname symlinks inside the image root ([#342](https://github.com/schubydoo/scratchsmith/pull/342))

A `DT_NEEDED` name such as `../../../tmp/libx.so` comes from the packed binary, and scratchsmith created its soname symlink at that path joined under the staging directory. The link could land outside that directory. Scratchsmith now walks the name inside the image, where `..` at the root stays at the root. A link already in a reused `--output` directory is read the same way, so an absolute link value names a path in the image, not on the host.

#### `pack --no-build` keeps every write inside a reused output directory ([#352](https://github.com/schubydoo/scratchsmith/pull/352))

A reused `--output` directory can hold a link with an absolute target, such as `lib -> /usr/lib`. Scratchsmith joined each staged path under the directory and let the host follow that link, so a library copy, a `--strip`, or a generated file such as `/etc/passwd` could land on the host's own files. Scratchsmith now reads every link in the directory the way the image will, so each write stays inside the directory.

#### `pack` keeps the staged loader inside the image root ([#341](https://github.com/schubydoo/scratchsmith/pull/341))

The program interpreter path comes from the packed binary, and scratchsmith joined it under the staging directory as text. A path such as `/../../tmp/x` put the loader copy outside that directory. Scratchsmith now walks the path the way the kernel does inside the image, where `..` at the root stays at the root. A link already in a reused `--output` directory is read the same way, so an absolute link value names a path in the image, not on the host.

#### `unpack` limits each archive entry and a piped archive ([#362](https://github.com/schubydoo/scratchsmith/pull/362))

A large or sparse archive file on disk, or an archive read from a pipe, let one entry fill memory, and a pipe had no total limit. `unpack` now refuses an entry larger than 2 GiB plus 2 MiB, and a pipe that yields more than 16 GiB in all, and exits `1`. An uncompressed layer over 2 GiB is now refused, as a gzip layer that decompresses past 2 GiB already was.

#### `unpack` clears setuid and setgid bits ([#343](https://github.com/schubydoo/scratchsmith/pull/343))

`unpack` kept the setuid and setgid bits of each file in an image layer. A hostile image could then plant a setuid program owned by the user who unpacked it, or by root when `unpack` ran as root. Scratchsmith now clears both bits on every file it writes. Owners and contents do not change.

#### `unpack` deletes a whiteout's target through the directory it opened ([#363](https://github.com/schubydoo/scratchsmith/pull/363))

`unpack` checked a whiteout's directory and then deleted through its path again, so a local user who could write inside the output directory could swap in a symlink and redirect the deletion outside it. `unpack` now opens the directory one step at a time and deletes relative to it. A symlink in that path now resolves inside the image, as `/` there, so a whiteout under a usrmerge `lib -> /usr/lib` link deletes the file that the image means.

## 1.7.2 (2026-10-21)

### Security

#### Dependency update for RUSTSEC-2026-0382, RUSTSEC-2026-0383 ([#327](https://github.com/schubydoo/scratchsmith/pull/327))

The lockfile moves to rustls-webpki 0.103.16, webpki-root-certs 1.0.10, which fixes RUSTSEC-2026-0382, RUSTSEC-2026-0383.

## 1.7.1 (2026-10-18)

### Security

#### rustls 0.23.46 for registry TLS ([#315](https://github.com/schubydoo/scratchsmith/pull/315))

The TLS library that `--push` uses to talk to a registry moves from rustls 0.23.45 to 0.23.46.
That release fixes RUSTSEC-2026-0346, RUSTSEC-2026-0347, RUSTSEC-2026-0348 and
RUSTSEC-2026-0349. The worst of them is rated medium.

## 1.7.0 (2026-10-09)

### Features

#### `packages` GitHub Action input ([#296](https://github.com/schubydoo/scratchsmith/pull/296))

The action now exposes `--packages` as an input. Set `packages: report,sbom` to make the SBOM
and the scan see the distribution packages, or `packages: image` to keep the package records
in the image. Set `packages: none` to turn the lookup off. Empty keeps the default, `report`.

### Fixes

#### `--packages sbom` with nothing to read it now warns ([#298](https://github.com/schubydoo/scratchsmith/pull/298))

`--packages sbom` shows the packages to `--sbom` and `--scan`. With neither of them on, the pack
looked the packages up, wrote them nowhere, and said nothing. It now prints a warning and
skips that lookup. The pack still succeeds.

## 1.6.0 (2026-10-09)

### Features

#### `index` and `pack --push` work on a host with no certificate store ([#273](https://github.com/schubydoo/scratchsmith/pull/273))

On a host with no CA trust store, such as a `FROM scratch` container, `index` and `pack --push`
failed before they reached the registry. They now fall back to the Mozilla root certificates
compiled into the binary, and print one warning to standard error to say so. A host that has a
store sees no change. If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, your choice holds and there
is no fallback.

#### `pack --watch` packs again each time the binary changes ([#272](https://github.com/schubydoo/scratchsmith/pull/272))

`scratchsmith pack --watch ./app` packs one time and then packs again after every change to the
binary, until you press Ctrl-C. It waits until the file stops changing, and a pack that fails
does not end the watch. It works with the default load and `--oci-archive`, and it refuses
`--push`, `--no-build` and `--format json`. Only the binary is watched.

#### `--packages` names the distribution package behind each bundled library ([#276](https://github.com/schubydoo/scratchsmith/pull/276))

A scratch image has no package database. An SBOM of it named almost none of the libraries that
scratchsmith copied in, and `--scan` did not see them. On a dpkg or rpm host, scratchsmith now
asks which package owns each bundled file, and the `--format json` report gains a `packages`
list. A pack with the text report skips that lookup unless you set `--packages` or the
`packages` configuration key.

Two more outputs are opt-in. `--packages report,sbom` makes `--sbom` and `--scan` see those
packages. A scan gate can then fail on vulnerabilities that it did not see before.
`--packages image` keeps the package records and `/etc/os-release` in the image. If you ask for
`sbom` or `image` on a host with neither database, the pack fails. On an rpm host with a
Berkeley DB database, such as Rocky Linux 8, an image with the records is not reproducible.

#### A pack into an output directory that is not empty now warns ([#285](https://github.com/schubydoo/scratchsmith/pull/285))

If the output directory already holds files, `pack --no-build --output <dir>` prints one
warning line to standard error. The pack merges into that directory, so a file from an earlier pack can
stay in it. The run still succeeds and the exit code does not change.

#### The JSON pack report carries the time of each phase ([#275](https://github.com/schubydoo/scratchsmith/pull/275))

`pack --format json` gains a `timings` object: the milliseconds spent to resolve, stage, generate
the SBOM, scan, deliver, smoke-run and sign, plus the total. A phase that did not run is `null`.
Use it to find the slow part of a pack in CI, or to build trace spans from it. The text report
does not change.

#### The resolver follows the loader's `RUNPATH` rule ([#281](https://github.com/schubydoo/scratchsmith/pull/281))

A library that has its own `RUNPATH` does not search an `RPATH` inherited from the program.
Scratchsmith searched it anyway. When a second copy of a library was in a system directory, the
image got a different copy than the program uses on the host. Scratchsmith now stages the copy
that the loader uses.

If a library is found only through an inherited `RPATH`, the pack still works and prints a
warning.

#### Two silently tolerated resolver inputs now warn ([#270](https://github.com/schubydoo/scratchsmith/pull/270))

`pack` and `graph` print one warning line to standard error for a library that starts like an ELF
and cannot be parsed. They do the same for a `$PLATFORM` token in a search path on an
architecture that has no value for it. The run still succeeds and the exit code does not change.
A file that is not an ELF at all stays quiet.

### Fixes

#### The GitHub Action no longer hangs on a stalled download ([#269](https://github.com/schubydoo/scratchsmith/pull/269))

The action downloaded the release with no network timeout, so a connection that stalled held the
step until the job timed out. If no data arrives for 30 seconds, the download now stops, and the
step fails after three more tries. A slow connection that still moves data is not cut off.

#### `--oci-archive` replaces the archive in one step ([#274](https://github.com/schubydoo/scratchsmith/pull/274))

`pack --oci-archive` emptied the destination file first and then wrote the new archive into it.
A tool that read the file at that moment got a short archive. Scratchsmith now writes a file
beside the destination and renames it into place, so a reader gets the old archive or the new
one. A destination that is not a regular file, such as `/dev/stdout`, is written directly as
before.

Two things follow from the rename. The pack now needs write permission on the directory that
holds the archive, not only on the archive. If you interrupt a pack, a file named
`.scratchsmith-oci-*.tmp` can remain beside the archive, and you can delete it. An archive that
replaces an existing one keeps that file's permissions.

#### `doctor` and `--help` name things as they are ([#278](https://github.com/schubydoo/scratchsmith/pull/278))

`doctor` described syft and cosign with a "v0.2" label from an early plan. It now names the flags
that use them, `--sbom` and `--sign`. The `--max-size` help text said "packed payload", and it now
says what the check measures: the whole staged image. The README and the docs home page link to
the Deprecations page.

#### `doctor` shows the package tools, and says when an rpm is too old ([#288](https://github.com/schubydoo/scratchsmith/pull/288))

`doctor` has two new rows, `dpkg-query` and `rpm`, for the tools behind `--packages`. CentOS 7
and Amazon Linux 2 have rpm 4.11, and `--packages sbom` and `--packages image` fail there. On
such a host the `rpm` row starts with `warn` and names the outputs that fail.

#### A missing library name can no longer forge a line of output ([#283](https://github.com/schubydoo/scratchsmith/pull/283))

When a library that a binary needs is not found, scratchsmith prints its name in the error and in
the `graph` tree. That name comes from the binary, and it was printed as it was. With a line
break or a terminal escape in the name, a crafted binary was able to fake a line of
scratchsmith's output. Scratchsmith now escapes those characters. The JSON output was already
safe.

#### `install.sh` no longer hangs on a stalled connection ([#268](https://github.com/schubydoo/scratchsmith/pull/268))

The installer set no network timeout, so a connection that stalled left it waiting with no output.
If no data arrives for 30 seconds, it now gives up and prints the download error. A slow
connection that still moves data is not cut off.

#### A second pack into the same directory no longer fails on a read-only file ([#285](https://github.com/schubydoo/scratchsmith/pull/285))

If the output directory held a read-only file from an earlier pack, and the user was not root,
`pack --no-build --output <dir>` failed with `Permission denied`. A binary with mode `0555` and a
`--ca-certs` bundle with mode `0444` both caused it. Scratchsmith now replaces the staged file.

### Deprecated

#### `--no-build` into a directory that is not empty ([#285](https://github.com/schubydoo/scratchsmith/pull/285))

A second pack into the same `--output` directory merges with the first, and a file that the new
pack does not stage stays there. Scratchsmith 2.0 refuses a directory that is not empty. Today
the pack works and prints a warning. Use a new directory, or empty it first.
The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the
detail.

#### A library found only through an inherited `RPATH` ([#281](https://github.com/schubydoo/scratchsmith/pull/281))

A library with its own `RUNPATH` does not search the program's `RPATH`. If a file that it needs
is only in that `RPATH` directory, the loader does not look there. Scratchsmith 2.0 reports that
file as missing. Today the pack works and prints a warning. Put the directory in the `RUNPATH` of the
library that needs the file.
The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page has the
detail.

#### A damaged library, or a `$PLATFORM` search path with no value ([#270](https://github.com/schubydoo/scratchsmith/pull/270))

Scratchsmith 2.0 rejects a resolved library that is truncated or corrupt. It also rejects a
`$PLATFORM` token in an `RPATH` or `RUNPATH` on an architecture other than `x86_64` and `aarch64`.
Today both pack, and the image can ship without the correct libraries. The
[Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page carries the
fix for each.

## 1.5.1 (2026-09-25)

### Fixes

#### `install.sh` no longer stops silently when it resolves the latest release ([#232](https://github.com/schubydoo/scratchsmith/pull/232))

Without `VERSION`, the installer sometimes exited with no message right after "resolving the latest
release". The cause was a race in a shell pipe. The installer now reads the full GitHub answer
before it parses the tag. If GitHub cannot be reached, it prints an error that names `VERSION`.

## 1.5.0 (2026-09-21)

### Features

#### `locale` and `symlinks` GitHub Action inputs ([#196](https://github.com/schubydoo/scratchsmith/pull/196))

The action now takes `locale` and `symlinks` directly, instead of through the `args` escape
hatch. `locale` takes one locale name per line. `symlinks` takes one of `copy-all`, `preserve`,
`copy-unsafe`, or `skip-unsafe`. Both pass straight to the pack flag of the same name.

Under a `symlinks` mode that stages a link, an `add-file` source that is a link to a directory
no longer fails. `skip-unsafe` stages nothing for a link it cannot honor.

#### Three silently accepted input shapes now warn ([#207](https://github.com/schubydoo/scratchsmith/pull/207))

`--label NAME` and `--env NAME` without an `=`, and a nested `[profile.a.profile.b]` table, each
print one warning line to standard error. The pack still succeeds and the exit code does not
change. A well-formed pair, including a deliberate empty value like `--label build=`, stays
quiet.

### Fixes

#### A rootfs entry that cannot be read now fails the pack ([#200](https://github.com/schubydoo/scratchsmith/pull/200))

Building the image layer skipped unreadable files, and everything under an unreadable directory.
The pack reported success, and under `--push --sign` it signed the short image. It failed at run
time instead, on a library that was never there.

The build now stops at the file and names its path in the staged rootfs under `TMPDIR`.

#### `index` and `--push` now report a missing certificate store ([#216](https://github.com/schubydoo/scratchsmith/pull/216))

On a host with no CA trust store, which covers most minimal containers and every `FROM scratch`
image, both commands died with no message. They now fail with an error that names the cause and
what to install. Nothing changes where a trust store is present.

#### A broken credential helper no longer pushes anonymously ([#202](https://github.com/schubydoo/scratchsmith/pull/202))

A failed credential lookup counted as "no credential here", so the push went ahead anonymously.
You saw a bare 401, or a push that worked under an identity you did not choose.

A lookup that fails now stops the push and names the registry. No credential is still anonymous,
which is how you push to a public or local registry.

Separately, a token response body that cannot be read now reports the dropped connection instead
of a token-decoding problem.

#### A library that cannot be read now fails the pack ([#201](https://github.com/schubydoo/scratchsmith/pull/201))

The resolver skipped a library it cannot read and carried on, so nothing that library needs was
resolved or staged. `graph` then printed a tree with a branch missing. `pack` failed later, at
the copy, naming the wrong thing.

It now stops at the library and names the path.

### Deprecated

#### A label, an environment entry, or a profile table that scratchsmith cannot use ([#207](https://github.com/schubydoo/scratchsmith/pull/207))

Scratchsmith 2.0 rejects `--label NAME` and `--env NAME` without an `=`, and a nested
`[profile.a.profile.b]` table. Write `--label NAME=value` and `--env NAME=value`, and move a
nested profile to a top-level `[profile.<name>]` table. The new
[Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) page carries the
migration for each.

## 1.4.0 (2026-09-20)

### Features

#### `add-file` GitHub Action input ([#188](https://github.com/schubydoo/scratchsmith/pull/188))

The action now exposes `--add-file` as a first-class input. Each line is one `SRC:DST` spec, or
one bare absolute `SRC` that keeps its own path in the image. The action passes each line to the
pack flag of the same name, so the rules do not change. Regular files only. A missing source, a
directory, or a destination already in the image fails the pack. Before this, the flag was
reachable only through the `args` escape hatch.

#### `--locale`: stage a glibc locale in the image ([#189](https://github.com/schubydoo/scratchsmith/pull/189))

`pack --locale en_US.UTF-8` stages one compiled locale at `/usr/lib/locale/en_US.UTF-8`. With no
`LOCPATH` set, glibc reads exactly that path. Until now a scratch image carried no locale data.
Every packed binary ran in the C locale, and `setlocale` failed for any other.

The data comes from a matching host directory under `/usr/lib/locale`. When there is none,
`localedef` compiles the locale from the glibc sources at `/usr/share/i18n`. When neither
source is available, the pack fails and names what is missing. `scratchsmith doctor` now
probes `localedef` too.

The host `locale-archive` is never copied, because one archive holds every locale the host has.
A single locale costs about 3 MB, and most of that is the collation table `LC_COLLATE`.

Staging the data does not select it, so set `LANG`, `LC_ALL`, or a per-category `LC_*` entry
with `--env`. If nothing selects a staged locale, the pack warns. If a selector names a locale
the pack did not stage, the pack warns as well. glibc answers that mismatch with a silent
fallback to the C locale.

The flag repeats and takes a locale name, not a path. The `locale` key in `scratchsmith.toml`
takes the same list.

#### The pack report names the loader ([#192](https://github.com/schubydoo/scratchsmith/pull/192))

`pack --format json` gains an `interpreter` field, and the text output gains a `loader` line.
Both carry the image path of the dynamic loader, which is the one staged path the binary's
`PT_INTERP` chooses rather than scratchsmith. An ELF that carries no `PT_INTERP` reports null,
and the text line is absent. A static binary is the usual case for that, but not the only
one. Read the field as "no `PT_INTERP`", not as "static".

Until now a pack recorded every other fact about the image and stayed silent about the loader.
A job that wanted to assert which loader shipped had to unpack the image and look. It can now
read one field.

The field is additive, so an existing consumer of the JSON is unaffected.

#### `--symlinks`: keep a named symlink as a symlink ([#191](https://github.com/schubydoo/scratchsmith/pull/191))

Scratchsmith copies the content of a symlink you name, so the image gets a regular file and
not the link. That loses the path itself. Packing `/usr/bin/python3`, a link to `python3.13`,
produced an image with the real file and nothing at `/usr/bin/python3`. A container that ran
the name rather than the target then failed to start.

`pack --symlinks <mode>` chooses what happens. `copy-all` copies the content to the named
path, which is the default and what every earlier release did. `preserve` recreates the link.
`copy-unsafe` recreates a link whose target is in the image and copies the content for one
whose target is not. `skip-unsafe` recreates the safe link and stages nothing for the other.
A dangling or skipped link warns and names the target.

The mode covers the packed binary's own path and each `--add-file` source. Resolved libraries
are not in scope, because the loader decides those and the stager already recreates the soname
links it needs. Preserving a link never pulls its target into the image, so an image still
gains only what you asked for. The packed binary is the exception: its real file is always
staged, so a preserved link to it always resolves. The `symlinks` key in `scratchsmith.toml`
takes the same value.

A mode other than `copy-all` relaxes two `--add-file` rules, and only for a source that is
itself a symlink. A preserved link is staged as a link, so a link to a directory no longer
fails. Under `skip-unsafe` an entry the pack cannot honor stages nothing and warns. Every link
the stager writes carries a relative value, so a staged tree resolves inside itself.

## 1.3.0 (2026-09-19)

### Features

#### `--add-file`: copy any host file into the image ([#181](https://github.com/schubydoo/scratchsmith/pull/181))

`pack --add-file SRC:DST` copies a host file into the image at `DST`. A bare absolute
`--add-file SRC` keeps the host path. Until now `--ca-certs` and `--tz` each added one fixed
file, and there was no way to add another. A program that reads a configuration file or a data
file at runtime now packs without a wrapper step. The flag repeats and takes regular files
only. The `add-file` key in `scratchsmith.toml` takes the same list. A missing source, a
directory, or a `DST` that is already in the image fails the pack and names the path. The
layer writer canonicalizes modes, so in an image the file lands owned by uid 0. Its mode is
`0644`. When the source is executable, the mode is `0755`.

## 1.2.1 (2026-09-15)

### Security

#### rustls 0.23.45 (RUSTSEC-2026-0285) ([#168](https://github.com/schubydoo/scratchsmith/pull/168))

The shipped binary now links rustls 0.23.45. Version 0.23.44 accepts TLS 1.3 handshake
messages across encryption level boundaries (RUSTSEC-2026-0285, medium, 5.3). rustls
arrives through `reqwest`, so only `Cargo.lock` changes.

## 1.2.0 (2026-09-11)

### Features

#### `nss`, `deny`, and `require` GitHub Action inputs ([#142](https://github.com/schubydoo/scratchsmith/pull/142))

The action now exposes three more pack options as first-class inputs. `nss` selects the NSS
modules to stage. If a listed library ships, `deny` fails the pack. If a listed library is
absent, `require` fails the pack. Each input maps to the pack flag of the same name.

#### `graph` — print a binary's resolved dependency tree ([#133](https://github.com/schubydoo/scratchsmith/pull/133))

`scratchsmith graph <binary>` prints the binary's dependency tree. It resolves the binary
the same way `pack` does. The default output is an ASCII tree. `--format json` prints a
machine-readable adjacency list. The command builds no image and stages nothing, so it
audits an image fast. A repeated library is shown once in full and marked `(*)` after that.
An unresolved dependency is shown as `(missing)`. `--include <lib>` adds a `dlopen`'d
library, like `pack`.

#### `diff` — compare two staged rootfs directories ([#136](https://github.com/schubydoo/scratchsmith/pull/136))

`scratchsmith diff <before> <after>` reports the files added, removed, and changed between
two staged rootfs directories, plus the total size delta. `--exit-code` makes it exit
non-zero on any difference, so CI can gate on image drift. `--format json` emits the same
data. Stage the directories with `pack --no-build --output`, or later from an unpacked image.

#### `--deny` / `--require` — gate the pack on its libraries ([#135](https://github.com/schubydoo/scratchsmith/pull/135))

`pack` can now enforce a library policy in CI. If a `--deny <soname>` library is staged,
the pack fails. If a `--require <soname>` library is absent, the pack fails. Both flags take
an exact soname, repeat, and have matching `deny` and `require` keys in `scratchsmith.toml`.
Read the sonames from `scratchsmith graph`. This gate complements `lint`.

#### `--nss` — choose which NSS modules the image carries ([#130](https://github.com/schubydoo/scratchsmith/pull/130))

`pack --nss <files,dns,none>` (and the matching `nss` key in `scratchsmith.toml`) selects which
glibc name-service (NSS) modules stage into the image. Pass a comma-separated list: `--nss files`
keeps local-file lookups but drops DNS, and `--nss none` stages no modules and no `nsswitch.conf`.
Fewer modules trim the image's CVE surface. The generated `nsswitch.conf` always matches the
selection, and a mode without `files` also drops the now-unreadable `/etc/passwd` and `/etc/group`.
The default stays `files,dns`, so existing packs are unchanged.

#### `unpack` — extract an OCI image archive to a directory ([#137](https://github.com/schubydoo/scratchsmith/pull/137))

`scratchsmith unpack <archive> <dir>` reads an OCI-layout archive (from `pack --oci-archive`,
or any skopeo/buildah export), applies each layer in order into `<dir>`, and honors whiteouts.
It refuses any path that escapes the target. `--format json` reports the source, the
directory, and the layer and file counts. Combine it with `diff` to audit an image you did
not build: unpack two images, then compare the directories.

## 1.1.0 (2026-08-30)

### Features

#### `index` — assemble a multi-arch image index, daemonless ([#94](https://github.com/schubydoo/scratchsmith/pull/94))

New `scratchsmith index <target> <source>...` subcommand assembles the per-arch images a CI
matrix already pushed into a multi-arch OCI image index and pushes it to `<target>` — the
daemonless equivalent of `docker manifest create`, with no Docker or buildx involved. Each
source's platform is read from its own image config. Add `--sign` to cosign-sign the index by
digest.

#### `--runtime` — pack with podman or nerdctl, not just docker ([#100](https://github.com/schubydoo/scratchsmith/pull/100))

`pack --runtime <docker|podman|nerdctl>` (and the matching `runtime` key in `scratchsmith.toml`)
selects the container engine for the default load sink and the `--smoke` run, so podman/nerdctl
users can pack without Docker. It defaults to `docker`; the daemonless sinks (`--oci-archive`,
`--push`) never invoke a runtime and are unaffected.

#### `:toolbox` image — run `pack` inside a container ([#101](https://github.com/schubydoo/scratchsmith/pull/101))

A new `ghcr.io/schubydoo/scratchsmith:toolbox` image bundles the full `pack` toolchain (ldconfig,
strip, syft, grype, cosign, upx, tini, and the docker CLI) on a Wolfi base, so `scratchsmith pack`
runs *inside* a container — unlike the minimal `FROM scratch` release image, which can only run
`--version`/`lint`/`doctor`. It's cosign-signed and multi-arch, published on release with
`:toolbox` / `:X.Y.Z-toolbox` tags. Prefer the daemonless `--push` / `--oci-archive` sinks in CI;
the default `docker load` sink needs a mounted (root-equivalent) docker socket.

### Fixes

#### Stamp the host architecture into the image config ([#93](https://github.com/schubydoo/scratchsmith/pull/93))

The generated image config previously always recorded `architecture: amd64`. Packing on an
arm64 host therefore produced an image mislabeled as amd64, which runtimes could refuse to run
and which broke multi-arch image indexes. Scratchsmith now records the real host architecture
(`amd64`, `arm64`, …), so a per-arch CI matrix produces correctly-labeled images.

## 1.0.0 (2026-08-27)

### Features

- The GitHub Action now exposes `entrypoint`, `cmd`, `env`, `workdir`, `label`, `healthcheck`, `upx`, `sbom-file`, `scan`, `scan-fail-on`, and `max-size` as first-class inputs, each mapping to the `pack` flag of the same name (previously reachable only through the `args` escape hatch). `scan`/`scan-fail-on` fail fast with a clear message when grype is missing from the runner, mirroring the existing syft preflight for `sbom`. ([#87](https://github.com/schubydoo/scratchsmith/pull/87))
- `pack --label KEY=VALUE` writes OCI image labels and `pack --healthcheck <cmd>` sets the image `HEALTHCHECK` (exec form — it runs inside the scratch image, so it must name an executable present there). Both are repeatable and config-settable (`label` / `healthcheck`). ([#79](https://github.com/schubydoo/scratchsmith/pull/79))
- Added a one-line installer. `curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | bash` downloads the signed Linux release binary (amd64/arm64), verifies its SHA-256 against the cosign-signed `checksums.txt` (and checks the cosign signature itself when cosign is installed), and installs it; `bash -s -- --uninstall` removes it. Linux only — macOS/Windows fail fast with guidance to use a container or WSL2. ([#83](https://github.com/schubydoo/scratchsmith/pull/83))
- `pack --max-size <SIZE>` fails the build when the packed payload exceeds a budget — e.g. `12MB`, `512KiB`, or a bare byte count (decimal K/M/G are ×1000, binary Ki/Mi/Gi are ×1024). Config-settable as `max-size`. ([#80](https://github.com/schubydoo/scratchsmith/pull/80))
- Every release now ships a CycloneDX SBOM of Scratchsmith's own dependency graph (`scratchsmith-v<ver>.cdx.json`, generated by syft from `Cargo.lock`). It's listed in `checksums.txt`, so the existing cosign signature and SLSA provenance cover it too. ([#75](https://github.com/schubydoo/scratchsmith/pull/75))
- Scratchsmith declares its stable API surface for 1.0. The CLI flags, `scratchsmith.toml` keys, the `--format json` report schema (now pinned by a golden test), and exit codes are covered by Semantic Versioning — a breaking change to any of them requires a new major version. See the new **Stability** section in the README. Human-readable text, log output, and exact image bytes are explicitly not frozen. ([#82](https://github.com/schubydoo/scratchsmith/pull/82))
- `pack --scan` vulnerability-scans the packed rootfs with grype (reusing the SBOM when `--sbom` is set, else scanning the rootfs), and `--scan-fail-on <severity>` fails the build on a finding at or above that severity. The report includes vulnerability counts by severity, and `doctor` reports whether `grype` is available. ([#78](https://github.com/schubydoo/scratchsmith/pull/78))

## 0.2.2 (2026-08-26)

### Features

- `scratchsmith.toml` now covers every packing flag, and supports named `[profile.<name>]` sections selectable with `pack --profile <name>` (layered over the base config, CLI flags still win) — so a `[profile.ci]` can set strip/sbom/sign/push together. ([#71](https://github.com/schubydoo/scratchsmith/pull/71))
- `pack --upx` compresses the packed binary with UPX (it self-decompresses at runtime); the size report shows the delta, and `doctor` reports whether `upx` is available. ([#69](https://github.com/schubydoo/scratchsmith/pull/69))

## 0.2.1 (2026-08-26)

### Fixes

- Automate crates.io publishing with OIDC trusted publishing, and fix the logo so it renders on the crates.io page. ([#66](https://github.com/schubydoo/scratchsmith/pull/66))

## 0.2.0 (2026-08-25)

### Features

#### The daemonless & supply-chain features, under their intended version ([#46](https://github.com/schubydoo/scratchsmith/pull/46))

The daemonless output (`--oci-archive`, `--push`), Docker identity-token authentication, and
image signing (`--push --sign`) are the substance of this release. They first shipped in 0.1.4,
which was cut in error under a patch version; 0.2.0 re-releases the identical code under the
minor version those features warrant. **No code changed between 0.1.4 and 0.2.0** — pin to
0.2.0 (or later).

## 0.1.4 (2026-08-25)

### Features

#### `--push` now authenticates with Docker identity-token credentials ([#41](https://github.com/schubydoo/scratchsmith/pull/41))

Registries that hand out an **identity token** at `docker login` (an OAuth2 refresh token)
now work with `--push`. Previously only username/password credentials were used and an
identity token fell back to an anonymous, failing push. Scratchsmith now runs the
`grant_type=refresh_token` exchange against the registry's token endpoint itself — reading the
`WWW-Authenticate` realm from `/v2/` and trading the identity token for a short-lived bearer
access token — because `oci-client` only performs that exchange for Basic credentials. The
common username/password path is unchanged.

#### `--oci-archive <file>` — daemonless OCI image output (Task 5.1) ([#34](https://github.com/schubydoo/scratchsmith/pull/34))

`scratchsmith pack --oci-archive img.tar ./app` writes a standard **OCI image-layout**
tarball (`oci-layout` + `index.json` + content-addressed `blobs/sha256/*`) with **no Docker
daemon** — the first half of the daemonless sink. The blobs are the exact same reproducible
layer + config the docker-load path uses, so the image is byte-identical; it's consumable by
`skopeo`, `buildah`, and any OCI-aware tooling (and by `docker load` where the containerd
image store is enabled). Direct registry push (Task 5.2) is next.

#### `--sign` — cosign-sign the image `pack` produces ([#43](https://github.com/schubydoo/scratchsmith/pull/43))

`scratchsmith pack --push <ref> --sign` keyless-signs the pushed image **by digest** with
cosign, and `--sbom --sign` additionally attaches the SBOM as a signed `cosign attest`
attestation (CycloneDX or SPDX, matching `--sbom-format`). Signing targets the exact digest the
push returns, so it's immune to a tag being moved afterwards. `--sign` requires `--push` (cosign
signs a registry image), and the signature is `cosign verify`-able — proven end-to-end by the
`push-auth-smoke` workflow. This closes the last gap in the supply-chain story: not just signed
release *artifacts*, but a signature on the image scratchsmith itself builds.

#### `--push <ref>` — daemonless registry push (Task 5.2) ([#36](https://github.com/schubydoo/scratchsmith/pull/36))

`scratchsmith pack --push ghcr.io/you/app:latest ./app` pushes the assembled image
**straight to a registry with no Docker daemon** — the config + layer blobs and the manifest
go up over HTTPS (via `oci-client`), blobs the registry already has are skipped, and
credentials come from your local `docker login`. Together with `--oci-archive`, this completes
the daemonless sink: you can pack **and publish** an image without ever touching a Docker
daemon. (A localhost registry is treated as plain-HTTP, matching Docker's insecure-localhost
default.)

## 0.1.3 (2026-08-24)

### Features

#### Homebrew tap — `brew install schubydoo/scratchsmith/scratchsmith` ([#30](https://github.com/schubydoo/scratchsmith/pull/30))

Scratchsmith is now installable via a Homebrew tap (Linux amd64/arm64, from the signed
release tarballs). The formula (`Formula/scratchsmith.rb`) is regenerated from each
release's cosign-verified `checksums.txt` by `packaging-bump.yml`, which opens an
auto-merging PR; that merge dispatches the [tap](https://github.com/schubydoo/homebrew-scratchsmith)
to mirror it — so `brew upgrade` tracks releases hands-free.

## 0.1.2 (2026-08-24)

### Features

#### GitHub Action — `pack` in CI with no shell glue ([#27](https://github.com/schubydoo/scratchsmith/pull/27))

A composite `schubydoo/scratchsmith` action downloads the signed release binary for the runner,
verifies it against the release checksums, and runs `pack`. Inputs map to the real pack flags —
`sbom`, `strip`, `user` (non-root by default), `output`, `smoke`, `ca-certs`/`tz`/`init`, `include`,
plus an `args` escape hatch — and it exposes `image`, `rootfs`, and the full JSON `report` as
outputs. An optional `push` input tags and pushes the built image (after your own registry login).

```yaml
- uses: schubydoo/scratchsmith@v0.1.2
  with:
    binary: ./dist/app
    strip: true
    smoke: true
```

## 0.1.1 (2026-08-24)

### Fixes

#### Docs — install from signed releases, verification steps, and post-launch status ([#25](https://github.com/schubydoo/scratchsmith/pull/25))

The README and docs site now cover installing from the signed release binaries (amd64/arm64) and
the GHCR image, add a **Verifying releases** section (`cosign` + `gh attestation verify`), and
correct the pre-release "not published / signing planned" wording now that v0.1 ships signed,
published releases. The remaining "signing" gap — signing the image `pack` itself produces — is
called out precisely (it needs the daemonless registry push).

## 0.1.0 (2026-08-24)

### Features

#### Initial release — pack prebuilt dynamic glibc binaries into `FROM scratch` images ([#22](https://github.com/schubydoo/scratchsmith/pull/22))

Scratchsmith takes a dynamically linked glibc ELF and produces a minimal, non-root
`FROM scratch` OCI image — no Dockerfile, no static-linking prerequisite. v0.1.0 ships:

- **`ld.so`-faithful dependency resolution** — RPATH/RUNPATH/`$ORIGIN`, the interpreter, and
  versioned soname symlinks, resolved the way the dynamic linker does.
- **glibc pieces nothing else stages** — NSS modules, a working `nsswitch.conf`, and minimal
  `passwd`/`group`, so name-service lookups (`getent hosts`) work inside scratch.
- **Non-root by default** (UID 65532) with reproducible layers.
- **`pack`** — assemble the image (loaded via `docker load`), or stage the rootfs with
  `--no-build --output` (no daemon needed), plus symbol strip (`--strip`), a size report, and a
  smoke-run (`--smoke`).
- **`lint`** — ELF hardening report (PIE/RELRO/NX/canary/FORTIFY), gate a build with `--fail-on`.
- **`doctor`** — probe for optional external tools (syft, strip, tini, …).
- **SBOM generation** — `--sbom` in CycloneDX or SPDX (via syft).
- **`dlopen` gap detection** with an `--include` escape hatch to force-stage extra libraries.
- **Runtime extras** — CA certs (`--ca-certs`), timezone (`--tz`), init/tini (`--init`).
- **Config file** (`scratchsmith.toml`) and JSON output (`--format json`).
- **Shell completions** — `--completions bash|zsh|fish`.
- **amd64 and arm64** binaries.

Dynamic musl/Alpine binaries are rejected loudly (glibc first; a musl backend is a future goal).
The daemonless OCI-archive + registry-push sink is the next milestone — today the image is handed
to your local Docker daemon via `docker load`.
