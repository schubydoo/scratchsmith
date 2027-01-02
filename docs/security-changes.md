# Security changes

Each case on this page closed a security hole, or kept one closed, in a minor or patch release, without a
deprecation first. [Refused without a deprecation cycle](deprecations.md#refused-without-a-deprecation-cycle)
gives the rule.

When you upgrade, read [Upgrade within 2.x](deprecations.md#upgrade-within-2x) first. You need the table below,
which has every change, only if a job fails, prints a new warning or gives another result, and no row there names
the cause.

## The cases by version

**Read the rows for your command or flag whose version is newer than the one you used before.** Read the rows
for `--scan-fail-on` also if you use `--scan` with a `fail-on-severity` in the project's grype configuration.
Each row links to its case, which says what else the change can hit and what to do. The last column is the exit
code for such an input since that version. `none` means that nothing fails.

| Version | Command | What is refused or changed | Exit code |
|---|---|---|---|
| 2.10.0 | `unpack` | [A lower directory that a layer deletes or replaces, and then makes again](#a-whiteout-or-entry-that-runtimes-place-differently) | `1` |
| 2.9.4 | `pack` | `--scan-fail-on`: [a Nix database that an I/O error can hide](#nix-database-that-an-io-error-can-hide) | `1` |
| 2.9.3 | `graph` | With `--sysroot`, a [search path file of musl's loader over 1 MiB](#sysroot-musl-path-file-past-its-limit) | `1` |
| 2.9.2 | `verify` | [An empty identity or issuer](#an-empty-identity-or-issuer), whatever version of cosign you have | `1` |
| 2.9.2 | `pack` | `--oci-archive`: a replaced archive that [cannot keep the group or ACL of the old file](#an-oci-archive-that-cannot-keep-the-group-or-acl-of-the-old-file) can get fewer permissions | warning |
| 2.9.2 | `unpack` | `privileged_paths` keeps the setuid and setgid bits of [a file that a later layer links again](#a-setuid-file-that-a-later-layer-links-again) | warning |
| 2.9.2 | `unpack` | [Another directory in place of a new one](#a-target-directory-that-another-user-changes-while-unpack-runs) can stop `unpack` also if no layer lists the new one | `1` |
| 2.9.1 | `pack`, `index`, `verify` | [A registry with `https` that leads to a plain `http` address](#an-https-registry-that-leads-to-a-plain-http-address), by some redirects or as its token server | `1`, or a warning if the command can go on |
| 2.9.1 | `pack`, `index`, `verify` | [A manifest or image config over 16 MiB](#a-manifest-or-image-config-over-16-mib-from-a-registry) from a registry, or some token answers over 16 MiB if the registry needs the token. For `pack`, only the second | `1` |
| 2.7.7 | `pack` | `--scan-fail-on`: [a copy in `$TMPDIR` that grype could not read back](#scan-fail-on-file-not-checked) | `1` |
| 2.7.7 | `pack` | `--scan-fail-on`: [a Nix database](#a-nix-database-that-does-not-fit-in-tmpdir) that grype could not copy to `$TMPDIR`, or did not read | `1` |
| 2.7.7 | `pack` | `--scan-fail-on`: [a grype configuration that is added to the project during the scan](#a-project-entry-that-grype-reads-in-place-of-the-image) | `1` |
| 2.7.6 | `pack`, `graph` | With `--sysroot`, a glibc library found only through a [search path that expands past 4 MiB](#an-elf-whose-names-exceed-what-any-loader-opens) is missing | `1` |
| 2.7.6 | `pack`, `graph` | A library in the `--sysroot` root no longer takes a file from [a folder outside](#sysroot-path-that-leads-out-of-the-root) that only it names | `1`, or a warning if another copy is found |
| 2.7.6 | `pack` | A `--sysroot` package lookup or `os-release` has [limits on time, memory and size](#sysroot-package-lookup-past-its-limit) | `1` with an explicit `sbom` or `image`, else a warning |
| 2.7.6 | `pack` | `--scan-fail-on`: [any other error that stops grype's copy of a file](#scan-fail-on-file-not-checked) fails the pack | `1` |
| 2.7.6 | `pack` | `--scan-fail-on`: [a Nix database that does not fit in `$TMPDIR`](#a-nix-database-that-does-not-fit-in-tmpdir) | `1` |
| 2.7.6 | `pack` | [A project entry in place of the image](#a-project-entry-that-grype-reads-in-place-of-the-image): one added after the check no longer counts | none |
| 2.7.6 | `pack` | `--no-build --output`: [another user's directory or link](#output-directory-that-changes-while-pack-runs) in place of one just made | `1` |
| 2.7.6 | `unpack` | The mode of a hard link no longer reaches [a file that another user puts there](#a-target-directory-that-another-user-changes-while-unpack-runs) | none, or `1` if another directory took the place of a new one |
| 2.7.6 | `unpack` | An image where a directory [replaces a symlink of a lower layer](#a-whiteout-or-entry-that-runtimes-place-differently), as podman writes, unpacks again | `0` |
| 2.7.5 | `pack`, `graph` | A musl library found only through a [search path over 4096 bytes](#an-elf-whose-names-exceed-what-any-loader-opens) is missing | `1` |
| 2.7.5 | `pack`, `graph`, `lint` | An ELF whose [program headers do not have the standard size](#an-elf-that-the-loader-can-read-in-another-way) | `1` |
| 2.7.5 | `pack`, `graph` | With `--sysroot`, a relative `--include` or `$ORIGIN` library no longer goes [through the root to a host file](#sysroot-path-that-leads-out-of-the-root) | `1` |
| 2.7.5 | `pack` | [Relative paths in your own syft or grype configuration](#scanner-configuration-in-the-working-directory) that no longer start where you run `pack` | warning |
| 2.7.5 | `pack` | Scan in the output directory: [a project entry that grype reads in place of the image](#a-project-entry-that-grype-reads-in-place-of-the-image) | `1` |
| 2.7.5 | `unpack` | A [whiteout that names no file](#a-whiteout-or-entry-that-runtimes-place-differently), a path through a link in an AUFS directory, and overlay attributes | `1` |
| 2.7.5 | `unpack` | A layer with a [newline in a PAX value](#a-malformed-repeated-or-empty-pax-record-in-a-layer) now unpacks, unless Docker reads it another way | `0` |
| 2.7.5 | `unpack` | A layer over [4,000,000 files and directories](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds) is normally refused before it changes anything | `1`, as before |
| 2.7.5 | `unpack` | The mode of a directory no longer goes [through a link that another user puts there](#a-target-directory-that-another-user-changes-while-unpack-runs) | none |
| 2.7.4 | `lint` | A RELRO entry that [protects no page](#a-binary-whose-relro-entry-protects-no-page) counts as no RELRO | `1` with `--fail-on no-relro` or `partial-relro` |
| 2.7.4 | `pack`, `graph`, `lint` | A crafted ELF that [the loader can read in another way](#an-elf-that-the-loader-can-read-in-another-way) | `1` |
| 2.7.4 | `pack`, `graph` | With `--sysroot`, a path through your own link into the root no longer [reaches a host file](#sysroot-path-that-leads-out-of-the-root) | `1` |
| 2.7.4 | `pack` | `--scan-fail-on`: [a `/gomodule-` path, or a very long archive name](#scan-fail-on-file-not-checked), that grype could not copy | `1` |
| 2.7.4 | `verify` | [Cosign variables that replace what `verify` checks](#cosign-variable-in-verify), such as `COSIGN_KEY`, no longer apply | `1` |
| 2.7.3 | `pack` | `--push --sbom --sign`: [a cosign that cannot read the private folder](#sign-with-a-private-sbom), such as one in a container | `1` |
| 2.7.3 | `pack`, `index`, `verify` | [A registry behind redirects](#login-after-a-second-redirect) gets no login after a redirect to another address | `1` |
| 2.7.3 | `pack`, `index` | `--sign`: [a registry whose `Docker-Content-Digest` header names another digest](#sign-with-another-digest-in-the-header) | `1` |
| 2.7.3 | `verify` | [An image with an attestation and no signature](#an-image-with-an-attestation-and-no-signature) | `1` |
| 2.7.3 | `verify` | [An identity pattern such as `^a&#124;b`](#an-identity-pattern-with-an-alternative-that-is-not-anchored): each alternative matches only from the start | `1` |
| 2.7.2 | `pack` | More crafted libraries whose [soname has a `..` part](#soname-with-a-dot-dot-part) | `1` |
| 2.7.2 | `pack` | A library directory with [a line break in its name](#library-directory-with-a-line-break) is left out. `ldconfig` has a 5-minute limit | warning, or `1` past the limit |
| 2.7.2 | `lint` | A binary that a kernel can load by [another layout than it declares](#a-binary-that-loads-by-another-layout-than-it-declares) | `1` |
| 2.7.2 | `pack` | `--no-build`: staged files [lose their setuid, setgid and sticky bits](#setuid-file-in-a-no-build-rootfs) | warning |
| 2.7.2 | `pack` | [A syft or grype configuration where you run `pack`](#scanner-configuration-in-the-working-directory) is not read, except `fail-on-severity` | warning, or `1` |
| 2.7.2 | `pack` | `--sbom`: [a link at the default `sbom.json`](#link-at-the-default-sbom-path) is replaced, not followed | warning, or `1` |
| 2.7.2 | `pack` | `--sbom`, `--scan`: [a file that its owner cannot read](#scan-file-without-owner-read) now counts | `1` with `--scan-fail-on` |
| 2.7.2 | `pack` | `--scan-fail-on`: [files behind a kept link with a `..` part](#scan-with-a-dot-dot-link) now count | `1` |
| 2.7.2 | `unpack` | A [second image in `manifest.json`](#an-oci-archive-whose-manifestjson-names-another-image) for the platform in `index.json`, or one name for two images in `index.json` | `1` |
| 2.7.2 | `unpack` | [Image JSON](#image-json-with-a-key-in-another-case-or-a-key-given-twice) with `annotations` or a `rootfs` key in another case, and the applied image's config in every run | `1` |
| 2.7.2 | `unpack` | An [image config over 4 MiB](#an-image-index-manifest-or-config-over-4-mib), also without `--platform` or a `manifest.json` | `1` |
| 2.7.2 | `unpack` | An archive that [starts with compressed data](#an-archive-whose-first-bytes-are-compressed-data) | `1` |
| 2.7.2 | `unpack` | A layer that is [not the one in the image config](#a-layer-that-the-image-config-does-not-name). A config without a list warns | `1` or warning |
| 2.7.2 | `unpack` | A [PAX global header whose name a runtime acts on](#a-pax-global-header-whose-name-a-runtime-acts-on). An absent directory only warns | `1` or warning |
| 2.7.2 | `unpack` | A hard link whose mode, owner or name [differs from its AUFS file](#a-hard-link-that-differs-from-its-aufs-file) | `1` |
| 2.7.2 | `unpack` | A [character device 0:0](#a-character-device-with-the-number-00) in a layer | `1` |
| 2.7.2 | `unpack` | The [limits on paths](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds) also count PAX global headers, and the 64 MiB one device, FIFO and AUFS files | `1` |
| 2.7.1 | `pack`, `graph` | A library names [a file that is not an ELF](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module), and only its `--include` lets the pack pass | warning |
| 2.7.1 | `pack` | A `--sysroot` package database with [a special file, over 4 GiB or with no place for a copy](#sysroot-package-database) | `1` with an explicit `sbom` or `image`, else a warning |
| 2.7.1 | `pack`, `index`, `verify` | [A password for an `http` realm, or a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect), if only a later `/v2/` answer names the realm | `1` |
| 2.7.1 | `unpack` | An archive with [an entry beneath a link](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way), too many links, or `repositories` without `manifest.json` | `1` |
| 2.7.1 | `unpack` | An archive whose [tar headers Docker reads another way](#an-oci-archive-whose-tar-headers-docker-load-reads-another-way), such as a PAX sparse blob | `1` |
| 2.7.1 | `unpack` | A layer with [a long name or PAX header over 1 MiB](#an-archive-entry-or-a-piped-archive-with-no-size-limit) | `1` |
| 2.7.1 | `unpack` | A [zero byte in a name](#a-layer-entry-that-a-container-runtime-reads-another-way) or in the target of a link | `1` |
| 2.7.1 | `unpack` | A path with [more than 1,024 parent directories](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds), or more than 256 MiB of paths in a layer | `1` |
| 2.7.0 | `pack` | NSS modules that the shipped libc cannot load, because [libc changed during the pack](#a-library-loader-or-included-file-swapped-while-pack-runs) | `1` |
| 2.7.0 | `pack go` | With `--cgo`, a library is no longer found [through the temporary directory of the build](#library-through-the-directory-of-a-go-build) | `1` |
| 2.7.0 | Action, `install.sh` | [A `checksums.txt` signed from another branch than `main`](#checksums-signed-from-another-branch) | install fails |
| 2.7.0 | `pack` | `--smoke`: [a library version that the program needs only weakly](#smoke-run-whose-loader-refused-a-library-version) passes again | `0` |
| 2.7.0 | `pack` | `--scan-fail-on`: [a file that grype could not unpack or copy](#scan-fail-on-file-not-checked) in `$TMPDIR` | `1` |
| 2.7.0 | `pack` | `--no-build --output`: [another user changes the directory](#output-directory-that-changes-while-pack-runs) while `pack` runs | `1` |
| 2.7.0 | `unpack` | A [PAX global header between an extension header and its entry](#a-pax-global-header-between-an-extension-header-and-its-entry), in a layer or in the archive itself | `1` |
| 2.6.5 | `pack` | A binary or `--add-binary` file that [changes while `pack` runs](#a-library-loader-or-included-file-swapped-while-pack-runs) no longer ships without its libraries | `1` if written in place |
| 2.6.5 | `pack` | [An `--oci-archive` to a stream in GitHub Actions](#an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions), such as a pipe, that holds a workflow command | `1` |
| 2.6.4 | `pack` | An ELF with [more than 65536 `DT_SONAME` entries](#an-elf-with-more-than-65536-dt_soname-entries-to-check) to check | `1` |
| 2.6.3 | `pack` | A file that is [written in place while `pack` runs](#a-library-loader-or-included-file-swapped-while-pack-runs) | `1` |
| 2.6.3 | `pack`, `index`, `verify` | [A login challenge with a hidden or repeated realm](#a-registry-login-challenge-with-a-hidden-or-repeated-realm) can lead to another realm, or fail | `1` |
| 2.6.3 | `unpack` | An [image index, manifest or config over 4 MiB](#an-image-index-manifest-or-config-over-4-mib) | `1` |
| 2.6.3 | `unpack` | An archive file that [changes while `unpack` runs](#an-archive-file-that-changes-while-unpack-runs) | `1` |
| 2.6.2 | `pack` | `--deny`, `--require` and the libc and version checks no longer read [a library swapped during the pack](#a-library-loader-or-included-file-swapped-while-pack-runs) | none |
| 2.6.2 | `pack` | With `--sysroot`, a kept link is [read inside the root](#sysroot-path-that-leads-out-of-the-root) | `1` if the root lacks the file |
| 2.6.2 | `unpack` | `unpack` [no longer holds the blobs](#an-archive-entry-or-a-piped-archive-with-no-size-limit) of an archive in memory | none |
| 2.6.1 | `pack`, `graph` | With `--sysroot`, a directory [swapped for a link during the run](#sysroot-path-that-leads-out-of-the-root) no longer leads to a host file | `1` if the root lacks the file |
| 2.6.1 | `pack`, `index`, `verify` | [A password for an `http` realm, or a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect), if Basic and Bearer share a header line | `1` |
| 2.6.1 | `unpack` | `--platform` that matches [two images under two names](#an-oci-archive-with-two-images-for-one-platform-under-two-names), such as `amd64` and `x86_64` | `1` |
| 2.6.0 | `pack` | An NSS module that is [not a regular file](#a-library-or-an-nss-module-that-is-not-a-regular-file) | `1` |
| 2.6.0 | `pack` | An NSS module that is [not an ELF](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module) | `1` |
| 2.6.0 | `pack` | An NSS module that is [not a shared object for the shipped libc](#an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module) | `1` |
| 2.6.0 | `pack`, `graph` | An ELF with [a name over 4096 bytes, over 65536 names, or over 1 MiB of names](#an-elf-whose-names-exceed-what-any-loader-opens) | `1` |
| 2.6.0 | `pack` | A library whose [soname has a `..` part](#soname-with-a-dot-dot-part), such as `../lib/libx.so` | `1` |
| 2.6.0 | `pack` | A library, loader or `--include` file [swapped while `pack` runs](#a-library-loader-or-included-file-swapped-while-pack-runs) no longer ships | none |
| 2.6.0 | `lint` | A binary with [any `PT_GNU_STACK` entry that makes the stack executable](#a-binary-whose-later-pt_gnu_stack-entry-makes-the-stack-executable) has no NX | `1` with `--fail-on no-nx` |
| 2.6.0 | `pack`, `graph` | With `--sysroot`, a link in the root [by host path](#sysroot-path-that-leads-out-of-the-root) or a relative loader path fails | `1` |
| 2.6.0 | `pack` | A `--sysroot` package database with [a link out of the root, or a directory that cannot be listed](#sysroot-package-database) | `1` with an explicit `sbom` or `image`, else a warning |
| 2.6.0 | `pack` | `--smoke`: [glibc refuses a library version](#smoke-run-whose-loader-refused-a-library-version) | `1` |
| 2.6.0 | `pack` | [A library on `--deny` that ships under another name](#denied-library-under-another-name), or by `--add-binary` | `1` |
| 2.6.0 | `pack` | [`--upx` with `--scan-fail-on` on a Go program](#upx-with-scan-fail-on-on-a-go-program) | `2` |
| 2.6.0 | `pack`, `index`, `verify` | [A password for an `http` realm, or across a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect) | `1` |
| 2.6.0 | `unpack` | An archive with [other names for `index.json` or `manifest.json`](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way), or a link, directory or sparse entry there | `1` |
| 2.6.0 | `unpack` | An archive whose [`manifest.json` names another image](#an-oci-archive-whose-manifestjson-names-another-image), or two images for one platform | `1` |
| 2.6.0 | `unpack` | [Image JSON](#image-json-with-a-key-in-another-case-or-a-key-given-twice) with a key in another case, or a key given twice | `1` |
| 2.6.0 | `unpack` | An archive with [a long name or PAX header over 1 MiB](#an-archive-entry-or-a-piped-archive-with-no-size-limit), or a pipe over 16 GiB, headers included | `1` |
| 2.6.0 | `unpack` | A layer [compressed another way than its media type says](#a-layer-whose-bytes-are-compressed-another-way-than-its-media-type-says) | `1` |
| 2.6.0 | `unpack` | A [repeated or empty PAX record](#a-malformed-repeated-or-empty-pax-record-in-a-layer), or a wrong `size` | `1` |
| 2.6.0 | `unpack` | Tar entries that [runtimes read another way](#a-layer-entry-that-a-container-runtime-reads-another-way), such as an old v7 header | `1` |
| 2.6.0 | `unpack` | Whiteouts and entries that [runtimes place differently](#a-whiteout-or-entry-that-runtimes-place-differently), such as a file beneath a lower symlink | `1` |
| 2.6.0 | `unpack` | A manifest of [more than 500 layers](#an-image-whose-layers-decompress-past-16-gib-in-all). Each listing of a layer counts at least its stored size | `1` |
| 2.6.0 | `unpack` | More than [4,000,000 files](#an-image-that-makes-more-files-or-longer-paths-than-any-image-holds), a path over 64 KiB, or too many new directories or path records | `1` |
| 2.0.3 | `pack`, `index` | [An identity token for an `http` realm, or across a redirect](#an-identity-token-sent-to-an-http-realm-or-across-a-redirect) | `1` |
| 2.0.3 | `unpack` | An archive with [two `index.json` files](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way) | `1` |
| 2.0.3 | `unpack` | A [whiteout that climbs above the image root](#a-whiteout-that-climbs-above-the-image-root). Others with `..` now delete their file | `1` |
| 2.0.2 | `unpack` | Layers of [more than 16 GiB in all](#an-image-whose-layers-decompress-past-16-gib-in-all) once decompressed | `1` |
| 2.0.1 | `unpack` | Every [gzip member](#a-gzip-layer-of-more-than-one-member) of a layer is read. Other bytes after the last are refused | `1` |
| 2.0.1 | `unpack` | A layer with [data after its end](#a-layer-with-data-after-its-end-or-cut-short). One cut short changes nothing | `1` |
| 2.0.1 | `unpack` | A [sparse entry](#a-sparse-entry-in-a-layer) in a layer | `1` |
| 2.0.1 | `unpack` | A [malformed PAX record](#a-malformed-repeated-or-empty-pax-record-in-a-layer) in a layer | `1` |
| 1.8.0 | `pack`, `graph` | A library that is [a FIFO, a device or a socket](#a-library-or-an-nss-module-that-is-not-a-regular-file) is refused, and an `--include` pipe over 256 MiB | `1` |
| 1.8.0 | `pack`, `graph` | A library or loader that is [not an ELF](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module) | `1` |
| 1.8.0 | `pack`, `graph` | A library or loader that is [an ELF of the wrong type](#an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module), such as a core dump | `1` |
| 1.8.0 | `unpack` | A [blob over 2 GiB plus 2 MiB](#an-archive-entry-or-a-piped-archive-with-no-size-limit) (since 2.11.0, over 16 GiB plus 16 MiB), or a piped archive over 16 GiB | `1` |

The cases follow, by topic. Select the title of a case to open it. **Changed in** names every version that
closed or changed a part of the case. **Before** says how it was before the first of them, unless it names a
later version.

## The binary, its libraries and the NSS modules

NSS modules are the plugins that glibc loads by name to look up users and hosts. `pack` stages them in the
image.

<details markdown="1">
<summary markdown="block">

<a id="a-library-or-an-nss-module-that-is-not-a-regular-file"></a>
<a id="a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module"></a>
<a id="an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module"></a>

### A library, loader or NSS module that the image's loader cannot load

</summary>

- **Changed in:** 1.8.0, 2.6.0 and 2.7.1
- **Before:** through 1.7.2, a library name or the program interpreter (`PT_INTERP`) could lead to any host
  file, such as `~/.docker/config.json` or a core dump, which then shipped in the image. The read of a FIFO
  or a device could wait forever. Through 2.5.0, `pack` copied whatever sat at the name of an NSS module.
- **Now:** `pack` and `graph` exit `1` for a library that is not a regular file, or that is a program built
  without PIE. They also do for a library or loader that is not an ELF, or that is a core dump or an object
  file. `pack` does so for such an NSS module too, and for one that is built for another architecture than
  libc.
- **Also hits:** a FIFO or device that you name with `--include`. `pack` does not stage it and exits `1`.
  `graph --include <(cat libplugin.so)` works up to 256 MiB, and exits `1` past that. With no writer, both
  wait until you stop them.
- **What to do:** name a real library in the binary, and a regular file with `--include`. If the program
  needs no name lookups, leave an NSS module out with `--nss`. A data file from `--include` still stages. If
  a library deeper in the tree names it too, a warning says that the program can fail to start. An ELF that
  the loader cannot load also still stages from `--include`, unless the binary itself names it too.

</details>

<details markdown="1">
<summary markdown="block">

### An ELF whose names exceed what any loader opens

</summary>

- **Changed in:** 2.6.0, 2.7.5 and 2.7.6
- **Before:** through 2.5.0, the names in a small crafted file could make scratchsmith use gigabytes of
  memory. Through 2.7.5, so could a search path that `$ORIGIN` makes longer.
- **Now:** `pack` and `graph` exit `1` for an ELF with a name, or one path of its search list, over 4096
  bytes, more than 65536 names, or more than 1 MiB of names. They skip a path that `$ORIGIN` makes longer
  than 4096 bytes (musl) or 4 MiB (glibc with `--sysroot`). A library that only such a path leads to is
  missing: exit `1`.
- **Also hits:** nothing known. A real binary has tens of names.
- **What to do:** link the file with a shorter `RUNPATH`. Do so too if a warning says that musl skips a
  path, which it does past 511 bytes with the library's name. The exit code is then `0`.

</details>

<details markdown="1" id="soname-with-a-dot-dot-part">
<summary markdown="block">

### A library whose soname has a `..` part

</summary>

- **Changed in:** 2.6.0 and 2.7.2
- **Before:** through 2.5.0, a library's soname such as `../../../bin/sh` could make `ldconfig` replace a
  file elsewhere in the image or, in a pack without root, on the host. Through 2.7.1, a few crafted
  sonames still could.
- **Now:** `pack` refuses such a soname and exits `1`, if the image is a glibc image for the host's
  architecture. A musl image, or one for another architecture, gets no such link.
- **Also hits:** a library whose build passed an output path such as `../lib/libx.so` as the soname.
- **What to do:** rebuild the library with a plain soname, or leave the file out. If the program opens it
  by its path, add it and the libraries that it needs with `--add-file`, which gives them no link and no
  entry in the loader's cache. A soname with a `/` and no `..` still packs, but gets no link.

</details>

<details markdown="1" id="library-directory-with-a-line-break">
<summary markdown="block">

### A library directory whose name holds a line break

</summary>

- **Changed in:** 2.7.2
- **Before:** through 2.7.1, a line break in the name of a library directory added lines to the image's
  `/etc/ld.so.conf`, which the host's `ldconfig` followed. It could run forever, or show text from a host
  file in an error.
- **Now:** `pack` leaves such a directory out, and warns if the loader may miss a library there.
  Such a directory is [deprecated](deprecations.md#deprecated-input-shapes) since 2.8.0.
  `ldconfig` also has a limit of 5 minutes, and past it `pack` exits `1`.
- **Also hits:** a valid pack on a very slow host or disk can reach the 5 minutes.
- **What to do:** rename the directory. For the time limit, which no option changes, pack on a faster host
  or with `TMPDIR` on a faster disk.

</details>

<details markdown="1">
<summary markdown="block">

### An ELF with more than 65536 `DT_SONAME` entries to check

</summary>

- **Changed in:** 2.6.4
- **Before:** through 2.6.3, the check for [a soname with a `..` part](#soname-with-a-dot-dot-part) could
  use more memory than the size of a crafted file.
- **Now:** the check uses a fixed amount of memory, and `pack` exits `1` for a file with more than 65536
  `DT_SONAME` entries to check.
- **Also hits:** nothing known. A library has one such entry. If a file is refused, leave it out of the
  image.

</details>

<details markdown="1" id="a-library-loader-or-included-file-swapped-while-pack-runs">
<summary markdown="block">

### A binary, library, loader or included file swapped or written in place while `pack` runs

</summary>

- **Changed in:** 2.6.0, 2.6.2, 2.6.3, 2.6.5 and 2.7.0
- **Before:** through 2.6.5, `pack` read some files more than once. If someone else, or a build that was
  still running, changed one in between, the changed file could ship or pass a check such as `--deny`.
- **Now:** a swap at the path of a file that `pack` holds open changes nothing. `pack` exits `1` if a
  file was written in place, or if a copy differs from what it checked, and removes the refused copy.
- **Also hits:** a `touch` of a file during the pack. A write that leaves the size and the modification
  time as they were is not seen.
- **What to do:** pack again once the write is done.

</details>

<details markdown="1" id="library-through-the-directory-of-a-go-build">
<summary markdown="block">

### A library found through the temporary directory of a Go build

</summary>

- **Changed in:** 2.7.0
- **Before:** through 2.6.5, `pack go --cgo` read `$ORIGIN` and relative paths in the program's library
  search path from the temporary directory of the build. So by default `$ORIGIN/../../lib` was `/tmp/lib`,
  where every local user can put a library.
- **Now:** `pack` reads both from `/usr/local/bin`, the program's directory in the image. A library that
  is only in the old place is unresolved, and the pack exits `1`. A relative `--include` path has [a
  deprecation](deprecations.md#go-relative-include) instead.
- **Also hits:** a library that you put in `$TMPDIR/lib` yourself.
- **What to do:** install it where the search path leads from `/usr/local/bin`, or in a default library
  directory such as `/usr/lib`.

</details>

<details markdown="1">
<summary markdown="block">

### A binary whose later `PT_GNU_STACK` entry makes the stack executable

</summary>

- **Changed in:** 2.6.0
- **Before:** through 2.5.0, `lint` read only the first `PT_GNU_STACK` entry, but the kernel and the
  loader use the last. So a binary with an executable stack could pass `--fail-on no-nx`.
- **Now:** if any such entry makes the stack executable, `lint` reports no NX, and `--fail-on no-nx` exits
  `1`.
- **Also hits:** nothing known. Linkers write a single entry.

</details>

<details markdown="1">
<summary markdown="block">

### A binary whose RELRO entry protects no page

</summary>

- **Changed in:** 2.7.4
- **Before:** through 2.7.3, `lint` counted a `PT_GNU_RELRO` entry that makes no page read-only. So a
  binary with no protection passed `--fail-on no-relro`, and could pass `--fail-on partial-relro`.
- **Now:** `lint` reports `RELRO: none` for such a binary, and both gates exit `1`.
- **Also hits:** nothing known. Linkers write one entry, which leaves at least one page.

</details>

<details markdown="1">
<summary markdown="block">

<a id="a-binary-that-loads-by-another-layout-than-it-declares"></a>

### An ELF that the loader can read in another way

</summary>

- **Changed in:** 2.7.2, 2.7.4 and 2.7.5
- **Before:** through 2.7.4, the kernel or the loader could read a crafted ELF in another way than
  scratchsmith. So the image and the report could miss what the program loads. `lint --fail-on` could pass
  for hardening that the running program does not have.
- **Now:** `pack`, `graph` and `lint` exit `1` for such a file, and `lint` prints no report for it. Examples are
  a second, different loader path (`PT_INTERP`), or another layout (32-bit or 64-bit, and the byte order)
  than the one that a kernel loads it by. `pack` and `graph` check the libraries and the loader too.
- **Also hits:** a program with an absolute loader path that is not UTF-8, and rarely a genuine 64-bit file of about
  12 GiB or more. An x32 program is not refused.
- **What to do:** link the program with a loader path in UTF-8. If the large file has debug info or symbols,
  strip it, or run `lint` on a stripped copy.

</details>

## A sysroot

<details markdown="1" id="sysroot-path-that-leads-out-of-the-root">
<summary markdown="block">

### A `--sysroot` path that leads out of the root

</summary>

- **Changed in:** 2.6.0, 2.6.1, 2.6.2, 2.7.4, 2.7.5 and 2.7.6
- **Before:** through 2.7.5, some paths under `--sysroot` went through the host, so `pack` could ship a
  host file and exit `0`.
- **Now:** a path under the root stays in it: an absolute link starts again at the root, and `..` stops
  there. If the root lacks the file, `pack` and `graph` exit `1`. A host file can still come from a
  folder that a program or a relative `--include` outside the root names. A loader path that is not
  absolute is [an unresolved dependency](deprecations.md#relative-loader-path). Until 3.0, one that is not UTF-8
  only gets [a warning](deprecations.md#loader-path-that-the-kernel-cannot-use).
- **Also hits:** four kinds of path that worked before. **What to do** for each:
    - A link in the root names a file by its host path, such as `/srv/root/app -> /srv/root/bin/app`: make
      the link relative, or name the real file.
    - A path goes through a link outside the root to a link in it that leads out: give the host file's
      path.
    - Beside a program outside the root, a path goes through a link in the root and then out with `..`,
      such as `../root/link/../../host/libfoo.so`: use a path through no link in the root.
    - A library in the root, found through a link of yours, needs a file in a folder outside the root that
      only it names: add the folder to the program's `RUNPATH` as a path from `$ORIGIN`, or copy the file
      into a directory in the root that the library searches. If the search finds another copy, a warning
      names both files, and the exit code stays `0`.

</details>

<details markdown="1" id="sysroot-package-database">
<summary markdown="block">

### A `--sysroot` package database that links out of the root or cannot be listed

</summary>

- **Changed in:** 2.6.0 and 2.7.1
- **Before:** through 2.5.0, a link in the root's package database could lead `--packages` to the host's
  database. Through 2.7.0, the database could make the host's rpm create files outside the root, or hold
  the pack forever.
- **Now:** the tool reads a private copy, and scratchsmith [refuses some
  databases](platforms.md#packages-from-the-database-of-the-root), such as one with a link out of the
  root or over 4 GiB. An explicit `sbom` or `image` in `--packages` (or the `packages` key) then exits
  `1`. Otherwise the pack warns and names no packages.
- **Also hits:** a directory that you cannot list, or no place with room for the copy. From 2.6.0 through
  2.7.7, also an absolute link to a file of the root itself. Since 2.8.0, that file is read.
- **What to do:** put the real file in place of the link, make the directory readable, or set `TMPDIR` to
  a directory with room. Or pack with `--packages none`.

</details>

<details markdown="1" id="sysroot-package-lookup-past-its-limit">
<summary markdown="block">

### A `--sysroot` package lookup or `os-release` past its limit

</summary>

- **Changed in:** 2.7.6
- **Before:** through 2.7.5, a crafted package database under the root could hold the pack forever, and an
  `os-release` of any size was copied to the image.
- **Now:** the lookup has limits:
    - 5 minutes, and 5 more for the `rpmdb --importdb` that writes the records
    - 256 MiB of memory for `rpm` or `rpmdb`, and 2 GiB for `dpkg-query`
    - 32 MiB of output from one run, and 256 MiB of package headers from `rpmdb`
    - 1 MiB for the root's `os-release`, which `--packages report` does not read

    Past a limit, an explicit `sbom` or `image` in `--packages` (or the `packages` key) exits `1`. The
    default and `report` warn, and the exit code stays `0`.

- **Also hits:** a far larger database than usual (20,000 dpkg packages take a few seconds).
- **What to do:** pack with `--packages none`.

</details>

<details markdown="1" id="sysroot-musl-path-file-past-its-limit">
<summary markdown="block">

### A `--sysroot` search path file of musl's loader past its limit

</summary>

- **Changed in:** 2.9.3
- **Before:** through 2.9.2, `graph` read the root's `/etc/ld-musl-<arch>.path` whole, whatever its size,
  so a very large file could use a lot of memory.
- **Now:** for a musl program, `graph` exits `1` and names the file if it holds more than 1 MiB before its
  first NUL byte, where musl stops reading. The host's own file has no limit. `pack --sysroot`, which takes
  dynamic musl programs from 2.12, does the same.
- **Also hits:** a valid file with more than 1 MiB of directories, which musl's loader reads. No normal
  root has one.
- **What to do:** remove the directories that the program does not need, or repeats, from the file.

</details>

## Other flags of `pack`

<details markdown="1" id="smoke-run-whose-loader-refused-a-library-version">
<summary markdown="block">

### A `--smoke` run whose loader refused a library version

</summary>

- **Changed in:** 2.6.0 and 2.7.0
- **Before:** through 2.5.0, `--smoke` passed when glibc refused to start the binary, as with
  `version 'GLIBC_2.38' not found` or a version lookup error.
- **Now:** the pack exits `1`, and the error quotes the loader's messages. Since 2.7.0, a version that the
  program needs only weakly passes again, as in many Rust programs.
- **Also hits:** a program that runs well but prints such a message, such as for an optional plugin that
  the loader refused.
- **What to do:** pack on a host whose library has that version, or ship the version that the plugin
  needs, or pack without `--smoke`.

</details>

<details markdown="1" id="denied-library-under-another-name">
<summary markdown="block">

### A library on `--deny` that ships under another name

</summary>

- **Changed in:** 2.6.0
- **Before:** through 2.5.0, a library on `--deny` could ship with exit `0` if the binary named it by a
  path or another link, or if `--add-binary` added it.
- **Now:** `--deny` and `--require` match the file name of a library, [each soname that a file asks for and
  the one that the library records](check-image.md#gate-on-libraries). A denied library fails the pack with exit `1`. `--require`
  can now pass where it failed before.
- **Also hits:** nothing known.
- **What to do:** build the program without the library, or take it off `--deny`, or the `deny` key or
  Action input.

</details>

<details markdown="1" id="upx-with-scan-fail-on-on-a-go-program">
<summary markdown="block">

### `--upx` with `--scan-fail-on` on a Go program

</summary>

- **Changed in:** 2.6.0
- **Before:** syft and grype cannot read the module list of a Go program that `--upx` compressed. Through
  2.5.0, `--scan-fail-on` passed it anyway.
- **Now:** the pair exits `2` for a Go program, from the flags or the `upx` and `scan-fail-on` keys. For
  other programs, it [only warns](deprecations.md#deprecated-input-shapes) until 3.0.
- **Also hits:** no working gate, because it never counted the modules.
- **What to do:** drop `--upx`, or scan a second pack without it. Drop it now for a Rust program built
  with `cargo auditable` too: its gate may miss crates.

</details>

<details markdown="1" id="scan-fail-on-file-not-checked">
<summary markdown="block">

### `--scan-fail-on` with a file that grype could not unpack or copy

</summary>

- **Changed in:** 2.7.0, 2.7.4, 2.7.6 and 2.7.7
- **Before:** grype exits 0 when it cannot unpack an archive or copy a file, such as an RPM package
  database, [in `$TMPDIR`](check-image.md#files-that-syft-and-grype-copy-to-tmpdir). Through 2.6.5,
  `--scan-fail-on` then passed without a check of it. Through 2.7.3, it still did if the path of that file
  in the image starts with `/gomodule-`, and through 2.7.6 after some errors.
- **Now:** the pack exits `1` for any such error, also if grype made the copy and could not read it back.
  Common causes are a `$TMPDIR` with too little room, or one that is missing or read-only with
  `--no-build`, or a file size limit. Rare ones are an archive name of about 245 bytes or more, no free
  memory and a lost network file system. A damaged archive only gives a warning.
- **Also hits:** an image with nothing to find in that file.
- **What to do:** set `TMPDIR` to a writable directory with more room, or on another file system if this
  one refuses the name of an archive. Shorten a long archive name.

</details>

<details markdown="1">
<summary markdown="block">

### A Nix database that does not fit in `$TMPDIR`

</summary>

- **Changed in:** 2.7.6 and 2.7.7
- **Before:** grype copies a Nix database (`nix/var/nix/db/db.sqlite`) to `$TMPDIR`, and reports no error
  if that fails. Through 2.7.5, `--scan-fail-on` then passed.
- **Now:** the pack exits `1` if the database is larger than the free room there. Since 2.7.7, it also does
  if `$TMPDIR` cannot be written, or if grype found no Nix package and
  [a second run](check-image.md#files-that-syft-and-grype-copy-to-tmpdir) cannot start, finds some, fails
  or loses a file.
- **Also hits:** an image with nothing to find there.
- **What to do:** set `TMPDIR` to a writable directory with more room.

</details>

<details markdown="1" id="nix-database-that-an-io-error-can-hide">
<summary markdown="block">

### A Nix database that an I/O error can hide

</summary>

- **Changed in:** 2.9.4
- **Before:** through 2.9.3, an I/O error could hide a Nix database of the image from `pack`. The scan could
  then miss its packages, and `--scan-fail-on` could pass.
- **Now:** the pack exits `1` with the path and the error, also if the gate is a `fail-on-severity` in the
  project's grype configuration. With `--scan` and no gate, the report has a warning. Each error counts, also
  "too many open files". The only exceptions are a missing path, no permission, a name that is too long and
  links that form a loop.
- **Also hits:** an image with no Nix database, if the error is in a directory that could hold one.
- **What to do:** fix the disk or the network share that `$TMPDIR` or the output directory is on, or use
  another one.

</details>

<details markdown="1" id="scan-file-without-owner-read">
<summary markdown="block">

### `--sbom` or `--scan` with a file that its owner cannot read

</summary>

- **Changed in:** 2.7.2
- **Before:** through 2.7.1, syft and grype left out a file whose mode gives its owner no read access,
  such as `0055`. The SBOM did not list it, and `--scan-fail-on` passed.
- **Now:** both tools [read the file](check-image.md#files-without-owner-read-access), and the delivered
  file keeps its mode. If `pack` cannot make it readable, a pack with `--scan-fail-on` exits `1`, and one
  without it warns. That warning is a [deprecation](deprecations.md#deprecated-input-shapes) since 2.8.0.
- **Also hits:** a finding in such a file, which now counts.
- **What to do:** give the owner of the source file read access, or leave the file out.

</details>

<details markdown="1" id="scan-with-a-dot-dot-link">
<summary markdown="block">

### `--scan-fail-on` with a kept link that has a `..` in its value

</summary>

- **Changed in:** 2.7.2
- **Before:** through 2.7.1, `--scan-fail-on` could pass without a check of files behind an `--add-file`
  link that `--symlinks` keeps, if the link's value has a `..` part.
- **Now:** syft and grype read [a second tree](check-image.md#links-in-the-sbom-and-the-scan), in which
  each link leads where it leads in the image. If `pack` cannot make it for such a link, a pack with
  `--scan-fail-on` exits `1`, and one without it warns.
- **Also hits:** a finding behind the link, which now counts.
- **What to do:** shorten the path in the image that did not fit, set `TMPDIR` to a writable directory
  with room for two copies of the rootfs, or use a link with no `..`.

</details>

<details markdown="1" id="scanner-configuration-in-the-working-directory">
<summary markdown="block">

### A configuration of syft or grype in the directory where `pack` runs

</summary>

- **Changed in:** 2.7.2 and 2.7.5
- **Before:** through 2.7.1, syft and grype read a configuration, such as `.grype.yaml` or
  `.syft/config.yaml`, from the directory where you run `pack`. So a project could change its own scan
  and SBOM, and where the tools write their files.
- **Now:** they do not read it, and a warning names it. In a pack with a scan, a `fail-on-severity` in
  the project's grype file still counts like `--scan-fail-on`, unless you set `GRYPE_FAIL_ON_SEVERITY`.
  The pack exits `1` if `pack` cannot read that file or that key. It does not see a key written with
  escapes. A `.grype.yaml` or `.syft.yaml` in your home directory still applies. If the directory holds a
  name that starts with `.syft` or `.grype`, the tools start in a private folder. A file that
  [comes later](#a-project-entry-that-grype-reads-in-place-of-the-image) can fail the gate.
- **Also hits:** a finding that the project's file left out. From the private folder, a shim of a version
  manager (such as mise or asdf) and a relative path in your own configuration can fail too, or a file
  such as a log is lost with exit `0`.
- **What to do:** name a project's file that you trust in `GRYPE_CONFIG` or `SYFT_CONFIG`. For a shim, do
  the same, or put the real program first in `PATH`. In your own configuration, write absolute paths.
  [The configuration of syft and grype](check-image.md#the-configuration-of-syft-and-grype) has the
  details.

</details>

<details markdown="1">
<summary markdown="block">

### A project entry that grype reads in place of the image

</summary>

- **Changed in:** 2.7.5, 2.7.6 and 2.7.7
- **Before:** through 2.7.4, with `GRYPE_CONFIG` set, a `--no-build` pack that [staged in the output
  directory itself](usage.md#the-private-folder-and-when-the-pack-stages-in-the-output-directory-itself)
  could scan an entry of the project in place of the image, and `--scan-fail-on` could pass. Through 2.7.5,
  an entry added after the new check still counted. Through 2.7.6, a grype configuration added during the
  scan could hide findings.
- **Now:** the pack exits `1` in two cases:
    - A `--no-build` pack with a scan and `GRYPE_CONFIG` set stages in the output directory itself, and the
      directory where you run it holds an entry at `dir:` plus the path of the output directory, such as
      `dir:/work/out`. The message names it.
    - A pack has `--scan-fail-on`, grype started in the directory where you run it, and grype can read a
      configuration that is new there when it ends. For a grype in the older `dir:` form, a new entry in
      place of the image counts too. Without `--scan-fail-on`, the pack warns.
- **Also hits:** a job that saves a grype configuration there during the scan.
- **What to do:** rename the folder `dir:`, set `TMPDIR` to a writable directory with enough room, or run
  `pack` in another directory.

</details>

<details markdown="1" id="link-at-the-default-sbom-path">
<summary markdown="block">

### A link at the default SBOM path

</summary>

- **Changed in:** 2.7.2
- **Before:** `--sbom` without `--sbom-file` writes `sbom.json` in the directory where you run `pack`.
  Through 2.7.1, it followed a link of that name, and overwrote or created the file behind it.
- **Now:** a new file replaces the link, with a warning. The pack exits `1` if the directory takes no new
  file. A hard link there still gets the SBOM in place, so its other names show it too.
- **Also hits:** a link that you placed there yourself.
- **What to do:** name it: `--sbom-file sbom.json` writes through the link as before.

</details>

<details markdown="1" id="sign-with-a-private-sbom">
<summary markdown="block">

### `--sbom --sign` with a cosign that cannot read the private folder

</summary>

- **Changed in:** 2.7.3
- **Before:** through 2.7.2, `pack --push --sbom --sign` gave cosign the file at the SBOM path after the
  push, so a change in the meantime was signed too.
- **Now:** cosign gets the SBOM from a [private folder](reference.md#temporary-directories) in `$TMPDIR`
  (or `/tmp`). If cosign cannot read it, the pack exits `1`: the image is pushed and signed, but its SBOM
  is not attested. Once cosign can read it, run the same pack again.
- **Also hits:** a script that runs cosign in a container which does not see that folder.
- **What to do:** mount `$TMPDIR` there at the same path, or set `TMPDIR` to an existing folder that the
  container sees at the same path. Run cosign there as your user or as a root that can read your files.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive with a workflow command, written to a stream in GitHub Actions

</summary>

- **Changed in:** 2.6.5
- **Before:** from 2.6.0 to 2.6.4, `pack --oci-archive /dev/stdout` in GitHub Actions could write a
  broken archive and exit `0`, because the filter for workflow commands changed it. Before 2.6.0, such a
  command in it acted on the job.
- **Now:** if `/dev/stdout` or `/dev/stderr` is a pipe or the runner's log, the pack exits `1` if the
  archive holds text that the filter would change. Another path to the stream, such as `/dev/fd/3`, only
  [gets a warning](deprecations.md#oci-archive-other-path) until 3.0. On any stream, it exits `1` if a
  process that scratchsmith started writes there during the archive.
- **Also hits:** an archive on a pipe that holds such text by chance, about once in each 5 to 6 MiB.
- **What to do:** give `--oci-archive` a file path. [An archive on a
  stream](ci.md#an-archive-on-a-stream-in-github-actions) has the details.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive that cannot keep the group or ACL of the old file

</summary>

- **Changed in:** 2.9.2
- **Before:** through 2.9.1, `pack --oci-archive` over an existing file kept its permission bits, but
  the archive had the group of a new file and lost the ACL of the old one.
- **Now:** the archive keeps the group and the access ACL too. If `pack` cannot keep one of them, the archive
  has no ACL, and everyone but its owner gets only the permissions that
  [all of them had in the old file](usage.md#write-an-oci-archive). So `0644` stays, and `0640` becomes
  `0600`. If `pack` cannot read the ACL, they get none. If this changes the bits, a warning names the
  archive. The exit code is the same.
- **Also hits:** a shared directory where you replace the archive of another user, whose group you are not
  in. Users who could read such a new archive through 2.9.1 can then lose access.
- **What to do:** set the bits with `chmod`. For one group only, first use `chgrp` to give the archive a
  group that you are in. Later packs normally keep both.

</details>

<details markdown="1" id="output-directory-that-changes-while-pack-runs">
<summary markdown="block">

### An `--output` directory that something else changes while `pack` runs

</summary>

- **Changed in:** 2.7.0 and 2.7.6
- **Before:** through 2.6.5, `pack --no-build --output DIR` staged in `DIR` itself. Another user who
  could write there could lead a write out of it, or swap the tree that `--scan-fail-on` reads.
- **Now:** the pack copies the finished tree into `DIR`. It exits `1` if an entry of another user appears
  there. If another user or your group can change `DIR`, it also exits `1` if something takes a name that
  the pack copies, or replaces or removes an entry of the tree. Other entries of your own user, such as a
  cache of syft or grype, only give a warning. The SBOM and the scan do not cover them. The limits:
    - The pack does not see a change to the content of a file that it copied.
    - On a network file system that shows one owner for several users, such as NFS with `all_squash`,
      another user's entry only gives a warning.
    - If the pack cannot use its private folder, it still [stages in `DIR`
      itself](deprecations.md#output-staged-in-place), with none of these checks.
- **Also hits:** a shared directory in which a process of your own replaces or removes an entry of the
  tree.
- **What to do:** use a directory that only you can change. If a warning names a cache of syft or grype,
  point `HOME`, `XDG_CACHE_HOME`, `GRYPE_DB_CACHE_DIR` or the other cache setting out of `DIR`.

</details>

<details markdown="1" id="setuid-file-in-a-no-build-rootfs">
<summary markdown="block">

### A setuid, setgid or sticky file in a `--no-build` rootfs

</summary>

- **Changed in:** 2.7.2
- **Before:** through 2.7.1, `pack --no-build --output DIR` kept the full mode of each source file. A
  setuid program then became one that belongs to the user who packs.
- **Now:** each file that `pack` copies gets only the read, write and execute bits. A warning names each
  file that lost a setuid, setgid or sticky bit, and the exit code is the same.
- **Also hits:** a program in a deployed tree that needs such a bit, also after a pack as root.
- **What to do:** set the owner and then the mode in the deployed tree, such as with `chown root:root`
  and `chmod u+s`.

</details>

## A registry login

A realm is the token server that a registry names for logins.

<details markdown="1">
<summary markdown="block">

<a id="an-identity-token-sent-to-an-http-realm-or-across-a-redirect"></a>
<a id="a-registry-password-sent-to-an-http-realm-or-across-a-redirect"></a>

### A registry login sent to an `http` realm, or across a redirect

</summary>

- **Changed in:** 2.0.3, 2.6.0, 2.6.1 and 2.7.1
- **Before:** a login in the Docker config went to the realm over plain `http` too, and along with a redirect
  from it. A registry, or anyone on the network path, could then read it. An identity token did so through
  2.0.2, and a username and password through 2.5.0. Through 2.7.0, some answers, such as a redirect of
  `/v2/`, could still send a password that way.
- **Now:** the command exits `1` if the realm is not `https` or answers with a redirect, or if `/v2/` redirects
  through `http` to a login challenge for a token. Since 2.9.1, a registry with `https` cannot redirect `/v2/`
  [to `http` at all](#an-https-registry-that-leads-to-a-plain-http-address). A registry at `localhost`,
  `127.0.0.1` or `::1` can still use an `http` realm on a loopback address.
  [Logins and token servers](reference.md#logins-and-token-servers) has all rules.
- **Also hits:** a private registry whose token service or `/v2/` uses such an `http` address, or whose
  realm redirects. Docker Hub and GHCR keep working.
- **What to do:** give the token service an `https` realm that answers with no redirect. Make the registry,
  or the proxy before it, redirect to `https`. For a local test registry, use `localhost`, `127.0.0.1` or
  `::1`.

</details>

<details markdown="1">
<summary markdown="block">

### A registry login challenge with a hidden or repeated realm

</summary>

- **Changed in:** 2.6.3
- **Before:** through 2.6.2, `--push`, `index` and `verify` took the first text `realm="` in a registry's
  login challenge as the realm. The realm check of the case above still applied, so this leaked nothing.
- **Now:** they read the `realm` parameter by RFC 7235, and the last one counts. So
  `Bearer realm="https://a", realm="https://b"` sends the login to `https://b`, not to `https://a`. The
  command exits `1` if there is no usable realm.
- **Also hits:** nothing known. A challenge with a repeated `realm` is not well-formed.
- **What to do:** configure your registry to send one well-formed Bearer challenge with one `realm`.

</details>

<details markdown="1" id="login-after-a-second-redirect">
<summary markdown="block">

### A login at an address behind a second redirect

</summary>

- **Changed in:** 2.7.3
- **Before:** through 2.7.2, if a registry redirected a request to another address, such as a blob store,
  and that address redirected once more to itself, the second request there had the login.
- **Now:** the first redirect to another scheme, host or port drops the login for the rest of that
  request.
- **Also hits:** a registry name that redirects to the real registry elsewhere, if that one redirects
  again and needs the login. Also a registry that gets the request back from the other address and
  redirects again. The command exits `1` with a `401` or `403`.
- **What to do:** for the first, name the real registry in the image reference, and run `docker login`
  for it. For the second, configure the registry not to redirect to the other address.

</details>

<details markdown="1">
<summary markdown="block">

### An `https` registry that leads to a plain `http` address

</summary>

- **Changed in:** 2.9.1
- **Before:** through 2.9.0, `--push`, `index` and `verify` followed a redirect from a registry with `https`
  to a plain `http` address, and asked a token server with `http` for an anonymous token. Anyone on the
  network path could read what was sent there, or change the answer.
- **Now:** in these cases, scratchsmith sends no request to such an address, also not to one on your own host:
    - A redirect of an upload, of the push of a manifest or an index, or of the read of a manifest by its
      tag: the command exits `1`.
    - A redirect of `/v2/`: with a stored login, the command exits `1`. Without one, it warns and goes on.
    - A token server for an anonymous token, or a redirect from it: the command goes on without a token, and
      exits `1` if the registry needs one. It warns, except at Docker Hub or a token server at the registry's
      own address.
    - A redirect of the check if the registry has a blob: `--push` uploads the blob.

    Nothing changes for a registry at `localhost`, `127.0.0.1` or `::1`, or for a redirect to another
    `https` address. A redirect of a read by digest, and an `http` address that the registry names for an
    upload, are [deprecated](deprecations.md#https-registry-http-address) and still work until 3.0.

- **Also hits:** a registry behind a TLS proxy that still advertises `http` in its redirects or as its token
  server. Docker Hub, GHCR and the registry of GitLab.com keep working.
- **What to do:** make the registry, or the proxy before it, name `https` addresses. Many registries do so if
  the proxy sends the header `X-Forwarded-Proto: https`.

</details>

<details markdown="1">
<summary markdown="block">

### A manifest or image config over 16 MiB from a registry

</summary>

- **Changed in:** 2.9.1
- **Before:** through 2.9.0, `index` and `verify` read a manifest of any size into memory, and `index` an image
  config too. `--push`, `index` and `verify` did the same with the answer that holds an anonymous token, from
  Docker Hub's token server or one at the registry's own address. So a registry, or for a manifest or config
  anyone who can push to it, could use up the memory of the host.
- **Now:** each has a limit of 16 MiB (16777216 bytes). For a larger manifest or config, the command exits `1`,
  and the error names which one and the limit. For a larger token answer, it exits `1` if the registry needs
  the token.
- **Also hits:** a source image of `index` with a larger config, such as one with very large labels, and a
  token answer with that much extra content. None of that size is known.
- **What to do:** make the config smaller, such as with shorter labels, or make the token server send less.
  No option changes the limit.

</details>

<details markdown="1" id="sign-with-another-digest-in-the-header">
<summary markdown="block">

### `--sign` when the registry's header names another digest

</summary>

- **Changed in:** 2.7.3
- **Before:** through 2.7.2, `pack --push --sign` and `index --sign` signed and exited `0` if just the
  `Docker-Content-Digest` header of the registry's answer named another digest than the pushed one.
- **Now:** they exit `1`. The image or index is pushed by then, but not signed. Without `--sign`, that is
  a warning, and the push still exits `0`.
- **Also hits:** nothing known. Only a broken or hostile registry or proxy sends another digest.
- **What to do:** correct the registry or the proxy, and push again.

</details>

## The checks of `verify`

<details markdown="1">
<summary markdown="block">

### An image with an attestation and no signature

</summary>

- **Changed in:** 2.7.3
- **Before:** cosign 3 up to 3.1.5 also counts an attestation, such as an SBOM, as a signature. Through
  2.7.2, `verify` then exited `0` for an image with an attestation and no signature.
- **Now:** `verify` exits `1` if cosign found no image signature, or if it cannot read cosign's output.
- **Also hits:** with cosign 3.0.x to 3.1.5, an image signed in the older form of cosign 2 that also has
  an attestation of the same signer in the cosign 3 form. Also one with an attestation that cosign cannot
  convert, which the error says.
- **What to do:** sign the digest with `cosign sign` of cosign 3. If cosign cannot convert an
  attestation, use cosign 3.1.6 or later.

</details>

<details markdown="1">
<summary markdown="block">

### An identity pattern with an alternative that is not anchored

</summary>

- **Changed in:** 2.7.3
- **Before:** in a `--certificate-identity-regexp` such as `^a|b`, the `^` belongs to the first
  alternative only. Through 2.7.2, `verify` exited `0` for an identity with `b` anywhere in it.
- **Now:** each alternative matches only from the start of the identity, for the signature and the
  `--sbom` attestation. If none does, `verify` exits `1`.
- **Also hits:** an alternative that you want to match further in. Patterns such as `^(a|b)` and `^a|^b`
  match as before.
- **What to do:** write `^https://github\.com/you/|^.*@example\.com$` in place of
  `^https://github\.com/you/|@example\.com$`. To close the end, write `^(a|b)$`.

</details>

<details markdown="1" id="cosign-variable-in-verify">
<summary markdown="block">

### A cosign variable that replaces what `verify` checks

</summary>

- **Changed in:** 2.7.4
- **Before:** through 2.7.3, a variable of cosign, such as `COSIGN_KEY`, could replace the identity, the
  issuer or the image to check. So `verify` could exit `0` for one that cosign had not checked.
- **Now:** `verify` runs cosign without these variables: `COSIGN_KEY`, `COSIGN_SK`,
  `COSIGN_CERTIFICATE_IDENTITY`, `COSIGN_CERTIFICATE_IDENTITY_REGEXP`,
  `COSIGN_CERTIFICATE_OIDC_ISSUER_REGEXP`, `COSIGN_CHECK_CLAIMS`, `COSIGN_LOCAL_IMAGE` and
  `COSIGN_ATTACHMENT`. It exits `1` if the signer that you name did not sign the image. Others, such as
  `COSIGN_TRUSTED_ROOT` for a private Sigstore, still apply.
- **Also hits:** a check of a signature by a key, which has no identity.
- **What to do:** for a signature by a key, run `cosign verify --key`.

</details>

<details markdown="1">
<summary markdown="block">

### An empty identity or issuer

</summary>

- **Changed in:** 2.9.2
- **Before:** cosign 1.x with `COSIGN_EXPERIMENTAL=1` does not compare an empty
  `--certificate-identity` or `--certificate-oidc-issuer`. Through 2.9.1, `verify` then could exit `0`
  for another signer.
- **Now:** `verify` refuses an empty value itself and exits `1`, whatever version of cosign you have. The
  error names the empty option. A bad image reference still exits `2`, and so does `--sbom` on an index that
  `pack --push-docker-sbom` did not push.
- **Also hits:** a job whose variable for one of the two is not set, or that leaves the issuer empty to
  accept any issuer.
- **What to do:** set both values. [With `scratchsmith verify`](verifying.md#with-scratchsmith-verify) shows
  them.

</details>

## The archive that `unpack` reads

<details markdown="1">
<summary markdown="block">

### An OCI archive with two `index.json` files, or a name image tools read another way

</summary>

- **Changed in:** 2.0.3, 2.6.0 and 2.7.1
- **Before:** through 2.5.0, `unpack` could read one image from a crafted archive, and another tool
  another one.
- **Now:** `unpack` exits `1` if image tools could read another file than it does, such as for two
  entries that both extract to `index.json`, or a link or GNU sparse entry at a blob's name. Since 2.7.1,
  it also refuses an entry beneath a link, and a `repositories` file with no `manifest.json`.
- **Also hits:** an archive that `tar --sparse` wrote from a layout directory in the GNU format, tar's
  default, if a blob is a sparse entry. [The next
  case](#an-oci-archive-whose-tar-headers-docker-load-reads-another-way) is about the PAX format. No
  image tool that we checked writes any of these.
- **What to do:** write that archive again without `--sparse`.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive whose tar headers `docker load` reads another way

</summary>

- **Changed in:** 2.7.1
- **Before:** through 2.7.0, crafted tar headers could hide a second `index.json`. `unpack` showed one
  image and exited `0`, and `docker load` loaded another.
- **Now:** `unpack` names each entry as Docker does. It exits `1` for headers that could still make the
  two differ, such as a second `index.json` that only Docker sees, or an entry whose size Docker reads
  another way.
- **Also hits:** two kinds of archive that `tar` writes from a layout directory:
    - with `--sparse` in the PAX format, one that stores a blob, `index.json` or `manifest.json` as a
      sparse entry
    - with `--xattrs`, one with an attribute value that has a line that is itself a whole `path`,
      `linkpath` or `size` record. Other values with a newline still unpack.
- **What to do:** write that archive again without the option.

</details>

<details markdown="1">
<summary markdown="block">

### An archive whose first bytes are compressed data

</summary>

- **Changed in:** 2.7.2
- **Before:** through 2.7.1, `unpack` read every archive as a plain tar, but `docker load` decompresses
  one that starts with gzip, zstd, bzip2 or xz data. So a crafted tar could show each of them another
  image.
- **Now:** `unpack` refuses an archive that starts with such bytes, from a file or a pipe, and exits `1`.
- **Also hits:** no plain archive from an image tool that we know of. `unpack` never could read a
  compressed archive.
- **What to do:** decompress the archive first, such as with `gunzip app.oci.tar.gz`.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive whose `manifest.json` names another image

</summary>

- **Changed in:** 2.6.0 and 2.7.2
- **Before:** through 2.5.0, `unpack` read only `index.json`. `docker load` can read `manifest.json`
  instead, and so load another image.
- **Now:** `unpack` exits `1` if `manifest.json` lists an image that `index.json` does not, or a second
  image for the platform of the applied one. Since 2.7.2, it also refuses one name for two images in
  `index.json`. It [only warns](inspect.md#an-archive-that-also-holds-a-manifestjson-for-docker-load)
  about an image for another platform.
- **Also hits:** a valid archive that `docker save` wrote from two images for one platform. All variants
  of an arch, 386 with amd64, and arm with arm64 count as one platform.
- **What to do:** save each image to its own archive, and give each image its own name.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive with two images for one platform under two names

</summary>

- **Changed in:** 2.6.1
- **Before:** through 2.6.0, `unpack --platform` compared most names as written. From an archive with an
  `amd64` and an `x86_64` image, it unpacked one silently, but Docker reads both as `amd64`.
- **Now:** `unpack` [reads the names as Docker
  does](inspect.md#platform-names-aliases-variants-and-the-errors), also in the value of `--platform`,
  and exits `1` if two images match. The error names their digests.
- **Also hits:** an archive that holds two images for one platform, such as `arm` beside `arm/v7`. A
  value with no variant can match two images too, such as `linux/arm` for `armhf` beside `arm/v6`.
- **What to do:** give the variant, such as `linux/arm/v7`. If two images still match, save the one that
  you want to its own archive.

</details>

<details markdown="1">
<summary markdown="block">

### Image JSON with a key in another case, or a key given twice

</summary>

- **Changed in:** 2.6.0 and 2.7.2
- **Before:** through 2.5.0, `unpack` matched JSON keys exactly, but Docker, containerd and skopeo match
  them in any case. So a manifest with both `layers` and `Layers` named different layers to `unpack` and
  to a runtime.
- **Now:** `unpack` exits `1` if an index, manifest or image config gives a key that `unpack` reads in
  another case, or a key twice in an object whose keys `unpack` checks. It does not check those in
  `annotations`, or in `config` (with the labels) and `history` of the image config.
- **Also hits:** an image from a tool that does not write each key once, in its spec case. Docker still
  runs it.
- **What to do:** if you build the image, write each key once, in its spec case. `unpack` has no way
  around the refusal.

</details>

<details markdown="1">
<summary markdown="block">

### An archive entry or a piped archive with no size limit

</summary>

- **Changed in:** 1.8.0, 2.6.0, 2.6.2 and 2.7.1
- **Before:** a crafted archive could fill memory, such as with one large entry through 1.7.2, or with a
  long name in a layer through 2.7.0.
- **Now:** `unpack` exits `1` for:
    - a blob over 16 GiB plus 16 MiB (up to 2.10.0, over 2 GiB plus 2 MiB)
    - a layer over 16 GiB once decompressed (up to 2.10.0, a gzip layer over 2 GiB).
      [All layers together](#an-image-whose-layers-decompress-past-16-gib-in-all) have the same limit
    - a pipe that yields more than 16 GiB in all
    - a tar name or header over 1 MiB, in the archive or in a layer
- **Also hits:** a valid image with a larger layer, and a larger archive from a pipe. No working image
  needs a name or header over 1 MiB.
- **What to do:** since 2.12.0, set a higher [`--max-size`](inspect.md#unpack-an-image) for an archive
  that you trust. It raises the limits for a blob, a layer, all layers together and a pipe. Or write an
  archive over 16 GiB to a file, whose only total limit is its own size. There is no way around the
  limit for a name or header. Unpack an archive that you do not trust on a file system of its own or
  under a quota: since 2.11.0, it can take
  [about 32 GiB](inspect.md#temporary-files-and-the-disk-space-that-unpack-needs) for a short time, or
  48 GiB from a pipe. That is about 14 GiB more than up to 2.10.0, and many small files take even more.

</details>

<details markdown="1">
<summary markdown="block">

### An image index, manifest or config over 4 MiB

</summary>

- **Changed in:** 2.6.3 and 2.7.2
- **Before:** through 2.6.2, `unpack` read each of these files whole into memory, up to 2 GiB plus 2 MiB.
- **Now:** `unpack` exits `1` if `index.json`, `manifest.json`, or an image index, manifest or config is
  over 4 MiB. The error names the file or the digest, and the limit.
- **Also hits:** an image with a larger config, such as one with very large labels, which Docker still
  runs. An `index.json` or `manifest.json` needs thousands of images in one archive to reach the limit.
- **What to do:** save fewer images to one archive. For a config that is too large, `unpack` has no way
  around the refusal.

</details>

<details markdown="1">
<summary markdown="block">

### An archive file that changes while `unpack` runs

</summary>

- **Changed in:** 2.6.3
- **Before:** 2.6.2 used its own copy of each blob that it had verified.
- **Now:** `unpack` reads a blob from the archive file again and checks its digest again. If the blob
  changed or was cut short, `unpack` exits `1`. The layers before it are already applied.
- **Also hits:** nothing known.
- **What to do:** do not change the archive while `unpack` runs.

</details>

## The layers that `unpack` applies

[What `unpack` refuses in a layer or an archive](inspect.md#what-unpack-refuses-in-a-layer-or-an-archive)
has the full list. A whiteout is a layer entry that deletes a file from the layers below.

<details markdown="1">
<summary markdown="block">

### A layer whose bytes are compressed another way than its media type says

</summary>

- **Changed in:** 2.6.0
- **Before:** through 2.5.0, `unpack` went by the media type of a layer. Docker and containerd go by its
  first bytes, so they could see another tree than `unpack` did.
- **Now:** `unpack` exits `1` if the first bytes are gzip, zstd, bzip2 or xz data and the media type does
  not name that format.
- **Also hits:** nothing known. No working image depends on the old reading.

</details>

<details markdown="1">
<summary markdown="block">

### A layer that the image config does not name

</summary>

- **Changed in:** 2.7.2
- **Before:** the image config lists the digest of each decompressed layer in `rootfs.diff_ids`. Docker
  can run a stored layer with that digest in place of the one in the archive. Through 2.7.1, `unpack` did
  not check this, so it could show another layer.
- **Now:** `unpack` exits `1` if a layer does not match the list, or if the config is missing, a broken
  JSON object or over 4 MiB. The layers before a wrong one are already applied. If the config has no
  list, as for a Helm chart, `unpack` only warns.
- **Also hits:** an image that Docker runs with a larger config, or with a key such as `rootfs` in
  another case or given twice. Image tools write no such config. `unpack` has no way around it.

</details>

<details markdown="1">
<summary markdown="block">

### A gzip layer of more than one member

</summary>

- **Changed in:** 2.0.1
- **Before:** a gzip layer can hold several members, as `cat a.gz b.gz` writes, and Docker reads them
  all. Through 2.0.0, `unpack` read only the first, so it could miss files that the image installs.
- **Now:** `unpack` reads every member. It exits `1` if other bytes follow the last one.
- **Also hits:** nothing known. Docker refuses those bytes too.

</details>

<details markdown="1">
<summary markdown="block">

### A layer with data after its end, or cut short

</summary>

- **Changed in:** 2.0.1
- **Before:** through 2.0.0, `unpack` ignored data after the end of a layer's tar, where another reader
  could find hidden entries. It also deleted files for a layer before it found that the layer was cut
  short.
- **Now:** `unpack` exits `1` for both, before it writes or deletes any file for that layer. Zeros after
  the end still pass. The layers before it are already applied.
- **Also hits:** a layer from `cat a.tar b.tar`, of which Docker reads only the first tar.
- **What to do:** join the two with `tar -A` instead.

</details>

<details markdown="1">
<summary markdown="block">

### A sparse entry in a layer

</summary>

- **Changed in:** 2.0.1
- **Before:** a sparse entry stores only part of a file, and the reader fills the holes with zeros.
  Through 2.0.0, `unpack` wrote such an entry, so a tiny layer could fill the disk.
- **Now:** `unpack` refuses a layer with a sparse entry and exits `1` before it writes any file from it.
- **Also hits:** a layer made with `tar --sparse`, which Docker reads. Docker and BuildKit write none.
- **What to do:** write the tar again without `--sparse`.

</details>

<details markdown="1">
<summary markdown="block">

### A malformed, repeated or empty PAX record in a layer

</summary>

- **Changed in:** 2.0.1, 2.6.0 and 2.7.5
- **Before:** a PAX record holds details of a tar entry, such as a long name. Through 2.5.0, `unpack`
  read some differently from Docker, so a file could get another name or other bytes.
- **Now:** `unpack` exits `1`, before it writes any file from the layer, for a record that is malformed
  or that Docker reads another way, such as a repeated or empty `path`.
- **Also hits:** a layer from another tool that repeats a record or leaves one empty. In rare cases, also
  a layer that Docker wrote, if a path or symlink target over 100 characters or not ASCII holds a
  newline, or if a file with such a path has an attribute value with an empty line or a newline at its
  end. A few sets of file capabilities are such a value.
- **What to do:** build the layer again with another tool. For an image from Docker that you trust,
  export a container instead:

    ```sh
    docker load -i app.oci.tar                 # prints the name or the ID of the image
    docker create --name unpacked IMAGE /x     # /x need not exist: the container never starts
    mkdir rootfs
    docker export unpacked | tar -x -C rootfs
    docker rm unpacked
    ```

    This `tar` applies no check of `unpack`, and as root it keeps setuid bits. Docker adds a few files,
    such as `etc/hosts`.

</details>

<details markdown="1">
<summary markdown="block">

### A layer entry that a container runtime reads another way

</summary>

- **Changed in:** 2.6.0 and 2.7.1
- **Before:** through 2.5.0, `unpack` read some tar entries differently from Docker and containerd, so it
  could miss files or a setuid bit, or put a file elsewhere. A name with a zero byte did so through 2.7.0.
- **Now:** `unpack` exits `1`, before it writes or deletes any file for the layer, for an entry that they
  read another way, such as an old v7 header, a file name that ends in `/`, or a name with a zero byte.
  Most of these checks also apply to the entries of the OCI archive itself.
- **Also hits:** a layer from another tool than Docker or BuildKit, such as `tar --format=v7`. Docker can
  run it.
- **What to do:** write the tar again in the GNU or PAX format.

</details>

<details markdown="1">
<summary markdown="block">

<a id="an-oci-archive-with-a-pax-global-header-after-an-extension-header"></a>

### A PAX global header between an extension header and its entry

</summary>

- **Changed in:** 2.7.0
- **Before:** if a PAX global header stands between an extension header, such as a GNU long name, and its
  entry, Docker drops the extension header, but GNU tar and Python's `tarfile` apply it. So they can show
  different file names. Through 2.6.5, `unpack` accepted this in a layer and in the archive itself.
- **Now:** `unpack` exits `1`, and the error holds `pax global extensions entry found between`. For a layer,
  it does so before it writes or deletes any file for it.
- **Also hits:** an image that Docker accepts, but we found no tool that writes one. `unpack` has no way
  around it.

</details>

<details markdown="1">
<summary markdown="block">

### A PAX global header whose name a runtime acts on

</summary>

- **Changed in:** 2.7.2
- **Before:** some container runtimes delete the file that a PAX global header names, or make the
  directory above it. Through 2.7.1, `unpack` did not check the name, so it could show files that the
  container lacks.
- **Now:** `unpack` exits `1` if the header is malformed or could change the image, such as by a name
  that is in use there. If only the directory above the name is absent, it warns.
- **Also hits:** `git archive`, if a layer below holds the name `pax_global_header`. GNU tar with
  `--pax-option=KEY=VALUE` names its header `$TMPDIR/GlobalHead.1`, in `/tmp` by default. `unpack` warns
  if the image has no `/tmp`, and refuses the layer if `/tmp` is a symlink or the name is in use.
- **What to do:** use `git archive 'HEAD^{tree}'`, which writes no such header. For GNU tar, add
  `globexthdr.name=pax_global_header` to the options.

</details>

<details markdown="1">
<summary markdown="block">

### A hard link that differs from its AUFS file

</summary>

- **Changed in:** 2.7.2
- **Before:** Docker's old AUFS storage kept files with hard links in `.wh..wh.plnk`. Docker can give a
  link to such a file another mode and owner than the link's own entry. Through 2.7.1, `unpack` could
  then report a setuid program as plain.
- **Now:** `unpack` exits `1` if the link and the file do not agree, such as on the mode. The layer's
  whiteouts and earlier entries are already applied.
- **Also hits:** nothing known. A layer that AUFS wrote still unpacks.

</details>

<details markdown="1">
<summary markdown="block">

### A character device with the number 0:0

</summary>

- **Changed in:** 2.7.2
- **Before:** overlay storage marks a deleted file with a character device 0:0, so Docker hides the lower
  file at that path. Through 2.7.1, `unpack` wrote an empty file there and said nothing.
- **Now:** `unpack` exits `1` before it writes or deletes any file for the layer.
- **Also hits:** a tar of the upper directory of an overlay mount, which holds such a device for each
  deleted file.
- **What to do:** in the layer, write a `.wh.<name>` marker in its place.

</details>

<details markdown="1">
<summary markdown="block">

### A whiteout that climbs above the image root

</summary>

- **Changed in:** 2.0.3
- **Before:** through 2.0.2, `unpack` skipped a whiteout with a `..` part in its path, such as
  `etc/../etc/.wh.keep`, so it kept a file that the image deletes.
- **Now:** `unpack` deletes that file, as Docker does. If the path climbs above the image root, such as
  `../.wh.x`, it exits `1` before it writes or deletes any file for the layer.
- **Also hits:** nothing known. Docker refuses such a path too.

</details>

<details markdown="1">
<summary markdown="block">

### A whiteout or entry that runtimes place differently

</summary>

- **Changed in:** 2.6.0, 2.7.5, 2.7.6 and 2.10.0
- **Before:** container runtimes place some whiteouts and entries differently, so no single tree is the
  image that runs. Through 2.5.0, `unpack` accepted them, and the attributes below through 2.7.4. Through
  2.9.5, it exited `0`, sometimes with a warning, for the layers that the 2.10.0 point below adds.
- **Now:** `unpack` exits `1` for these, among others, normally before it writes or deletes any file for
  the layer:
    - an entry or whiteout beneath a symlink from a lower layer, such as Debian's `var/run -> /run`. It
      unpacks if the layer first replaces the link with a directory, as podman writes, and has an entry
      for each directory there that it uses.
    - a whiteout and an entry for the same path in one layer, or an opaque whiteout (`.wh..wh..opq`) at
      the image root
    - since 2.10.0, a lower directory that is not empty, if the layer deletes or replaces it and a later entry
      makes it a directory again. One example is a file `a/i` and then the directory `a/i/`. Another is the link
      `z -> a`, the whiteout `a/.wh.i` and then the directory `z/i/`. Overlay storage can then show the lower
      files in `a/i`, and other runtimes leave them out. `unpack` finds this only as it writes the layer, so its
      whiteouts and entries are already applied. The layer still unpacks if the path is no directory at the end,
      but not past [a limit](inspect.md#the-limits-of-unpack). If a whiteout deletes the directory, the layer can
      also unpack when overlay storage cannot load it, such as with a whiteout twice that is not opaque. If only
      a whiteout after the directory deletes the lower files, `unpack` warns, as before.
    - an extended attribute with which overlay storage hides or replaces files: `trusted.overlay.` or
      `user.overlay.` with `opaque`, `redirect`, `whiteout`, `whiteouts` or `metacopy`, or
      `user.fuseoverlayfs.opaque`

    Old images with files in AUFS directories, such as `.wh..wh.plnk`, unpack with a warning.

- **Also hits:** a layer from a tool that does not see the layers below, or from GNU tar with `--xattrs`
  over the upper directory of an overlay mount. After `tar -r`, a tar can hold a path as a file and
  then as a directory. Podman 1.7 may have written
  `user.fuseoverlayfs.opaque`.
- **What to do:** put the file at the target of the link, such as `run/app.pid` for `var/run/app.pid`. For a
  directory that replaces a lower one, write an opaque whiteout in it, and one entry with its real path. In
  place of an `opaque` attribute, write a `.wh..wh..opq` marker in that directory. In place of `metacopy`,
  write the full file. Build a Podman 1.7 image again.

</details>

<details markdown="1" id="an-image-whose-layers-decompress-past-16-gib-in-all">
<summary markdown="block">

### An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers

</summary>

- **Changed in:** 2.0.2 and 2.6.0
- **Before:** a manifest can list one gzip layer many times. Through 2.0.1, `unpack` wrote it again for
  each listing, so a small archive could fill the disk.
- **Now:** `unpack` exits `1` for layers of more than 16 GiB in all once decompressed. A layer listed
  twice counts twice, and the layers before the limit are already applied. Since 2.6.0, it also refuses a
  manifest of more than 500 layers, before it writes anything.
- **Also hits:** a valid image of more than 16 GiB. No runtime runs an image of more than 500 layers.
- **What to do:** since 2.12.0, set a higher [`--max-size`](inspect.md#unpack-an-image) for an image that
  you trust. There is no way around the limit of 500 layers.

</details>

<details markdown="1">
<summary markdown="block">

### An image that makes more files, or longer paths, than any image holds

</summary>

- **Changed in:** 2.6.0, 2.7.1, 2.7.2 and 2.7.5
- **Before:** through 2.5.0, a small archive could use up the inodes of the target filesystem. Through
  2.7.0, one with very deep or many long paths could take more than 1 GiB of memory.
- **Now:** `unpack` exits `1` for an image with more than 4,000,000 files, directories and links in all,
  a path over 64 KiB or with more than 1,024 parent directories, or more than 256 MiB of paths in one
  layer. Its records, such as the paths of setuid files and hard links, stop at 64 MiB. [The limits of
  `unpack`](inspect.md#the-limits-of-unpack) says what counts.
- **Also hits:** a valid image over a limit. `unpack` has no way around it. 2.6 million files with paths
  of 100 bytes stay under the 256 MiB.

</details>

<details markdown="1">
<summary markdown="block">

### A target directory that another user changes while `unpack` runs

</summary>

- **Changed in:** 2.7.5, 2.7.6 and 2.9.2
- **Before:** through 2.7.5, if another user changed the target directory while `unpack` ran, `unpack`
  could set the mode of an entry on a file or directory that is not from the image.
- **Now:** the mode of a hard link goes to the file that it was made from. If another directory, with
  something in it, takes the place of one that `unpack` just made, `unpack` can stop with exit `1`.
  Since 2.9.2, this also covers a directory that no layer lists.
- **Also hits:** nothing known.
- **What to do:** unpack into a directory that other users cannot enter.

</details>

<details markdown="1">
<summary markdown="block">

### A setuid file that a later layer links again

</summary>

- **Changed in:** 2.9.2
- **Before:** if a link of a later layer changed the mode or owner of a file that has other names, the report
  of `unpack` gave every name the new ones. Some container runtimes change only the two names of that link.
- **Now:** `privileged_paths` lists each other name with every setuid and setgid bit that a runtime can give
  it. An owner is `null` if runtimes can give the file those bits with different owners. `unpack` warns. The
  unpacked files and the exit code stay the same.
- **Also hits:** nothing known. We know of no tool that writes such a layer.
- **What to do:** treat a `null` owner as root.

</details>

## A scratchsmith release

<details markdown="1" id="checksums-signed-from-another-branch">
<summary markdown="block">

### A `checksums.txt` signed from another branch than `main`

</summary>

- **Changed in:** 2.7.0
- **Before:** through 2.6.5, the GitHub Action and `install.sh` (where cosign is installed) accepted a
  `checksums.txt` that the release workflow signed on any branch.
- **Now:** they refuse one that was not signed on `main`, and the install fails.
- **Also hits:** nothing. Every release so far was signed on `main`, so there is nothing to do.

</details>
