# Security changes

This page has the cases of
[Refused without a deprecation cycle](deprecations.md#refused-without-a-deprecation-cycle), which
gives the rule for them.
Some sections are closed at first. Select the title of a section to open it.

To find a case by its version, open the list below.

<details markdown="1">
<summary markdown="block">

## The cases by version

</summary>

Each group names the release that brought the new behavior, as in "Changed in 2.6.0". Read each group
that is newer than the version you use now, up to the version that you install. A case that changed in
more than one release is under each of them, with the part that changed.

The text of a case names the last version with the old behavior, as in "Through 2.5.0".

- Changed in 1.8.0:
    - [A library or an NSS module that is not a regular file](#a-library-or-an-nss-module-that-is-not-a-regular-file):
      a library
    - [A file that is not an ELF, named by the binary, a library or an NSS module](#a-file-that-is-not-an-elf-named-by-the-binary-a-library-or-an-nss-module):
      a file that the binary or a library names
    - [An ELF that the loader cannot load, named by the binary, a library or an NSS module](#an-elf-that-the-loader-cannot-load-named-by-the-binary-a-library-or-an-nss-module):
      a file that the binary or a library names
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the limits for an entry and for a pipe
- Changed in 2.0.1:
    - [A gzip layer of more than one member](#a-gzip-layer-of-more-than-one-member)
    - [A layer with data after its end, or cut short](#a-layer-with-data-after-its-end-or-cut-short)
    - [A sparse entry in a layer](#a-sparse-entry-in-a-layer)
    - [A malformed, repeated or empty PAX record in a layer](#a-malformed-repeated-or-empty-pax-record-in-a-layer):
      a malformed record
- Changed in 2.0.2:
    - [An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers](#an-image-whose-layers-decompress-past-16-gib-in-all):
      the 16 GiB limit
- Changed in 2.0.3:
    - [An identity token sent to an `http` realm, or across a redirect](#an-identity-token-sent-to-an-http-realm-or-across-a-redirect)
    - [An OCI archive with two `index.json` files, or a name image tools read another way](#an-oci-archive-with-two-indexjson-files-or-a-name-image-tools-read-another-way):
      two entries named `index.json`, or `index.json` and `./index.json`
    - [A whiteout that climbs above the image root](#a-whiteout-that-climbs-above-the-image-root)
- Changed in 2.6.0:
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
- Changed in 2.6.1:
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      a link swapped in after the walk
    - [A registry password sent to an `http` realm, or across a redirect](#a-registry-password-sent-to-an-http-realm-or-across-a-redirect):
      a Bearer challenge on one header line with a Basic one
    - [An OCI archive with two images for one platform under two names](#an-oci-archive-with-two-images-for-one-platform-under-two-names)
- Changed in 2.6.2:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the checks that read each library again
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      the walk without `openat2`, and a kept link
    - [An archive entry or a piped archive with no size limit](#an-archive-entry-or-a-piped-archive-with-no-size-limit):
      the blobs that `unpack` held in memory
- Changed in 2.6.3:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      a file written in place
    - [A registry login challenge with a hidden or repeated realm](#a-registry-login-challenge-with-a-hidden-or-repeated-realm)
    - [An image index, manifest or config over 4 MiB](#an-image-index-manifest-or-config-over-4-mib)
    - [An archive file that changes while `unpack` runs](#an-archive-file-that-changes-while-unpack-runs)
- Changed in 2.6.4:
    - [An ELF with more than 65536 `DT_SONAME` entries to check](#an-elf-with-more-than-65536-dt_soname-entries-to-check)
- Changed in 2.6.5:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the binary and each `--add-binary` file
    - [An OCI archive with a workflow command, written to a stream in GitHub Actions](#an-oci-archive-with-a-workflow-command-written-to-a-stream-in-github-actions):
      the old behavior started in 2.6.0
- Changed in 2.7.0:
    - [A binary, library, loader or included file swapped or written in place while `pack` runs](#a-binary-library-loader-or-included-file-swapped-or-written-in-place-while-pack-runs):
      the check of the NSS modules
    - [A library found through the temporary directory of a Go build](#library-through-the-directory-of-a-go-build)
    - [A `checksums.txt` signed from another branch than `main`](#checksums-signed-from-another-branch)
    - [`--scan-fail-on` with a file that grype could not unpack or copy](#scan-fail-on-file-not-checked)
    - [An `--output` directory that something else changes while `pack` runs](#output-directory-that-changes-while-pack-runs)
    - [An OCI archive with a PAX global header after an extension header](#an-oci-archive-with-a-pax-global-header-after-an-extension-header)
    - [A PAX global header between an extension header and its entry](#a-pax-global-header-between-an-extension-header-and-its-entry)
- Changed in 2.7.1:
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
- Changed in 2.7.2:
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
- Changed in 2.7.3:
    - [`--sbom --sign` with a cosign that cannot read the private folder](#sign-with-a-private-sbom)
    - [A login at an address behind a second redirect](#login-after-a-second-redirect)
    - [`--sign` when the registry's header names another digest](#sign-with-another-digest-in-the-header)
    - [An image with an attestation and no signature](#an-image-with-an-attestation-and-no-signature)
    - [An identity pattern with an alternative that is not anchored](#an-identity-pattern-with-an-alternative-that-is-not-anchored)
- Changed in 2.7.4:
    - [A binary whose RELRO entry protects no page](#a-binary-whose-relro-entry-protects-no-page)
    - [An ELF that the loader can read in another way](#an-elf-that-the-loader-can-read-in-another-way)
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      a path through a link of your own
    - [`--scan-fail-on` with a file that grype could not unpack or copy](#scan-fail-on-file-not-checked):
      a file whose path starts with `/gomodule-`, and an archive with a name of about 245
      bytes or more
    - [A cosign variable that replaces what `verify` checks](#cosign-variable-in-verify)
- Changed in 2.7.5:
    - [An ELF whose names exceed what any loader opens](#an-elf-whose-names-exceed-what-any-loader-opens):
      a search path entry of a musl program that `$ORIGIN` makes too long
    - [An ELF that the loader can read in another way](#an-elf-that-the-loader-can-read-in-another-way):
      a file whose header gives its program headers another size than the standard one
    - [A `--sysroot` path that leads out of the root](#sysroot-path-that-leads-out-of-the-root):
      a relative `--include`, or a library beside a program outside the root
    - [A configuration of syft or grype in the directory where `pack` runs](#scanner-configuration-in-the-working-directory):
      a warning about a relative path in your own configuration
    - [A project entry that grype reads in place of the image](#a-project-entry-that-grype-reads-in-place-of-the-image)
    - [A whiteout or entry that runtimes place differently](#a-whiteout-or-entry-that-runtimes-place-differently):
      a whiteout that names no file, a path through a link in an AUFS directory, and an overlay
      attribute

</details>

## The binary, its libraries and the NSS modules

These cases are about the files that scratchsmith reads for a binary: the binary itself, each
library that an ELF lists as needed (a `DT_NEEDED` entry), the loader, each file that you name with
`--include` or `--add-binary`, and the NSS modules that `pack` stages. NSS modules are the plugins
that glibc loads by name to look up users and hosts.

<details markdown="1">
<summary markdown="block">

### A library or an NSS module that is not a regular file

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

### A file that is not an ELF, named by the binary, a library or an NSS module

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

### An ELF that the loader cannot load, named by the binary, a library or an NSS module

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

### An ELF whose names exceed what any loader opens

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

`$ORIGIN` can make a path in the list longer. Through 2.7.4, the search for the libraries of a musl
program had no limit on the expanded path, so a crafted program could make `graph` and `pack` use over
1 GB of memory, and `graph --sysroot` could also take minutes. Now `pack` and `graph` skip a path that
expands to more than 4096 bytes and go on with the next one, as musl's loader does. If only such a path
leads to a library, `graph --sysroot` reports the library as missing and exits `1`, where it exited `0`
before. A `note:` line then names the file whose search path has the entry. musl cannot start such a
program. To fix it, link the program or library that has the path with a shorter `RUNPATH`.

The library version warning reads the version names under the same limits, and skips a file past
them. `lint` does not fail on such a file. It cannot tell the libc, so it reports the hardening
as for a glibc binary.

</details>

<details markdown="1" id="soname-with-a-dot-dot-part">
<summary markdown="block">

### A library whose soname has a `..` part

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

### A library directory whose name holds a line break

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

### An ELF with more than 65536 `DT_SONAME` entries to check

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

### A binary, library, loader or included file swapped or written in place while `pack` runs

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

### A library found through the temporary directory of a Go build

</summary>

`pack go` builds the program in a new directory under `$TMPDIR`, or `/tmp`. With `--cgo`, a module
can set the program's library search path. Through 2.6.5, `pack` read `$ORIGIN` in that path, and a
relative path, from the directory of the build. So by default `$ORIGIN/../../lib` was `/tmp/lib`,
where every local user can put a library. `pack` staged that library with no warning and exited `0`,
and on glibc the image loaded it.

Now `pack` reads both from `/usr/local/bin`, the program's directory in the image, which is also what
the image's loader takes for `$ORIGIN`. So `$ORIGIN/../lib` is `/usr/local/lib`. A library that is
only in the old place is an unresolved dependency, and the pack exits `1`. A relative `--include`
path has [a deprecation](deprecations.md#go-relative-include) instead.

Go puts nothing but the program in that directory, so a library beside it is never part of the
build. If you put a library in `$TMPDIR/lib` yourself, install it in a directory that the search path
names from `/usr/local/bin`, or in a default library directory such as `/usr/lib`.

</details>

<details markdown="1">
<summary markdown="block">

### A binary whose later `PT_GNU_STACK` entry makes the stack executable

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

### A binary whose RELRO entry protects no page

</summary>

The loaders of glibc and musl make the range of the last `PT_GNU_RELRO` entry read-only, with both ends
rounded down to a page. If no page is left, they protect nothing. Through 2.7.3, `lint` counted any
entry, so such a binary passed `--fail-on no-relro` and could pass `--fail-on partial-relro`. Now `lint`
reports `RELRO: none` for it, and both gates exit `1`. Linkers write one entry, which leaves at least one
page of 4 KiB, so no working gate depends on the old reading.

</details>

<details markdown="1">
<summary markdown="block">

### A binary that loads by another layout than it declares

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

<details markdown="1">
<summary markdown="block">

### An ELF that the loader can read in another way

</summary>

Through 2.7.3, scratchsmith did not check that the kernel and the loader read an ELF as it does. So for
a crafted file, the image and the report could miss what the program loads, and `lint --fail-on` could
pass on other data than the loader uses. Now `pack` and `graph` exit `1` for a packed program, an
`--add-binary` file, a loader or a library, `pack` for an NSS module, and `lint` for its binary, where
they could exit `0`, if the file:

- loads by [another layout than it declares](#a-binary-that-loads-by-another-layout-than-it-declares),
  which `lint` refuses since 2.7.2
- has a second loader path (`PT_INTERP`) that differs, or an absolute one that is not UTF-8
- has a second `PT_DYNAMIC` entry that differs
- has a dynamic or string table whose declared size or segment ends too early, so that scratchsmith could
  miss a library name, a search path or a hardening flag
- has program headers, or a dynamic, string or symbol table, that the loader can read from another place

Two rare kinds of genuine Linux file can be refused. For a program with a loader path that is not UTF-8,
link it with another path. For a 64-bit file of about 12 GiB or more, strip it.

Through 2.7.4, scratchsmith did not check the size that the ELF header gives for a program header. musl's
loader reads the program headers of a library by that size, so it could load another library than
scratchsmith showed. Now the same commands also exit `1` for a file that has program headers and gives
them another size than the standard one: 56 bytes in a 64-bit file, 32 in a 32-bit one. The kernel and
glibc refuse such a file, and linkers do not write one.

</details>

## A sysroot

These cases are about the root that you name with `--sysroot`.

<details markdown="1" id="sysroot-path-that-leads-out-of-the-root">
<summary markdown="block">

### A `--sysroot` path that leads out of the root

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
- For a glibc program, `$ORIGIN` reads the root's own directory.

A root is a tree of the target system, where a link that names a host file is broken anyway. But a link
that you made by its host path, such as `/srv/root/app -> /srv/root/bin/app`, did pack before. Make it
relative, or name the real file. For a relative `PT_INTERP`, see
[A relative loader path](deprecations.md#relative-loader-path).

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

A link of your own: through 2.7.3, the path of the binary, an `--add-binary` or an `--add-file` could
go through a link outside the root to a link in the root. If that link led out of the root, `pack`
took the host's file, and so did `graph` for the binary. Since 2.7.4, the root's own file is taken,
or the command fails with exit `1` if the root does not have it. If you want the host's file, give
its own path.

Beside a program outside the root: through 2.7.4, a relative `--include`, or a library that a program
finds through `$ORIGIN` or needs by a relative path, could go through a link in the root to a host file.
Then `pack` (also `pack go`) and `graph` took that file. Since 2.7.5, such a path is followed from that
link on as in a chroot of the root. If the root has no file there, a relative `--include` or a needed
relative path fails the command with exit `1`. A search through `$ORIGIN` goes on to the next directory,
and fails with exit `1` if it finds the library nowhere. This also changes a rare valid path: one where
the link stays in the root and a later `..` leads out, such as `../root/link/../../host/libfoo.so` with
a `link` that leads to `usr`. If you want the host's file, use a path that goes through no link in the
root.

</details>

<details markdown="1" id="sysroot-package-database">
<summary markdown="block">

### A `--sysroot` package database that links out of the root or cannot be listed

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
pack forever. Now the tool reads [a private copy](platforms.md#packages-from-the-database-of-the-root) of
the files that it needs. A FIFO, a socket or a device in place of a database file that the tool
reads is refused, also one that may be missing, such as an rpm index or dpkg's `triggers/File`. The
exit codes are the same. Files of more than 4 GiB in all are refused too. The `info/<package>.list`
file of a dpkg package is refused only when `dpkg-query` fails on it. dpkg and rpm write only
regular files there, and the database of a distro image takes tens of megabytes, so no working image
depends on such a database. Replace the file, or pack with `--packages none`. A FIFO, a socket or a
device at the name of another database format beside a real database, or at `rpmdb.sqlite-wal`, is
left out of the copy and not refused.

The lookup also fails if neither `$TMPDIR` nor
[another private place](platforms.md#packages-from-the-database-of-the-root) can take the copy. Set
`TMPDIR` to a writable directory with room for it.

</details>

## Other flags of `pack`

These cases are about `--smoke`, about `--deny` and `--require`, about `--scan-fail-on` with `--upx` or
with a file that grype could not unpack, copy or read, or could miss behind a kept link, about a
configuration of syft or grype in the directory where `pack` runs, about a link at the default SBOM
path, about `--sign` with a cosign that cannot read the private folder, about `--oci-archive` to a
stream, and about the `--output` directory of `--no-build` and the files in it.

<details markdown="1" id="smoke-run-whose-loader-refused-a-library-version">
<summary markdown="block">

### A `--smoke` run whose loader refused a library version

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

### A library on `--deny` that ships under another name

</summary>

`--deny` fails the pack if a library on its list ships. Through 2.5.0, it knew each library only by
one name that the program or a library asked for, and by its file name. It did not check a shared
library that `--add-binary` adds. So a denied library could ship, and the pack exited `0`, when the
binary named it by a path or by another link, or when `--add-binary` added it.

Now `--deny` and `--require` match
[every name that a library has in the image](check-image.md#gate-on-libraries), `--add-binary` libraries
included. A pack that ships a denied library exits `1`, and the error names the library. `--require`
can now pass where it failed before.

Only a pack that ships a library on your own `--deny` list fails. Build the program without that
library. If you accept the library, take its name off `--deny` or the `deny` key or Action input.

</details>

<details markdown="1" id="upx-with-scan-fail-on-on-a-go-program">
<summary markdown="block">

### `--upx` with `--scan-fail-on` on a Go program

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
[Deprecated input shapes](deprecations.md#deprecated-input-shapes) says, and 3.0 refuses the pair. A Rust
program built with `cargo auditable` does carry its crate list, and the compression may hide it
from syft, so until 3.0 its gate may also miss crates. Drop `--upx` for such a program now.

</details>

<details markdown="1" id="scan-fail-on-file-not-checked">
<summary markdown="block">

### `--scan-fail-on` with a file that grype could not unpack or copy

</summary>

grype leaves out an archive that it cannot unpack
[in `$TMPDIR`](check-image.md#files-that-syft-and-grype-copy-to-tmpdir), or another file of the image that
it cannot copy there, such as the package database of an RPM system. It still exits 0. Through
2.6.5, `--scan-fail-on` then passed an image with a vulnerable library in it, in a file that the
gate never checked. Now the pack exits `1` if grype's log shows a write error that `pack` knows. The
log shows it for each file except a Nix database. This applies when `$TMPDIR` has too little room,
when it is missing or read-only with `--no-build`, or when another error stops the write, such as a
file size limit. Set `TMPDIR` to a writable directory with more room.

Through 2.7.3, the gate could also pass in these two cases, and now the pack exits `1`. grype failed on
its own folder in `$TMPDIR` for a file of the image whose path starts with `/gomodule-`: after some
errors, `pack` only warned. grype could not copy an archive with a name of about 245 bytes or more: `pack` said nothing.
Give such an archive a shorter name.

</details>

<details markdown="1" id="scan-file-without-owner-read">
<summary markdown="block">

### `--sbom` or `--scan` with a file that its owner cannot read

</summary>

A staged file keeps the read, write and execute bits of its source, which can give the owner no read
access, as in mode `0055`. Through 2.7.1, syft and grype left such a file out with no message, so the
SBOM did not list it and `--scan-fail-on` passed without a check of it. Now `pack` gives the owner
read access [while the two tools run](check-image.md#files-without-owner-read-access), and then sets the
mode back. The gate can then fail on a finding in such a file. The mode of the delivered file does
not change.

If `pack` cannot make the file readable, a pack with `--scan-fail-on` exits `1`. Without that gate,
the report has a warning. Give the owner of the source file read access, or leave the file out.

</details>

<details markdown="1" id="scan-with-a-dot-dot-link">
<summary markdown="block">

### `--scan-fail-on` with a kept link that has a `..` in its value

</summary>

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a
link. If its value has a `..` part after another kept link, such as `/x/l/../dpkg`, syft and grype did
not read it as the image does. Through 2.7.1, they could miss the files behind it, and
`--scan-fail-on` passed without a check of them. Now both tools read
[a second tree](check-image.md#links-in-the-sbom-and-the-scan), in which each link leads where it leads in the
image. The gate can then fail on a finding in such a file.

If `pack` cannot make that tree and the value of a kept link has a `..` part, a pack with
`--scan-fail-on` exits `1`. Without that gate, the report has a warning. The message names the reason,
such as a path that is too long or no room for a copy. Give the file or link that did not fit a shorter
path in the image, set `TMPDIR` to a writable directory with room for two copies of the rootfs, or use
a link with no `..` in its value.

</details>

<details markdown="1" id="scanner-configuration-in-the-working-directory">
<summary markdown="block">

### A configuration of syft or grype in the directory where `pack` runs

</summary>

Through 2.7.1, syft and grype read a configuration file, such as `.grype.yaml` or `.syft/config.yaml`,
from the directory where you run `pack`, so a project could change what `--scan-fail-on` and `--sbom`
report on it, and where the tools write their files. Now the tools do not read such a file. Only a
`.grype.yaml` or `.syft.yaml` in your home directory still applies. The gate can then fail on a finding
that the file left out. A warning names the file.

One value still counts: in a pack with a scan, `pack` applies the `fail-on-severity` of a grype file as if
you passed it to `--scan-fail-on`, and the stricter of the two wins. So the pack also exits `1` on a file
of the image that grype could not read, where 2.7.1 only warned or said nothing. If `pack` finds the key
in a form that it does not read, or cannot read the configuration file, it exits `1` too. It does not see
a key written with escapes.

To use the file of a project that you trust, name it in `GRYPE_CONFIG` or `SYFT_CONFIG`. The tool then
starts in the directory where you run `pack`, as before. A relative path inside that file starts there
too, in the project, also when you set the variable for every project.

The tools start in the directory where you run `pack`, as before, if it has no entry whose name starts
with `.syft` or `.grype`, in upper or lower case, and none named `dir:`. With such an entry, or if
`pack` cannot list the directory, they start in a private folder. That includes a pack that you run in
your home directory, if it holds a `.grype.yaml` or `.syft.yaml`. Then these can make the pack exit `1`:

- A relative path inside a configuration file in your home directory or an XDG directory starts at the
  private folder. If the tool can still write there, the pack exits `0`, but a file such as a log is
  gone after the run. From 2.7.5, a warning says so if no other warning names a file that the tool does
  not read. Write an absolute path there, or name that file in the variable.
- A shim of a version manager, such as mise or asdf, does not find the version that your project sets. Set
  the variable, or put the real program first in `PATH`.
- Another script in place of syft or grype starts there too, so it
  [must not pass on `$PWD`](usage.md#stage-a-rootfs-directory-and-build-no-image).

[The configuration of syft and grype](check-image.md#the-configuration-of-syft-and-grype) says what still
applies.

</details>

<details markdown="1">
<summary markdown="block">

### A project entry that grype reads in place of the image

</summary>

If you name a configuration in `GRYPE_CONFIG`, grype starts in the directory where you run `pack`. Through
2.7.4, if a `--no-build` pack also
[staged in the output directory itself](usage.md#the-private-folder-and-when-the-pack-stages-in-the-output-directory-itself),
as with an unusable `$TMPDIR`, grype could read an entry of the project in place of the files of the
image. So `--scan-fail-on` could pass without a check of them. Now such a pack with `--scan` or
`--scan-fail-on` exits `1` before grype starts if the directory where you run `pack` holds an entry of any
type at `dir:` plus the path of the output directory. For the output directory `/work/out`, that is
`dir:/work/out`: a folder named `dir:`, with `work/out` in it. The message names the entry.

No tool is known to make such an entry. If it is yours, rename the folder `dir:`, set `TMPDIR` to a
writable directory with enough room, or run `pack` in another directory.

</details>

<details markdown="1" id="link-at-the-default-sbom-path">
<summary markdown="block">

### A link at the default SBOM path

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

### `--sbom --sign` with a cosign that cannot read the private folder

</summary>

Through 2.7.2, `pack --push --sbom --sign` gave cosign the file at the SBOM path after the push, so
whatever changed that file in the meantime also changed the signed attestation. Now cosign gets the
SBOM that `pack` made, from a [private folder](reference.md#temporary-directories) in `$TMPDIR` (or `/tmp`)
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

### An OCI archive with a workflow command, written to a stream in GitHub Actions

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

### An `--output` directory that something else changes while `pack` runs

</summary>

Through 2.6.5, `pack --no-build --output DIR` staged in `DIR` itself. So another user who could write
to `DIR` could lead a write out of it, or swap the tree that `--scan-fail-on` reads. Now the pack
copies the finished tree into `DIR`. It exits `1` in these cases:

- an entry of another user is in `DIR`, or in a directory that the pack filled there
- another user [can change `DIR`](deprecations.md#output-staged-in-place), and something took a name that the pack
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
was made). When it [stages in `DIR` itself](deprecations.md#output-staged-in-place), it makes none of these checks.

</details>

<details markdown="1" id="setuid-file-in-a-no-build-rootfs">
<summary markdown="block">

### A setuid, setgid or sticky file in a `--no-build` rootfs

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

## A registry login

These cases are about where `--push`, `index` and `verify` send a login from the Docker config. A
realm is the token server that a registry names for logins. The last case is about what the registry
answers to a push with `--sign`.

<details markdown="1">
<summary markdown="block">

### An identity token sent to an `http` realm, or across a redirect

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

### A registry password sent to an `http` realm, or across a redirect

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
[asks again after a failed try](reference.md#logins-and-token-servers). If that leads to a Bearer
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

### A registry login challenge with a hidden or repeated realm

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

### A login at an address behind a second redirect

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

### `--sign` when the registry's header names another digest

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

## The checks of `verify`

These cases are about what `verify` accepts as a signature by the signer that you name.

<details markdown="1">
<summary markdown="block">

### An image with an attestation and no signature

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

### An identity pattern with an alternative that is not anchored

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

<details markdown="1" id="cosign-variable-in-verify">
<summary markdown="block">

### A cosign variable that replaces what `verify` checks

</summary>

cosign reads an option that is not on its command line from an environment variable, such as
`COSIGN_KEY` for `--key`. Through 2.7.3, `verify` passed all these variables on. Some replace the
identity, the issuer or the image to check, so `verify` could exit `0` for a signer or an image that
cosign had not checked.

Now `verify` runs cosign without these variables, for the signature and for the `--sbom` attestation:

- `COSIGN_KEY` and `COSIGN_SK`
- `COSIGN_CERTIFICATE_IDENTITY`, `COSIGN_CERTIFICATE_IDENTITY_REGEXP` and
  `COSIGN_CERTIFICATE_OIDC_ISSUER_REGEXP`
- `COSIGN_CHECK_CLAIMS`, `COSIGN_LOCAL_IMAGE` and `COSIGN_ATTACHMENT`

If the signer that you name did not sign the image, `verify` exits `1`. To check a signature by a key,
which has no identity, run `cosign verify --key`. All other variables still reach cosign, such as
`COSIGN_TRUSTED_ROOT` and `SIGSTORE_ROOT_FILE` for a private Sigstore.

</details>

## The archive that `unpack` reads

These cases are about the archive itself: the image that its `index.json` and `manifest.json`
name, its JSON files, its tar headers, its first bytes, its size, and a change to it while `unpack`
runs.

<details markdown="1">
<summary markdown="block">

### An OCI archive with a PAX global header after an extension header

</summary>

This is [the same case as in a layer](#a-pax-global-header-between-an-extension-header-and-its-entry),
among the entries of the archive itself. Through 2.6.5, `unpack` accepted such an archive, as
`docker load` does. Now it refuses the archive with the same error, and exits `1` before it
writes any file.

</details>

<details markdown="1">
<summary markdown="block">

### An OCI archive with two `index.json` files, or a name image tools read another way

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

### An OCI archive whose tar headers `docker load` reads another way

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

### An archive whose first bytes are compressed data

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

### An OCI archive whose `manifest.json` names another image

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

### An OCI archive with two images for one platform under two names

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
[Inspect and compare](inspect.md#platform-names-aliases-variants-and-the-errors).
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

### Image JSON with a key in another case, or a key given twice

</summary>

Docker, containerd and skopeo read `index.json`, manifests and image configs with Go's JSON
library, which matches a key in any case. Through 2.5.0, `unpack` matched keys exactly, so a
manifest with both `layers` and `Layers` named one list of layers to `unpack` and another to a
runtime.

Now `unpack` refuses, and exits `1`, an index, manifest, descriptor, platform, image config,
`rootfs` in an image config or `manifest.json` item that gives a key it reads in another case, or any
key twice. Other objects, such as labels and annotations, may hold any keys. Image tools write each key
once, in its spec case. Docker still runs an image from a tool that does not, and `unpack` has no way
around the refusal. If you build the image, write each key once, in its spec case.

Through 2.7.1, `unpack` did not read the `annotations` key of a descriptor, so it accepted that key in
another case. It did not read the `rootfs` of an image config either. Now it refuses both too.

</details>

<details markdown="1">
<summary markdown="block">

### An archive entry or a piped archive with no size limit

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

### An image index, manifest or config over 4 MiB

</summary>

Through 2.6.2, `unpack` read `index.json`, `manifest.json` and each image index, manifest and
config blob whole into memory, up to the entry limit of 2 GiB plus 2 MiB. So an archive could
pad one of these files, or name a large layer as its manifest, and make `unpack` hold it all in
memory.

Through 2.7.1, `unpack` read an image config only for `--platform` or beside a `manifest.json`.
It did not read any other config, so a large one did not fail.

Now `unpack` refuses any of these over 4 MiB, and exits `1`. It stops reading the file at the limit, and
checks a blob's size before it reads the blob. The error names the file or the blob's digest, and the
limit. The `distribution` registry refuses a manifest or index over 4 MiB. An image config is far
smaller, but Docker runs an image with a larger one, such as one with very large labels. `unpack` has no
way around that refusal. An `index.json` or `manifest.json` takes a few hundred bytes for each image, so
it needs thousands of images in one archive to reach the limit. Save fewer images to one archive.

</details>

<details markdown="1">
<summary markdown="block">

### An archive file that changes while `unpack` runs

</summary>

In 2.6.2, when `unpack` first read and verified a blob of an archive file, it copied the blob to a
temporary file and used that copy. Now, when it uses a blob, it reads it from the archive file
again and checks its digest again. If the blob changed, or the archive file now ends before the
blob does, `unpack` refuses it and exits `1`. It refuses a layer before it applies any of it, and
the layers before it are already applied. Only another writer that changes the archive while
`unpack` runs can cause this, so no working unpack depends on it. An archive from a pipe is read
once, as before.

</details>

## The layers that `unpack` applies

These cases are about the layers of the image: their compression, their digests in the image config,
their tar entries, their whiteouts (entries that delete a file from the layers below), and how much
they hold.

<details markdown="1">
<summary markdown="block">

### A layer whose bytes are compressed another way than its media type says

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

### A layer that the image config does not name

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

### A gzip layer of more than one member

</summary>

A gzip layer can hold several gzip members, one after another, as `cat a.gz b.gz` writes.
Docker reads every member. Through 2.0.0, `unpack` read only the first, so a second member
could carry files that the image installs and the audit never showed.

Now `unpack` reads every member. Bytes after the last member that do not start another member
make `unpack` fail with exit `1`. Docker refuses those bytes too, so no working image has them.

</details>

<details markdown="1">
<summary markdown="block">

### A layer with data after its end, or cut short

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

### A sparse entry in a layer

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

### A malformed, repeated or empty PAX record in a layer

</summary>

A PAX record is a line in a tar header that holds extra details for the next entry, such as a
long name. Through 2.0.0, `unpack` skipped a record that it could not parse, and wrote the
entry anyway.

Now `unpack` refuses a layer with a PAX record that has a wrong length or no `=`, and exits `1`. It
refuses the layer before it writes any file from it, and the error names the entry. Docker's tar
reader refuses such a record too. Docker also refuses some that `unpack` still reads, such as a user
name with a zero byte, or an empty line after the last record.

From 2.0.1 through 2.7.4, `unpack` took each newline as the end of a record. So it refused a layer
with a newline in the value of a record, which Docker loads. The binary value of the
`security.capability` attribute can hold such a byte. Now `unpack` reads that layer too. It still
refuses the layer if the newline makes `unpack` and Docker read another name, link target, size or
sparse record.

Docker itself can write a layer that is still refused, in rare cases. An attribute value with an empty
line, or with a newline at its end, hides the records after it from `unpack`. One of them is the path of
the file, if it is over 100 characters or not ASCII. Docker stores file capabilities as such a value. It
holds an empty line for some rare sets, such as `CAP_DAC_OVERRIDE`, `CAP_FOWNER`,
`CAP_LINUX_IMMUTABLE` and `CAP_NET_BROADCAST` together. The path itself, or the target of a symlink, can
also hold the newline, if it is over 100 characters or not ASCII. To get the files of such an image,
export a container of it:

```sh
docker load -i app.oci.tar                 # prints the name or the ID of the image
docker create --name unpacked IMAGE /x     # /x need not exist: the container never starts
mkdir rootfs
docker export unpacked | tar -x -C rootfs
docker rm unpacked
```

Docker adds a few files of its own, such as `.dockerenv` and `etc/hosts`. This `tar` applies no check
of `unpack`, and it keeps setuid bits if you run it as root. So do it only for an image that you trust.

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

### A layer entry that a container runtime reads another way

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

### A PAX global header between an extension header and its entry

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

### A PAX global header whose name a runtime acts on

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

### A hard link that differs from its AUFS file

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

### A character device with the number 0:0

</summary>

Overlay storage marks a deleted file with a character device 0:0, so Docker hides the lower file at the
path of such an entry. Through 2.7.1, `unpack` wrote an empty file there and said nothing. Now it exits
`1` before it writes or deletes any file for that layer. It compares the bits that the kernel keeps. No
driver uses 0:0. But a tar of the upper directory of an overlay mount holds such a device for each
deleted file. In a layer, write a `.wh.<name>` marker in its place.

</details>

<details markdown="1">
<summary markdown="block">

### A whiteout that climbs above the image root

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

### A whiteout or entry that runtimes place differently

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
a directory over the link of a lower layer, or a symlink of its own, outside the AUFS directories
below, that leads through no link of a lower layer. Every runtime places these the same way. A
directory that the layer adds over a lower directory does not count. It merges with the lower one and
keeps a link that lies beneath it.

Through 2.7.4, `unpack` skipped a marker that names no file (`.wh.`, `.wh..` or `.wh...`), and
followed a link in a directory of Docker's old AUFS storage, such as `.wh..wh.plnk`. Some runtimes
refuse such a marker, others delete a whole directory for it, and some leave out what these
directories hold. Now `unpack` exits `1` for the marker, and for an entry or hard link whose path
leaves such a directory through a link in it. It finds the second case only as it writes the layer.
Old images with files in these directories still unpack, with a warning that names the directories.

Through 2.7.4, `unpack` also ignored the extended attributes with which overlay storage hides, replaces
or deletes files. Some runtimes set them from the layer, so the container showed other files than the
unpacked tree. Now `unpack` exits `1` before it writes or deletes any file for a layer that sets one of
these:

- `trusted.overlay.opaque`, `user.overlay.opaque` or `user.fuseoverlayfs.opaque`, with a value that
  starts with `y`
- `trusted.overlay.redirect` or `user.overlay.redirect`
- `trusted.overlay.whiteout` or `user.overlay.whiteout`
- `trusted.overlay.whiteouts` or `user.overlay.whiteouts`
- `trusted.overlay.metacopy` or `user.overlay.metacopy`

With `metacopy`, a container can show the content of the lower file at that path, or fail to read the
file.

GNU tar with `--xattrs` writes `user.overlay.opaque` if you run it over the upper directory of an overlay
mount with `userxattr` in which a directory was removed and made again. In a layer, write a
`.wh..wh..opq` marker in that directory in its place. As root, over the upper directory of a mount with
`metacopy=on`, it writes `trusted.overlay.metacopy` for a file of which only the mode or owner was
changed. In a layer, write the full file without the attribute. Podman 1.7 with fuse-overlayfs before
0.7.5 may have written `user.fuseoverlayfs.opaque` into an image. Build such an image again with a
current version. An image with `user.overlay.origin`, which Podman before 5.0 wrote, still unpacks.

</details>

<details markdown="1" id="an-image-whose-layers-decompress-past-16-gib-in-all">
<summary markdown="block">

### An image whose layers decompress past 16 GiB in all, or a manifest of more than 500 layers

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

### An image that makes more files, or longer paths, than any image holds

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

A layer whose entries alone pass the first limit is refused before it changes anything. From 2.7.5,
this normally also holds for a layer that passes it with the directories above its entries. `unpack`
has no way around these limits, also for a valid image that goes over one.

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

## A scratchsmith release

<details markdown="1" id="checksums-signed-from-another-branch">
<summary markdown="block">

### A `checksums.txt` signed from another branch than `main`

</summary>

Through 2.6.5, the GitHub Action and `install.sh` (where cosign is installed) accepted a
`checksums.txt` that the release workflow signed on any branch. Now they refuse one that was not
signed on `main`. Every release so far was signed there, so no working install depends on another
branch.

</details>
