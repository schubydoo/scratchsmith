# Inspect and compare

These commands show what a binary needs and what an image holds: `graph`, `diff` and `unpack`.

Some sections are closed at first. Select the title of a section to open it.

## Inspect the dependency graph

To see the libraries `pack` resolves for the binary, without building an image, run `graph`:

```sh
scratchsmith graph ./app                                      # ASCII tree of the resolved deps
scratchsmith graph --format json ./app                        # machine-readable adjacency list
scratchsmith graph --include /opt/app/plugins/liba.so ./app   # add a dlopen'd library, like pack
```

The tree's first line is `binary: `, the binary's file name and, in parentheses, its real path, for
example `binary: app (/work/app)`. With [`--sysroot-image`](platforms.md#a-root-from-a-distro-image), a library of
the image has its path in the image there. The tree shows each library in full the first time. A later
repeat is marked `(*)`, so a shared dependency or a cycle does not print twice. A tree has 64 levels at
most. A library at the last one that needs others is marked `(continued below)`, and a line
`continued: ` with its name and path starts a new tree for what it needs. A dependency that
does not resolve is shown as `(missing)`, and `graph` then exits with code 1 after it prints the
tree. If the binary has a loader (`PT_INTERP`) and `graph` finds it, a line after the tree names it.
Any `warning:` lines on standard output come last. The `note:` lines that `pack` prints about the
search, such as one for an entry that the loader does not search, are on standard error, also with
`--format json`. The JSON report has them too, in `notes`.

`graph` shows the binary's own dependency tree and `--include`. It does not show the NSS modules
(`libnss_files.so.2`, `libnss_dns.so.2` and `libresolv.so.2` by default) or an `--add-binary`
program and its libraries, which `pack` also stages. The pack report lists the NSS modules
under its payload sizes (`size.entries` in `--format json`). With glibc before 2.34, the entry of
`libresolv` is its versioned file, such as `libresolv-2.27.so`, if the program needs that library.

<details markdown="1">
<summary markdown="block">

### The `graph` JSON report

</summary>

`graph --format json` prints one object with these fields:

| Field | Meaning |
|---|---|
| `root` | The binary's real path |
| `interpreter` | The path of the loader that the binary names. If the loader has a node, its `id` is the real path, which can be another one, and which has the root in front with `--sysroot`. Null if the binary has none, or if it did not resolve |
| `libc` | `"glibc"` or `"musl"`. Null when `interpreter` is null. **[open to new values](reference.md#for-scripts)** |
| `sysroot` | The `--sysroot` directory, or `/` |
| `sysroot_image` | From 2.12. The image given to [`--sysroot-image`](platforms.md#a-root-from-a-distro-image), or null. `sysroot` is then the temporary directory that held its root, which is gone after the run |
| `nodes` | The nodes of the graph, with the fields below |
| `missing` | Every soname that did not resolve, and the loader's path if it did not. For a musl program without its loader, the names that the loader itself answers, such as `libc.so` or `libc.musl-x86_64.so.1`, are only in a node's `missing` |
| `warnings` | The warnings, as text for people. Empty when there are none. The list below has the cases |
| `notes` | From 2.8. The notes about the search, without the `note: ` in front. Empty when there are none. A note is text for people, and its wording can change |

`warnings` can hold a line for each of these:

- A library of another ELF class or machine than the binary, and from 2.10 also one of another byte order or
  ARM float type.
- A library that [the loader can fail to find](configure-image.md#library-only-an-include-finds), for each object
  that needs it, or the file that Scratchsmith refuses. This comes only if `graph` finds every library only with
  one search for the program and all `--include` libraries together.
- For a glibc program: a needed name with a `$` token, for each object that needs it, if the library was found at
  the name as written.
- For a glibc program with `--sysroot`: a file outside the root that
  [a library in the root may not take](security-changes.md#sysroot-path-that-leads-out-of-the-root), while another
  copy is found. Only the first 16 such files get a line.
- For a glibc program with `--sysroot`: a search path entry
  [through a file](platforms.md#how-scratchsmith-reads-paths-under-the-root) that a library is found by.
- For a glibc program with `--sysroot`, from 2.12: a library that the root's loader takes from
  [a folder of `ld.so.conf`](platforms.md#the-folders-of-ld-so-conf), while `graph` takes another file.
- For a glibc program: the copies that the loader skips because they are for another CPU, byte order or ARM float
  type, all in one line that names at most 16 of them and what is missing or refused. This comes only if a library
  of the program is missing or refused with the copies that the loader takes. A line of the same kind says that
  Scratchsmith keeps an older value for `$LIB`.
- With `--sysroot`: a needed name that ends in `/` or `/.` after a file. No loader opens such a path.
  [3.0 refuses it](deprecations.md#needed-name-that-ends-in-a-slash).
- A loader path [that the kernel cannot use](deprecations.md#loader-path-that-the-kernel-cannot-use), which 3.0
  refuses. Before 2.10, only one that ends in `/` or `/.` got a line.
- From 2.10: a loader path that leads to a file that names a loader itself, so that is probably no loader.
- For a musl program: a library that its loader can miss. The loader reads `$ORIGIN` as another directory, cannot
  read it because the path of the program is too long, or skips an entry that is too long.
- For a musl program outside the `--sysroot` root: that `pack` or `graph` searched
  [beside the program last](platforms.md#how-scratchsmith-reads-paths-under-the-root). This comes only if a
  library of the program is missing or refused in the order in which the loader searches.

A line that names 3.0 is a [deprecation](deprecations.md#deprecated-input-shapes), and `graph` prints it on
standard error too.

Some lines are only on standard error, and in no field: the `note:` lines that are only about a
missing library, the warning that a relative loader path was read from the current directory, the warning
about a path that cannot be read, the warnings about a part of a root's `ld.so.conf` that Scratchsmith
cannot read or that is past a limit, and the warnings about libraries that a file names in a `DT_AUDIT`,
`DT_DEPAUDIT`, `DT_FILTER` or `DT_AUXILIARY` entry.

Standard error gets about 256 KiB of lines about one thing, such as libraries of another architecture. Then one
more line says how many are left out. Many lines about one thing hide no line about another. The fields
`warnings` and `notes` still hold all of their own lines, but for those about the folders of a root's
`ld.so.conf`. These stop at the same limit, and the last one says how many are left out.

Each node has these fields:

| Field | Meaning |
|---|---|
| `id` | Its real path |
| `name` | The soname the loader searched for, the loader's own file name for its node, or the binary's file name |
| `needs` | The ids of the nodes it needs |
| `missing` | Its own sonames that did not resolve |

</details>

<a id="see-each-decision-with-verbose"></a>

## See each decision with the verbose flag

To see why a library was picked, or where a file was staged, add `--verbose`. It works before
or after the subcommand:

```sh
scratchsmith --verbose pack --no-build -o rootfs ./app
scratchsmith graph --verbose ./app
```

The command then prints one line on standard error for each decision, each starting
`verbose: `. Each line says one of these:

- the loader that the program names, and the default directories that it searches
- for a glibc program with a root: the folders that its `ld.so.conf` names, if there are any, at most
  the first 64
- the directories that an object searches, at most the first 64, and only the start of a path of
  more than 4,096 bytes. For a musl program outside the `--sysroot` root, also the paths under the
  root that the search tries last for its `$ORIGIN` entries, or those beside the program if the search
  starts again, again at most 64
- the file that a `DT_NEEDED` name (a library that the ELF lists as needed) resolves to, or that
  it is not found, or already loaded
- with `--sysroot`: that a file outside the root is not taken
- that a library is missing, or a file is refused, in the order of the loader, so that a second walk
  takes the `--include` libraries together with the program
- for a glibc program with `--sysroot`: that a library is missing, so that the search starts again, and last
  in the folders of `ld.so.conf`
- for a glibc program: that a library is missing or refused, so that the search starts again with
  [the copies that an older release took](architecture.md#resolve)
- for a musl program outside the `--sysroot` root: that a library is missing or refused, so that the search
  starts again in [the order of 2.9.4](platforms.md#how-scratchsmith-reads-paths-under-the-root)
- for `pack`: the binary, interpreter, libraries and name-service files it stages
- for `pack` with `--add-binary`: that a search for a library as one program opens it starts. The
  image does not always get what such a search finds.
- for `pack`: each link it makes
- for `pack`: the directories in the image's `/etc/ld.so.cache` (for musl, the search path file
  it writes), or that a static program needs no cache
- for `pack --init`: the files added for a dynamic tini
- for `pack --push`: whether the registry has each blob, or why the check failed, and so
  whether it is uploaded
- for `pack --push`, `index` and `verify`: that the stored username and password are not used,
  because the registry asks for no login
- for `pack --push`, `index` and `verify`: that the registry refused a token, and scratchsmith got a
  new one
- for `pack github --asset-bundle`: why cosign did not confirm
  [the repository of the signature](pack-go.md#the-repository-of-a-signature)
- for `verify`: the same for [the signature or the attestation](verifying.md#the-repository-of-the-signer)
- for `pack go --cgo-confine`: the environment variables that the build does not get, or gets
  with another value

Standard output and every other line stay as they are without the flag, so `--format json` still
prints only JSON. With `--sysroot-image`, a path in the image is written as `IMAGE:/path`. The wording of
the `verbose: ` lines is for reading, not parsing, and can change in any release.

## Diff two builds

To catch image drift, stage a program before and after you build it again, and compare the rootfs
directories. Pack the same path both times. The program keeps its path in the image, so two builds with
two paths always differ:

```sh
scratchsmith pack --no-build --output old ./app
make app                               # or another command that builds ./app again
scratchsmith pack --no-build --output new ./app
scratchsmith diff old new              # files added, removed, changed, mode changes, size delta
scratchsmith diff --exit-code old new  # exit non-zero if they differ (a CI gate)
```

With `--exit-code`, `diff` exits `1` if the trees differ. It also exits `1` if it cannot read a
directory. The report is on standard output only in the first case. FIFOs, sockets and devices alone
[do not fail it until 3.0](#special-files-in-a-diff).

`diff` marks an added file with `+`, a removed file with `-`, and a changed file with `~`.
It also compares permission bits: a regular file or directory in both trees whose mode differs
prints as `~ path (mode 0755 -> 0644)`, so a lost exec bit or a world-writable directory fails
`--exit-code`. A symlink has no mode of its own, so only its target is compared. An empty
directory in only one tree prints as `+ path/ (empty directory)` or `- path/ (empty directory)`.
A directory that holds anything shows through the files in it. `diff` then prints the total
size delta.

<a id="special-files-in-a-diff"></a>From 2.11, `diff` also names a FIFO, a socket or a device that is
in only one tree, such as `+ run/app.sock (socket)`, or whose type or device number differs, such as
`~ dev/null (character device 1:3 -> character device 1:5)`. It does not compare the mode of such a
file. If nothing else differs, `--exit-code` still exits `0` and prints a deprecation warning.
[3.0 exits `1`](deprecations.md#diff-special-files). A directory in only one tree that holds only
such files also prints as an empty directory, which already fails `--exit-code`. `pack` and `unpack`
write no such files, but a tree from another tool can hold them.

`diff` does not compare owners, hard links, extended attributes or the image config, such as its
entrypoint and labels. A difference in only these passes `--exit-code`.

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

File capabilities can also give a program root's rights. Compare the `file_capabilities` lists too. Equal
lists prove nothing unless `file_capabilities_complete` is `true` in both reports.

A file name that is not valid UTF-8 is escaped whole, in both the text and the JSON output:
its invalid bytes become `\xNN`, and a backslash, a quote or a control character in it is
escaped too. Another file can have the escaped text as its real name. The two then look the same in
the text output, and the JSON report tells them apart in `escaped_paths`.

<details markdown="1">
<summary markdown="block">

### The `diff` JSON report

</summary>

`--format json` emits the same data for a machine:

| Field | Meaning |
|---|---|
| `added`, `removed` | The added and the removed files, each with `path` and `size` |
| `changed` | A list of the changed paths |
| `mode_changed` | The files whose mode changed, each with `path`, and `before` and `after` as four octal digits |
| `dirs_added`, `dirs_removed` | The paths of the added and of the removed empty directories |
| `special_files` | From 2.11. The FIFOs, sockets and devices that differ, each with `path`, and `before` and `after` for the two trees. Each of these is null if that tree has no such file at the path, or has `kind`, which is `"fifo"`, `"socket"`, `"character_device"` or `"block_device"`, **[open to new values](reference.md#for-scripts)**, and `device`, the number of a device such as `"1:3"`, or null |
| `escaped_paths` | From 2.8. An entry for each path in the lists above that is escaped because the name is not valid UTF-8. `field` is the name of the list, **[open to new values](reference.md#for-scripts)**, and `index` is the place in it, from 0. Any other path is the name itself |
| `size_before`, `size_after` | The total file bytes of each tree. A total past 18446744073709551615 (2^64 - 1) shows as that number |

</details>

<details markdown="1">
<summary markdown="block">

### File modes in a staged tree and in the image layer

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

## Unpack an image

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

A successful `unpack` does not prove that `docker load` accepts the archive. `unpack` can read some
malformed archives that `docker load` refuses.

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

### Platform names: aliases, variants and the errors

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
names, and a plain link to a setuid file makes the file plain, so neither name is listed. If a later
layer changes a file that way, some container runtimes leave its other names as they were. The report
then lists each of those names with every setuid and setgid bit that it can have, and `unpack` warns.

`unpack` does not set file capabilities (the attribute `security.capability`) either. It prints one
warning line for each regular file in the final image that has them, and lists it in the
`file_capabilities` field. If that list can be wrong or incomplete, it warns, and
`file_capabilities_complete` is `false`. A hard link entry gives its capabilities, or none, to every
name of its file.
To require an image without file capabilities, run
`jq -e '.file_capabilities_complete and .file_capabilities == []'` on the report.

`unpack` writes an empty file in place of a device or FIFO, and prints one warning line on standard
error for each one in the final image, with its path and type. It also warns about:

- [A PAX global header](security-changes.md#a-pax-global-header-whose-name-a-runtime-acts-on) for which some
  container runtimes make a directory that the unpacked tree lacks.
- [Files in AUFS directories](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently) of an
  old image, such as `.wh..wh.plnk`, which some container runtimes leave out.
- A `user.fuseoverlayfs.origin` attribute that names another path. A container on fuse-overlayfs can then
  show other files than the unpacked tree. `unpack` prints one line, also for several such attributes,
  or if the image has more of them than it can check.
- A whiteout that some container runtimes read in another way, so that a container can show other files. We
  know of no tool that writes one. Unless it
  [refuses the layer](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently), `unpack` mostly
  does what overlay storage does, and prints one line for the image, which names one case. The field
  `whiteouts_ambiguous` of `--format json` is then `true`. These are the cases:
    - an opaque whiteout of a directory above the entry's own, after an entry whose directory has no entry
      before it, such as `d/.wh..wh..opq` after `d/i/f` with no `d/i/` before that. The entry stays.
    - a whiteout after an entry that the layer puts under a link or file of its own. The entry stays.
    - an opaque whiteout above the directory of an earlier whiteout that has no entry. That directory stays,
      empty, unless another whiteout of the layer deletes it.
    - an opaque whiteout beneath a file of a lower layer. A directory replaces that file.
    - a whiteout in a directory that an earlier whiteout of the layer deletes, such as `d/n/.wh.q` after
      `.wh.d`. The unpacked tree has no such directory, and some container runtimes show it, empty.
- A layer that some or all container runtimes refuse, although `unpack` reads it. Each warning names the
  first such entry of the image. In a layer that repeats an entry and a whiteout, that is the entry:
    - an entry of tar type `7` (a contiguous file) or of an unknown type. Docker and podman refuse the layer.
      `unpack` writes a plain file. [3.0 refuses it](deprecations.md#layer-entry-of-an-unknown-type).
    - an entry for the root of the image, such as `.` or `/.`, that is not a directory. Podman 5.8.7 and newer
      5.8 releases, and podman from 6.1.2 on, refuse the layer. Older podman and Docker 28 refuse `/.`, and
      refuse `.` on `vfs` storage. Docker 29 and containerd load it, and leave the entry out as `unpack` does.
      The cause can be a tool that stored a symlink to the root directory in place of its content, so check
      that the layer holds your files.
    - a hard link to a file that only a lower layer holds, or through a symlink of a lower layer. Overlay
      storage, as Docker and podman normally use it, cannot load the layer. Storage without overlay
      loads it, and so does rootless Docker 29 with the containerd image store, with the files that `unpack` shows. The mode and owner of the file's
      other names can differ there.
    - two entries for one path, such as `a` and `./a`, or a directory or a whiteout twice. Podman refuses the
      layer, and so does Docker with the classic image store. Docker with the containerd image store can use it,
      unless a layer above the lowest one holds a whiteout twice that is not opaque. `unpack` lets the last
      entry win, but it
      [refuses a directory](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently) after a
      file, link or device that replaced a lower directory that was not empty. A path with a leading `/` and the same
      path without it load as two entries. So if the files and directories of a layer have paths of both
      forms, `unpack` does not check them for this warning, and if its whiteouts do, it does not check the
      opaque ones. It still warns about `.wh.a` beside `/.wh.a`: overlay
      storage cannot make that whiteout twice, and storage without overlay loads the layer.
- A directory whose mode is not `0755`, if a later layer has a file or a whiteout in it and no entry for the
  directory. Podman, and Docker with the classic image store, then show it with the mode `0755` on overlay
  storage. Docker with the containerd image store, and storage without overlay, keep its mode, as `unpack`
  does. `unpack` prints one line for the image, with the first such directory and the number of the others
  (`at least` that many if it could not check them all), or a line that the image has more such modes than
  [it can check](#the-limits-of-unpack). On overlay storage, podman and Docker with the classic image store
  also make root the owner of a directory that a later layer uses without an entry for it, also if its mode
  is `0755`. `unpack` does not warn about that, because it applies no owners.
- A mode of the root of the image, from an entry such as `./`, that can keep out a user who is not root, such
  as `0700`, `0750`, or `0701` for a user of group 0. Some runtimes, such as podman 5.8.9 and 6.2, use that mode for `/`, with root as the owner
  and group, so the container can fail with `Permission denied`. Docker 29 and containerd ignore it. The last
  layer with such an entry counts. `tar -C "$(mktemp -d)" -c .` writes `0700`: run `chmod 755` on the directory
  first.
- Whiteouts in more absent directories than [the limit](#the-limits-of-unpack). `unpack` then makes none of
  these directories for that layer, and container runtimes do.
- A whiteout in a directory that the image lacks and the file system cannot hold, such as `n/<name>/` with a
  name of over 255 bytes. `unpack` leaves out that directory and those above it that only it needs, and
  keeps a lower file in their place. If the directory right above the long name is the root of the
  image, or a lower layer has it, `unpack` exits `1`.
- [An image config that names no layers](security-changes.md#a-layer-that-the-image-config-does-not-name), as
  that of an OCI artifact such as a Helm chart.

To require an image without a whiteout that container runtimes read in different ways, run
`jq -e '.whiteouts_ambiguous == false'` on the report. This also fails for a report of 2.10.0 or older,
which lacks the field. The field is about that one warning only:

- `true` does not prove that a container shows other files. Often all runtimes show the same ones.
- `true` stays if a later layer deletes the files.
- `false` says nothing about the other warnings, such as those about a path that repeats, AUFS files, a PAX
  global header, `user.fuseoverlayfs.origin`, or whiteouts in too many absent directories.
- A later release can recognize more or fewer cases, so the value for an image can change.

[What `unpack` refuses in a layer or an archive](#what-unpack-refuses-in-a-layer-or-an-archive)
lists malformed and ambiguous content that `unpack` refuses. Each of these refusals exits `1` and
names what it refused. Some can hit honest input, such as:

- an archive that somebody compressed. Decompress it first.
- [a header that `git archive` or GNU tar writes](security-changes.md#a-pax-global-header-whose-name-a-runtime-acts-on),
  the latter with `--pax-option`, if a layer below has a file, directory or link of its name, or if
  `/tmp` (or the `$TMPDIR` of the tar run, or a directory above it) is a symlink in a layer below.
- [rare valid content](security-changes.md#the-layers-that-unpack-applies) in a layer from an unusual tool.
- in rare cases, a layer that Docker wrote with a newline in a long or non-ASCII path or link target, or
  with a rare set of file capabilities on such a path.
  [Security changes](security-changes.md#a-malformed-repeated-or-empty-pax-record-in-a-layer) has the
  details, and says how to get the files.
- in rare cases, [a valid archive](security-changes.md#the-archive-that-unpack-reads), such as one that
  `docker save` wrote from two images for one platform.

Docker, BuildKit, skopeo and `pack --oci-archive` do not normally write such content. So do not
run a refused image until you know who built it, or that the cause of the refusal is harmless.

`unpack` also refuses these, with exit `1`:

- an entry or a hard link that leaves the target, or whose own path lies beneath a symlink from a lower layer.
  If only the target of a hard link is reached through such a symlink, `unpack` warns
  (see [How `unpack` applies the layers, and the links that it refuses](#how-unpack-applies-the-layers-and-the-links-that-it-refuses))
- an archive whose `manifest.json` names another image than its `index.json`, or whose `index.json`
  gives one name to two images
  (see [An archive that also holds a `manifest.json` for `docker load`](#an-archive-that-also-holds-a-manifestjson-for-docker-load))

`unpack` applies the limits that [The limits of `unpack`](#the-limits-of-unpack) lists. A limit
also exits `1`, and its error names the limit. Only the ones for the directories of whiteouts, for
file capabilities and for directory modes warn instead. The other limits are a ceiling, not a sign of a crafted image.

An honest image is refused too if all its layers together are over 16 GiB once decompressed. One layer
can take all of that. Up to 2.10.0, a layer over 2 GiB was refused too. To unpack a larger image that
you trust, set a higher limit with `--max-size` (since 2.12.0):

```sh
scratchsmith unpack --max-size 40GiB large.oci.tar ./rootfs
```

The size is a number of bytes, or a number with `KB`, `MB`, `GB`, `KiB`, `MiB` or `GiB`. A value under
16 GiB lowers the limit. `0` does not turn the limit off: it exits `2`, as any other bad value does. An
image near the limit needs [much free disk space](#temporary-files-and-the-disk-space-that-unpack-needs).
`--max-size` has no config key, because `scratchsmith.toml` is only for `pack`.

<details markdown="1">
<summary markdown="block">

### What `unpack` refuses in a layer or an archive

</summary>

`unpack` refuses a layer that holds any of these, and exits `1` before that layer writes or
deletes any file:

- data that is cut short
- data after its end
- a sparse entry
- an entry with a `..` part
- a hard link above the image root
- a symlink with no target, unless it names the image root or is a whiteout
- a PAX record with a wrong length or no `=`

It also refuses an entry that a container runtime reads another way:

- a header that is neither ustar nor GNU
- a directory, link, device or FIFO entry with a size
- a file entry whose name ends in `/`
- a repeated or empty PAX `path`, `linkpath` or `size`
- a PAX `size` that is not a number or differs from the header's
- in a layer, a PAX value with a newline that changes which name, link target, size or sparse record
  `unpack` reads
- an empty GNU long name or link
- an entry with an empty name, unless it is a directory. Such a directory is the root of the image, as in
  the AWS Lambda base images
- in a layer, a directory with an empty name beside `./` or a second directory with an empty name
- in a layer, a name with a zero byte, or a link whose target has one
- a name prefix or mode that Go reads another way
- in a layer, a PAX global header that is malformed, is over 1 MiB, or has
  [a name that a runtime acts on](security-changes.md#a-pax-global-header-whose-name-a-runtime-acts-on)
- in a layer, one of
  [eleven overlay attributes](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently),
  such as `trusted.overlay.redirect`
- in a layer,
  [a hard link that differs from its AUFS file](security-changes.md#a-hard-link-that-differs-from-its-aufs-file)
  (found only as `unpack` writes the layer)
- in a layer, an entry or hard link whose path
  [leaves an AUFS directory through a link](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently)
  (found only as `unpack` writes the layer)

It refuses these whiteouts:

- a whiteout that names no file (`.wh.`, `.wh..` or `.wh...`)
- an opaque whiteout at the image root
- a whiteout and an entry for the same path or beneath it
- a whiteout beneath a file or symlink that the same layer adds, even when the layer also adds a
  directory at that path
- a character device with the number 0:0, which the overlay storage of Docker reads as a whiteout

It refuses these too:

- a layer that deletes a lower directory that is not empty, or replaces it with a file, link or device, and then
  [makes it a directory again](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently)
  (found only as `unpack` writes the layer)
- a layer whose first bytes are a compression format that its media type does not name, because
  runtimes decompress by those bytes
- an image whose config names other layers in `rootfs.diff_ids`, by their digests once decompressed,
  than the manifest lists, because Docker can take a layer that it already stores by that digest, on
  the same lower layers
- an image whose manifest names no config, or whose config the archive lacks
- a config that starts with `{` but is not valid JSON, or whose `diff_ids` is there, not `null`, and not a list of
  strings
- image JSON that gives a key that `unpack` reads in another case, or a key twice in an object whose keys
  `unpack` checks, because Go-based tools match keys in any case. It does not check those in
  `annotations`, or in `config` and `history` of an image config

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

### The limits of `unpack`

</summary>

| Limit | Value |
|---|---|
| One layer, once decompressed | 16 GiB |
| All layers together, once decompressed | 16 GiB |
| Layers that one manifest lists | 500 |
| Files, directories and links in all, with the parent directories that the path of an entry makes | 4,000,000 |
| Directories that whiteouts alone make. Past it, `unpack` makes none for the layer, and warns | 100,000 |
| The path of one entry or PAX global header, before or after its symlinks resolve | 64 KiB |
| The paths of one layer's entries and whiteouts, and the names of its PAX global headers, in all | 256 MiB |
| Entries, whiteouts and names of PAX global headers in one layer, also those that repeat | 4,198,400 |
| Parent directories that one entry makes, or that the path of an entry, whiteout or PAX global header in a layer names | 1,024 |
| The setuid, setgid, restricted directory, device, FIFO and AUFS file paths, the hard link names, and the names of PAX global headers to warn about, with their directories and 160 bytes for each, that `unpack` records, in all | 64 MiB |
| The paths of lower directories that a layer deletes or replaces and then makes again, in all. Past it, `unpack` refuses the layer without waiting for a later entry | 64 MiB |
| The paths of files with capabilities, 128 bytes for each, and 32 for each capability | 64 MiB |
| The paths of directories with another mode than `0755`, and 128 bytes for each. Past it, `unpack` checks no more of them, and can warn | 16 MiB |
| The names of the links that the archive itself stores, and 80 bytes for each link, in all | 64 MiB |
| A GNU long name or long link, a PAX header, or the extension blocks of a sparse entry, in the archive or in a layer | 1 MiB |
| Every byte of the first read of the archive, headers and skipped entries too | the size of the archive file, or 16 GiB for an archive read from a pipe |
| One archive entry | 16 GiB plus 16 MiB (16,400 MiB) |
| `index.json`, `manifest.json`, or one image index, manifest or config blob | 4 MiB |

`--max-size` replaces the 16 GiB in this table: for one layer, for all layers together, for an archive
read from a pipe, and for one archive entry, which can hold 16 MiB more. An archive from a pipe counts
with its headers and its other images, so it can need a higher value than the image in it. The other
limits stay, such as the one for 4,000,000 files.

A layer that the manifest lists twice counts twice. Each listing counts at least the stored size
of the layer. So a gzip layer that inflates to less still counts what `unpack` reads.

</details>

`unpack` writes each entry relative to the directory that holds it, so an entry deeper than
the host's path limit (4096 bytes) unpacks. It reaches that directory through `/proc`, which a
container runtime mounts by default. Without `/proc`, `unpack` fails and names the entry.

Unpack into a directory that other local users cannot enter. A user who can write in the tree while
`unpack` runs, for example in an image directory that is open to all, can change what it holds.
In some cases `unpack` notices that and
[stops](security-changes.md#a-target-directory-that-another-user-changes-while-unpack-runs) with exit `1`.

If the mode of a directory lacks read, write or execute permission for the owner, such as `/root` in a
Fedora image, `unpack` sets it only after the last layer. So a user who is not root can unpack the image,
and can remove the tree that a failed unpack leaves. A finished tree keeps the image's modes, so it may
need `chmod -R u+w` before `rm -rf`.

A directory that a layer uses but does not list, such as the parent of a file or of a whiteout, gets the mode
`0755` whatever your umask is, as in Docker and podman. The target directory, and a directory that is
already there, keep their mode. An entry for the root of the image, such as `./`, does not change the mode
of the target directory, and `unpack` does not report its setuid and setgid bits. Docker 29 ignores the
mode of that entry too, but some runtimes use it for `/`, such as podman 5.8.9 and 6.2, and older podman
with `vfs` storage. There, a mode such as `0700` can stop a container whose user is not root, so `unpack`
[warns about it](#unpack-an-image).

`unpack` warns if a container runtime can show another mode for a directory of a lower layer.

A file, FIFO or device whose tar entry has a blank mode gets the mode `0000`, as in Docker and podman.
If you are not root, run `chmod -R u+r` on the tree before a `diff` or a scan of it. `unpack` refuses a
directory with a blank mode, with exit `1`. We know of no tool that writes either.

Combine `unpack` with `diff` to compare two images: unpack both, then run
`scratchsmith diff old new`. [Diff two builds](#diff-two-builds) also shows how to compare setuid
bits, owners and file capabilities. To pack against the root of a distro image, see
[A root from a distro image](platforms.md#a-root-from-a-distro-image).

<details markdown="1">
<summary markdown="block">

### The `unpack` JSON report

</summary>

`--format json` prints these fields:

| Field | Meaning |
|---|---|
| `source` | The archive |
| `dir` | Where it was extracted |
| `layers` | How many layers were applied |
| `files` | How many entries of the layers were written: files, directories and links. An entry that a later layer replaces or deletes counts too, and so does one for the root of the image, such as `./`, which `unpack` does not write |
| `stripped_setid` | The paths in the final image that had a setuid or setgid bit, which `unpack` cleared, a symlink too, but not the root of the image |
| `privileged_paths` | The same paths, but no symlinks, because the bits have no effect on a symlink. Each has its `path`, `mode` (such as `"4755"`), `uid` and `gid` in the image. An owner is `null` when `unpack` cannot tell it from the entry, or when container runtimes can give the file those bits with different owners. Treat `null` as root. A `path` that is not UTF-8 is escaped as in the `diff` report, and a backslash in any other `path` shows as `\\`, so a `path` can differ from its `stripped_setid` entry |
| `file_capabilities` | The regular files in the final image with file capabilities. Each has its `path`, escaped as in `privileged_paths`, `permitted` and `inheritable` (lists such as `["cap_net_raw"]`), `effective`, and `root_id`, which is `null` before version 3 of the attribute. An unnamed capability shows its number, such as `"cap_41"` |
| `file_capabilities_complete` | `true` if `file_capabilities` names every such file. `false`, with a warning, if a value cannot be decoded, [the limit](#the-limits-of-unpack) left a file out, or container runtimes can disagree about a file |
| `whiteouts_ambiguous` | `true` if `unpack` warns about [a whiteout that some container runtimes read in another way](#unpack-an-image), else `false`. The warning on standard error names one case. `false` says nothing about the other warnings |

</details>

<details markdown="1">
<summary markdown="block">

### Temporary files and the disk space that `unpack` needs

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
an archive from a pipe, it also needs room for the archive. So an image that is one large layer needs
twice its size. At the limits of 16 GiB, `unpack` can need about 32 GiB for an archive file, and about
48 GiB for an archive from a pipe. With [`--max-size`](#unpack-an-image), that is about two or three
times the size that you give. Many small files take more, because each fills whole blocks of the
file system. `unpack` does not check the free space first. To limit what an archive that you do not trust
can take, unpack it on a file system of its own or under a quota.

When `unpack` ends, also on an error, the temporary files are gone. What it extracted so far stays in the
target. If `unpack` cannot make a file in the last directory that it tries, it stops
with a "making a spool file" error.

Some file systems, such as NFS, cannot make a file with no name. There, each temporary file shows as
a hidden file, such as `.nfs0000000000014a4b00000005`, until `unpack` is done with it. When the
files are in the target directory, that name is in the extracted tree while `unpack` runs. To keep
it out, unpack into a directory whose parent you can write to on the same file system, or into a
new directory such as `out`.

</details>

<details markdown="1">
<summary markdown="block">

### An archive that also holds a `manifest.json` for `docker load`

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

### How `unpack` applies the layers, and the links that it refuses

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

- An entry or whiteout is fine there when the same layer replaces the link itself earlier in the
  tar with a directory, as podman writes it. A whiteout there deletes nothing. `unpack` still refuses
  it if the whiteout's directory, or one beneath it,
  [lacks an entry](security-changes.md#a-whiteout-or-entry-that-runtimes-place-differently), or if any
  entry of the layer lies beneath a file or link of the layer itself.
- A whiteout whose directory the image lacks makes that directory, up to
  [the limit](#the-limits-of-unpack), unless another whiteout of the layer deletes it. If a lower layer has
  a file there, the directory replaces it. All of this is as in overlay storage, if that
  can load the layer.
- A directory over a lower directory, such as `var/` above `var/run`, merges with it and
  replaces nothing.
- A symlink that the same layer adds is followed only while it leads through no symlink from a
  lower layer. If the layer's own link leads through a symlink from a lower layer, `unpack`
  refuses an entry written through it. The same rule covers an entry written through a
  hard link to a symlink of a lower layer. That hard link alone only gives a warning. `unpack` finds such
  an entry only as it writes the layer. So the whiteouts and earlier entries of the layer are already
  applied when it exits `1`.

`unpack` reads every gzip member of a layer, as Docker does. A PAX global header describes
no file, so `unpack` skips each one that it does not refuse. It finds a name in use through a link of
the same layer only as it writes the layer. It also refuses a PAX global header between an extension
header and the entry that it describes, because some tar readers apply the extension header to that
entry and Docker drops it.

</details>
