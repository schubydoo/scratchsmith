# Architecture

## How it works

`pack` takes these steps. Each name links to the details.

1. [**Fetch**](#fetch), only for `pack go`, `pack github` or a `[fetch]` table: build the program
   from its source, or download it.
2. [**Resolve**](#resolve): find the loader and every library that the program needs, by the rules
   of that loader.
3. [**Stage**](#stage): copy them and the program into an empty tree. Add the files for name
   lookups, and for a dynamic glibc program the loader cache.
4. [**Assemble**](#assemble): make an image, non-root by default, with one reproducible layer.

The image then goes [where you choose](usage.md#choose-where-the-image-goes).

With `--no-build`, the pack ends after Stage, and there is no image. The pack stages in a private
folder. It copies the tree to the output directory before the SBOM and the scan, which read the
private tree. Usage says
[when it stages in the output directory itself](usage.md#stage-a-rootfs-directory-and-build-no-image).

Optional work runs at two points:

- At the end of Stage, in this order:
    1. The [library gates](check-image.md#gate-on-libraries), `--deny` and `--require`.
    2. [`--strip`](check-image.md), then
       [`--upx`](configure-image.md#compress-with-upx).
    3. Extra files, from flags such as
       [`--ca-certs`, `--tz`](configure-image.md#add-ca-certificates-or-the-time-zone),
       [`--init`](configure-image.md#add-an-init), [`--add-file`](configure-image.md#add-a-host-file) and
       [`--locale`](configure-image.md#stage-a-locale). Then what a dynamic tini loads, with
       `--strip` and `--deny` for these files.
    4. The [package lookup](check-image.md#name-the-packages-behind-the-bundled-files), `--packages`.
    5. The [size gate](configure-image.md#limit-the-size-of-the-image), `--max-size`.
    6. The [SBOM](check-image.md), then the
       [scan](check-image.md#scan-for-vulnerabilities) and its gate.
- After the delivery: [`--smoke`](check-image.md#smoke-run-the-image) for an engine, or
  [`--sign`](usage.md#sign-the-pushed-image) for a push.

Your own [hooks](ci.md#run-your-own-steps-before-and-after-a-pack) can run before Resolve, and
after all of this. With a program that Fetch supplied, they can run only after the delivery.

### Fetch

With `pack go`, `go install` builds the program into a temporary directory. `pack github` downloads
it there from a GitHub release instead. A `[fetch]` table can ask for either. The program is then
packed like any other binary, at `/usr/local/bin/<name>` in the image.

Its `$ORIGIN` and a relative path start from that directory in the image, not from the temporary one.
The exception is a relative `--include` with `pack go`, which is
[deprecated](deprecations.md#go-relative-include).

[Go and GitHub sources](pack-go.md) has the rules for [Go](pack-go.md#fetch-and-pack-a-go-module) and for
[GitHub](pack-go.md#fetch-and-pack-a-github-release-file), and what the image, the SBOM and the report
record.

### Resolve

For a glibc binary, Scratchsmith emulates the search order of the loader, `ld.so`, from the ELF
itself. A musl binary follows [other rules](#the-musl-backend). Scratchsmith never scrapes the `ldd`,
`ld.so.cache`, or `LD_LIBRARY_PATH` of the host, so the result is deterministic.

RPATH and RUNPATH are lists of directories stored in the ELF that tell the loader where to look.
`$ORIGIN` in them stands for the directory of the object that names it. For a
[fetched program](#fetch), that is its directory in the image.

- **Search order.** For a needed name with no `/`, the RPATH of the object comes first, then that of
  the object that loads it, and so on up to the program. Then come the RUNPATH of the object and the
  default directories. In a Debian or Ubuntu root, those are the multiarch directories, then `lib`,
  then `lib64`. In any other root, `lib64` comes first and the multiarch directories last. An object
  can hold more than one RPATH list or RUNPATH list. Then the last list counts first, and [the others
  come after the default directories](#entries-that-only-scratchsmith-searches). With a root, the folders
  of its `ld.so.conf` count too: with `--sysroot`
  [last, and only if a library is missing without them](platforms.md#the-folders-of-ld-so-conf), and
  [before the default directories with `--sysroot-image`](platforms.md#a-root-from-a-distro-image). The
  closed sections below have the special cases.
- **RUNPATH hides RPATH.** An object that has RUNPATH searches no RPATH, neither its own nor one it
  inherits. Its libraries do not inherit its own RPATH, only that of the objects above it. RUNPATH is
  never inherited.
- **Loaded names.** An object loaded earlier can already carry a name, as the name it was needed by
  or as its `DT_SONAME`. That name then resolves to that object with no search, as `ld.so` does.
- **`--include` libraries.** A program loads all that it needs before it opens a library itself. So
  Scratchsmith resolves the program first, then each `--include` alone, as if the program opened only
  that one, by the rules of glibc or musl. If a library is then missing, or a file is refused, it also
  resolves all of them in one walk, as up to 2.7.0. If that walk finds every library, the image gets
  exactly what that walk found. The loader does not search that way, so `pack` and `graph`
  [warn](configure-image.md#library-only-an-include-finds) that the program can fail.
- **Other entries that load a library.** glibc's loader also loads what a program or library names in a
  `DT_FILTER` or `DT_AUXILIARY` entry, and from glibc 2.32 on what a program names in a `DT_AUDIT` or
  `DT_DEPAUDIT` entry. musl's ignores all four, and Scratchsmith does not follow them. `pack` and
  `graph` print a warning on stderr that says what the loader does. There is none if they can tell that
  the image has the library where the loader looks, except for `DT_FILTER` and `DT_AUXILIARY` of a
  program, which can crash the loader. Usually you add the library with
  [`--include`](configure-image.md#add-a-library-loaded-with-dlopen). A library that names a loader itself
  counts as a program here. The NSS modules that `pack` adds are not checked for these entries.
- **Symlinks.** A library found through a symlink expands `$ORIGIN` to the directory that holds the
  symlink, as `ld.so` does, and stages from its real file.
- **Another architecture.** Like `ld.so`, the search skips a file of another ELF class or machine
  than the binary, such as a 32-bit copy in `lib` ahead of the 64-bit one in `lib64`. When every copy
  is of another arch, or the needed name is a path, that file still stages. `pack` and `graph` then
  warn that the loader will not load it. [3.0 refuses the file](deprecations.md#library-of-another-architecture).
  The search also skips a library of the other byte order or, for a 32-bit ARM binary, of the other float
  type (hard or soft), as the `ld.so` of Debian does. An ARM library that names no float type fits both. If
  there is no better copy, the skipped file stages, and `pack` and `graph` warn.
  [3.0 refuses it](deprecations.md#library-of-another-byte-order).

    This choice must not fail a program that an older release packed. So if a library of the binary is missing or
    refused with the better copies, the search starts again with the files that older releases took. The files of
    2.9.3 come first, and differ only for `--include` libraries in a directory with `:` in its name and for
    [`$LIB`](#the-value-of-lib). Then come the files of the releases before it, for every such library. If all
    libraries are then found, Scratchsmith keeps those files, with a warning that names what was missing or
    refused. It also keeps the files of 2.9.3 if the better copies include one that it refuses and those files do
    not. The report then names the missing libraries.

- **A file that cannot be read.** The search takes a path that it cannot read for a missing one. If the
  cause is an error such as one of the disk, `pack` and `graph` warn on stderr, once for each kind of
  error, because the image can then lack a file.
- **A sysroot.** Platforms says
  [how paths under the root are read](platforms.md#how-scratchsmith-reads-paths-under-the-root).

<details markdown="1">
<summary markdown="block">

#### A needed name that holds a token such as `$ORIGIN`

</summary>

- A needed name that starts with `$ORIGIN/`, such as `$ORIGIN/libx.so`, is a path from the directory
  of the object that needs it, as in `ld.so`.
- Scratchsmith tries every name as written first, which `ld.so` does not. It then expands only a
  `$ORIGIN/` at the start. A name with any other token that is not found as written is missing, with
  a hint.
- If a name with a token is found as written, `graph` warns, and `pack` too if the image lacks what
  `ld.so` opens.

</details>

<details markdown="1">
<summary markdown="block">

#### Empty entries, and a directory whose name holds a colon

</summary>

Each RPATH or RUNPATH string is a `:` list, and its entries are searched in order.

- An empty entry in a list means the directory the program starts in. A build cannot know that
  directory, so Scratchsmith does not search it.
- If the split entries miss, a string that holds `:` is also tried whole as one directory, before
  the default directories (after them for an earlier list, and with `--sysroot-image`). The loader finds
  a `DT_NEEDED` library (one that an ELF lists as needed) there only through the `ld.so.cache` of the
  image. So Scratchsmith takes only a library that `ldconfig` caches under the needed name, with one
  exception [below](#skipped-by-ldconfig). An `--include` file there stages with no such check.

`ldconfig` looks at each file and link whose name starts with `lib` or `ld-` and holds `.so`, or starts
with `ld.so.` or `ld64.so.`. It skips a name that holds `;` or ends as a temporary file of prelink, rpm or
dpkg does, such as `.dpkg-new`. It caches the library under one of these names:

- its soname, the name that it records for itself
- the file name, if it has no soname
- the name of a link that ends with `.so`, if the soname starts with that name

Scratchsmith takes a copy that is cached only through such a link if it finds no other copy that fits the
program. The same holds for a copy that is cached by its soname, if a file of that name would not be, such
as `plugin.so`.

<a id="skipped-by-ldconfig"></a>A copy whose name `ldconfig` skips, such as `libfoo.so.dpkg-new`, is still
taken, as before 2.7.7, and `pack` warns that the loader does not find it.

</details>

<details markdown="1">
<summary markdown="block">

#### Entries that only Scratchsmith searches

</summary>

Scratchsmith also searches these entries, though `ld.so` does not:

- A wholly empty string, read as `$ORIGIN`.
- A relative entry, read against the directory of the object. `ld.so` reads it against the working
  directory.
- A name glued to a token, such as `$ORIGINX` or `$ORIGIN_x`. Scratchsmith expands the token, and
  `ld.so` keeps the name literal.
- An entry with `$LIB`, read again with [the old value](#the-value-of-lib).
- An entry of an earlier list, in an object with more than one RPATH list or RUNPATH list. `ld.so` uses
  only the last list. Scratchsmith searches the earlier ones only for a library that the last list and the
  default directories lack.
- Under `--sysroot DIR`, an entry such as `/x/$ORIGIN/lib`, read again with the `DIR` prefix. An
  added program [at the path with the prefix](configure-image.md#add-a-program-with-its-libraries) gets only
  this reading, which is that of `ld.so` there.
- Under `--sysroot DIR`, an entry that goes on with `..` from a file, such as `/lib/libfoo.so.1/..`.
  Scratchsmith reads it as the folder of that file, only if the program's libraries cannot all be found
  without it.
- An entry that is expanded twice, so that a `$LIB`, `$PLATFORM` or `$ORIGIN` in the name of the object's
  own directory counts too. `ld.so` expands an entry once. Scratchsmith searches this reading after the
  default directories.

With `--sysroot-image`, all of them come after the default directories. With `--sysroot`, the
[folders of `ld.so.conf`](platforms.md#the-folders-of-ld-so-conf) come after all of them.

The image can load a library found only through such an entry from its `ld.so.cache`, by the
[`ldconfig` rules above](#empty-entries-and-a-directory-whose-name-holds-a-colon). `pack` and `graph`
print one note on stderr for the entry. For the one with the `..`, both print a warning, `graph` in its
report. The note names any library that the cache does not list, which the image then cannot load through
it.

</details>

<details markdown="1">
<summary markdown="block">

#### The value of `$LIB`

</summary>

`$LIB` is a token for the library directory of glibc. It takes the value that the glibc in the host
root (or the `--sysroot` root) uses. Scratchsmith reads it from the directory where the first
`libc.so.6` that fits the binary sits, without a leading `usr/`. That is
`lib/x86_64-linux-gnu` on Debian and Ubuntu, `lib64` on Fedora, and `lib` on Arch.

A `libc.so.6` fits if it has the binary's architecture, byte order and, for a 32-bit ARM binary, float type.
If none does, the first one of the architecture counts. It also counts, with a warning, if a library is
missing or refused with the value of the one that fits, and all are found with this one.

If the old fixed value, `lib64` (`lib` for a 32-bit binary), differs, it is searched next. So a
library found there before still resolves. A string that holds `:`, tried whole, uses the glibc value
only. With no such `libc.so.6`, the old value is the only one.

</details>

<details markdown="1">
<summary markdown="block">

#### The `$PLATFORM` token, and copies built for newer CPUs

</summary>

- `$PLATFORM` is a token that the loader replaces with a CPU name. Scratchsmith reads it as `x86_64`
  for an x86_64 binary, and as `aarch64` for an aarch64 binary. For any other architecture the token
  has no value, and a search path that holds it fails the pack wherever the loader searches it.
- glibc reads it as `haswell` or `xeon_phi` on some Intel CPUs. Those copies are optimized builds
  that not every CPU can run, so they never stage. A library missing as `x86_64` but present under
  such a name gets a hint. A library that ships, where `ld.so` on such a CPU loads such a copy, gets a
  note from `pack` and `graph` on stderr.
- glibc 2.33 and later also try a `glibc-hwcaps/<level>` subdirectory of each directory first, such
  as `glibc-hwcaps/x86-64-v3`, on a CPU that supports that level. Scratchsmith stages the baseline
  copy, so the image runs on every CPU of its arch. A library that has such a copy
  gets a note too. One found only as such a copy fails the pack, with a hint, because the image would
  not start on an older CPU.

</details>

### Stage

- **The loader** (the interpreter) is copied to the path that the ELF names. Another path to it
  becomes a relative symlink to that copy. A
  [relative loader path](deprecations.md#relative-loader-path) is deprecated, with a warning.
- **The libraries** keep their paths, less a `--sysroot` prefix, and their versioned-soname symlinks
  are recreated.
- **NSS** (name service switch) modules are the plugins that glibc loads at run time to look up
  names, such as hosts and users. By default, a glibc image gets them from the directory of
  `libc.so.6`, with `nsswitch.conf`, `passwd` and `group` in `/etc`. Their
  [check](configure-image.md#trim-the-nss-modules) is stricter than that of a library.
- **The loader cache**, `ld.so.cache`, is regenerated. For a binary of the host's architecture, the
  host's `ldconfig` writes it. For [another architecture](platforms.md#pack-for-another-architecture),
  Scratchsmith writes it itself, since `ldconfig` skips libraries it cannot load. Since 2.11.0, it
  also does so for the host's own architecture with a `--sysroot` other than `/`, or from 2.12.0 with
  `--sysroot-image`, on an x86_64 or arm64 host. The bytes that `ldconfig` writes depend on its version, so the same root gave another image
  digest on another host. Since 2.12.0, it also does so if a library comes from a `glibc-hwcaps`
  directory. The cache marks such a library for its CPU level if the directory that holds
  `glibc-hwcaps` comes before it in the list of directories, as the `ldconfig` of glibc 2.33 or later
  does. An image for another architecture than the host's gets no marks.
  If the image holds two copies of a library, the cache leads each program that takes the library
  from it to the copy that Scratchsmith found, if one order of the directories can do that for each
  program. If none can, `pack` warns.
  The image can hold a library from a `glibc-hwcaps/<level>` directory and, in another directory, its
  baseline copy, from `--include` or because a program needs it. If Scratchsmith finds an order of the
  directories for it, a CPU without the level then gets the baseline from the cache. `pack` warns about each library name
  for which such a CPU gets a copy from `glibc-hwcaps` from the cache, or no library. A CPU with the
  level can get either copy.
  For a binary of the host's architecture, on an x86_64 or arm64 host, a soname that a 32-bit and a
  64-bit library share gets the type of the file that its link leads to. On any other host, its type
  is the one that `ldconfig` records, which can depend on the order of the files in the directory.
  The loader reads a number above 2147483647 in a library name, such as a hash or a time stamp, as
  another number. So it can miss such a library in the cache of `ldconfig`, or a library with an
  ordinary name beside it. If the cache holds such a name, Scratchsmith puts the entries in an order
  for the search of the loader, with some entries more than once if needed. If the loader still misses
  a library or takes another one in its place, which takes unusual names, `pack` warns and names it.
  The loader also takes two names that differ only in zeros before a number, such as `lib1.so` and
  `lib01.so`, for one name. If the cache holds both and they lead to different files, `pack` warns.
- **A line break in a directory name.** `/etc/ld.so.conf` lists the library directories for
  `ldconfig`, one per line. musl's search path file lists them for musl's loader. `pack` leaves a
  directory whose name holds a line break out of both, and warns if the loader may then not find a
  library there. [3.0 refuses it](deprecations.md#deprecated-input-shapes). The cache that
  Scratchsmith writes for another architecture still holds it, but not the one for the host's own.
- **No loader cache.** A musl binary gets no cache and no NSS. A static binary has no loader to read a
  cache, so it gets none and `ldconfig` does not run. The exceptions are an `--include` library, an
  `--add-binary` library that brings libraries of its own, and a dynamic glibc tini from `--init`.
- **Soname links.** For a glibc image, Scratchsmith makes a link named for each library's soname
  next to the library, but not for a file that only `--add-file` or `--add-binary` brings.
  An `--add-binary` library that no other file in the image needs gets a link only where a library that
  it loads needs it back.
  If the host's `ldconfig` writes the cache, it runs with `-X`,
  so it makes no link itself. The links follow the rules of `ldconfig`, but they are not always the
  same: a soname that holds a `/`, or that is not UTF-8, gets none. A host other than x86_64 can get
  more links than its `ldconfig` makes. So can a subdirectory of `glibc-hwcaps` that holds a staged
  library, and a directory whose name `ldconfig` cuts short, such as at a `#`.
  A link can lead to another version than on the host. If a program or library then gets another
  library, or finds none, `pack` warns if it can tell.
- **Soname check.** For a binary of the host's architecture, Scratchsmith also checks every ELF in the
  tree before it makes the links. It
  refuses one whose soname has
  [a `..` part](security-changes.md#soname-with-a-dot-dot-part), or that has
  [more than 65536 `DT_SONAME` entries to check](security-changes.md#an-elf-with-more-than-65536-dt_soname-entries-to-check).

<details markdown="1">
<summary markdown="block">

#### Files that change while `pack` runs

</summary>

`pack` reads the binary once, and an added file once for each `--add-binary` that names it. The
resolver reads each library, each `--include`d file and the loader. Each of these files stays open
from its first read, and the stager copies that open file. So a file swapped in at the path
afterwards does not ship. A `--no-build` pack that
[starts again in the output directory](usage.md#stage-a-rootfs-directory-and-build-no-image) reads
them all again.

- **A write in place** still reaches the open file. So the copy must have as many bytes as the first
  read, and the file must keep the same modification time, or the pack fails. That check misses three
  writes:
    - a rewrite to the same length within the granularity of the modification time
    - a writer that sets the modification time back
    - a write through a shared memory map whose time update has not landed yet
- **At most 256 files** are held open at once, across the whole pack. That is well under the usual
  limit of 1024 open files. Under a lower limit (`ulimit -n`), at most half of that limit are held.
  `pack` also keeps 64 back for the rest of its work, so a limit of 64 or less holds none. Past that
  count, `pack` keeps the SHA-256 of the bytes it read, and the staged copy must have the same bytes.
- **An NSS module** that is also one of those libraries follows the same rules. Any other NSS module
  copies from the file that its check read, and the copy must match the hash of that read.
- **A file neither held open nor kept as a hash** was not a regular file at its first read. Its copy
  must still be the kind of ELF that was read first.

These steps use the same reads, so a file swapped in at the path does not change what they judge:

| Step | What it uses |
|---|---|
| `--deny` and `--require` | Each library |
| The libc check of `--add-binary` | The binary, each added file and each library |
| The library version check | The binary, each added file, each library and the loader |
| The NSS checks | The class and machine of libc |
| The loader cache | The machine of the loader |

</details>

### Assemble

The image is non-root by default. Its layer is reproducible: sorted entries, and zeroed mtime, uid
and gid. The uncompressed `diff_id` and the gzip layer digest are computed separately, which avoids
the classic unpullable-image bug.

## The musl backend

The binary's program interpreter (`PT_INTERP`) picks the rules. A loader whose file name contains
`ld-musl` or `libc.musl` selects musl's rules for the whole graph. If the loader path is not absolute,
ends in `/` or `/.`, has no NUL at its end or takes more than 4096 bytes, a folder with such a name
does too. Any other loader selects the glibc rules above. The musl backend supports two loaders only:
`ld-musl-x86_64.so.1` on an x86_64 binary, and `ld-musl-aarch64.so.1` on a little-endian arm64 one.
`pack` and `graph` refuse any other musl loader name or architecture with exit `1`, and `pack` with
[`--sysroot`](platforms.md#pack-against-a-sysroot) with exit `2`.

musl has no NSS: it reads `/etc/passwd`, `/etc/group`, `/etc/hosts` and `/etc/resolv.conf` directly.
So a musl image gets no `nsswitch.conf`. [Pack a musl binary](platforms.md#pack-a-musl-binary) has the
other differences in the image.

<details markdown="1">
<summary markdown="block">

### The search rules of musl's loader

</summary>

musl's loader (1.2.5) differs from glibc's in these ways, and Scratchsmith copies each one:

1. **No cache.** musl has no `ld.so.cache` and no `ldconfig`, so `pack` writes no cache and never
   runs `ldconfig`. musl opens a library only at the path its search found. When that path is
   a link into another directory, or passes through a directory link, the image gets a link
   at that path to the staged file.
2. **libc is the loader.** A needed name of `lib` plus `c.`, `pthread.`, `rt.`, `m.`, `dl.`,
   `util.` or `xnet.`, such as `libc.so`, `libc.musl-x86_64.so.1` or `libm.so`, is the loader
   itself, found with no search. So is a name equal to the `PT_INTERP` string, as the loader
   reads it in memory.
3. **Search order.** A name with no `/` matches an object already loaded under that name first.
   Then come the search path of the object that needs it, of the object that needed that one,
   and so on up to the program, then the system path.
4. **RPATH and RUNPATH are one value.** RUNPATH wins when both are set, and either one is
   inherited by every dependency below it.
5. **Only `$ORIGIN` expands.** A search path that holds any other `$` token, such as `$LIB`,
   is dropped whole for that object, and `pack` and `graph` print a note. In a needed name no token expands,
   `$ORIGIN` included. musl skips an entry that is over 511 bytes with the name of the library.
   Scratchsmith skips one that expands to more than 4096 bytes. It still finds a library through one
   between the two, and warns if no shorter entry leads to it. For `$ORIGIN`, `pack` and `graph` can also search
   [a directory that musl does not](platforms.md#how-scratchsmith-reads-paths-under-the-root), such as `/`
   for a program at the top of `/`, and warn.
   If the program's own path is over 511 bytes and its search path holds `$ORIGIN`, musl skips that
   whole search path, and `pack` and `graph` warn. [3.0 follows musl](deprecations.md#deprecated-input-shapes)
   in all three cases.
6. **The system path** comes from `<prefix>/etc/ld-musl-<arch>.path` in the host root or
   the `--sysroot` root, split on `:` and on newlines. The prefix is that same name (rule 2) less
   its last two parts. Under a `--sysroot` root, the file has
   [a limit of 1 MiB](security-changes.md#sysroot-musl-path-file-past-its-limit). With no such file, it
   is `/lib:/usr/local/lib:/usr/lib`. The image gets its own path file if the system path finds a
   library outside those defaults, or in a default directory that it searches before one that is
   earlier in that list. The file lists the directories with a library and the defaults, in the order
   of the source. If an added program gives the loader another name, its path file is another one.
7. **"Already loaded" goes by file name.** musl never reads `DT_SONAME`. A name matches an
   object found under the same file name, or the same file by device and inode.
8. **A glibc libc is not loaded.** musl takes a library that defines `__libc_start_main` and
   `stdin` for its own libc. Scratchsmith fails the pack on a glibc libc in a musl graph, and
   maps a copy of musl's libc to the loader. musl opens the copy first, so the image gets a link to the
   loader at the path of the copy, unless another file in the image has the name of the copy. A symlink
   to the loader gets such a link too. That exception applies to it only if the image has the loader at another
   path than its real one, or if only tini needs the link.
9. **No skip on class, machine or byte order.** musl opens the first file of the needed name. It misreads one of
   another ELF class or byte order, and so refuses it. It does not check the machine, so there the program can fail
   to start, or crash. Scratchsmith takes that file too, and `pack` and `graph` warn.
   3.0 refuses a library [of another class or machine](deprecations.md#library-of-another-architecture) and
   one [of another byte order](deprecations.md#library-of-another-byte-order).

</details>

## Stability

Scratchsmith follows [Semantic Versioning](https://semver.org/).
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) lists
what stays stable within a major version, what can change in any release, and how a stable surface
changes.
