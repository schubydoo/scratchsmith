# Architecture

## How it works

With `pack go`, `pack github` or a `[fetch]` table, a step comes first. **Fetch**: `go install
<package>@<version>` builds the program into a temporary directory with cgo off (on with
`--cgo`), for Linux on the host's architecture. `pack github` downloads the program instead. It is
then packed like any other binary. Only its image path (`/usr/local/bin/<name>`), the directory that
its `$ORIGIN` and a relative path start from (`/usr/local/bin`, but see the
[deprecation](deprecations.md#go-relative-include) of a relative `--include` with `pack go`), its two
OCI labels, the SBOM's subject and the report's `source` and `timings.fetch_ms` differ (see Usage for
[Go](usage.md#fetch-and-pack-a-go-module) and
[GitHub](usage.md#fetch-and-pack-a-github-release-file)).

A `[hooks]` `pre-pack` command runs before Resolve, and a `post-pack` command after the image is
delivered (see [Usage](usage.md#run-your-own-steps-before-and-after-a-pack)).

1. **Resolve**: emulate the `ld.so` search order from the ELF itself. RPATH and RUNPATH are lists
   of directories stored in the ELF that tell the loader where to look. `$ORIGIN` in them stands
   for the directory of the object that names it. RPATH is transitive, RUNPATH is not, and
   `$ORIGIN` is per-object. For a program that `pack go` or `pack github` put in a temporary
   directory, it is `/usr/local/bin`, the program's directory in the image.
    - An object that has RUNPATH searches no RPATH, neither its own nor one it inherits. An object
      loaded earlier can already carry a name, as the name it was needed by or as its
      `DT_SONAME`. That name then resolves to that object with no search, as `ld.so` does. A library found
      through a symlink expands `$ORIGIN` to the directory that holds the symlink, as `ld.so`
      does, and stages from its real file.
    - A needed name that starts with `$ORIGIN/`, such as `$ORIGIN/libx.so`, is a path from the
      directory of the object that needs it, as in `ld.so`. Scratchsmith tries every name as
      written first, which `ld.so` does not. It then expands only a `$ORIGIN/` at the start. A name
      with any other token that is not found as written is missing, with a hint. If a name with
      a token is found as written, `graph` warns, and `pack` too if the image lacks what `ld.so`
      opens.
    - A file of another ELF class or machine than the binary, such as a 32-bit copy in `lib` ahead
      of the 64-bit one in `lib64`, is skipped and the search goes on, as `ld.so` skips it. When
      every copy is of another arch, or the binary names the file by path, that file still stages.
      A warning then says that the image cannot load it.
    - Each RPATH or RUNPATH string is a `:` list, and its entries are searched in order. An empty
      entry means the directory the program starts in. A build cannot know that directory, so
      Scratchsmith does not search an empty entry.
    - If the split entries miss, a string that holds `:` is also tried whole as one directory,
      before the default directories. The loader finds a `DT_NEEDED` library (one that an ELF
      lists as needed) there only through the `ld.so.cache` of the image. If `ldconfig` caches
      the library under the needed name, Scratchsmith takes it. Otherwise it does not. An
      `--include` file in that directory stages with no such check. Both of these must be true
      for `ldconfig` to cache the library:
        - The name starts with `lib` or `ld-` and holds `.so`, or starts with `ld.so.` or
          `ld64.so.`.
        - The soname of the library, the name that it records for itself, is that name, or is
          absent.
    - Four kinds of entry are searched here as they always were, though `ld.so` does not search
      them:
        - A wholly empty string. Scratchsmith reads it as `$ORIGIN`.
        - A relative entry. Scratchsmith reads it against the directory of the object, and
          `ld.so` reads it against the working directory.
        - A name glued to a token, such as `$ORIGINX` or `$ORIGIN_x`. Scratchsmith expands
          the token, and `ld.so` keeps the name literal.
        - Under `--sysroot DIR`, `/x/$ORIGIN/lib` read with the `DIR` prefix, after the reading of
          `ld.so`. An added program
          [at the path with the prefix](usage.md#add-a-program-with-its-libraries) gets only this
          reading, which is that of `ld.so` there.
    - A library can be found only through such an entry. If `ldconfig` caches it under the
      needed name, by the rule above, it loads at run time from the `ld.so.cache` of the image.
      `pack` prints one note on stderr for the entry. The note names any library that the cache
      does not list, which the image then cannot load through it.
    - `$PLATFORM` is a token that the loader replaces with a CPU name. For an x86_64 binary,
      `$PLATFORM` is read as `x86_64`, and for an aarch64 binary as `aarch64`. For any other
      architecture the token has no value, and a search path that holds it fails the pack wherever
      the loader searches it. glibc reads it as `haswell` or `xeon_phi` on some Intel CPUs. But
      those copies are optimized builds that not every CPU can run, so they never stage. A library
      missing as `x86_64` but present under such a name gets a hint. A library that ships, where
      `ld.so` on such a CPU loads such a copy, gets a note on stderr.
    - glibc 2.33 and later also try a `glibc-hwcaps/<level>` subdirectory of each directory
      first, such as `glibc-hwcaps/x86-64-v3`, on a CPU that supports that level. Such a
      subdirectory holds copies built for newer CPUs. Scratchsmith stages the baseline copy, so the
      image runs on every CPU of its arch. A library that has such a copy gets a note on stderr,
      and a library found only as such a copy gets a hint.
    - Under `--sysroot`, these notes and hints, and the check that a library is of the arch of the
      binary, follow each link the way a chroot of the root sees it. So a link that leads out of the
      root names and reads no host file.
    - `$LIB` is a token for the library directory of glibc. It takes the value that the glibc in
      the host root (or the `--sysroot` root) uses. Scratchsmith reads it from the directory where
      the first `libc.so.6` of the arch of the binary sits, without a leading `usr/`. That is
      `lib/x86_64-linux-gnu` on Debian and Ubuntu, `lib64` on Fedora, and `lib` on Arch.
    - When that value is not `lib64` (`lib` for a 32-bit binary), that old fixed value is
      searched next, so a library found there before still resolves. `ld.so` does not search that
      old value, so `pack` prints a note on stderr for a library found only there. At run time,
      only the `ld.so.cache` of the image can find it. A string that holds `:`, tried whole, uses
      the glibc value only. With no such `libc.so.6`, the old value is the only one.
    - Scratchsmith never scrapes the `ldd`, `ld.so.cache`, or `LD_LIBRARY_PATH` of the host, so
      the result is deterministic.
2. **Stage**: copy the interpreter to its verbatim path (another path to the loader becomes a
   relative symlink to that copy), mirror the libraries, recreate versioned-soname symlinks,
   regenerate `ld.so.cache`, and add the glibc NSS pieces. NSS (name service switch) modules are
   the plugins that glibc loads at run time to look up names, such as hosts and users.
    - NSS checks: each NSS module, from the directory of glibc's `libc.so.6`, is checked before
      it stages. It must be at its real path, a regular file, and a shared object of libc's class
      and machine. That is stricter than a library. A library of another class or machine stages
      with a note.
    - Swap protection: `pack` reads the binary once, and an added file once for each `--add-binary`
      that names it. The resolver reads each library, each `--include`d file and the loader. Each of
      these files stays open from its first read. The stager copies that open file, so a file
      swapped in at the path afterwards does not ship. A write in place still reaches the open file.
      So the copy must have as many bytes as the first read, and the file must keep the same
      modification time, or the pack fails. That check misses three writes: a rewrite to the same
      length within the granularity of the modification time, a writer that sets the modification
      time back, and a write through a shared memory map whose time update has not landed yet. At
      most 256 files are held open at once, across the whole pack. That is well under the usual
      limit of 1024 open files. Under a lower limit (`ulimit -n`), at most half of that limit are
      held. `pack` also keeps 64 back for the rest of its work, so a limit of 64 or less holds none.
      Past that count, `pack` keeps the SHA-256 of the bytes it read, and the staged copy must
      have the same bytes. An NSS module that is also one of those libraries copies from the same
      open file. Any other NSS module copies from the file that its check read, and the copy must
      match the hash of that read. A copy with no pin, neither held open nor kept as a hash, is a
      file that was not a regular file at its first read. It must still be the kind of ELF that was
      read first. Under `--sysroot`, each of the stager's opens of a file in the root stays inside
      the root. The `--deny` and `--require` check, the `--add-binary` libc check and the library
      version check also use what the resolver read of each library. The library version check uses
      its read of the loader too. That check and the libc check use the one read of the binary and
      of each `--add-binary` file. The NSS checks take libc's class and machine from the resolver's
      read too, and the cache step takes the loader's machine from it. So a file swapped in at one
      of these paths does not change what they judge.
    - Soname check: the host's `ldconfig` writes the cache for a binary of the host's
      architecture. It names a link after each library's soname. So before it runs, Scratchsmith
      checks every ELF in the tree. It refuses one whose soname has a `..` part. It also refuses
      one with
      [more than 65536 `DT_SONAME` entries to check](deprecations.md#an-elf-with-more-than-65536-dt_soname-entries-to-check).
    - Other cache rules: for another architecture, packed from a
      [`--sysroot`](usage.md#pack-against-a-sysroot), Scratchsmith writes the cache in that
      format itself, since `ldconfig` skips libraries it cannot load. A musl binary gets no
      cache and no NSS (see [The musl backend](#the-musl-backend)). A static binary gets no cache
      either, since it has no loader to read one, and `ldconfig` never runs for it. The
      exception is an `--add-binary` library that brings libraries of its own.
3. **Assemble**: build a non-root image with reproducible layers (sorted entries, zeroed
   mtime/uid/gid). The uncompressed `diff_id` and the gzip layer digest are computed
   separately, which avoids the classic unpullable-image bug.

## The musl backend

The binary's program interpreter (`PT_INTERP`) picks the rules. A loader path that contains `ld-musl`
or `libc.musl` selects musl's rules for the whole graph. Any other loader selects the glibc rules above, which do not
change. The musl backend supports one loader only: `ld-musl-x86_64.so.1` on an x86_64 binary.
`pack` and `graph` refuse any other musl loader name or architecture with exit `1`.
(`pack --sysroot` refuses every musl binary, with exit `2`, unless the root is `/`, the host's
own root.)

musl's loader (1.2.5) differs from glibc's in these ways, and Scratchsmith copies each one:

1. **No cache.** musl has no `ld.so.cache` and no `ldconfig`, so `pack` writes neither and never
   runs `ldconfig`. musl opens a library only at the path its search found. When that path is
   a link into another directory, or passes through a directory link, the image gets a link
   at that path to the staged file.
2. **libc is the loader.** A needed name of `lib` plus `c.`, `pthread.`, `rt.`, `m.`, `dl.`,
   `util.` or `xnet.`, such as `libc.so`, `libc.musl-x86_64.so.1` or `libm.so`, is the loader
   itself, found with no search. So is a name equal to the `PT_INTERP` string.
3. **Search order.** A name with no `/` matches an object already loaded under that name first.
   Then come the search path of the object that needs it, of the object that needed that one,
   and so on up to the program, then the system path.
4. **RPATH and RUNPATH are one value.** RUNPATH wins when both are set, and either one is
   inherited by every dependency below it.
5. **Only `$ORIGIN` expands.** A search path that holds any other `$` token, such as `$LIB`,
   is dropped whole for that object, and `pack` prints a note. In a needed name no token expands,
   `$ORIGIN` included.
6. **The system path** comes from `<prefix>/etc/ld-musl-<arch>.path` in the host root (for `graph`, the `--sysroot` root), split on
   `:` and on newlines. The prefix is the `PT_INTERP` path less its last two parts. With no such
   file, it is `/lib:/usr/local/lib:/usr/lib`. When a library came from a directory outside
   those defaults, the image gets its own path file that lists those directories and the
   defaults.
7. **"Already loaded" goes by file name.** musl never reads `DT_SONAME`. A name matches an
   object found under the same file name, or the same file by device and inode.
8. **A glibc libc is not loaded.** musl takes a library that defines `__libc_start_main` and
   `stdin` for its own libc. Scratchsmith fails the pack on a glibc libc in a musl graph, and
   maps a copy of musl's libc to the loader.
9. **No skip on class or machine.** glibc skips a library file of another ELF class or
   machine and keeps searching. musl opens the first file of the needed name. It misreads
   one of another class, and so refuses it. It does not check the machine, so there the program can
   fail to start, or crash. Scratchsmith takes that file too, and warns.

musl has no NSS: it reads `/etc/passwd`, `/etc/group`, `/etc/hosts` and `/etc/resolv.conf`
directly. A musl image always gets the minimal `/etc/passwd` and `/etc/group`, and no
`nsswitch.conf` or NSS module. One image has one libc, so an `--add-binary` program or library of
the other libc fails the pack.

## Stability

Scratchsmith follows [Semantic Versioning](https://semver.org/). As of **1.0**, these surfaces are a
stable contract. A breaking change to any of them requires a new major version:

- **CLI flags and positionals**: the names and meaning of `pack` / `lint` / `doctor` / `index` /
  `graph` / `diff` / `unpack` / `verify` flags and positional arguments, and the top-level
  `--completions` and `--verbose`. New flags arrive in minor releases. A removed or renamed
  flag, or a changed default, is a major change.
- **`scratchsmith.toml`**: the configuration keys and their types (the [Configuration](configuration.md) reference).
- **`--format json`**: the field names and types of the `pack`, `index`, `verify`, `graph`, `diff`,
  `unpack`, and `lint` reports (the schema CI gates consume). Each is pinned by a golden test, so a
  change is always deliberate.
- **Hook environment**: `SCRATCHSMITH_BINARY` and `SCRATCHSMITH_REPORT`, the two variables a
  `[hooks]` command gets, and what they hold.
- **GitHub Action** (from v2.7): the inputs and outputs of the [action](github-action.md), the
  defaults of the inputs, and what the outputs hold.
- **Exit codes**: `0` on success, `2` on a usage error and `1` on any other failure.
  [COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) has the
  full rule, with its exceptions and history.

A minor or patch can make a breaking change with no deprecation cycle only under two narrow
exceptions, the
[security exception](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-security-exception)
and the
[fix of a wrong exit `0`](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md#the-fix-of-a-wrong-exit-0).

**Not** frozen (these can change in any release): human-readable text and warning wording, log
output, the text reports (`--format text`) such as the `graph` tree, `doctor`'s exact phrasing, the Rust **library API**, and the exact bytes of the produced
image. The crate's `pub` items exist for its own tests, not as a supported API. Layers stay
reproducible for identical inputs, but that is a property, not a frozen API.

**[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md)** covers
how the contract changes over time. It describes the deprecation cycle (keep it working, warn on
stderr, remove only in the next major), and how a test guards each surface.
