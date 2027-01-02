# Configure the image

These sections set what the image runs, and which files it holds.

Some sections are closed at first. Select the title of a section to open it.

## Image metadata and entrypoint

Set what the image runs: entrypoint, arguments, environment, working directory, and user:

```sh
scratchsmith pack /opt/app/bin/app \
  --cmd serve --env LOG_LEVEL=info --workdir /data --user 65532:65532 \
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

Write `--user` as two numbers, such as `1000:1000`. They need no entry in the image's `/etc/passwd`. Always
give the group: with `1000` alone, the program runs with the group `0` (root), because that file has no entry
for the uid 1000. A name works only if the file has it. By default, it has `root`, `nonroot` and `nobody`.
With `--nss none` or `--nss dns`, the image has no such file.

`--user` warns when the image runs as root: `root`, uid `0` in any spelling such as `00`, or an
empty uid such as `:1000`. An empty uid, or one of only whitespace, is deprecated, and 3.0
refuses it. See [Deprecations](deprecations.md#user-empty-uid).

`--workdir` sets the directory in which the program starts. Give an absolute path. A relative
one is deprecated, and 3.0 refuses it, because many container runtimes do not start such an image. See
[Deprecations](deprecations.md#relative-workdir). `pack` only writes the path into the image. It does not
make the directory, so a `--no-build` tree does not have it. If the directory is
missing, Docker makes it when the container starts. root then owns it, so the default user cannot
write there. If the program writes to its working directory, mount one that the user can write to:

```sh
docker run --rm --tmpfs /data:mode=1777 scratchsmith/app:packed   # empty, and gone after the run
```

Each `--env` and `--label` entry needs an `=`. An entry with no `=` is an error with exit code 2.
To set an empty value, end the entry with `=`, as in `--label build=`. The image always sets
`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`. An `--env` entry for `PATH`
replaces it.

<details markdown="1">
<summary markdown="block">

### The warning for a binary path that is a link to another name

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

## Add CA certificates or the time zone

Does your program use HTTPS or other TLS connections? Add `--ca-certs`. Most programs check a server
against the CA certificates of the system, and a scratch image has none. Without them, the connection
fails with an error like `certificate signed by unknown authority` or `error setting certificate file`.

Does your program show local time? Add `--tz`. It adds the time zone of the host.

```sh
scratchsmith pack --ca-certs ./app
scratchsmith pack --ca-certs --tz ./app
```

The CA bundle is at `/etc/ssl/certs/ca-certificates.crt` in the image, and links lead to it from the
paths where the TLS clients of other distributions look. An OpenSSL program that looks at yet another
path needs `--env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`.

If the host has no CA bundle or no time zone file, the pack fails with exit `1`. With `--sysroot`,
each flag looks in the root first. To add any other host file, use `--add-file`, as
[Add a host file](#add-a-host-file) shows.

<details markdown="1">
<summary markdown="block">

### Where the CA bundle and the time zone come from, and the links in the image

</summary>

`--tz` reads the host's `/etc/localtime`.

`--ca-certs` takes the first of these files that the host has:

1. `/etc/ssl/certs/ca-certificates.crt`
2. `/etc/pki/tls/certs/ca-bundle.crt` (the RHEL family)
3. `/etc/ssl/certs/ca-bundle.crt` (the RHEL family)
4. `/etc/ssl/ca-bundle.pem` (openSUSE)

In the image, the bundle is always at the first path. These paths link to it, whatever the host is:

- `/etc/ssl/cert.pem` (Alpine)
- `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/pki/tls/cert.pem` and
  `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (the RHEL family)
- `/etc/ssl/ca-bundle.pem` and `/var/lib/ca-certificates/ca-bundle.pem` (openSUSE)

If `--add-file` or `--add-binary` put something at such a path, or a file above it, `pack` keeps it,
makes no link there and warns. The other links still lead to the `--ca-certs` bundle, not to a
bundle of your own.

A program that takes its certificates from p11-kit, as Fedora's GnuTLS does, reads neither the links
nor `SSL_CERT_FILE`. Give it the bundle with an option of its own, such as `--x509cafile` of
`gnutls-cli`.

</details>

## Add a writable /tmp

A scratch image has no `/tmp`, and many programs exit at startup without one. `--tmp` adds an empty `/tmp`,
mode `1777` and owned by uid 0, the same as on a Linux host. The image's non-root user can then write there
with no `--tmpfs` at run time.

```sh
scratchsmith pack --tmp ./app
```

If the image already has a `/tmp` directory, for example because a library of the program is in it, the
directory and its files stay, and it gets mode `1777`. If an earlier staging step left a file or a link at
`/tmp`, `--tmp` fails the pack. `--add-file` with an image path of `/tmp` fails too,
because `--tmp` already made that directory.

The layer stays reproducible: the directory gets the same mode, owner and mtime on every
pack. A `--no-build` rootfs has the same mode, owned by the user who ran the pack. Files
written to `/tmp` live in the container's writable layer, so mount a `--tmpfs` instead when
the container runs with `--read-only`.

## Add an init

`--init` copies tini to `/tini` in the image and sets the ENTRYPOINT to `/tini -- <entrypoint>`,
so tini runs as pid 1. If the program itself, a library or a link to one has the path `/tini` in the
image, tini replaces it, and `pack` warns if the two differ.
`pack` looks only at `/usr/bin/tini-static`, `/sbin/tini-static`, `/usr/bin/tini`,
`/sbin/tini` and `/bin/tini`, in this order, and not on your `PATH`. It takes the first static one, or
else the first one that it finds. For a dynamic `tini`, `pack` also stages its loader and libraries if
the image lacks them, and then `--max-size`, `--deny` and `--scan-fail-on` cover them too. This loader
and these libraries change no file that the image already has, with one exception. If `pack` wrote musl's
[search path file](platforms.md#pack-a-musl-binary) for the program, it adds the directories of tini to it. If `pack` cannot complete the set, it adds none of it, and a warning gives the reason. The warning
also comes if the image has another file with the name of one of the libraries, and gives its path.
That tini may not start. `pack` also warns of a tini that does not fit the program in
[byte order or, if both are dynamic, ARM float type](deprecations.md#library-of-another-byte-order), and of
one with [a loader path that the kernel cannot use](deprecations.md#loader-path-that-the-kernel-cannot-use). 3.0
refuses both. A static amd64 tini beside a `386` program starts on an amd64 host, but not on a 32-bit x86 one.
With `--sysroot`, tini comes from the root,
as [Pack against a sysroot](platforms.md#pack-against-a-sysroot) explains.

## Add a host file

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
[never keeps a setuid, setgid or sticky bit](inspect.md#file-modes-in-a-staged-tree-and-in-the-image-layer).

With the default `--symlinks copy-all`, the flag takes regular files only. If the source is
missing or is a directory, the pack fails and names the path. One `DST` given in two entries is
a usage error with exit code 2, so a second entry cannot quietly replace the first. If `DST` is
already in the image for another reason, the pack fails as well. A file you asked for is never
skipped without a word. The added files count toward `--max-size`.

Another `--symlinks` mode changes two of those rules, and only for a source that is itself a
symlink. A preserved link is staged as a link, so a link to a directory no longer fails. Under
`skip-unsafe` an entry the pack cannot honor stages nothing and warns.
[Keep a symlink as a symlink](#keep-a-symlink-as-a-symlink) has the detail.

## Add a program with its libraries

`--add-file` copies a file as it is. An ELF program added that way arrives without the shared
libraries it needs, so it fails in the image with `error while loading shared libraries`.
`--add-binary` takes the same `SRC[:DST]` form and also resolves the program's libraries, by the
rules of its own loader (glibc's or musl's).

```sh
scratchsmith pack --add-binary /usr/bin/bash:/bin/bash ./app
```

A library that the packed binary needs too is staged once. The image's `ld.so.cache` (or, for
musl, its search path file and links), `--deny` and `--require`, `--strip`, the SBOM and
`--packages` all cover the added libraries. The added file itself, a program or a library, keeps its
symbols with `--strip`, unless `pack` also stages it at the same path as a library of the image.
If you name two libraries with `--add-binary` and only the second one needs the first, the first can keep
its symbols too. A copy at another `DST` keeps them.
The added file is copied like an `--add-file` entry, so the same destination rules apply to it, with one exception: a library that the
image already has at `DST` because a program or another library needs it does not fail the pack, and stays as the
image has it, which can be a link. Any other added file is copied as a file, whatever `--symlinks` says, so a
symlinked `SRC` brings its target's content.

One image has one loader. The pack fails when the added file:

- is an ELF built for another architecture than the packed binary
- names another program interpreter than the packed binary
- is a program that uses the other libc
- is a shared library that loads the other libc
- is not an ELF. Add such a file with `--add-file`.

If `pack` warns that the file has
[another byte order or ARM float type](deprecations.md#library-of-another-byte-order) than the program, 3.0
refuses it. `pack` also warns if the kernel may not start the file through its loader path.

A static ELF, or a shared library, names no interpreter, so the interpreter check passes.

`$ORIGIN` in an added file's RPATH, RUNPATH or needed names stands for its real directory on the
host, and the loader reads it from the file's directory in the image. So the pack fails when a
program or library that uses `$ORIGIN` is given a `DST` in another directory, and the message names
the `DST` that it accepts. Under `--sysroot DIR`, that is the file's place without the `DIR` prefix,
as in `--add-binary DIR/opt/tool:/opt/tool`. It is the path with the prefix if the image can load a
library only from there, which can happen with an entry such as `/x/$ORIGIN/lib`. It is also that
path if a needed name with `$ORIGIN` does not start with `$ORIGIN/` or has another token.

This check accepts the path with the prefix for every such file, and a bare `SRC` gives that path
[until 3.0](deprecations.md#sysroot-source-no-dst). But there a program can fail to start, a
library can fail to load, or the pack can fail with `unresolved dependencies`, because the libraries
that the file needs belong at paths without the prefix. If the loader there finds no copy of one, `pack`
[warns](platforms.md#pack-against-a-sysroot).

<details markdown="1">
<summary markdown="block">

### An added shared library: its libc, its libraries and the smoke run

</summary>

**Check the library first:** run the image on a path that loads it. `--smoke` starts only the entrypoint, so it
does not load an added library. If the pack warned that the library will not or cannot start, the smoke run
passes with a deprecation warning, and 3.0 fails it.

Most shared libraries name no loader, so an added one follows the packed binary's libc. `pack` finds
the libraries of an added library as the loader does when the packed program `dlopen`s it, in this
order:

- a name the program already loaded, with no search
- the library's own search path
- the program's search path. For glibc that is its RPATH, unless the program or the library has a
  RUNPATH.
- the system path of the loader

If a library that it needs also needs it back, both use the one copy that you added. If that takes a
link in the image, `pack` makes it. `pack` warns if another file is at the path of the link. glibc
knows the added library by its soname. For any other name, and always for musl, a search path must lead
back to it.

An added library can need another one that no search finds. In a glibc image, the pack still works if another
`--add-binary` library has that soname, or loads such a library, with the versions that are needed. `pack`
then warns that a program can open the first one only after the other. The pack fails if `pack` finds no such
order, as when each of the two needs the other one first. A file that `dlopen` refuses, such as a static
program or a library linked with `-z nodlopen`, does not count. In a musl image the pack always fails,
because musl does not look at the soname.

A `DST` through a linked directory, such as `/lib` on a host where that leads to `/usr/lib`, can give the
image a second copy of a library that it already has. So can a hard link to that library. `pack` warns if a
program can load both. Set the paths that the warning gives, and open the library there.

In a glibc image, an `--add-binary` program can open the library too. There, `pack` takes the libraries that
the added library needs from the first of these that works:

1. **The copies that a program in the image leads it to**, if they are complete, have the versions that the
   library needs, and `pack` accepts them. If two programs lead it to different copies, the image gets both.
2. **What a search for the library alone finds.** `pack` then warns.
3. **Copies that a program leads it to, but that lack a needed symbol version.** `pack` then warns.

If none of them finds every library, and no other added library brings what is missing, the pack fails.
`pack` does not accept a copy that would fail `--deny` or `--require`, one at whose path you add another
file with `--add-file` or `--add-binary`, or one that it refuses for another reason, such as a soname with a
`..` part.

In a musl image, `pack` takes the libraries that the packed program leads the added library to. It also takes
those that an `--add-binary` program leads it to, if they are complete, bring no warning, and `pack` accepts
them. If the packed program does not lead the library to all that it needs:

- If every complete set of an `--add-binary` program brings a warning or is not accepted, `pack` takes the set
  of one program, and fails if it does not accept that set.
- If no set is complete, the pack fails.

A library that also names a loader, such as `libcap.so.2`, can start as a program. So the image also has what
it needs to start, and the pack fails if a search for the library alone does not find all of that. A
position-independent program without the flag `DF_1_PIE` counts as such a library too.

</details>

## Add a library loaded with dlopen

Some programs open a library while they run, for example a plugin. The call for that is `dlopen`.
`pack` sees that the binary references `dlopen`, but not which library it opens. So `pack` still
succeeds, and its report warns:

```text
warning: binary references dlopen; runtime-loaded plugins are not in the dependency graph — add them with --include <lib> if the image is missing libraries
```

If your program loads no plugin, you can ignore the warning. If you do not know, run the image and test what you
need. The warning also stays after you add a library, because `pack` cannot tell whether the list is complete.
`pack` checks only the packed binary for this, not a library or an `--add-binary` program. So a program can load
plugins although `pack` prints no warning.

### Find what the program opens

1. Run the program on the host under `strace`, and use the features that load plugins:

    ```sh
    strace -f -o trace.txt -e trace=%file ./app
    grep -v ENOENT trace.txt
    ```

    The last command shows each file that the program opens or looks at. For a glibc program,
    `LD_DEBUG=libs ./app` also shows each library that the loader opens.

    If a script starts the program, run the script under `strace`. The list then also has files that the shell and
    other programs open. Give `graph` and `pack` the compiled program, and set the variables of the script with
    `--env`. If the script sets `LD_LIBRARY_PATH`, see [unresolved dependencies](usage.md#unresolved-dependencies).

2. Note each `.so` file that `scratchsmith graph ./app` does not show. Some of them are libraries that a plugin
   needs. Add only the plugins, because `pack` brings the rest. To see only those lines, add
   `| grep '\.so'` to the last command of step 1. Compare the file names and not the directories, because
   `strace` and `graph` can show the same library under two paths. Leave out `/etc/ld.so.cache`, which is not a
   library, and `libnss_files` and `libnss_dns`, which `pack` adds by default.
3. Note each configuration file and data file that the program needs, mostly below `/etc` and `/usr/share`. This
   command lists the files that the program opened:

    ```sh
    grep -vE 'ENOENT|O_DIRECTORY' trace.txt | grep -E 'open(at2?)?\((AT_FDCWD, )?"' | cut -d'"' -f2 | sort -u |
      grep -vE '^/(proc|sys|dev)/|\.so(\.|$)'
    ```

    Ignore a path that is a directory or does not exist, such as a file that the program made and removed again. The
    list leaves out libraries, `/proc`, `/sys`, `/dev` and files opened by a path relative to an open directory.

### Add what you found

Name each library by its path with `--include`, and each other file with `--add-file`:

```sh
scratchsmith graph --include /opt/app/plugins/liba.so ./app   # check the libraries first
scratchsmith pack \
  --include /opt/app/plugins/liba.so \
  --include /opt/app/plugins/libb.so \
  --add-file /etc/app.conf \
  ./app
```

- Name each plugin on its own. `--include` does not take a directory. In `scratchsmith.toml`, the key
  `include` holds the list.
- The image has the library at the same path as the host. The libraries that it needs come too, so do not name
  a library that `graph` now shows. If `graph` marks one `(missing)`, see
  [unresolved dependencies](usage.md#unresolved-dependencies).
- Write absolute paths. A relative path does not start at your current directory, and a value with no `/` is a
  library name. See [the rules](#include-paths).
- If you name a copy from a `glibc-hwcaps` directory, name the baseline copy too. `pack` warns about each
  library name that leads an older CPU to no baseline copy. See [the loader cache](architecture.md#stage).
- If the program opens the library by a relative path, also set `--workdir` to the directory where that
  path starts.
- If the library must have another path in the image, use
  [`--add-binary`](#add-a-program-with-its-libraries), as in
  `--add-binary /opt/app/plugins/liba.so:/plugins/liba.so`. The pack fails if the library uses `$ORIGIN` and
  you give it another directory.
- A glibc program that opens the library by its path finds it.
- If a glibc program opens the library by a name with no path, the file name decides:
    - It starts with `lib` or `ld-` and holds `.so`, such as `libplugin.so.1`: the program finds it by its
      soname, the name that the library records for itself, or by its file name if it records none.
    - Another name, such as `myplugin.so`: the program finds it only in a directory that the loader
      searches. That is a search path of the program, or a default directory such as `/usr/lib`.
- The image can give a soname to another file than the host does. In a glibc image, it leads to the newest
  version in the directory, as after `ldconfig`. With `--sysroot`, a library of the root can have the path
  of that name. `pack` warns if that link led to an `--include` library on the host and is in the directory of
  the library or of the path that you gave. It does not look at a link in another directory.
- A musl program finds a library added by path only if it opens it by that path, or if the
  directory is on its search path.

Then run the image and use the feature that loads the library. `--smoke` does not replace this test: it
runs the program once, with its default arguments. If a library is missing, the error is like
`libplugin.so.1: cannot open shared object file` (glibc) or
`Error loading shared library libplugin.so.1` (musl).

<details markdown="1" id="include-paths">
<summary markdown="block">

### Names, relative paths and `$ORIGIN` in `--include`

</summary>

- A value with no `/`, such as `--include libplugin.so.1`, is a soname, the name that a library records
  for itself. It is found by the binary's own search rules. If `graph` marks it `(missing)`, give a path
  instead.
- A relative path, such as `--include plugins/libplugin.so.1`, is read from the directory of the binary's
  real file, not from the current directory. For `pack github`, it is read from `/usr/local/bin`. For
  `pack go`, it is read from the temporary directory of the build, which is
  [deprecated](deprecations.md#go-relative-include), so write an absolute path there. The same holds if
  `[fetch]` in `scratchsmith.toml` names the source.
- For a glibc program, a path can also start with `$ORIGIN/`, which here always names the directory of
  the binary (`/usr/local/bin` for `pack go` and `pack github`). Put it in single quotes in a shell.

</details>

<details markdown="1" id="library-only-an-include-finds">
<summary markdown="block">

### A library that only an `--include` library finds

</summary>

`pack` and `graph` warn that a file needs a library `which only an --include library leads to`. To fix it, put
a copy of that library in a directory that the loader searches for that file.

An example: you add `liba.so` with `--include`, and only its `RPATH` leads to `libx.so`, which
`pack` still stages:

```text
app
└── libk.so
    └── libl.so
        └── libb.so
            └── libx.so
liba.so (--include)
└── libb.so
```

A program loads all that it needs before it opens an `--include` library, so the loader does not search
the `RPATH` of `liba.so` for the program. If the program needs `libb.so` at its start, and nothing else,
such as `LD_LIBRARY_PATH`, supplies `libx.so`:

- On musl, the program exits `127` at its start.
- On glibc, the loader can find the copy through the image's `/etc/ld.so.cache`, so the program can
  start in the image and still fail on the host. If `ldconfig` does not cache the library under the
  needed name, such as `x.so`, the program exits `127` in the image too.

If only another `--include` library needs `libb.so`, and neither that cache nor anything else supplies
`libx.so`, the program must first open a library that finds it.

If only `liba.so` and the libraries that it alone brings need `libx.so`, all is well and there is no
warning. `pack` and `graph` fail with `unresolved dependencies` in these cases:

- The program itself needs `libx.so`.
- The program needs `libb.so` directly, or through only one library.
- Another `--include` library needs `libb.so`, and you name it before `liba.so`.

When `pack` warns, and the loader first finds a file that scratchsmith refuses, such as a text file, the
warning names that file. The image can also hold another copy of a library than the loader's search leads
to, and the warning does not always say so.

A pack of a program that cannot start because only an `--include` library leads to a library is
[deprecated](deprecations.md#start-library-of-an-include), and 3.0 refuses it.

</details>

## Keep a symlink as a symlink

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
file is always staged, so a preserved link to it always resolves. With `--sysroot`, your own link
outside the root to a file in it becomes that file in every mode. Added files are staged in
the order you list them, `--add-binary` files last. With `copy-unsafe` or `skip-unsafe`, a target
that comes after its link counts as outside the image. With `preserve`, it can come later.

A link that leads to something in the image, through each other link on the way, counts as a link to a
target inside it. Say `/etc/d` is a link to `/opt/x`. Then a link `/etc/a` to `d/../f` leads to `/opt/f`,
not to `/etc/f`. Up to 2.7.7, `copy-unsafe` and `skip-unsafe` looked for `/etc/f` only. If `/etc/f` is in
the image and `/opt/f` is not, the link stays and leads to nothing, and the pack warns.

`skip-unsafe` still leaves out a link that would work, with a warning, if something else in the image has
its path, or if the [package records](check-image.md#the-package-records-for-the-sbom-and-the-image) need
that path.

## Stage a locale

A scratch image carries no locale data, so a glibc program runs in the C locale and `setlocale`
fails for any other. `--locale` stages one compiled locale at `/usr/lib/locale/<name>`. With no
`LOCPATH` set, glibc reads that path, or one with a shorter form of the name, such as `C.utf8`
for `C.UTF-8`. `C.UTF-8` needs its data too: with only `--env LANG=C.UTF-8`, `setlocale` fails, so add
`--locale C.UTF-8`, or `--locale C.utf8` if the host has only that directory. A musl program needs neither.

```sh
scratchsmith pack --locale en_US.UTF-8 --env LANG=en_US.UTF-8 ./app
```

Name the locale the way glibc names it, such as `en_US.UTF-8` or `de_DE.UTF-8@euro`.
Scratchsmith takes the data from a matching directory under `/usr/lib/locale` on the host (or
first under the root, with [`--sysroot`](platforms.md#pack-against-a-sysroot)). If there is no such
directory, it compiles the locale with `localedef`, which reads the glibc locale sources at
`/usr/share/i18n`. If neither source is available, the pack fails and names what is missing.

The host `locale-archive` file is never copied. One archive holds every locale the host has.
That is hundreds of megabytes on a full distribution, far more than one program needs. A single
locale costs about 3 MB, and most of that is the collation table `LC_COLLATE`.

Staging the data does not select it. Set `LANG`, `LC_ALL`, or a per-category entry such as
`LC_TIME` with `--env`, because the environment is what glibc reads at startup. If you stage a
locale and set none of them, the pack warns and the program runs in the C locale. With
`--locale`, the pack also warns if an entry names a locale that it did not stage, except for `C` and
`POSIX`. `setlocale(LC_ALL, "")` then fails, and every category stays in the C locale. A program that sets
each category by itself gets the C locale only for that one. Without `--locale`, the pack warns only for
`C.UTF-8`, and only if the program uses glibc's loader. Only an entry that glibc reads counts: `LC_ALL`
overrides the others. The pack gives no warning for `LANG=C.UTF-8` if its data is in the image another way,
such as by `--add-file`, at `/usr/lib/locale/C.utf8` or `/usr/lib/locale/C.UTF-8`. For `LANG=C.utf8`, only
the first of these counts. It also gives none if you set `LOCPATH`.

It is best to select the locale by the name that you staged. For another name, glibc also tries the name with a
short codeset, and with no modifier, territory or codeset. So it reads `C.utf8` for `LANG=C.UTF-8`, but not
`C.UTF-8` for `LANG=C.utf8`. It reads `en_US` for `LANG=en_US.UTF-8` only if the data is in UTF-8. The
pack checks that too, and warns if it cannot read the character map from the staged data.

The flag repeats, and the `locale` key in `scratchsmith.toml` takes the same list. Locale data counts
toward `--max-size`. musl does not read these locales, so `--locale` exits `2` for a dynamic
musl binary. A static one has no use for it, but `pack` does not refuse it.

Give a locale name, not a path. These names exit `2` before any build or hook runs: an empty
name, a name that holds `/`, the names `.` and `..`, and a name given more than once.

## Trim the NSS modules

A glibc program looks up host names, users and groups through name-service (NSS) modules, which glibc
loads while the program runs. By default, the image gets the modules for local files and for DNS. If
your program needs fewer lookups, `--nss` leaves modules out. The image is then a little smaller and
holds less code that can carry a CVE.

```sh
scratchsmith pack ./app                 # default: local files + DNS
scratchsmith pack --nss files ./app     # local-file lookups only, no DNS
scratchsmith pack --nss none ./app      # no NSS modules, for a program that resolves no names
```

The table shows which lookups work in the image:

| `--nss` | Host names from DNS | Host names from `/etc/hosts` | Users and groups |
|---|---|---|---|
| `files,dns` (the default) | yes | yes | yes |
| `files` | no | yes | yes |
| `dns` | yes | no | no |
| `none` | depends on glibc | depends on glibc | no |

- **`none`.** The image then has no `/etc/nsswitch.conf`, and glibc uses its own default. In our tests,
  host names did not resolve with glibc 2.17, 2.27 and 2.31, and they did with 2.34, 2.41 and 2.43. So
  use `none` only for a program that looks up no names, and do not use it to turn DNS off.
- **Users and groups.** `dns` and `none` also leave out `/etc/passwd` and `/etc/group`, because glibc
  reads them through the `files` module.
- **Go programs.** Go's own resolver reads `/etc/nsswitch.conf` too, so `--nss files` also turns DNS off
  for a Go program, also for a static one.
- **What DNS does not cover.** A program that connects to an IP address needs no NSS module. A program
  that reaches a host over TLS also needs [`--ca-certs`](#add-ca-certificates-or-the-time-zone).
- **musl.** musl has no NSS, so `--nss` exits `2` for a dynamic musl binary (see
  [Pack a musl binary](platforms.md#pack-a-musl-binary)).

The modules come from the directory of glibc's `libc.so.6`, so they match the staged libc. A
module that is missing there is a warning. A module that is there must be a shared object of
libc's ELF class and machine, the only file glibc loads. Anything else at that name, such as a
link to a host file that is not a library, refuses the pack with exit `1`. To pack anyway, leave
that module out with `--nss`. For the reason, see
[Security changes](security-changes.md#the-binary-its-libraries-and-the-nss-modules).

## Make the image smaller

Try these in order, and test the image after each step:

1. **Build a static program**, if you can. The image then has no libraries.
    - Go: `CGO_ENABLED=0 go build`. [Test whether your program needs cgo](pack-go.md#pack-your-own-go-code). If
      it does, keep your normal build and go on with step 2. A cgo program can also be static, with
      `CC=musl-gcc CGO_ENABLED=1 go build -ldflags '-linkmode external -extldflags "-static"'`. But each C library that
      it uses must then be there as a static musl library.
    - Rust: `cargo build --release --target x86_64-unknown-linux-musl`, after
      `rustup target add x86_64-unknown-linux-musl`. The program is then in
      `target/x86_64-unknown-linux-musl/release/`. If the build fails with
      `failed to find tool "x86_64-linux-musl-gcc"`, a crate compiles C code. Install `musl-gcc`, on Debian or
      Ubuntu with `apt-get install musl-tools`. That package has no C++ compiler. If the build still fails,
      keep your normal build and go on with step 2.

    A static program that uses TLS can still need [`--ca-certs`](#add-ca-certificates-or-the-time-zone).

2. **`--strip`** removes symbols from the program and its libraries. Debuggers and some stack traces then
   show less. It needs `strip` on the host. A file from `--add-binary`
   [can keep its symbols](#add-a-program-with-its-libraries). For a Go program, you then do not need
   `-ldflags='-s -w'`. Settings that make the compiler write less code, such as `lto` and `opt-level` in a Cargo
   profile, still help.
3. **`--nss`** names the [modules for name lookups](#trim-the-nss-modules) that stay in the image. The
   default is `files,dns`. For a static program, leave out `--nss`: the image has no modules to remove, and
   `--nss files` can turn off DNS for a Go program.
    - `--nss files` drops DNS. Use it if the program looks up no host names.
    - `--nss none` drops all modules, and `/etc/passwd` and `/etc/group` too. Use it only if the program
      looks up no users either.

4. **`--upx`** compresses the program, but not its libraries. It needs `upx` on the host. The program
   starts more slowly and can break. [`--smoke`](check-image.md#smoke-run-the-image) shows only that it starts,
   and a server that goes on running passes, so test its features too. A scan
   cannot see all that is in the compressed program, so [some flags do not go with it](#compress-with-upx).

For a dynamic program that looks up host names, use steps 2 and 4, and keep the default of `--nss`:

```sh
scratchsmith pack --strip --upx --smoke ./app
```

An HTTPS or other TLS client normally also needs [`--ca-certs`](#add-ca-certificates-or-the-time-zone).

If it looks up no host names, add `--nss files`. If it looks up no users either, add `--nss none` in place of
that. If you do not know, keep the default.

Four small release builds, as the bytes that `pack` reports:

| Program | No flag | `--strip` | `--strip --upx` |
|---|---|---|---|
| Rust, dynamic | 2,938,600 | 2,829,720 | 2,656,500 |
| Rust, static (musl) | 549,800 | 439,048 | 206,308 |
| Go with cgo, an HTTP client | 10,647,206 | 7,958,392 | 4,594,988 |
| The same Go program, static | 8,266,220 | 5,597,976 | 2,266,088 |

In the two dynamic rows, `--nss files` makes the image 74,176 bytes smaller, and `--nss none` 88,512 bytes. But the
HTTP client must keep the default, because it looks up host names.

These are from x86_64 Debian 13 with glibc 2.41, Rust 1.101 and Go 1.24.4. In the small
dynamic Rust program, most of what is left is glibc.

To stop an image from growing, [limit its size](#limit-the-size-of-the-image).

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

## Limit the size of the image

With `--max-size`, the pack fails if the image is too large, before it delivers the image:

```sh
scratchsmith pack --max-size 5M ./app
```

The error is like `packed image is 22.9 MB, over the --max-size limit of 5.0 MB`.

- The limit counts every file in the image, before the layer is compressed: the program, its
  libraries, the NSS modules, the files that other flags add, and the `--packages image` records.
- Write it as `12MB`, `512KiB` or a bare byte count. K, M and G are ×1000, and Ki, Mi and Gi are
  ×1024. A decimal part, such as `1.5MB`, and the unit `B` work too. The unit ignores case.
- A bad size or an unknown unit exits `2`.
