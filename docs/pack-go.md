# Go and GitHub sources

This page shows how to pack a Go program, from your own code or from a published module, and how to
pack a file of a GitHub release.

Some sections are closed at first. Select the title of a section to open it.

## Pack your own Go code

Build the program with `go build`, then pack the file:

```sh
CGO_ENABLED=0 go build -o app .
scratchsmith pack ./app
```

With `CGO_ENABLED=0` the program is static, so the image holds no libraries. The pack prints a warning that
it staged no NSS modules. That is expected.

Does your program need cgo? Build it with `CGO_ENABLED=0` first and test it. The packages `net` and `os/user`
alone do not need cgo. Use cgo if the build fails, or if a feature fails when you run the program (some
packages, such as SQLite drivers, say so only then). Pack a cgo program on the host that built it, because
the image gets the libc of the host where you run `pack`:

```sh
CGO_ENABLED=1 go build -o app .
scratchsmith pack ./app
```

If the program connects over TLS, add
[`--ca-certs`](configure-image.md#add-ca-certificates-or-the-time-zone). For a smaller image, see
[Make the image smaller](configure-image.md#make-the-image-smaller).

## Fetch and pack a Go module

For a published program, you need no copy of the code. `pack go <package>@<version>` builds it from its
module with your Go toolchain, then packs it like any other binary. Name the package and an exact version:

```sh
scratchsmith pack go github.com/owner/repo/cmd/tool@v1.4.2
scratchsmith pack go golang.org/x/example/hello@v0.0.0-20250915201037-7f05d217867b
```

You need `go` on your PATH (`scratchsmith doctor` shows whether it is there). The first word
after `pack` is the ecosystem and the second is the source. With one word, `pack` reads it as a
file path as before, so `pack go` alone packs a file named `go`. When there is no such file, it
exits `1` and says how to build a Go program instead. The other ecosystem is
[`github`](#fetch-and-pack-a-github-release-file). Another word before a source exits
`2`. To pack a file, pass only its path.

- **Exact versions only.** The version is a full semver tag (`v1.4.2`, `v2.0.0-rc.1`) or a Go
  pseudo-version (`v0.0.0-20250915201037-7f05d217867b`), with no build metadata other than
  Go's `+incompatible`, so the same command builds the same code each time. These exit `2`:
    - `latest`
    - a branch
    - a partial version, such as `v1.4`
    - a query, such as `<v2`
    - a commit hash
    - a package pattern with `...`
    - a relative path, such as `.` (see [Pack your own Go code](#pack-your-own-go-code))
    - a path whose first element has no dot

    The message shows the command that prints the exact version (`go list -m <module>@<query>`).

- **A static program.** With cgo off, which is the default, the program is static. The image gets
  no loader, no libraries and no `ld.so.cache`, and the pack does not need `ldconfig`, so it works
  on Alpine too. With an `--include` library, or an `--add-binary` library that brings libraries of
  its own, the image still gets the cache, so that pack still needs `ldconfig` without
  `--sysroot` or `--sysroot-image`. A dynamic tini [brings a loader and libraries too](configure-image.md#add-an-init). Without an `--include` or
  `--add-binary` library, the pack stages no NSS module, since a static program links no libc, and
  prints a warning that says so. That warning is expected. The image still gets `/etc/passwd` and `/etc/group`.
- **Code you trust.** Every `pack go` build runs the Go tools as you on files that the authors of
  the module and its dependencies wrote, and only [`--cgo-confine`](#confine-the-build) limits
  what they can read. Without it, also with cgo off, an assembly file in a module can `#include` any
  text file that you can read. The build log can then show parts of that file, such as the first word
  of a line. Values that fit the assembler's syntax, such as a number or a quoted string, can also end
  up in the program, and so in the image, with no message.
- **Confine the build.** From 2.11, `--cgo-confine` also works without `--cgo`, and cgo then stays off:

    ```sh
    scratchsmith pack go github.com/owner/repo/cmd/tool@v1.4.2 --cgo-confine
    ```

    The build then fails at an `#include` of a file outside
    [the folders that it can read](#confine-the-build). It compiles everything again, so it takes longer
    than with a warm build cache. The text report says `confined build, cgo off`. If the program needs
    cgo, add `--cgo`: some packages, such as SQLite drivers, fail only when the program runs.
- **The checksum database.** Go checks each module against a public checksum database, which
  records the hash of each module version. `GOSUMDB` names that database, and the default is
  `sum.golang.org`. Go skips the check in these cases:
    - `GOSUMDB=off`
    - `GONOSUMDB`, a list of module path patterns, matches the module
    - `GONOSUMDB` is unset, and `GOPRIVATE`, a list of private module patterns, matches the module

    When the module you named was not checked, the report carries a warning, and
    `source.verified` is empty. A dependency that `GONOSUMDB` or `GOPRIVATE` matches gets a
    warning too, and leaves `source.verified` as it is, since that field is about the module you
    named.

- **Where the program goes.** The program sits at `/usr/local/bin/<name>` in the image, where
  `<name>` is the name `go install` gives it (the last path element, or the one before a
  major-version suffix such as `/v2`). `--entrypoint` still overrides the entrypoint. The
  default image name is `scratchsmith/<name>:packed`, with `<name>` lowercased as in
  [Quick start](usage.md#quick-start).
- **What the image and report record.** The image gets the labels
  `org.opencontainers.image.source=https://<module>` (without a major-version suffix such as
  `/v2`, so every major version points at the same path) and
  `org.opencontainers.image.version=<version>`, unless you set those keys with `--label` or
  the `label` key. With `--sbom`, the SBOM names the module and version as its subject. The
  text report names the module, the version and the Go that built it. The JSON report gains a
  `source` object, and `timings.fetch_ms` counts the build.
- **A signed record of the source.** With `--push --sign`, `--provenance` attaches
  [a record that names the module](provenance.md) to the image. Whoever can read the image can read it.
- **Not with `--watch`.** A program from a source has no file to watch, so `--watch`
  with `pack go` or `[fetch]` exits `2`.
- **Only `post-pack` hooks.** A `post-pack` [hook](ci.md#run-your-own-steps-before-and-after-a-pack)
  runs after the image is delivered. A `pre-pack` hook could change the program after its source
  was checked, so a `[hooks]` table that lists one exits `2` with `pack go` or `[fetch]`, before the
  build. Use a configuration file without `pre-pack`, or turn off all hooks with `--no-hooks`.
  Do not run the built program in a hook:
  [someone else may have written it](ci.md#the-variables-that-a-hook-gets).

The `[fetch]` table of `scratchsmith.toml` can name the same build, with `ecosystem = "go"`,
`source`, `platform`, `cgo`, `cgo-confine` and `cgo-confine-read` (see [Configuration](configuration.md)). A path,
`pack go` or `pack github` on the command line replaces it. The `:toolbox` image has no Go, so run `pack go` on
a host that has it.

### Build for another platform

From 2.11, `--platform` (or `platform` in `[fetch]`) builds the program for `linux/amd64` or `linux/arm64`,
whichever of the two your host is. The image is for that platform too:

```sh
scratchsmith pack go github.com/owner/repo/cmd/tool@v1.4.2 --platform linux/arm64 --oci-archive tool-arm64.tar
```

Without it, `pack go` builds for the architecture of the host.

- **Only these two values.** Any other value exits `2`, also one with a variant, such as `linux/arm64/v8`.
  So does `--platform` with a file or with `pack github`, because the file is for one platform already.
- **Only with cgo off.** `--cgo` with another platform than the host's exits `2`. Run that build on a host of
  the other platform. `--cgo-confine` works with `--platform`.
- **The name of the image.** The default name, `scratchsmith/<name>:packed`, is the same for each platform, so
  the second image that you load takes the name from the first. Push each to a tag of its own, or rename the
  first with `docker tag` before you load the second. [Multi-arch images](platforms.md#multi-arch-images)
  shows how to join them under one tag.
- **`$TMPDIR`.** For the other platform, its path must have no `:`, or the pack exits `1` before the build.
- **Time.** The first build for a platform also compiles Go's standard library for it, so it takes longer.
- **Other tools.** `--smoke` needs an emulator, and `--strip` needs a `strip` for that platform. `--init` takes
  the tini of this host, which does not start in that image, and the pack only warns. To avoid that, name a
  root of that platform that has a tini with `--sysroot`. See
  [Pack for another architecture](platforms.md#pack-for-another-architecture).

<details markdown="1">
<summary markdown="block">

### How `pack go` builds: environment, time limit and signals

</summary>

- **How it builds.** `pack go` runs `go install <package>@<version>` into a temporary directory,
  so your `GOBIN` is not used. For [another platform](#build-for-another-platform), the
  `GOPATH` of the build is in that directory too, but your module cache and Go's checksum database files
  stay in use. It sets these variables:
    - `GOOS=linux`
    - `GOARCH` set to the architecture of this host, or to that of `--platform`
    - `CGO_ENABLED=0` (`1` with `--cgo`)
    - `GOFLAGS=-trimpath -mod=readonly`
    - `GOTOOLCHAIN=local`
- **Settings it ignores.** These settings are ignored with a warning in the report:
    - from your environment or from `go env -w`: a `GOOS` or `GOARCH` that differs from these,
      and any `GOFLAGS`
    - from your environment only: a `GOTOOLCHAIN` other than `local`, and a `CGO_ENABLED` that
      differs from what `--cgo` sets

    If you set `GOTOOLCHAIN` or `CGO_ENABLED` with `go env -w`, scratchsmith overrides them with
    no warning. With `--platform` for another architecture, a `GOARCH` that names this host's gets no
    warning either.
    Since no toolchain is downloaded, a module that needs a newer Go than yours fails to build.

- **Settings it keeps.** The rest of your environment applies, but a build with `--cgo-confine`
  gets only [a part of it](#the-environment-of-a-confined-build) after the download. So `GOPROXY`, `GOPRIVATE`,
  `GONOSUMDB`, `GOSUMDB`, `GOMODCACHE` and your Git credentials work as they do for
  `go install`. The output of the build goes to standard error as it comes, so `--format json` stays
  clean on standard output. Each line goes behind `|`, by
  [the rules for cosign's messages](reference.md#how-an-error-quotes-the-messages-of-a-tool).
- **Time limit.** If a build runs longer than 30 minutes, it is killed with every process in its
  process group, and the pack exits `1`. With `--cgo-confine`, the download before the build has
  its own 30 minutes.
- **If scratchsmith ends early.** A signal to scratchsmith acts on the build as on
  [any running tool](reference.md#how-scratchsmith-passes-a-signal-on-to-a-running-tool). Then
  scratchsmith removes the temporary directory it built into, `scratchsmith-go-*` in `$TMPDIR` (or
  `/tmp`). It has 2 seconds for that, and up to 1 of them can go to the wait for a killed build to
  end. What it cannot remove in that time stays, and so does the directory after a SIGKILL. Go's own
  `go-build*` directory can stay there too.

</details>

### Build with cgo

For your own code, see [Pack your own Go code](#pack-your-own-go-code).

A Go program that uses cgo links against the host's libc, glibc on most hosts. It uses cgo for
the libc's DNS resolver (and NSS on glibc), for user lookups, or for other C code. That is the
program an image for static programs cannot run, and the one scratchsmith is built for.
`--cgo` builds it with cgo on. The pack then stages the loader and the libraries it needs, and
on a glibc host the NSS modules, as for any dynamic binary.

Try it on a glibc host with `outyet`, a small web server from the Go project's examples. It looks
up `go.googlesource.com` and asks it over TLS whether a Go version is out:

```sh
scratchsmith pack go golang.org/x/example/outyet@v0.0.0-20250915201037-7f05d217867b --cgo --ca-certs
docker run --rm -p 127.0.0.1:8080:8080 -e GODEBUG=netdns=cgo+2 scratchsmith/outyet:packed -http :8080
```

The pack report lists glibc and the NSS modules next to the program (here on x86_64 Debian 13
with Go 1.24.4):

```text
payload size:
    12569476  /usr/local/bin/outyet
      225672  /lib64/ld-linux-x86-64.so.2
     1995216  /usr/lib/x86_64-linux-gnu/libc.so.6
       14336  /usr/lib/x86_64-linux-gnu/libnss_files.so.2
       14336  /usr/lib/x86_64-linux-gnu/libnss_dns.so.2
       59840  /usr/lib/x86_64-linux-gnu/libresolv.so.2
  total 14878876 bytes
```

Even with cgo on, Go uses its own DNS resolver for most lookups. `GODEBUG=netdns=cgo` selects
glibc's, and `+2` prints the choice. The container prints:

```text
2026/12/22 09:56:26 serving http://:8080
go package net: confVal.netCgo = true  netGo = false
go package net: GODEBUG setting forcing use of the cgo resolver
go package net: hostLookupOrder(go.googlesource.com) = cgo
```

`http://localhost:8080` then answers `YES!`. Without `--cgo`, the program still answers, but
through Go's own resolver.

- **A C compiler.** cgo runs the C compiler that Go uses, `gcc` unless `CC` names another, on
  every part of the build that uses cgo: the standard library's `net` and `os/user` packages,
  and any C code in the module or its dependencies. `scratchsmith doctor` shows whether `gcc`
  is there (it does not check a compiler that `CC` names). A program that links no cgo code
  comes out static even with `--cgo`.
- **Code you trust.** Without `--cgo-confine`, the C code that cgo compiles can copy any file you
  can read into the program, for example with the assembler's `.incbin`, and so into the image.
  That includes registry credentials, SSH keys and cloud keys, and nothing in the report, the
  lint or the SBOM shows it. So use `--cgo` only for a module whose code and dependencies you
  would run as you, or run the pack in an account or container that holds no secrets. There,
  write the image with `--oci-archive` and push it from where your registry login lives. A build
  with cgo off compiles no C code, but [it can read your files too](#fetch-and-pack-a-go-module).
- <a id="confine-the-build"></a>**Confine the build.** With `--cgo-confine`, the kernel's Landlock
  limits the build, with `--cgo` or (from 2.11) without it:
    - It reads only `/usr`, `/bin`, `/lib`, `/lib64`, the loader's library settings in `/etc`,
      clang's settings in `/etc/clang` or a versioned folder such as `/etc/clang23`, the Go root, the
      module cache, Go's checksum database files,
      [the folders that you name with `--cgo-confine-read`](#a-compiler-outside-the-system-folders)
      and its own temporary directory.
    - It writes only `/dev/null` and that directory. It compiles everything again, without your
      build cache.
    - From 2.12, scratchsmith takes the program from there only if it is a regular file, and follows no
      link to it. Otherwise the pack exits `1`.
    - It cannot connect out over plain TCP. A step before it, which is not confined and compiles
      nothing, downloads the modules with your logins.
    - From 2.12, your compiler runs only in the confined build, with one exception: with `--cgo` on a host
      that is neither x86_64 nor arm64, `-dumpmachine` asks it before the build if it targets musl. Up to
      2.11, `go env` and the download also started it, and those of `CXX` and `FC`, outside the
      confinement, to ask for its version and the flags that it knows.
    - [A newer kernel stops more](#what-the-kernel-adds), such as Unix sockets and UDP.
    - It gets only a part of your environment, so no token such as `GITHUB_TOKEN`. See
      [the lists below](#the-environment-of-a-confined-build).

    It needs Linux 6.7 or later with Landlock on, or the pack exits `1` before the download. Up to
    2.10, it exits `2` with cgo off. A compiler, header or library elsewhere, as with Nix, Homebrew or
    conda, fails the build. You can [let it read the folder](#a-compiler-outside-the-system-folders),
    but a wrapper can still fail for lack of
    [an environment variable](#the-environment-of-a-confined-build).

    With `--format json`, `source.confinement` is then an object such as
    `{"landlock": 6, "extra_read": []}`: `landlock` is the version of the Landlock rules that it used,
    one of those in [the table below](#what-the-kernel-adds), and `extra_read` lists the real paths of
    the `--cgo-confine-read` folders. It is null for a build that was not confined, for example because
    a source on the command line replaced a `[fetch]` table with `cgo-confine = true`. `source.cgo`
    says whether cgo was on.

- <a id="what-the-kernel-adds"></a>**What depends on the kernel.** Before 2.8, only the first row
  applied, on every kernel. Now the build gets the rules of each row that the kernel has:

    | Landlock version | Linux | What the build cannot do |
    |---|---|---|
    | 4 | 6.7 | Read or write files outside [the folders above](#build-with-cgo), or connect out over plain TCP |
    | 5 | 6.10 | Send commands (`ioctl`) to a device that it opens, except `/dev/null` |
    | 6 | 6.12 | Send a signal to a process outside the build, or connect to its abstract Unix socket |
    | 9 | 7.1 | Connect to any other Unix socket of such a process, such as Docker's |
    | 10 | 7.2 | Use UDP |
    | 12 (from 2.11) | 7.4 | Make or join a namespace, such as a user namespace, also as root |

    The processes of the build can still send signals to each other. A build fails if its compiler
    needs something that your kernel stops. Examples are a wrapper with a server on the host, and one
    that starts the compiler in a namespace, as `unshare` does. Set `CC` to the compiler itself.

- <a id="a-compiler-outside-the-system-folders"></a>**A compiler outside the system folders.**
  `--cgo-confine-read DIR` (from 2.8, repeatable) lets the confined build also read a folder and run
  programs from it, but not write there:

    ```sh
    CC=/opt/llvm/bin/clang scratchsmith pack go example.com/tool@v1.0.0 \
      --cgo --cgo-confine --cgo-confine-read /opt/llvm
    ```

    The code that is built can copy the whole folder into the image, so name the smallest folder.
    These exit `2`: the option without `--cgo-confine`, a path that does not open as a folder, `/`,
    `/dev` itself, `/proc` and every folder of its file system, and your home (what `HOME` says when
    the pack runs) or a folder above it. This guards against a mistake and is no limit: it does not see
    a secret below home, another user's home, or a second path to your home or a host root mounted
    below the folder.

- **What the confinement does not stop.** The build can still read the system's folders such as `/usr`,
  the module cache, the Go root and each `--cgo-confine-read` folder. C code can copy a file from there into the image, such as
  one of a private module in your module cache, and with cgo off an assembly file can `#include` it. If code gets past the compiler flags that Go allows
  and runs, it can, among other things:
    - read the environment variables that the build gets, and see that a file exists
    - change a file's metadata, such as its permissions and times
    - accept a TCP connection, and connect with TCP Fast Open on a kernel without its fix
    - use Multipath TCP
    - on a kernel without the rule in [the table above](#what-the-kernel-adds), send signals to your
      other processes, use UDP and Unix sockets, make or join a namespace, and act outside the
      confinement through a socket such as Docker's

    A later minor release can stop more of these (see
    [COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md)). The
    packed program is not confined.

- **The host's libc.** The program links against this host's libc, and the image gets the
  same libc, so the two match. For that reason `--cgo` cannot go with `--sysroot` or `--sysroot-image`, which
  stages another root's libraries: the pair exits `2`. It cannot build
  [for another platform](#build-for-another-platform) either.
- **`$ORIGIN` is `/usr/local/bin`.** A search path that the module sets is read from the program's
  place in the image, not from the temporary directory of the build. So `$ORIGIN/../lib` is
  `/usr/local/lib` on this host.
- **musl hosts.** On x86_64 or arm64 Alpine, a program that uses cgo comes out as a dynamic musl
  program, which packs by musl's rules. On a host of another architecture whose C compiler
  targets musl, such as riscv64 Alpine, the program would be one that scratchsmith cannot pack,
  so `--cgo` is refused before the build, with exit code `1`.
- **Only for a Go source.** A `--cgo` option with a path to a file or with `pack github`
  exits `2`, since there is nothing to build.

<details markdown="1">
<summary markdown="block">

### The environment of a confined build

</summary>

- **What a build with `--cgo-confine` gets:**
    - It gets only these environment variables of yours, so no token such as `GITHUB_TOKEN`:
        - `PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE` and `LC_MESSAGES`
        - the Go settings that a build uses, such as `CC` and `CGO_CFLAGS`, also from `go env -w`
        - `GOGC`, `GOMAXPROCS` and `GOMEMLIMIT`
        - for the compiler and the linker: `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`,
          `OBJC_INCLUDE_PATH`, `LIBRARY_PATH`, `COMPILER_PATH`, `GCC_EXEC_PREFIX`,
          `LD_LIBRARY_PATH`, `LD_RUN_PATH` and `SOURCE_DATE_EPOCH`
        - for pkg-config: `PKG_CONFIG_PATH`, `PKG_CONFIG_LIBDIR`, `PKG_CONFIG_SYSROOT_DIR`,
          `PKG_CONFIG_SYSTEM_INCLUDE_PATH`, `PKG_CONFIG_SYSTEM_LIBRARY_PATH`,
          `PKG_CONFIG_ALLOW_SYSTEM_CFLAGS` and `PKG_CONFIG_ALLOW_SYSTEM_LIBS`
    - It does not get your Go settings for the download (`GOPROXY`, `GONOPROXY`, `GOAUTH`,
      `GOINSECURE`, `GOPRIVATE`, `GOVCS` and a URL in `GOSUMDB`), or your `GOENV`, `GOCACHE`,
      `GOCACHEPROG`, `GOTMPDIR` and `TMPDIR`.
    - A build for [another platform](#build-for-another-platform) does not get your `GOPATH` either.
    - If your compiler runs through ccache, ccache is off.

    With `--verbose`, the pack names each variable of yours that the build does not get, or gets
    with another value.

</details>

## Fetch and pack a GitHub release file

`pack github` downloads one file of a GitHub release, by its exact tag, and packs it:

```sh
scratchsmith pack github cli/cli@v2.80.0 \
  --asset gh_2.80.0_linux_amd64.tar.gz \
  --asset-member gh_2.80.0_linux_amd64/bin/gh \
  --sha256 e0afffbf36548194aed8a1bdaf474314857a808b1b1cfa38743e2f4ed6a35b0b
```

- `--asset` is the exact file name: the program itself, or a `.tar.gz` or `.tgz` archive.
- `--asset-member` is the program's path in the archive, needed when there is more than one file.
  Only the program is taken from the archive. Its libraries come from this host or the `--sysroot`
  root. Its `$ORIGIN` is `/usr/local/bin` there. So a library that the archive has in `../lib` is
  looked for in `/usr/local/lib` and then in the default library directories, and a copy found there
  ships in place of the archive's own. To ship the archive's own, or if the library is in none of
  them, unpack the archive yourself and pack the program by its path.
- `--sha256` is required, with or without `sha256:` in front. GitHub shows the hash beside each file
  on the release page. For an older file with no hash, download it, check it, and run `sha256sum`.
  A wrong hash exits `1` before scratchsmith opens the file. The hash proves that you got that
  file, not who made it.

The program sits at `/usr/local/bin/<name>` in the image, and that is the default entrypoint.
`<name>` is the program's file name in the archive. For a file that is the program itself, it is the
`--asset` name, such as `tool-linux-amd64`. `--entrypoint` sets another entrypoint, but it does not
move the program.

The labels and the image name work as with `pack go`, with the repository and tag as source and
version. `latest` exits `2`, because it names no exact release. `--watch`, and a `[hooks]` table that
lists a `pre-pack` command, are refused in the same way. `post-pack` hooks run.

Set `GITHUB_TOKEN` for a private repository or a higher rate limit. scratchsmith sends it only to `api.github.com`.
A `post-pack` hook gets it too, with the rest of your environment.
If `GITHUB_SERVER_URL` or `GITHUB_API_URL` names another server, as on a GitHub Enterprise runner,
scratchsmith does not use the token and prints a warning.
The limits are 500 MB for the file, 1 MB for [its signature file](#check-who-signed-the-file), 2 GB unpacked and
30 minutes for the download. For [GitHub's attestations](#check-githubs-attestation-of-the-file), the limit is
1 MB for the list and 1 MB for each. The download fails sooner if a server does not accept the connection within
30 seconds, or then sends nothing for 60 seconds.

The [`[fetch]` table](configuration.md) can name the same file. A release has a file and a hash for
each architecture, so give each architecture a [profile](configuration.md#profiles). A profile's
`[fetch]` table replaces the base one whole, so each has every key:

```toml
[profile.amd64.fetch]
ecosystem = "github"
source = "cli/cli@v2.80.0"
asset = "gh_2.80.0_linux_amd64.tar.gz"
asset-member = "gh_2.80.0_linux_amd64/bin/gh"
sha256 = "e0afffbf36548194aed8a1bdaf474314857a808b1b1cfa38743e2f4ed6a35b0b"

[profile.arm64.fetch]
ecosystem = "github"
source = "cli/cli@v2.80.0"
asset = "gh_2.80.0_linux_arm64.tar.gz"
asset-member = "gh_2.80.0_linux_arm64/bin/gh"
sha256 = "785a746a7b42baaf42f7d792c9ca1732451a28b78112a1a3b38884156cdeb8a2"
```

```sh
scratchsmith pack --config scratchsmith.toml --profile arm64
```

A flag replaces its key in the table, and either flag for the signer's identity replaces both of its
keys. So does `--asset-bundle` or `--asset-attestation` for those two keys, and `--asset-attestation`
also drops the table's `asset-certificate-github-workflow-repository`. `--asset` with a file that is no
archive also drops the table's `asset-member`.

### Check who signed the file

From 2.8, `pack github` can also check who signed the release file, if the release has a signature for
that same file. You need [cosign](https://github.com/sigstore/cosign) 2.6 or later:

```sh
scratchsmith pack github sigstore/gitsign@v0.18.0 \
  --asset gitsign_0.18.0_linux_amd64 \
  --sha256 2bc625472a08fea3bb6a57982c7d8b4978d1032251d305ceef3bf2ded0ca4483 \
  --asset-bundle gitsign_0.18.0_linux_amd64.bundle \
  --asset-certificate-identity https://github.com/sigstore/gitsign/.github/workflows/release.yml@refs/tags/v0.18.0 \
  --asset-certificate-oidc-issuer https://token.actions.githubusercontent.com
```

- `--asset-certificate-identity` is the exact signer: an email, or the URL of a workflow. For a pattern,
  use `--asset-certificate-identity-regexp` instead. It must start with `^`, and it matches only from the
  start of the identity. End it with `$` if nothing may follow. An invalid pattern, or one without `^`,
  exits `2`, and a few valid patterns are not taken, such as one with `\Q...\E`, `\p{L}`, a named group
  or `(?i:...)`. To ignore case, start the whole pattern with `^(?i)`.
  From 2.10, a pattern such as `^([Bb]c|B)$`, with one letter in both cases in an alternative, is taken if your
  cosign was built with a release of Go from 1.26.0 on. Any other cosign, or none, exits `2`, because an older Go
  [may get the case of the letter wrong](verifying.md#cosign-and-the-case-of-a-letter-in-a-pattern).
- `--asset-certificate-oidc-issuer` is the issuer that the signer's certificate must name.
- `--asset-certificate-github-workflow-repository` (from 2.11) is optional. It names
  [the repository that the signature must come from](#the-repository-of-a-signature).
- `--asset-bundle` is the release file that holds the signature, by its exact name: a Sigstore bundle, as
  `cosign sign-blob --bundle` writes it (in cosign 2, with `--new-bundle-format`).

The identity, the issuer and the bundle go together, and `--sha256` is still required. If one is missing, the
pack exits `2`. If the check fails or cannot run, it exits `1`, and nothing is unpacked or packed. The one
exception is a pattern that needs a cosign built with a newer Go, as above: without such a cosign, it exits `2`.

The signature must be of the `--asset` file itself. A signature of a checksum file, an attestation, and the
older bundle form of cosign 2 all exit `1`. For an attestation from GitHub, see
[the next section](#check-githubs-attestation-of-the-file).

The check proves who signed these bytes, not who built them or that they are safe. The
[JSON report](reference.md#the-pack-json-report) shows it too.

The `COSIGN_*` variables that would replace the signer, the certificate, the signature or the key do not
apply. Those for cosign's trusted roots and its transparency log do, and so does
[the one for the repository](#the-repository-of-a-signature).

#### The repository of a signature

A signature from GitHub Actions names the workflow file, which is the identity, and also the repository whose
workflow run made it. A reusable workflow can be shared: other repositories call it. The identity then has the
file of the shared workflow, whichever repository calls it. So for a shared workflow, the identity proves that
this workflow signed the file, but not for which repository.

From 2.11, add the repository to the command above to have cosign check it too:

```sh
  --asset-certificate-github-workflow-repository sigstore/gitsign
```

- A signature from another repository, or one that names no repository, exits `1`.
- Write the name as GitHub shows it, because cosign compares upper and lower case. A file that was signed before
  its repository got a new name needs the old one.
- A value that is not `OWNER/REPO` exits `2`. So does the option with `--asset-attestation`, which always
  checks the repository of the source.

Without the option, if the issuer is that of GitHub Actions, cosign first checks the repository of the release.
If it cannot confirm that one but the rest of the check passes, the pack goes on with a warning, and
`--verbose` shows why.
[3.0 refuses the file](deprecations.md#asset-bundle-other-repository).

2.8 to 2.10 do not have the option. There, set cosign's own variable for the same check. 2.11 reads it too, if
you do not pass the option:

```sh
export COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY=sigstore/gitsign
```

### Check GitHub's attestation of the file

Many projects have no signature file, but a
[GitHub attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) for each
file of a release: a signed statement by a workflow on how the file was built. From 2.11,
`--asset-attestation` checks that in place of `--asset-bundle`. It needs cosign 2.6 or later, but not `gh`:

```sh
scratchsmith pack github cli/cli@v2.108.0 \
  --asset gh_2.108.0_linux_amd64.tar.gz \
  --asset-member gh_2.108.0_linux_amd64/bin/gh \
  --sha256 09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e \
  --asset-attestation \
  --asset-certificate-identity https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk
```

- `--asset-certificate-identity` is the URL of the workflow file, with the branch or tag that it ran from.
  `--asset-certificate-identity-regexp` takes [a pattern](#check-who-signed-the-file) instead. Name the workflow
  file in it: `^https://github\.com/cli/cli/` lets every workflow of that repository pass.
  To find the identity, download the file and run the command below with
  [`gh`](https://cli.github.com/). Then check that it is the workflow that you expect.
- `--asset-certificate-oidc-issuer` is optional here. The default is the issuer of GitHub Actions,
  `https://token.actions.githubusercontent.com`.
- `--sha256` is still required. scratchsmith asks GitHub for the attestations of that hash.
- A fine-grained `GITHUB_TOKEN` may need the permission `attestations: read`.

```sh
gh attestation verify gh_2.108.0_linux_amd64.tar.gz --repo cli/cli --format json \
  --jq '.[].verificationResult.signature.certificate.subjectAlternativeName'
```

**What a pass proves:** a workflow run of the repository that you named attested exactly this file, with the workflow
file and the branch or tag in the identity. scratchsmith always checks the repository of the run too.

**What it does not prove:**

- That the file is safe. A workflow that someone took over also makes good attestations.
- That the workflow built the file itself. It can also attest a file that it only downloaded.
- That the repository still has the same owner. scratchsmith compares the name, so a new owner of an old name
  passes that part.
- That the file was built from the release's tag. Many projects build a release from a branch, as in the
  example.
- Which branch started the build, if the workflow is a reusable one that another workflow calls. The
  identity then has the file and the branch or tag of the called workflow.

The pack exits `1`, and nothing is packed, if:

- GitHub has no attestation of the file, or none by that identity and issuer from that repository. An
  attestation of another kind does not count, such as one of an SBOM, or GitHub's own attestation of a release.
- The repository was private when the file was built. Such an attestation is not in the public transparency log,
  and scratchsmith does not support it.
- The repository had another name when the file was built. The attestation has the old name.
- The check cannot run, for example because cosign is missing. The one exception is a pattern that needs a cosign
  built with a newer Go, as for [a signature file](#check-who-signed-the-file): without such a cosign, it exits `2`.

It never goes on with a signature file instead. `--asset-attestation` with `--asset-bundle` or
`--asset-certificate-github-workflow-repository`, or without an identity, exits `2`. scratchsmith
reads the 30 newest attestations, and one good one is enough. One that is too large, or that it cannot download,
does not stop the check of the others. cosign gets 10 minutes for all of them together. The same `COSIGN_*` variables as above do not apply, and `COSIGN_CHECK_CLAIMS` does not either.
