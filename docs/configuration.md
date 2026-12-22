# Configuration

Instead of a long command line, put the defaults for `pack` in a `scratchsmith.toml` and load it
with `--config`. Most keys below map to a `pack` flag or positional argument (the `[hooks]` keys
have none), and **a command-line value overrides the file**.

| `scratchsmith.toml` key | CLI flag | What it does |
|---|---|---|
| `binary` | *(positional arg)* | The ELF binary to pack. |
| `fetch.ecosystem` | *(first of two positional args)* | In the `[fetch]` table: get the program from a source instead of packing a file: `go` or `github`. Needs `fetch.source`. A file that sets both `binary` and `[fetch]` (after any profile layers over it) fails the pack with exit code 2. See Usage for [`go`](usage.md#fetch-and-pack-a-go-module) and [`github`](usage.md#fetch-and-pack-a-github-release-file). |
| `fetch.source` | *(second positional arg)* | In the `[fetch]` table: the source, `<package>@<version>` for `go`, such as `github.com/owner/repo/cmd/tool@v1.4.2`, or `<owner>/<repo>@<tag>` for `github`. For `go`, a version that is not exact fails the pack with exit code 2. So does the tag `latest` for `github`. Needs `fetch.ecosystem`. |
| `fetch.cgo` | `--cgo` | In the `[fetch]` table: build the Go program with cgo on. Default `false`. Set it only for code you trust. See [More about `fetch.cgo` and `packages`](#more-about-fetchcgo-and-packages) and [Usage](usage.md#build-with-cgo). |
| `fetch.cgo-confine` | `--cgo-confine` | In the `[fetch]` table: confine the cgo build with Landlock. Default `false`. See [Usage](usage.md#build-with-cgo). |
| `fetch.asset` | `--asset` | For `github`: the release file's name. Required. |
| `fetch.asset-member` | `--asset-member` | For `github`: the program's path in the archive. |
| `fetch.sha256` | `--sha256` | For `github`: the file's SHA-256, 64 hex digits, with or without `sha256:` in front. Required. |
| `entrypoint` | `--entrypoint` | Image `ENTRYPOINT` (defaults to the packed binary's real path, after symlinks). In 3.0, the default for a link that `pack` warns about becomes the path you name (see [Deprecations](deprecations.md#linked-name-entrypoint)). The binary keeps its real host path in the image (a program from a source sits at `/usr/local/bin/<name>`), so an entrypoint that runs it must name that path. |
| `cmd` | `--cmd` | Default arguments appended to the entrypoint (list, and `--cmd` is repeatable). |
| `env` | `--env` | Image environment entries, each `KEY=VALUE` (list). An entry with no `=` fails the pack with exit code 2. Write `KEY=` for an empty value. The image always sets `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`. An `env` entry for `PATH` replaces it. |
| `workdir` | `--workdir` | Image `WORKDIR`. |
| `user` | `--user` | Image user `UID[:GID]`. Defaults to a non-root UID. A root user prints a warning. See [More about `user`, `add-file`, `locale`, `nss` and `deny`](#more-about-user-add-file-locale-nss-and-deny). |
| `label` | `--label` | OCI image label `KEY=VALUE` (list, and `--label` is repeatable). An entry with no `=` fails the pack with exit code 2. Write `KEY=` for an empty value. A program from a source also gets `org.opencontainers.image.source` and `org.opencontainers.image.version` labels unless you set them. |
| `healthcheck` | `--healthcheck` | Container `HEALTHCHECK` in exec form (list, and repeatable). It runs inside the scratch image, so it must name an executable present there, typically the packed binary. Interval, timeout and retries use Docker's defaults, and you cannot change them. A runtime that reads only the OCI image config ignores the healthcheck. |
| `strip` | `--strip` | Strip symbols from the binary and libraries. A non-ELF `--include` file ships unchanged. |
| `upx` | `--upx` | Compress the packed binary with UPX (it self-decompresses at runtime). Cannot go with `scan-fail-on` for a Go program. With `sbom` or `scan` it is deprecated, except the refused Go gate pair, and 3.0 refuses it (see [Compress with UPX](usage.md#compress-with-upx)). |
| `smoke` | `--smoke` | Run the built image once. If the binary cannot start, the pack fails. Needs the default load sink. The sink is where `pack` delivers the image. With `push`, `--oci-archive` or `--no-build`, it fails with exit code 2. |
| `sbom` | `--sbom` | Write an SBOM of the packed rootfs (requires `syft`). |
| `sbom-file` | `--sbom-file` | SBOM output path (default: `sbom.json`). Without `sbom` it is ignored, and the report warns. |
| `sbom-format` | `--sbom-format` | SBOM format: `cyclonedx-json` (default) or `spdx-json`. Without `sbom` it is ignored, and the report warns. |
| `scan` | `--scan` | Vulnerability-scan the packed rootfs with grype. It scans the files even when `--sbom` is set, so it drops Go vulnerabilities in functions the program does not link. |
| `scan-fail-on` | `--scan-fail-on` | Fail the pack on a grype finding at or above this severity: `negligible`/`low`/`medium`/`high`/`critical` (implies `--scan`). `negligible` blocks everything, including findings grype cannot rank. Stricter levels ignore unrankable findings. |
| `ca-certs` | `--ca-certs` | Add the TLS CA bundle (`/etc/ssl/certs/ca-certificates.crt`). [Usage](usage.md#add-ca-certificates-or-the-time-zone) lists the paths it is read from, and the paths that link to it. |
| `tz` | `--tz` | Add the resolved local timezone (`/etc/localtime`). |
| `tmp` | `--tmp` | Add an empty `/tmp` directory, mode `1777` and owned by uid 0, so the non-root user can write there. A `--no-build` rootfs keeps the mode, owned by the user who packed it. |
| `init` | `--init` | Add a minimal init (`tini`) as pid 1 wrapping the entrypoint. A static `tini-static` is preferred. A dynamic `tini` still packs, with a warning. If the image does not hold its loader and libraries, that tini does not start. See [Usage](usage.md#add-an-init). |
| `add-file` | `--add-file` | Copy a host file into the image (list). Each entry is `SRC:DST`, or a bare absolute `SRC` to keep the host path. Do not add a secret this way. See [More about `user`, `add-file`, `locale`, `nss` and `deny`](#more-about-user-add-file-locale-nss-and-deny). |
| `add-binary` | `--add-binary` | Copy a host ELF into the image with the shared libraries it needs (list, same `SRC:DST` or `SRC` form as `add-file`). A program's libraries are resolved by its own loader's rules (glibc's or musl's). An added shared library's libraries follow the rules of the packed binary's libc. They are staged once. These fail the pack: an ELF for another architecture, a program for another loader, and a program or library that uses the other libc. So does a file that uses `$ORIGIN` with a `DST` outside its real directory. With `sysroot`, [Usage](usage.md#add-a-program-with-its-libraries) names the `DST` to use. |
| `locale` | `--locale` | Stage a compiled glibc locale under `/usr/lib/locale` (list). Name it as glibc does, such as `en_US.UTF-8`. glibc only. See [More about `user`, `add-file`, `locale`, `nss` and `deny`](#more-about-user-add-file-locale-nss-and-deny). |
| `symlinks` | `--symlinks` | What a symlink you name becomes in the image: `copy-all` (default), `preserve`, `copy-unsafe`, or `skip-unsafe`. Covers the packed binary path and each `add-file` source. See [Usage](usage.md) for the mode table. |
| `include` | `--include` | Force-stage extra libraries by soname or path, for example `dlopen`'d plugins (list). A relative path starts at the directory of the binary's real file (`/usr/local/bin` for a program from a source, but `pack go` [first looks](deprecations.md#go-relative-include) in the temporary directory of the build). |
| `sysroot` | `--sysroot` | Read the libraries, the loader and the NSS modules under this directory instead of `/`, for example a pinned glibc root, or an arm64 root to pack an arm64 binary on an amd64 host (or the other way round). A file under it sits in the image at its path without the prefix, but until 3.0 an `add-file` or `add-binary` entry with no `DST` [keeps it](deprecations.md#sysroot-source-no-dst). Must be a directory, or the pack fails with exit code `2`. Not with `fetch.cgo` or `--cgo` (exit code `2`). See [Usage](usage.md#pack-against-a-sysroot). |
| `nss` | `--nss` | Name-service (NSS) modules to stage for glibc name lookups: `files`, `dns`, or `none` (list). Default: `files` and `dns`. Fewer modules trim CVE surface. See [More about `user`, `add-file`, `locale`, `nss` and `deny`](#more-about-user-add-file-locale-nss-and-deny). |
| `packages` | `--packages` | Where to record the distribution packages that own the bundled files: `report`, `sbom`, `image`, or `none` (list). Default: `report,sbom` (`report` before 2.0, see [Deprecations](deprecations.md#removed-in-200)). See [More about `fetch.cgo` and `packages`](#more-about-fetchcgo-and-packages). |
| `deny` | `--deny` | If this library ships, the pack fails (list). This is a CI policy gate. See [More about `user`, `add-file`, `locale`, `nss` and `deny`](#more-about-user-add-file-locale-nss-and-deny). |
| `require` | `--require` | If this library does not ship, the pack fails (list). Same scope as `deny`. |
| `sign` | `--sign` | cosign-sign the pushed image (keyless, by digest). Requires a push target. |
| `push-untagged` | `--push-untagged` | Push the image by its digest only, creating or moving no image tag (`sign` still adds cosign's `sha256-<hex>` signature tags). The push reference then names just the repository. Needs a push target, like `sign`. See [Usage](usage.md#push-without-a-tag). |
| `push` | `--push` | Push the image straight to this registry reference, daemonless. A sink on the command line (`--push`, `--oci-archive` or `--no-build`) replaces this key. If the file also sets `sign`, `--oci-archive` or `--no-build` leaves it no push target, and the pack fails with exit code 2. |
| `max-size` | `--max-size` | If the packed image exceeds this size, the pack fails. The packed image is the fully-staged rootfs: payload + NSS includes + runtime extras + added files + locales + the `--packages image` records. Write the size as `12MB`, `512KiB`, or a bare byte count (K/M/G are ×1000, Ki/Mi/Gi are ×1024). The number can have a decimal part, such as `1.5MB`, and `B` is also a unit. The unit ignores case. A bad size or an unknown unit fails the pack with exit code 2. |
| `runtime` | `--runtime` | Container engine for the default load sink and the `--smoke` run: `docker` (default), `podman`, or `nerdctl`. The daemonless sinks (`--oci-archive`, `--push`) never invoke a runtime, so this is ignored there. |
| `hooks.pre-pack` | *(none; `--no-hooks` skips the hooks)* | In the `[hooks]` table: commands to run in order before the pack reads the binary (a list of lists). Each command is a list that starts with the program, run with no shell. An empty command, as in `pre-pack = [[]]`, fails the pack with exit code 2, even with the hooks off. A command to run, with a program from a source or `--watch`, fails the pack with exit code 2 in this release. See [Hooks](#hooks). |
| `hooks.post-pack` | *(none; `--no-hooks` skips the hooks)* | In the `[hooks]` table: commands to run in order after the image is delivered, when the pack succeeded. Same form as `hooks.pre-pack`. See [Hooks](#hooks). |
| `hooks.timeout-secs` | *(none)* | In the `[hooks]` table: the time limit for each hook command, in seconds. Default `600`. `0` fails the pack with exit code 2, even with the hooks off. |
| `hooks.enabled` | *(none; `--no-hooks` skips the hooks)* | In the `[hooks]` table: `false` turns the hooks off. A profile sets it to turn off the base's hooks. |

A key that is not in this table, a value of the wrong type, or a `[fetch]` table without both
`ecosystem` and `source` fails the pack with exit code 1. A `[fetch]` key that is set for the other
ecosystem, such as `cgo = true` with `github`, fails it with exit code 2.
A relative path in the file is read from the directory where you run scratchsmith, not from the
directory of the file. The exception is `include`: a relative path there starts at the directory of
the binary's real file. For a program from a source, whether `[fetch]` or the command line names it,
that is `/usr/local/bin`, but `pack go` [first looks](deprecations.md#go-relative-include) in the
temporary directory of the build.

A config file with every top-level key, and how to run it (`[fetch]` and `[hooks]` follow below):

```toml
# scratchsmith.toml — loaded with `scratchsmith pack --config scratchsmith.toml`.
binary = "/opt/app/bin/app"
entrypoint = "/opt/app/bin/app"   # the default; the binary keeps its host path in the image
cmd = ["--serve"]
env = ["LANG=C.UTF-8"]
workdir = "/data"
user = "65532:65532"
label = ["role=api"]
healthcheck = ["/opt/app/bin/app", "--health"]
strip = true
# upx = true                   # not with scan-fail-on for a Go program; with sbom or scan, deprecated
# smoke = true                 # needs the default load sink, so it cannot go with `push`
sbom = true
sbom-file = "sbom.json"
sbom-format = "cyclonedx-json"
scan = true
scan-fail-on = "high"
ca-certs = true
tz = true
tmp = true
init = true
add-file = ["./app.conf:/etc/app/app.conf", "/etc/motd"]
add-binary = ["/usr/bin/bash:/bin/bash"]
locale = ["en_US.UTF-8"]
symlinks = "copy-all"
include = ["libnss_myhostname.so.2"]
# sysroot = "/srv/glibc-2.39"   # read the libraries under this root instead of /
nss = ["files", "dns"]
packages = ["report", "sbom"]
deny = ["libssl.so.3"]
require = ["libseccomp.so.2"]
sign = true
push = "ghcr.io/you/app:latest"
# push-untagged = true        # needs a `push` reference with no tag, so not this one
max-size = "50MB"
runtime = "docker"
```

```sh
scratchsmith pack --config scratchsmith.toml                 # binary + all keys come from the file
scratchsmith pack --config scratchsmith.toml --push ghcr.io/you/app:dev ./other   # CLI overrides binary + push
```

To build a Go program from its module instead of packing a file, set the `[fetch]` table in
place of `binary`. A path or a source on the command line replaces whichever of the two
the file sets:

```toml
# scratchsmith.toml — loaded with `scratchsmith pack --config scratchsmith.toml`.
sbom = true
push = "ghcr.io/you/tool:1.4.2"

[fetch]
ecosystem = "go"
source = "github.com/owner/repo/cmd/tool@v1.4.2"
# cgo = true                    # build with cgo on: a dynamic program on the host's libc
# cgo-confine = true            # confine that build (Linux 6.7 or later)
```

The delivery sinks `--oci-archive <file>` and `--no-build` / `--output <dir>`, the display-only
`--format` and `--verbose`, `--watch` and `--no-hooks` stay command-line-only. They are not
config keys.

## More about `user`, `add-file`, `locale`, `nss` and `deny`

`user`:

- A root user is `root`, uid `0` in any spelling such as `00`, or an empty uid, which the runtime
  runs as root.
- An empty uid, or one of only whitespace such as `" "`, is deprecated, and 3.0 refuses it.
  Docker does not start an image with a uid of only whitespace.
- Write a uid such as `65532`, or leave `user` out.

`add-file`:

- With the default `symlinks = "copy-all"` the entry takes regular files only. A missing source,
  a directory, or a `DST` already in the image then fails the pack.
- Another `symlinks` mode changes that for a source that is itself a symlink.
- In an image the file lands owned by uid 0 at mode `0644`, or `0755` for an executable source.
  The layer writer canonicalizes modes, so do not add a secret this way.

`locale`:

- The data comes from a matching directory under `/usr/lib/locale`, first under `sysroot` when
  it is set, then on the host. When there is none, `localedef` compiles the locale from
  `/usr/share/i18n`. The host `locale-archive` is never copied.
- To select the locale, set `LANG`, `LC_ALL`, or a per-category `LC_*` entry with `--env`. If
  nothing selects a staged locale, the pack warns. If a selector names a locale the pack did not
  stage, the pack warns as well.
- glibc only: set for a musl binary, it fails the pack with exit `2`.

`nss`:

- A mode without `files` also drops `/etc/passwd` and `/etc/group`, which glibc reads through
  the `files` module.
- glibc only: set for a musl binary, it fails the pack with exit `2`.
- The module file sits beside glibc's `libc.so.6`. If it is not a shared object of libc's ELF
  class and machine, the pack fails with exit `1`. An example is a link to a host file. Leave
  that module out of the list.

`deny` (and `require`, which has the same scope):

- Resolved libraries, the loader, NSS modules and `add-binary` libraries are all in scope.
- A library matches by any name it has in the image: a soname it was asked for, the last part of
  a soname that is a path, its own `DT_SONAME` (the name that the library records for itself),
  and its file name.
- Read library sonames from `scratchsmith graph`. It does not list the NSS modules or the
  libraries of an `add-binary` program, so read those from the pack report.

## More about `fetch.cgo` and `packages`

`fetch.cgo` builds a dynamic program linked against this host's libc (glibc on a glibc host),
and the pack adds its libraries. It needs a C compiler. Unless `cgo-confine` is set, the module's
C code can copy any file you can read into the image. So set the key only for code you trust (see
[Usage](usage.md#build-with-cgo)).

A source on the command line replaces the whole `[fetch]` table. So pass `--cgo`, and
`--cgo-confine` if you use it. With only `--cgo`, the build is not confined, and the pack warns if
the table sets `cgo-confine`.

`packages` works as follows:

- With the text report and no value set, scratchsmith drops `report`.
- `sbom` shows the packages to `--sbom` and `--scan`. If neither is on, `sbom` does nothing. A
  `sbom` you set then warns, and the default stays quiet.
- `image` adds package records and `/etc/os-release` to the image.
- The lookup needs a dpkg or rpm database on the host, or under `sysroot` when it is set. It reads
  the database with this host's `dpkg-query` or `rpm`.
- Under `sysroot`, a database that links out of the root, or a database directory that cannot be
  listed, is refused (see [Usage](usage.md#pack-against-a-sysroot)).
- Without a database, an `image` you set fails the pack. If `--sbom` or `--scan` is on, a `sbom`
  you set fails the pack too. The default stays quiet there.

## Profiles

Group keys under `[profile.<name>]` and pick one with `--profile <name>` (which requires
`--config`). A profile **layers over the base config**, so shared keys live at the top level and
per-environment overrides go in the profile:

```toml
binary = "./dist/app"
strip = true

[profile.ci]                    # scratchsmith pack --config scratchsmith.toml --profile ci
sbom = true
sign = true
push = "ghcr.io/you/app:latest"
```

If `--profile` names a profile that the file does not define, `pack` exits `2`. The error lists
the profiles that the file defines.

Values layer in this order, **last wins**: base config → the selected `[profile.<name>]` → any
command-line flag. Each kind of value layers in its own way:

- Booleans: they OR together, so a profile or a flag can switch something **on** but not off. To
  switch it off, remove the key from the file.
- Scalars: the more specific layer replaces the value.
- Lists: a non-empty list replaces the one beneath it.
- `[fetch]`: a `[profile.<name>.fetch]` table replaces the base `[fetch]` table whole, so give
  it every key it needs. A profile table with no `cgo` builds with cgo off. One with `cgo = true`
  but no `cgo-confine` builds unconfined, even if the base sets the key. No flag turns off a
  `cgo = true`, but a path or a source on the command line replaces the whole table.
- `binary` and `[fetch]`: a profile cannot swap one for the other. The two together fail the
  pack with exit code 2, even with a path on the command line. So keep the one a profile swaps
  in out of the base.

A `[profile.<name>.hooks]` table layers key by key. A non-empty `pre-pack` or `post-pack`
replaces the base's list, and an empty `[]` keeps it, so a profile cannot drop one stage
alone. `timeout-secs` and `enabled` take the profile's value, unlike a top-level boolean, so
`enabled = false` in a profile turns off both of the base's stages, and `enabled = true` turns
them back on. `--no-hooks` turns them off for one pack.

Profiles do not nest. A table such as `[profile.a.profile.b]` fails the pack with exit code 1,
and the error names each nested table by its full path. Move each one to a top-level
`[profile.<name>]` table. See [Deprecations](deprecations.md#removed-in-200).

## Hooks

The `[hooks]` table runs your own commands around a pack: a build step before it, or a notice
after it. Each command is a list that starts with the program, and it runs with no shell:

```toml
binary = "./app"

[hooks]
pre-pack = [["go", "build", "-o", "app", "."]]
post-pack = [["./scripts/notify.sh", "--channel", "builds"]]
timeout-secs = 900
```

A relative program path, such as `./scripts/notify.sh`, is read from the directory where you run
scratchsmith, not from the directory of the file. A bare name, such as `go`, is looked up in
`PATH`. In GitHub Actions, a workflow command such as `::group::` in a hook's output (standard
output or standard error) does nothing. A line that starts with `::add-mask::`, in lowercase and
after any leading whitespace, still masks its value, and file commands such as `$GITHUB_OUTPUT`
still work (see [Usage](usage.md#in-ci)). A config file with hooks makes this host run its
commands, so pass `--config` only for a file you trust. In this release, hooks cannot run with
a program from a source or `--watch`. If `[hooks]` lists a command, those packs exit with code 2.
For those packs, pass `--no-hooks` or set `enabled = false`.
[Usage](usage.md#run-your-own-steps-before-and-after-a-pack) says when each hook runs, what it
is given, and what a failure does.
