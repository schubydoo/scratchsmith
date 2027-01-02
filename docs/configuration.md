# Configuration

Instead of a long command line, put the defaults for `pack` in a `scratchsmith.toml` and load it
with `--config`. Most keys below map to a `pack` flag or positional argument (the `[hooks]` keys
have none), and **a command-line value overrides the file**. An unknown key fails the pack with exit code 1,
and the error lists the valid keys. For a small file to start from, see [Pack a service](#pack-a-service).

A key with a dot is in a table of its own, so `fetch.source` is `source` in the `[fetch]` table. A
`true` or `false` key defaults to `false`, except `hooks.enabled`.

<a id="more-about-user-add-file-locale-nss-and-deny"></a>
<a id="more-about-fetchcgo-and-packages"></a>

| `scratchsmith.toml` key | CLI flag | What it does |
|---|---|---|
| `binary` | *(positional arg)* | The ELF binary to pack. |
| `fetch.ecosystem` | *(first of two positional args)* | Where to get the program instead of packing a file: [`go`](pack-go.md#fetch-and-pack-a-go-module) or [`github`](pack-go.md#fetch-and-pack-a-github-release-file). Needs `fetch.source`, and does not go with `binary`. See [The `[fetch]` table](#the-fetch-table). |
| `fetch.source` | *(second positional arg)* | The exact source: [`<package>@<version>`](pack-go.md#fetch-and-pack-a-go-module) for `go`, or [`<owner>/<repo>@<tag>`](pack-go.md#fetch-and-pack-a-github-release-file) for `github`. Needs `fetch.ecosystem`. For `go`, name only a module you trust, with cgo on or off. |
| `fetch.platform` | `--platform` | For `go`, from 2.11: build for `linux/amd64` or `linux/arm64`. Default: the platform of the host. Another platform than the host's does not go with `fetch.cgo`. See [Go and GitHub sources](pack-go.md#build-for-another-platform). |
| `fetch.cgo` | `--cgo` | For `go`: build the program with cgo on. Set it only for code you trust. See [Go and GitHub sources](pack-go.md#build-with-cgo). |
| `fetch.cgo-confine` | `--cgo-confine` | For `go`: confine the build with Landlock. Up to 2.10, this needs `fetch.cgo`. See [Go and GitHub sources](pack-go.md#confine-the-build). |
| `fetch.cgo-confine-read` | `--cgo-confine-read` | For `go`: folders that the confined build can read too (list). See [Go and GitHub sources](pack-go.md#a-compiler-outside-the-system-folders). |
| `fetch.asset` | `--asset` | For `github`: the release file's exact name. Required. See [Go and GitHub sources](pack-go.md#fetch-and-pack-a-github-release-file). |
| `fetch.asset-member` | `--asset-member` | For `github`: the program's path in the archive. See [Go and GitHub sources](pack-go.md#fetch-and-pack-a-github-release-file). |
| `fetch.sha256` | `--sha256` | For `github`: the file's SHA-256, 64 hex digits, with or without `sha256:` in front. Required. See [Go and GitHub sources](pack-go.md#fetch-and-pack-a-github-release-file). |
| `fetch.asset-certificate-identity` | `--asset-certificate-identity` | For `github`: the exact identity that must have signed the file. Needs `cosign`, and `fetch.asset-bundle` with `fetch.asset-certificate-oidc-issuer`, or `fetch.asset-attestation`. See [Check who signed the file](pack-go.md#check-who-signed-the-file). |
| `fetch.asset-certificate-identity-regexp` | `--asset-certificate-identity-regexp` | For `github`: a pattern for that identity instead, which starts with `^`. |
| `fetch.asset-certificate-oidc-issuer` | `--asset-certificate-oidc-issuer` | For `github`: the issuer that the signer's certificate must name. Default with `fetch.asset-attestation`: that of GitHub Actions. |
| `fetch.asset-certificate-github-workflow-repository` | `--asset-certificate-github-workflow-repository` | For `github`, with `fetch.asset-bundle`: the GitHub repository that the signature must come from, as `OWNER/REPO`. See [The repository of a signature](pack-go.md#the-repository-of-a-signature). |
| `fetch.asset-bundle` | `--asset-bundle` | For `github`: the exact name of the release file that holds the signature. |
| `fetch.asset-attestation` | `--asset-attestation` | For `github`: check GitHub's attestation of the file in place of `fetch.asset-bundle`. The repository must be public when the file is built. See [Check GitHub's attestation of the file](pack-go.md#check-githubs-attestation-of-the-file). |
| `entrypoint` | `--entrypoint` | Image `ENTRYPOINT`. Default: the packed binary's real path, after symlinks. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `cmd` | `--cmd` | Default arguments appended to the entrypoint (list, and `--cmd` is repeatable). Words after the image name in `docker run` replace this list. |
| `env` | `--env` | Image environment entries, each `KEY=VALUE` (list). See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `workdir` | `--workdir` | Image `WORKDIR`, as an absolute path. A relative one is [deprecated](deprecations.md#relative-workdir). |
| `user` | `--user` | Image user `UID[:GID]`. Default: the non-root `65532:65532`. With `1000` alone, the group is `0` (root). A root user prints a warning. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `label` | `--label` | OCI image label `KEY=VALUE` (list, and `--label` is repeatable). A program from a source also gets [two labels](pack-go.md#fetch-and-pack-a-go-module) that name it. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `healthcheck` | `--healthcheck` | Container `HEALTHCHECK` in exec form (list, and repeatable). It must name an executable in the image, typically the packed binary. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `strip` | `--strip` | Strip symbols from the binary and libraries. A file from `add-binary` keeps its symbols, unless `pack` also stages it at the same path as a library of the image. A non-ELF `--include` file ships unchanged. |
| `upx` | `--upx` | Compress the packed binary with UPX (it self-decompresses at runtime). With `scan-fail-on`, `sbom` or `scan`, it is [refused or deprecated](configure-image.md#compress-with-upx). |
| `smoke` | `--smoke` | Run the built image once, and fail the pack if the binary cannot start. Not with `push`, `--oci-archive` or `--no-build`. See [Check the image](check-image.md#smoke-run-the-image). |
| `sbom` | `--sbom` | Write an SBOM of the packed rootfs (requires `syft`). |
| `sbom-file` | `--sbom-file` | SBOM output path (default: `sbom.json`). Without `sbom` it is ignored, and the report warns. |
| `sbom-format` | `--sbom-format` | SBOM format: `cyclonedx-json` (default) or `spdx-json`. Without `sbom` it is ignored, and the report warns. |
| `scan` | `--scan` | Vulnerability-scan the packed rootfs with grype. See [Check the image](check-image.md#scan-for-vulnerabilities). |
| `scan-fail-on` | `--scan-fail-on` | Fail the pack on a grype finding at or above this severity: `negligible`, `low`, `medium`, `high` or `critical`. Implies `scan`. See [Check the image](check-image.md#scan-for-vulnerabilities). |
| `ca-certs` | `--ca-certs` | Add the TLS CA bundle (`/etc/ssl/certs/ca-certificates.crt`). See [Configure the image](configure-image.md#add-ca-certificates-or-the-time-zone). |
| `tz` | `--tz` | Add the resolved local timezone (`/etc/localtime`). See [Configure the image](configure-image.md#add-ca-certificates-or-the-time-zone). |
| `tmp` | `--tmp` | Add an empty `/tmp`, mode `1777`, so the non-root user can write there. See [Configure the image](configure-image.md#add-a-writable-tmp). |
| `init` | `--init` | Add a minimal init (`tini`) as pid 1 wrapping the entrypoint. See [Configure the image](configure-image.md#add-an-init). |
| `add-file` | `--add-file` | Copy a host file into the image (list): `SRC:DST`, or a bare absolute `SRC` to keep the host path. Do not add a secret this way. See [Configure the image](configure-image.md#add-a-host-file). |
| `add-binary` | `--add-binary` | Copy a host ELF into the image with the shared libraries it needs (list, same form as `add-file`). See [Configure the image](configure-image.md#add-a-program-with-its-libraries). |
| `locale` | `--locale` | Stage a compiled glibc locale under `/usr/lib/locale` (list), such as `en_US.UTF-8`. glibc only. See [Configure the image](configure-image.md#stage-a-locale). |
| `symlinks` | `--symlinks` | What a symlink you name becomes in the image: `copy-all` (default), `preserve`, `copy-unsafe`, or `skip-unsafe`. See [Configure the image](configure-image.md#keep-a-symlink-as-a-symlink). |
| `include` | `--include` | Force-stage extra libraries by soname or path, for example `dlopen`'d plugins (list). See [Configure the image](configure-image.md#add-a-library-loaded-with-dlopen). |
| `sysroot` | `--sysroot` | Read the libraries, the loader and the NSS modules under this directory instead of `/`. Not with [`fetch.cgo`](pack-go.md#build-with-cgo). See [Platforms](platforms.md#pack-against-a-sysroot). |
| `sysroot-image` | `--sysroot-image` | Read them from the root of this image instead, named with its digest. Not with `sysroot` or [`fetch.cgo`](pack-go.md#build-with-cgo). See [Platforms](platforms.md#a-root-from-a-distro-image). |
| `nss` | `--nss` | Name-service (NSS) modules to stage for glibc name lookups (list): `files`, `dns`, or `none`. Default: `files` and `dns`. glibc only. See [Configure the image](configure-image.md#trim-the-nss-modules). |
| `packages` | `--packages` | Where to record the distribution packages that own the bundled files (list): `report`, `sbom`, `image`, or `none`. Default: `report,sbom`. See [Check the image](check-image.md#name-the-packages-behind-the-bundled-files). |
| `packages-confine` | `--packages-confine` | With `sysroot` or `sysroot-image`, let the tools that read the root's package database write only in their private copy of it: `off` (default), `auto`, or `on`. See [Platforms](platforms.md#limit-where-the-package-tools-can-write). |
| `deny` | `--deny` | If this library ships, the pack fails (list). See [Check the image](check-image.md#gate-on-libraries). |
| `require` | `--require` | If this library does not ship, the pack fails (list). See [Check the image](check-image.md#gate-on-libraries). |
| `sign` | `--sign` | cosign-sign the pushed image (keyless, by digest). Needs a push target. See [Usage](usage.md#sign-the-pushed-image). |
| `provenance` | `--provenance` | Attach a signed record of the module or release file to the pushed image. Needs `sign`, a push target, and `pack go`, `pack github` or `[fetch]`. See [Provenance](provenance.md#attach-a-record). |
| `push-untagged` | `--push-untagged` | Push the image by its digest only, with no image tag. Needs a push target that names just the repository. See [Usage](usage.md#push-without-a-tag). |
| `push-docker-sbom` | `--push-docker-sbom` | Also push the SBOM in the form that Docker Hub and docker scout read. The push is then an index. Needs a push target and `sbom`. See [Usage](usage.md#push-the-sbom-for-docker). |
| `push` | `--push` | Push the image straight to this registry reference, daemonless. A sink on the command line replaces this key. See [Usage](usage.md#push-to-a-registry). |
| `max-size` | `--max-size` | If the packed image exceeds this size, such as `12MB` or `512KiB`, the pack fails. See [Configure the image](configure-image.md#limit-the-size-of-the-image). |
| `runtime` | `--runtime` | Container engine for the default load and the `--smoke` run: `docker` (default), `podman`, or `nerdctl`. The other sinks ignore it. See [Usage](usage.md#load-the-image-into-a-container-engine). |
| `hooks.pre-pack` | *(none; `--no-hooks` skips the hooks)* | Commands to run in order before the pack reads the binary (a list of lists). See [Hooks](#hooks). |
| `hooks.post-pack` | *(none; `--no-hooks` skips the hooks)* | Commands to run in order after the image is delivered, when the pack succeeded. Same form as `hooks.pre-pack`. See [Hooks](#hooks). |
| `hooks.timeout-secs` | *(none)* | The time limit for each hook command, in seconds. Default: `600`. See [Hooks](#hooks). |
| `hooks.enabled` | *(none; `--no-hooks` skips the hooks)* | `false` turns the hooks off, for example in a profile. Default: `true`. See [Hooks](#hooks). |

A key that is not in this table, a value of the wrong type, or a `[fetch]` table without both
`ecosystem` and `source` fails the pack with exit code 1. A `[fetch]` key that is set for the other
ecosystem, such as `cgo = true` with `github`, fails it with exit code 2.
A relative path in the file is read from the directory where you run scratchsmith, not from the
directory of the file. The exception is `include`: a relative path there starts at the directory of
the binary's real file. [The rules for `include`](configure-image.md#include-paths) also
name the directory for a program from `[fetch]`, `pack go` or `pack github`.

There is no key for a port. Publish it with `docker run -p`, as in [Pack a service](#pack-a-service).

A config file with every top-level key, and how to run it (`[fetch]` and `[hooks]` follow below):

```toml
# scratchsmith.toml — loaded with `scratchsmith pack --config scratchsmith.toml`.
binary = "/opt/app/bin/app"
entrypoint = "/opt/app/bin/app"   # the default; the binary keeps its host path in the image
cmd = ["--serve"]
env = ["LANG=en_US.UTF-8"]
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
# sysroot-image = "debian@sha256:<digest>"   # or from the root of this image
nss = ["files", "dns"]
packages = ["report", "sbom"]
# packages-confine = "auto"    # needs a `sysroot` or `sysroot-image`
deny = ["libssl.so.3"]
require = ["libseccomp.so.2"]
sign = true
push = "ghcr.io/you/app:latest"
# push-untagged = true        # needs a `push` reference with no tag, so not this one
push-docker-sbom = true
max-size = "50MB"
runtime = "docker"
```

```sh
scratchsmith pack --config scratchsmith.toml                 # binary + all keys come from the file
scratchsmith pack --config scratchsmith.toml --push ghcr.io/you/app:dev ./other   # CLI overrides binary + push
```

The delivery sinks `--oci-archive <file>` and `--no-build` / `--output <dir>`, the display-only
`--format` and `--verbose`, `--watch` and `--no-hooks` stay command-line-only. They are not
config keys.

## The `[fetch]` table

To build a Go program from its module, or to download a
[GitHub release file](pack-go.md#fetch-and-pack-a-github-release-file), set the `[fetch]` table in
place of `binary`. A file that sets both fails the pack with exit code 2. A path or a source on the
command line replaces whichever of the two the file sets:

```toml
# scratchsmith.toml — loaded with `scratchsmith pack --config scratchsmith.toml`.
sbom = true
push = "ghcr.io/you/tool:1.4.2"

[fetch]
ecosystem = "go"
source = "github.com/owner/repo/cmd/tool@v1.4.2"
# platform = "linux/arm64"      # build for this platform, with cgo off
# cgo = true                    # build with cgo on: a dynamic program on the host's libc
# cgo-confine = true            # confine the build, with or without cgo (Linux 6.7 or later)
# cgo-confine-read = ["/opt/llvm"]  # let it read this folder too
```

A source on the command line replaces the whole `[fetch]` table. If the table sets `cgo` and you
still want it, pass `--cgo`, and `--cgo-confine` to confine the build, with each `--cgo-confine-read`
folder. Without `--cgo-confine`, the build is not confined, and the pack warns if the table sets
`cgo-confine`. With `--cgo-confine` but no `--cgo`, cgo is off, and the pack warns if the table sets `cgo`.
If the table sets `platform`, pass `--platform` too, or the build is for the host, with no warning.

## Pack a service

This file packs a server that listens on port 8080:

```toml
# scratchsmith.toml
binary = "./dist/app"
cmd = ["serve", "--port", "8080"]
user = "65532:65532"              # the default, which is not root
add-file = ["./app.conf:/etc/app.conf"]   # to the path where your program looks for it
ca-certs = true                   # so that the program can check https servers
sbom = true                       # writes sbom.json, needs syft
smoke = true
```

Pack it, and then run the image:

```sh
scratchsmith pack --config scratchsmith.toml
docker run --rm -p 8080:8080 scratchsmith/app:packed
```

- **Config file:** scratchsmith reads the file only if you pass `--config`.
- **Paths:** `./dist/app` and `./app.conf` start at the directory where you run the command.
- **Program path:** in the image, the program keeps its full path on the host, with links followed, such as
  `/home/you/project/dist/app`. That path is the default `entrypoint`. Use it in `healthcheck`
  and in an `entrypoint` of your own.
- **Image name:** the image is `scratchsmith/<binary name>:packed`. No key changes that name. To give the
  image another one, run `docker tag scratchsmith/app:packed you/app:1.0`.
- **Port:** there is no key for a port. Publish it with `-p`, as above. The image needs no `EXPOSE` for
  that. The server must listen on all interfaces (`0.0.0.0`), not only on `127.0.0.1`. Use a port from 1024 up,
  because not every engine lets a non-root user listen on a lower one. For port 80 of the host, use
  `-p 80:8080`.
- **Stop:** if Ctrl-C does not stop the server, it does not handle that signal as process 1. Run it with
  `docker run --init`, or set `init = true` to put [an init](configure-image.md#add-an-init) in the image.
- **Added file:** in the image, it belongs to root and has mode `0644`, or `0755` if the source is
  executable. So your program can read it but not write it. Do not add a secret this way.
- **SBOM:** it lists a Go program with its modules, unless you use `upx`, but usually not your own C or Rust
  program. See [Write an SBOM](check-image.md#write-an-sbom).
- **Smoke run:** `smoke` runs the image once with the arguments in `cmd`. A server that still runs after
  15 seconds passes, so the pack takes that much longer. A server that starts and then stops with its own
  error, such as a bad config file, [usually passes too](check-image.md#smoke-run-the-image). So also run
  the image yourself, as above.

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
  it every key it needs. A profile table with no `cgo` builds with cgo off, and one
  with no `cgo-confine` builds unconfined, even if the base sets the key. No flag turns off a
  `cgo = true`, but a path or a source on the command line replaces the whole table.
- `binary` and `[fetch]`: a profile cannot swap one for the other. The two together fail the
  pack with exit code 2, even with a path on the command line. So if a profile sets one of them, do not
  set the other one in the base config.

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
`PATH`. A config file with hooks makes this host run its commands, so pass `--config` only for a file
you trust.

With a program from a source (`pack go`, `pack github` or `[fetch]`), only `post-pack` hooks can run, and
a `pre-pack` command exits `2`. With `--watch`, no hook can run.
[CI and automation](ci.md#run-your-own-steps-before-and-after-a-pack) says when each hook runs, what it
is given, what a failure does, which workflow commands in its output do nothing in GitHub Actions, and
how to turn the hooks off.
