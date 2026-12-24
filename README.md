<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/schubydoo/scratchsmith/main/docs/assets/logo-full-white.svg">
    <img alt="Scratchsmith" src="https://raw.githubusercontent.com/schubydoo/scratchsmith/main/docs/assets/logo-full-black.svg" width="440">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/schubydoo/scratchsmith/actions/workflows/ci.yml"><img src="https://github.com/schubydoo/scratchsmith/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/schubydoo/scratchsmith"><img src="https://codecov.io/gh/schubydoo/scratchsmith/branch/main/graph/badge.svg" alt="codecov"></a>
  <a href="https://schubydoo.github.io/scratchsmith/"><img src="https://img.shields.io/badge/docs-schubydoo.github.io-4051b5?logo=materialformkdocs&logoColor=white" alt="Documentation"></a>
  <a href="https://www.bestpractices.dev/projects/14238"><img src="https://www.bestpractices.dev/projects/14238/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/schubydoo/scratchsmith"><img src="https://api.scorecard.dev/projects/github.com/schubydoo/scratchsmith/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
  <a href="https://blog.rust-lang.org/2026/05/28/Rust-1.96.0/"><img src="https://img.shields.io/badge/MSRV-1.96-blue" alt="MSRV 1.96"></a>
</p>

Scratchsmith packs a prebuilt dynamic Linux binary and its shared libraries into a minimal, non-root `FROM scratch` OCI image, with no Dockerfile.
It can also write an SBOM, scan the image for known vulnerabilities, and sign a pushed image.

## Install

Linux only (amd64 or arm64). On macOS or Windows, use a Linux container or WSL2.

```sh
curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/main/install.sh | bash
```

The script downloads the binary and checks its checksum. With cosign installed, it also checks the signature of the checksums. It installs to `~/.local/bin`, or to `/usr/local/bin` as root. If that directory is not on your `PATH`, the script warns you.

Other methods: [Homebrew and cargo](#installation-options), or [release binaries and the container image](docs/installation.md).

## Quick start

You need a running Docker engine. Pack a program that your host already has, then run the image:

```sh
scratchsmith pack /usr/bin/id
docker run --rm scratchsmith/id:packed
```

`pack` loads the image `scratchsmith/id:packed` into Docker. The container prints a line that starts with `uid=65532(nonroot)`, the non-root user of the image. To pack your own program, give its path. Without Docker, read [Pack without a daemon](#pack-without-a-daemon).

[Website](https://schubydoo.github.io/scratchsmith/) · [Usage](docs/usage.md) · [GitHub Action](docs/github-action.md) · [Configuration](docs/configuration.md) · [Changelog](CHANGELOG.md)

<p align="center">
  <img src="docs/demo/scratchsmith.svg" alt="Scratchsmith packing /usr/bin/id into a FROM scratch image, then running it as the non-root user 65532" width="720">
</p>

## Why Scratchsmith

Scratchsmith builds the image itself and needs a container engine only to load it. If you can rebuild your program as a static binary (`CGO_ENABLED=0`, musl), do that. A static binary needs no loader and no shared libraries. Scratchsmith is for the binaries that static linking cannot help:

- Closed-source or vendor binaries that you cannot recompile.
- glibc binaries that use NSS, `dlopen` or locales. Static glibc breaks these quietly, often only in production.
- Go programs built with cgo, which link the host's libc (glibc on most hosts) for the libc's DNS resolver, user lookups or other C code. `pack go --cgo` builds one from its module and packs it with its libraries.

It packs a static binary too. The resolver detects it and stages no loader and no libraries. `pack go` builds a static Go program and packs it the same way.

You get a non-root image without a hand-written multi-stage build. Add `--sbom` for an SBOM (this needs syft). Run `lint` for a hardening report. [Comparison & limitations](docs/comparison.md) names what it does not do.

## How it works

- Resolve: Scratchsmith finds the binary's shared libraries by the loader's own rules (RPATH/RUNPATH/`$ORIGIN`, the interpreter, versioned soname symlinks). It supports a dynamic glibc ELF, and a musl/Alpine one on x86_64.
- Stage: it copies the loader and the libraries, and recreates the soname symlinks. It adds minimal `passwd` and `group` files. For glibc, it also stages the NSS modules and a working `nsswitch.conf`.
- Assemble: it builds a non-root image with reproducible layers.

`pack go` adds a fetch step in front: it builds a Go package at an exact version with your Go toolchain, cgo off, then packs the result. `pack github` downloads a file of a GitHub release, checks it against the SHA-256 you give, and packs the program in it. [Architecture](docs/architecture.md) has the details.

## Usage

The image is `scratchsmith/<name>:packed`, where `<name>` is the file name in lowercase. [Usage](docs/usage.md#quick-start) has the full naming rule.

### Build and pack a Go program

Name the package and an exact version. You need `go` on your PATH.

```sh
scratchsmith pack go golang.org/x/example/hello@v0.0.0-20250915201037-7f05d217867b
docker run --rm scratchsmith/hello:packed           # the program sits at /usr/local/bin/hello
```

### Pack without a daemon

Stage a rootfs, write an OCI archive, or push straight to a registry:

```sh
scratchsmith pack --no-build --output ./rootfs ./app      # a plain rootfs, no daemon
scratchsmith pack --oci-archive ./app.oci.tar ./app       # an OCI archive (skopeo/buildah-ready)
scratchsmith pack --push ghcr.io/you/app:latest ./app     # straight to a registry
```

For more recipes, including the SBOM, scan and size gates, image metadata, and signing, read [Usage](docs/usage.md). To pack in CI, read [GitHub Action](docs/github-action.md). To run `pack` inside a container, see the [`:toolbox` section of CI and automation](docs/ci.md#run-pack-in-a-container-the-toolbox-image).

## What works today

Scratchsmith resolves, stages, packs, scans, signs and verifies. Open the table for each capability and its flag.

<details>
<summary>Every capability, with the flag that turns it on</summary>

<!-- --8<-- [start:capabilities] -->

| Capability | State |
|---|---|
| Pack a dynamic glibc ELF, or an x86_64 musl one (see below) → runnable `FROM scratch` image | ✅ (loaded via `docker`/`podman`/`nerdctl`) |
| Loader-faithful dependency resolution, glibc's `ld.so` or musl's (RPATH/RUNPATH/`$ORIGIN`, interpreter, sonames) | ✅ |
| glibc **NSS** support staged, so name-service lookups like `getent hosts` work. Trim the modules with `--nss` | ✅ |
| **Non-root** by default (UID 65532), reproducible layers | ✅ |
| **SBOM** generation: `--sbom` (CycloneDX or SPDX, via syft) | ✅ |
| **Vulnerability scan**: `--scan` (grype), gate with `--scan-fail-on <severity>` | ✅ |
| **ELF hardening lint**: `lint` (PIE/RELRO/NX/canary/FORTIFY), gate with `--fail-on` | ✅ |
| **Library policy gate**: `pack --deny`/`--require <soname>` (a forbidden or missing library fails the pack, by any name it ships under) | ✅ |
| `dlopen` gap **detection** + `--include` escape hatch | ✅ |
| **Dependency graph**: `graph` (the resolved dependency tree, ASCII or `--format json`) | ✅ |
| Symbol strip (`--strip`), UPX compression (`--upx`), size report, smoke-run (`--smoke`) | ✅ |
| Image **size budget**: `--max-size <SIZE>` (if the staged image exceeds the budget, the build fails) | ✅ |
| Runtime extras: CA certs (`--ca-certs`), timezone (`--tz`), init/tini (`--init`), writable `/tmp` (`--tmp`) | ✅ |
| **Add host files**: `--add-file SRC[:DST]` (copy any host file into the image), `--add-binary SRC[:DST]` (a program with its libraries) | ✅ |
| **Locale data**: `--locale NAME` (stage one compiled glibc locale, never the host archive) | ✅ |
| **Symlink modes**: `--symlinks` (keep a named symlink as a link, or flatten it) | ✅ |
| Image metadata: `--entrypoint`, `--cmd`, `--env`, `--workdir`, `--user`, labels (`--label`), `HEALTHCHECK` (`--healthcheck`) | ✅ |
| Configuration file (`scratchsmith.toml`) + named profiles (`--profile`), JSON output (`--format json`) | ✅ |
| **Pluggable runtime**: `--runtime` (docker / podman / nerdctl) for the default load sink | ✅ |
| **Package provenance**: `--packages` (name the distribution package behind each bundled library, in the report, the SBOM, or the image) | ✅ |
| **Watch mode**: `pack --watch` (pack again each time the binary changes) | ✅ |
| **Hooks**: a `[hooks]` table runs your own commands before and after `pack` (argv lists, no shell; `--no-hooks` skips them; not with a program from a source or `--watch` yet) | ✅ |
| Shell completions: `--completions <bash\|zsh\|fish>` | ✅ |
| **Signed releases**: amd64 + arm64 binaries, cosign-signed `checksums.txt` + SLSA provenance, signed multi-arch image on GHCR and, from v2.7.0 on, Docker Hub | ✅ |
| **`:toolbox` image**: a runnable image (Wolfi + the tools `pack` uses; no Go, so not `pack go`) that runs `pack` *inside* a container | ✅ |
| **Dynamic musl/Alpine binaries**: x86_64, by musl's own loader rules (no NSS and no glibc locales; `lint` cannot read fortify) | ✅ |
| **Daemonless OCI archive**: `--oci-archive <file>` (no daemon, and skopeo/buildah/registry-ready) | ✅ |
| **Daemonless registry push**: `--push <ref>` (no daemon, and it uses your docker credentials) | ✅ |
| **Signing the image `pack` produces**: `--push --sign` (cosign keyless, by digest) | ✅ |
| **Verifying a signed image**: `verify <ref>` (check the signature, and with `--sbom` the SBOM attestation, against the signer you expect) | ✅ |
| **Pack against a root**: `--sysroot DIR` (read the libraries under a pinned root, or an arm64 root to pack an arm64 glibc binary on an amd64 host, and the other way round) | ✅ |
| **Multi-arch image index**: `index` (combine per-arch pushes into one tag, daemonless) | ✅ |
| **Rootfs diff**: `diff <a> <b>` (compare two staged rootfs directories: files added, removed and changed, mode changes and empty directories, plus the size delta, and `--exit-code` gates CI. To compare images, `unpack` them first, and compare their `privileged_paths` lists for setuid changes) | ✅ |
| **Fetch and pack a Go program**: `pack go <package>@<version>` (build it with the host's Go, for the host's architecture; exact versions only). cgo is off unless `--cgo`, which links the program against the host's libc (on a glibc host, a dynamic glibc program with working NSS; on x86_64 Alpine, a musl program) | ✅ |
| **Fetch and pack a GitHub release file**: `pack github <owner>/<repo>@<tag> --asset <name> --sha256 <hex>` (the program, or a `.tar.gz` that holds it) | ✅ |
| **Unpack an OCI image**: `unpack <archive> <dir>` (extract the layers of an OCI archive or a `docker save` archive from Docker 25 or later to audit an image you did not build; `--platform` picks one image of a multi-arch archive) | ✅ |

<!-- --8<-- [end:capabilities] -->

</details>

## Installation options

```sh
brew install schubydoo/scratchsmith/scratchsmith
```

```sh
cargo install --locked scratchsmith
```

Release binaries, the signed container image, source builds, uninstall, and shell completions are in [Installation](docs/installation.md). After the install, run `scratchsmith doctor` to see which optional external tools (syft, strip, tini, and the rest) are present.

### Verifying releases

Every release has these:

- a keyless cosign signature
- a SLSA build-provenance attestation, at Build Level 3 from v2.2.0 on, and Level 2 before that
- from v1.0.0 on, a CycloneDX SBOM of its own dependency graph

The exact `gh attestation` and `cosign verify` commands are in [Verifying releases](docs/verifying.md). Release binaries from v2.2.0 on are reproducible: [REPRODUCE.md](REPRODUCE.md) shows how to rebuild one from its tag and compare it byte for byte.

## Configuration

Put the defaults for `pack` in a `scratchsmith.toml` and load it with `--config`. A command-line flag overrides the file, and `[profile.<name>]` blocks layer environment-specific overrides on top. The full key reference and the layering rules are in [Configuration](docs/configuration.md).

## Documentation

The full docs are at <https://schubydoo.github.io/scratchsmith/> (searchable, versioned). The sources also render on GitHub:

- [Installation](docs/installation.md): every install method, uninstall, and shell completions.
- [Usage](docs/usage.md): pack recipes, daemonless output, and links to the page for each task.
- [GitHub Action](docs/github-action.md): pack in a CI workflow with the composite action.
- [Configuration](docs/configuration.md): the `scratchsmith.toml` reference and profiles.
- [Deprecations](docs/deprecations.md): what a warning means, what 2.0 removed, and what to write instead.
- [Verifying releases](docs/verifying.md): cosign signatures, SLSA provenance, and the SBOM.
- [Comparison & limitations](docs/comparison.md): how Scratchsmith compares, and what it does not do.
- [Architecture](docs/architecture.md): how (fetch →) resolve → stage → assemble works, and the 1.0 stability contract.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the dev setup, the invariants, and the PR flow, and read the [Code of Conduct](CODE_OF_CONDUCT.md). [COMPATIBILITY.md](COMPATIBILITY.md) lists what stays stable across releases. Report security issues through [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
