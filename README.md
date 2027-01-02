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

Scratchsmith puts a compiled Linux program and the libraries it needs into a small container image, with no Dockerfile.
The image is a `FROM scratch` OCI image for Docker, podman and other engines, and it runs as a non-root user. The program can be one that you did not build and cannot recompile.
Scratchsmith can also write an SBOM, scan the image for known vulnerabilities, and sign a pushed image.

<p align="center">
  <img src="docs/demo/scratchsmith.svg" alt="Scratchsmith packs /usr/bin/id into a FROM scratch image and writes an SBOM. Docker lists 4.77 MB of disk usage for it, and 120 MB for debian:trixie-slim. The image runs as the non-root user 65532, and scratchsmith lint shows the hardening of the program." width="720">
</p>

The same `id` program, in two images: `debian:trixie-slim` takes 120 MB of disk in Docker 29, and the packed image 4.77 MB. `--sbom` needs syft.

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

`pack` loads the image `scratchsmith/id:packed` into Docker. The container prints a line that starts with `uid=65532(nonroot)`, the non-root user of the image. Without Docker, read [Pack without a daemon](#pack-without-a-daemon).

To pack another program, give its path. This example needs `jq` on your host. The words after the image name are arguments for the program:

```sh
scratchsmith pack /usr/bin/jq
docker run --rm scratchsmith/jq:packed --version
```

The program sees a file of your host only with `-v`, and piped input only with `-i`. [Usage](docs/usage.md#quick-start) has an example. Four things to know first:

1. Pack a compiled program, not a script. To see which one you have, run `file -L` on it. A compiled program shows `ELF` right after the file name. A script shows the word `script`.
2. If the program runs on this host, you can normally pack it here. The libraries in the image come from this host.
3. The image has no CA certificates, no `/tmp`, no shell, and no configuration files, plugins or data files of your program, such as the standard library of `python3`. Add `--ca-certs` if the program uses HTTPS, and `--tmp` if it needs `/tmp`. For the rest, see [Find your task](docs/usage.md#find-your-task).
4. For your own code, build the program first and pack the file, such as `target/release/app` for Rust. For Go, see [Pack your own Go code](docs/pack-go.md#pack-your-own-go-code). `pack go` is for a published module.

For a smaller image, see [Make the image smaller](docs/configure-image.md#make-the-image-smaller).

If something fails, look up the message in [Troubleshooting](docs/usage.md#troubleshooting).

[Website](https://schubydoo.github.io/scratchsmith/) · [Usage](docs/usage.md) · [GitHub Action](docs/github-action.md) · [Configuration](docs/configuration.md) · [Comparison](docs/comparison.md) · [Troubleshooting](docs/usage.md#troubleshooting) · [Changelog](CHANGELOG.md)

## Why Scratchsmith

Scratchsmith builds the image itself and needs a container engine only to load it. If you can rebuild your program as a static binary (`CGO_ENABLED=0`, musl), do that. A static binary needs no loader and no shared libraries. Scratchsmith is for the binaries that static linking cannot help:

- Closed-source or vendor binaries that you cannot recompile.
- glibc binaries that use NSS (glibc's modules for name and user lookups), `dlopen` (plugins) or locales. Static glibc breaks these quietly, often only in production. `pack` cannot see which plugins a program opens. It warns if the program itself uses `dlopen`, but not if only one of its libraries does. [Find each plugin and name it with `--include`](docs/configure-image.md#add-a-library-loaded-with-dlopen).
- Go programs built with cgo, which link the host's libc (glibc on most hosts) for the libc's DNS resolver, user lookups or other C code. `pack go --cgo` builds one from its module and packs it with its libraries.

It packs a static binary too. The resolver detects it and stages no loader and no libraries. `pack go` builds a static Go program and packs it the same way.

You get a non-root image without a hand-written multi-stage build. Add `--sbom` for an SBOM (this needs syft). Run `lint` for a hardening report. [Comparison & limitations](docs/comparison.md) compares it with distroless, ko and multi-stage builds, and names what it does not do.

## How it works

- Resolve: Scratchsmith finds the shared libraries that the program needs, by the same rules as the program's own loader. It supports a dynamic glibc program, and a musl one (Alpine) on x86_64 and arm64.
- Stage: it copies the libraries and the loader, which starts the program and finds them, and recreates the soname symlinks (the short library names). It adds minimal `passwd` and `group` files. For glibc, it also stages the NSS modules and a working `nsswitch.conf`.
- Assemble: it builds a non-root image with reproducible layers.

`pack go` adds a fetch step in front: it builds a Go package at an exact version with your Go toolchain, cgo off, then packs the result. `pack github` downloads a file of a GitHub release, checks it against the SHA-256 you give, and packs the program in it. [Architecture](docs/architecture.md) has the details.

## Usage

The image is `scratchsmith/<name>:packed`, where `<name>` is the file name in lowercase. [Usage](docs/usage.md#quick-start) has the full naming rule. To use another name, run `docker tag`, or push with `--push <reference>`.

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

<a id="in-github-actions"></a>

### In CI: GitHub Actions, GitLab CI, Jenkins

On GitHub, the [GitHub Action](docs/github-action.md) installs scratchsmith and packs in a workflow. For GitLab CI, Jenkins and others, see [Other CI systems](docs/ci.md#other-ci-systems-gitlab-ci-jenkins).

### More recipes

[Usage](docs/usage.md#find-your-task) has a table of tasks, such as files and certificates, the user, a smaller image, an SBOM, a scan and a signature.

## What works today

Open the table for each capability and its flag.

<details>
<summary>Every capability, with the flag that turns it on</summary>

<!-- --8<-- [start:capabilities] -->

| Capability | Flag or command |
|---|---|
| Pack a dynamic glibc program, a musl one (x86_64 and arm64), or a static one | `pack` |
| Build and pack a published Go package, at an exact version | `pack go`, with cgo: `--cgo`, for arm64 on amd64 or the other way round: `--platform` |
| Download, check and pack a GitHub release file | `pack github` with `--asset` and `--sha256` |
| Load into Docker, podman or nerdctl | the default, `--runtime` |
| Push to a registry, with no daemon | `--push` |
| Write an OCI archive or a plain directory, with no daemon | `--oci-archive`, `--no-build --output` |
| Combine the images of several architectures under one tag | `index` |
| Read the libraries under another root, also for arm64 on amd64 and the other way round | `--sysroot`, `--sysroot-image` |
| Run as a non-root user (65532), with reproducible layers | the default, `--user` |
| Set the entrypoint, arguments, environment, working directory, labels and health check | `--entrypoint`, `--cmd`, `--env`, `--workdir`, `--label`, `--healthcheck` |
| Add a file, or a program with its libraries | `--add-file`, `--add-binary` |
| Add a library that the program opens with `dlopen` (`pack` warns about `dlopen`) | `--include` |
| Add CA certificates, the time zone, an init or a `/tmp` | `--ca-certs`, `--tz`, `--init`, `--tmp` |
| Add a locale, or choose the name lookup modules (glibc only) | `--locale`, `--nss` |
| Keep a symlink as a link | `--symlinks` |
| Make the image smaller, or limit its size | `--strip`, `--upx`, `--max-size` |
| Write an SBOM (CycloneDX or SPDX, with syft) | `--sbom` |
| Scan for vulnerabilities (with grype), and fail on a severity | `--scan`, `--scan-fail-on` |
| Check the ELF hardening (PIE, RELRO, NX, canary, FORTIFY; no FORTIFY for musl, no canary or FORTIFY for a static program) | `lint`, `--fail-on` |
| Forbid or require a library | `--deny`, `--require` |
| Name the dpkg, rpm or apk package behind each library | `--packages` |
| Run the image once to check that it starts | `--smoke` |
| Sign the pushed image, and check a signature (with cosign) | `--push --sign`, `verify` |
| Show the dependency tree | `graph` |
| Compare two staged directories | `diff`, `--exit-code` |
| Extract an OCI archive, or a `docker save` archive from Docker 25 or later | `unpack`, `--platform`, `--max-size` |
| Pack again when the program changes (not with `pack go` or `pack github`) | `pack --watch` |
| Run your own commands before and after a pack (not with `--watch`; with `pack go` or `pack github`, only after) | `[hooks]`, `--no-hooks` |
| Keep settings in a file, with profiles | `--config`, `--profile` |
| Print a JSON report | `--format json` |
| Shell completions for bash, zsh and fish | `--completions` |
| Run `pack` inside a container (no Go in it, so no `pack go`) | the `:toolbox` image |
| Signed releases for amd64 and arm64, with SLSA provenance | [Verifying releases](https://schubydoo.github.io/scratchsmith/latest/verifying/) |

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

Use:

- [Installation](docs/installation.md): every install method, uninstall, and shell completions.
- [Usage](docs/usage.md): quick start, a table of tasks, where the image goes, and Troubleshooting.
- [Configure the image](docs/configure-image.md): what the image runs, and the files that you add to it.
- [Check the image](docs/check-image.md): the SBOM, the scan, the smoke run and the gates.
- [Go and GitHub sources](docs/pack-go.md): `pack go` and `pack github`.
- [Platforms](docs/platforms.md): musl, a sysroot, another architecture and multi-arch images.
- [Inspect and compare](docs/inspect.md): `graph`, `--verbose`, `diff` and `unpack`.
- [CI and automation](docs/ci.md): CI systems, `--watch`, hooks and the `:toolbox` image.
- [GitHub Action](docs/github-action.md): pack in a GitHub workflow.

Look up:

- [Configuration](docs/configuration.md): the `scratchsmith.toml` reference and profiles.
- [Reference](docs/reference.md): the JSON report, the exit codes, the messages, the time limits and the registry rules.
- [Verifying releases](docs/verifying.md): cosign signatures, SLSA provenance, and the SBOM.
- [Provenance](docs/provenance.md): what the record of `pack --provenance` says, field by field.
- [Comparison & limitations](docs/comparison.md): how Scratchsmith compares, and what it does not do.
- [Architecture](docs/architecture.md): how scratchsmith resolves, stages and assembles an image.
- [Compatibility](COMPATIBILITY.md): what stays stable across releases.

Upgrade:

- [Upgrade within 2.x](docs/deprecations.md#upgrade-within-2x): what can stop a job that worked before.
- [Deprecations](docs/deprecations.md): what a warning means, what 2.0 removed, and what to write instead.
- [Security changes](docs/security-changes.md): what a minor or patch release refuses for security, case by case.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the dev setup, the invariants, and the PR flow, and read the [Code of Conduct](CODE_OF_CONDUCT.md). [COMPATIBILITY.md](COMPATIBILITY.md) lists what stays stable across releases. Report security issues through [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
