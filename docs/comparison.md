# Comparison & limitations

## Why not just static-link + `FROM scratch`?

If you can rebuild your service as a static binary (`CGO_ENABLED=0`, musl), **do that**: it
needs no loader and no shared libraries. Scratchsmith is built for the binaries that static
linking *cannot* help:

- **Closed-source or vendor binaries** you cannot recompile.
- **glibc binaries** that rely on **NSS**, **`dlopen`**, or **locale** behavior. Static glibc
  breaks these quietly, often only in production.
- **Go programs built with cgo**, which link the host's libc (glibc on most hosts) for the
  libc's DNS resolver, user lookups or other C code. `pack go --cgo` builds one from its module
  and packs it with its libraries.
- Anything where "just rebuild it static" is not on the table.

That is the wedge, and it is not a fence. Scratchsmith **already packs a static binary too**,
because the resolver detects it and stages the single file. For a Go program, `pack go` does
the static build too, with cgo off, and then packs it. When you want an SBOM, a hardening
report, a non-root image, and no Dockerfile, it is equally handy. You hand-write no multi-stage
build. It is purpose-built for the hard case and useful for the easy one.

## How Scratchsmith compares

Every tool here builds smaller and safer images. They differ mainly in **what you feed them**.

| | Input | No Dockerfile | Prebuilt **dynamic glibc or musl** binaries | Built-in SBOM + hardening | Daemonless build |
|---|---|---|---|---|---|
| **Scratchsmith** | a prebuilt dynamic ELF binary, a Go package and exact version (`pack go`, with or without cgo), or a GitHub release file (`pack github`) | ✅ | ✅ *(the whole point; musl on x86_64)* | ✅ SBOM (via syft) + built-in ELF hardening lint | ✅ `--push` / `--oci-archive` (the *default* sink loads into the container engine) |
| Static + `FROM scratch` | source you can static-link | ✅ (`COPY`) | ❌ must be static | ❌ | ✅ |
| Docker multi-stage | a Dockerfile + source | ❌ | ✅ (you hand-craft it) | ❌ | ❌ needs daemon / BuildKit |
| [apko](https://github.com/chainguard-dev/apko) | apk packages | ✅ | ❌ needs apk packaging | ✅ | ✅ |
| [ko](https://github.com/ko-build/ko) | Go source | ✅ | ❌ Go only | partial | ✅ |
| [slim](https://github.com/slimtoolkit/slim) | an already-built image | ✅ | ✅ (minifies) | security profiles | ❌ needs a built image first |

Scratchsmith owns the one input the others do not serve: **an arbitrary prebuilt dynamic binary**.
For a Go program, `pack go` overlaps with ko: both build from a module with cgo off. ko builds
from your source tree and publishes; `pack go` builds a published module at an exact version
and gives it the same SBOM, lint and non-root image as any other pack. With `--cgo`, `pack go`
links the program against the host's libc and stages its loader and libraries: on a glibc host
a dynamic glibc program with its NSS modules, on x86_64 Alpine a musl program. A static image
cannot hold such a program.

<sub>*Snapshot as of 2026-08. The other tools evolve, so read their own docs for current behavior. Only Scratchsmith's row is kept current here.*</sub>

## Limitations

- **glibc and musl, with limits on architecture.** A dynamic glibc binary resolves by
  `ld.so`'s rules, against the host's libraries or, with
  [`--sysroot`](platforms.md#pack-against-a-sysroot), a root of its own. From such a root an
  x86_64 or aarch64 glibc binary packs on a host of the other architecture. A dynamic musl
  binary resolves by musl's own loader rules, on x86_64 only and from the host's libraries. A
  musl binary for another arch is **rejected with a clear error** before anything is staged, so
  you never get a silently broken image. musl has no NSS and reads no glibc locales, so `--nss`
  and `--locale` are refused for it. (A *static* binary of either libc is a single
  self-contained file and packs fine.)
- **`dlopen` is best-effort.** Libraries loaded at runtime via `dlopen` are invisible to
  static analysis. Scratchsmith *warns* about a `dlopen` reference in the binary's dynamic
  symbol table, and it lets you force-stage those libraries with `--include <lib>`. It is not
  a blanket "any binary just works" guarantee.
- **Loading into a container engine is the *default* sink.** The sink is where `pack` delivers
  the image. The default hands the image to a
  local engine for convenience: `docker` by default, or `--runtime podman|nerdctl` for those.
  You can also go daemon-free entirely with `--push <ref>` (straight to a registry),
  `--oci-archive <file>` (an OCI archive), or `--no-build --output` (a rootfs).
- **Signing the image `pack` produces needs a push target (`--push` or `push` in the config).**
  `pack --push --sign` cosign-signs the pushed image by digest (keyless). `--sbom --sign`
  attaches the SBOM as a signed attestation. Both apply only to the registry-push sink, because
  cosign signs a registry image. Release *artifacts* are separately cosign-signed with SLSA
  provenance ([Verifying releases](verifying.md)).
- **`pack go` builds Go only, for the host's architecture, with the host's Go.** Other languages
  are not built yet.
    - Requirements: it needs `go` on your PATH. It builds with cgo off unless you pass `--cgo`,
      and it takes exact versions only (a semver tag or a pseudo-version).
    - Refusals: `--cgo` links against the host's libc, so it cannot go with `--sysroot` (exit
      `2`). If the C compiler targets musl on a host other than x86_64, such as arm64 Alpine,
      `--cgo` is refused before the build (exit `1`). Scratchsmith packs musl on x86_64 only.
      `pack go` cannot run with `[hooks]` that list a command (pass `--no-hooks`) or with
      `--watch` (exit `2`).
    - Host architecture: it builds for the architecture the host runs, so an arm64 image needs an
      arm64 host.
    - Toolbox: the `:toolbox` image has no Go, so `pack go` does not work inside it. Build the
      program on the host and pack its path instead.
