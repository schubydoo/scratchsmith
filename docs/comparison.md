# Comparison & limitations

## Why not just static-link + `FROM scratch`?

If you can rebuild your service as a static binary (`CGO_ENABLED=0`, musl), **do that**. You
need no packer. Scratchsmith is built for the binaries that static linking *cannot* help:

- **Closed-source or vendor binaries** you cannot recompile.
- **glibc binaries** that rely on **NSS**, **`dlopen`**, or **locale** behavior. Static glibc
  breaks these quietly, often only in production.
- Anything where "just rebuild it static" is not on the table.

That is the wedge, and it is not a fence. Scratchsmith **already packs a static binary too**,
because the resolver detects it and stages the single file. When you want an SBOM, a hardening
report, a non-root image, and no Dockerfile, it is equally handy. You hand-write no multi-stage
build. It is purpose-built for the hard case and useful for the easy one.

## How Scratchsmith compares

Every tool here builds smaller and safer images. They differ mainly in **what you feed them**.

| | Input | No Dockerfile | Prebuilt **dynamic glibc or musl** binaries | Built-in SBOM + hardening | Daemonless build |
|---|---|---|---|---|---|
| **Scratchsmith** | a prebuilt dynamic ELF binary | ✅ | ✅ *(the whole point; musl on x86_64)* | ✅ SBOM (via syft) + built-in ELF hardening lint | ✅ `--push` / `--oci-archive` (the *default* sink uses `docker load`) |
| Static + `FROM scratch` | source you can static-link | ✅ (`COPY`) | ❌ must be static | ❌ | ✅ |
| Docker multi-stage | a Dockerfile + source | ❌ | ✅ (you hand-craft it) | ❌ | ❌ needs daemon / BuildKit |
| [apko](https://github.com/chainguard-dev/apko) | apk packages | ✅ | ❌ needs apk packaging | ✅ | ✅ |
| [ko](https://github.com/ko-build/ko) | Go source | ✅ | ❌ Go only | partial | ✅ |
| [slim](https://github.com/slimtoolkit/slim) | an already-built image | ✅ | ✅ (minifies) | security profiles | ❌ needs a built image first |

Scratchsmith owns the one input the others do not serve: **an arbitrary prebuilt dynamic binary**.

<sub>*Snapshot as of 2026-08. The other tools evolve, so read their own docs for current behavior. Only Scratchsmith's row is kept current here.*</sub>

## Limitations

- **glibc and musl, with limits on architecture.** A dynamic glibc binary resolves by
  `ld.so`'s rules, against the host's libraries or, with
  [`--sysroot`](usage.md#pack-against-a-sysroot), a root of its own. From such a root an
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
- **Loading into a container engine is the *default* sink.** The default hands the image to a
  local engine for convenience: `docker` by default, or `--runtime podman|nerdctl` for those.
  You can also go daemon-free entirely with `--push <ref>` (straight to a registry),
  `--oci-archive <file>` (an OCI archive), or `--no-build --output` (a rootfs).
- **Signing the image `pack` produces needs a push target (`--push` or `push` in the config).**
  `pack --push --sign` cosign-signs the pushed image by digest (keyless). `--sbom --sign`
  attaches the SBOM as a signed attestation. Both apply only to the registry-push sink, because
  cosign signs a registry image. Release *artifacts* are separately cosign-signed with SLSA
  provenance ([Verifying releases](verifying.md)).
