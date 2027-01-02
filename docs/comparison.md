# Comparison & limitations

## How Scratchsmith compares

The tools differ mainly in **what you feed them**.

| | Input | No Dockerfile | Prebuilt **dynamic** programs | SBOM and hardening check | Builds without a daemon |
|---|---|---|---|---|---|
| **Scratchsmith** | a compiled Linux program, a published Go package at an exact version (`pack go`), or a GitHub release file (`pack github`) | ✅ | ✅ glibc, and musl on x86_64 and arm64. Finds the libraries for you | ✅ SBOM with `--sbom` (needs syft), and an ELF hardening lint | ✅ with `--push`, `--oci-archive` or `--no-build`. The default loads into a container engine |
| Static binary + `FROM scratch` | source that you can link statically | ❌ needs a short one | ❌ must be static | SBOM with `docker buildx build --sbom=true`, no lint | ❌ `docker build` needs a daemon or BuildKit |
| Docker multi-stage build | a Dockerfile, and source or a prebuilt program | ❌ | ✅ you find and copy the libraries | SBOM with `docker buildx build --sbom=true`, no lint | ❌ `docker build` needs a daemon or BuildKit |
| [Distroless](https://github.com/GoogleContainerTools/distroless) base image | a Dockerfile and your program | ❌ | ✅ glibc is in the `base` image. You add the libraries that it lacks | as for a multi-stage build | ❌ `docker build` needs a daemon or BuildKit |
| [apko](https://github.com/chainguard-dev/apko) | apk packages | ✅ | ❌ needs an apk package | SBOM, no lint | ✅ |
| [ko](https://github.com/ko-build/ko) | Go source | ✅ | ❌ Go only | SBOM, no lint | ✅ |
| [slim](https://github.com/slimtoolkit/slim) | an image that is already built | ✅ | ✅ makes the image smaller | seccomp and AppArmor profiles | ❌ works with Docker |

One pack makes an image for one architecture. To put two under one tag, push both and combine them with
[`index`](platforms.md#multi-arch-images).

### A multi-stage build or Scratchsmith

- Keep the multi-stage build if your program is static, or if your Dockerfile already copies the right libraries.
  slim can shrink its image.
- Use Scratchsmith if you do not want to find and copy the loader and the libraries yourself.

If a builder image compiles your program, run `pack` in a container of that image, because `pack` copies the
libraries from where it runs. With `--push` or `--oci-archive`, it needs no container engine there. The
[GitLab job](ci.md#gitlab-ci) works this way.

### A distroless base image or Scratchsmith

A distroless base image has no shell and no package manager. The distroless project publishes and
updates it. Its `base` image has glibc, libssl, CA certificates and time zone data.

- Use distroless if you want a base image that others patch. You still build again to get a new base.
- Use Scratchsmith if you have only a program, and want an image with only what it needs.

### ko or Scratchsmith for Go

- **Your own Go code without cgo:** use ko. It builds from your source tree, pushes the image, and makes an
  SBOM by default.
- **Your own Go code with cgo:** run `go build`, and [pack the file](pack-go.md#pack-your-own-go-code) with
  `pack`. It adds the libc of the build host and the other libraries that the program needs.

    The alternative is distroless `base`, which has glibc and libssl. If its glibc or libssl is older than
    the one on your build host, the program may not start. You also add each library that `base` lacks. Distroless
    `static` has no libc, so it cannot run such a program.

- **A published Go module:** `pack go` builds it at an exact version. The image is non-root and can have an
  SBOM and a scan, as with any other pack. With `--cgo`, `pack go` links the program against the host's
  libc and adds its libraries: glibc and its NSS modules on most hosts, musl on Alpine.

<sub>*Snapshot as of 2026-12, from each project's own documentation. The other tools evolve, so read their docs for current behavior. Only Scratchsmith's row is kept current here.*</sub>

## Where the libraries come from

`pack` copies the loader and the libraries from the host that runs it, or from the root that you name
with [`--sysroot`](platforms.md#pack-against-a-sysroot). The image does not get updates on its own. To
ship a fix for a library, update that host or root, pack again, and push the new image.
[`--scan`](check-image.md#scan-for-vulnerabilities) reports the known vulnerabilities that grype finds in what
you pack. On a host with a dpkg or rpm database and the tool that reads it, or (from 2.12) with an apk
database, it also sees packages such as glibc and OpenSSL. With rpm 4.11, as on CentOS 7 and Amazon Linux 2, [it does not](check-image.md#when-the-package-records-cannot-be-written).

A scanner that reads only the finished image, such as one in your registry, does not see most of these packages,
because the image has no package records by default. To keep the records in the image, add
[`--packages report,sbom,image`](check-image.md#name-the-packages-behind-the-bundled-files).

## Why not just static-link + `FROM scratch`?

If you can rebuild your service as a static binary (`CGO_ENABLED=0`, musl), **do that**: it
needs no loader and no shared libraries. Scratchsmith is built for the binaries that static
linking *cannot* help:

- **Closed-source or vendor binaries** you cannot recompile.
- **glibc binaries** that rely on **NSS** (glibc's modules for name and user lookups), **`dlopen`**
  (plugins), or **locales**. Static glibc breaks these quietly, often only in production.
- **Go programs built with cgo**, which link the host's libc (glibc on most hosts) for the
  libc's DNS resolver, user lookups or other C code. `pack go --cgo` builds one from its module
  and packs it with its libraries.
- Anything where "just rebuild it static" is not on the table.

Scratchsmith packs a static binary too: it stages the single file, with no loader and no libraries. You
get the same non-root image, SBOM and hardening report, with no Dockerfile. For a Go program, `pack go`
also does the static build, with cgo off.

## Limitations

| Limit | What you can do |
|---|---|
| **A dynamic musl program packs on x86_64 and arm64 only**, from the host's libraries or [another root](platforms.md#pack-against-a-sysroot). On another architecture, `pack` stops with a clear error before it stages anything. | Build it static. A static program of either libc packs. |
| **musl has no NSS and reads no glibc locales.** `--nss` and `--locale` are refused for a dynamic musl program. | Leave them out. See [Pack a musl binary](platforms.md#pack-a-musl-binary). |
| **A dynamic program needs libraries of its own architecture.** | For x86_64 or aarch64 on a host of the other one, [name a root with `--sysroot` or `--sysroot-image`](platforms.md#pack-for-another-architecture). |
| **`pack` cannot see which libraries a program opens with `dlopen`.** It warns if the program's symbol table names `dlopen`. So not every program works at the first try. | Name each library with [`--include`](configure-image.md#add-a-library-loaded-with-dlopen). |
| **The default delivery needs a container engine**: Docker, or podman or nerdctl with `--runtime`. | Use `--push`, `--oci-archive` or `--no-build --output`. See [Choose where the image goes](usage.md#choose-where-the-image-goes). |
| **`--sign` works only with a push**, because cosign signs an image in a registry. The same holds for the signed SBOM of `--sbom --sign`. | [Push the image](usage.md#sign-the-pushed-image) with `--push` or the `push` key. |
| **`pack go` builds Go only**, with the host's Go and, without `--platform`, for the host's architecture. It takes exact versions only. | For another language, build the program and pack the file. For arm64 on an amd64 host, or the other way round, [use `--platform`](pack-go.md#build-for-another-platform) (from 2.11). |
| **`pack go --cgo` does not go with `--sysroot`, `--sysroot-image` or with another `--platform` than the host's** (exit `2`), and cannot build for musl on a host other than x86_64 or arm64 (exit `1`). | See [Build with cgo](pack-go.md#build-with-cgo). |
| **`pack go` does not run with `--watch`, or with a `pre-pack` hook** (exit `2`). `post-pack` hooks run. | Use a configuration file without `pre-pack`, or build the program yourself. |
| **The `:toolbox` image has no Go**, so `pack go` does not work in it. | Build the program on the host and pack its path. |
