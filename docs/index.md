<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-mark-white.svg">
    <img alt="" src="assets/logo-mark-black.svg" width="96">
  </picture>
</p>

# Scratchsmith

**The daemonless supply-chain packager for prebuilt dynamic Linux binaries.**

Point Scratchsmith at a dynamically linked glibc ELF binary, or a musl/Alpine one on x86_64,
and get a minimal `FROM scratch` OCI image. You need no Dockerfile and no static-linking
prerequisite. It resolves the binary's shared libraries the way the loader does
(RPATH/RUNPATH/`$ORIGIN`, the interpreter, versioned soname symlinks). For glibc it stages the
pieces nothing else remembers (NSS modules, a working `nsswitch.conf`, minimal
`passwd`/`group`). Then it assembles a **non-root** image with reproducible layers.

For a Go program published as a module, name its package and an exact version instead:
`scratchsmith pack go example.com/tool@v1.2.3` builds it with your Go toolchain, cgo off, and
packs the result the same way. For a program in a GitHub release, `scratchsmith pack github`
downloads the file, checks it against the SHA-256 you give, and packs the program in it.

<img src="demo/scratchsmith.svg" alt="Scratchsmith packing /usr/bin/id into a FROM scratch image, then running it as the non-root user 65532">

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
report, a non-root image, and no Dockerfile, it is equally handy. More: [Comparison &
limitations](comparison.md).

## What works today

<!-- The capability table lives in README.md; mkdocs pulls it in via pymdownx.snippets. -->
--8<-- "README.md:capabilities"

## Next

- [Installation](installation.md): one-line install, packages, release binaries, and completions.
- [Usage](usage.md): pack recipes and daemonless output.
- [GitHub Action](github-action.md): pack in a CI workflow with the composite action.
- [Configuration](configuration.md): the `scratchsmith.toml` key reference and profiles.
- [Deprecations](deprecations.md): what a warning means, what 2.0 removed, and what to write instead.
- [Verifying releases](verifying.md): cosign signatures, SLSA provenance, and the SBOM.
- [Comparison & limitations](comparison.md): how it compares, and what it does not do.
- [Architecture](architecture.md): how (fetch →) resolve → stage → assemble works, and the 1.0 stability contract.
