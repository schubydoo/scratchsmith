<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-mark-white.svg">
    <img alt="" src="assets/logo-mark-black.svg" width="96">
  </picture>
</p>

# Scratchsmith

Scratchsmith takes a compiled Linux program and makes a small container image with that program, the
libraries that it needs and a few small system files. You need no Dockerfile. You need a container engine, such
as Docker, only to load and run the image.

```sh
scratchsmith pack ./app
docker run --rm scratchsmith/app:packed
```

<img src="demo/scratchsmith.svg" alt="Scratchsmith packs /usr/bin/id into a FROM scratch image and writes an SBOM. Docker lists 4.77 MB of disk usage for it, and 120 MB for debian:trixie-slim. The image runs as the non-root user 65532, and scratchsmith lint shows the hardening of the program.">

The same `id` program, in two images: `debian:trixie-slim` takes 120 MB of disk in Docker 29, and the packed image 4.77 MB. `--sbom` needs syft.

- It finds the libraries by the rules of the program's own loader. The program can use glibc, or musl
  on x86_64 and arm64. A static program works too.
- The program runs as a non-root user.
- It can also build a published Go module and pack it, as in
  `scratchsmith pack go example.com/tool@v1.2.3`. Or it downloads a file of a GitHub release, checks
  its SHA-256 and packs it, with `pack github`. See [Go and GitHub sources](pack-go.md).

Start here:

- [Installation](installation.md): Linux on amd64 or arm64.
- [Usage](usage.md): the quick start, a table of tasks, and Troubleshooting.
- [GitHub Action](github-action.md): pack in a GitHub workflow.
- [Comparison & limitations](comparison.md): other tools, and what Scratchsmith does not do.

<a id="why-not-just-static-link-from-scratch"></a>

If you can build your program as a static binary, do that first.
[Comparison & limitations](comparison.md) says why, and when
Scratchsmith helps.

## What works today

<!-- The capability table lives in README.md; mkdocs pulls it in via pymdownx.snippets. -->
--8<-- "README.md:capabilities"

## All pages

Use:

- [Configure the image](configure-image.md): what the image runs, and the files that you add to it.
- [Check the image](check-image.md): the SBOM, the vulnerability scan, the smoke run and the gates.
- [Go and GitHub sources](pack-go.md): `pack go` and `pack github`.
- [Platforms](platforms.md): musl, a sysroot, another architecture and multi-arch images.
- [Inspect and compare](inspect.md): `graph`, `--verbose`, `diff` and `unpack`.
- [CI and automation](ci.md): CI systems, `--watch`, hooks and the `:toolbox` image.

Look up:

- [Configuration](configuration.md): the keys of `scratchsmith.toml`, and profiles.
- [Reference](reference.md): the JSON report, the exit codes, the messages, the time limits and the
  registry rules.
- [Verifying releases](verifying.md): cosign signatures, SLSA provenance, and the SBOM.
- [Provenance](provenance.md): what the record of `pack --provenance` says, field by field.
- [Architecture](architecture.md): how scratchsmith resolves, stages and assembles an image.
- [Compatibility](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md): what stays
  stable across releases.

Upgrade:

- [Upgrade within 2.x](deprecations.md#upgrade-within-2x): what can stop a job that worked before.
- [Deprecations](deprecations.md): what a warning means, what 2.0 removed, and what to write instead.
- [Security changes](security-changes.md): what a minor or patch release refuses for security, case by
  case.
