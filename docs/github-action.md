# GitHub Action

Pack in CI with no shell glue. The composite action downloads the signed release binary for the
runner, verifies it against the release checksums, and runs `pack`. The action runs only on a Linux x86_64
or arm64 runner. It needs `curl`, `sha256sum` and `jq`, and Docker for the default image load.
GitHub-hosted Ubuntu runners have all of them.

```yaml
- uses: schubydoo/scratchsmith@v<ver>   # pin to a release tag
  with:
    binary: ./dist/app         # your prebuilt dynamic glibc or musl binary
    sbom: true                 # needs syft on the runner
    strip: true
    smoke: true                # fail the job if the packed image can't start
```

A musl binary (x86_64 only) packs the same way, but `pack` reads its libraries from the runner,
so the runner needs musl's loader at `/lib/ld-musl-x86_64.so.1`. On an Ubuntu runner, install
the `musl` package in an earlier step. See [Pack a musl binary](usage.md#pack-a-musl-binary).
musl needs scratchsmith v2.3.0 or later.

To pack an arm64 glibc binary on an amd64 runner (or the other way round), set `sysroot` to a
root of the binary's architecture, such as the one the `gcc-aarch64-linux-gnu` package
installs:

```yaml
- run: sudo apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross
- uses: schubydoo/scratchsmith@v<ver>
  with:
    binary: ./dist/app-arm64
    sysroot: /usr/aarch64-linux-gnu
```

With `smoke`, the runner also needs an emulator for that architecture, which
`docker/setup-qemu-action` registers. See
[Pack for another architecture](usage.md#pack-for-another-architecture).
`sysroot` needs scratchsmith v2.4.0 or later.

To publish the built image, log in first and set `push`:

```yaml
- uses: docker/login-action@v4
  with:
    registry: ghcr.io
    username: ${{ github.actor }}
    password: ${{ secrets.GITHUB_TOKEN }}   # the job needs `permissions: packages: write`
- uses: schubydoo/scratchsmith@v<ver>   # pin to a release tag
  with:
    binary: ./dist/app
    push: ghcr.io/${{ github.repository }}:latest   # must be lowercase: spell it out if the name has capitals
```

Ten inputs take **one value per line**: `cmd`, `env`, `label`, `healthcheck`, `add-file`,
`add-binary`, `locale`, `include`, `deny`, and `require`. Set image metadata, gate on vulnerabilities, or cap
the size:

```yaml
- uses: schubydoo/scratchsmith@v<ver>
  with:
    binary: ./dist/app
    env: |
      LANG=C.UTF-8
    workdir: /data
    label: |
      org.opencontainers.image.source=https://github.com/you/app
      role=api
    healthcheck: |
      ${{ github.workspace }}/dist/app
      --health
    scan: true
    scan-fail-on: high        # needs grype on the runner
    max-size: 25MB
```

The binary is staged at its real absolute path on the runner, and that path is also the default
entrypoint. So a healthcheck or `entrypoint` has to name that path, not a short one like `/app`.

The action packs a file. It has no input for a source, so it does not run `pack go` or
`pack github`. To pack a Go program from its module in a workflow, set up Go, install the CLI (see
[Installation](installation.md)) and run it in a `run` step, or build the program first and
pass its path as `binary`:

```yaml
- uses: actions/setup-go@<sha>    # pin it, as with every action
  with:
    go-version: stable
- run: |
    curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/v<ver>/install.sh \
      | VERSION=v<ver> BIN_DIR="$RUNNER_TEMP/scratchsmith" bash
    echo "$RUNNER_TEMP/scratchsmith" >> "$GITHUB_PATH"
- run: scratchsmith pack go github.com/you/tool/cmd/tool@v1.4.2 --oci-archive tool.oci.tar
```

Add `--cgo` only for a module you trust. Its C code can copy any file that the job can read, such
as a registry login that an earlier step wrote, into the image. From v2.7.0, `--cgo-confine`
limits what it can read (see [Build with cgo](usage.md#build-with-cgo)). The build still gets the
job's environment, such as a `GITHUB_TOKEN` you set there.

`pack go` needs scratchsmith v2.5.0 or later, so `VERSION` must name v2.5.0 or a later release.
The script comes from that release's tag too, not `main`, so a later change to it cannot
change what the job runs.

Pin `@v<ver>` to a specific release tag (or a commit SHA). That is the same supply-chain hygiene the
tool itself practices. `version:` overrides which scratchsmith release the action runs (defaults to
the pinned tag, else `latest`). The action reads a version only from a tag ref that starts `vX.Y.Z`, such as `v2.2.0` or the
pre-release `v2.2.0-rc.1`. So if you
pin a commit SHA, also set `version:` to the matching release (for example `version: v2.2.0`).
Otherwise a SHA pin, or a branch, downloads the latest release.

## Inputs

From v2.7, the inputs and outputs change only additively within a major version.
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) has the
rule and its exceptions.

Most inputs map to the `pack` flag of the same name. See [Configuration](configuration.md) for what
each does, and [Usage](usage.md) for the equivalent command-line recipes. A few inputs are
action-specific:

- `version` picks which release to download.
- `output` maps to `--no-build --output`.
- `args` is the escape hatch for any flag without a dedicated input. For example, use
  `--oci-archive out.tar`, or `--push <ref> --sign` for a daemonless, cosign-signed push (that job
  needs `permissions: id-token: write`). The action handles `args` this way:
    - It splits the value on whitespace and appends the parts to the command.
    - Quotes are not honoured, so a value cannot hold a space.
    - An unquoted `*` or `?` expands against the workspace.

With `--no-build`, `--push` or `--oci-archive` in `args`, or a `--config` file that sets `push`,
the `image` output is empty. Only the default sink, the load into the container engine (docker,
podman or nerdctl), sets it. The sink is where `pack` delivers the image. With an empty `image`,
the `push` input fails.

Note that `push` publishes with `docker tag`/`docker push`, **not** pack's daemonless,
cosign-signable `--push`. So with `push` set, the action packs with `--runtime docker`, which
overrides a `--config` file's `runtime`. `--runtime podman` or `--runtime nerdctl` in `args`
fails the step before the pack. For podman or nerdctl, leave `push` empty and put `--push <ref>`
in `args`. On a runner where `docker` is the podman-docker shim, remove `--runtime` from `args`.

`--config <file>` in `args` also runs that file's
[hooks](usage.md#run-your-own-steps-before-and-after-a-pack) on the runner, and their output goes
to the job log. Point it only at a file you trust: a workflow that runs on pull requests from
forks would run the fork's commands. `--no-hooks` in `args` skips them. Hooks and `--no-hooks`
need scratchsmith v2.5.0 or later.

A workflow command is a line, such as `::error::`, that the runner acts on. scratchsmith (v2.6.0
or later) rewrites the runner's [workflow
commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) in
its own output and in hook output. So a line such as `::error::` or `::group::`, which can hold
names from the packed binary, does nothing. From v2.6.5, an OCI archive on standard output or
standard error is the exception, as
[An archive on a stream in GitHub Actions](usage.md#an-archive-on-a-stream-in-github-actions)
explains.

In hook output it keeps a line that starts with `::add-mask::`, in lowercase and after any
leading whitespace. So a hook that masks a secret still keeps it out of the job log.
scratchsmith's own output, and that of the tools it runs, keeps no mask. So a name in it cannot
blank the outputs of the action. File commands such as `$GITHUB_OUTPUT`, `$GITHUB_ENV` and
`$GITHUB_STEP_SUMMARY` still work.

The action does this through scratchsmith alone, so a `version` input older than v2.6.0 rewrites
nothing. A `run:` step gets the same rewrite. A container that `docker run` starts needs
`-e GITHUB_ACTIONS` for it (see [Usage](usage.md#in-ci)).

The action reads the JSON report, so every pack through it runs the `--packages` lookup by default. The
`report` output holds a `packages` list and a `timings` object. To turn the lookup off, set
the `packages` input to `none`.

| Input | Default | Description |
|---|---|---|
| `binary` | *(required)* | Path to the dynamically linked ELF binary to pack (glibc, or musl on x86_64). |
| `version` | *(the pinned tag, else `latest`)* | Which scratchsmith release to download: a tag like `v1.0.0`, or `latest`. |
| `output` | | Stage the rootfs into this directory instead of building an image (`--no-build`). The directory must be new or empty. |
| `entrypoint` | *(the binary's real path, after symlinks)* | Image `ENTRYPOINT`. In 3.0, the default for a link that `pack` warns about becomes the path you name. See [Deprecations](deprecations.md#linked-name-entrypoint). |
| `cmd` | | Default arguments appended to the entrypoint, one per line. |
| `env` | | Image environment entries, one `KEY=VALUE` per line. A line with no `=` fails the pack. Write `KEY=` for an empty value. |
| `workdir` | | Image `WORKDIR`. |
| `user` | *(empty: the non-root `65532:65532`)* | Image user `UID[:GID]`. Empty keeps the non-root default `65532:65532`. Root warns, in any spelling such as `00`. An empty uid such as `:1000`, or a uid of only spaces, is deprecated (it runs as root, or does not start), and 3.0 refuses it. |
| `label` | | OCI image labels, one `KEY=VALUE` per line. A line with no `=` fails the pack. Write `KEY=` for an empty value. |
| `healthcheck` | | `HEALTHCHECK` in exec form, one token per line. It must name an executable in the image. |
| `strip` | `false` | Strip symbols from the binary and libraries. |
| `upx` | `false` | Compress the binary with UPX (needs `upx` on the runner). Cannot go with `scan-fail-on` for a Go program. With `sbom` or `scan` it is deprecated, except the refused Go gate pair, and 3.0 refuses it. |
| `smoke` | `false` | After the build, run the image once. If the binary cannot start, the job fails. It cannot be combined with `output`, because `output` builds no image. |
| `sbom` | `false` | Generate an SBOM of the packed rootfs (needs `syft` on the runner). |
| `sbom-file` | `sbom.json` | SBOM output path. Requires `sbom`, and is ignored on its own. |
| `sbom-format` | `cyclonedx-json` | SBOM format: `cyclonedx-json` or `spdx-json`. |
| `scan` | `false` | Vulnerability-scan the rootfs with grype (needs `grype` on the runner). It scans the files even when `sbom` is set. |
| `scan-fail-on` | | Fail on a grype finding at or above this severity (`negligible`…`critical`). Implies `scan`. |
| `ca-certs` | `false` | Add the TLS CA bundle to the image. |
| `tz` | `false` | Add the resolved local timezone to the image. |
| `init` | `false` | Add a minimal init (tini) as pid 1 wrapping the entrypoint. |
| `tmp` | `false` | Add an empty, writable `/tmp` (mode `1777`, owned by uid 0), so the non-root user can write there with no `--tmpfs` mount. See [Usage](usage.md#add-a-writable-tmp). Needs scratchsmith v2.1.0 or later. |
| `add-file` | | Copy host files into the image, one `SRC:DST` per line. A bare absolute `SRC` keeps its own path. The file lands owned by uid 0 at mode `0644`, or `0755` for an executable source, so do not add a secret this way. [Usage](usage.md#add-a-host-file) gives the rules, the cases that fail the pack, and how a `symlinks` mode changes them. |
| `add-binary` | | Copy host ELF programs into the image with the shared libraries they need, one `SRC:DST` per line. A bare absolute `SRC` keeps its own path. A path can hold spaces, which `args` cannot pass. [Usage](usage.md#add-a-program-with-its-libraries) gives the rules and the cases that fail the pack. Needs scratchsmith v2.1.0 or later. |
| `locale` | | Compiled glibc locales to stage at `/usr/lib/locale`, one name per line, for example `en_US.UTF-8`. A name, never a path. Needs a prebuilt directory on the runner, or `localedef` plus the glibc sources at `/usr/share/i18n`. Staging a locale does not select it, so also set `LANG` through `env`. The host `locale-archive` is never copied. glibc only: set for a musl binary, it fails the pack. |
| `symlinks` | `copy-all` | What a symlink you name becomes in the image: `copy-all`, `preserve`, `copy-unsafe`, or `skip-unsafe`. Covers the packed binary's own path and each `add-file` source, never the resolved libraries. |
| `include` | | Extra libraries to force-stage, for example `dlopen`'d plugins, one soname/path per line. A relative path starts at the directory of the binary's real file. A relative path with a directory in it, such as `plugins/libplugin.so.1`, needs scratchsmith v2.6.5 or later, and one that starts with `$ORIGIN/` needs v2.7.0 or later. |
| `sysroot` | | Read the libraries, the loader and the NSS modules under this root directory instead of the runner's `/`, for example a pinned glibc root, or an arm64 root such as `/usr/aarch64-linux-gnu` to pack an arm64 binary on an amd64 runner (or the other way round). In 3.0, an `add-file` or `add-binary` source under it with no `DST` [loses the root's prefix](deprecations.md#sysroot-source-no-dst) in the image. A path may hold spaces, which `args` cannot pass. See [Usage](usage.md#pack-against-a-sysroot). Needs scratchsmith v2.4.0 or later. |
| `nss` | `files,dns` | NSS modules to stage for glibc lookups, comma-separated (`files,dns`, or `none`). Fewer modules trim CVE surface. glibc only: set for a musl binary, it fails the pack. A module whose file beside glibc's `libc.so.6` is not a shared object of libc's ELF class and machine, such as a link to a host file, fails the pack with exit `1`. Leave that module out of this list. |
| `packages` | `report,sbom` | Where to record the distribution packages that own the bundled files, comma-separated: `report`, `sbom`, `image`, or `none`. `sbom` shows them to `sbom` and `scan`. `image` keeps the package records in the image. A `sbom` you set does nothing, and warns, unless the `sbom` or the `scan` input is on. The default `sbom` stays quiet. With a 1.x `version`, the default is `report`. Set `report` to keep the 1.x result. See [Usage](usage.md#name-the-packages-behind-the-bundled-files). |
| `max-size` | | If the fully-staged image exceeds this size, the job fails. Write the size as `25MB`, `512KiB`, or a byte count. |
| `deny` | | If a listed library ships, fail the pack (any soname or file name it has in the image, `add-binary` libraries included), one per line. The wider match needs scratchsmith v2.6.0 or later. |
| `require` | | If a listed library does not ship, fail the pack (same scope as `deny`), one per line. |
| `push` | | Tag the built image as this registry ref and `docker push` it. The action then packs with `--runtime docker`, which overrides a `--config` file's `runtime`. `--runtime podman` or `--runtime nerdctl` in `args` fails the step before the pack. For podman or nerdctl, leave `push` empty and put `--push <ref>` in `args`. Needs a prior registry login. Not compatible with `output`. |
| `args` | | Extra raw `pack` flags, split on whitespace (no quoting) and appended: the escape hatch for anything above. A `--config` file passed here runs its `[hooks]` commands on the runner. |

## Outputs

| Output | Description |
|---|---|
| `image` | The loaded image tag. It is empty when `output` staged a rootfs, or when `--no-build`, `--push` or `--oci-archive` in `args`, or a `--config` file that sets `push`, replaced the load into the container engine. |
| `rootfs` | The staged rootfs directory. When an image was built instead, this is empty. |
| `report` | The full pack report as JSON. |
