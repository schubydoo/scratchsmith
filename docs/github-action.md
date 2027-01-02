# GitHub Action

The action packs a program that an earlier step of your job built. It downloads a scratchsmith release,
checks the cosign signature of the release checksums and then the checksum of the download, and runs
`pack`. It runs only on a Linux x86_64 or arm64 runner. It needs `curl`, `sha256sum` and `jq`, and
Docker for the default image load. GitHub-hosted Ubuntu runners have all of them.

```yaml
- uses: schubydoo/scratchsmith@v<ver>   # pin to a release tag
  with:
    binary: ./dist/app         # the program that your job built
    strip: true
    smoke: true                # fail the job if the packed image can't start
```

**Pin the action** to a release tag or a commit SHA. The
[releases page](https://github.com/schubydoo/scratchsmith/releases) lists the tags. The pin decides which
release of scratchsmith the action runs:

- **A release tag**, such as `v2.2.0` or the pre-release `v2.2.0-rc.1`: that release.
- **A commit SHA or a branch**: the latest release. A SHA is the safer pin, because a tag can move. With a SHA,
  also set `version` to the matching release, in each step with this action:

    ```yaml
    - uses: schubydoo/scratchsmith@<sha>   # v2.2.0
      with:
        version: v2.2.0
        binary: ./dist/app
    ```

- If you set `version`, it always wins.

To push the image to a registry, see [Push to GHCR and sign](#push-to-ghcr-and-sign). To fail the job
on a vulnerability, a library or a size, see
[Security gates in CI](check-image.md#security-gates-in-ci).

## Push to GHCR and sign

This workflow packs, pushes and signs an image for each version tag. Two things to know before you copy it:

- **The entrypoint is a long path.** The program keeps its path on the runner, such as
  `/home/runner/work/app/app/dist/app`, and that path is the entrypoint of the image. A healthcheck or an
  `entrypoint` must name it. In the workflow, write it as `${{ github.workspace }}/dist/app`. For a short path, add
  the step `run: sudo install -m 0755 dist/app /usr/local/bin/app` after the build, and set
  `binary: /usr/local/bin/app`. Do not do this if `readelf -d dist/app | grep ORIGIN` prints a line, because
  the program then finds its libraries by its own place.
- **The signature is public.** By default, cosign records it in Sigstore's public log. The entry names your
  repository and the workflow file, also for a private repository.

```yaml
# .github/workflows/release.yml
name: release
on:
  push:
    tags: ['v*']

jobs:
  image:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write     # push to GHCR
      id-token: write     # sign with cosign, with no key
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false        # the build cannot read the job's token from git
      - run: make                             # build ./dist/app here
      - uses: docker/login-action@v4
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - uses: schubydoo/scratchsmith@v<ver>   # the newest tag on the releases page
        id: pack
        with:
          binary: ./dist/app
          # Your image, with no capital letters.
          args: --push ghcr.io/you/app:${{ github.ref_name }} --sign
      - name: Show the signed digest
        env:
          REPORT: ${{ steps.pack.outputs.report }}
        run: jq -r .signed <<< "$REPORT"
```

Use `args` for the push, as above. The `push` input cannot sign. The action installs cosign for you.

**Optional steps:**

- To also update the tag `latest`, add this step after the one that signs. Copy all inputs from that step. In
  `args`, change the tag to `latest` and remove `--sign`:

    ```yaml
    - uses: schubydoo/scratchsmith@v<ver>
      if: ${{ !contains(github.ref_name, '-') }}    # not for a pre-release tag, such as v1.0.0-rc.1
      with:
        binary: ./dist/app
        args: --push ghcr.io/you/app:latest
    ```

    The digest is the same, so the signature counts for `latest` too. If you release a fix for an older version,
    such as v1.4.3 after v2.0.0, this step moves `latest` back to the older version. For such a tag, remove the
    step in the commit that you tag.

- To [show the packages on Docker Hub](usage.md#push-the-sbom-for-docker), first [install syft](#write-an-sbom-in-the-workflow)
  in the job. Then add `--sbom --push-docker-sbom` to `args` (from 2.12), or only `--push-docker-sbom` if you set
  `sbom: true`, because `--sbom` given twice exits `2`.
- `smoke` does not work with `--push`. To test the image first, add this step before the one that pushes:

    ```yaml
    - uses: schubydoo/scratchsmith@v<ver>
      with:
        binary: ./dist/app
        smoke: true
    ```

    Give this step the same inputs as the step that pushes, except the push and the signature in `args`.
    Otherwise it tests another image.

**After the first release:**

- After the first push, check on GitHub who can see the new package. It can be private.
- To get the image reference with its digest, read the field `signed` of the output `report`, as the last step
  above does. The output `image` is empty with `--push`.
- Check the signature, with scratchsmith and cosign installed. If the package is private, run
  `docker login ghcr.io` first:

    ```sh
    scratchsmith verify ghcr.io/you/app@sha256:... \
      --certificate-identity 'https://github.com/you/app/.github/workflows/release.yml@refs/tags/v1.0.0' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    ```

    Replace these parts:

    - `ghcr.io/you/app@sha256:...`: the whole line that the last step prints
    - `you/app` in the identity: your repository, with its capital letters
    - `release.yml`: your workflow file
    - `v1.0.0`: your tag

    [Verifying releases](verifying.md#verifying-releases) has the versions of cosign that you can use, and [With
    `scratchsmith verify`](verifying.md#with-scratchsmith-verify) the other options.

### Push with no signature

To push with no signature, log in first and set the `push` input:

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

## Write an SBOM in the workflow

`sbom: true` needs syft, which a GitHub-hosted runner does not have. Install it in an earlier step:

```yaml
- uses: anchore/sbom-action/download-syft@<sha>    # pin it, as with every action
- uses: schubydoo/scratchsmith@v<ver>
  with:
    binary: ./dist/app
    sbom: true                 # writes sbom.json
```

## Set metadata, a scan gate and a size limit

Ten inputs take **one value per line**: `cmd`, `env`, `label`, `healthcheck`, `add-file`,
`add-binary`, `locale`, `include`, `deny`, and `require`. Set image metadata, gate on vulnerabilities, or cap
the size:

```yaml
- uses: schubydoo/scratchsmith@v<ver>
  with:
    binary: ./dist/app
    env: |
      LOG_LEVEL=info
    workdir: /data
    label: |
      org.opencontainers.image.source=https://github.com/you/app
      role=api
    healthcheck: |
      ${{ github.workspace }}/dist/app
      --health
    scan: true
    scan-fail-on: high        # needs grype on the runner, see Security gates in GitHub Actions
    max-size: 25MB
```

To install grype, see
[Security gates in GitHub Actions](check-image.md#security-gates-in-github-actions).

From v2.7.2, grype does not read a `.grype.yaml` of your repository. Only its `fail-on-severity` still counts, like
`scan-fail-on`. To have grype read the whole file, set `GRYPE_CONFIG: .grype.yaml` in the `env` of the
step. See [The configuration of syft and grype](check-image.md#the-configuration-of-syft-and-grype).

The binary is staged at its real absolute path on the runner, and that path is also the default
entrypoint. So a healthcheck or `entrypoint` has to name that path, not a short one like `/app`.

## Pack a musl or an arm64 program

A dynamic musl binary (x86_64 or arm64) packs the same way as a glibc one. Without
`sysroot`, `pack` reads its libraries from the runner too, so the runner needs musl's loader at
`/lib/ld-musl-x86_64.so.1`, or `/lib/ld-musl-aarch64.so.1` on arm64. On an Ubuntu runner, install
the `musl` package in an earlier step. See [Pack a musl binary](platforms.md#pack-a-musl-binary).
musl needs scratchsmith v2.3.0 or later, and v2.11.0 or later on arm64.

To pack an arm64 binary on an amd64 runner (or the other way round), set `sysroot` to a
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
[Pack for another architecture](platforms.md#pack-for-another-architecture).
`sysroot` needs scratchsmith v2.4.0 or later, and for a musl binary v2.12.0 or later. The root is then
a musl one, such as [an unpacked Alpine image](platforms.md#a-root-from-a-distro-image). Or name that image
with `sysroot-image`.

## Run pack go in a workflow

The action packs a file. It has no input for a source, so it does not run `pack go` or
`pack github`. To pack a Go program from its module in a workflow, set up Go, install the CLI (see
[Installation](installation.md)) and run it in a `run` step, or build the program first and
pass its path as `binary`:

```yaml
- uses: actions/setup-go@<sha>    # pin it, as with every action
  with:
    go-version: stable
- uses: sigstore/cosign-installer@<sha>    # so that install.sh also checks the signature of the release
- run: |
    curl -fsSL https://raw.githubusercontent.com/schubydoo/scratchsmith/v<ver>/install.sh \
      | VERSION=v<ver> BIN_DIR="$RUNNER_TEMP/scratchsmith" bash
    echo "$RUNNER_TEMP/scratchsmith" >> "$GITHUB_PATH"
- run: scratchsmith pack go github.com/you/tool/cmd/tool@v1.4.2 --oci-archive tool.oci.tar
```

Use `pack go` only for a module you trust, with or without `--cgo`. The job log or the image
can get parts of any text file that the job can read. With `--cgo`, C code can copy any file that the job
can read into the image as a whole, for example a registry login that an earlier step wrote.
[Go and GitHub sources](pack-go.md#fetch-and-pack-a-go-module) has the details. From v2.7.0,
[`--cgo-confine`](pack-go.md#confine-the-build) limits what a build with `--cgo` can read, and keeps a
`GITHUB_TOKEN` in the job's environment from the build. From v2.11.0, it works without `--cgo` too.

`pack go` needs scratchsmith v2.5.0 or later, so `VERSION` must name v2.5.0 or a later release.
`--platform` needs v2.11.0 or later.
The script comes from that release's tag too, not `main`, so a later change to it cannot
change what the job runs.

## Inputs

From v2.7, the inputs and outputs change only additively within a major version.
[COMPATIBILITY.md](https://github.com/schubydoo/scratchsmith/blob/main/COMPATIBILITY.md) has the
rule and its exceptions.

Most inputs map to the `pack` flag of the same name. See [Configuration](configuration.md) for what
each does, and [Usage](usage.md) for the equivalent command-line recipes. A few inputs are
action-specific:

- `version` picks which release to download.
- `output` maps to `--no-build --output`.
- <a id="args"></a>`args` is the escape hatch for any flag without a dedicated input, such as
  `--oci-archive out.tar`, or `--push <ref> --sign` as in
  [Push to GHCR and sign](#push-to-ghcr-and-sign). The action handles `args` this way:
    - It splits the value on whitespace and appends the parts to the command.
    - Quotes are not honoured, so a value cannot hold a space.
    - A part with `*`, `?` or `[...]` is a file name pattern. If it matches files, it expands to their
      names, and a relative pattern starts at the workspace. Quotes are part of the pattern: `"*.toml"`
      matches only a name with the quotes in it. The expansion is deprecated since v2.10.0 of the
      action, which warns about it: 3.0 passes the pattern as written. Write the file names themselves.
      For a name with a space, use the input of the flag, such as `add-file`. A pattern that matches
      nothing is passed as written already.

<a id="empty-image"></a>

The `image` output has a value only if `pack` loads the image into docker, podman or nerdctl, which is the
default. It is empty with the `output` input, with `--no-build`, `--push` or `--oci-archive` in `args`, and
with a `--config` file that sets `push`. With an empty `image`, the `push` input fails.

<a id="push"></a>

The `push` input runs `docker tag` and `docker push`, and it cannot sign. To sign, see
[Push to GHCR and sign](#push-to-ghcr-and-sign). With `push` set, the action packs with
`--runtime docker`, also if a `--config` file sets another `runtime`. `--runtime podman` or
`--runtime nerdctl` in `args` fails the step before the pack. For podman or nerdctl, leave `push` empty
and put `--push <ref>` in `args`. On a runner where `docker` is the podman-docker shim, remove `--runtime`
from `args`.

`--config <file>` in `args` also runs that file's
[hooks](ci.md#run-your-own-steps-before-and-after-a-pack) on the runner, and their output goes
to the job log. Point it only at a file you trust: a workflow that runs on pull requests from
forks would run the fork's commands. `--no-hooks` in `args` skips them. Hooks and `--no-hooks`
need scratchsmith v2.5.0 or later.

scratchsmith v2.6.0 or later rewrites the runner's workflow commands, such as `::error::`, in its
output and in hook output, so they do nothing. A hook's `::add-mask::` line still works.
An OCI archive [on a stream](ci.md#an-archive-on-a-stream-in-github-actions) is another exception from
v2.6.5. With a `version` older than v2.6.0, nothing is rewritten.
[Workflow commands in GitHub Actions](ci.md#in-ci) has the rules, and what a hook can still do.

The action reads the JSON report, so every pack through it runs the `--packages` lookup by default. The
`report` output holds a `packages` list (or `apk_packages`) and a `timings` object. To turn the lookup
off, set the `packages` input to `none`.

| Input | Default | Description |
|---|---|---|
| `binary` | *(required)* | Path to the compiled program (ELF) to pack: static, or dynamic with glibc or, on x86_64 and arm64, musl. |
| `version` | *(the pinned tag, else `latest`)* | Which scratchsmith release to download: a tag like `v1.0.0`, or `latest`. |
| `output` | | Stage the rootfs into this directory instead of building an image (`--no-build`). The directory must be new or empty. |
| `entrypoint` | *(the binary's real path, after symlinks)* | Image `ENTRYPOINT`. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `cmd` | | Default arguments appended to the entrypoint, one per line. |
| `env` | | Image environment entries, one `KEY=VALUE` per line. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `workdir` | | Image `WORKDIR`, as an absolute path. A relative one is [deprecated](deprecations.md#relative-workdir). |
| `user` | *(empty: the non-root `65532:65532`)* | Image user `UID[:GID]`. With `1000` alone, the group is `0` (root). A root user prints a warning. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `label` | | OCI image labels, one `KEY=VALUE` per line. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `healthcheck` | | `HEALTHCHECK` in exec form, one token per line. It must name an executable in the image. See [Configure the image](configure-image.md#image-metadata-and-entrypoint). |
| `strip` | `false` | Strip symbols from the binary and libraries. A file from `add-binary` keeps its symbols, unless `pack` also stages it at the same path as a library of the image. |
| `upx` | `false` | Compress the binary with UPX (needs `upx` on the runner). With `scan-fail-on`, `sbom` or `scan`, it is [refused or deprecated](configure-image.md#compress-with-upx). |
| `smoke` | `false` | Run the built image once, and fail the job if the binary cannot start. Not with `output`, with `--push`, `--oci-archive` or `--no-build` in `args`, or with a `--config` file that sets `push`. See [Check the image](check-image.md#smoke-run-the-image). |
| `sbom` | `false` | Generate an SBOM of the packed rootfs (needs `syft` on the runner). |
| `sbom-file` | `sbom.json` | SBOM output path. Requires `sbom`, and is ignored on its own. |
| `sbom-format` | `cyclonedx-json` | SBOM format: `cyclonedx-json` or `spdx-json`. |
| `scan` | `false` | Vulnerability-scan the rootfs with grype (needs `grype` on the runner). See [Check the image](check-image.md#scan-for-vulnerabilities). |
| `scan-fail-on` | | Fail on a grype finding at or above this severity (`negligible`…`critical`). Implies `scan`. See [Check the image](check-image.md#scan-for-vulnerabilities). |
| `ca-certs` | `false` | Add the TLS CA bundle to the image. See [Configure the image](configure-image.md#add-ca-certificates-or-the-time-zone). |
| `tz` | `false` | Add the resolved local timezone to the image. See [Configure the image](configure-image.md#add-ca-certificates-or-the-time-zone). |
| `init` | `false` | Add a minimal init (tini) as pid 1 wrapping the entrypoint. See [Configure the image](configure-image.md#add-an-init). |
| `tmp` | `false` | Add an empty `/tmp`, mode `1777`, so the non-root user can write there. See [Configure the image](configure-image.md#add-a-writable-tmp). Needs scratchsmith v2.1.0 or later. |
| `add-file` | | Copy host files into the image, one `SRC:DST` per line, or a bare absolute `SRC` to keep its path. Do not add a secret this way. See [Configure the image](configure-image.md#add-a-host-file). |
| `add-binary` | | Copy host ELF programs into the image with the shared libraries they need, one per line in the form of `add-file`. A path can hold spaces. See [Configure the image](configure-image.md#add-a-program-with-its-libraries). Needs scratchsmith v2.1.0 or later. |
| `locale` | | Compiled glibc locales to stage, one name per line, such as `en_US.UTF-8`. Also set `LANG` through `env`. glibc only. See [Configure the image](configure-image.md#stage-a-locale). |
| `symlinks` | `copy-all` | What a symlink you name becomes in the image: `copy-all`, `preserve`, `copy-unsafe`, or `skip-unsafe`. See [Configure the image](configure-image.md#keep-a-symlink-as-a-symlink). |
| `include` | | Extra libraries to force-stage, one soname or path per line. See [Configure the image](configure-image.md#add-a-library-loaded-with-dlopen). A relative path with a directory in it needs scratchsmith v2.6.5 or later, and one that starts with `$ORIGIN/` needs v2.7.0 or later. |
| `sysroot` | | Read the libraries, the loader and the NSS modules under this directory instead of the runner's `/`. The path can hold spaces. See [Platforms](platforms.md#pack-against-a-sysroot). Needs scratchsmith v2.4.0 or later, and v2.12.0 or later for a dynamic musl program. |
| `sysroot-image` | | Read them from the root of this image instead, named with its digest, such as `docker.io/library/debian@sha256:...`. Not with `sysroot`. See [Platforms](platforms.md#a-root-from-a-distro-image). Needs scratchsmith v2.12.0 or later. |
| `nss` | `files,dns` | NSS modules to stage for glibc lookups, comma-separated: `files`, `dns`, or `none`. glibc only. See [Configure the image](configure-image.md#trim-the-nss-modules). |
| `packages` | `report,sbom` | Where to record the distribution packages that own the bundled files, comma-separated: `report`, `sbom`, `image`, or `none`. See [Check the image](check-image.md#name-the-packages-behind-the-bundled-files). With a 1.x `version`, the default is `report`. |
| `packages-confine` | `off` | With `sysroot` or `sysroot-image`, let the tools that read the root's package database write only in a private directory: `off`, `auto`, or `on`. If the runner cannot do that, `on` fails the pack, and `auto` warns and goes on without the limit. Both fail the pack without a `sysroot` other than `/` or a `sysroot-image`. See [Platforms](platforms.md#limit-where-the-package-tools-can-write). Needs scratchsmith v2.8.0 or later. |
| `max-size` | | If the packed image exceeds this size, such as `25MB` or `512KiB`, the job fails. See [Configure the image](configure-image.md#limit-the-size-of-the-image). |
| `deny` | | If a listed library ships, the pack fails. One per line. See [Check the image](check-image.md#gate-on-libraries). A match on the file name and each soname of a library, and on a library that you add with `add-binary` itself, needs scratchsmith v2.6.0 or later. |
| `require` | | If a listed library does not ship, the pack fails. One per line. See [Check the image](check-image.md#gate-on-libraries). |
| `push` | | Tag the built image as this registry ref and `docker push` it. Needs a prior registry login. Not with `output`. See [the rules](#push). |
| `args` | | Extra raw `pack` flags, split on whitespace (no quoting) and appended. A file name pattern that expands is deprecated. See [the rules](#args). A `--config` file passed here runs its `[hooks]` commands on the runner. |

Only if you use your own Sigstore mirror:

- Do not set `TUF_MIRROR` or `TUF_ROOT` for the step of the action. If the variable does not work or serves
  another Sigstore, the check of a good scratchsmith release fails. The error names the variable. Set it only
  on other steps.
- A mirror from `cosign initialize --mirror` on a self-hosted runner has the same effect. Only then, set `TUF_ROOT`
  to an empty folder for the step of the action, so that cosign uses the public Sigstore there. Sign with your
  own mirror in a later step.

## Outputs

| Output | Description |
|---|---|
| `image` | The loaded image tag. It is empty when the action [loaded no image](#empty-image). |
| `rootfs` | The staged rootfs directory. When an image was built instead, this is empty. |
| `report` | The full pack report as JSON. |
