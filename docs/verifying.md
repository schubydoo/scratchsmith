# Verifying releases

These commands check a release of scratchsmith. Put the version without its `v` in place of `<ver>`.
To check an image that you made, see
[Verifying an image you signed with `pack`](#verifying-an-image-you-signed-with-pack).

Some sections are closed at first. Select the title of a section to open it.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.6.3 or newer, and `gh`
2.68.0 or newer, signed in (`gh auth login`). The cosign package of a Linux distribution can be too old, such as
2.5.0 on Debian 13. If you use cosign 3, use 3.1.6 or later. An older cosign 3 can exit `0` for
an image that has an attestation and no signature. Unset the `COSIGN_*` variables that you
do not need: cosign reads them as options, and `COSIGN_KEY`, for example, can replace the check of the
identity.

```sh
# The archive (or linux-arm64), the checksums and their signature
gh release download v<ver> --repo schubydoo/scratchsmith \
  --pattern scratchsmith-v<ver>-linux-amd64.tar.gz \
  --pattern checksums.txt --pattern checksums.txt.sigstore.json

# 1. The signature on the checksums
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/schubydoo/scratchsmith/\.github/workflows/knope-release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 2. The checksum of each file that you downloaded
sha256sum -c --ignore-missing checksums.txt

# 3. The provenance: which workflow built the archive (for v2.1.0 and older, see below)
gh attestation verify scratchsmith-v<ver>-linux-amd64.tar.gz --repo schubydoo/scratchsmith \
  --signer-workflow schubydoo/scratchsmith/.github/workflows/release-binaries.yml \
  --source-ref refs/heads/main
```

To check the container image, you download no file:

```sh
cosign verify ghcr.io/schubydoo/scratchsmith:<ver> \
  --certificate-identity 'https://github.com/schubydoo/scratchsmith/.github/workflows/release.yml@refs/tags/v<ver>' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Each command exits `0` if its check passed.** If one fails, do not use the file or the image. If all passed, unpack
the archive as in [Release binary](installation.md#release-binary), and copy `scratchsmith` to a directory on your
`PATH`.

A tag can move after the check. So pull the image by the digest that cosign checked. It is in the output of
`cosign verify`, in the field `docker-manifest-digest`:

```sh
docker pull ghcr.io/schubydoo/scratchsmith@sha256:...
```

Each signature comes from a workflow of the scratchsmith repository:

| What | Signed by the workflow | At |
|---|---|---|
| `checksums.txt`, which covers each archive and the SBOM | `knope-release.yml` | the `main` branch |
| The provenance of the archives and the SBOM, from v2.2.0 on | `release-binaries.yml` | the `main` branch |
| The container image | `release.yml` | the tag `v<ver>` |

### The provenance and its level

The archives and the SBOM carry a SLSA build-provenance attestation, at Build Level 3 from v2.2.0 on.
The binaries are built and attested inside a reusable workflow, `release-binaries.yml`, which signs
the provenance with its own identity. The release workflow that calls it can't add steps to its jobs.
`--signer-workflow` checks for that identity, so a provenance signed by any other workflow in the
repository fails the check.

v2.1.0 and older carry Build Level 2 provenance, signed by `knope-release.yml`. For those, leave out
`--signer-workflow`. `--source-ref` accepts only a run on the `main` branch, where every release is
built, so keep it for every version.

The container image has no Build Level 3 provenance. It packs the same release binaries. It carries
its own cosign signature, and BuildKit provenance and SBOM attestations in the registry, which are
not Level 3.

`gh attestation verify` reads the attestation from GitHub. The release also carries it as
`scratchsmith.intoto.jsonl`. To check against that file, see
[Verifying from the bundle](#verifying-from-the-bundle).

### The SBOM of scratchsmith

Each release from v1.0.0 on also ships a CycloneDX SBOM of Scratchsmith's own dependency graph. That
file is `scratchsmith-v<ver>.cdx.json`, and it is listed in `checksums.txt`, so the signature and
provenance cover it too. It reflects the `Cargo.lock` graph of the `scratchsmith` package, so it
includes build- and dev-dependencies, not only the crates that link into the shipped binary. It
leaves out the fuzz harness, which shares the lockfile but does not ship. To download it:

```sh
gh release download v<ver> --repo schubydoo/scratchsmith --pattern scratchsmith-v<ver>.cdx.json
```

### Docker Hub, floating tags and pre-releases

From v2.7.0 on, `docker.io/scratchsmith/scratchsmith` holds the same images with the same digests.
The release workflow signs them there too, under the same identity, and the copy includes the
BuildKit attestations. To check an image from Docker Hub, put that name in place of
`ghcr.io/schubydoo/scratchsmith`. Nothing else in the image commands changes.

The image check accepts only the release workflow at the `v<ver>` tag. `<ver>` can be a
pre-release such as `2.6.0-rc.1`: its image is signed at its own `v2.6.0-rc.1` tag and gets only
that version tag, never `:latest` or `:X.Y`. For a floating tag such as `:latest` or `:X.Y`, accept
any `vX.Y.Z` release tag instead, with
`--certificate-identity-regexp '^https://github\.com/schubydoo/scratchsmith/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'`.
To also tie the signature to the commit that the tag names, add `--certificate-github-workflow-sha "$sha"`, with
`sha=$(gh api repos/schubydoo/scratchsmith/commits/v<ver> --jq .sha)`.

### The toolbox image

The toolbox images are signed by the same workflow, under the same identity. For `:<ver>-toolbox`, keep the identity at
`refs/tags/v<ver>`, with the bare version and no `-toolbox`. For `:toolbox` and `:X.Y-toolbox`,
use the `vX.Y.Z` pattern above. Like `:latest`, they move only for a `vX.Y.Z` release.

### Check that a file belongs to the release

GitHub signs the list of files of each release. To compare a downloaded file with that list, run
this command, which needs `gh` 2.83.0 or newer, signed in:

```sh
gh release verify-asset v<ver> scratchsmith-v<ver>-linux-amd64.tar.gz --repo schubydoo/scratchsmith
```

It shows that the file is in the release, not who built it. So run it in addition to
`gh attestation verify`, not in its place.

### Verifying from the bundle

To check the provenance against the `scratchsmith.intoto.jsonl` that ships in the release, instead
of fetching it from GitHub, download it and pass it with `--bundle`:

```sh
gh release download v<ver> --repo schubydoo/scratchsmith --pattern scratchsmith.intoto.jsonl

gh attestation verify scratchsmith-v<ver>-linux-amd64.tar.gz --repo schubydoo/scratchsmith \
  --bundle scratchsmith.intoto.jsonl \
  --signer-workflow schubydoo/scratchsmith/.github/workflows/release-binaries.yml \
  --source-ref refs/heads/main
```

`gh` still fetches Sigstore's trusted root. For a machine with no network, save it first on one
that has it, with `gh attestation trusted-root > trusted_root.jsonl`, and add
`--custom-trusted-root trusted_root.jsonl`.

## Rebuilding a release binary

Release binaries from v2.2.0 on are reproducible. For every such release, a CI job rebuilds both
binaries from the tag and checks that they match the published ones byte for byte. To run the same check
yourself, follow [REPRODUCE.md](https://github.com/schubydoo/scratchsmith/blob/main/REPRODUCE.md).

## Verifying an image you signed with `pack`

The commands above verify Scratchsmith's own **release artifacts**. To sign an image Scratchsmith
*builds* for you, `pack --push --sign` cosign-signs the pushed image by digest (keyless), and
`--sbom --sign` attaches the SBOM as a signed attestation. Both work only with `--push`, because cosign signs
an image in a registry. See [Sign the pushed image](usage.md#sign-the-pushed-image). For a program from
`pack go` or `pack github`, see also [what the signature does not say](#a-program-from-pack-go-or-pack-github).

Unless a variable such as `COSIGN_KEY` names a key, `cosign sign` and `cosign attest` run with no key, so
the signature carries the OIDC identity of whoever ran `--sign`. Verify with the identity and issuer of that signer:

| Where `--sign` ran | `--certificate-identity` | `--certificate-oidc-issuer` |
|---|---|---|
| GitHub Actions (`id-token: write`) | `https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>` | `https://token.actions.githubusercontent.com` |
| GitLab CI on gitlab.com ([`id_tokens`](ci.md#sign-the-image-on-gitlabcom) with `aud: sigstore`) | `https://gitlab.com/<group>/<project>//.gitlab-ci.yml@<ref>` | `https://gitlab.com` |
| Your terminal, signed in with Google | your email address | `https://accounts.google.com` |

For a terminal login with another provider, the identity is still your email, and the issuer is
that provider's. Sigstore's [verification cheat sheet](https://docs.sigstore.dev/quickstart/verification-cheat-sheet/)
lists them.

### With `scratchsmith verify`

`scratchsmith verify` checks the signature with cosign, which must be installed in
[a version that is new enough](#verifying-releases). A cosign before 2.6.3 does not find a signature that
cosign 3 made. The command takes cosign's names for the identity and issuer flags:

```sh
scratchsmith verify ghcr.io/you/app@sha256:... \
  --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

- **Identity:** give exactly one of `--certificate-identity` (an exact value) and
  `--certificate-identity-regexp` (a pattern). An empty identity or issuer
  [is refused](security-changes.md#an-empty-identity-or-issuer) with exit `1`, whatever version of cosign
  you have. An empty pattern exits `2`.
- **What the pattern accepts:** the pattern above ends after the `@`, so it accepts every branch and tag of
  that workflow. To accept only version tags, end it with
  `@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$`. To accept one branch, end it with `@refs/heads/main$`.
- **The start of a pattern:** it must be `^`. Without it, a longer identity that contains the pattern would
  pass too. To match text further in on purpose, write what can come before it, as in
  `^.*@example\.com$`.
- **A pattern with `|`:** write `^(a|b)$`. Each alternative matches only
  [at the start of the identity](security-changes.md#an-identity-pattern-with-an-alternative-that-is-not-anchored),
  and a `$` closes only the alternative where it stands. With such a pattern, some builds of cosign
  can accept another identity, because they
  [get the case of a letter wrong](#cosign-and-the-case-of-a-letter-in-a-pattern).
- **`--sbom`:** add it if you signed with `--sbom --sign`, with the same `--sbom-format` if you set one
  (`cyclonedx-json` is the default). It also checks the SBOM attestation, so it fails for an image
  signed with no SBOM. It and `--provenance` are refused for an index, but not for one that
  [`pack --push-docker-sbom`](usage.md#push-the-sbom-for-docker) pushed
  (from 2.12).
- **A tag:** verify reads the digest the tag points to once, and cosign checks that digest. The
  report prints it and notes that a tag can move.
- **An attestation alone** [does not pass](security-changes.md#an-image-with-an-attestation-and-no-signature),
  whatever version of cosign you have.
- **The source of the program:** from 2.12, `--provenance` also checks
  [the record of `pack --provenance`](provenance.md#check-a-record) and reports what it says.
- **An index** that `index --sign` signed: verify checks the signature on the index. It does not
  check the images that the index lists, and `--sbom` and `--provenance` are refused. The signature covers the child
  digests the index lists, so sign an index from sources given by digest, as
  [Multi-arch images](platforms.md#multi-arch-images) explains. To check the images before you sign, see
  [Check the child images](platforms.md#check-the-child-images-before-you-sign-the-index).
- **The repository:** if the signer is a shared workflow, also name
  [the repository that runs it](#the-repository-of-the-signer).
- **`COSIGN_*` variables:** cosign gets yours, for example for a private Sigstore, except those that
  [replace what `verify` checks](security-changes.md#cosign-variable-in-verify).
- **A private image:** `verify` reads the registry login from your Docker config, as `--push`
  does, under the same rules (see [Reference](reference.md#registry-connections)).

It exits `0` when every check passed. It exits `1` when a check failed or could not run (for example
the image is not found), when the identity or issuer is empty, or when the pattern is not a valid
regular expression. It exits `2` when the command line is refused for another reason. In 3.0, an empty
value and a pattern with an unmatched `)` [exit `2` too](deprecations.md#an-exit-code-that-changes-in-30).

A pass proves who signed that image digest. It does not prove that the image is safe, that
the SBOM is complete or that the provenance record is true.

<details markdown="1">
<summary markdown="block">

#### cosign and the case of a letter in a pattern

</summary>

This is only about a pattern with `|`. A cosign that was built with Go before 1.26 can get the case of a first
letter wrong. `^([Bb]c|B)` can then accept another identity, and `^(B|[Bb]c)` can miss the right one.
`cosign version` shows `GoVersion`.

Official builds of cosign get it right from 2.6.4 on, and for cosign 3 from 3.1.1 on. With an older version or
another build, use `--certificate-identity`, or start the pattern with `^(?i)` to ignore case in all of it. For
the check itself, still use [a version from the top of this page](#verifying-releases).

</details>

#### The repository of the signer

If repositories share a reusable workflow, the identity
[does not say which one](pack-go.md#the-repository-of-a-signature) the signature comes from.

From 2.12, `--certificate-github-workflow-repository you/app` has cosign check that a workflow run of `you/app`
signed the image and, with `--sbom` or `--provenance`, the attestation. Another repository, or none, exits `1`. A value that is not
`OWNER/REPO` exits `2`. Use GitHub's upper and lower case, and the name that the repository had when it signed.
Before 2.12, set `COSIGN_CERTIFICATE_GITHUB_WORKFLOW_REPOSITORY`, which 2.12 reads too if you do not pass the option.

Without both, if the issuer is that of GitHub Actions, cosign first checks the repository that the identity names.
If only that fails, `verify` warns and exits `0`, and `--verbose` shows why.
[3.0 refuses the image](deprecations.md#verify-other-repository).

A pattern names a repository only if it starts with `^https://github\.com/OWNER/REPO/`, has each `.` in the name
as `\.`, and has no `|` outside a group. The `\` in `github\.com` is optional, also before a `/`. Any other pattern
gets no such check and no warning, so add the option.

#### The `verify` JSON report

`scratchsmith verify --format json` prints one object if every check passed. A failure prints no report.

| Field | Meaning |
|---|---|
| `requested` | the reference as given |
| `image` | the digest reference that cosign checked |
| `kind` | `"image"` or `"index"`, **[open to new values](reference.md#for-scripts)** |
| `identity` | the identity or the pattern that you gave |
| `identity_is_regexp` | `true` if `identity` is a pattern, otherwise `false` |
| `issuer` | the issuer that you gave |
| `github_workflow_repository` (from 2.12) | [the GitHub repository](#the-repository-of-the-signer) that scratchsmith had cosign check and that cosign confirmed, else null, also if only the `COSIGN_*` variable named one |
| `signature` | `true`: the signature check passed |
| `attestation` | the type of the attestation that `--sbom` checked, `"cyclonedx"` or `"spdxjson"`, or null without `--sbom` |
| `provenance` (from 2.12) | null without `--provenance`, else a list of what [the records of the signer](provenance.md#check-a-record) say, each claim once: `build_type` and `builder` (URIs, **[open to new values](reference.md#for-scripts)**), `source` as the packer gave it, and `digest`, in the form of `source.digest` in [the `pack` report](reference.md#the-pack-json-report), or null if Go's checksum database did not check the module |

### With cosign directly

What [Verifying releases](#verifying-releases) says about cosign applies here too.

```sh
IMAGE=ghcr.io/you/app:latest   # or the @sha256:... reference that the pack printed

# The signature that --sign made
cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# The SBOM attestation that --sbom --sign made (CycloneDX, the default --sbom-format)
cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
```

With `--sbom-format spdx-json`, use `--type spdxjson`. Pass a tag only if you trust it not to
move. The digest reference that the pack printed (`signed ...@sha256:...`, or the `signed` field
in `--format json`) pins the exact image. To read the attested SBOM, drop the `> /dev/null` and
decode its payload:

```sh
cosign verify-attestation "$IMAGE" --type cyclonedx <identity flags as above> \
  | jq -r .payload | base64 -d | jq .predicate
```

### A program from `pack go` or `pack github`

The signature says who packed the image, not who wrote the module or made the release file. The two
`org.opencontainers.image` labels and the SBOM's subject hold
[what the packer recorded](pack-go.md#fetch-and-pack-a-go-module). Go's checksum
database checks the module's contents when it applies (the report's `source.verified`). The SHA-256 that
the packer gave to `pack github` proves which file was packed. Neither proves that the publisher signed
off on the build. The packer can also have cosign
[check who signed the release file](pack-go.md#check-who-signed-the-file), or
[which workflow attested it](pack-go.md#check-githubs-attestation-of-the-file).

With `--provenance`, the packer attaches [a signed record of the source](provenance.md) to the image, and
`verify --provenance` checks it.
