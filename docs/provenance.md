# Provenance

A provenance record says which Go module or GitHub release file a packed program came from. Everything in it is
a claim of the one who signed it: scratchsmith writes it on the machine that packs, and whoever can sign as you can
write a false one. That is [SLSA](https://slsa.dev/spec/v1.0/levels) Build Level 1, also in GitHub Actions.

This page is for those who read a record. To attach one, see [Attach a record](#attach-a-record).

## Attach a record

From 2.12, `--provenance` (or `provenance = true` in the [configuration](configuration.md)) attaches a record to
the pushed image, as a signed attestation:

```sh
scratchsmith pack go github.com/owner/repo/cmd/tool@v1.4.2 --push ghcr.io/you/tool:v1.4.2 --sign --provenance
```

- It needs `--push`, `--sign` and a program from a source: [`pack go`](pack-go.md#fetch-and-pack-a-go-module),
  [`pack github`](pack-go.md#fetch-and-pack-a-github-release-file) or `[fetch]`. Without one of these, the pack
  exits `2` before the build or the download.
- It needs cosign 2.2.1 or later. With an older one, the pack exits `1` and pushes nothing.
- If the attestation fails after the push, the pack exits `1`. The image is then pushed and signed.
- A second pack of the same image adds a second record. With `--push-docker-sbom`, it does so only if the index is
  the same too.
- The [GitHub Action](github-action.md) has no input for it, because it packs a finished binary, which has no source.

**Who can read a record.** Whoever can read the image in its registry. So with a public image, the path and version
of a private module, or the name of a private repository and its release file, become public.

By default, cosign also sends the record to Sigstore's public transparency log. The log keeps and shows only the
identity of the signer, the signature and hashes, for good. Someone who guesses the whole record can confirm it with
the hash. Do not set `COSIGN_REKOR_ENTRY_TYPE=intoto`: with some versions of cosign, from 2.2.3 on, the log can then
store and show the whole record.

## What a record holds

The record is the predicate of an in-toto statement, of the type `https://slsa.dev/provenance/v1`. cosign writes the
rest of the statement: the digest of the image, or of its index with `--push-docker-sbom`, and its name with the registry.

```json
{
  "buildDefinition": {
    "buildType": "https://schubydoo.github.io/scratchsmith/latest/provenance/#go-v1",
    "externalParameters": {
      "source": "github.com/owner/repo/cmd/tool@v1.4.2",
      "platform": "linux/amd64",
      "cgo": false
    },
    "resolvedDependencies": [
      {
        "name": "source",
        "uri": "pkg:golang/github.com/owner/repo@v1.4.2",
        "digest": {
          "dirHash1": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        }
      }
    ]
  },
  "runDetails": {
    "builder": {
      "id": "https://schubydoo.github.io/scratchsmith/latest/provenance/#local-v1",
      "version": {
        "go": "go1.24.4",
        "scratchsmith": "2.12.0"
      }
    },
    "byproducts": [
      {
        "name": "/usr/local/bin/tool",
        "digest": {
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
      }
    ]
  }
}
```

| Field | Meaning |
|---|---|
| `buildType` | The kind of source, which decides the fields of `externalParameters`: [`go-v1`](#go-v1) or [`github-v1`](#github-v1) |
| `externalParameters` | What the user asked for |
| `resolvedDependencies` | The entry `source` is the module or the release file. The entry `sysroot-image` is there only with [`--sysroot-image`](platforms.md#a-root-from-a-distro-image), and holds the digest of that image, without its name |
| `builder.id` | Who built: [`local-v1`](#local-v1) |
| `builder.version` | The versions of scratchsmith and, for `go-v1`, of Go |
| `byproducts` | The path of the program in the image, and the SHA-256 of that file, after `--strip` and `--upx` |

### `go-v1`

A Go program that `pack go` built from its module.

- `externalParameters`: `source` is the package and version as given, `platform` is the platform of the program, and
  `cgo` says if cgo was on.
- `source` in `resolvedDependencies`: the module as a package URL. `dirHash1` is the `h1:` hash of the module, as in
  `go.sum`, but in hex and not in base64. It is there only if Go's
  [checksum database](pack-go.md#fetch-and-pack-a-go-module) confirmed it.

### `github-v1`

A file of a GitHub release that `pack github` downloaded.

- `externalParameters`: `source` is the repository and tag as given, `asset` is the release file, and `member` is the
  program in the archive, if the file is one.
- `source` in `resolvedDependencies`: the address of the release file, and the SHA-256 that the download had to match.

### `local-v1`

scratchsmith, on the machine of the one who signed. Nothing but the signature vouches for that machine.

## What a record does not say

- **What was checked.** scratchsmith checked the hash of the release file, the digest of the `--sysroot-image` image
  and, if the record has one, the hash of the module. It has none if
  [Go's checksum database did not check the module](pack-go.md#fetch-and-pack-a-go-module), such as with
  `GOSUMDB=off`. scratchsmith only reports the rest, such as the version of Go.
- **Other files in the image.** The record is about the program. The [SBOM](check-image.md#write-an-sbom) lists the
  libraries.
- **Who made the release file.** With [`--asset-bundle`](pack-go.md#check-who-signed-the-file) or
  [`--asset-attestation`](pack-go.md#check-githubs-attestation-of-the-file), `pack github` checks that. The result is
  in the report of the pack, and not in the record.
- **Where and when it was packed.** The record holds no time, no host or user name, no path of the machine, no
  environment variable, and no value of `--env` or `--label`.

## Check a record

`scratchsmith verify --provenance` checks the signature of the image and that the same signer attached a record. Give
[the identity and issuer of the signer](verifying.md#verifying-an-image-you-signed-with-pack):

```sh
scratchsmith verify "$IMAGE" --provenance \
  --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

```text
verified provenance: same identity, issuer and repository
  the signer says: packed from github.com/owner/repo/cmd/tool@v1.4.2, h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
```

- It exits `1` if cosign confirms no record of `pack --provenance`. It skips a record with another `buildType`, such as
  that of buildx or GitHub, and leaves out one that it cannot read, with a warning.
- It exits `2` for an image index, which has no record. Check the digest of the image. The exception is an index
  that [`pack --push-docker-sbom`](usage.md#push-the-sbom-for-docker) pushed. With `--provenance`, the record is on
  that index, so give its digest.
- It does not compare the source with anything. To demand one, read `provenance` in
  [the JSON report](verifying.md#the-verify-json-report). It is a list, because a second pack of the same image, such as from
  another release with the same program, adds a record:

```sh
scratchsmith verify "$IMAGE" --provenance --format json ... \
  | jq -e 'any(.provenance[]; .source == "github.com/owner/repo/cmd/tool@v1.4.2")'
```

- It reads up to 16 MiB of records and up to 100 different ones. Past that, it exits `1`.

`cosign verify-attestation` prints each record whole:

```sh
cosign verify-attestation "$IMAGE" --type slsaprovenance1 \
  --certificate-identity-regexp '^https://github\.com/you/app/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r .payload | base64 -d | jq .predicate
```

Another tool can attach a record of this type too, with another `buildType`.
