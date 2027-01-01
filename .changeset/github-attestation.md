---
default: minor
---

#### `pack github` checks GitHub's attestation of a release file

Use `--asset-attestation`, or `asset-attestation = true` in `[fetch]`, with `--asset-certificate-identity` or its pattern form. cosign 2.6 or later then checks that a workflow run of the repository that you named, with that identity, attested the file. If not, the pack exits `1`. The JSON report lists `github-attestation` in `source.verified`. The repository must be public when the file is built. See [Check GitHub's attestation of the file](https://schubydoo.github.io/scratchsmith/latest/pack-go/#check-githubs-attestation-of-the-file).
