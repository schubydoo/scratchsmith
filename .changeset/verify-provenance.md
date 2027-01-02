---
default: minor
---

#### `verify --provenance` checks the record of `pack --provenance`

With the new flag `--provenance`, `verify` has cosign check that the same signer attached a provenance record to the image, and reports the source, its hash if there is one, and the builder that the record names. It exits `1` if there is no such record, and `2` for an image index, except one that `pack --push-docker-sbom` pushed. The JSON report has the new field `provenance`, which is `null` without the flag. A record is a claim of the signer. See [Check a record](https://schubydoo.github.io/scratchsmith/latest/provenance/#check-a-record).
