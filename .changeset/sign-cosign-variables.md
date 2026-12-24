---
default: patch
---

#### `--sign` no longer lets a cosign variable change what it signs or skip the upload

`pack --push --sign` and `index --sign` now run cosign without `COSIGN_UPLOAD`, `COSIGN_PAYLOAD`, `COSIGN_ATTACHMENT` and, for the SBOM attestation, `COSIGN_NO_UPLOAD`. Through 2.7.3, a run with one of them could report a signature or an attestation that was not in the registry. `COSIGN_KEY` and the other variables still reach cosign.
