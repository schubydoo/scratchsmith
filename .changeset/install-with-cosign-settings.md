---
default: patch
---

#### `install.sh` and the GitHub Action check the release also when `COSIGN_KEY` is set

cosign reads its options from environment variables such as `COSIGN_KEY`. Through 2.7.3, a job that set one for its own signing could make `install.sh` and the GitHub Action refuse a good scratchsmith release, and `install.sh` said that the binary may be tampered with. Now both ignore the `COSIGN_` and `SIGSTORE_` variables when they check the release, except `COSIGN_TRUSTED_ROOT`, which a host without access to Sigstore needs. The rest of the job still sees them.
