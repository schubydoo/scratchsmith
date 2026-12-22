---
default: security
---

#### `install.sh` and the GitHub Action accept only checksums signed from the `main` branch

Through 2.6.5, the check of the signature on `checksums.txt` accepted the release workflow on any branch. So someone who can push a branch to the repository could probably sign a file that passes. Now the check accepts only the workflow on `main`, which signed every release so far. If you copied the `cosign verify-blob` command from [Verifying releases](https://schubydoo.github.io/scratchsmith/latest/verifying/), copy it again. The two `gh attestation verify` commands on that page also accept only `main` now, and they need `gh` 2.68.0 or newer.
