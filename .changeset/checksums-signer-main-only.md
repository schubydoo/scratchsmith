---
default: security
---

#### `install.sh` and the GitHub Action accept only checksums signed from the `main` branch

Through 2.6.5, the check of the signature on `checksums.txt` accepted the release workflow on any branch. So someone who can push a branch to the repository could probably sign a file that passes. Now the check accepts only the workflow on `main`, which signed every release so far. If you copied the `cosign verify-blob` command from [Verifying releases](https://schubydoo.github.io/scratchsmith/latest/verifying/), copy it again. The `gh attestation verify` command on that page now accepts only `main` too, so copy that one again as well.
