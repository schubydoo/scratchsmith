---
default: minor
---

#### `verify` checks which repository signed an image

Name the repository that the signature must come from with `--certificate-github-workflow-repository OWNER/REPO`. With `--sbom`, it must also be that of the attestation. If it is another one, `verify` exits `1`, and a value that is not `OWNER/REPO` exits `2`. The identity of a shared workflow is the same for each repository that calls it: see [The repository of the signer](https://schubydoo.github.io/scratchsmith/latest/verifying/#the-repository-of-the-signer).
