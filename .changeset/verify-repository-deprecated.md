---
default: deprecated
---

#### `verify` with a signature from another repository than the identity names

If the issuer is that of GitHub Actions and cosign does not confirm the repository that the identity names, `verify` now prints a warning, and the exit code stays the same. 3.0 refuses the image. If another repository signs it, name that one with `--certificate-github-workflow-repository`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#verify-other-repository).
