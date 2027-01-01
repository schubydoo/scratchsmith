---
default: deprecated
---

#### `--asset-bundle` with a signature from another repository

If the issuer is that of GitHub Actions and the signature is not from the repository of the release, `pack github` goes on with a warning in 2.x. 3.0 refuses the file. If another repository signs it, name that one with `--asset-certificate-github-workflow-repository`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#asset-bundle-other-repository).
