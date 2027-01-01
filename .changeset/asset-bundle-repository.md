---
default: minor
---

#### `pack github` checks which repository signed a release file

With `--asset-bundle`, name the repository that the signature must come from with `--asset-certificate-github-workflow-repository`, or the same key in `[fetch]`. If it comes from another one, the pack exits `1`. Without it, if the issuer is that of GitHub Actions and cosign does not confirm the repository of the release, a new warning says so, and the exit code stays the same. The identity of a shared workflow is the same for each repository that calls it: see [The repository of a signature](https://schubydoo.github.io/scratchsmith/latest/pack-go/#the-repository-of-a-signature).
