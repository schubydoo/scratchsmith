---
default: patch
---

#### `install.sh` and the Action name a mirror from `cosign initialize`

With a Sigstore mirror from `cosign initialize --mirror` that does not work, or that serves another Sigstore, the signature check of a good release fails. `install.sh` and the GitHub Action now name the file that sets the mirror, and say how to leave it out. The check itself is the same.
