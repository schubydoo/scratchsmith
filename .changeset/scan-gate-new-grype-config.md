---
default: security
---

#### `--scan-fail-on` fails if a grype configuration is added during the scan

If grype starts in the directory of the pack, it can read a configuration, such as `.grype.yaml`, that is added there during the scan, and that can hide findings. Now, as a security exception, a pack with `--scan-fail-on` exits `1` if such a file is new there when grype ends, where it exited `0` before. The same holds for an entry that a grype before 0.104 can read in place of the image. Other packs with `--scan` or `--sbom` warn. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-project-entry-that-grype-reads-in-place-of-the-image).
