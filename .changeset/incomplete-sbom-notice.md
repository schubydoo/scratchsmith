---
default: deprecated
---

#### An SBOM or a scan that can miss files or list files of the host

With `--sbom` or `--scan`, 3.0 fails the pack if it [cannot make a file readable](https://schubydoo.github.io/scratchsmith/latest/check-image/#files-without-owner-read-access), or [cannot make the tree that syft and grype read](https://schubydoo.github.io/scratchsmith/latest/check-image/#links-in-the-sbom-and-the-scan) for a kept link. Give the owner read access to the source file. For a kept link, do what the warning says.
