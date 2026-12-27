---
default: deprecated
---

#### An SBOM or a scan that can miss files or list files of the host

With `--sbom` or `--scan`, 3.0 fails the pack if it [cannot make a file readable](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sbom-of-an-unreadable-file), or [cannot make the tree that syft and grype read](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sbom-without-the-link-tree) for a kept link. Give the owner read access to the source file, or set `TMPDIR` to a writable directory with room for two copies of the image.
