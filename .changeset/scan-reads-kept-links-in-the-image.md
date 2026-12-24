---
default: security
---

#### The SBOM and the scan read a kept link as the image does

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a link. Through 2.7.1, syft and grype could follow such a link to files of the host, so the SBOM and the scan could list packages that are not in the image. Now both read each link as the image does, in a second tree of the staged files, and a `--scan-fail-on` gate no longer counts findings of the host. If `pack` cannot put a file in that tree, as a security exception, a pack with `--scan-fail-on` exits `1`, and a pack with `--sbom` or `--scan` alone warns. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-with-a-kept-link).
