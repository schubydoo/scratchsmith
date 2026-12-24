---
default: security
---

#### The SBOM and the scan read a kept link as the image does

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a link. Through 2.7.1, syft and grype could follow such a link to files of the host, so the SBOM and the scan could list packages that are not in the image. Now both read each link as the image does, in a second tree of the staged files. If `pack` cannot make that tree, both read the staged files as before, and the report has a warning. But if a kept link then has a `..` part in its value, grype can miss files of the image, so a pack with `--scan-fail-on` exits `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-with-a-dot-dot-link).
