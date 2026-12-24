---
default: security
---

#### The SBOM and the scan read a kept link as the image does

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a link. Through 2.7.1, syft and grype could follow such a link to files of the host, so the SBOM and the scan could list packages that are not in the image. Now both read each link as the image does, in a second tree of the staged files. If `pack` cannot make that tree, both read the staged files as before, and the report has a warning.
