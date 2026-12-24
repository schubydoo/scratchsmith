---
default: patch
---

#### The SBOM and the scan read a kept link as the image does

With `--symlinks preserve`, `copy-unsafe` or `skip-unsafe`, the image can hold an `--add-file` link as a link. Through 2.7.1, syft and grype could follow such a link to files of the host, so the SBOM and the scan could list packages that are not in the image. Now both read each link as the image does. The image, the `--output` tree and the warnings do not change, but a `--scan-fail-on` gate no longer counts findings of the host.
