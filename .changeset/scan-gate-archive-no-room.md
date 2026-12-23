---
default: security
---

#### `--scan-fail-on` fails when grype could not unpack or copy a file of the image

grype unpacks archives, such as a jar, in `$TMPDIR`, and copies other files of the image there, such as the package database of an RPM system. When one does not fit, or, with `--no-build`, `$TMPDIR` is missing or read-only, it leaves the file out and exits 0, so up to 2.6.5 the gate could pass an image with a vulnerable library in it. Now, when grype's log shows this, `pack` [exits 1](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-file-not-checked) as a security exception, not 0. Set `TMPDIR` to a writable directory with more room.
