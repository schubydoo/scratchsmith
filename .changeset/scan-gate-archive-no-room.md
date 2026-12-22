---
default: security
---

#### `--scan-fail-on` fails when grype or syft had no room to unpack an archive

syft and grype unpack archives, such as a jar, in `$TMPDIR`. When one does not fit, they leave it out and exit 0, so up to 2.6.5 the gate could pass an image with a vulnerable library in it. Now `pack` finds this in their log and, as a security exception, [exits 1](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-archive-without-room), not 0. Set `TMPDIR` to a directory with more room.
