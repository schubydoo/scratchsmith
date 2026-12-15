---
default: perf
---

#### `--packages` asks `rpm` about several files at once

On an rpm host, `--packages` now asks `rpm` about up to 8 files at the same time, not one at a
time. On rpm 4.11, which has no `rpmdb --exportdb`, the default `sbom` no longer asks `rpm` a
second time. On a Fedora 44 host, a report for 183 files went from about 1.8 s to about 0.25 s.
The packages, the SBOM and the image do not change.
