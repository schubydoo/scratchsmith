---
default: perf
---

#### `--packages` asks `rpm` about several files at once

Through 2.6.1, `--packages` on an rpm host asked `rpm` about one file at a time. Now up to 8
queries run at the same time, and the default `sbom` retry does not ask again. On a Fedora 44
host, a report for 183 files went from about 1.8 s to about 0.25 s. The packages, the SBOM and
the image do not change.
