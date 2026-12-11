---
default: deprecated
---

#### `--upx` with `--sbom`, `--scan` or `--scan-fail-on`

`--upx` (or `upx = true`) together with `--sbom` or `--scan`, or with `--scan-fail-on` for a
program that is not Go, is deprecated, with a warning on standard error, and 3.0 will refuse it.
syft and grype read the compressed program and may not list what it was built from. For a Go
program, `--upx` with `--scan-fail-on` is already refused; see Security. Write the SBOM and run
the scan on a pack without `--upx`. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/).
