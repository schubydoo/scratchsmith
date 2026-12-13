---
default: deprecated
---

#### `--upx` with `--sbom` or `--scan`

`--upx` (or `upx = true`) with `--sbom`, `--scan` or `--scan-fail-on` now prints a deprecation warning. syft and grype read the compressed program, so they can miss what it was built from. For a Go program with `--scan-fail-on`, the pack is now refused instead (see Security). If you need an SBOM or a scan, pack without `--upx`.
