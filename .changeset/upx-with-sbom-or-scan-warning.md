---
default: minor
---

#### `--upx` with `--sbom`, `--scan` or `--scan-fail-on` warns

`pack --upx` (or `upx = true`) with `--sbom`, `--scan`, or, for a program that is not Go,
`--scan-fail-on`, now prints one warning line to standard error. syft and grype read the
UPX-compressed program and may not list what it was built from. The pack and its exit code are
unchanged. Write the SBOM and scan without `--upx`.
