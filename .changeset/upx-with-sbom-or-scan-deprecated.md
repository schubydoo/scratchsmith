---
default: deprecated
---

#### `--upx` with `--sbom` or `--scan` is deprecated

syft and grype read the UPX-compressed program and may not list what it was built from. The
pair still packs, prints a warning on standard error, and 3.0 refuses it. This covers
`--scan-fail-on` on a program that is not Go, which 2.6.0 refuses for a Go program. Write the
SBOM and scan without `--upx`.
