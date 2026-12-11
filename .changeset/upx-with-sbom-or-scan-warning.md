---
default: minor
---

#### `--upx` with `--sbom`, `--scan` or `--scan-fail-on` warns

`pack --upx` (or `upx = true`) with `--sbom` or `--scan`, for any program, or with
`--scan-fail-on` for a program that is not Go, now prints one warning line to standard error. A
Go program with `--scan-fail-on` is refused instead, with exit `2`; see Security.
syft and grype read the UPX-compressed program and may not list what it was built from. The pack
and its exit code are unchanged. Write the SBOM and scan without `--upx`.
