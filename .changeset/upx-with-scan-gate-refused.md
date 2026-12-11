---
default: security
---

#### `--upx` with `--scan-fail-on` is a usage error

grype may not read the Go modules inside a UPX-compressed program, so a `--scan-fail-on` gate on
it could pass vulnerabilities that it never counted. `pack` now refuses `--upx` (or `upx = true`)
with `--scan-fail-on` (or `scan-fail-on`) and exits `2`.
