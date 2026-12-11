---
default: security
---

#### `--upx` with `--scan-fail-on` is a usage error for a Go program

syft and grype cannot read the Go modules inside a UPX-compressed program, so a `--scan-fail-on`
gate on a Go program could pass vulnerabilities that it never counted. `pack` now refuses `--upx`
(or `upx = true`) with `--scan-fail-on` (or `scan-fail-on`) for a Go program and exits `2`. It
finds a Go program by its Go build info, also when the program is stripped, and refuses `pack go`
before the build. A gate on any other program still runs, with the deprecation warning below.
Drop `--upx`, or gate a pack without it.
