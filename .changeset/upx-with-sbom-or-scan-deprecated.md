---
default: deprecated
---

#### `--upx` with `--sbom` or `--scan` is deprecated

syft and grype read the UPX-compressed program and may not list the Go modules inside it. The
pair still packs, prints a warning on standard error, and 3.0 refuses it. Write the SBOM and
scan without `--upx`.
