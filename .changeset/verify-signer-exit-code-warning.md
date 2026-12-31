---
default: minor
---

#### `verify` warns about an exit code that changes in 3.0

If `--certificate-identity` or `--certificate-oidc-issuer` is empty, or the pattern has an unmatched `)`, `verify` now prints a warning before its error. The exit code is still `1`.
