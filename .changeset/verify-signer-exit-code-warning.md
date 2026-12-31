---
default: minor
---

#### `verify` warns about an exit code that changes in 3.0

When `verify` refuses an empty `--certificate-identity` or `--certificate-oidc-issuer`, or a pattern with an unmatched `)`, with exit code `1`, it now prints a warning first. The exit code does not change. With `--sbom`, another error can come first, and then there is no warning.
