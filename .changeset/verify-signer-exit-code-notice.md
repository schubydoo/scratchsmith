---
default: deprecated
---

#### Exit code `1` of `verify` for an empty or invalid signer

In 3.0, `verify` exits `2`, not `1`, if `--certificate-identity` or `--certificate-oidc-issuer` is empty, or if the `--certificate-identity-regexp` pattern has an unmatched `)`. A pattern that only cosign refuses still exits `1`. If a script reads the exit code, let it also take `2` as a failure. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-exit-code-that-changes-in-30).
