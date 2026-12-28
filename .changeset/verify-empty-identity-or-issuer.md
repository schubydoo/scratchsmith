---
default: security
---

#### `verify` refuses an empty identity or issuer

With cosign 1.x and `COSIGN_EXPERIMENTAL=1`, an empty `--certificate-identity` or `--certificate-oidc-issuer` skipped that comparison. So through 2.9.1, `scratchsmith verify` could exit `0` for another signer, for example with an unset CI variable. Now, as a security exception, it exits `1`. Set both values. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-empty-identity-or-issuer).
