---
default: security
---

#### `verify` no longer lets a cosign variable replace what it checks

Through 2.7.3, a cosign variable such as `COSIGN_KEY` or `COSIGN_CERTIFICATE_OIDC_ISSUER_REGEXP` could replace the identity, the issuer or the image that `scratchsmith verify` gives to cosign, and `verify` could exit `0` for a signer that cosign had not checked. Now, as a security exception, `verify` runs cosign without those variables, and exits `1` if the signer that you name did not sign the image. The settings for a private Sigstore, such as `COSIGN_TRUSTED_ROOT`, still work, and `COSIGN_OUTPUT=text` no longer makes `verify` fail. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#cosign-variable-in-verify).
