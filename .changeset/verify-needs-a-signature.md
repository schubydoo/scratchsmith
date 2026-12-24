---
default: security
---

#### `verify` needs a signature, not only an attestation

cosign 3 up to 3.1.5 reports success for an image that has an attestation by the signer, such as an SBOM, and no signature. Through 2.7.2, `scratchsmith verify` then exited `0`. Now, as a security exception, it reads what cosign found and exits `1` if cosign reports no image signature. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#an-image-with-an-attestation-and-no-signature).
