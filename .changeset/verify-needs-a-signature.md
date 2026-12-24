---
default: security
---

#### `verify` needs a signature, not only an attestation

cosign 3 up to 3.1.5 reports success for an image that has an attestation by the signer, such as an SBOM, and no signature. Through 2.7.2, `scratchsmith verify` then exited `0`. Now, as a security exception, it reads what cosign found and exits `1` if no image signature is there, with every version of cosign. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#an-image-with-an-attestation-and-no-signature).
