---
default: minor
---

#### Check who signed a GitHub release file before packing it

`pack github` can check with cosign that a release file has a signature by the signer you expect. Name the signer with `--asset-certificate-identity` or `--asset-certificate-identity-regexp`, the issuer with `--asset-certificate-oidc-issuer`, and the signature file of the same release with `--asset-bundle`. If the check fails, the pack exits `1` before it unpacks anything. The JSON report names the signer in `source.signer`, and `source.verified` then also has `cosign-identity`.
