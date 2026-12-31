---
default: minor
---

#### `pack github` takes more signer patterns if cosign was built with a release of Go from 1.26.0 on

`--asset-certificate-identity-regexp` now takes a pattern such as `^([Bb]c|B)$`, with one letter in both cases in an alternative, if `cosign version --json` names such a release. With any other cosign, or none, such a pattern still exits `2` before the download, because an older Go may match another identity with it.
