---
default: security
---

#### `--sign` attests the SBOM that `pack` made

Up to 2.7.2, `pack --push --sign --sbom` gave cosign the file at the SBOM path after the push, so a change to that file in the meantime also changed the signed attestation. Now cosign gets a private copy of the SBOM that `pack` made, for the default `sbom.json` and for `--sbom-file`. The file at the SBOM path is written as before. The copy is in a private folder in `$TMPDIR`, so if your cosign runs in a container, it must see that folder.
