---
default: security
---

#### `--sign` attests the SBOM that `pack` made

Up to 2.7.2, `pack --push --sign --sbom` gave cosign the file at the SBOM path after the push, so a change to that file in the meantime also changed the signed attestation. Now cosign gets a private copy of the SBOM that `pack` made, for the default `sbom.json` and for `--sbom-file`. The file at the SBOM path is written as before. The copy is in a private folder in `$TMPDIR`. As a security exception, if your cosign runs in a container that cannot read that folder, the pack now exits `1` after the push, with the image signed but the SBOM not attested. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sign-with-a-private-sbom).
