---
default: patch
---

#### The error on an SBOM with a private path names the right folder

If syft writes the path of the pack's private folder into the SBOM in a form that scratchsmith does not know, `pack --no-build --sbom` fails. The error named the output directory as that private folder. It now names the private folder itself, whose name is in the SBOM. The exit code stays `1`.
