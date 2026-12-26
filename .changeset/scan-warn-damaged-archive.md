---
default: patch
---

#### `pack` warns about an archive that syft or grype cannot read

syft and grype leave out the packages in an archive that they cannot read, such as a jar with a wrong checksum, and exit `0`. This includes an archive inside another one. When they report such an archive in their log, the report of `pack` now has a warning about it, with `--sbom`, `--scan` and `--scan-fail-on`. The exit code does not change.
