---
default: patch
---

#### `pack` warns about an archive that syft or grype cannot read

syft and grype leave out the packages in a damaged archive, such as a jar that is cut short, and report no error. This includes an archive inside another one. The report of `pack` now has a warning about it, with `--sbom`, `--scan` and `--scan-fail-on`. The exit code does not change.
