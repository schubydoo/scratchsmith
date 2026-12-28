---
default: patch
---

#### A skipped `--add-file` link does not block the package records

With `--symlinks skip-unsafe`, an `--add-file` link that `pack` left out could still block the package records, for example at `/etc/os-release`. So `--packages image` failed with exit `1`, and the default left the records out of the SBOM and the scan. `pack` now writes the records there, and `--packages image` exits `0`. A scan gate can then find more, because it sees the packages.
