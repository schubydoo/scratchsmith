---
default: patch
---

#### Warn about an owner that `dpkg-query` does not name in a usable way

The package that owns a file can have no architecture in the dpkg database, or a name with an unusual character such as `_`. Through 2.7.6, `pack` left it out of the report, the SBOM and the scan with no word about it. Now `pack` prints a warning, and the exit code stays the same.
