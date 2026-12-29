---
default: patch
---

#### Fail if an I/O error hides a package database that you asked for

If the disk or a network share gave an error for a package database, `pack` could take it for missing, for example a dpkg database beside an rpm one. With an explicit `--packages image`, or `--packages sbom` with `--sbom` or `--scan`, it then exited `0` with packages missing. It now exits `1` and names the path. Without the explicit option, it only warns.
