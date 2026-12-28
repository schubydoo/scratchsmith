---
default: patch
---

#### `pack` warns about a dpkg database that it cannot read beside an rpm one

If a host or a `--sysroot` root has a dpkg and an rpm database, and this host has no `dpkg-query`, `pack` reads only the rpm one. It now warns that the report, the SBOM and the scan can miss the dpkg packages. The exit code does not change. With `dpkg-query`, `pack` reads the dpkg database in place of the rpm one, as before.
