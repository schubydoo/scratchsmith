---
default: minor
---

#### A scan gate warns if a package database was not read

With `--scan-fail-on` or another severity limit, `pack` now prints a deprecation warning in three more cases in which the scan can miss the packages. An I/O error hides the package database, the only one is behind a link out of the `--sysroot` root that gave no such warning before, such as one through another link, or `pack` read only the rpm one of two databases and `rpm` names no package, not even for the C library. The exit code does not change.
