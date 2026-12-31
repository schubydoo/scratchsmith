---
default: minor
---

#### A scan gate warns if a package database was not read

With `--scan-fail-on` or another severity limit, `pack` now prints a deprecation warning in three more cases in which the scan can miss the packages. An I/O error hides the package database, a link leads out of the `--sysroot` root to it, or `pack` read only the rpm one of two databases and `rpm` names no package, not even for the C library. The exit code does not change. In 2.9.5, the warnings of these cases did not name 3.0.
