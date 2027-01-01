---
default: deprecated
---

#### A scan gate when a package database was not read

3.0 fails a pack with a scan gate if an I/O error hides the package database, or if the only one is behind a link out of the `--sysroot` root. Up to 2.9.5, `pack` warned only about some of these links. 3.0 also fails if a dpkg database is not read beside an rpm one and `rpm` names no package, not even for the C library. Fix the cause that the warning names, or set `--packages report`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records).
