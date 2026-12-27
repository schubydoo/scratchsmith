---
default: minor
---

#### With `--sysroot`, the package tools can write only in their private directory

`rpm`, `rpmdb` and `dpkg-query` read a private copy of the root's package database. On Linux 6.7 or later with Landlock on, the kernel now also stops them from writing anywhere else. On other kernels, and in a container that refuses Landlock, they run as before. The packages in the report, the SBOM and the image stay the same. [Which cases run without this limit](https://schubydoo.github.io/scratchsmith/latest/platforms/#packages-from-the-database-of-the-root) is in the docs.
