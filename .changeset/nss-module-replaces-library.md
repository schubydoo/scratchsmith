---
default: patch
---

#### Warn if an NSS module replaces a library in the image

With `--sysroot`, a library outside the root can have the same path in the image as an NSS module of the root, such as `libresolv.so.2`. The module replaces the library, and the program can then fail to start. If the two differ, `pack` now names both. What the image holds does not change, and the exit code stays `0`.
