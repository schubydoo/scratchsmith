---
default: patch
---

#### `--add-binary` names both C libraries when a musl library does not fit a glibc image

A musl shared library in a glibc image failed the pack with an error about a `libc.so` that is not an ELF, or about an unresolved `libc.musl-x86_64.so.1`. The error now says that the library needs musl's C library, that the packed binary uses glibc, and that one image holds one libc. The exit code stays `1`.
