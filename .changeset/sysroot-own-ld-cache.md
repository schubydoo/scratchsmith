---
default: minor
---

#### A `--sysroot` image no longer depends on the `ldconfig` of the host

For a glibc program of the host's architecture, `pack --sysroot` now writes `/etc/ld.so.cache` itself on x86_64 and arm64. Up to 2.10.0, another glibc version on the host gave the image another digest. The digest of these images changes once. With a library from a `glibc-hwcaps` directory, such as by `--include`, `pack` still runs `ldconfig`.
