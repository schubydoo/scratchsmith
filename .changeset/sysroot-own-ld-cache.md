---
default: minor
---

#### A `--sysroot` image no longer depends on the `ldconfig` of the host

For a glibc program of the host's architecture, `pack --sysroot` now writes `/etc/ld.so.cache` itself on x86_64 and arm64, so it also works on a host with no `ldconfig`. Up to 2.10.0, another glibc version on the host gave the image another digest. The digest of these images changes once, and an image can be a few KB larger, so a tight `--max-size` can now fail. If a library that a program needs or `--include` names is in a `glibc-hwcaps` directory, `pack` still runs `ldconfig`.
