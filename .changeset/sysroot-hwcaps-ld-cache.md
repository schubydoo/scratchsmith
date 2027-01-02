---
default: minor
---

#### A `--sysroot` image with a `glibc-hwcaps` library no longer depends on the `ldconfig` of the host

If a library that a program needs or `--include` names is in a `glibc-hwcaps` directory, `pack --sysroot` still ran the host's `ldconfig`, so another glibc version on the host gave the image another digest. On x86_64 and arm64, `pack` now writes `/etc/ld.so.cache` of such an image itself too, with the same marks for the CPU levels as a current `ldconfig`. The digest of these images, for the host's own architecture, changes once, and the image can be a few KB larger, so a tight `--max-size` can fail. No other image changes.
