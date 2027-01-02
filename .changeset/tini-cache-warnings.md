---
default: patch
---

#### `pack --init` gives the warnings about the loader cache that comes with a dynamic tini

With a static program, only a dynamic tini brings a loader, its libraries and `/etc/ld.so.cache` into the image. `pack` then lost the warnings about that cache, such as the one on a library that tini has only from a `glibc-hwcaps` directory, which can crash on an older CPU. They are now in the report. The image and the exit code do not change.
