---
default: patch
---

#### A `glibc-hwcaps` copy no longer hides the baseline copy of a library

An image can have a library from a `glibc-hwcaps` directory, such as `glibc-hwcaps/x86-64-v4`, and its baseline copy from another directory, by `--include` or because a program needs it. If scratchsmith finds an order of the library directories for it, a program that opens the library by name now gets the baseline on a CPU without that level. With 2.10.0, it could get the other copy there and crash. A CPU with the level can now get the baseline where 2.10.0 gave it the faster copy. In such an image, `/etc/ld.so.conf` and `/etc/ld.so.cache` can change.
