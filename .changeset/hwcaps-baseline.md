---
default: patch
---

#### A `glibc-hwcaps` copy no longer hides the baseline copy of a library

If you add a library with `--include` from a `glibc-hwcaps` directory, such as `glibc-hwcaps/x86-64-v4`, and its baseline copy from another directory, a program that opens the library by name now gets the baseline on a CPU without that level. With 2.10.0, it could get the other copy there and crash. Only the loader cache of such an image changes.
