---
default: patch
---

#### `pack` notes a library's `glibc-hwcaps` copies

glibc 2.33 and later load a copy from a `glibc-hwcaps/<level>` subdirectory, such as `glibc-hwcaps/x86-64-v3`, on a CPU that supports that level. Scratchsmith still stages the baseline copy, so the image runs on every CPU of its arch, and `pack` now says so in a note on stderr when such a copy exists. A library found only as such a copy stays missing, with a hint that says to put a baseline build on the search path.
