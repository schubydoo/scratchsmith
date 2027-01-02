---
default: patch
---

#### The note on `glibc-hwcaps` copies is right if the image has one

The note of `pack` and `graph` on a library with a `glibc-hwcaps` copy said that the image leaves these copies out, also if `--include` or the search path of a program brought one. It now says only that Scratchsmith takes the baseline build for the library that it names.
