---
default: patch
---

#### The note on `glibc-hwcaps` copies is right with an `--include` of one

The note of `pack` and `graph` on a library with a `glibc-hwcaps` copy said that the image leaves these copies out, also if `--include` added one. It now says that the image has none unless you add one.
