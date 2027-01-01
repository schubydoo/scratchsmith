---
default: patch
---

#### The loader cache of another architecture lists a library such as `plugin.so`

In an image for another architecture than the host's, `/etc/ld.so.cache` left out a library if its soname does not start with `lib`, such as `plugin.so`, and a copy with that name was beside it. A program that opened `plugin.so` by its name then did not find it. The cache now lists it, as `ldconfig` does.
