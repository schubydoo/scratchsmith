---
default: patch
---

#### The loader cache of another architecture lists a library such as `plugin.so`

In an image for another architecture than the host's, `/etc/ld.so.cache` left out a library whose soname is no usual library name, such as `plugin.so`, if a copy with that name was beside it. A program then did not find `plugin.so` by its name in a directory that the loader does not search by itself, such as `/opt/lib`. The cache now lists it, as `ldconfig` does.
