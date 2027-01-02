---
default: patch
---

#### `pack` warns if the soname of an `--include` library leads to another file in the image

A soname link such as `libv.so.1` can lead to another file in the image than on the host: to a newer version in the same directory, or to a library of the `--sysroot` root with the same path. A program that opens that name with `dlopen` then gets the other library. Up to 2.11.0, `pack` said nothing if only an `--include` with a path named the library. It now names both files. The image and the exit code do not change.
