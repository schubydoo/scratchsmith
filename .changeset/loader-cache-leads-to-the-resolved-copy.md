---
default: patch
---

#### An image with two copies of a library loads the one that `pack` found

If a glibc image holds two copies of a library, such as one that `--add-binary` brings, the packed program could load the other copy in the image than on the host. Now the loader cache leads each program that takes the library from it to the copy that `pack` found. If one cache cannot give each program its own copy, `pack` warns. If, on an x86_64 host, a 32-bit and a 64-bit library share a soname and a directory, the cache now names the type of the one that the soname link leads to, on every file system of `$TMPDIR`. The loader now also finds a library in a directory whose name is not UTF-8.
