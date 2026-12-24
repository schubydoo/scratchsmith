---
default: patch
---

#### An image with two copies of a library loads the one that `pack` found

If a glibc image holds two copies of a library, such as one that `--add-binary` brings, the packed program could load the other copy in the image than on the host. Now the image's loader cache leads each program to the copy that `pack` found for it. If two programs need different copies from the cache, both get the packed binary's, and `pack` warns. If a 32-bit and a 64-bit library share a soname and a directory, the cache now names the right type on every file system of `$TMPDIR`, so the program can open the library.
