---
default: patch
---

#### `pack --sysroot` handles a search path that spells the root's own path

A program can hold the path of the `--sysroot` root on the host in its search path, such as `/build/root/opt/b`. The image has no such directory, so there the loader finds the library only through `ld.so.cache`. Through 2.7.5, `pack` did not count that, so if another program had its own copy of the library, this one could load that copy with no warning. Now the cache leads to the right copy if only one of the programs needs the cache. If both need it, one of them still gets the other's copy, which can be another program than through 2.7.5, and `pack` warns. The same holds for a program with `$ORIGIN` that `--add-binary` puts at its host path, prefix included.
