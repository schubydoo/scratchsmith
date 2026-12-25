---
default: patch
---

#### A repeated search path and the loader's own name are read as the loader reads them

If a file has several `DT_RPATH` or several `DT_RUNPATH` entries, glibc uses only the last one. Linkers write one, but through 2.7.4, `pack` and `graph` searched all of them for a glibc program, so they could take another copy of a library than the loader does. If only an earlier entry leads to a library, they now report it as missing and exit `1`, where they exited `0` for an image that could not start. The loader also reads its own name at the memory address of `PT_INTERP`, and `pack` and `graph` now read it there too.
