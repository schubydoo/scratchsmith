---
default: patch
---

#### A repeated search path and the loader's own name are read as the loader reads them

If a file has more than one `DT_RPATH` or `DT_RUNPATH` list, glibc uses only the last one. Through 2.7.4, `pack` and `graph` searched the lists in order for a glibc program, so they could take another copy of a library than the loader does. Now they search the last list first, and an earlier one only for a library that nothing else finds. `pack` then prints a `note:`. The loader also reads its own name at the memory address of `PT_INTERP`, and `pack` and `graph` now read it there too, because the loader takes a needed library of that name for itself, and musl's loader finds its search path file by it.
