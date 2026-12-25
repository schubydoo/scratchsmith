---
default: patch
---

#### `lint` and `pack` read each symbol name as the loader does

The loader reads the name of a function up to its end, also where it lies past the declared size of the string table. Through 2.7.4, scratchsmith stopped at that size. So for a crafted file, `lint` could report `Canary: no` or `Fortify: no` for a program that has them, and `pack` could leave out its `dlopen` warning. Now both read the whole name, unless the file does not settle which bytes the loader finds there. Files from a normal linker give the same report as before.
