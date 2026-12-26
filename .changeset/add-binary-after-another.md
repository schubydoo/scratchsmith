---
default: patch
---

#### Pack an `--add-binary` library that needs another one only by its soname

If an added library needs another added one that no search finds, `pack` failed with `unresolved dependencies`. But a glibc program can often use both if it opens the needed one first. If `pack` finds such an order, the pack now works, and a warning names the library to open first. A musl image still fails, because musl does not look at the soname.
