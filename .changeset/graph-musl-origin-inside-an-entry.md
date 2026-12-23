---
default: patch
---

#### `graph --sysroot` reads a search path such as `/x/$ORIGIN/lib` as musl's loader does

For a musl program, `graph` kept the `--sysroot` prefix inside such a path. So up to 2.7.0 it could report a library missing and exit `1`, although the program starts in that root. Now it reads `$ORIGIN` as the directory in the root, as `pack` and `graph` already do for a glibc program.
