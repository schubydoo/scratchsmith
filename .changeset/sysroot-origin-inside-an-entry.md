---
default: patch
---

#### `--sysroot` reads a search path such as `/x/$ORIGIN/lib` as the loader does

For a glibc program, `pack` and `graph` kept the `--sysroot` prefix inside it, so they missed the library. It now ships in place of one of the same name that 2.6.5 took. One found only in the old place still ships, with a note.
