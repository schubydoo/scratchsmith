---
default: patch
---

#### `--sysroot` reads a search path such as `/x/$ORIGIN/lib` as the loader does

`pack` and `graph` kept the `--sysroot` prefix inside it, so they missed the library. One found only in the old place still ships, with a note.
