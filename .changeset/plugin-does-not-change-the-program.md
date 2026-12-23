---
default: patch
---

#### `pack` searches for the program's libraries before those of an `--include` library

When an `--include` library and the program both needed a library, `pack` could search for what that library needs in the directories of the `--include` library. The image then held the wrong file: a musl program could exit `127`, and a glibc program with `DT_RPATH` could run with the wrong library. Now `pack` and `graph` resolve the program first and then each `--include` library alone, as the loader does. If only the search path of an `--include` library finds a library that the program needs, the pack still passes with the same libraries as before, and `pack` and `graph` now [warn](https://schubydoo.github.io/scratchsmith/latest/usage/#library-only-an-include-finds) that the program can fail or load the wrong library.
