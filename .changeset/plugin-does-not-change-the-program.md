---
default: patch
---

#### An `--include` library no longer changes which libraries the program gets

When an `--include` library and the program both needed a library, `pack` could search for what that library needs in the directories of the `--include` library. The image then held the wrong file: a musl program could exit `127`, and a glibc program with `DT_RPATH` could run with the wrong library. Now `pack` and `graph` resolve the program first and then each `--include` library alone, as the loader does. A pack that found every library before still finds them all.
