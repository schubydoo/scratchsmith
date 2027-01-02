---
default: patch
---

#### `pack --init` adds the libraries that a tini built with musl finds by its own search path

If a dynamic tini built with musl, such as on Alpine, had a RUNPATH or RPATH that led to a library, `pack` only warned that musl's loader does not find it, and `/tini` did not start in the image. The same happened to a library in a directory that the `/etc/ld-musl-<arch>.path` of the image did not list, because it had only the directories of the program. `pack` now adds the loader and the libraries, and that file lists the directories of both. `--max-size`, `--deny` and `--scan-fail-on` cover them too, so such a gate can now fail.
