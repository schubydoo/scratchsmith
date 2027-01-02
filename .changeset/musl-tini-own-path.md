---
default: patch
---

#### `pack --init` adds the libraries that a tini built with musl finds by its own search path

If a dynamic tini built with musl, such as on Alpine, had a RUNPATH or RPATH that led to a library, `pack` only warned that musl's loader does not find it, and `/tini` did not start in the image. `pack` now adds the loader and the libraries. `--max-size`, `--deny` and `--scan-fail-on` cover them too, so such a gate can now fail.
