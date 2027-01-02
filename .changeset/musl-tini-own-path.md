---
default: patch
---

#### `pack --init` on a musl host adds the libraries that tini finds by its own search path

If a dynamic tini had a RUNPATH or RPATH that led to a library, `pack` on a musl host such as Alpine only warned that musl's loader does not find it, and `/tini` did not start in the image. `pack` now adds the loader and the libraries. `--max-size`, `--deny` and `--scan-fail-on` cover them too, so such a gate can now fail.
