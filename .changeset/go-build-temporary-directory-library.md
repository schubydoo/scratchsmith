---
default: security
---

#### `pack go --cgo` takes no library through its temporary directory

A Go module can set the library search path of its cgo program. Up to 2.6.5, `pack` read `$ORIGIN` in that path from the temporary directory of the build, so `$ORIGIN/../../lib` was `/tmp/lib`. Another local user could put a library there, and it went into the image with no warning. Now `$ORIGIN` is `/usr/local/bin`, the program's directory in the image. As a security exception, a pack that finds the library only in the old place exits 1, not 0. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-through-the-directory-of-a-go-build).
