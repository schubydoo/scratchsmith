---
default: security
---

#### `pack go --cgo` takes no library through its temporary directory

Up to 2.6.5, `pack go --cgo` read `$ORIGIN` in the program's library search path from the temporary directory of the build. By default, `$ORIGIN/../../lib` was `/tmp/lib`, so another local user could put a library into the image with no warning. Now `$ORIGIN` is `/usr/local/bin`, the program's directory in the image, and as a security exception a pack that finds the library only in the old place exits 1, not 0. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-through-the-directory-of-a-go-build).
