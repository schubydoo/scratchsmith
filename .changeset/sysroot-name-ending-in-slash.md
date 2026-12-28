---
default: patch
---

#### `pack` and `graph` warn about a library or loader path that ends in `/`

With `--sysroot`, a needed library or a loader path such as `/opt/lib/libfoo.so/` was found with no warning, but no loader or kernel opens a file by such a path. `pack` and `graph` now warn that the library cannot be opened, or that the program cannot start. The exit code stays `0`.
