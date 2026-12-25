---
default: security
---

#### `--sysroot` reads the program and added files in the root, also through your own link

Through 2.7.3, the path of the program, an `--add-binary` or an `--add-file` could lead through a link outside the `--sysroot` root to a link in the root. If that link led out of the root, `pack` and `graph` took the host's file. Now, as a security exception, they take the root's own file, or exit `1` where they could exit `0` if the root does not have it. If you want the host's file, give its own path. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root).
