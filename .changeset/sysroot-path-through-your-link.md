---
default: security
---

#### `--sysroot` stays in the root when your own link leads to a link there

Through 2.7.3, the path of the program, an `--add-binary` or an `--add-file` could lead through a link outside the `--sysroot` root to a link in the root. If that link led out of the root, `pack` and `graph` took the host's file. Now, as a security exception, they take the root's own file. If the root does not have it, they exit `1`, where they could exit `0` before. If you want the host's file, give its own path. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root). An absolute `--include` through such a link is now found in the root, where it was reported as missing.
