---
default: security
---

#### `--sysroot` takes no host file through a link in the root, also beside the program

Through 2.7.4, a relative `--include`, or a library that a program outside the `--sysroot` root finds through `$ORIGIN`, could reach a link in the root. If that link led out of the root, `pack` (also `pack go`) and `graph` took the host's file. Now, as a security exception, they take the root's own file, and exit `1` if the file is found nowhere, where they exited `0` before. If you want the host's file, put it beside the program, or make your link lead straight to it. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root).
