---
default: security
---

#### `--sysroot` takes no host file through a link in the root, also beside the program

Through 2.7.4, a relative `--include`, or a library that a program outside the `--sysroot` root finds through `$ORIGIN` or needs by a relative path, could go through a link in the root to a host file. `pack` (also `pack go`) and `graph` took that file. Now, as a security exception, they follow such a path from that link on as in a chroot of the root. If they do not find the library that way or, for `$ORIGIN`, in a later directory of the search, they exit `1`, where they exited `0` before. If you want the host's file, use a path that goes through no link in the root. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-path-that-leads-out-of-the-root).
