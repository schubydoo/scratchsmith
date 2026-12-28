---
default: patch
---

#### Take the library that the loader of Debian and Ubuntu takes

If a library was in the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, and also in `/usr/lib` or `/usr/lib64`, `pack` and `graph` took the other copy, where the loader of Debian and Ubuntu takes the multiarch one. They now search the default directories in the order of that loader, also in a `--sysroot` root of Debian or Ubuntu. The image of a program with such a library can now hold another copy of it, so a gate on its content, such as `--scan-fail-on`, can give another result. An image whose libraries each have only one copy in these directories stays the same.
