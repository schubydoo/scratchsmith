---
default: patch
---

#### Take the library that the loader of Debian and Ubuntu takes

If a library was in more than one default directory, `pack` and `graph` took the copy in `/usr/lib64` first, then the one in `/usr/lib`, and the one in the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, last. On Debian and Ubuntu, also in a `--sysroot` root of them, they now take the multiarch copy first, as the loader there does, then `/usr/lib`, then `/usr/lib64`. The image of a program with such a library can now hold another copy of it, so a gate on its content, such as `--scan-fail-on`, can give another result. An image whose libraries each have only one copy in these directories stays the same.
