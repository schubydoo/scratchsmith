---
default: patch
---

#### Take the library that the loader of Debian and Ubuntu takes

If a library was in the multiarch directory, such as `/usr/lib/x86_64-linux-gnu`, and also in `/usr/lib` or `/usr/lib64`, `pack` and `graph` did not take the multiarch copy, as the loader of Debian and Ubuntu does. They now take it, also with `--sysroot`, so the image runs with the library that the host uses. The image of such a program can now hold another copy of a library, so a gate on its content, such as `--scan-fail-on`, can give another result. An image without such a second copy stays the same.
