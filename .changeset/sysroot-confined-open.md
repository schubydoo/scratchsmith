---
default: security
---

#### Under `--sysroot`, a link swapped in during the pack reads no host file

With `--sysroot`, scratchsmith finds the loader and each library by a walk inside the root. Through 2.6.0, it then opened each of them through the host. So a directory swapped for a link to a host directory after the walk made it stage a host file. Now each open keeps every link inside the root, through the kernel's `openat2` call or the same walk on an older kernel. The loader is checked from that one read. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#a-sysroot-path-that-leads-out-of-the-root).
