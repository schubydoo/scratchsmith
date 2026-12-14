---
default: security
---

#### Under `--sysroot`, the resolver reads the loader and each library inside the root

Through 2.6.0, the resolver found the loader and each library by a walk inside the root, then
opened them through the host. So a directory swapped for a link to a host directory after the
walk made it read a host file. Now that read keeps every link inside the root, through `openat2`
or, where it is blocked, the same walk in scratchsmith. The read of a binary under the root is
confined the same way.
