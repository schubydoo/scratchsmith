---
default: security
---

#### Under `--sysroot`, a kept `--add-file` link is read inside the root

Through 2.6.1, a directory in a `--sysroot` root that linked to a host directory made
scratchsmith read a kept `--add-file` link through the host. The image then carried a host link's value. A directory swapped for such a link
during the pack did the same. Now the link is read from its directory inside the root, and
such a source fails the pack.
