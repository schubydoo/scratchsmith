---
default: security
---

#### Under `--sysroot`, a kept `--add-file` link is read inside the root

A `--symlinks` mode other than `copy-all` keeps an `--add-file` link. Through 2.6.1,
scratchsmith read that link under `--sysroot` through the host. A directory in the root swapped
for a link to a host directory during the pack made the image carry a host link's value. A source
spelled through a host link to the root did the same with no swap. Now the link is read from its
directory inside the root.
