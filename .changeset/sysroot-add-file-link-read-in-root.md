---
default: security
---

#### Under `--sysroot`, a kept `--add-file` link is read inside the root

Through 2.6.1, a `--symlinks` mode other than `copy-all` keeps an `--add-file` link, and
scratchsmith read that link under `--sysroot` through the host. A directory in the root swapped for a link to a
host directory during the pack made the image carry a host link's value. Now the link is read
from its directory inside the root. Each pack also opens the root once and starts every read in
it from there.
