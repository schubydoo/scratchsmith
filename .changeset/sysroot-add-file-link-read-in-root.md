---
default: security
---

#### Under `--sysroot`, a kept `--add-file` link is read inside the root

Through 2.6.1, scratchsmith read an `--add-file` link that `--symlinks` keeps through the host.
When a directory in the root was a link to a place the root does not have, the image
carried a host link's value. A directory swapped for such a link during the pack did the same.
Now the link is read from its directory inside the root, and such a source fails the pack with
exit `1`.
