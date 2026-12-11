---
default: security
---

#### `--sysroot` finds the binary and added files inside the root

Under `--sysroot`, the binary and the `--add-binary` and `--add-file` sources used to follow a
link in the root the host's way, so an absolute or `..` link there could ship a host file in the
image. They are now followed as a chroot into the root follows them, as the libraries already
were: an absolute link starts again at the root, and `..` stops there. One whose target the root
does not have fails the pack, and `graph`, with exit `1`. A relative `PT_INTERP` is no longer read
from the working directory. It is now an unresolved dependency, with exit `1`. A `$ORIGIN` entry
in a file at the top of the root now names the root itself, not a directory beside it. On the
target system such a link names a file that is not there, so no working image depends on the old
reading. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
