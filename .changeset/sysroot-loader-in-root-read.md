---
default: security
---

#### Under `--sysroot`, the loader is not walked again by the host's rules

With `--sysroot`, scratchsmith finds the program interpreter (`PT_INTERP`) inside the root.
Before, it then walked that path again by the host's rules for the read, the messages and the
staged path. Now it uses the one path that the in-root walk found for all of them. This narrows
the window for a link swapped in after the walk, but does not close it.
