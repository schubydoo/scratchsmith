---
default: security
---

#### Under `--sysroot`, the loader is read only through the in-root walk

With `--sysroot`, scratchsmith finds the program interpreter (`PT_INTERP`) inside the root.
Before, it then walked that path again by the host's rules to read the file. A link swapped in
between the two walks sent that read to a host file outside the root. Now the loader is checked,
read and staged at the one path that the in-root walk found.
