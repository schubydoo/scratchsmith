---
default: perf
---

#### `--packages report` reads less from dpkg

When the pack writes no package records, as with `--packages report`, scratchsmith no longer reads each package's full dpkg record. It asks dpkg only which package owns each file, and its version.
