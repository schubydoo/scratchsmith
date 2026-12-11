---
default: perf
---

#### A pack with only the `--packages` report skips the package records

When the pack writes no package records, such as with `--packages report`, scratchsmith asks
dpkg only which package owns each file and no longer runs `dpkg-query -s`, as the rpm lookup
already did.
