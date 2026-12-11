---
default: perf
---

#### A pack with only the `--packages` report skips the package records

When the pack writes no package records, such as with `--packages report`, scratchsmith asks
dpkg which package owns each file and its version, and no longer reads each package's full record
with `dpkg-query -s`, as the rpm lookup already did.
