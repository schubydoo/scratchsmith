---
default: patch
---

#### `--packages` no longer waits forever for an `rpmdb` that ends its output but does not exit

Through 2.6.2, the pack waited with no limit for an `rpmdb --exportdb` that ended its output but did
not exit. Now, if it has not exited 5 seconds after its output ends, scratchsmith stops it. A pack
that needs the package records then fails and says why: `--packages image`, or `--packages sbom`
with `--sbom` or `--scan` on. With the default `--packages`, the pack goes on without package
records in the SBOM. When `rpmdb` prints a bad header list and then fails by itself, the error now
names the bad output and that failure. In 2.6.2 it said that scratchsmith stopped `rpmdb`.
