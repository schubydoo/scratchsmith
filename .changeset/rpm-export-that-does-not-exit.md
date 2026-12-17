---
default: patch
---

#### `--packages` no longer waits forever for an `rpmdb` that ends its output but does not exit

Up to 2.6.2, the pack waited with no limit for an `rpmdb --exportdb` that ended its output but
did not exit. Now scratchsmith stops it after 5 seconds, and a pack that needs the package
records (`--packages sbom` or `image`) fails and says why. With the default `--packages`, the
pack goes on without package records in the SBOM. When `rpmdb` prints a bad header list and
then fails by itself, the error now reports that failure. In 2.6.2 it said that scratchsmith
stopped `rpmdb`.
