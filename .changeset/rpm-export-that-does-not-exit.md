---
default: patch
---

#### `--packages` no longer waits forever for an `rpmdb` that does not exit

Up to 2.6.2 the pack waited with no limit for an `rpmdb --exportdb` that ended its output but
did not exit. Now scratchsmith stops it after 5 seconds. With `--packages sbom` or `image`,
the pack then fails and says that `rpmdb` did not exit, and with the default `--packages` the
pack goes on without package records in the SBOM. When `rpmdb` prints a bad header list and
then exits with an error by itself, the error now gives its exit status instead of saying that
scratchsmith stopped it.
