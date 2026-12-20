---
default: patch
---

#### A default pack warns when the rpm package records fail for a reason other than rpm 4.11

Through 2.6.3, a failure of the rpm package records turned the default `sbom` output off with no word. The SBOM then had no package records, and `--scan` did not see the packages. Now the pack prints a warning that names the cause. Such a cause is, for example, a header list that scratchsmith cannot parse or an `rpmdb` that does not exit. Only rpm 4.11, which has no `rpmdb --exportdb`, stays quiet, and the exit code does not change.
