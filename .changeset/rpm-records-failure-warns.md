---
default: patch
---

#### A default pack warns when the rpm package records fail for a reason other than rpm 4.11

Through 2.6.3, with the default `--packages`, a failure of the rpm package records turned the `sbom` output off with no word, so the SBOM had no package records and `--scan` did not see the packages. That is still quiet on rpm 4.11, which has no `rpmdb --exportdb`. For any other cause, such as a header list that rpm cannot read or an `rpmdb` that does not exit, the pack now prints a warning that names the cause. The exit code does not change.
