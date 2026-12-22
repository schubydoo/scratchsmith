---
default: patch
---

#### A default pack warns when the dpkg package records fail

Through 2.6.5, when `dpkg-query -s` failed, the default `sbom` output turned off with no word. The SBOM then had no package records, and `--scan` did not see the packages. Now the pack prints a warning that names the cause, as it does on an rpm host. The exit code does not change.
