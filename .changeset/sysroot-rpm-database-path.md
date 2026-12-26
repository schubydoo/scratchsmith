---
default: patch
---

#### Name the packages of a `--sysroot` root whose rpm database is at another path

Distributions keep the rpm database at different paths, for example Rocky Linux 9 and Fedora. Through 2.7.6, `pack` looked under the root only at the path that this host's `rpm` uses. On a Fedora host, a Rocky Linux 9 root gave `null` in the report, and the SBOM and the scan saw no packages. Now `pack` finds the database, so a `--scan-fail-on` gate also checks these packages.
