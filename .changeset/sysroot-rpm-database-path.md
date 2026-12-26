---
default: patch
---

#### Name the packages of a `--sysroot` root whose rpm database is at another path

Distributions keep the rpm database at different paths. Through 2.7.6, `pack` looked under the root only at the path that this host's `rpm` uses, so the report gave `null` for a Rocky Linux 9 root on a Fedora host, and for any rpm root on Ubuntu 24.04. The SBOM and the scan did not see the packages either. Now the report, the SBOM and the scan do, so a `--scan-fail-on` gate also checks them.
