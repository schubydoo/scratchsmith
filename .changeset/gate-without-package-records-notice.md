---
default: deprecated
---

#### A scan gate that cannot see the packages

With the default `--packages` and a scan gate such as `--scan-fail-on`, 3.0 fails the pack if the package lookup or the package records fail, or if the tool that reads the package database is missing. Fix the cause that the warning names, or set `--packages report`. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records).
