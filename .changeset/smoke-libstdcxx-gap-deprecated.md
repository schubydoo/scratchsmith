---
default: deprecated
---

#### A `--smoke` run after a libstdc++ version or `$ORIGIN/` path warning

A `--smoke` run that passes after `pack` warned of a missing libstdc++ version is deprecated, and 3.0 will fail the pack. The same goes for a warning that the image lacks a library's `$ORIGIN/` path. A missing glibc version has had the same rule since 2.6.0. Pack on a host whose libstdc++ has the version that the warning names. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#smoke-version-gap) page has the detail.
