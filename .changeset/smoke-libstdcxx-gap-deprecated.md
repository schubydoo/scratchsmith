---
default: deprecated
---

#### A `--smoke` run after a libstdc++ version or `$` token warning

A `--smoke` run that passes after `pack` warned of a missing libstdc++ version is deprecated, and 3.0 will fail the pack. The same goes for a warning that the image lacks, on every CPU, a library needed by a name with a `$` token. A missing glibc version has had the same rule since 2.6.0. Do what the warning says. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#smoke-version-gap).
