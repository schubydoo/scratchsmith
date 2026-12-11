---
default: security
---

#### `pack --smoke` fails when the loader refuses a library version

`--smoke` used to pass a run in which glibc's loader refused a library version
(`version 'GLIBC_2.38' not found`, or a version lookup error), so the program never started. That
run now fails the pack with exit `1`, and the error quotes the loader's messages. The loader
refuses before the program runs, so no working image depends on the old reading. Pack on a host
whose glibc is at least the version that the message names. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
