---
default: deprecated
---

#### A registry request that moves no data for 30 minutes

`--push`, `index` and `verify` wait without end for a registry that sends and takes no data. In 3.0, a request that moves no data in either direction for 30 minutes ends, and the command exits 1. Any data starts the time again, so a slow transfer that still moves is not cut off. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#stalled-registry-request).
