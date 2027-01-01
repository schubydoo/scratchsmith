---
default: deprecated
---

#### A registry request that moves no data for 30 minutes

`--push`, `index` and `verify` can wait without end for a registry that goes silent. In 3.0, a request for which scratchsmith sees no data move in either direction for 30 minutes ends, and the command exits 1. The time starts again when the system takes more of an upload, or when a part of the answer comes. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#stalled-registry-request).
