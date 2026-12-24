---
default: patch
---

#### The built-in registry certificates work without `/proc`

On a host with no certificate store, `--push`, `index` and `verify` use the Mozilla root certificates built into scratchsmith. Up to 2.7.2, that failed where `/proc` is not mounted. Now it works there too.
