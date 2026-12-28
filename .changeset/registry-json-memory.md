---
default: patch
---

#### `verify` and `index` use less memory for a large manifest or config

`verify` and `index` now keep only the fields that they read from a manifest or an image config, not the whole file. What they accept and refuse does not change.
