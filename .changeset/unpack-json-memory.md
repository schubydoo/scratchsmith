---
default: patch
---

#### `unpack` uses less memory for a large image config or manifest

`unpack` now keeps only the fields that it reads from `index.json`, `manifest.json`, an image manifest or an image config, not the whole file. A crafted 4 MiB config took over 500 MB of memory before, and now takes about 10 MB. A crafted list of many images or layers still takes more, up to about 270 MB in our tests. What `unpack` accepts and refuses does not change.
