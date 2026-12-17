---
default: security
---

#### `unpack` refuses an image manifest or config over 4 MiB

Through 2.6.2, `unpack` read each image index, manifest and config whole into memory, so an index that named a large layer as its manifest cost that layer's size in memory. Now `unpack` refuses an index, manifest or config over 4 MiB before it reads it, names the blob's digest and the limit, and exits `1`. The `distribution` registry refuses a manifest over 4 MiB too, so no working image has one.
