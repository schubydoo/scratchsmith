---
default: security
---

#### `unpack` refuses an image manifest or config over 4 MiB

Through 2.6.2, `unpack` read `index.json`, `manifest.json` and each image index, manifest and config blob whole into memory. A crafted archive could make one of them cost up to 2 GiB of memory. Now `unpack` refuses any of them over 4 MiB, names the file or blob and the limit, and exits `1`. The `distribution` registry refuses a manifest over 4 MiB too, so no working image has one.
