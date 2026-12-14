---
default: patch
---

#### `unpack --platform` finds a plain `arm` image and an image with no OS

Docker reads an `arm` image with no variant as `arm/v7`, and an image with no OS as `linux`. `unpack --platform` found no such image. Now `unpack` reads them as Docker does, and an `amd64` image with no variant as `amd64/v1`. Variants match in any case, and `8` is the same as `v8`.
