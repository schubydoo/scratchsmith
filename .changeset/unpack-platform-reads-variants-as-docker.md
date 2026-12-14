---
default: security
---

#### `unpack --platform` reads variants and an empty OS as Docker does

Docker reads variant `8` as `v8` and an `arm` image with no variant as `arm/v7`. It reads an image with no OS as `linux`. `unpack --platform` compared variants as written and found no image with no OS. So an archive with an `arm` image and an `armhf` image gave `unpack --platform linux/arm/v7` one image, and Docker two. Now `unpack` reads them as Docker does and refuses such an archive. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.
