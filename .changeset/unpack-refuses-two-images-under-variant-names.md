---
default: security
---

#### `unpack` refuses two images for one platform under two variant names

An archive with an `arm` image and an `armhf` image showed `unpack --platform linux/arm/v7` one image, but Docker reads both as `arm/v7`. The same held for variant `8` beside `v8`, and for an image with no OS beside a `linux` image. Now `unpack` refuses such an archive and exits `1`. This is a security exception in COMPATIBILITY.md, with no deprecation cycle.
