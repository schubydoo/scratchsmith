---
default: security
---

#### `unpack` refuses two images for one platform under two variant names

An archive with an `arm` image and an `armhf` image showed `unpack --platform linux/arm/v7` one image, but Docker reads both as `arm/v7`. Now `unpack` refuses such an archive, and the same for variant `8` beside `v8` or an image with no OS beside a `linux` one. An `armhf` or `armel` image now counts as `arm/v7` or `arm/v6` whatever variant it names, and an `i386` image's variant is ignored. This is a security exception in COMPATIBILITY.md, with no deprecation cycle.
