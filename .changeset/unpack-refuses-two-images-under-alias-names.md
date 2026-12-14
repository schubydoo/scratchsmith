---
default: security
---

#### `unpack` refuses two images for one platform under two names

An archive with an `amd64` image and an `x86_64` image showed `unpack --platform linux/amd64` one image, but Docker reads both as `linux/amd64`. Now `unpack` refuses such an archive, names the matching images, and exits `1`. This is a security exception in COMPATIBILITY.md, with no deprecation cycle. [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.
