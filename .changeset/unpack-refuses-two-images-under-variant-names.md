---
default: security
---

#### `unpack` refuses two images that Docker reads as one platform

`unpack` now exits `1` on an archive with two images that Docker reads as one platform, where 2.6.0 unpacked one of them silently. Examples are an `arm` image beside an `arm/v7` one, `amd64` beside `amd64/v1`, and no OS beside `linux`. The flag reads the same way, so `--platform linux/armhf/v6` now reads as `arm/v7` and `linux/armel/v7` as `arm/v6`, where 2.6.0 matched only an image labeled so. This is a security exception in COMPATIBILITY.md, with no deprecation cycle, and [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.
