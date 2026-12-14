---
default: security
---

#### `unpack` refuses two images for one platform under two variant names

`unpack` now refuses an `arm` image beside an `armhf` one, variant `8` beside `v8`, and no OS beside `linux`. Docker reads each pair as one platform, and an `armhf` image as `arm/v7` and an `armel` one as `arm/v6` whatever variant they name. `--platform linux/386/<variant>` no longer matches an `i386` image that gives that variant. This is a security exception in COMPATIBILITY.md, with no deprecation cycle, and [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.
