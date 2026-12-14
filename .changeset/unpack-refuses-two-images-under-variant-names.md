---
default: security
---

#### `unpack` refuses two images for one platform under two variant names

`unpack` now refuses an archive with two images that Docker reads as one platform under its alias rules. For example, an `amd64` image beside an `amd64/v1` one, or an `arm` image beside an `armhf` one. Some matches stop too: `--platform linux/arm/v7` no longer matches an `armel` image that gives `v7`, nor `linux/386/v1` an `i386` image that gives `v1`. This is a security exception in COMPATIBILITY.md, with no deprecation cycle, and [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/) lists the change.
