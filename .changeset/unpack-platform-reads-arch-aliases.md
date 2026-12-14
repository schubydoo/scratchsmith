---
default: patch
---

#### `unpack --platform` reads arch aliases as Docker does

Some older archives spell the arch `x86_64`, and Docker reads that image as `linux/amd64`. `unpack --platform linux/amd64` found no image there. Now `unpack` reads the Docker aliases, such as `x86_64`, `aarch64` and `armhf` (`arm/v7`), in upper or lower case. An alias in the flag matches too, so `--platform linux/x86_64` finds an `amd64` image, but the flag still takes lower case.
