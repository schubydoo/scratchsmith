---
default: patch
---

#### `unpack --platform` reads arch aliases as Docker does

Some older archives spell the arch `x86_64`, and Docker reads that image as `linux/amd64`. `unpack --platform linux/amd64` found no image there. Now `unpack` reads the aliases that Docker reads, such as `x86_64`, `aarch64` and `macos`, in any case. An archive with both an `amd64` and an `x86_64` image now has two `linux/amd64` images, so `unpack` refuses it with exit `1`.
