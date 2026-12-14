---
default: patch
---

#### `unpack --platform` reads arch aliases as Docker does

Some older archives spell the arch `x86_64`, and Docker reads that image as `linux/amd64`. `unpack --platform linux/amd64` found no image there. Now `unpack` reads the aliases that Docker reads, such as `x86_64`, `aarch64` and `macos`, in any case.
