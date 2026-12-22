---
default: patch
---

#### `unpack` says when a variant in `--platform` picks an image that the archive holds

With `--platform linux/arm`, an archive that lists an `arm/v6` image but holds only the `arm/v7` one fails, because the flag matches both. The error named only the missing image. It now also names the listed variants that the archive holds, and says to give the variant too. The exit code stays `1`.
