---
default: patch
---

#### `unpack --platform` reads a `docker save` archive of a multi-arch image

With Docker's containerd image store, `docker save` of a pulled multi-arch image lists every platform in its index but holds only the images that were on the host. Up to 2.6.4, `unpack --platform linux/amd64` failed on such an archive with `archive is missing blob`. It now skips a missing image if its index entry names another platform. If the platform that you ask for is the missing one, the error says so.
