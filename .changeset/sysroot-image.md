---
default: minor
---

#### Pack against the root of a distro image

`pack` and `graph` take `--sysroot-image`, an image named with its digest, such as `docker.io/library/debian@sha256:...`. They pull it for the architecture of the program into `$TMPDIR`, without a container engine, read the libraries there as with `--sysroot`, and remove it after. The key `sysroot-image` and the Action input `sysroot-image` do the same. The JSON reports have the new field `sysroot_image`, which is null without the option.
