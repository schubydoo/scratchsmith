---
default: patch
---

#### `--oci-archive /dev/stdout` works when standard output is a socket

Up to 2.6.4, outside GitHub Actions, `pack --oci-archive /dev/stdout` failed with `No such device or address` when standard output was a socket, because no program can open a socket by its path. The archive now goes through standard output itself. The same holds for `/dev/stderr`.
