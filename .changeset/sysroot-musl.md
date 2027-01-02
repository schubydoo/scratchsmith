---
default: minor
---

#### `pack --sysroot` takes dynamic musl programs

A dynamic musl program for x86_64 or arm64 now packs from a root such as Alpine's, also on a host of the other architecture. Up to 2.11.0, `pack` exited `2` for each one. `--nss` and `--locale` still exit `2` for a musl program, and `--packages` does not read Alpine's package database yet. See [Pack against a sysroot](https://schubydoo.github.io/scratchsmith/latest/platforms/#pack-against-a-sysroot).
