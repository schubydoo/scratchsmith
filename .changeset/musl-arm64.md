---
default: minor
---

#### `pack` takes dynamic musl programs for arm64

`pack` and `graph` now take a dynamic musl program for arm64, such as one built on arm64 Alpine, by the same rules as one for x86_64. `pack go --cgo` also works on arm64 Alpine. Up to 2.10.0, all three exited `1` for such a program, and now they exit `0` if every library is found. Other architectures, and `pack --sysroot` with a musl program, are still refused.
