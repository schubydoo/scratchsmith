---
default: minor
---

#### `pack --sysroot` and `graph --sysroot` read the libraries under a root directory

`--sysroot DIR`, or the `sysroot` key in `scratchsmith.toml`, reads the libraries, the loader and the NSS modules under `DIR` instead of the host's `/`, for example a glibc root kept pinned for your builds. Every link value is read inside `DIR`, so an absolute link there cannot reach a host file. A file read under `DIR` sits in the image at its path without the prefix. The `pack` and `graph` JSON reports have a new `sysroot` field, `/` when the flag is not set. A musl binary or a dynamic binary for another architecture is refused with `--sysroot` for now, and the package database under `DIR` is not read yet, so `--packages` names no packages there.
