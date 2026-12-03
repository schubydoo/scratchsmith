---
default: minor
---

#### `pack --sysroot` and `graph --sysroot` read the libraries under a root directory

`--sysroot DIR`, or the `sysroot` key in `scratchsmith.toml`, reads the libraries, the loader and the NSS modules under `DIR` instead of the host's `/`, for example a glibc root kept pinned for your builds. Every link value is read inside `DIR`, so an absolute link there cannot reach a host file. A file read under `DIR` sits in the image at its path without the prefix. The `pack` and `graph` JSON reports have a new `sysroot` field, `/` when the flag is not set. `--packages` reads the dpkg or rpm database under `DIR`. An x86_64 or aarch64 binary packs on a host of the other architecture from a root of its own: scratchsmith writes the loader cache in the target's format, `--strip` uses the target's binutils strip or `llvm-strip`, `--init` takes the root's `tini`, and `--smoke` runs the image with `--platform linux/<arch>`, failing with exit code 1 and the platform named when the host has no emulator registered for it. With `pack`, a musl binary, or a dynamic binary of another architecture than the host's that is neither x86_64 nor aarch64, is refused with `--sysroot` and exit code 2. `--ca-certs`, `--tz` and `--locale` take their files from the root, and fall back to the host's with a warning.
