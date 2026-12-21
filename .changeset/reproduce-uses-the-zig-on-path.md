---
default: patch
---

#### Reproducing a release uses the zig on PATH

cargo-zigbuild prefers the `ziglang` Python package over the zig on `PATH`. So on a host with that package, `scripts/build-release-binary.sh` could build different bytes with that package's zig. It printed the version of the zig on `PATH` all the same. The script now names the zig on `PATH` to cargo-zigbuild and prints the path and version of the zig in use. REPRODUCE.md names the trap.
