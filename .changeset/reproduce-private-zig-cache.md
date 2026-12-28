---
default: patch
---

#### Reproducing a release is not changed by another cargo-zigbuild build

Up to 2.9.1, `scripts/build-release-binary.sh` shared cargo-zigbuild's cache folder with every other build on the host. So a build with another zig at the same time could change the linker, and with it the bytes of the binary. Each run now uses its own cache folder. The script also stops with an error if the binary was not linked by the zig that it printed.
