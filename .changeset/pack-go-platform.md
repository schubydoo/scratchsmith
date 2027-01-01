---
default: minor
---

#### `pack go --platform` builds for the other architecture

`pack go --platform linux/arm64` builds an arm64 program on an amd64 host and packs it in an image for arm64, and `linux/amd64` does the same on an arm64 host. The key is `platform` in `[fetch]`. It works with cgo off only: `--cgo` with another platform than the host's, and any other value, exit `2`. See [Build for another platform](https://schubydoo.github.io/scratchsmith/latest/pack-go/#build-for-another-platform).
