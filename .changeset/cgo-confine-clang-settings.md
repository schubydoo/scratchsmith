---
default: patch
---

#### Build with `CC=clang` and `--cgo-confine` on Fedora and Alpine

There, clang reads its settings from `/etc/clang` or a versioned folder such as `/etc/clang23`, and fails if it cannot. Through 2.7.6, `pack go --cgo --cgo-confine` did not let it, so each such build failed. Now the confined build can read these folders, and nothing more.
