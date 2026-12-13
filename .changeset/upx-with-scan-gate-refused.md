---
default: security
---

#### Refused: `--upx` with `--scan-fail-on` for a Go program

A Go program stores its module list inside the binary, and UPX compression hides that list from grype. So a `--scan-fail-on` gate on such a pack never checked those modules. `pack` and `pack go` now refuse the pair for a Go program, with exit `2`. If you hit this, drop `--upx`, or run the gate on a pack without it.
