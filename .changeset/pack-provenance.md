---
default: minor
---

#### `pack --provenance` attaches a signed record of the source

With `pack go` or `pack github`, `--push` and `--sign`, the new flag `--provenance` (or `provenance = true` in `scratchsmith.toml`) attaches a SLSA v1 provenance record to the pushed image. It names the Go module or the GitHub release file that the program came from, with the hash that scratchsmith checked. By default, cosign sends the record to a public log, so the path of a private module or repository becomes public. See [Provenance](https://schubydoo.github.io/scratchsmith/latest/provenance/).
