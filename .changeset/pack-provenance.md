---
default: minor
---

#### `pack --provenance` attaches a signed record of the source

With `pack go` or `pack github`, `--push` and `--sign`, the new flag `--provenance` (or `provenance = true` in `scratchsmith.toml`) attaches a SLSA v1 provenance record to the pushed image. It names the Go module or the GitHub release file that the program came from, with its hash if scratchsmith checked one. Whoever can read the image can read the record, also the path of a private module or repository. By default, cosign's public log gets the signer's identity and hashes, not the record. It needs cosign 2.2.1 or later. See [Provenance](https://schubydoo.github.io/scratchsmith/latest/provenance/).
