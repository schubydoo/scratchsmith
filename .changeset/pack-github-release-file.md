---
default: minor
---

#### `pack github` downloads and packs a program from a GitHub release

`scratchsmith pack github <owner>/<repo>@<tag> --asset <NAME> --sha256 <HEX>` downloads one file of a GitHub release and packs the program in it. The file is the program itself or a `.tar.gz` archive, where `--asset-member <PATH>` names the program if there is more than one file. The hash is required, and it is checked before the file is opened. The `[fetch]` table takes the same names as keys, and the JSON report's `source` gains `asset` and `asset_member`.
