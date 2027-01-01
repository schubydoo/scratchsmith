---
default: minor
---

#### `pack go --cgo-confine` also confines a build with cgo off

Without `--cgo`, `pack go --cgo-confine` (or `cgo-confine = true` in `[fetch]`) exited `2`. It now builds with cgo off and confines that build, so an assembly file in a module can no longer include a file outside the folders that the build can read. The text report then says `confined build, cgo off`. If a source on the command line replaces a `[fetch]` table, a new warning says so when that drops `cgo = true` from such a build, or `cgo-confine = true` from a build with cgo off.
