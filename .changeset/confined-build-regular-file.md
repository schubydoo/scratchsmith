---
default: minor
---

#### `pack go --cgo-confine` packs only a regular file that the build wrote

After a build with `--cgo-confine`, `pack go` now checks that the program is a regular file, and follows no link that the build left in place of the program or of a folder on the way to it. A pack that took a program through such a link exited `0` and now exits `1`. It then copies the program out of the folder of the build before it reads it, so what it checks is what it packs. An image of a normal build does not change.
