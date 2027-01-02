---
default: patch
---

#### `pack go --cgo-confine` packs only a regular file that the build wrote

After a build with `--cgo-confine`, `pack go` now checks that the program is a regular file in the folder of the build, and follows no link to it or in the path to its folder. Otherwise it exits `1`. It then copies the program out of that folder before any other check, so what it checks is what it packs. An image of a normal build does not change.
