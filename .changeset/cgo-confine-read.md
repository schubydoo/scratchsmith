---
default: minor
---

#### Confine a cgo build whose compiler is outside the system folders

`pack go --cgo --cgo-confine` has a new option, `--cgo-confine-read DIR` (repeatable, or the `cgo-confine-read` list in `[fetch]`). The confined build can also read that folder and run programs from it, such as a compiler in `/opt`, but cannot write there. The code that is built can copy anything in the folder into the image, so name the smallest one: `/`, `/dev`, `/proc` and the folder in `HOME`, or one above it, are refused with exit code 2.
