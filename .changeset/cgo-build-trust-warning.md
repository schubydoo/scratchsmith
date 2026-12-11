---
default: security
---

#### The docs say what a cgo build can read

`SECURITY.md` and "Build with cgo" in the usage guide now say that the C code a `pack go --cgo`
build compiles can copy any file you can read into the program, and so into the image, and that
scratchsmith does not confine that build yet. Use `--cgo` only for a module whose code and
dependencies you would run as you, or pack in an account or container that holds no secrets and
push the image with `--oci-archive` from where your registry login lives.
