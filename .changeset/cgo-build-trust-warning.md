---
default: security
---

#### The docs say what a `pack go --cgo` build can read

The C code that a `--cgo` build compiles can copy any file you can read into the image. scratchsmith does not confine that build. Use `--cgo` only for a module that you trust to run as yourself, or pack in an account that holds no secrets. See [Build with cgo](https://schubydoo.github.io/scratchsmith/usage/#build-with-cgo).
