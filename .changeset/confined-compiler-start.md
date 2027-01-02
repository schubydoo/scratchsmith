---
default: patch
---

#### `pack go --cgo-confine` starts your compiler only in the confined build

With `--cgo-confine`, `go env` and the download before the build also started the compiler that `CC` names, and for a module with C++ or Fortran files those of `CXX` and `FC`. They ran with your whole environment and outside the confinement, to ask for the version and the flags that the compiler knows, and compiled no code of the module. Now they start none. Only with `--cgo` on a host that is neither x86_64 nor arm64, scratchsmith still asks the compiler with `-dumpmachine` if it targets musl.
