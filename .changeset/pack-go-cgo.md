---
default: minor
---

#### `pack go --cgo` builds a Go program with cgo on

`--cgo`, or `cgo = true` in the `[fetch]` table, builds the program with `CGO_ENABLED=1`, so a Go program that uses the libc's DNS resolver (and NSS on glibc), user lookups or other C code builds from its module and packs as a dynamic program linked against the host's libc, with its loader and libraries. On a glibc host that is a glibc binary with its NSS modules; on an x86_64 musl host, such as Alpine, it is a musl binary. It needs the C compiler Go runs (`gcc` unless `CC` names another), and `doctor` now checks for `gcc`. `--cgo` with a file path, or with `--sysroot`, exits `2`. On a musl host other than x86_64 it is refused before the build with exit `1`, because a musl program of that architecture cannot be packed. Without `--cgo`, a `CGO_ENABLED=1` in the environment is still ignored with a warning; with it, `CGO_ENABLED=0` is.
