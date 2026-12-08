---
default: minor
---

#### `pack go --cgo` builds a Go program with cgo on

`--cgo`, or `cgo = true` in the `[fetch]` table, builds the program with `CGO_ENABLED=1`, so a Go program that uses the libc's DNS resolver (and NSS on glibc), user lookups or other C code packs as a dynamic program linked against the host's libc, with its loader and libraries: on a glibc host a glibc binary with its NSS modules, and on an x86_64 musl host, such as Alpine, a musl binary. It needs the C compiler Go uses (`gcc` unless `CC` names another), and `doctor` now checks for `gcc`. `--cgo` with a file path, or with `--sysroot`, exits `2`, and when the C compiler targets musl on a host other than x86_64, such as arm64 Alpine, it is refused before the build with exit `1`, because scratchsmith packs musl on x86_64 only. Without `--cgo`, a `CGO_ENABLED=1` in your environment is still ignored with a warning; with it, `CGO_ENABLED=0` is.
