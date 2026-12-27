---
default: minor
---

#### See in the `pack` report if a cgo build was confined

The `source` object of `pack --format json` has two new fields. `cgo` says if `pack go` built with cgo on, and is null for `pack github`. `confinement` is an object such as `{"landlock": 6, "extra_read": []}`, with the version of the Landlock rules in use, after a build with `--cgo-confine`, and null after any other. So a later step can refuse an image whose C code was compiled without the confinement. Such a build also happens with `--cgo` alone, when a source on the command line replaces a `[fetch]` table with `cgo-confine = true`.
