---
default: patch
---

#### Warn if the image selects `C.UTF-8` without its data

glibc needs data on disk for `C.UTF-8`, but `pack` took it for a built-in locale. With `--env LANG=C.UTF-8` or an `LC_` entry like it, `pack` now warns that a glibc program falls back to the C locale, also without any `--locale`. Add `--locale C.UTF-8` to stage the data. A musl program has this locale built in and gets no warning. The exit code is the same.
