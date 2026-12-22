---
default: deprecated
---

#### An `--output` directory that another user can change, with no usable `$TMPDIR`

3.0 refuses to stage in such a directory. Set `TMPDIR` to a writable directory with room for the rootfs. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-staged-in-place) page has the detail.
