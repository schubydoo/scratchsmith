---
default: deprecated
---

#### An `--output` directory that another user can change, with no usable `$TMPDIR`

3.0 refuses to stage in such a directory. Set `TMPDIR` to a writable directory that syft and grype can read, with [enough room](https://schubydoo.github.io/scratchsmith/latest/usage/#stage-a-rootfs-directory-and-build-no-image) there and in the output directory. The [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-staged-in-place) page has the detail.
