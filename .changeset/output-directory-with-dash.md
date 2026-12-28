---
default: patch
---

#### `--strip`, `--upx` and `--locale` work with an `--output` that starts with `-`

If `pack` cannot stage in `$TMPDIR`, it stages in the output directory. With a relative name such as `--output=-V3`, `strip`, `upx` and `localedef` then took the path for an option. `--strip` and `--upx` failed, and `--locale` could exit `0` with an empty locale directory. All three now work.
