---
default: minor
---

#### `pack` warns when an added file keeps the `--sysroot` prefix in the image

With `--sysroot DIR`, `--add-file DIR/etc/app.conf` lands at `DIR/etc/app.conf` in the image, and `--add-binary` does the same. `pack` now prints a deprecation warning that says what to write. A `DST` with the prefix gets a plain warning, unless `pack` sees that a program's `$ORIGIN` needs that path or that a program loads the library from there. It cannot see every use, such as `dlopen` or `LD_LIBRARY_PATH`, so the other warnings give their advice only for a file that nothing in the image opens at that path. The image and the exit code do not change.
