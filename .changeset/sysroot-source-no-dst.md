---
default: minor
---

#### `pack` warns when an added file keeps the `--sysroot` prefix in the image

With `--sysroot DIR`, `--add-file DIR/etc/app.conf` lands at `DIR/etc/app.conf` in the image, and `--add-binary` does the same. `pack` now prints a deprecation warning that says what to write. A `DST` with the prefix gets a plain warning, unless a program's `$ORIGIN` needs that path or a program loads the library from there. The image and the exit code do not change.
