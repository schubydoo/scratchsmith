---
default: minor
---

#### `pack` warns when an added file keeps the `--sysroot` prefix in the image

With `--sysroot DIR`, `--add-file DIR/etc/app.conf` lands at `DIR/etc/app.conf` in the image, and `--add-binary` does the same. `pack` now prints a deprecation warning that names the `DST` to write. A `DST` with the prefix gets a plain warning, unless the program's `$ORIGIN` needs that path. The image and the exit code do not change.
