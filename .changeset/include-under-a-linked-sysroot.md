---
default: patch
---

#### `--include` takes a path under a symlinked `--sysroot`

With `--sysroot /srv/current`, where `/srv/current` is a symlink to the root, `--include /srv/current/usr/lib/libx.so` was reported as missing. `pack` and `graph` now find that library in the root, as they already did for the binary and the `--add-file` and `--add-binary` paths. A path that leads out of the root is still missing.
