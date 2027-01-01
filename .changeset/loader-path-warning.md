---
default: minor
---

#### Warnings for a program that may not start through its loader path

`pack` and `graph` now warn of a loader path with no NUL byte at its end, of a relative one that is not UTF-8, and of one that leads to a file that names a loader itself, so that is probably no loader. `pack` checks a tini of `--init` and an `--add-binary` file too. Up to 2.9.5, only a path that ends in `/` or `/.` with `--sysroot` gave a warning, and it did not name 3.0. The image and the exit code do not change.
