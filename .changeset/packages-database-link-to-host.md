---
default: patch
---

#### `pack --sysroot` warns about a package database link that leads out of the root

In some `--sysroot` roots, a link in the package database leads to a file or directory that only this host has. For an rpm database directory, and for an absolute link that gets there through another link in the root, `pack` left the packages out and did not name the link. It now warns and names the link and its target, and the error of an explicit `--packages sbom` or `image` names them too. The exit code does not change.
