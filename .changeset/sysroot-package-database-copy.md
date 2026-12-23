---
default: security
---

#### `pack --sysroot` reads the package database from a private copy

Up to 2.7.0, `--packages` ran this host's `rpm` or `dpkg-query` on the database under `--sysroot` in place. A root from someone else could make `rpm` create new files outside the root and the output, or make the pack hang. Now the tools read a private copy of the database files, and the lookup no longer changes the root. As a security exception, a FIFO, a socket or a device in place of a database file that the tool reads, or a database of more than 4 GiB, is refused: `pack` exits 1 for an explicit `sbom` or `image` in `--packages`, and otherwise warns and names no packages. The same happens if no private directory can take the copy. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#sysroot-package-database).
