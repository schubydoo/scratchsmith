---
default: patch
---

#### Do not name a link if an I/O error hides a package database

If an I/O error, such as one of the disk, hid a file of the package database in a `--sysroot` root, `pack` warned about the error. It also said that the path leads through a link to itself, and there is no such link. Now it names only the error. The exit code is the same.
