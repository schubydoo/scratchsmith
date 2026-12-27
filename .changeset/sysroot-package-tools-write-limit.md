---
default: minor
---

#### Limit where the package tools can write with `--sysroot`

`pack --packages-confine auto` (or the `packages-confine` key) limits `rpm`, `rpmdb` and `dpkg-query` when they read the root's package database: they can create, write or delete files only in a private directory. [The docs](https://schubydoo.github.io/scratchsmith/latest/platforms/#limit-where-the-package-tools-can-write) say what it does not stop. This needs Linux 6.7 or later. Where it is not possible, `auto` warns and goes on, and `on` exits `1`. A later minor release can stop more. The default is `off`, and [3.0 changes it to `auto`](https://schubydoo.github.io/scratchsmith/latest/deprecations/#packages-confine-default).
