---
default: minor
---

#### Limit where the package tools can write with `--sysroot`

`pack --packages-confine auto` (or the `packages-confine` key) lets `rpm`, `rpmdb` and `dpkg-query` write only in their private copy of the root's package database. This needs Linux 6.7 or later. Where it is not possible, `auto` warns and goes on, and `on` exits `1`. The default is `off`, and [3.0 changes it to `auto`](https://schubydoo.github.io/scratchsmith/latest/deprecations/#packages-confine-default).
