---
default: patch
---

#### A signal during a package lookup leaves no private copy behind

Through 2.7.5, a Ctrl-C or a SIGTERM during a `--packages` lookup could leave the private copy of the `--sysroot` package database, or the new rpm database, in `$TMPDIR`. Now `pack` removes both before it ends.
