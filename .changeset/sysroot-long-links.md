---
default: patch
---

#### The search for libraries remembers the links of a `--sysroot` root

With `--sysroot`, `pack` and `graph` now remember where each link of the root leads during a search, in place of following it again for each entry of an `RPATH` or `RUNPATH`. The libraries that they find, the warnings and the exit codes stay the same.
