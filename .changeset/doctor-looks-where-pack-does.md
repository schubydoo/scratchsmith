---
default: patch
---

#### `doctor` looks for each tool where `pack` does

`doctor` showed `ok` for a tool that is only in `/usr/sbin` or `/sbin` and not on `PATH`, but `pack` looks there only for `ldconfig` and failed. It also showed `ok` when the first `ldconfig` failed and a later one worked, but `pack` uses the first. Both now show `MISS`, and a first `ldconfig` that does not answer shows `warn`. The exit code of `doctor` is still `0`.
