---
default: patch
---

#### `--packages` no longer waits forever for an `rpmdb` that does not exit

Through 2.6.2, on an rpm host, when `rpmdb --exportdb` ended its output but did not exit, the
pack waited for it with no limit. Now `rpmdb` gets 5 seconds to exit. After that, scratchsmith
stops it and the pack fails. When `rpmdb` exits with an error by itself, the error now gives
its own exit status and no longer says that scratchsmith stopped it.
