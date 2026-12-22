---
default: patch
---

#### `--strip` says when the environment is too large to start `strip`

With an environment just under the kernel's limit for one command, `pack --strip` failed with a hint to install binutils, although `strip` was there. The error now says that the environment is too large. `--upx` does the same. A missing tool still gets the install hint, and the exit code stays `1`.
