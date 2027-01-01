---
default: security
---

#### `unpack` refuses a whiteout of a path where a link of the same layer leads a directory

If a layer deletes a lower directory with files, and a symlink of the same layer leads a directory entry to that path, overlay storage shows the lower files and other container runtimes delete them. `unpack` now, as a security exception, exits `1` and names the entry. Through 2.9.5, it exited `0` without those files. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).
