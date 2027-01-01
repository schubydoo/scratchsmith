---
default: security
---

#### `unpack` refuses a layer that deletes or replaces a lower directory and then makes it again

If a layer deletes a lower directory that is not empty, or replaces it with a file, link or device, and a later entry makes it a directory again, overlay storage can show the lower files and other runtimes leave them out. `unpack` now, as a security exception, exits `1` and names the entry. Through 2.9.5, it refused only an entry at or beneath the path that the whiteout names. For the other layers it exited `0` without those files, sometimes with a warning. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).
