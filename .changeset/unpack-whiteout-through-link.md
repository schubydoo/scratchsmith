---
default: security
---

#### `unpack` refuses a layer that deletes or replaces a lower directory and then makes it again

If a layer deletes a lower directory with files, or replaces it with a file or link, and a later entry makes it a directory again, overlay storage can show the lower files and other container runtimes leave them out. `unpack` now, as a security exception, exits `1` and names the entry. Through 2.9.5, it exited `0` without those files, for some of these layers with a warning. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently).
