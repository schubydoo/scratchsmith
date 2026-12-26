---
default: security
---

#### `unpack` sets modes only on the files and directories that it writes

If another user of the machine changed the target directory while `unpack` ran, 2.7.5 could set the mode of an entry on a file or directory that is not from the image. As a security exception, `unpack` now exits `1`, where it went on before, if another directory with something in it takes the place of one that it just made. A target that only you can change is not affected. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-target-directory-that-another-user-changes-while-unpack-runs).
