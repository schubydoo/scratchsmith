---
default: security
---

#### `pack --no-build` checks the owner of each directory and link that it makes

As a security exception, `pack --no-build` now also exits `1`, where it could exit `0` before, if a directory or link that it just made in the output directory belongs to another user. That happens if another user can write to that directory and changes it while `pack` runs. A pack into a directory that only you can change is not affected. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#output-directory-that-changes-while-pack-runs).
