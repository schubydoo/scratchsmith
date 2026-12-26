---
default: security
---

#### `pack --no-build` checks the owner of each directory and link that it makes

`pack --no-build` now also exits `1` if a directory or link that it just made in the output directory belongs to another user. That can only happen if another user can write to that directory and changes it while `pack` runs. A pack into a directory that only you can change is not affected.
