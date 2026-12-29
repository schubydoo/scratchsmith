---
default: security
---

#### Fail the scan gate if an I/O error can hide a Nix database

With `--scan-fail-on`, `pack` now, as a security exception, exits `1` if an I/O error can hide a Nix database of the image. Through 2.9.3, it exited `0`, and the scan could miss the packages of that database. With `--scan` and no gate, it only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#nix-database-that-an-io-error-can-hide).
