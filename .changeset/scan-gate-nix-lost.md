---
default: security
---

#### `--scan-fail-on` fails if grype loses a Nix database

grype reports no error if its copy of the Nix database of an image fails. Through 2.7.6, `--scan-fail-on` then passed if `$TMPDIR` was missing or not writable, or if a quota filled up during the scan. Now, as a security exception, the pack exits `1`, where it exited `0` before. If grype finds no Nix package in such an image, it runs a second time, and the pack also exits `1` if that run finds some, fails or loses a file. Without the gate, and for syft, `pack` only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-nix-database-that-does-not-fit-in-tmpdir).
