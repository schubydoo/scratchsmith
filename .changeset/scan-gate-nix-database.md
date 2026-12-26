---
default: security
---

#### `--scan-fail-on` fails if a Nix database does not fit in `$TMPDIR`

grype copies the Nix database of an image to `$TMPDIR`, and reports no Nix package and no error if it does not fit. Through 2.7.5, `--scan-fail-on` then passed. Now, as a security exception, the pack exits `1`, where it exited `0` before, if the database is larger than the free room. Set `TMPDIR` to a directory with more room. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-nix-database-that-does-not-fit-in-tmpdir).
