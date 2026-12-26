---
default: security
---

#### `--scan-fail-on` fails if grype loses a Nix database

grype reports no error if its copy of the Nix database of an image fails. Through 2.7.6, `--scan-fail-on` then passed if `$TMPDIR` was missing or not writable, or if a quota filled up during the scan. Now, as a security exception, the pack exits `1`, where it exited `0` before. Without the gate, `pack` warns about a database that syft or grype lost during the run. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-nix-database-that-does-not-fit-in-tmpdir).
