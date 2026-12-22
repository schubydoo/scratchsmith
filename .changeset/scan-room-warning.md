---
default: minor
---

#### `--sbom` and `--scan` warn when `$TMPDIR` has too little room for syft and grype

`pack` now warns before it runs syft or grype if `$TMPDIR` has [too little room](https://schubydoo.github.io/scratchsmith/latest/usage/#archives-that-need-room-in-tmpdir) for the archives that they unpack there. Without `--scan-fail-on`, it also warns in the report when one of them left out an archive for lack of room. The exit code does not change.
