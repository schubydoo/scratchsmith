---
default: minor
---

#### `--sbom` and `--scan` warn when `$TMPDIR` has too little room for syft and grype

`pack` now warns before it runs syft or grype if `$TMPDIR` has [too little room](https://schubydoo.github.io/scratchsmith/latest/usage/#archives-that-need-room-in-tmpdir) for the archives that they unpack there. It also warns in the report when one of them could not unpack an archive there, or could not write another file, such as the update of grype's vulnerability database. The exit code does not change, except when [`--scan-fail-on` fails](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-archive-not-unpacked).
