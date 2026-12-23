---
default: minor
---

#### `--sbom` and `--scan` warn when `$TMPDIR` has too little room for syft and grype

`pack` now warns before it runs syft or grype if `$TMPDIR` has [too little room](https://schubydoo.github.io/scratchsmith/latest/usage/#files-that-syft-and-grype-copy-to-tmpdir) for the files of the image that they unpack or copy there. It also warns in the report when the log of one of them shows that it could not unpack or copy such a file, or write a file of its own, such as the update of grype's vulnerability database. The exit code does not change, except when [`--scan-fail-on` fails](https://schubydoo.github.io/scratchsmith/latest/deprecations/#scan-fail-on-file-not-checked).
