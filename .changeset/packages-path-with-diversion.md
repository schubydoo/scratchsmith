---
default: patch
---

#### `--packages` no longer drops a package whose file path contains "diversion "

A bundled file at a path such as `/opt/my diversion app/libfoo.so` lost its owning package. The package was missing from the report and the SBOM. Scratchsmith now skips only the real `dpkg` diversion lines, so the package is listed again.
