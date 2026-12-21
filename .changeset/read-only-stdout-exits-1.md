---
default: patch
---

#### A standard output that is open only for reading exits 1

Up to 2.6.4, outside GitHub Actions, a run with its standard output open only for reading, as with `1< file`, lost its output and exited 0. Now scratchsmith prints `error: writing stdout failed:` on standard error and exits 1. `pack --oci-archive /dev/stdout 1< file` also goes from exit 0 to exit 1: the archive in the file is still whole, but the report is lost. A closed standard output (`>&-`) still exits 0.
