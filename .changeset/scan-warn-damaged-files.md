---
default: patch
---

#### `pack` warns about a damaged RPM database, kernel module or GGUF file

syft and grype leave out what is in such a file when they cannot read it, and exit `0`. When they report it in their log, the report of `pack` now has a warning, as for a damaged archive. The exit code does not change.
