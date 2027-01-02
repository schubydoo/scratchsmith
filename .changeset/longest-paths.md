---
default: patch
---

#### A file with a short name packs at the longest path

Linux takes a path of at most 4,095 bytes. A few bytes below that, `pack` exited `1` with `File name too long` for a file with a short name, because the longer temporary name that it writes first had no room. That could hit an `--add-file` or another file at such a path in the staged tree under `$TMPDIR`, an `--oci-archive` file, and the default `sbom.json` in place of a link. `pack` now takes a shorter temporary name there and exits `0`.
