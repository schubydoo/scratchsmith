---
default: patch
---

#### `--oci-archive /dev/stdout` writes the archive unchanged in GitHub Actions

In GitHub Actions, scratchsmith sends its output through a filter that changes workflow commands. Through 2.6.4, `pack --oci-archive /dev/stdout` sent the archive through that filter too. A `##[` or a line start `::` in the archive bytes was changed, and the archive broke. Now the archive goes to the real standard output unchanged, and the report follows it.
