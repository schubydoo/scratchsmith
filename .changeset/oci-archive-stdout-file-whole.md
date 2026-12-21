---
default: patch
---

#### `--oci-archive /dev/stdout` to a file keeps the archive whole

Outside GitHub Actions, `pack --oci-archive /dev/stdout > image.tar` opened the file again at its start, so the text report then overwrote the first bytes of the archive. With `>>`, the file lost what it held. The archive now goes through standard output itself, so the file holds the archive and then the report. With `>>`, both go after what the file held.
