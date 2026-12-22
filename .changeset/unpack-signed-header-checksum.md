---
default: patch
---

#### `unpack` reads a tar header whose checksum is a sum of signed bytes

Some old tar programs summed the bytes of a header as signed numbers, which gives another checksum when a name is not ASCII. 2.6.5 refused such an archive or layer with `archive header checksum mismatch`. `unpack` now reads it, as Docker and GNU tar do.
