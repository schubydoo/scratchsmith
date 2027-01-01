---
default: minor
---

#### `lint` recognizes a PIE of an older linker

An older linker, such as gold 2.29 of Amazon Linux 2, does not set the `DF_1_PIE` flag, and `lint` reported `PIE: no` for its programs. It now also reports PIE for a file of ELF type `DYN` that names a loader and has a `DT_DEBUG` entry, so `lint --fail-on no-pie` goes from exit `1` to `0` for it. A static PIE without the flag still reads as no PIE.
