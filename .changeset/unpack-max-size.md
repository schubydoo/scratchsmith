---
default: minor
---

#### `unpack --max-size` unpacks an image of more than 16 GiB

Up to 2.11.0, `unpack` exited `1` for an image whose layers hold more than 16 GiB once decompressed, with no way around it. `unpack --max-size 40GiB` now sets another limit, for an archive from a pipe too, and the error names the flag. The default stays 16 GiB, and a lower value is allowed. `unpack` can need [disk space](https://schubydoo.github.io/scratchsmith/latest/inspect/#temporary-files-and-the-disk-space-that-unpack-needs) of about twice the limit, or three times from a pipe, so raise it only for an image that you trust.
