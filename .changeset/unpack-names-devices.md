---
default: patch
---

#### `unpack` names each device and FIFO

`unpack` writes an empty file in place of a device or a FIFO. Through 2.7.1, it did not say so. Now it prints a warning on standard error for each one in the final image, with its path and type. The exit code and the JSON report stay the same.
