---
default: patch
---

#### `unpack` names each device and FIFO

`unpack` writes an empty file in place of a device or a FIFO. Now it prints a warning with the path and type of each one in the final image. The exit code and the JSON report stay the same.
