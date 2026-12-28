---
default: patch
---

#### `unpack` warns about a hard link that overlay storage cannot load

A hard link can lead to a file that only a lower layer holds, or through a symlink of a lower layer. `unpack` now warns that overlay storage, as Docker and podman normally use it, cannot load such a layer. The files, the report and the exit code stay as they were.
