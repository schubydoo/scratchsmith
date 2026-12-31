---
default: patch
---

#### `unpack` warns about a layer that holds one path twice

Podman, and Docker with the classic image store, refuse a layer with two entries for one path. `unpack` still lets the last entry win, and now warns about it. The files and the exit code stay as they were.
