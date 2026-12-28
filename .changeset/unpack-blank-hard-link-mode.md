---
default: patch
---

#### `unpack` unpacks a hard link with a blank mode

`unpack` failed on a layer with a hard link to a file if the link's own mode field was blank. By then, the whiteouts of that layer had already deleted their files. It now unpacks the layer and gives the linked file mode 0, as Docker and Podman do. A symlink with no target still exits `1`, but now before its layer writes or deletes any file.
