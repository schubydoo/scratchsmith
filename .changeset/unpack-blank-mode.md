---
default: patch
---

#### `unpack` gives a file with a blank mode the mode `0000`

A file, FIFO or device whose tar entry has a blank mode field now gets the mode `0000`, as in Docker and podman. Before, it got the default mode of a new file. A user who is not root can no longer read such a file, so `diff` exits `1` for that tree and a scanner can miss the file: run `chmod -R u+r` on the tree first. We know of no tool that writes a blank mode.
