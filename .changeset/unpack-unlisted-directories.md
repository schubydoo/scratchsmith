---
default: patch
---

#### `unpack` gives a directory that no layer lists the mode `0755`

The parent of a file, or the directory of a whiteout, that the layers do not list now gets the mode `0755`, as in Docker and podman. Before, the umask of the user set it. With a umask other than `022`, `diff --exit-code` can now exit `1` for a new tree and one that an older version unpacked: unpack both images again. The target directory, and a directory that is already there, keep their mode.
