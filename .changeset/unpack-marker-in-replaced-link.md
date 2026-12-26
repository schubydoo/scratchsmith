---
default: patch
---

#### `unpack` reads an image where a build puts a directory in place of a symlink or file

If a layer replaces a symlink or file of a lower layer with a directory, podman also writes a whiteout marker, `.wh..wh..opq`, in that directory. An example is a build that runs `rm /var/run && mkdir /var/run`. Now `unpack` reads such an image, where 2.7.5 exits `1`. The files that the old symlink led to stay as they are.
