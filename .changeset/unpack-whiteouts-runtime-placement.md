---
default: security
---

#### `unpack` places whiteouts and entries as container runtimes do, or refuses the layer

`unpack` now honors a whiteout whose name is not UTF-8, where it used to extract the marker as a file and keep the file it deletes. It refuses a layer, before writing anything, when runtimes would place its contents differently: an opaque whiteout at the image root, a whiteout and an entry for the same path, a whiteout beneath a file or symlink that the same layer adds, and an entry or whiteout beneath a symlink from a lower layer, such as Debian's `var/run -> /run`. `unpack` used to follow that link, while Docker's and containerd's overlay storage make a directory over it, so the unpacked tree could differ from the container. A layer that writes beneath a path it replaces itself earlier in the tar, such as a directory over that link or a symlink of its own, still unpacks. A directory that merges with a lower directory, such as `var/` above that link, replaces nothing.
