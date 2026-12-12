---
default: security
---

#### `unpack` places whiteouts and entries as container runtimes do, or refuses the layer

`unpack` now honors a whiteout whose name is not UTF-8, where it used to extract the marker as a file and keep the file it deletes. It refuses, and exits `1` before writing anything, a layer whose contents runtimes would place differently: an opaque whiteout at the image root, a whiteout and an entry for the same path, a whiteout beneath a file or symlink that the same layer adds, even if it also adds a directory there, and an entry or whiteout beneath a symlink from a lower layer, such as Debian's `var/run -> /run`. `unpack` used to follow that link, while Docker's and containerd's overlay storage make a directory over it, so the unpacked tree could differ from the container. Docker and BuildKit record a layer from the paths that changed, which are never beneath a symlink and never both deleted and present, so no image they build is refused. A layer that writes beneath a path it replaces itself earlier in the tar, such as a directory over that link or a symlink of its own, still unpacks. A directory entry for a parent of that link, such as `var/`, merges with the lower directory and replaces nothing, so it does not count. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
