---
default: security
---

#### `unpack` refuses a layer with an overlay attribute that hides, replaces or deletes files

Through 2.7.4, `unpack` ignored the extended attributes with which overlay storage hides, replaces or deletes files of lower layers, so some container runtimes could show other files than the unpacked tree. Now, as a security exception, it exits `1`, where it exited `0` before, for a layer that sets one of eight such attributes, for example `trusted.overlay.opaque` with a value that starts with `y`. Images with `user.overlay.origin`, which old Podman versions wrote, still unpack. [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-whiteout-or-entry-that-runtimes-place-differently) has the list.
