---
default: patch
---

#### `--include plugins/libplugin.so.1` packs

`pack` failed on a relative `--include` path such as `plugins/libplugin.so.1`, although `graph` accepted it. The path starts at the binary's directory, but scratchsmith put the link for it under the library's directory. The image now has the library at the path you named, for the flag and the `include` key.

The same fix covers a path through a symlink to another directory, and an absolute path with the `--sysroot` prefix. It also covers a library path with a directory in it that the binary itself records.
