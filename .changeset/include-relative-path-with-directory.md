---
default: patch
---

#### `--include plugins/libplugin.so.1` packs

`pack` failed on a relative `--include` path with a directory in it, although `graph` accepted it. Scratchsmith put the link for that path under the library's directory, not under the binary's directory where the path starts. The image now has the library at the path you named, for the flag and the `include` key. The same fix covers a path that goes through a symlink to another directory, an absolute path with the `--sysroot` prefix, and a library name with a directory in it that the binary itself records.
