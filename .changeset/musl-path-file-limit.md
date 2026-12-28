---
default: security
---

#### `graph --sysroot` limits the search path file of musl's loader to 1 MiB

For a musl program, a crafted `/etc/ld-musl-<arch>.path` in the `--sysroot` root could make `graph` use all memory. If the file holds more than 1 MiB before its first NUL byte, `graph` now, as a security exception, exits `1` and names the file. Through 2.9.2, it exited `0` if the memory was enough. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-musl-path-file-past-its-limit).
