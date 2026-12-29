---
default: security
---

#### `graph --sysroot` limits the search path file of musl's loader to 1 MiB

For a musl program, `graph --sysroot` reads the root's `/etc/ld-musl-<arch>.path`. If the file holds more than 1 MiB before its first NUL byte, `graph` now exits `1` and names the file, as a security exception. Through 2.9.2 it had no limit. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-musl-path-file-past-its-limit).
