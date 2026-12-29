---
default: security
---

#### `graph --sysroot` limits the search path file of musl's loader to 1 MiB

For a musl program, `graph --sysroot` now reads at most 1 MiB of the root's `/etc/ld-musl-<arch>.path`, up to its first NUL byte. With a larger file it exits `1` and names the file, as a security exception. Through 2.9.2 it had no limit. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-musl-path-file-past-its-limit).
