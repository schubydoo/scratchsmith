---
default: security
---

#### Library hints under `--sysroot` no longer read or name host files

Under `--sysroot`, the hints and notes about a library's `glibc-hwcaps` copies, its `$PLATFORM` copies and a copy in a directory whose name holds `:`, and the warning about a library of another architecture, followed links the way the host sees them. A link in the root that led out of it could list the names in a host directory, tell whether a host file exists, or read a host file's architecture or SONAME into a message. They now follow each link inside the root, as the rest of a `--sysroot` pack does. Nothing from the host was ever staged.
