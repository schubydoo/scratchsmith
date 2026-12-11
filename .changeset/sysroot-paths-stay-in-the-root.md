---
default: security
---

#### `--sysroot` paths stay in the root

Under `--sysroot`, the binary, `--add-binary` and `--add-file` sources are now found as the root
sees them, so a link in the root that leads to a host file fails the pack instead of shipping
that file. A relative `PT_INTERP` is no longer read from the working directory, and a `$ORIGIN`
entry in a file at the top of the root no longer names a directory beside it.
