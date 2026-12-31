---
default: patch
---

#### Name the I/O error if a file of a flag comes from another place

If an I/O error, such as one of the disk, hid a file, `pack --init` took another tini and `--ca-certs` another bundle with no message, and `--nss` said that the module was not found. With `--sysroot`, `--ca-certs`, `--tz`, `--init` and `--locale` said that the root has no such file. Now the warning names the path and the error, and what `pack` takes instead: another file, or for `--locale` one that `localedef` compiles. An NSS module is left out, as before, and the exit codes stay the same.
