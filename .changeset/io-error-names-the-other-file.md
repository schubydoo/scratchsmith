---
default: patch
---

#### Name the I/O error if a file of a flag comes from another place

If an I/O error, such as one of the disk, hid a file, `pack --init` took another tini and `--ca-certs` another bundle with no message. With `--sysroot`, `--ca-certs`, `--tz`, `--init` and `--locale` said that the root has no such file, and `--nss` said that the module was not found. Now the warning names the path and the error, and for the flags but `--nss` also what `pack` takes instead. The exit codes stay the same.
