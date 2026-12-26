---
default: patch
---

#### A relative `PATH` entry works in a directory with a `:` in its path

When syft or grype starts in a private folder, `pack` rewrites relative paths in variables such as `PATH`. With a `:` in the path of the directory where you run `pack`, a relative entry in `PATH`, `GOPATH` or `SSL_CERT_DIR` did not work. Now it works if `/proc` is mounted. The warning about a configuration file that a tool does not read now also says that naming the file turns off your other ones.
