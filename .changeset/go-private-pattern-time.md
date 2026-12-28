---
default: patch
---

#### `pack go` reads a `GOPRIVATE` pattern with many stars fast

A pattern in `GOPRIVATE` or `GONOSUMDB` with many `*` could keep `pack go` busy for minutes. It now takes no noticeable time. The modules that a pattern matches stay the same.
