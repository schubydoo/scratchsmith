---
default: patch
---

#### A crash of syft or grype is quoted from its start

When syft or grype ended by a signal such as `SIGABRT`, the error of `pack` said `(no messages)`. For another crash, it could quote only the end of a long dump. Now the error quotes the first lines, which name the cause.
