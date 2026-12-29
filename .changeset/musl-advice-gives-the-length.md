---
default: patch
---

#### The musl warning about a path that is too long gives the length that fits

If the path of a musl program is too long for its `$ORIGIN`, `pack` and `graph` advise an absolute directory. musl skips that one too if it is too long. The warning now gives the most bytes that it can have.
