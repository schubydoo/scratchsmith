---
default: minor
---

#### `graph` warns when the loader opens another file than the graph shows

This happens for a library in a folder literally named `$ORIGIN` or `$LIB`, because glibc's loader expands the token. The line names the path that the loader opens. `--format json` has it in a new `warnings` list.
