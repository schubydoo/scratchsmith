---
default: minor
---

#### `graph` warns when the loader opens another file than the graph shows

A library in a folder literally named `$ORIGIN` or `$LIB` is found by its name as written, but glibc's loader expands the token and opens another path. `graph` showed that library with no sign of this. It now prints a `warning:` line with the path that the loader opens. `--format json` has these lines in a new `warnings` list. The exit code does not change.
