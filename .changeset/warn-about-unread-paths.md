---
default: patch
---

#### Warn if a search path cannot be read

If the disk or a network share gave an error for a path, `pack` and `graph` took the file for missing and did not say so. The image could then lack a file or hold another copy. Now they print a warning with the path and the error, once for each kind of error. The exit code of `graph` does not change.
