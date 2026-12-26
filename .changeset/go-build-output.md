---
default: security
---

#### `pack go` escapes the output of the build

The output of `go install` can hold text from a module. Before, it reached the terminal as it was, so a module could send a terminal escape or print a line that looked like one of scratchsmith's. Now each line goes behind `|`, and a character that breaks or reorders a line is escaped. The output still comes live.
