---
default: security
---

#### Paths in errors and warnings are escaped

A file, link or library name that `pack` quotes in an error or a warning is now escaped, and so is each warning line of the text report. A name taken from the packed tree, a `--sysroot` root or an `--add-file` source can no longer hold a newline that forges a line of output, or a terminal control sequence that rewrites what the terminal shows.
