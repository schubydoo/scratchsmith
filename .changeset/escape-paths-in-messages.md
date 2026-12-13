---
default: security
---

#### Paths in errors and warnings are escaped

A file, link or library name that `pack` quotes in an error or a warning is now escaped, and so is each warning line of the text report. A path you typed is escaped the same way in an error or a warning, such as an `--output` directory, an `--oci-archive` file, a config file, a binary that is not there, or the archive and directory of `unpack`, and so is the binary in the `--watch` status lines. A name taken from the packed tree, a `--sysroot` root or an `--add-file` source can no longer hold a newline that forges a line of output, or a terminal control sequence that rewrites what the terminal shows. A quote, apostrophe or backslash in an honest name now shows escaped too, as `\"`, `\'` or `\\`, also in the `warnings` list of `--format json`, so a script that matches a path in a warning must match the escaped form.
