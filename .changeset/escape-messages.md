---
default: security
---

#### Names and tool messages are escaped in errors and warnings

Errors and warnings now escape file names, tool messages and registry answers. So none of them can forge a line of output or rewrite the terminal. A quote, apostrophe or backslash in a path now shows with a backslash, also in the `warnings` list of `--format json`. An error that quotes a tool, such as cosign, syft or a `--smoke` run, now shows only its last lines, each indented with `  | `. If a script matches a path or a tool message in an error or warning, match the new form.
