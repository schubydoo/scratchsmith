---
default: security
---

#### `--sign` escapes the messages of cosign

Through 2.7.2, `pack --sign` and `index --sign` passed the messages of `cosign sign` and `cosign attest` to standard error as they were, with any text of the registry in them. Now each line goes behind `|`, a character that breaks or reorders a line, such as an escape character or a carriage return, is escaped, and a line of more than about 21 KiB is broken. In a terminal, the login link and the prompt for a code still show at once, and cosign still reads your answer. Exit codes stay the same.
