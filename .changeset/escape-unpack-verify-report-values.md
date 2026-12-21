---
default: patch
---

#### `unpack` and `verify` escape control and bidi characters in their text reports

The text reports of `unpack` and `verify` printed the paths, the image reference, the identity and the issuer as given. A newline or a terminal escape in one of them could forge a line of the report. A value that holds a character that breaks or reorders a line is now escaped. Any other value, and `--format json`, print as before.
