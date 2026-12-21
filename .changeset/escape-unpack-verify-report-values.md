---
default: patch
---

#### `unpack` and `verify` escape a control character in their text reports

The text reports of `unpack` and `verify` printed the paths, the image reference, the identity and the issuer as given. A newline or a terminal escape in one of them could forge a line of the report. A value that holds such a character is now escaped. Any other value, and `--format json`, print as before.
