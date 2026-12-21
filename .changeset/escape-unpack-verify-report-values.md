---
default: patch
---

#### Text reports and errors escape control and bidi characters in the values they show

The text reports of `pack`, `index`, `unpack` and `verify` printed the paths, image references, identity and issuer as given. The errors about a locale, a size, an identity pattern, a profile, a required or denied library, or an `--add-file` or `--add-binary` value did the same. A newline or a terminal escape in one of them could forge a line of output. A value that holds a character that breaks or reorders a line is now escaped, and any other value, and `--format json`, print as before.
