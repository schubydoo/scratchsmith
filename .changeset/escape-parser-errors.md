---
default: patch
---

#### Command-line and config parse errors escape control and bidi characters in the values they show

An error about an unknown flag, a bad flag value or a bad `scratchsmith.toml` printed the value as given, so a newline or a terminal escape in it could forge a line of output. Such a character is now escaped. The errors of `pack go` about the Go host, and the warning about a `--locale` that the `--sysroot` lacks, do the same. Any other value prints as before, and the exit codes stay the same.
