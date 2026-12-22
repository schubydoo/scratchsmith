---
default: patch
---

#### Under `--sysroot`, `--add-binary` takes the image place of a program that uses `$ORIGIN`

A program can find its libraries through `$ORIGIN`, the directory it sits in. Under `--sysroot DIR`, `pack` refused `--add-binary DIR/opt/tool:/opt/tool` for such a program. The error named the path with the `DIR` prefix, where the program can fail to start with exit code 127. If each search entry with `$ORIGIN` starts with it, `pack` now accepts the place without the prefix, and the error names that place. The path with the prefix is still accepted.
