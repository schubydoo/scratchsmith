---
default: patch
---

#### Under `--sysroot`, `--add-binary` takes the image place of a program that uses `$ORIGIN`

A program can find its libraries through `$ORIGIN`, the directory it sits in. Under `--sysroot DIR`, `pack` refused `--add-binary DIR/opt/tool:/opt/tool` for such a program. The error named the path with the `DIR` prefix, where the program can fail to start with exit code 127. `pack` now accepts the place without the prefix for most programs, and the error names the place that the `$ORIGIN` check accepts. The path with the prefix is still accepted.
