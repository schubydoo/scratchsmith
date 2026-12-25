---
default: patch
---

#### The `--add-binary` error for `$ORIGIN` gives a command only if it is safe to paste

If an added program finds libraries through `$ORIGIN` and `DST` is in another directory, the error names the `--add-binary` value to use. That value is now quoted if a path in it holds a space. If a path holds any character other than an ASCII letter, a digit, a space or one of `/._+-`, the error names the paths in words and gives no command.
