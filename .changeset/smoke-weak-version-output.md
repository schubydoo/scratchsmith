---
default: patch
---

#### Pass `--smoke` for a program with a weak version and much output

`pack --smoke` failed for a program that started, if glibc's loader named a missing `weak version` and the program printed much on standard error. About 22 KB was enough if the text was not UTF-8. Such a run now passes.
