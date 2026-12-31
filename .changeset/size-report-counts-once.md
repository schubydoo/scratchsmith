---
default: patch
---

#### List and count a replaced file once in the size report

With `--sysroot`, a file from outside the root and one in it can have the same path in the image, which holds only one of them. The report of `pack` listed that path twice, and its totals counted the file twice. Now it lists and counts the path once. `--max-size` was right already, and what the image holds does not change.
