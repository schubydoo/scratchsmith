---
default: perf
---

#### `diff` reads a file only when it needs to compare it

Through 2.6.1, `diff` computed the SHA-256 of every file in both trees. Now, when both trees have
a file at the same size, `diff` compares its bytes and stops at the first difference. A file that
is in one tree only or that changed size is not read. On two 3 GB trees from the page cache,
`diff` went from about 3.4 s to about 0.6 s. The report does not change.
