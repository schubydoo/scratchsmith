---
default: patch
---

#### `diff` no longer shows a huge tree as a small one

`diff` adds up the file sizes of each tree, and three sparse files can already claim more than 16 EiB. Up to 2.6.5, such a total wrapped around to a small number, in the text report and in the JSON report. The total now stops at 18446744073709551615 bytes, the largest value that `size_before` and `size_after` hold.
