---
default: patch
---

#### `diff` no longer shows a huge tree as a small one

`diff` adds up the file sizes of each tree. Up to 2.6.5, a total past 16 EiB, which three sparse files can make, wrapped around to a small number in the text report and in `size_before` and `size_after` of the JSON report. The total now stops at 18446744073709551615 bytes, the largest value that the field holds.
