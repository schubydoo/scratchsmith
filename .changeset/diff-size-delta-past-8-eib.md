---
default: patch
---

#### `diff` shows the right size change for very large trees

The text report of `diff` ends with the change in total size. When the files of one tree claimed more than 8 EiB, which a few sparse files can do, that change had the wrong sign and the wrong amount. It is now correct. The two totals and the JSON report were not affected.
