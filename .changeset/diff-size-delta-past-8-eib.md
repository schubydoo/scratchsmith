---
default: patch
---

#### `diff` shows the right size change for very large trees

The text report of `diff` ends with the change in total size. In 2.6.4, a change of 8 EiB or more, which two sparse files can make, had the wrong sign and the wrong amount. It is now right for totals below 16 EiB. This bug did not affect the two totals or the JSON report.
