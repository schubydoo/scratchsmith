---
default: patch
---

#### `doctor` no longer hangs on a tool that does not answer

`doctor` now gives each tool 5 seconds to print its version. A tool that does not answer in time is stopped, with every process it started, and its row shows `warn` with the reason. Before, one stuck tool or wrapper on `PATH` held up the whole report with no output.
