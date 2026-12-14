---
default: patch
---

#### `doctor` no longer hangs on a tool that does not answer

Each version command that `doctor` runs now gets 5 seconds. A tool that does not answer in time is stopped, with every process in its group, and its row shows `warn` with the reason. Before, one stuck tool or wrapper on `PATH` held up the whole report with no output.
