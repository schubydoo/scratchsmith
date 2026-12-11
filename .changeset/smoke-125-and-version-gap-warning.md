---
default: minor
---

#### `--smoke` warns on a run that exits 125 or follows a library-version warning

A `--smoke` run that exits with code 125, or that follows a pack warning of a library version
the image lacks, now passes with a deprecation warning on standard error. The 125 warning quotes
the engine's messages, and the version warning names the object that will not start. The pack and
its exit code are unchanged.
