---
default: minor
---

#### A warning that names the 3.0 limit for a silent registry

If a registry request of `--push`, `index` or `verify` moves no data in either direction for 30 minutes, a new warning says that 3.0 ends such a request with exit code 1. It comes beside the warnings that a silent registry already gives. The command still goes on waiting, with the same exit code.
