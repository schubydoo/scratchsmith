---
default: security
---

#### `lint --fail-on no-nx` reads every `PT_GNU_STACK` entry

A binary's `PT_GNU_STACK` entry says whether its stack can run code (NX). `lint` read only the first such entry, but the kernel uses the last. A binary whose later entry makes the stack executable now reports `nx: false` and fails `--fail-on no-nx` with exit `1`. Linkers write one entry, so normal binaries are not affected.
