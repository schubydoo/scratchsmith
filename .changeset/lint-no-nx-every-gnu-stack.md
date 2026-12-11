---
default: security
---

#### `lint --fail-on no-nx` reads every `PT_GNU_STACK` entry

`lint` read NX from the first `PT_GNU_STACK` entry only, but the kernel honours the last, so a
binary with two entries and an executable stack passed `--fail-on no-nx`. `lint` now reports NX
only when the binary has a `PT_GNU_STACK` entry and none of them marks the stack executable, and
such a binary now fails `--fail-on no-nx` with exit `1`. Its stack is executable when it runs, so
no binary that really has NX is refused.
