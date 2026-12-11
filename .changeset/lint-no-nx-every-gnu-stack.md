---
default: security
---

#### `lint --fail-on no-nx` reads every `PT_GNU_STACK` entry

`lint` read NX from the first `PT_GNU_STACK` entry only, but the kernel honours the last, so a
binary with two entries and an executable stack passed `--fail-on no-nx`. `lint` now reports NX
only when the binary has a `PT_GNU_STACK` entry and none of them marks the stack executable. A
binary with any executable entry now fails `--fail-on no-nx` with exit `1`, even when that entry
comes before a clean last one that the kernel would honour. Linkers write a single `PT_GNU_STACK`
entry, so no working gate depends on the old reading.
