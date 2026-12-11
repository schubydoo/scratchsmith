---
default: security
---

#### `lint --fail-on no-nx` reads every `PT_GNU_STACK` entry

`lint` read NX from the first `PT_GNU_STACK` entry only, but the kernel honours the last, so a
binary whose first entry was clean and a later one executable passed `--fail-on no-nx`, though
its stack is executable when it runs. `lint` now reports NX only when the binary has a
`PT_GNU_STACK` entry and none of them marks the stack executable. Such a binary now reports
`nx: false` in `--format json` and fails `--fail-on no-nx` with exit `1`. Linkers write a single
`PT_GNU_STACK` entry, so no working gate depends on the old reading. See
[Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
