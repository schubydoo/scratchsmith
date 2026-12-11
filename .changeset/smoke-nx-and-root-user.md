---
default: security
---

#### `--smoke`, the NX gate and the root warning see what the runtime does

`pack --smoke` now fails when glibc's loader refuses a library version (`version 'GLIBC_2.38' not found`, or a version lookup error), when the container runtime itself fails with exit code 125, and when the pack has already warned that the image will not start. Each of these passed before.

`lint` reports NX only when the binary has a `PT_GNU_STACK` entry and none of its entries marks the stack executable. It read only the first entry, and the kernel honours the last, so a binary with two entries could pass `--fail-on no-nx` with an executable stack.

An empty uid in `--user` or the `user` key, and uid `0` in any other spelling such as `00` or `+0`, now get the warning that the image runs as root, which the runtime does. An empty uid is also deprecated, with a warning on standard error, and 3.0 will refuse it.
