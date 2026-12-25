---
default: patch
---

#### `pack` no longer waits 50 ms for `ldconfig`

Since 2.7.2, a pack of a dynamic glibc program took about 50 ms longer than before, because scratchsmith looked only every 50 ms whether `ldconfig` had ended. Now a small pack takes about as long as with 2.7.0.
