---
default: patch
---

#### The rpm records error says when `rpmdb` failed after scratchsmith's SIGTERM

When `rpmdb --exportdb` prints something that is not a header list and runs on, scratchsmith sends it SIGTERM. If `rpmdb` caught the signal and exited with a code of its own, such as 1, the error through 2.6.3 did not say that scratchsmith had sent it SIGTERM. Now the error says that `rpmdb` failed after scratchsmith had sent it SIGTERM.
