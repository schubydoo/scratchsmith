---
default: patch
---

#### The rpm records error says when `rpmdb` failed after scratchsmith's SIGTERM

When `rpmdb --exportdb` prints something that is not a header list and runs on, scratchsmith sends it SIGTERM. Through 2.6.3, an `rpmdb` that caught the signal and exited with a code of its own, such as 1, got an error that read as a failure of its own. Now the error names the bad output as the cause and says that `rpmdb` failed after scratchsmith sent it SIGTERM. The rpm 4.11 hint now needs rpm 4.11's exact `--exportdb: unknown option` line and exit code 1.
