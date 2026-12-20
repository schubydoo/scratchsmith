---
default: patch
---

#### The rpm 4.11 hint needs rpm 4.11's exact line and exit code

Through 2.6.3, any failed `rpmdb --exportdb` that printed no header got the hint that rpm 4.11 has no `--exportdb`. Now the hint needs the whole line `rpmdb: --exportdb: unknown option` and exit code 1, which is what rpm 4.11 gives.
