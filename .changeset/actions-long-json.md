---
default: patch
---

#### GitHub Actions: a long string no longer breaks a JSON report

Under GitHub Actions, a report with a line longer than 64 KiB got a line break there, so the JSON did not parse and the run still exited `0`. Now the report stays whole.
