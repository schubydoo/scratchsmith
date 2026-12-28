---
default: patch
---

#### `pack go` and `pack github` remove the program's directory when a signal ends them

If SIGINT (Ctrl-C), SIGTERM, SIGHUP or SIGQUIT ends `pack go` or `pack github`, scratchsmith now removes `scratchsmith-go-*` or `scratchsmith-github-*` from `$TMPDIR` first. Before, that directory stayed, and the second can hold up to 2 GB. It still stays after a SIGKILL, or if the removal takes more than 2 seconds.
