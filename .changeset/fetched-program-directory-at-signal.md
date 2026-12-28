---
default: patch
---

#### `pack go` and `pack github` remove the program's directory when a signal ends them

If SIGINT (Ctrl-C), SIGTERM, SIGHUP or SIGQUIT ends `pack go` or `pack github`, scratchsmith now removes `scratchsmith-go-*` or `scratchsmith-github-*` from `$TMPDIR` first. Before, that directory stayed, and the second can hold up to 2 GB. scratchsmith has 2 seconds for the removal, and up to 1 of them can go to the wait for a killed build to end. What it cannot remove in that time stays, and so does the directory after a SIGKILL.
