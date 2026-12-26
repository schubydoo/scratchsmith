---
default: security
---

#### GitHub Actions: a command-line error holds no workflow command

An error about the command line, such as an unknown flag, repeats what was typed. Under GitHub Actions, that text did not pass the filter for workflow commands. Now it does, and the exit code is still `2`.
