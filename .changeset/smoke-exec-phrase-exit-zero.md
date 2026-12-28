---
default: patch
---

#### `--smoke` passes a foreign program that only prints `exec format error`

If the image is for another architecture than the host, a program that printed `exec format error` failed the smoke run, also when it ran and exited `0`. Now the message counts only after an exit code other than `0`. An image that the host cannot run still fails.
