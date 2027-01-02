---
default: minor
---

#### `pack --smoke` names a missing emulator on a busy host too

On a busy host, docker can report that the kernel refused the program (`exec format error`), but not end its command within the 15 seconds of the smoke run. `pack` then only said that the program may not have run, or even printed `smoke-run ok`. It now warns that the program did not start and, for an image of another architecture, that the host has no emulator for it. The exit code stays `0` in this case.
