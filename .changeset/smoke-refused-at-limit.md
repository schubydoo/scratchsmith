---
default: patch
---

#### `pack --smoke` fails on a busy host too if the kernel refused the program

On a busy host, docker's command can still run after the 15 seconds of the smoke run, although the kernel refused the program (`exec format error`), for example because the host has no emulator for an arm64 image. `pack` then printed `smoke-run ok` and exited `0`. It now names the cause and exits `1` if the engine says that the container has ended with an error. If the engine gives no clear answer, or the pack already warned that a file may not start, it still exits `0`, and the warning now says that the program did not start and names a missing emulator.
