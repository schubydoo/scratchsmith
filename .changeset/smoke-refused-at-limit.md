---
default: patch
---

#### `pack --smoke` fails on a busy host too if the kernel refused the program

On a busy host, docker's command can still run after the 15 seconds of the smoke run, although the kernel refused the program, such as an arm64 one with no emulator. `pack` then printed `smoke-run ok` and exited `0`. It now exits `1` and names the cause, unless the pack gave any warning before the run, other than `no NSS modules staged` for a static program. If docker does not say that the container started, `pack` still exits `0`, and the warning now names the cause.
