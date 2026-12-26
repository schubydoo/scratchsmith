---
default: patch
---

#### Fail `--smoke` when the program never started

`pack --smoke` exited `0` in three cases in which the program never started, and now exits `1`: docker or podman says that the container never started (exit code 125 still only warns, but no longer prints `smoke-run ok`), the kernel refuses the entrypoint with `exec format error`, or glibc's loader refuses a library version and then prints more than 64 KiB. If the engine gives no clear answer, for example because its daemon stopped, or has not started the container after 15 seconds, `--smoke` now warns, does not print `smoke-run ok`, and still exits `0`.
