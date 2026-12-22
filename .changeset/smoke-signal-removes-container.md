---
default: patch
---

#### A signal during `--smoke` removes the container

When Ctrl-C, SIGTERM, SIGHUP or SIGQUIT ended `pack --smoke`, a program that ignores the signal ran on in its container. Now `pack` removes the container before it ends, which can take a few seconds. With podman, the removal after the 15-second limit no longer waits 10 seconds more.
