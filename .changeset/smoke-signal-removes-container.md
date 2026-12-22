---
default: patch
---

#### A signal during `--smoke` removes the container

When a signal ended `pack --smoke`, the program could run on in its container. After a Ctrl-C, only a program that ignores it did. Now `pack` removes the container before it ends, which can take a few seconds. With podman, a program that still runs at the 15-second limit now gets SIGKILL at once, as with docker. Before, it got SIGTERM and up to 10 seconds to end. This also holds when the `docker` command is podman.
