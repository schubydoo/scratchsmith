---
default: patch
---

#### A Ctrl-C ends scratchsmith while a tool cannot start

If the start of a tool hung, for example because the tool is on a network or FUSE mount that does not answer, a SIGINT, SIGTERM, SIGHUP or SIGQUIT did not end scratchsmith until the start went on. Such a tool now gets the same 2 seconds as a running one. Then scratchsmith kills it and ends by the signal. The engine's `rm -f` and `rmi` that remove the container and the image name of a `--smoke` run also get at most 2 seconds each to start.
