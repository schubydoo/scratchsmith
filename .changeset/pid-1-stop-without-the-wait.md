---
default: patch
---

#### As PID 1 in a container, scratchsmith stops as soon as its tools have ended

When scratchsmith was PID 1 and got a SIGINT, SIGTERM, SIGHUP or SIGQUIT while a hook or a tool ran, it always waited the full 2 seconds if that tool left ended child processes behind. It now ends as soon as every process in the tool's process group has ended. A process that still runs keeps its 2 seconds, and the exit code stays 128 plus the signal number.
