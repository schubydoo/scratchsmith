---
default: patch
---

#### `--smoke` with nerdctl fails when the container never started

With `--runtime nerdctl`, `pack --smoke` could print `smoke-run ok` although the program never ran, as with a `--user` name that the image does not have. nerdctl exits with code 1 for its own failure, and scratchsmith read that as the program's own exit code. Now `pack` asks nerdctl, and a run whose container never started exits 1, where it exited 0. If nerdctl gives no clear answer, the pack still passes, with a warning.
