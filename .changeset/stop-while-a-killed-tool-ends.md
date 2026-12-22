---
default: patch
---

#### A signal stops scratchsmith while it waits for a tool that it killed

After a time limit, scratchsmith kills the tool and waits for it to end. A killed process can take long to end, for example in a read from a hung network mount, and until then scratchsmith did not react to Ctrl-C or SIGTERM. It now ends by the signal after at most 2 seconds.
