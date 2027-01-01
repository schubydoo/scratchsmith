---
default: patch
---

#### A registry that pauses for 30 seconds no longer ends a push

`--push`, `index` and `verify` could fail with `Operation timed out (os error 110)` if the registry stopped reading an upload for 30 seconds, or if the network lost a packet or was down for a few seconds while the registry was silent. They now go on, with a warning after 60 seconds. A download of `pack github` gets through such an outage too, and still fails after 60 seconds without data. If the network goes down for good during an upload, the command now usually takes about 15 to 30 minutes to exit `1`.
