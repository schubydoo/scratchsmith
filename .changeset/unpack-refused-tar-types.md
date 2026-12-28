---
default: patch
---

#### `unpack` warns about a tar type that Docker and podman refuse

A layer with an entry of tar type `7` or of an unknown type still unpacks with exit `0`, and `unpack` now warns that Docker and podman refuse that layer. The report now also lists the file capabilities of such an entry.
