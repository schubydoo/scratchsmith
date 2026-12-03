---
default: patch
---

#### The image architecture comes from the packed binary

The image config's `architecture` is now taken from the packed ELF when it is x86_64 (`amd64`) or aarch64 (`arm64`), not from the host. Every image that packed before keeps its architecture, except one case: a static binary of the other of those two arches, such as a static aarch64 binary packed on an amd64 host, was stamped with the host's architecture and is now stamped with its own. Any other machine keeps the host's architecture, as before.
