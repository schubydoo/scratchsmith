---
default: security
---

#### Tool and registry messages in errors are escaped and capped

When syft, grype, cosign, strip, upx, ldconfig, localedef, dpkg-query, rpm, the engine's `load` or a `--smoke` run fails, the error now quotes only the last 20 lines of its messages, each on its own line behind `|`, cut at 512 bytes, and escaped when it holds a character that breaks or reorders a line. A registry's answer quoted in a `--push`, `index` or `verify` error is escaped and cut at 1 KiB. A registry, an image or a packed binary can no longer forge a line of output or send a terminal control sequence through these messages, and scratchsmith holds at most 64 KiB of a tool's or a smoke run's messages.
