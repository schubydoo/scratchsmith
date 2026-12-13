---
default: security
---

#### Tool and registry messages in errors are escaped and capped

When syft, grype, `cosign verify`, strip, upx, ldconfig, localedef, dpkg-query, rpm, the engine's `load`, `go env` or `go version -m` for `pack go`, or a `--smoke` run fails, the error now quotes only the last 20 lines of its messages, cut at 512 bytes each, and escaped when they hold a newline, a terminal control sequence or a character that reorders text. One line stays on the error's own line, and two or more go on lines of their own behind `|`. A registry's answer quoted in a `--push`, `index` or `verify` error is escaped and cut at 1 KiB. Through these messages, a registry, an image or a packed binary can no longer forge a line of output or send a terminal control sequence, and scratchsmith keeps only a bounded tail of a tool's or a smoke run's messages while it reads them. `cosign sign` and `cosign attest` still print to the terminal as they are, because keyless signing shows a login link there.
