---
default: patch
---

#### `--strip` and `--packages` work with a very large environment

In 2.6.4, `pack --strip` could fail with `Argument list too long` when the environment took most of the system's limit for one command. With an environment of 128 KiB or more, the release binary also ran `dpkg-query` once for each path to look up packages, which could take many seconds. Now both size their calls from the real limit.
