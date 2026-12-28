---
default: security
---

#### `unpack` keeps the setuid and setgid bits of a file that a later layer links again

If a link of a later layer changes the mode or owner of a file that has other names, `privileged_paths` now lists those names with every setuid and setgid bit that a container runtime can give them. An owner is `null` if runtimes can give the file those bits with different owners, and `unpack` prints a warning. No exit code changes. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#a-setuid-file-that-a-later-layer-links-again).
