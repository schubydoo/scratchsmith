---
default: patch
---

#### `--smoke` fails if the kernel refused the program, also with crun and a musl-built tini

`pack --smoke` could say that the binary starts and exit `0`, although the kernel had refused it with `Exec format error`. This happened with podman and crun for a bare or relative `--entrypoint`, and with `--init` and a tini built with musl. Both now exit `1`. If the pack already warned that a file may not start, it still exits `0`, and a new warning quotes the refusal.
