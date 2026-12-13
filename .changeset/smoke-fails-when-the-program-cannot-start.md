---
default: security
---

#### Refused: a `--smoke` run in which the program never started

`--smoke` used to pass a run in which glibc's loader refused a library version, such as `version 'GLIBC_2.38' not found`. The loader is the part of glibc that starts a program, so the program never ran. That run now fails the pack with exit `1` and quotes the loader's message. If you hit this, pack on a host whose glibc is at least the version named.
