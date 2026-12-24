---
default: security
---

#### `pack --no-build` clears the setuid, setgid and sticky bits of the files it stages

Through 2.7.1, a file in the `--output` directory kept these bits of its source, but belonged to the user who ran `pack`. As a security exception, each staged file now gets only the read, write and execute bits, also when root packs, and `pack` warns once for each file whose bits it cleared. The exit code is the same, images do not change, and `--tmp` still makes `/tmp` with mode `1777`. If a file of a deployed tree needs such a bit, set its owner and mode there. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#setuid-file-in-a-no-build-rootfs).
