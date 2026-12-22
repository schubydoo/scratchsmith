---
default: security
---

#### `pack --output` stages in a private folder

Up to 2.6.5, another user who could write to the `--output` directory could make `pack --no-build` write outside it, or hide files from `--scan-fail-on`. Now the pack stages under `$TMPDIR`, which needs room for the whole rootfs, and then copies the result. As a security exception, a pack exits 1, not 0, when something else makes or replaces an entry that it needs in that directory. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-directory-that-changes-while-pack-runs).
