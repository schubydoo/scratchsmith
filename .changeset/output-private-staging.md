---
default: security
---

#### `pack --output` stages in a private folder

Up to 2.6.5, another user who could write to the `--output` directory could make `pack --no-build` write outside it, or hide files from `--scan-fail-on`. Now the pack stages under `$TMPDIR` and then copies the result. As a security exception, it exits 1, not 0, when something else puts an entry there before the pack copies it, or changes a directory before the pack fills it. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-directory-that-changes-while-pack-runs).
