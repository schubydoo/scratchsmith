---
default: security
---

#### `pack --output` stages in a private folder

Up to 2.6.5, another user who could write to the `--output` directory could make `pack --no-build` write outside it, or hide files from `--scan-fail-on`. Now the pack stages under `$TMPDIR` and then copies the result. As a security exception, it exits 1, not 0, when another user puts an entry there, or when anything else takes a name that the pack copies or changes a directory before the pack fills it. Any other entry, such as a cache of syft, stays there with a warning. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-directory-that-changes-while-pack-runs).
