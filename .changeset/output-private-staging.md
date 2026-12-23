---
default: security
---

#### `pack --output` stages in a private folder

Up to 2.6.5, another user who could write to the `--output` directory could make `pack --no-build` write outside it, or hide files from `--scan-fail-on`. Now the pack stages under `$TMPDIR` and then copies the result. As a security exception, it [exits 1](https://schubydoo.github.io/scratchsmith/latest/deprecations/#output-directory-that-changes-while-pack-runs), not 0, when it finds an entry of another user there, or sees that something takes, replaces or removes a name of the rootfs in a directory that another user can change. An entry of your own, such as a cache of syft, stays there with a warning.
