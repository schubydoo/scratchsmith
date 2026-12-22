---
default: minor
---

#### `pack --output` warns when it cannot stage in a private folder

When `$TMPDIR` is missing, read-only or the `--output` directory itself, when an entry of your own takes a name of the rootfs early, or when there is too little room for the rootfs, its copy or the tools that work in `$TMPDIR`, `pack --no-build` stages in the `--output` directory, as in 2.6.5, and warns. If another user can change that directory, the warning says that 3.0 will refuse it. The exit code does not change.
