---
default: minor
---

#### `pack --output` warns when it cannot stage in a private folder

When `$TMPDIR` is missing, read-only or too small, `pack --no-build` stages in the `--output` directory, as in 2.6.5, and warns. If another user can change that directory, the warning says that 3.0 will refuse it. The exit code does not change.
