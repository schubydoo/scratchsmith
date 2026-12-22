---
default: minor
---

#### `pack --output` warns when it cannot stage in a private folder

When `$TMPDIR` is missing or read-only, or has too little room for the rootfs, its copy and the tools that work there, `pack --no-build` stages in the `--output` directory, as in 2.6.5, and warns. If another user can change that directory, the warning says that 3.0 will refuse it. The exit code does not change.
