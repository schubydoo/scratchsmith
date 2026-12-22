---
default: minor
---

#### `pack --output` warns when it cannot stage in a private folder

`pack --no-build` now stages in `$TMPDIR` first, and syft and grype read the rootfs there. If the pack cannot use `$TMPDIR`, or a tool cannot work there, it stages in the `--output` directory, as in 2.6.5, and warns. So a syft or grype that sees only your project folder still works. If another user can change the `--output` directory, the warning says that 3.0 will refuse it.
