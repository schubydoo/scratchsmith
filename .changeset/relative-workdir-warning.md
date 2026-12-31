---
default: minor
---

#### `pack` warns about a relative `--workdir`

`pack` with a relative path in `--workdir` or the `workdir` key, such as `--workdir data`, now prints one deprecation warning to standard error. Many container runtimes do not start such an image. The image and the exit code do not change.
