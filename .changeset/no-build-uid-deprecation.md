---
default: patch
---

#### `pack --no-build` warns about a `--user` with no uid

With `--no-build`, `pack` printed no deprecation for an empty uid in `--user`, such as `--user :1000`, or one of only whitespace. 3.0 will refuse such a value there too, so `pack` now prints the same line on standard error as for an image. The exit code stays the same.
