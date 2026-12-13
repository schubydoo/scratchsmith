---
default: minor
---

#### Four command lines that worked in 2.5.0 now print a deprecation warning

Each of these still works and keeps its exit code, but prints a warning on standard error. 3.0 will refuse it or fail the pack:

- an empty uid, or a uid of only whitespace, in `--user` or the `user` key
- `index --sign` with a source named by a tag
- a `--smoke` run that exits 125, or that follows a library-version warning
- `--upx` with `--sbom` or `--scan`, or with `--scan-fail-on` for a program that is not Go

The Deprecated section below says what to do for each. Also, `--user` now warns that the image runs as root for any spelling of uid 0, such as `00`.
