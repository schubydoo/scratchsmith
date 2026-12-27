---
default: patch
---

#### Report a dpkg lookup that failed with exit code 1

If `dpkg-query` failed with exit code 1 and an error of its own, `pack` read that as "no package owns these files". It exited `0` with an empty package list and no warning. Now `--packages image`, or `--packages sbom` with `--sbom` or `--scan`, exits `1` with dpkg's message, where it exited `0`. The default selection and `--packages report` warn and still exit `0`.
