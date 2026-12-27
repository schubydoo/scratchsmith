---
default: deprecated
---

#### A limit of grype's own when the scan cannot see the packages

If grype reports a `fail-on-severity` of its own configuration, 3.0 also fails a `--scan` that cannot see the packages, as for [`--scan-fail-on`](https://schubydoo.github.io/scratchsmith/latest/deprecations/#gate-without-package-records). That is a limit such as one in `GRYPE_FAIL_ON_SEVERITY`, in a file named in `GRYPE_CONFIG`, or in `~/.grype.yaml`. The pack now prints a warning, with the same exit code. Fix the cause that the warning names, or set `--packages report`.
