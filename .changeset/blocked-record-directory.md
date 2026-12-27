---
default: minor
---

#### Pack on when the package records have no place in the image

If an `--add-file` or a kept link puts a file or a link at `/etc` or at a directory of the package records, such as `/var`, a pack with the default `--packages` and `--sbom` or `--scan` exited `1`. Now it warns, goes on without the package records and exits `0`, as it already did for some `--sysroot` roots. A pack that exited `1` still does with `--packages sbom` or `image`, and with a scan gate: `--scan-fail-on`, a limit in a project's grype file, or one of grype's own, such as `GRYPE_FAIL_ON_SEVERITY`. If grype does not report whether it has a limit, the pack exits `1` too.
