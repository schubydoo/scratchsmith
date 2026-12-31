---
default: minor
---

#### `pack --scan` warns if a limit of grype's own passes a file that grype could not read

If grype reports a `fail-on-severity` of its own configuration, such as one in `GRYPE_FAIL_ON_SEVERITY`, and could not unpack or copy a file of the image, or can miss a Nix database, `pack` now prints a deprecation warning. The exit code and the warning in the report do not change.
