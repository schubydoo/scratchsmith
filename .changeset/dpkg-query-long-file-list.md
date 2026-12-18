---
default: patch
---

#### `--packages` handles a file list too long for one `dpkg-query` call

Through 2.6.2, on a dpkg host the package lookup asked `dpkg-query -S` about every file in one call.
The list could pass the system's limit for arguments, and then that call failed with
`Argument list too long`. The pack then warned and named no packages. With `--packages image`, or
`--packages sbom` with `--sbom` or `--scan` on, it failed instead. Now scratchsmith splits such a
list over several `dpkg-query` calls, and the packages it names do not change.
