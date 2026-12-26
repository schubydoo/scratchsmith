---
default: security
---

#### `--packages` with `--sysroot` has limits on time and size

Through 2.7.5, a crafted package database under the root could hold `pack` forever, and an `os-release` of any size was read into memory and copied to the image. Now the lookup has a limit of 5 minutes, and limits on its memory and output, and `os-release` may have 1 MiB. As a security exception, an explicit `--packages sbom` or `--packages image` past a limit exits `1`, where the pack did not end or exited `0` before. The default only warns. See [Security changes](https://schubydoo.github.io/scratchsmith/latest/security-changes/#sysroot-package-lookup-past-its-limit).
