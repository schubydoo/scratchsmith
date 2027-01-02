---
default: minor
---

#### `--packages` names the packages of Alpine and Wolfi

With an apk database on the host, in the `--sysroot` root or in the image of `--sysroot-image`, `pack` now lists the package behind each bundled file in the new report field `apk_packages`. `packages` stays `null` there. An explicit `--packages image`, or `sbom` with `--sbom` or `--scan`, exited `1` there and now exits `0`, unless a package database cannot be read or the records cannot be written. By default, the SBOM and the scan see these packages too, so a gate such as `--scan-fail-on high` can find more and exit `1` in place of `0`, unless you set `--packages report`.
