---
default: minor
---

#### `--packages` names the packages of Alpine and Wolfi

On a host or `--sysroot` root with an apk database, `pack` now names the package behind each bundled file. The JSON report lists them in the new field `apk_packages`, and `packages` stays `null` there. An explicit `--packages sbom` or `image` exited `1` on such a host and now exits `0`, unless the database cannot be read. By default, `--sbom` and `--scan` see these packages too, so a gate such as `--scan-fail-on high` can find more and exit `1` where it exited `0`, unless you set `--packages report`.
