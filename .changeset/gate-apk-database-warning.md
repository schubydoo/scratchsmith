---
default: minor
---

#### Warn when a scan gate cannot see the packages of an apk database

`--packages` cannot read the apk database of Alpine or Wolfi yet, so a scan gate such as `--scan-fail-on` passed there without a word about the packages that it did not see. With the default `--packages`, the report now has a warning for that, also for a `--sysroot` root. The exit code is the same. Set `--packages none` to pack without the warning.
