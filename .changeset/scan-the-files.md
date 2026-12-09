---
default: patch
---

#### `--scan` with `--sbom` no longer counts Go vulnerabilities in code the program does not link

`--scan` with `--sbom` used to scan the SBOM, which cannot carry the functions a Go program links, so grype counted every known vulnerability in the Go version and modules, most of them in code the program does not link. `--scan` now scans the packed files with or without `--sbom`, as it already did without it, so both count the same and the SBOM is still written. With `--sbom`, a `--scan-fail-on` pack that failed only on vulnerabilities in code the program does not link may now pass. Scanning the saved SBOM later with `grype sbom:` still counts those.
