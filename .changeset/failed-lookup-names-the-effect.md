---
default: patch
---

#### The warning for a failed package lookup says what misses the packages

When the default `--packages` lookup fails, the warning now says what misses the packages: with `--sbom`, that the SBOM has no package records, and with `--scan`, that the scan did not see them. Before, it gave only the cause.
