---
default: patch
---

#### Earlier and clearer checks in `verify`, registry logins and `pack github`

Without `--sbom`, `verify` now refuses a pattern with an unmatched `)` before it asks the registry, still with exit `1`. A Docker configuration file that cannot be read or parsed still counts as no login, but `--push`, `index` and `verify` now warn about it. `pack --asset` with a file that is no archive now works over a `[fetch]` table that sets `asset-member`. An error about a wrong digest from a registry says so only once.
