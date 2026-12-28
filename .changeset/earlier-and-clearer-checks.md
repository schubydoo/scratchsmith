---
default: patch
---

#### Earlier and clearer checks in `verify`, registry logins and `pack github`

`verify` now refuses a pattern with an unmatched `)`, an empty identity and an empty issuer before it asks the registry, still with exit `1`. A Docker configuration file that cannot be read or parsed still counts as no login, but `--push`, `index` and `verify` now warn about it. `pack github --asset` with a file that is no archive now works over a config that sets `asset-member`. An error about a wrong digest from a registry says so only once.
