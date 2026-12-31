---
default: minor
---

#### Warn when an `https` registry leads to plain `http`

`pack --push`, `index` and `verify` now print a warning if a registry with `https` names a plain `http` address for an upload, or if a read by digest is redirected to one. They still use that address, with the same exit code.
