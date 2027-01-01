---
default: minor
---

#### `lint` shows `unknown` for the canary and fortify of a static program

A static program takes no symbol from a library, so `lint` cannot check either, and `no` was a guess. The JSON report has the new field `canary_detectable`, which is `false` for such a program, and `fortify_detectable` is now `false` there too (it was `true`). `--fail-on no-canary` and `no-fortify` still exit `1` for it, unless it has such a symbol itself, and now warn that they cannot be checked.
