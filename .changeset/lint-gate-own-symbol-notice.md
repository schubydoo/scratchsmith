---
default: deprecated
---

#### A `lint` gate that passes only through a symbol of the program itself

In 3.0, `--fail-on no-canary` and `--fail-on no-fortify` count only a symbol that the program takes from a library. Build the program with that protection, or drop the gate. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#lint-gate-own-symbol).
