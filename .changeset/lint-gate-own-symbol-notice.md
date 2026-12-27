---
default: deprecated
---

#### A `lint` gate that can pass without the protection

In 3.0, `--fail-on no-canary` and `--fail-on no-fortify` count only a symbol that the program takes from a library. If the program defines such a symbol itself, rename or remove it and build with that protection, or drop the gate. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#lint-gate-own-symbol).
