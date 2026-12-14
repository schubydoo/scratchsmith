---
default: security
---

#### Refused: a registry password sent to an `http` address named next to Basic

A registry can name Basic and Bearer on one header line. Before, scratchsmith missed the Bearer part, and the password went to its token address with no `https` check. Now that address is checked as any other, so an `http` address there fails `--push`, `index` or `verify` with exit `1`. See [Deprecations](https://schubydoo.github.io/scratchsmith/deprecations/#refused-without-a-deprecation-cycle).
