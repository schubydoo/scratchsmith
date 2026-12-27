---
default: deprecated
---

#### A library that the loader cannot load or find

3.0 refuses [a library of another architecture](https://schubydoo.github.io/scratchsmith/latest/deprecations/#library-of-another-architecture), a program that cannot start because [only an `--include` library finds](https://schubydoo.github.io/scratchsmith/latest/deprecations/#start-library-of-an-include) one of its libraries, and [a library directory whose name holds a line break](https://schubydoo.github.io/scratchsmith/latest/security-changes/#library-directory-with-a-line-break). It also follows [musl's own search](https://schubydoo.github.io/scratchsmith/latest/architecture/#the-search-rules-of-musls-loader) for a musl program. Each warning says what to change.
