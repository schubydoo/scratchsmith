---
default: deprecated
---

#### A file name pattern in the `args` input of the GitHub Action

The Action expands a `*`, `?` or `[...]` in `args` to the files that match on the runner. In 3.0, it passes the pattern to `pack` as written. Write the file names themselves. See [Deprecations](https://schubydoo.github.io/scratchsmith/latest/deprecations/#deprecated-input-shapes).
