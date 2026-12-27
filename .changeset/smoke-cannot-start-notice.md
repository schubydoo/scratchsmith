---
default: deprecated
---

#### `--smoke` after a warning that a program cannot start

`pack` warns that a program, such as an `--add-binary` one, cannot start when the image's loader does not find one of its libraries. With `--smoke`, the pack still passes if the run itself passes, but it now says on standard error that [3.0 will fail it](https://schubydoo.github.io/scratchsmith/latest/deprecations/#smoke-version-gap). To fix it, do what the warning says. A warning that a program cannot open a file does not count.
