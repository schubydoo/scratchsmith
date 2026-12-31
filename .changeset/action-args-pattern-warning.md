---
default: minor
---

#### The GitHub Action warns about a file name pattern in `args`

If a `*`, `?` or `[...]` in the `args` input expands to file names on the runner, the Action now prints a warning. `pack` gets the same arguments as before.
