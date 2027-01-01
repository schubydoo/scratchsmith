---
default: minor
---

#### `post-pack` hooks run with `pack go` and `pack github`

A `[hooks]` table that lists only `post-pack` commands now works with `pack go`, `pack github` and `[fetch]`. Up to 2.10.0, such a pack exited `2`. The report file of the hook names the source, and `SCRATCHSMITH_BINARY` is a temporary file that is removed when the pack ends. A table with a `pre-pack` command still exits `2`, and the message now names `pre-pack`. See [Hooks](https://schubydoo.github.io/scratchsmith/latest/ci/#run-your-own-steps-before-and-after-a-pack).
