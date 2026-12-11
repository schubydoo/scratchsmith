---
default: security
---

#### scratchsmith rewrites workflow commands in its output on GitHub Actions

When `GITHUB_ACTIONS` is `true`, scratchsmith rewrites the runner's workflow commands in its
own output and in the output of every program it runs, hooks included. Names from the packed
binary and its libraries reach that output, so a binary could print `::add-mask::`, `::error::`
or a `##[` command into the job. A `::` at the start of a line now prints as `:\u003a`, and `##[`
as `#\u0023[`. `--format json` parses to the same values. A hook that masks a secret with
`::add-mask::` no longer masks it, so mask secrets in an earlier step.
