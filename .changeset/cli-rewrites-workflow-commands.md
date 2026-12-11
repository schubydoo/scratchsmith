---
default: security
---

#### Workflow commands in scratchsmith's output no longer act on a GitHub Actions job

scratchsmith's report, warnings and hook output carry names from the packed binary and its
libraries, so a binary could print `::add-mask::`, `::error::` or a `##[` command that the runner
then acted on. The action now turns off the runner's workflow commands while scratchsmith runs.
And whenever `GITHUB_ACTIONS` is `true`, as on every runner, scratchsmith rewrites them in its
own output and in the output of every program it runs, hooks included: a `::` that starts a
line, after any leading whitespace, prints as `:\u003a`, and `##[` anywhere prints as `#\u0023[`.
`--format json` still parses to the same values. A hook that masks a secret with `::add-mask::`
no longer masks it, so mask secrets in an earlier step. Other workflow commands in hook output,
such as `::group::` and `::notice::`, stop working too, while `$GITHUB_OUTPUT`, `$GITHUB_ENV` and
`$GITHUB_STEP_SUMMARY` still work. A container that a `run:` step starts with `docker run`, such
as the `:toolbox` image, does not see `GITHUB_ACTIONS`, so pass `-e GITHUB_ACTIONS` to it.
