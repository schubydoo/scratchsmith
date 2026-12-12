---
default: security
---

#### Workflow commands in scratchsmith's output no longer act on a GitHub Actions job

scratchsmith's report, warnings and hook output carry names from the packed binary and its
libraries, so a binary could print `::error::`, `::group::` or a `##[` command that the runner
then acted on. Whenever `GITHUB_ACTIONS` is `true`, as on every runner, scratchsmith now rewrites
them in its own output and in the output of every program it runs, hooks included: a `::` that
starts a line, after any leading whitespace, prints as `:\u003a`, and `##[` anywhere prints as
`#\u0023[`. `--format json` still parses to the same values. In a hook's output, a line that
starts with `::add-mask::` passes through unchanged, so a hook that masks a secret keeps working.
Hook output goes out a whole line at a time, so its lines never join scratchsmith's.
scratchsmith's own output keeps no mask, because a mask hides its value inside any text: a name
that printed `::add-mask::sha256:` would blank every job output holding a digest. The first line
of the `graph` tree now starts with `binary: `. Other workflow commands in hook output, such as
`::group::` and `::notice::`, stop working, while `$GITHUB_OUTPUT`, `$GITHUB_ENV` and
`$GITHUB_STEP_SUMMARY` still work. A container that a `run:` step starts with `docker run`, such
as the `:toolbox` image, does not see `GITHUB_ACTIONS`, so pass `-e GITHUB_ACTIONS` to it.
