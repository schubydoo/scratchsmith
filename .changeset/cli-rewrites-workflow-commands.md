---
default: security
---

#### Workflow commands in scratchsmith's output no longer act on a GitHub Actions job

scratchsmith's report, warnings and hook output carry names from the packed binary and its
libraries, so a binary could print `::error::`, `::group::` or a `##[` command that the runner then
acted on. Whenever `GITHUB_ACTIONS` is `true`, as on every runner, scratchsmith now rewrites them
in its own output and in the output of every program it runs, hooks included: a `::` that starts a
line, after any leading whitespace, prints as `:\u003a`, and `##[` anywhere prints as `#\u0023[`.
`--format json` still parses to the same values. In a hook's output, on standard output or standard
error, a line that starts with `::add-mask::`, in lowercase and after any leading whitespace,
passes through unchanged, so a hook that masks a secret keeps working. Every line goes out whole,
so a hook's line never joins one of scratchsmith's, and a line longer than 64 KiB is ended there.
scratchsmith's own output, and that of the other programs it runs, keeps no mask, because a mask
hides its value inside any text: a name that printed `::add-mask::sha256:` would blank every job
output holding a digest. Other workflow commands in hook output, such as `::group::` and
`::notice::`, stop working, while `$GITHUB_OUTPUT`, `$GITHUB_ENV` and `$GITHUB_STEP_SUMMARY` still
work. A container that a `run:` step starts with `docker run`, such as the `:toolbox` image, does
not see `GITHUB_ACTIONS`, so pass `-e GITHUB_ACTIONS` to it.

On every host, not only in GitHub Actions, the first line of the `graph` tree now starts with
`binary: `, so a name from the binary cannot start that line. A script should read
`graph --format json`, which is unchanged.
