---
default: security
---

#### In GitHub Actions, scratchsmith's output can no longer run workflow commands

Workflow commands are output lines, such as `::error::`, that make the GitHub runner act. When `GITHUB_ACTIONS` is `true`, scratchsmith now disarms them in its own output and in hook output. So a name from a packed binary cannot send one. A hook's `::add-mask::` line still works, but other commands from a hook, such as `::group::`, stop working. If you start scratchsmith with `docker run` in a job, pass `-e GITHUB_ACTIONS`. See [In CI](https://schubydoo.github.io/scratchsmith/usage/#in-ci).

On every host, the first line of the `graph` text output now starts with `binary: `, so a name from the binary cannot start that line. If a script reads `graph` text output, read `graph --format json` instead, which is unchanged.
