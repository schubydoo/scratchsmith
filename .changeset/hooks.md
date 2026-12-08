---
default: minor
---

#### Run your own commands before and after a pack with `[hooks]`

A `[hooks]` table in `scratchsmith.toml` runs your own commands around `pack`: `pre-pack`
before it reads the binary, such as a build, and `post-pack` after the image is delivered,
such as a notice. Each command is an argv list run with no shell, in the directory where you
run scratchsmith. A hook gets `SCRATCHSMITH_BINARY`, and a post-pack hook also gets
`SCRATCHSMITH_REPORT`, a file with the pack report as JSON. Hook output goes to standard
error, so `--format json` stays clean. `timeout-secs` limits each command (600 by default),
`--no-hooks` skips them for one pack, and `enabled = false` turns them off in the file or a
profile. In this release hooks are refused, with exit code 2, together with `pack go`,
`[fetch]` or `--watch`.
