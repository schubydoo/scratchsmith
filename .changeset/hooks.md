---
default: minor
---

#### Run your own commands before and after a pack with `[hooks]`

A `[hooks]` table in `scratchsmith.toml` runs your own commands around `pack`, each an argv list run with no shell: `pre-pack` before the pack reads the binary, such as a build, and `post-pack` after the image is delivered, such as a notice. A hook gets `SCRATCHSMITH_BINARY`, the absolute path of the binary to pack, and a post-pack hook also gets `SCRATCHSMITH_REPORT`, a file with the pack report as JSON; hook output goes to standard error, and `timeout-secs` limits each command (600 seconds by default). `--no-hooks` skips the hooks for one pack and `enabled = false` turns them off in the file or a profile, and in this release a `[hooks]` table that lists a command exits `2` with `pack go`, `[fetch]` or `--watch`. A config file with hooks runs its commands on this host, so pass `--config` only for a file you trust.
