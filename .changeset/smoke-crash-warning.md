---
default: minor
---

#### `--smoke` warns if the program probably crashed

If the smoke run exits with a code that usually means a crash (`132` to `136`, `139` or `159`), `pack --smoke` now warns, names the signal and quotes the container's messages. The text report then no longer says `smoke-run ok`. Up to 2.10.0, `pack` did not warn about the crash. The exit code stays `0`, and `smoke_ok` stays `true`.
