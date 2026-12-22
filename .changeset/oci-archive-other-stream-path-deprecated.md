---
default: minor
---

#### `--oci-archive` warns about an unchecked path to a stream in GitHub Actions

In GitHub Actions, scratchsmith checks an archive on `/dev/stdout` or `/dev/stderr` for text that the runner would read as a workflow command. A path such as `/dev/fd/3` after `3>&1` leads to the same stream but skips that check. The pack now prints a deprecation warning on standard error after such an archive, and the archive and the exit code are unchanged. A stream that goes to a file or to `/dev/null` gets no warning.
