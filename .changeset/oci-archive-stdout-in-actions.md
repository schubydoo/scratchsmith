---
default: security
---

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails

From 2.6.0 to 2.6.4 in GitHub Actions, the output filter changed command text in an archive at `/dev/stdout` or `/dev/stderr`. The pack still exited 0. Now a file or `/dev/null` gets the exact archive. Any other stream stops before the write that holds the first text the filter changes, and the pack exits 1. A process that scratchsmith started can still hold the stream. Then the pack warns, and a write by that process during the archive fails it. A file path for `--oci-archive` avoids both failures.
