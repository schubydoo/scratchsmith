---
default: security
---

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails

From 2.6.0 to 2.6.4 in GitHub Actions, the output filter changed command text in an archive at `/dev/stdout` or `/dev/stderr`, and the pack still exited 0. Now a stream that goes to a file or `/dev/null` gets the exact archive, and any other stream stops before the write that holds the first text the filter changes, and the pack exits 1. If a process that scratchsmith started still holds the stream, the pack warns, and a write by that process during the archive fails the pack. A file path for `--oci-archive` avoids both failures.
