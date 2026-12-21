---
default: security
---

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails

From 2.6.0 to 2.6.4 in GitHub Actions, the output filter changed command text in an archive at `/dev/stdout` or `/dev/stderr`, and the pack still exited 0. Now the archive goes out unchanged, but on a stream other than a file or `/dev/null`, text that the filter changes stops it, and the pack exits 1. If a process that scratchsmith started still holds a stream other than `/dev/null`, the pack warns, and it exits 1 when that process writes between two parts of the archive. A file path for `--oci-archive` avoids both failures.
