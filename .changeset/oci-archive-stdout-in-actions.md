---
default: security
---

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails

Through 2.6.4 in GitHub Actions, the workflow-command filter changed command text in an archive at `/dev/stdout` or `/dev/stderr`, and the pack still exited 0. Now a stream sent to a file or to `/dev/null` gets the exact archive. Any other stream gets the exact bytes up to the first text that the filter changes, and the pack then fails with exit 1. A process that scratchsmith started can hold the stream with no text and no write in progress for 5 seconds. Then the pack warns, and only a write by that process during the archive fails it. A file path for `--oci-archive` avoids both failures.
