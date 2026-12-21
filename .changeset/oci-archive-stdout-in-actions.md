---
default: security
---

#### In GitHub Actions, an OCI archive on a stream is exact, or the pack fails

Through 2.6.4 in GitHub Actions, `pack --oci-archive /dev/stdout` (or `/dev/stderr`) sent the archive through the workflow-command filter. A `##[` or a line start `::` in the archive was changed, the archive broke, and the pack exited 0. Now a stream sent to a file or to `/dev/null` gets the exact archive. Any other stream gets the exact bytes up to the first workflow command for the runner. There the write stops, and the pack fails with exit 1.
